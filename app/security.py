"""Passwords, sessions, CSRF, login rate limiting, encryption at rest, and
security headers."""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import secrets
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import RedirectResponse, Response

from .config import Settings
from .db import Database

SESSION_COOKIE = "dc_session"
_hasher = PasswordHasher()  # argon2id with library defaults
# A real hash of a random password, so unknown emails cost the same time as known ones.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def burn_password_check(password: str) -> None:
    verify_password(_DUMMY_HASH, password)


class Cipher:
    """Field-level encryption for clinical text (Fernet: AES-128-CBC + HMAC)."""

    def __init__(self, key: str):
        self._f = Fernet(key.encode())

    def encrypt(self, text: str) -> bytes:
        return self._f.encrypt(text.encode("utf-8"))

    def decrypt(self, blob: bytes) -> str:
        try:
            return self._f.decrypt(blob).decode("utf-8")
        except InvalidToken as exc:  # wrong key or tampered row
            raise RuntimeError("Stored record could not be decrypted") from exc


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Sessions:
    """Opaque random session tokens. Only a keyed hash is stored, so a leaked
    database cannot be replayed as live sessions."""

    def __init__(self, db: Database, settings: Settings):
        self.db = db
        self.settings = settings

    def _hash(self, token: str) -> str:
        return hmac.new(self.settings.session_pepper.encode(), token.encode(), hashlib.sha256).hexdigest()

    def create(self, user_id: int) -> str:
        token = secrets.token_urlsafe(32)
        now = _now()
        expires = (now + timedelta(hours=self.settings.session_hours)).isoformat()
        with self.db.connect() as conn:
            conn.execute("DELETE FROM sessions WHERE user_id = ? OR expires_at < ?", (user_id, now.isoformat()))
            conn.execute(
                "INSERT INTO sessions (token_hash, user_id, csrf_token, expires_at, last_seen_at) VALUES (?, ?, ?, ?, ?)",
                (self._hash(token), user_id, secrets.token_urlsafe(32), expires, now.isoformat()),
            )
        return token

    # Activity is written at most this often, so every page view is not a write.
    TOUCH_EVERY = timedelta(seconds=30)

    def lookup(self, token: str | None):
        """The session's user, or None if it is unknown, past its absolute
        expiry, or idle for longer than session_idle_minutes (automatic logoff)."""
        if not token or len(token) > 128:
            return None
        now = _now()
        token_hash = self._hash(token)
        with self.db.connect() as conn:
            row = conn.execute(
                """SELECT s.csrf_token, s.expires_at, s.last_seen_at, u.id AS user_id, u.org_id, u.email,
                          u.display_name, u.role, o.name AS org_name
                   FROM sessions s JOIN users u ON u.id = s.user_id JOIN orgs o ON o.id = u.org_id
                   WHERE s.token_hash = ?""",
                (token_hash,),
            ).fetchone()
            if row is None:
                return None
            idle_cutoff = (now - timedelta(minutes=self.settings.session_idle_minutes)).isoformat()
            last_seen = row["last_seen_at"] or ""  # NULL: session from before idle logoff existed
            if row["expires_at"] < now.isoformat() or last_seen < idle_cutoff:
                conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
                return None
            if last_seen < (now - self.TOUCH_EVERY).isoformat():
                conn.execute("UPDATE sessions SET last_seen_at = ? WHERE token_hash = ?", (now.isoformat(), token_hash))
        return row

    def destroy(self, token: str | None) -> None:
        if token:
            with self.db.connect() as conn:
                conn.execute("DELETE FROM sessions WHERE token_hash = ?", (self._hash(token),))


_TS = "%Y-%m-%d %H:%M:%S.%f"  # sorts correctly against SQLite's datetime('now')


class LoginLimiter:
    """Sign-in throttling that slows guessing without letting anyone lock a
    known user out.

    Each attempt is counted against three keys over a sliding window:
      - email+IP: after login_max_attempts failures, each further try must wait
        a doubling delay (2 s, 4 s, ... up to login_max_delay_seconds);
      - email from any IP: the same backoff after login_email_max_attempts, to
        slow distributed guessing (still a short delay, never a lockout);
      - IP: a hard cap of login_ip_max_attempts per window.
    The attempt is reserved (written) in one BEGIN IMMEDIATE transaction
    *before* the password is checked, so parallel requests cannot all pass the
    count. A successful sign-in releases its reservation and the email's
    failures; a failed one leaves the reservation as the recorded failure."""

    BASE_DELAY = 2.0

    def __init__(self, db: Database, settings: Settings):
        self.db = db
        self.window = timedelta(minutes=settings.login_window_minutes)
        self.max_delay = float(settings.login_max_delay_seconds)
        self.pair_max = settings.login_max_attempts
        self.email_max = settings.login_email_max_attempts
        self.ip_max = settings.login_ip_max_attempts

    @staticmethod
    def keys(ip: str, email: str) -> dict[str, str]:
        return {"pair": f"pair:{ip}|{email}", "email": f"email:{email}", "ip": f"ip:{ip}"}

    def _wait(self, conn, key: str, free: int, base: float, cap: float, now: datetime, since: str) -> float:
        n, last = conn.execute("SELECT COUNT(*), MAX(at) FROM login_attempts WHERE key = ? AND at > ?", (key, since)).fetchone()
        if n < free or not last:
            return 0.0
        delay = min(base * (2 ** min(n - free, 20)), cap)
        last_at = datetime.strptime(last if "." in last else last + ".0", _TS).replace(tzinfo=timezone.utc)
        return max(0.0, (last_at + timedelta(seconds=delay) - now).total_seconds())

    def reserve(self, ip: str, email: str) -> tuple[list[int] | None, int]:
        """Returns (reservation ids, 0) when the attempt may go ahead, or
        (None, seconds to wait) when it must not."""
        k = self.keys(ip, email)
        now = datetime.now(timezone.utc)
        since = (now - self.window).strftime(_TS)
        window_s = self.window.total_seconds()
        with self.db.connect(immediate=True) as conn:
            conn.execute("DELETE FROM login_attempts WHERE at < ?", (since,))  # prune
            wait = max(
                self._wait(conn, k["pair"], self.pair_max, self.BASE_DELAY, self.max_delay, now, since),
                self._wait(conn, k["email"], self.email_max, self.BASE_DELAY, self.max_delay, now, since),
                self._wait(conn, k["ip"], self.ip_max, window_s, window_s, now, since),
            )
            if wait > 0:
                return None, int(wait) + 1
            at = now.strftime(_TS)
            ids = [conn.execute("INSERT INTO login_attempts (key, at) VALUES (?, ?)", (key, at)).lastrowid for key in k.values()]
        return ids, 0

    def succeeded(self, ids: list[int], ip: str, email: str) -> None:
        k = self.keys(ip, email)
        with self.db.connect() as conn:
            conn.executemany("DELETE FROM login_attempts WHERE id = ?", [(i,) for i in ids])
            conn.executemany("DELETE FROM login_attempts WHERE key = ?", [(k["pair"],), (k["email"],)])


class ProxyTrust:
    """Client address and scheme. X-Forwarded-For / X-Forwarded-Proto are
    honored only when the direct peer is a configured proxy (TRUSTED_PROXIES,
    IPs or CIDRs; default none), so a client cannot spoof its IP or scheme."""

    def __init__(self, proxies: tuple[str, ...] | list[str]):
        self.nets = [ipaddress.ip_network(p, strict=False) for p in proxies]

    def _trusted(self, host: str) -> bool:
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            return False
        return any(addr in n for n in self.nets)

    def _peer(self, request: Request) -> str:
        return request.client.host if request.client else ""

    def client_ip(self, request: Request) -> str:
        peer = self._peer(request)
        if self._trusted(peer):
            hops = [h.strip() for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]
            for hop in reversed(hops):  # nearest first; skip our own proxies
                if not self._trusted(hop):
                    return hop[:64]
        return peer[:64]

    def scheme(self, request: Request) -> str:
        if self._trusted(self._peer(request)):
            proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
            if proto in ("http", "https"):
                return proto
        return request.url.scheme


def csrf_ok(expected: str, provided: str | None) -> bool:
    return bool(provided) and hmac.compare_digest(expected, provided)


CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; "
    "object-src 'none'"
)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    def __init__(self, app, force_https: bool, proxies: ProxyTrust | None = None):
        super().__init__(app)
        self.force_https = force_https
        self.proxies = proxies or ProxyTrust(())

    async def dispatch(self, request: Request, call_next):
        if self.force_https:
            if self.proxies.scheme(request) != "https":
                return RedirectResponse(str(request.url.replace(scheme="https")), status_code=308)
        response: Response = await call_next(request)
        h = response.headers
        h["Content-Security-Policy"] = CSP
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "no-referrer"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        h["Cross-Origin-Resource-Policy"] = "same-origin"
        if not request.url.path.startswith("/static/"):
            h["Cache-Control"] = "no-store"  # patient pages must not sit in shared caches
        if self.force_https:
            h["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        return response
