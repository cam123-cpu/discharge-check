"""Settings are read from the environment only. Secrets never live in code."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _load_dotenv(path: Path) -> None:
    """Minimal .env loader so local runs work without extra dependencies.
    Existing environment variables always win."""
    if not path.is_file():
        return
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip())


ROOT = Path(__file__).resolve().parent.parent
_load_dotenv(ROOT / ".env")


@dataclass(frozen=True)
class Settings:
    data_key: str
    session_pepper: str
    anthropic_api_key: str | None
    force_https: bool
    database_path: Path
    model: str = "claude-opus-5-5"
    max_upload_bytes: int = 2 * 1024 * 1024
    session_hours: int = 8
    session_idle_minutes: int = 15
    login_max_attempts: int = 5          # per email+IP before backoff starts
    login_email_max_attempts: int = 20   # per email from any IP before backoff starts
    login_ip_max_attempts: int = 30      # per IP, hard cap per window
    login_max_delay_seconds: int = 60    # longest backoff for an email; never a lockout
    login_window_minutes: int = 15
    trusted_proxies: tuple[str, ...] = ()  # only these peers may set X-Forwarded-For/-Proto
    model_timeout_seconds: float = 60.0
    model_max_concurrent: int = 4
    check_rate_per_minute: int = 6
    write_rate_per_minute: int = 30
    page_size: int = 50

    @property
    def max_request_bytes(self) -> int:
        return self.max_upload_bytes + 64 * 1024  # room for multipart headers and form fields


def _int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    return int(raw) if raw else default


def load_settings() -> Settings:
    data_key = os.environ.get("DATA_KEY", "")
    pepper = os.environ.get("SESSION_PEPPER", "")
    if not data_key or not pepper:
        raise RuntimeError(
            "DATA_KEY and SESSION_PEPPER must be set. Copy .env.example to .env "
            "and generate both values (see the comments in that file)."
        )
    db = Path(os.environ.get("DATABASE_PATH", "data/app.db"))
    if not db.is_absolute():
        db = ROOT / db
    return Settings(
        data_key=data_key,
        session_pepper=pepper,
        anthropic_api_key=os.environ.get("ANTHROPIC_API_KEY") or None,
        force_https=os.environ.get("FORCE_HTTPS", "0") == "1",
        database_path=db,
        session_idle_minutes=_int("SESSION_IDLE_MINUTES", 15),
        trusted_proxies=tuple(x.strip() for x in os.environ.get("TRUSTED_PROXIES", "").split(",") if x.strip()),
        model_max_concurrent=_int("MODEL_MAX_CONCURRENT", 4),
        check_rate_per_minute=_int("CHECK_RATE_PER_MINUTE", 6),
        write_rate_per_minute=_int("WRITE_RATE_PER_MINUTE", 30),
    )
