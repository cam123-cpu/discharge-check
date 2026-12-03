"""Discharge Check: web app entry point."""
from __future__ import annotations

import json
import re
import secrets
import threading
from collections import defaultdict
from datetime import date
from pathlib import Path

import anthropic
from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import analysis
from .config import Settings, load_settings
from .db import Database
from .ingest import DOC_KINDS, WARN_EMAIL, WARN_PHONE, IngestError, parse_upload
from .limits import BodySizeLimitMiddleware, RateLimiter
from .rules import RULES, RULES_BY_ID, RULES_VERSION, Doc
from .security import (
    SESSION_COOKIE,
    Cipher,
    LoginLimiter,
    ProxyTrust,
    SecurityHeadersMiddleware,
    Sessions,
    burn_password_check,
    csrf_ok,
    verify_password,
)

HERE = Path(__file__).parent
PRE_COOKIE = "dc_pre"
DISPOSITIONS = [
    "Home",
    "Home with home health services",
    "Skilled nursing facility (SNF)",
    "Inpatient rehabilitation facility (IRF)",
    "Long-term care hospital (LTCH)",
    "Hospice",
    "Another acute care hospital",
    "Left against medical advice",
]
ROLE_LABELS = {
    "physician": "Physician",
    "nurse": "Nurse",
    "case_manager": "Case manager",
    "compliance": "Compliance",
    "admin": "Administrator",
}
_LABEL_RE = re.compile(r"^[A-Za-z0-9 .,'()#/-]{1,80}$")
_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,190}$")

# Messages shown after a redirect are chosen by code, never taken from the
# URL, so a crafted link cannot put attacker text on a trusted page.
LOGIN_ERRORS = {
    "bad": "Email or password is incorrect.",
    "expired": "Your session expired. Try again.",
    "locked": "Too many attempts. Wait a minute and try again.",
}
NOTICES = {
    "confirm": "Confirm the record is synthetic or de-identified.",
    "added": "Document added. Run the check to update results.",
    "removed": "Document removed. Run the check again to update results.",
    "need_doc": "Upload at least one document first.",
    "checked": "Check complete.",
    "checked_patterns": "The model review was unavailable. Showing pattern-check results only.",
    "busy": "The checker is busy with other records right now. Try again in a minute.",
}
WARNINGS = {"email": WARN_EMAIL, "phone": WARN_PHONE}
WARNING_CODES = {v: k for k, v in WARNINGS.items()}


class AuthRequired(Exception):
    pass


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or load_settings()
    db = Database(settings.database_path)
    cipher = Cipher(settings.data_key)
    sessions = Sessions(db, settings)
    limiter = LoginLimiter(db, settings)
    proxies = ProxyTrust(settings.trusted_proxies)
    rate = RateLimiter({"check": settings.check_rate_per_minute, "write": settings.write_rate_per_minute})
    # Bounded timeout and one retry (SDK defaults are 10 minutes and 2 retries),
    # and at most model_max_concurrent calls at once so a slow model cannot
    # tie up every worker thread.
    client = anthropic.Anthropic(
        api_key=settings.anthropic_api_key,
        timeout=anthropic.Timeout(settings.model_timeout_seconds, connect=5.0),
        max_retries=1,
    ) if settings.anthropic_api_key else None
    model_slots = threading.BoundedSemaphore(max(1, settings.model_max_concurrent))

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(BodySizeLimitMiddleware, max_bytes=settings.max_request_bytes)
    app.add_middleware(SecurityHeadersMiddleware, force_https=settings.force_https, proxies=proxies)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.globals.update(DOC_KINDS=DOC_KINDS, ROLE_LABELS=ROLE_LABELS, RULES_VERSION=RULES_VERSION)

    app.state.db = db
    app.state.settings = settings
    app.state.llm_client = client
    app.state.model_slots = model_slots
    app.state.rate = rate
    app.state.limiter = limiter

    def client_ip(request: Request) -> str:
        return proxies.client_ip(request)

    def take(user, action: str) -> None:
        if not rate.allow(user["user_id"], action):
            raise HTTPException(status_code=429)

    def set_cookie(resp, name: str, value: str, max_age: int):
        resp.set_cookie(name, value, max_age=max_age, httponly=True, secure=settings.force_https, samesite="strict", path="/")

    # ---------- auth dependencies ----------

    def current_user(request: Request):
        user = sessions.lookup(request.cookies.get(SESSION_COOKIE))
        if user is None:
            raise AuthRequired()
        return user

    def require_role(*roles: str):
        def dep(user=Depends(current_user)):
            if user["role"] not in roles:
                raise HTTPException(status_code=403)
            return user
        return dep

    async def check_csrf(request: Request, user=Depends(current_user)):
        form = await request.form()
        if not csrf_ok(user["csrf_token"], form.get("csrf")):
            raise HTTPException(status_code=403)
        return user

    def render(request: Request, name: str, ctx: dict, status: int = 200):
        return templates.TemplateResponse(request, name, ctx, status_code=status)

    @app.exception_handler(AuthRequired)
    async def _auth(request: Request, exc: AuthRequired):
        return RedirectResponse("/login", status_code=303)

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException):
        messages = {400: "The request could not be read.", 403: "You do not have access to this page.",
                    404: "That page or record does not exist.", 413: "The upload is too large.",
                    429: "Too many requests. Wait a minute and try again."}
        msg = messages.get(exc.status_code, "Something went wrong.")
        if request.url.path.startswith("/api/"):
            return JSONResponse({"error": msg}, status_code=exc.status_code)
        return render(request, "error.html", {"user": None, "message": msg, "code": exc.status_code}, exc.status_code)

    @app.exception_handler(RequestValidationError)
    async def _invalid(request: Request, exc: RequestValidationError):
        # FastAPI's default 422 body echoes the submitted values (passwords included).
        return await _http(request, StarletteHTTPException(status_code=400))

    # ---------- login ----------

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon():
        from fastapi.responses import Response
        return Response(status_code=204)

    @app.get("/", include_in_schema=False)
    def home(request: Request):
        return RedirectResponse("/patients" if sessions.lookup(request.cookies.get(SESSION_COOKIE)) else "/login", status_code=303)

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request, error: str = ""):
        token = secrets.token_urlsafe(24)
        resp = render(request, "login.html", {"user": None, "pre": token, "error": LOGIN_ERRORS.get(error, "")})
        set_cookie(resp, PRE_COOKIE, token, 900)
        return resp

    @app.post("/login")
    def login(request: Request, email: str = Form("", max_length=254), password: str = Form(""),
              pre: str = Form("", max_length=64), website: str = Form("", max_length=200)):
        # No max_length on password: a too-long one is simply wrong, and must
        # not produce a validation error that echoes it back.
        ip = client_ip(request)
        email = email.strip().lower()[:254]
        bad = RedirectResponse("/login?error=bad", status_code=303)
        if website:  # honeypot field, invisible to people
            return bad
        if not csrf_ok(request.cookies.get(PRE_COOKIE, ""), pre):
            return RedirectResponse("/login?error=expired", status_code=303)
        # Reserve the attempt before checking the password, atomically.
        reservation, _wait = limiter.reserve(ip, email)
        if reservation is None:
            return RedirectResponse("/login?error=locked", status_code=303)
        user = None
        if _EMAIL_RE.match(email):
            with db.connect() as conn:
                user = conn.execute("SELECT id, org_id, password_hash FROM users WHERE email = ?", (email,)).fetchone()
        if user is None or len(password) > 1024:
            burn_password_check(password[:1024])
            return bad
        if not verify_password(user["password_hash"], password):
            with db.connect() as conn:
                db.audit(conn, user["org_id"], user["id"], "login_failed", ip=ip)
            return bad
        limiter.succeeded(reservation, ip, email)
        token = sessions.create(user["id"])
        with db.connect() as conn:
            db.audit(conn, user["org_id"], user["id"], "login", ip=ip)
        resp = RedirectResponse("/patients", status_code=303)
        set_cookie(resp, SESSION_COOKIE, token, settings.session_hours * 3600)
        resp.delete_cookie(PRE_COOKIE, path="/")
        return resp

    @app.post("/logout")
    def logout(request: Request, user=Depends(check_csrf)):
        sessions.destroy(request.cookies.get(SESSION_COOKIE))
        resp = RedirectResponse("/login", status_code=303)
        resp.delete_cookie(SESSION_COOKIE, path="/")
        return resp

    # ---------- patients ----------

    @app.get("/patients", response_class=HTMLResponse)
    def patients(request: Request, user=Depends(current_user), page: int = 1):
        page = max(1, min(page, 100_000))
        size = settings.page_size
        with db.connect() as conn:
            rows = db.patients(conn, user["org_id"], limit=size + 1, offset=(page - 1) * size)
            db.audit(conn, user["org_id"], user["user_id"], "patient_list_view", f"page:{page}", client_ip(request))
        return render(request, "patients.html", {"user": user, "patients": rows[:size], "nav": "patients",
                                                 "page": page, "has_next": len(rows) > size})

    @app.get("/patients/new", response_class=HTMLResponse)
    def new_patient_page(request: Request, user=Depends(current_user)):
        return render(request, "patient_new.html", {"user": user, "dispositions": DISPOSITIONS, "errors": [], "form": {}, "nav": "patients"})

    @app.post("/patients")
    async def create_patient(request: Request, user=Depends(check_csrf)):
        take(user, "write")
        form = await request.form()
        data = {k: str(form.get(k, "")).strip() for k in ("label", "unit", "attending", "discharge_date", "disposition")}
        errors = []
        if not _LABEL_RE.match(data["label"]):
            errors.append("Label is required: up to 80 letters, numbers and basic punctuation. Do not use a real name.")
        for k, name in (("unit", "Unit"), ("attending", "Attending")):
            if data[k] and not _LABEL_RE.match(data[k]):
                errors.append(f"{name} has characters that are not allowed.")
        if data["discharge_date"]:
            try:
                date.fromisoformat(data["discharge_date"])
            except ValueError:
                errors.append("Discharge date must be a valid date.")
        if data["disposition"] and data["disposition"] not in DISPOSITIONS:
            errors.append("Choose a disposition from the list.")
        if errors:
            return render(request, "patient_new.html", {"user": user, "dispositions": DISPOSITIONS, "errors": errors, "form": data, "nav": "patients"}, 400)
        with db.connect() as conn:
            cur = conn.execute(
                "INSERT INTO patients (org_id, label, unit, attending, discharge_date, disposition, created_by) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (user["org_id"], data["label"], data["unit"], data["attending"], data["discharge_date"], data["disposition"], user["user_id"]),
            )
            pid = cur.lastrowid
            db.audit(conn, user["org_id"], user["user_id"], "patient_create", f"patient:{pid}", client_ip(request))
        return RedirectResponse(f"/patients/{pid}", status_code=303)

    def load_patient(conn, user, patient_id: int):
        p = db.patient(conn, user["org_id"], patient_id)
        if p is None:
            raise HTTPException(status_code=404)
        return p

    def doc_name(row) -> str:
        """The name the uploader gave the file. Stored encrypted; the plain
        filename column holds only a generated name."""
        return cipher.decrypt(row["filename_enc"]) if row["filename_enc"] else row["filename"]

    def load_docs(conn, user, patient_id: int) -> list[Doc]:
        rows = db.documents(conn, user["org_id"], patient_id)
        return [Doc(index=i, kind=r["kind"], filename=doc_name(r), text=cipher.decrypt(r["body_enc"]), author=r["author"]) for i, r in enumerate(rows)]

    def doc_ids(conn, user, patient_id: int) -> list[int]:
        return [r["id"] for r in db.documents(conn, user["org_id"], patient_id)]

    def can_delete(user, row) -> bool:
        return user["role"] == "admin" or row["uploaded_by"] == user["user_id"]

    def show_patient(request: Request, user, patient_id: int, notice: str = "", warnings: list[str] | None = None, status: int = 200):
        with db.connect() as conn:
            p = load_patient(conn, user, patient_id)
            rows = db.documents(conn, user["org_id"], patient_id)
            a = db.latest_analysis(conn, user["org_id"], patient_id)
            db.audit(conn, user["org_id"], user["user_id"], "patient_view", f"patient:{patient_id}", client_ip(request))
        docs = [{"id": r["id"], "kind": r["kind"], "author": r["author"], "name": doc_name(r), "can_delete": can_delete(user, r)} for r in rows]
        result = json.loads(cipher.decrypt(a["result_enc"])) if a else None
        groups: dict[str, list] = defaultdict(list)
        if result:
            for f in result["findings"]:
                rule = RULES_BY_ID.get(f["rule_id"])
                if rule:
                    groups[rule.group].append({"rule": rule, **f})
        return render(request, "patient.html", {
            "user": user, "p": p, "docs": docs, "analysis": a, "result": result, "groups": dict(groups),
            "notice": notice, "model_on": client is not None, "nav": "patients", "warnings": warnings or [],
        }, status)

    @app.get("/patients/{patient_id}", response_class=HTMLResponse)
    def patient_detail(request: Request, patient_id: int, user=Depends(current_user), notice: str = ""):
        warnings = [WARNINGS[w] for w in dict.fromkeys(request.query_params.getlist("warn")) if w in WARNINGS]
        return show_patient(request, user, patient_id, NOTICES.get(notice, ""), warnings)

    @app.post("/patients/{patient_id}/documents")
    async def upload_document(request: Request, patient_id: int, user=Depends(current_user)):
        # No File()/Form() parameters: FastAPI would parse the whole multipart
        # body before running any dependency. Authenticate, check the patient
        # and the rate limit first, then parse with tight limits.
        with db.connect() as conn:
            load_patient(conn, user, patient_id)
        take(user, "write")
        async with request.form(max_files=1, max_fields=10, max_part_size=64 * 1024) as form:
            if not csrf_ok(user["csrf_token"], form.get("csrf")):
                raise HTTPException(status_code=403)
            kind, confirm, file = str(form.get("kind", ""))[:40], form.get("confirm", ""), form.get("file")
            if confirm != "yes":
                return RedirectResponse(f"/patients/{patient_id}?notice=confirm", status_code=303)
            if not isinstance(file, UploadFile):
                return show_patient(request, user, patient_id, "Choose a file to upload.", status=400)
            raw = await file.read(settings.max_upload_bytes + 1)
            original = file.filename or "upload.txt"
        try:
            # Regex and JSON work is CPU-bound: keep it off the event loop.
            parsed = await run_in_threadpool(parse_upload, raw, original, kind, settings.max_upload_bytes)
        except IngestError as exc:
            return show_patient(request, user, patient_id, str(exc), status=400)
        ext = parsed.filename.rsplit(".", 1)[-1].lower()
        stored_name = f"{parsed.kind}-{secrets.token_hex(4)}.{ext}"  # the real name may contain PHI
        with db.connect() as conn:
            load_patient(conn, user, patient_id)
            conn.execute(
                """INSERT INTO documents (org_id, patient_id, kind, filename, filename_enc, author, body_enc, uploaded_by)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (user["org_id"], patient_id, parsed.kind, stored_name, cipher.encrypt(parsed.filename), parsed.author,
                 cipher.encrypt(parsed.text), user["user_id"]),
            )
            db.mark_analyses_stale(conn, user["org_id"], patient_id)
            db.audit(conn, user["org_id"], user["user_id"], "document_upload", f"patient:{patient_id}", client_ip(request))
        from urllib.parse import urlencode
        q = urlencode([("notice", "added")] + [("warn", WARNING_CODES[w]) for w in parsed.warnings if w in WARNING_CODES])
        return RedirectResponse(f"/patients/{patient_id}?{q}", status_code=303)

    @app.get("/patients/{patient_id}/documents/{doc_id}", response_class=HTMLResponse)
    def view_document(request: Request, patient_id: int, doc_id: int, user=Depends(current_user)):
        with db.connect() as conn:
            p = load_patient(conn, user, patient_id)
            row = db.document(conn, user["org_id"], patient_id, doc_id)
            if row is None:
                raise HTTPException(status_code=404)
            db.audit(conn, user["org_id"], user["user_id"], "document_view", f"document:{doc_id}", client_ip(request))
        return render(request, "document.html", {"user": user, "p": p, "doc": row, "name": doc_name(row),
                                                 "text": cipher.decrypt(row["body_enc"]), "nav": "patients"})

    @app.post("/patients/{patient_id}/documents/{doc_id}/delete")
    def delete_document(request: Request, patient_id: int, doc_id: int, user=Depends(check_csrf)):
        with db.connect() as conn:
            load_patient(conn, user, patient_id)
            row = db.document(conn, user["org_id"], patient_id, doc_id)
            if row is None:
                raise HTTPException(status_code=404)
            if not can_delete(user, row):  # only the uploader or an administrator
                raise HTTPException(status_code=403)
            # Soft delete: the row is kept for the audit trail but hidden everywhere.
            conn.execute(
                "UPDATE documents SET deleted_at = datetime('now'), deleted_by = ? WHERE id = ? AND org_id = ? AND deleted_at IS NULL",
                (user["user_id"], doc_id, user["org_id"]),
            )
            db.mark_analyses_stale(conn, user["org_id"], patient_id)
            db.audit(conn, user["org_id"], user["user_id"], "document_delete", f"document:{doc_id}", client_ip(request))
        return RedirectResponse(f"/patients/{patient_id}?notice=removed", status_code=303)

    @app.post("/patients/{patient_id}/check")
    def run_check(request: Request, patient_id: int, user=Depends(check_csrf)):
        with db.connect() as conn:
            p = load_patient(conn, user, patient_id)
            docs = load_docs(conn, user, patient_id)
            ids = doc_ids(conn, user, patient_id)
        if not docs:
            return RedirectResponse(f"/patients/{patient_id}?notice=need_doc", status_code=303)
        take(user, "check")
        slot = client is not None
        if slot and not model_slots.acquire(blocking=False):
            return RedirectResponse(f"/patients/{patient_id}?notice=busy", status_code=303)
        try:
            result = analysis.analyze(docs, disposition_hint=p["disposition"], discharge_hint=p["discharge_date"],
                                      client=client, model=settings.model)
        finally:
            if slot:
                model_slots.release()
        with db.connect() as conn:
            analysis.store(db, conn, cipher, user["org_id"], patient_id, user["user_id"], result)
            if doc_ids(conn, user, patient_id) != ids:  # record changed while the check ran
                db.mark_analyses_stale(conn, user["org_id"], patient_id)
            db.audit(conn, user["org_id"], user["user_id"], "check_run", f"patient:{patient_id}", client_ip(request))
        note = "checked_patterns" if result["message"] else "checked"
        return RedirectResponse(f"/patients/{patient_id}?notice={note}", status_code=303)

    # ---------- compliance ----------

    def compliance_summary(org_id: int, page: int = 1) -> dict:
        """Counts are aggregated in SQL over each patient's latest current
        (non-stale) check; only the list of open discharges is paged."""
        latest = "SELECT MAX(a.id) FROM analyses a WHERE a.org_id = ? AND a.stale = 0 GROUP BY a.patient_id"
        size = settings.page_size
        with db.connect() as conn:
            counts = conn.execute(
                f"""SELECT f.rule_id, f.status, COUNT(*) AS n FROM findings f
                    WHERE f.org_id = ? AND f.analysis_id IN ({latest}) GROUP BY f.rule_id, f.status""",
                (org_id, org_id),
            ).fetchall()
            patients_checked = conn.execute(f"SELECT COUNT(*) FROM ({latest})", (org_id,)).fetchone()[0]

            def by(column: str):
                return [dict(r) for r in conn.execute(
                    f"""SELECT COALESCE(NULLIF(p.{column}, ''), 'Not recorded') AS name,
                               COUNT(DISTINCT f.patient_id) AS checked,
                               SUM(f.status = 'fail') AS fail, SUM(f.status = 'unclear') AS unclear
                        FROM findings f JOIN patients p ON p.id = f.patient_id AND p.org_id = f.org_id
                        WHERE f.org_id = ? AND f.analysis_id IN ({latest})
                        GROUP BY name ORDER BY fail DESC, name LIMIT 200""",
                    (org_id, org_id),
                )]

            by_attending, by_unit = by("attending"), by("unit")
            open_rows = conn.execute(
                f"""SELECT p.id AS patient_id, p.label, p.attending, GROUP_CONCAT(f.rule_id) AS rule_ids, COUNT(*) AS n
                    FROM findings f JOIN patients p ON p.id = f.patient_id AND p.org_id = f.org_id
                    WHERE f.org_id = ? AND f.status = 'fail' AND f.analysis_id IN ({latest})
                    GROUP BY p.id ORDER BY n DESC, p.id DESC LIMIT ? OFFSET ?""",
                (org_id, org_id, size + 1, (page - 1) * size),
            ).fetchall()
        by_rule = {r.id: {"pass": 0, "fail": 0, "unclear": 0} for r in RULES}
        for row in counts:
            if row["status"] in by_rule.get(row["rule_id"], {}):
                by_rule[row["rule_id"]][row["status"]] = row["n"]
        rules_out = []
        for r in RULES:
            c = by_rule[r.id]
            applicable = c["pass"] + c["fail"] + c["unclear"]
            rules_out.append({"id": r.id, "title": r.title, "citation": r.citation, "group": r.group, **c,
                              "applicable": applicable, "fail_rate": round(100 * c["fail"] / applicable) if applicable else None})
        rules_out.sort(key=lambda x: (-(x["fail_rate"] or -1), x["title"]))
        order = {r.id: i for i, r in enumerate(RULES)}
        open_items = [{"patient_id": o["patient_id"], "label": o["label"], "attending": o["attending"],
                       "fails": [RULES_BY_ID[x].title for x in sorted(set(o["rule_ids"].split(",")), key=lambda x: order.get(x, 99)) if x in RULES_BY_ID]}
                      for o in open_rows[:size]]
        return {"patients_checked": patients_checked, "rules": rules_out, "by_attending": by_attending,
                "by_unit": by_unit, "open": open_items, "page": page, "has_next": len(open_rows) > size}

    @app.get("/compliance", response_class=HTMLResponse)
    def compliance(request: Request, user=Depends(require_role("compliance", "admin")), page: int = 1):
        page = max(1, min(page, 100_000))
        s = compliance_summary(user["org_id"], page)
        with db.connect() as conn:
            db.audit(conn, user["org_id"], user["user_id"], "compliance_view", f"page:{page}", client_ip(request))
        return render(request, "compliance.html", {"user": user, "s": s, "nav": "compliance"})

    @app.get("/api/compliance/summary")
    def compliance_api(request: Request, user=Depends(require_role("compliance", "admin"))):
        s = compliance_summary(user["org_id"])
        with db.connect() as conn:
            db.audit(conn, user["org_id"], user["user_id"], "compliance_api_view", "", client_ip(request))
        # Aggregates only: no patient labels or document text leave through the API.
        return {"rules_version": RULES_VERSION, "patients_checked": s["patients_checked"],
                "rules": [{k: r[k] for k in ("id", "citation", "pass", "fail", "unclear", "fail_rate")} for r in s["rules"]]}

    @app.get("/rules", response_class=HTMLResponse)
    def rules_page(request: Request, user=Depends(current_user)):
        return render(request, "rules.html", {"user": user, "rules": RULES, "nav": "rules"})

    @app.get("/audit", response_class=HTMLResponse)
    def audit(request: Request, user=Depends(require_role("admin", "compliance"))):
        with db.connect() as conn:
            rows = conn.execute(
                """SELECT a.at, a.action, a.target, a.ip, u.display_name FROM audit_log a
                   LEFT JOIN users u ON u.id = a.user_id WHERE a.org_id = ? ORDER BY a.id DESC LIMIT 300""",
                (user["org_id"],),
            ).fetchall()
        return render(request, "audit.html", {"user": user, "rows": rows, "nav": "audit"})

    @app.get("/privacy", response_class=HTMLResponse)
    def privacy(request: Request):
        return render(request, "legal.html", {"user": sessions.lookup(request.cookies.get(SESSION_COOKIE)), "page": "privacy"})

    @app.get("/terms", response_class=HTMLResponse)
    def terms(request: Request):
        return render(request, "legal.html", {"user": sessions.lookup(request.cookies.get(SESSION_COOKIE)), "page": "terms"})

    return app


def get_app() -> FastAPI:  # for `uvicorn app.main:get_app --factory`
    return create_app()
