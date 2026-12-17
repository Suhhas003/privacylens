"""PrivacyLens API."""
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Literal

from fastapi import Cookie, Depends, FastAPI, HTTPException, Request, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import audit, demo, risk, security
from . import requests_desk as desk
from .db import connect, create_tables, database_url, transaction
from .masking import POLICY, apply_policy

MAX_CSV_BYTES = 1_000_000
MAX_FAILURES, LOCK_MINUTES = 5, 5
# Demo mode gives password-free demo logins and a daily data reset. Set to 0 to turn off.
DEMO = os.environ.get("PRIVACYLENS_DEMO", "1") == "1"
ON_VERCEL = bool(os.environ.get("VERCEL"))

app = FastAPI(title="PrivacyLens")


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    if not request.url.path.startswith("/docs"):  # the API docs page loads its own CDN assets
        response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


_ready: set[str] = set()  # databases this process has already set up


def prepare(conn) -> None:
    """Create tables on first use, and fill an empty demo database."""
    name = database_url() or os.environ.get("PRIVACYLENS_DB", "")
    if name in _ready:
        return
    with transaction(conn):
        create_tables(conn)
        if DEMO and not conn.execute("SELECT 1 AS n FROM users LIMIT 1").fetchone():
            demo.seed(conn)
    _ready.add(name)


def get_db():
    conn = connect()
    try:
        prepare(conn)
        yield conn
    finally:
        conn.close()


def current_user(session: str | None = Cookie(default=None), conn=Depends(get_db)):
    user = security.session_user(conn, session)
    if not user:
        raise HTTPException(401, "Please log in")
    return user


def officer(request: Request, user=Depends(current_user), conn=Depends(get_db)):
    if user["role"] != "PRIVACY_OFFICER":
        with transaction(conn):
            audit.append(conn, user["username"], "ACCESS_DENIED", request.url.path)
        raise HTTPException(403, "Only the privacy officer can do this")
    return user


def request_handler(user=Depends(current_user)):
    if user["role"] == "ANALYST":
        raise HTTPException(403, "Analysts do not handle customer requests")
    return user


class Login(BaseModel):
    username: str = Field(max_length=50)
    password: str = Field(max_length=200)


class DemoLogin(BaseModel):
    username: Literal["officer", "support", "analyst"]


class NewRequest(BaseModel):
    customer_id: int = Field(ge=1, le=2**31 - 1)
    type: Literal["ACCESS", "ERASURE"]


class Remediation(BaseModel):
    source: Literal["support_notes", "legacy_export"]


class ConsentChange(BaseModel):
    purpose: Literal["service", "analytics"]
    granted: bool


@app.post("/api/login")
def login(body: Login, response: Response, conn=Depends(get_db)):
    user = conn.execute("SELECT * FROM users WHERE username = ?", (body.username,)).fetchone()
    # Never log unknown usernames: people sometimes type a password there.
    actor = user["username"] if user else "unknown"
    if user:
        since = (datetime.now(timezone.utc) - timedelta(minutes=LOCK_MINUTES)).isoformat(timespec="seconds")
        failures = conn.execute(
            "SELECT COUNT(*) AS n FROM audit_log WHERE actor = ? AND action = 'LOGIN_FAILED' AND ts > ?",
            (actor, since)).fetchone()["n"]
        if failures >= MAX_FAILURES:
            raise HTTPException(429, "Too many failed logins. Try again in a few minutes.")
    if not security.check_password(user, body.password):
        with transaction(conn):
            audit.append(conn, actor, "LOGIN_FAILED")
        raise HTTPException(401, "Wrong username or password")
    return start_session(conn, response, user)


def start_session(conn, response: Response, user) -> dict:
    with transaction(conn):
        token = security.create_session(conn, user["username"])
        audit.append(conn, user["username"], "LOGIN")
    response.set_cookie("session", token, httponly=True, samesite="strict", secure=ON_VERCEL,
                        max_age=security.SESSION_SECONDS)
    return {"username": user["username"], "role": user["role"]}


@app.get("/api/config")
def config():
    return {"demo": DEMO}


@app.post("/api/demo-login")
def demo_login(body: DemoLogin, response: Response, conn=Depends(get_db)):
    if not DEMO:
        raise HTTPException(404, "Demo mode is off")
    first = conn.execute("SELECT ts FROM audit_log ORDER BY id LIMIT 1").fetchone()
    if not first or first["ts"] < audit.iso(datetime.now(timezone.utc) - timedelta(days=1)):
        with transaction(conn):
            demo.reset(conn)
    user = conn.execute("SELECT * FROM users WHERE username = ?", (body.username,)).fetchone()
    if not user:
        raise HTTPException(404, "Demo user not found")
    return start_session(conn, response, user)


@app.post("/api/demo/reset")
def demo_reset(user=Depends(officer), conn=Depends(get_db)):
    if not DEMO:
        raise HTTPException(404, "Demo mode is off")
    with transaction(conn):
        demo.reset(conn)
    return {"ok": True}


@app.post("/api/logout")
def logout(response: Response, session: str | None = Cookie(default=None),
           user=Depends(current_user), conn=Depends(get_db)):
    with transaction(conn):
        security.end_session(conn, session)
        audit.append(conn, user["username"], "LOGOUT")
    response.delete_cookie("session")
    return {"ok": True}


@app.get("/api/me")
def me(user=Depends(current_user)):
    return {"username": user["username"], "role": user["role"]}


@app.get("/api/customers")
def customers(purpose: str, user=Depends(current_user), conn=Depends(get_db)):
    """Purpose limitation, then consent, then masking. Every read is logged."""
    policy = POLICY[user["role"]]
    if purpose != policy["purpose"]:
        with transaction(conn):
            audit.append(conn, user["username"], "ACCESS_DENIED", "customers", "Purpose not allowed for role")
        raise HTTPException(403, "Your role cannot use data for this purpose")
    rows = conn.execute("SELECT * FROM customers ORDER BY id").fetchall()
    consents = {(r["customer_id"], r["purpose"]): bool(r["granted"])
                for r in conn.execute("SELECT * FROM consents")}
    visible, withheld = [], 0
    for row in rows:
        if policy["needs_consent"] and (row["erased_at"] or not consents.get((row["id"], purpose), False)):
            withheld += 1
            continue
        item = {"id": row["id"], "erased": bool(row["erased_at"]), **apply_policy(user["role"], desk.personal_record(row))}
        if user["role"] == "PRIVACY_OFFICER":
            item["consents"] = {p: consents.get((row["id"], p), False) for p in ("service", "analytics")}
        visible.append(item)
    with transaction(conn):
        audit.append(conn, user["username"], "VIEW", "customers",
                     f"purpose={purpose} shown={len(visible)} withheld={withheld}")
    return {"purpose": purpose, "customers": visible, "withheld": withheld}


@app.put("/api/customers/{customer_id}/consent")
def set_consent(customer_id: int, body: ConsentChange, user=Depends(officer), conn=Depends(get_db)):
    with transaction(conn):
        desk.active_customer(conn, customer_id)
        conn.execute("INSERT INTO consents VALUES (?,?,?,?) ON CONFLICT (customer_id, purpose) "
                     "DO UPDATE SET granted = excluded.granted, updated_at = excluded.updated_at",
                     (customer_id, body.purpose, int(body.granted), audit.now()))
        audit.append(conn, user["username"], "CONSENT_GRANTED" if body.granted else "CONSENT_WITHDRAWN",
                     f"customer:{customer_id}", body.purpose)
    return {"ok": True}


@app.delete("/api/customers/{customer_id}/personal-data")
def erase(customer_id: int, user=Depends(officer), conn=Depends(get_db)):
    with transaction(conn):
        copies = desk.erase_customer(conn, user["username"], customer_id)
    return {"ok": True, "copies_deleted": copies}


@app.get("/api/requests")
def list_requests(user=Depends(request_handler), conn=Depends(get_db)):
    return {"requests": desk.list_requests(conn)}


@app.post("/api/requests", status_code=201)
def new_request(body: NewRequest, user=Depends(request_handler), conn=Depends(get_db)):
    """Support logs a request. Only the privacy officer can complete it."""
    with transaction(conn):
        desk.log_request(conn, user["username"], body.customer_id, body.type)
    return {"ok": True}


@app.post("/api/requests/{request_id}/complete")
def complete_request(request_id: int, user=Depends(officer), conn=Depends(get_db)):
    with transaction(conn):
        return desk.complete_request(conn, user["username"], request_id)


@app.post("/api/remediate")
def remediate(body: Remediation, user=Depends(officer), conn=Depends(get_db)):
    with transaction(conn):
        changed = risk.remediate(conn, body.source)
        audit.append(conn, user["username"], "REMEDIATED", body.source, f"rows={changed}")
    return {"rows_changed": changed}


@app.get("/api/overview")
def overview(user=Depends(officer), conn=Depends(get_db)):
    """Totals only, no personal data."""
    findings = risk.scan_database(conn)
    places: dict[str, int] = {}
    for f in findings:
        places[f["source"]] = places.get(f["source"], 0) + f["score"]
    active = conn.execute("SELECT COUNT(*) AS n FROM customers WHERE erased_at IS NULL").fetchone()["n"]
    consents = {r["purpose"]: r["n"] for r in conn.execute(
        "SELECT purpose, SUM(granted) AS n FROM consents GROUP BY purpose")}
    opened = [r for r in desk.list_requests(conn) if r["status"] == "OPEN"]
    recent = conn.execute("SELECT ts, actor, action, target FROM audit_log ORDER BY id DESC LIMIT 6")
    return {
        "customers": active, "consents": consents, "risk_total": sum(places.values()),
        "risk_by_place": [{"place": p, "score": s} for p, s in sorted(places.items(), key=lambda x: -x[1])],
        "levels": {level: sum(f["level"] == level for f in findings) for level in ("HIGH", "MEDIUM", "LOW")},
        "open_requests": len(opened), "overdue_requests": sum(r["overdue"] for r in opened),
        "audit": audit.verify(conn), "recent": [dict(r) for r in recent]}


@app.get("/api/scan")
def scan(user=Depends(officer), conn=Depends(get_db)):
    findings = risk.scan_database(conn)
    with transaction(conn):
        audit.append(conn, user["username"], "SCAN", "database", f"findings={len(findings)}")
    return {"findings": findings}


async def csv_body(request: Request) -> str:
    data = b""
    async for chunk in request.stream():
        data += chunk
        if len(data) > MAX_CSV_BYTES:
            raise HTTPException(413, "CSV must be under 1 MB")
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise HTTPException(400, "CSV must be UTF-8 text")


@app.post("/api/scan/csv")
def scan_csv(user=Depends(officer), text: str = Depends(csv_body), conn=Depends(get_db)):
    """The file is scanned in memory and never stored."""
    findings = risk.scan_csv(text)
    with transaction(conn):
        audit.append(conn, user["username"], "SCAN", "csv", f"findings={len(findings)}")
    return {"findings": findings}


@app.get("/api/audit")
def audit_entries(user=Depends(officer), conn=Depends(get_db)):
    rows = conn.execute("SELECT id, ts, actor, action, target, detail, hash FROM audit_log "
                        "ORDER BY id DESC LIMIT 100")
    return {"integrity": audit.verify(conn), "entries": [dict(r) for r in rows]}


app.mount("/", StaticFiles(directory=Path(__file__).parent / "static", html=True), name="static")
