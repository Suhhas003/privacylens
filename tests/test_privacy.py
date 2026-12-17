import os

import pytest
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from app import db
from app.demo import CUSTOMERS, DEMO_PASSWORD, seed
from app.detectors import detect
from app.main import app
from app.masking import apply_policy, mask

# Set TEST_DATABASE_URL to an EMPTY, disposable Postgres to run the suite there. It drops tables.
POSTGRES = os.environ.get("TEST_DATABASE_URL")


@pytest.fixture(autouse=True)
def fresh_db(tmp_path, monkeypatch):
    monkeypatch.delenv("DATABASE_URL", raising=False)
    monkeypatch.delenv("POSTGRES_URL", raising=False)
    if POSTGRES:
        monkeypatch.setenv("DATABASE_URL", POSTGRES)
    monkeypatch.setenv("PRIVACYLENS_DB", str(tmp_path / "test.db"))
    monkeypatch.setenv("PRIVACYLENS_KEY", Fernet.generate_key().decode())
    conn = db.connect()
    with db.transaction(conn):
        seed(conn)
    conn.close()


def run_sql(sql):
    conn = db.connect()
    conn.execute(sql)
    conn.close()


def client(username=None):
    c = TestClient(app)
    if username:
        assert c.post("/api/login", json={"username": username, "password": DEMO_PASSWORD}).status_code == 200
    return c


def kinds(text):
    return {kind for kind, _ in detect(text)}


# Detection
@pytest.mark.parametrize("text,expected", [
    ("id 9999 4105 7058 given", {"AADHAAR"}),
    ("id 9999 4105 7059 given", set()),            # bad check digit
    ("card 4111 1111 1111 1111", {"CARD"}),
    ("card 4111 1111 1111 1112", set()),           # bad check digit
    ("pan AAAPA0001A", {"PAN"}),
    ("mail a.b@example.com now", {"EMAIL"}),
    ("call +91 90000 00001", {"PHONE"}),
    ("order 12345, total 5000", set()),
])
def test_detection(text, expected):
    assert kinds(text) == expected


# Masking
def test_mask_keeps_only_the_tail():
    assert mask("AADHAAR", "999941057058") == "****7058"
    assert mask("EMAIL", "asha@example.com") == "a****@example.com"
    assert mask("PHONE", "123") == "****"


def test_unknown_field_is_hidden_by_default():
    assert apply_policy("SUPPORT", {"salary": "100"}) == {"salary": "[hidden]"}


# Access control
@pytest.mark.parametrize("method,path", [
    ("GET", "/api/customers?purpose=service"), ("GET", "/api/scan"), ("GET", "/api/audit"),
    ("GET", "/api/overview"), ("GET", "/api/requests"), ("POST", "/api/demo/reset"),
    ("POST", "/api/scan/csv"), ("DELETE", "/api/customers/1/personal-data")])
def test_login_required(method, path):
    assert client().request(method, path).status_code == 401


@pytest.mark.parametrize("role", ["support", "analyst"])
def test_only_officer_can_scan_audit_consent_erase(role):
    c = client(role)
    assert c.get("/api/scan").status_code == 403
    assert c.get("/api/audit").status_code == 403
    assert c.post("/api/scan/csv", content="a\n1").status_code == 403
    assert c.put("/api/customers/1/consent", json={"purpose": "service", "granted": True}).status_code == 403
    assert c.delete("/api/customers/1/personal-data").status_code == 403


def test_role_cannot_use_another_purpose():
    assert client("support").get("/api/customers?purpose=analytics").status_code == 403


@pytest.mark.parametrize("role,purpose", [("support", "service"), ("analyst", "analytics"), ("officer", "compliance")])
def test_no_role_receives_full_identifiers(role, purpose):
    body = client(role).get(f"/api/customers?purpose={purpose}").text
    for _, email, phone, _, aadhaar, pan, *_ in CUSTOMERS:
        assert not any(value in body for value in (email, phone, aadhaar, pan) if value)


def test_lockout_after_five_failures():
    c = client()
    for _ in range(5):
        assert c.post("/api/login", json={"username": "support", "password": "wrong"}).status_code == 401
    assert c.post("/api/login", json={"username": "support", "password": DEMO_PASSWORD}).status_code == 429


def test_logout_kills_the_session_on_the_server():
    c = client("support")
    token = c.cookies["session"]
    c.post("/api/logout")
    assert TestClient(app, cookies={"session": token}).get("/api/me").status_code == 401


# Consent and erasure
def test_withdrawn_consent_removes_the_customer_at_once():
    support, boss = client("support"), client("officer")
    ids = lambda: [c["id"] for c in support.get("/api/customers?purpose=service").json()["customers"]]
    assert ids() == [1, 2, 3, 5, 6, 7, 9, 10]
    boss.put("/api/customers/1/consent", json={"purpose": "service", "granted": False})
    assert ids() == [2, 3, 5, 6, 7, 9, 10]


@pytest.mark.skipif(bool(POSTGRES), reason="reads the SQLite file")
def test_erasure_removes_every_copy_from_the_file():
    boss = client("officer")
    assert boss.delete("/api/customers/1/personal-data").json()["copies_deleted"] == 2
    with open(os.environ["PRIVACYLENS_DB"], "rb") as f:
        raw = f.read()
    for value in (b"Asha Demo", b"asha@example.com", b"9000000001", b"9999 4105 7058", b"AAAPA0001A"):
        assert value not in raw
    assert boss.delete("/api/customers/1/personal-data").status_code == 409
    assert boss.delete("/api/customers/99/personal-data").status_code == 404


def test_government_ids_are_encrypted_at_rest():
    conn = db.connect()
    row = conn.execute("SELECT * FROM customers WHERE id = 2").fetchone()
    conn.close()
    assert "999971658847" not in row["aadhaar_enc"] and "AAAPB0002B" not in row["pan_enc"]


# Risk scan
def test_scan_ranks_leaked_aadhaar_above_encrypted_one():
    findings = client("officer").get("/api/scan").json()["findings"]
    levels = {(f["source"], f["column"], f["type"]): f["level"] for f in findings}
    assert levels["support_notes", "note", "AADHAAR"] == "HIGH"
    assert levels["customers", "aadhaar_enc", "AADHAAR"] == "LOW"
    assert findings[0]["source"] == "support_notes"


def test_csv_scan_masks_samples_and_limits_size():
    c = client("officer")
    r = c.post("/api/scan/csv", content="who,contact\nx,test@example.com\ny,z,extra\n")
    assert r.json()["findings"][0]["type"] == "EMAIL"
    assert "test@example.com" not in r.text
    assert c.post("/api/scan/csv", content=b"a" * 1_000_001).status_code == 413
    assert c.post("/api/scan/csv", content=b"\xff\xfe\x00").status_code == 400


# Audit
def test_audit_detects_edited_entry():
    c = client("officer")
    assert c.get("/api/audit").json()["integrity"]["valid"]
    run_sql("UPDATE audit_log SET actor = 'someone' WHERE id = 1")
    result = c.get("/api/audit").json()["integrity"]
    assert not result["valid"] and result["first_bad_id"] == 1


def test_denied_access_and_failed_logins_are_logged():
    client("analyst").get("/api/scan")
    client().post("/api/login", json={"username": "typed-a-secret-here", "password": "x"})
    body = client("officer").get("/api/audit")
    actions = [e["action"] for e in body.json()["entries"]]
    assert "ACCESS_DENIED" in actions and "LOGIN_FAILED" in actions
    assert "typed-a-secret-here" not in body.text


# Customer requests
def test_support_logs_but_cannot_complete():
    support = client("support")
    body = {"customer_id": 1, "type": "ACCESS"}
    assert support.post("/api/requests", json=body).status_code == 201
    assert support.post("/api/requests", json=body).status_code == 409
    assert support.post("/api/requests", json={**body, "customer_id": 99}).status_code == 404
    assert support.post("/api/requests/1/complete").status_code == 403
    assert client("analyst").get("/api/requests").status_code == 403


def test_access_request_returns_masked_summary_once():
    boss = client("officer")
    r = boss.post("/api/requests/1/complete")
    assert r.json()["summary"]["personal_data"]["name"] == "Bharat Demo"
    assert "999971658847" not in r.text and "AAAPB0002B" not in r.text
    assert boss.post("/api/requests/1/complete").status_code == 409


def test_erasure_request_erases_and_closes_other_requests():
    boss = client("officer")
    boss.post("/api/requests", json={"customer_id": 7, "type": "ACCESS"})
    assert boss.post("/api/requests/2/complete").json()["copies_deleted"] == 1
    status = {(r["customer_id"], r["type"]): r["status"] for r in boss.get("/api/requests").json()["requests"]}
    assert status[7, "ERASURE"] == "COMPLETED" and status[7, "ACCESS"] == "CLOSED"


def test_overdue_request_is_flagged():
    rows = client("officer").get("/api/requests").json()["requests"]
    assert [r["overdue"] for r in rows] == [True, False, False]


# Fixes and overview
def test_fixes_remove_leaks_and_lower_the_risk():
    boss = client("officer")
    before = boss.get("/api/overview").json()
    assert boss.post("/api/remediate", json={"source": "support_notes"}).json()["rows_changed"] == 4
    assert boss.post("/api/remediate", json={"source": "legacy_export"}).json()["rows_changed"] == 3
    after = boss.get("/api/overview").json()
    assert after["risk_total"] < before["risk_total"] and after["levels"]["HIGH"] == 0
    assert {p["place"] for p in after["risk_by_place"]} == {"customers"}


@pytest.mark.parametrize("role", ["support", "analyst"])
def test_only_officer_gets_overview_fixes_and_reset(role):
    c = client(role)
    assert c.get("/api/overview").status_code == 403
    assert c.post("/api/remediate", json={"source": "support_notes"}).status_code == 403
    assert c.post("/api/demo/reset").status_code == 403


def test_customer_table_cannot_be_remediated():
    assert client("officer").post("/api/remediate", json={"source": "customers"}).status_code == 422


# Demo mode
def test_demo_login_and_reset_restore_data_and_keep_session():
    c = client()
    assert c.post("/api/demo-login", json={"username": "officer"}).json()["role"] == "PRIVACY_OFFICER"
    c.delete("/api/customers/1/personal-data")
    assert c.post("/api/demo/reset").status_code == 200
    assert c.get("/api/customers?purpose=compliance").json()["customers"][0]["name"] == "Asha Demo"


def test_old_demo_data_resets_at_login():
    run_sql("UPDATE customers SET name = 'Changed'")
    run_sql("UPDATE audit_log SET ts = '2020-01-01T00:00:00+00:00'")
    c = client()
    c.post("/api/demo-login", json={"username": "officer"})
    assert c.get("/api/customers?purpose=compliance").json()["customers"][0]["name"] == "Asha Demo"


def test_demo_login_can_be_turned_off(monkeypatch):
    monkeypatch.setattr("app.main.DEMO", False)
    assert client().post("/api/demo-login", json={"username": "officer"}).status_code == 404
