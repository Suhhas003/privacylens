"""Customer rights: erasure, data summaries and the request queue.

Functions here expect to run inside transaction().
"""
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException

from . import audit, security
from .masking import apply_policy

REQUEST_DAYS = 30  # internal target for answering a customer request


def active_customer(conn, customer_id: int) -> None:
    row = conn.execute("SELECT erased_at FROM customers WHERE id = ?", (customer_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Customer not found")
    if row["erased_at"]:
        raise HTTPException(409, "This customer's data was already erased")


def personal_record(row) -> dict:
    return {"name": row["name"], "email": row["email"], "phone": row["phone"], "city": row["city"],
            "aadhaar": security.decrypt(row["aadhaar_enc"]), "pan": security.decrypt(row["pan_enc"])}


def erase_customer(conn, actor: str, customer_id: int) -> int:
    """Erase the main record and every copy. Returns the number of copies deleted."""
    active_customer(conn, customer_id)
    conn.execute("UPDATE customers SET name=NULL, email=NULL, phone=NULL, city=NULL, "
                 "aadhaar_enc=NULL, pan_enc=NULL, erased_at=? WHERE id=?", (audit.now(), customer_id))
    conn.execute("UPDATE consents SET granted=0, updated_at=? WHERE customer_id=?", (audit.now(), customer_id))
    notes = conn.execute("DELETE FROM support_notes WHERE customer_id=?", (customer_id,)).rowcount
    exports = conn.execute("DELETE FROM legacy_export WHERE customer_id=?", (customer_id,)).rowcount
    # Nothing is left to act on, so close this customer's other open requests.
    conn.execute("UPDATE requests SET status='CLOSED', closed_at=? WHERE customer_id=? AND status='OPEN'",
                 (audit.now(), customer_id))
    audit.append(conn, actor, "ERASED", f"customer:{customer_id}", f"notes={notes} exports={exports}")
    return notes + exports


def data_summary(conn, customer_id: int) -> dict:
    """What we hold about one person. Identifiers stay masked because staff handle this file."""
    def count(table: str) -> int:
        return conn.execute(f"SELECT COUNT(*) AS n FROM {table} WHERE customer_id=?",
                            (customer_id,)).fetchone()["n"]

    row = conn.execute("SELECT * FROM customers WHERE id=?", (customer_id,)).fetchone()
    consents = conn.execute("SELECT purpose, granted, updated_at FROM consents "
                            "WHERE customer_id=? ORDER BY purpose", (customer_id,))
    return {"generated_at": audit.now(), "customer_id": customer_id,
            "personal_data": apply_policy("PRIVACY_OFFICER", personal_record(row)),
            "consents": [{**dict(c), "granted": bool(c["granted"])} for c in consents],
            "copies": {"support_notes": count("support_notes"), "legacy_export": count("legacy_export")}}


def list_requests(conn) -> list[dict]:
    rows = conn.execute("SELECT * FROM requests ORDER BY CASE status WHEN 'OPEN' THEN 0 ELSE 1 END, due_at")
    return [{**dict(r), "overdue": r["status"] == "OPEN" and r["due_at"] < audit.now()} for r in rows]


def log_request(conn, actor: str, customer_id: int, kind: str) -> None:
    active_customer(conn, customer_id)
    if conn.execute("SELECT 1 AS n FROM requests WHERE customer_id=? AND type=? AND status='OPEN'",
                    (customer_id, kind)).fetchone():
        raise HTTPException(409, "This customer already has an open request of this type")
    due = audit.iso(datetime.now(timezone.utc) + timedelta(days=REQUEST_DAYS))
    conn.execute("INSERT INTO requests (customer_id, type, status, created_at, due_at) VALUES (?,?,?,?,?)",
                 (customer_id, kind, "OPEN", audit.now(), due))
    audit.append(conn, actor, "REQUEST_LOGGED", f"customer:{customer_id}", kind)


def complete_request(conn, actor: str, request_id: int) -> dict:
    """ACCESS returns a data summary. ERASURE erases the customer."""
    row = conn.execute("SELECT * FROM requests WHERE id=?", (request_id,)).fetchone()
    if not row:
        raise HTTPException(404, "Request not found")
    if row["status"] != "OPEN":
        raise HTTPException(409, "This request is already closed")
    conn.execute("UPDATE requests SET status='COMPLETED', closed_at=? WHERE id=?", (audit.now(), request_id))
    result = {"type": row["type"]}
    if row["type"] == "ERASURE":
        result["copies_deleted"] = erase_customer(conn, actor, row["customer_id"])
    else:
        result["summary"] = data_summary(conn, row["customer_id"])
    audit.append(conn, actor, "REQUEST_COMPLETED", f"request:{request_id}", row["type"])
    return result
