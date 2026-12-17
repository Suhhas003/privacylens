"""Demo data. All people are invented.

The Aadhaar values are UIDAI's published test numbers and the card is a
standard payment test number.
"""
from datetime import datetime, timedelta, timezone

from . import audit
from .db import AUTH_TABLES, create_tables, drop_tables
from .security import create_user, encrypt

DEMO_PASSWORD = "demo-only-password"  # local demo accounts only
DEMO_USERS = {"officer": "PRIVACY_OFFICER", "support": "SUPPORT", "analyst": "ANALYST"}

# name, email, phone, city, aadhaar, pan, service consent, analytics consent
CUSTOMERS = [
    ("Asha Demo", "asha@example.com", "9000000001", "Mumbai", "999941057058", "AAAPA0001A", 1, 1),
    ("Bharat Demo", "bharat@example.com", "9000000002", "Pune", "999971658847", "AAAPB0002B", 1, 0),
    ("Chitra Demo", "chitra@example.com", "9000000003", "Delhi", "999933119405", "AAAPC0003C", 1, 1),
    ("Dev Demo", "dev@example.com", "9000000004", "Mumbai", "999955183433", "AAAPD0004D", 0, 1),
    ("Esha Demo", "esha@example.com", "9000000005", "Chennai", "999990501894", "AAAPE0005E", 1, 0),
    ("Farhan Demo", "farhan@example.com", "9000000006", "Hyderabad", None, "AAAPF0006F", 1, 1),
    ("Gauri Demo", "gauri@example.com", "9000000007", "Nagpur", None, "AAAPG0007G", 1, 0),
    ("Harish Demo", "harish@example.com", "9000000008", "Bengaluru", None, "AAAPH0008H", 0, 0),
    ("Isha Demo", "isha@example.com", "9000000009", "Pune", None, "AAAPI0009J", 1, 1),
    ("Jatin Demo", "jatin@example.com", "9000000010", "Kolkata", None, "AAAPJ0010K", 1, 0),
]
NOTES = [
    (1, "Customer read out Aadhaar 9999 4105 7058 on the call, KYC pending."),
    (2, "Asked for a callback on 9000000002 after 6 pm."),
    (3, "Address change request completed."),
    (6, "Paid by card 4111 1111 1111 1111, refund requested."),
    (9, "Wants statements sent to isha@example.com from now on."),
]
EXPORTS = [
    (1, "asha@example.com", "AAAPA0001A"),
    (4, "dev@example.com", "AAAPD0004D"),
    (7, "gauri@example.com", "AAAPG0007G"),
]
# customer, type, days until due, status
REQUESTS = [(2, "ACCESS", -2, "OPEN"), (7, "ERASURE", 6, "OPEN"), (3, "ACCESS", 12, "COMPLETED")]


def reset(conn) -> None:
    """Rebuild demo data. Call inside transaction(). Logins and sessions survive."""
    drop_tables(conn, keep=AUTH_TABLES)
    create_tables(conn)
    for i, (name, email, phone, city, aadhaar, pan, service, analytics) in enumerate(CUSTOMERS, 1):
        conn.execute("INSERT INTO customers VALUES (?,?,?,?,?,?,?,NULL)",
                     (i, name, email, phone, city, encrypt(aadhaar) if aadhaar else None, encrypt(pan)))
        for purpose, granted in (("service", service), ("analytics", analytics)):
            conn.execute("INSERT INTO consents VALUES (?,?,?,?)", (i, purpose, granted, audit.now()))
    for note in NOTES:
        conn.execute("INSERT INTO support_notes (customer_id, note) VALUES (?,?)", note)
    for export in EXPORTS:
        conn.execute("INSERT INTO legacy_export (customer_id, contact, gov_id) VALUES (?,?,?)", export)
    today = datetime.now(timezone.utc)
    for customer, kind, days, status in REQUESTS:
        due = today + timedelta(days=days)
        conn.execute("INSERT INTO requests (customer_id, type, status, created_at, due_at, closed_at) "
                     "VALUES (?,?,?,?,?,?)",
                     (customer, kind, status, audit.iso(due - timedelta(days=30)), audit.iso(due),
                      audit.now() if status != "OPEN" else None))
    audit.append(conn, "system", "SEED", "database", "Demo data created")


def seed(conn) -> None:
    """Rebuild everything, including logins. Call inside transaction()."""
    drop_tables(conn)
    create_tables(conn)
    for username, role in DEMO_USERS.items():
        create_user(conn, username, role, DEMO_PASSWORD)
    reset(conn)
