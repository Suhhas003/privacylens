"""Append-only audit log. Each entry's hash covers the previous entry's hash."""
import hashlib
import json
from datetime import datetime, timezone

GENESIS = "0" * 64


def iso(moment: datetime) -> str:
    return moment.isoformat(timespec="seconds")


def now() -> str:
    return iso(datetime.now(timezone.utc))


def _hash(prev: str, ts: str, actor: str, action: str, target: str, detail: str) -> str:
    return hashlib.sha256(json.dumps([prev, ts, actor, action, target, detail]).encode()).hexdigest()


def append(conn, actor: str, action: str, target: str = "", detail: str = "") -> None:
    """Call inside transaction(), so an action and its log entry commit together."""
    last = conn.execute("SELECT hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
    prev, ts = last["hash"] if last else GENESIS, now()
    conn.execute(
        "INSERT INTO audit_log (ts, actor, action, target, detail, prev_hash, hash) VALUES (?,?,?,?,?,?,?)",
        (ts, actor, action, target, detail, prev, _hash(prev, ts, actor, action, target, detail)))


def verify(conn) -> dict:
    prev, count = GENESIS, 0
    for row in conn.execute("SELECT * FROM audit_log ORDER BY id"):
        expected = _hash(prev, row["ts"], row["actor"], row["action"], row["target"], row["detail"])
        if row["prev_hash"] != prev or row["hash"] != expected:
            return {"valid": False, "entries_checked": count, "first_bad_id": row["id"]}
        prev, count = row["hash"], count + 1
    return {"valid": True, "entries_checked": count, "first_bad_id": None}
