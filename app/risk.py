"""Scan tables for personal data and score each finding: impact x likelihood."""
import csv
import io

from .detectors import detect, redact
from .masking import mask

SCANNED_TABLES = ("customers", "support_notes", "legacy_export")
IMPACT = {"AADHAAR": 5, "CARD": 5, "PAN": 4, "PHONE": 3, "EMAIL": 3}
ENCRYPTED_COLUMNS = {("customers", "aadhaar_enc"): "AADHAAR", ("customers", "pan_enc"): "PAN"}


# Fixes the app can apply itself. Customer contact columns are needed, so they have none.
ACTIONS = {"support_notes": "redact", "legacy_export": "delete"}


def _level(score: int) -> str:
    return "HIGH" if score >= 15 else "MEDIUM" if score >= 8 else "LOW"


def _finding(source, column, kind, rows, sample, encrypted=False, free_text=False) -> dict:
    # Likelihood of exposure: encrypted 1, plain column 3, buried in free text 4.
    likelihood = 1 if encrypted else 4 if free_text else 3
    score = IMPACT[kind] * likelihood
    if encrypted:
        fix, control = "Keep encrypted; rotate and protect the key", "A.8.24 Use of cryptography"
    elif free_text:
        fix, control = "Redact the text and block this data at entry", "A.8.12 Data leakage prevention"
    elif IMPACT[kind] >= 4:
        fix, control = "Encrypt the column, or delete the copy", "A.8.24 Use of cryptography"
    else:
        fix, control = "Mask by role and limit retention", "A.8.11 Data masking"
    return {"source": source, "column": column, "type": kind, "rows": rows, "sample": sample,
            "impact": IMPACT[kind], "likelihood": likelihood, "score": score, "level": _level(score),
            "fix": fix, "iso27001": control,
            "action": ACTIONS.get(source)}


def scan_rows(source: str, rows: list[dict]) -> list[dict]:
    found: dict[tuple[str, str], dict] = {}
    for row in rows:
        for column, value in row.items():
            if value is None or (source, column) in ENCRYPTED_COLUMNS:
                continue
            text, seen = str(value), set()
            for kind, match in detect(text):
                entry = found.setdefault((column, kind), {"rows": 0, "sample": mask(kind, match), "free": False})
                entry["free"] |= len(text.strip()) > len(match) + 5
                if kind not in seen:
                    entry["rows"] += 1
                    seen.add(kind)
    return [_finding(source, column, kind, e["rows"], e["sample"], free_text=e["free"])
            for (column, kind), e in found.items()]


def scan_database(conn) -> list[dict]:
    findings = []
    for table in SCANNED_TABLES:  # fixed names, never user input
        findings += scan_rows(table, [dict(r) for r in conn.execute(f"SELECT * FROM {table}")])
    for (table, column), kind in ENCRYPTED_COLUMNS.items():
        count = conn.execute(f"SELECT COUNT({column}) AS n FROM {table}").fetchone()["n"]
        if count:
            findings.append(_finding(table, column, kind, count, "[encrypted]", encrypted=True))
    return sorted(findings, key=lambda f: -f["score"])


def remediate(conn, source: str) -> int:
    """Apply the fix for one source and return the number of rows changed."""
    if ACTIONS[source] == "delete":
        return conn.execute("DELETE FROM legacy_export").rowcount
    changed = 0
    for row in conn.execute("SELECT id, note FROM support_notes").fetchall():
        clean = redact(row["note"])
        if clean != row["note"]:
            conn.execute("UPDATE support_notes SET note = ? WHERE id = ?", (clean, row["id"]))
            changed += 1
    return changed


def scan_csv(text: str) -> list[dict]:
    reader = csv.DictReader(io.StringIO(text))
    rows = [{str(k): " ".join(v) if isinstance(v, list) else v for k, v in row.items()} for row in reader]
    return sorted(scan_rows("uploaded CSV", rows), key=lambda f: -f["score"])
