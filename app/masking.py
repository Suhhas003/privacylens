"""Role policy: which purposes a role may use, and how each field is shown."""


def _tail(value: str, keep: int) -> str:
    # Always four stars, so the mask does not reveal the original length.
    return "****" + value[-keep:] if len(value) > keep else "****"


def mask(kind: str, value: str) -> str:
    if kind == "EMAIL" and "@" in value:
        user, domain = value.split("@", 1)
        return f"{user[0] if len(user) > 1 else ''}****@{domain}"
    return _tail(value, 2 if kind == "PAN" else 4)


FULL, PARTIAL, HIDDEN = "full", "partial", "hidden"
FIELD_KIND = {"name": "NAME", "email": "EMAIL", "phone": "PHONE", "city": "CITY",
              "aadhaar": "AADHAAR", "pan": "PAN"}
PURPOSES = ("service", "analytics")  # purposes a customer can consent to

# No role sees a full Aadhaar or PAN: data minimisation by default.
POLICY = {
    "SUPPORT": {"purpose": "service", "needs_consent": True, "fields": {
        "name": FULL, "email": PARTIAL, "phone": PARTIAL, "city": FULL,
        "aadhaar": PARTIAL, "pan": HIDDEN}},
    "ANALYST": {"purpose": "analytics", "needs_consent": True, "fields": {
        "name": HIDDEN, "email": HIDDEN, "phone": HIDDEN, "city": FULL,
        "aadhaar": HIDDEN, "pan": HIDDEN}},
    "PRIVACY_OFFICER": {"purpose": "compliance", "needs_consent": False, "fields": {
        "name": FULL, "email": PARTIAL, "phone": PARTIAL, "city": FULL,
        "aadhaar": PARTIAL, "pan": PARTIAL}},
}


def apply_policy(role: str, record: dict) -> dict:
    """Unknown fields are hidden, so a new column cannot leak by accident."""
    rules, out = POLICY[role]["fields"], {}
    for field, value in record.items():
        rule = rules.get(field, HIDDEN)
        if value is None:
            out[field] = None
        elif rule == FULL:
            out[field] = value
        elif rule == PARTIAL:
            out[field] = mask(FIELD_KIND[field], value)
        else:
            out[field] = "[hidden]"
    return out
