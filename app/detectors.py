"""Find personal data in text. Checksums cut false positives from plain regex."""
import re

_D = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],
      [4,0,1,2,3,9,5,6,7,8],[5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],
      [8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]]
_P = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],
      [9,4,5,3,1,2,6,8,7,0],[4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]]


def _digits(text: str) -> str:
    return re.sub(r"\D", "", text)


def verhoeff_ok(text: str) -> bool:
    """Aadhaar numbers end in a Verhoeff check digit."""
    check = 0
    for i, digit in enumerate(reversed(_digits(text))):
        check = _D[check][_P[i % 8][int(digit)]]
    return check == 0


def luhn_ok(text: str) -> bool:
    """Payment card numbers end in a Luhn check digit."""
    total = 0
    for i, digit in enumerate(reversed(_digits(text))):
        n = int(digit)
        if i % 2:
            n = n * 2 - 9 if n > 4 else n * 2
        total += n
    return total % 10 == 0


# type: (pattern, extra validator)
PATTERNS = {
    "AADHAAR": (re.compile(r"(?<![\d+])[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}(?![ -]?\d)"), verhoeff_ok),
    "CARD": (re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)"), luhn_ok),
    # The fourth letter of a PAN is the holder type, for example P for a person.
    "PAN": (re.compile(r"\b[A-Z]{3}[ABCFGHJLPT][A-Z]\d{4}[A-Z]\b", re.I), None),
    "EMAIL": (re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"), None),
    "PHONE": (re.compile(r"(?<!\d)(?:\+91[ -]?|0)?[6-9]\d{4}[ -]?\d{5}(?!\d)"), None),
}


def detect(text: str) -> list[tuple[str, str]]:
    """Return (type, matched value) pairs found in text."""
    return [(kind, m.group()) for kind, (pattern, valid) in PATTERNS.items()
            for m in pattern.finditer(text) if valid is None or valid(m.group())]


def redact(text: str) -> str:
    """Replace each detected value with a label."""
    for kind, value in detect(text):
        text = text.replace(value, f"[{kind} removed]")
    return text
