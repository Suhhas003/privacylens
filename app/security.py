"""Password hashing, sessions and field encryption."""
import hashlib
import hmac
import os
import secrets
import time

from cryptography.fernet import Fernet

from .db import ROOT

SESSION_SECONDS = 30 * 60


def hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1)


def create_user(conn, username: str, role: str, password: str) -> None:
    salt = secrets.token_bytes(16)
    conn.execute("INSERT INTO users VALUES (?,?,?,?)",
                 (username, role, salt, hash_password(password, salt)))


def check_password(user, password: str) -> bool:
    # Hash even when the user is unknown, so response time does not reveal usernames.
    salt = bytes(user["salt"]) if user else b"0" * 16
    digest = hash_password(password, salt)
    return bool(user) and hmac.compare_digest(digest, bytes(user["password_hash"]))


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_session(conn, username: str) -> str:
    token = secrets.token_urlsafe(32)
    conn.execute("DELETE FROM sessions WHERE expires_at < ?", (time.time(),))
    conn.execute("INSERT INTO sessions VALUES (?,?,?)",
                 (_token_hash(token), username, time.time() + SESSION_SECONDS))
    return token


def session_user(conn, token: str | None):
    if not token:
        return None
    return conn.execute(
        "SELECT u.username, u.role FROM sessions s JOIN users u USING (username) "
        "WHERE s.token_hash = ? AND s.expires_at > ?", (_token_hash(token), time.time())).fetchone()


def end_session(conn, token: str) -> None:
    conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))


def _cipher() -> Fernet:
    """Key comes from the environment, or a git-ignored local file for demos."""
    key = os.environ.get("PRIVACYLENS_KEY")
    if not key:
        if os.environ.get("VERCEL"):
            raise RuntimeError("Set PRIVACYLENS_KEY to a Fernet key")
        path = ROOT / "demo.key"
        if not path.exists():
            path.write_bytes(Fernet.generate_key())
        key = path.read_bytes()
    return Fernet(key)


def encrypt(value: str) -> str:
    return _cipher().encrypt(value.encode()).decode()


def decrypt(value: str | None) -> str | None:
    return _cipher().decrypt(value.encode()).decode() if value else None
