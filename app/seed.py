"""Rebuild the demo database: python -m app.seed"""
from .db import connect, transaction
from .demo import seed

if __name__ == "__main__":
    conn = connect()
    with transaction(conn):
        seed(conn)
    conn.close()
    print("Demo database ready. Demo logins are in app/demo.py.")
