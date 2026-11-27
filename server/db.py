import sqlite3
from contextlib import closing
from pathlib import Path

DB_PATH = Path(__file__).with_name("accounts.sqlite3")


def init_db():
    with closing(sqlite3.connect(DB_PATH)) as connection, connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL
            )
        """)


def create_user(username: str, password_hash: str) -> bool:
    with closing(sqlite3.connect(DB_PATH)) as connection, connection:
        result = connection.execute(
            """
            INSERT INTO users (username, password_hash)
            VALUES (?, ?)
            ON CONFLICT(username) DO NOTHING
            """,
            (username, password_hash),
        )
        return result.rowcount == 1


def get_password_hash(username: str) -> str | None:
    with closing(sqlite3.connect(DB_PATH)) as connection:
        row = connection.execute(
            "SELECT password_hash FROM users WHERE username = ?", (username,)
        ).fetchone()
        return row[0] if row is not None else None
