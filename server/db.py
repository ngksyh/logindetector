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
        connection.execute("""
                    CREATE TABLE IF NOT EXISTS login_events (
                        id INTEGER PRIMARY KEY,
                        timestamp INTEGER NOT NULL,
                        username TEXT NOT NULL,
                        source_ip TEXT,
                        success INTEGER NOT NULL CHECK (success IN (0, 1))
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


def create_event(timestamp: int, username: str, source_ip: str | None, success: bool) -> bool:
    with closing(sqlite3.connect(DB_PATH)) as connection, connection:
        result = connection.execute(
            """
            INSERT INTO login_events (timestamp, username, source_ip, success)
            VALUES (?, ?, ?, ?)
            """,
            (timestamp, username, source_ip, success),
        )
        return result.rowcount == 1
