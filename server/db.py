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

def load_recent_failures(start_time: int, end_time: int) -> list[tuple[int, str, str | None]]:
    with closing(sqlite3.connect(DB_PATH)) as connection:
        cursor = connection.execute(
            """
            SELECT timestamp, username, source_ip
            FROM login_events
            WHERE success = 0
              AND timestamp BETWEEN ? AND ?
            ORDER BY timestamp, id
            """,
            (start_time, end_time),
        )
        return cursor.fetchall()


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


def count_failed_logins(username: str, start_time: int, end_time: int) -> int:
    with closing(sqlite3.connect(DB_PATH)) as connection:
        row = connection.execute(
            """
            SELECT COUNT(*)
            FROM login_events
            WHERE username = ?
              AND success = 0
              AND timestamp BETWEEN ? AND ?
            """,
            (username, start_time, end_time),
        ).fetchone()
        return row[0]


def count_distinct_ips_for_one_username(username: str, start_time: int, end_time: int) -> int:
    with closing(sqlite3.connect(DB_PATH)) as connection:
        row = connection.execute(
            """
            SELECT COUNT(DISTINCT source_ip)
            FROM login_events
            WHERE username = ?
              AND success = 0
              AND timestamp BETWEEN ? AND ?
            """,
            (username, start_time, end_time),
        ).fetchone()
        return row[0]


def count_distinct_usernames_from_one_ip(ip: str, start_time: int, end_time: int) -> int:
    with closing(sqlite3.connect(DB_PATH)) as connection:
        row = connection.execute(
            """
            SELECT COUNT(DISTINCT username)
            FROM login_events
            WHERE source_ip = ?
              AND success = 0
              AND timestamp BETWEEN ? AND ?
            """,
            (ip, start_time, end_time),
        ).fetchone()
        return row[0]
