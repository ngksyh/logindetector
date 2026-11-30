from .db import count_failed_logins, count_distinct_ips_for_one_username, count_distinct_usernames_from_one_ip

FAILURE_LIMIT = 5
IP_LIMIT = 5
USERNAME_LIMIT = 5
WINDOW_SECONDS = 180


def detect_repeated_failures(username: str, attempted_at: int) -> int | None:
    """Return the failure count if it reaches the alert threshold."""
    window_start = attempted_at - WINDOW_SECONDS
    count = count_failed_logins(username, window_start, attempted_at)
    return count if count >= FAILURE_LIMIT else None


def detect_many_ips_for_one_username(username: str, attempted_at: int) -> int | None:
    """Return the ip count if it reaches the alert threshold."""
    window_start = attempted_at - WINDOW_SECONDS
    count = count_distinct_ips_for_one_username(username, window_start, attempted_at)
    return count if count >= IP_LIMIT else None


def detect_many_usernames_from_one_ip(ip: str, attempted_at: int) -> int | None:
    """Return the username count if it reaches the alert threshold."""
    window_start = attempted_at - WINDOW_SECONDS
    count = count_distinct_usernames_from_one_ip(ip, window_start, attempted_at)
    return count if count >= USERNAME_LIMIT else None
