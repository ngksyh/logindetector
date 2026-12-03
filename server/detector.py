from .db import count_failed_logins, count_distinct_ips_for_one_username, count_distinct_usernames_from_one_ip
from collections import deque
from dataclasses import dataclass

FAILURE_LIMIT = 5
IP_LIMIT = 5
USERNAME_LIMIT = 10
WINDOW_SECONDS = 180




@dataclass
class LoginAttempt:
    timestamp: int
    username: str
    source_ip: str | None
    success: bool | None = None


class RecentFailures:
    def __init__(self):
        self.events: deque[LoginAttempt] = deque()

    def start_attempt(self, timestamp: int, username: str, source_ip: str | None) -> LoginAttempt:
        self.expire(timestamp)
        attempt = LoginAttempt(timestamp, username, source_ip)
        self.events.append(attempt)
        return attempt

    def expire(self, now: int) -> None:
        cutoff = now - WINDOW_SECONDS
        while self.events and self.events[0].timestamp < cutoff:
            self.events.popleft()

    def snapshot(self) -> "RecentFailures":
        """Copy window membership while retaining each attempt's live outcome."""
        window = RecentFailures()
        window.events = self.events.copy()
        return window

    def count_failed_logins(self, username: str) -> int:
        return sum(
            1 for event in self.events if event.success is False and event.username == username
        )

    def count_distinct_ips_for_one_username(self, username: str) -> int:
        ips = set()

        for event in self.events:
            if event.success is False and event.username == username and event.source_ip is not None:
                ips.add(event.source_ip)
        return len(ips)

    def count_distinct_usernames_from_one_ip(self, ip: str) -> int:
        names = set()

        for event in self.events:
            if event.success is False and event.source_ip == ip:
                names.add(event.username)
        return len(names)


def detect_repeated_failures(recent_failures: RecentFailures, username: str) -> int | None:
    """Return the failure count if it reaches the alert threshold."""
    count = recent_failures.count_failed_logins(username)
    return count if count >= FAILURE_LIMIT else None


def detect_many_ips_for_one_username(recent_failures: RecentFailures, username: str) -> int | None:
    """Return the ip count if it reaches the alert threshold."""
    count = recent_failures.count_distinct_ips_for_one_username(username)
    return count if count >= IP_LIMIT else None


def detect_many_usernames_from_one_ip(recent_failures: RecentFailures, ip: str) -> int | None:
    """Return the username count if it reaches the alert threshold."""
    count = recent_failures.count_distinct_usernames_from_one_ip(ip)
    return count if count >= USERNAME_LIMIT else None


"""
def detect_repeated_failures(username: str, attempted_at: int) -> int | None:
    
    window_start = attempted_at - WINDOW_SECONDS
    count = count_failed_logins(username, window_start, attempted_at)
    return count if count >= FAILURE_LIMIT else None


def detect_many_ips_for_one_username(username: str, attempted_at: int) -> int | None:
    
    window_start = attempted_at - WINDOW_SECONDS
    count = count_distinct_ips_for_one_username(username, window_start, attempted_at)
    return count if count >= IP_LIMIT else None


def detect_many_usernames_from_one_ip(ip: str, attempted_at: int) -> int | None:
    
    window_start = attempted_at - WINDOW_SECONDS
    count = count_distinct_usernames_from_one_ip(ip, window_start, attempted_at)
    return count if count >= USERNAME_LIMIT else None
"""



