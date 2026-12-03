import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from server import db
from server.detector import RecentFailures, WINDOW_SECONDS


class RecentFailuresTest(unittest.TestCase):
    def test_all_rules_match_sqlite(self):
        recent = RecentFailures()
        target = "target"
        shared_ip = "192.0.2.20"
        rules = (
            (recent.count_failed_logins, db.count_failed_logins, target),
            (recent.count_distinct_ips_for_one_username, db.count_distinct_ips_for_one_username, target),
            (recent.count_distinct_usernames_from_one_ip, db.count_distinct_usernames_from_one_ip, shared_ip),
        )
        samples = [
            (820, target, "192.0.2.1", False),
            (1000, target, None, False),
            (1000, target, "192.0.2.99", True),
            *((1000, target, f"192.0.2.{number}", False) for number in range(2, 6)),
            *((1000, f"user{number}", shared_ip, False) for number in range(10)),
            (1000, "user0", shared_ip, False),
            (1000, "success-only", shared_ip, True),
            (1001, "unrelated", "192.0.2.30", False),
        ]
        expected_by_checkpoint = {
            0: (1, 1, 0),
            len(samples) - 2: (6, 5, 10),
            len(samples) - 1: (5, 4, 10),
        }

        with TemporaryDirectory() as directory:
            with patch.object(db, "DB_PATH", Path(directory) / "test.sqlite3"):
                db.init_db()
                for index, (timestamp, username, ip, success) in enumerate(samples):
                    db.create_event(timestamp, username, ip, success)
                    recent.start_attempt(timestamp, username, ip).success = success

                    if index in expected_by_checkpoint:
                        for (cached_rule, sql_rule, subject), expected in zip(
                            rules, expected_by_checkpoint[index], strict=True
                        ):
                            with self.subTest(timestamp=timestamp, rule=sql_rule.__name__):
                                sql_result = sql_rule(subject, timestamp - WINDOW_SECONDS, timestamp)
                                self.assertEqual(sql_result, expected)
                                self.assertEqual(cached_rule(subject), sql_result)

    def test_attempts_can_finish_in_reverse_order(self):
        recent = RecentFailures()
        oldest = recent.start_attempt(999, "adde", None)
        first = recent.start_attempt(1000, "adde", None)
        second = recent.start_attempt(1001, "adde", None)

        second.success = False
        self.assertEqual(recent.count_failed_logins("adde"), 1)
        first.success = False
        self.assertEqual(recent.count_failed_logins("adde"), 2)

        recent.expire(1181)
        oldest.success = False
        self.assertEqual(list(recent.events), [second])
        self.assertEqual(recent.count_failed_logins("adde"), 1)

    def test_arrival_snapshot_keeps_members_after_shared_window_advances(self):
        recent = RecentFailures()
        earlier = recent.start_attempt(820, "adde", None)
        current = recent.start_attempt(1000, "adde", None)
        arrival_window = recent.snapshot()

        following = recent.start_attempt(1181, "adde", None)
        following.success = False
        self.assertEqual(arrival_window.count_failed_logins("adde"), 0)

        earlier.success = False
        current.success = False
        self.assertEqual(arrival_window.count_failed_logins("adde"), 2)
        self.assertEqual(list(recent.events), [following])

    def test_window_matches_sqlite(self):
        recent = RecentFailures()
        username = "adde"
        source_ip = "192.0.2.10"
        samples = [(820, 1), (990, 2), (1000, 3), (1001, 3)]

        with TemporaryDirectory() as directory:
            database_path = Path(directory) / "test.sqlite3"
            with patch.object(db, "DB_PATH", database_path):
                db.init_db()
                for timestamp, expected_count in samples:
                    with self.subTest(timestamp=timestamp):
                        recent.start_attempt(timestamp, username, source_ip).success = False
                        db.create_event(timestamp, username, source_ip, success=False)
                        sqlite_count = db.count_failed_logins(
                            username, timestamp - 180, timestamp
                        )
                        self.assertEqual(sqlite_count, expected_count)
                        self.assertEqual(len(recent.events), expected_count)
                        if timestamp >= 1000:
                            oldest_expected = 820 if timestamp == 1000 else 990
                            self.assertEqual(recent.events[0].timestamp, oldest_expected)
