"""Replay synthetic login events and compare SQLite with the deque."""

import argparse
import csv
import json
import sqlite3
from contextlib import closing
from itertools import groupby
from pathlib import Path
from random import Random
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter_ns
from unittest.mock import patch

from server import db
from server.detector import RecentFailures, WINDOW_SECONDS

EVENT_COUNT = 100_000
SEED = 42
EVENTS_PER_SECOND = 4
START_TIME = 1_800_000_000


def generate_events(event_count=EVENT_COUNT, seed=SEED):
    random = Random(seed)
    for index in range(event_count):
        timestamp = START_TIME + index // EVENTS_PER_SECOND
        username = f"user-{random.randrange(500):03}"
        ip = f"192.0.2.{random.randrange(1, 65)}"
        success = random.random() < 0.8

        # Include busy subjects so the rules see meaningful counts.
        if index % 10 == 0:
            username, success = "busy-account", False
        elif index % 10 == 1:
            ip, success = "198.51.100.1", False
        if index % 37 == 0:
            ip = None
        yield timestamp, username, ip, success


def compare(events, sample_every=97):
    """Time matching counts at the end of sampled event seconds."""
    sqlite_times = []
    deque_times = []
    update_total_ns = 0
    checks = 0
    recent = RecentFailures()

    with TemporaryDirectory() as directory:
        with patch.object(db, "DB_PATH", Path(directory) / "benchmark.sqlite3"):
            db.init_db()
            with closing(sqlite3.connect(db.DB_PATH)) as connection, connection:
                connection.executemany(
                    "INSERT INTO login_events (timestamp, username, source_ip, success) "
                    "VALUES (?, ?, ?, ?)",
                    events,
                )

            for timestamp, rows in groupby(events, key=lambda event: event[0]):
                for _, username, ip, success in rows:
                    started = perf_counter_ns()
                    recent.start_attempt(timestamp, username, ip).success = success
                    update_total_ns += perf_counter_ns() - started

                elapsed = timestamp - START_TIME
                if elapsed % sample_every != 0:
                    continue
                # Use the same subjects and bounds for both implementations.
                username, ip = "busy-account", "198.51.100.1"
                start_time = timestamp - WINDOW_SECONDS
                started = perf_counter_ns()
                sql_counts = (
                    db.count_failed_logins(username, start_time, timestamp),
                    db.count_distinct_ips_for_one_username(username, start_time, timestamp),
                    db.count_distinct_usernames_from_one_ip(ip, start_time, timestamp),
                )
                sqlite_times.append(perf_counter_ns() - started)

                started = perf_counter_ns()
                window = recent.snapshot()
                cached_counts = (
                    window.count_failed_logins(username),
                    window.count_distinct_ips_for_one_username(username),
                    window.count_distinct_usernames_from_one_ip(ip),
                )
                deque_times.append(perf_counter_ns() - started)
                if cached_counts != sql_counts:
                    raise AssertionError(
                        f"At {timestamp}, SQLite returned {sql_counts}, deque returned {cached_counts}"
                    )
                checks += 1

    return {
        "events": len(events),
        "sampled_windows": checks,
        "window_seconds": WINDOW_SECONDS,
        "sqlite": timing_summary(sqlite_times),
        "deque_with_snapshot": timing_summary(deque_times),
        "mean_deque_update_us_per_event": update_total_ns / len(events) / 1000,
    }


def timing_summary(samples):
    ordered = sorted(samples)
    p95_index = (95 * len(ordered) + 99) // 100 - 1
    return {"median_us": median(samples) / 1000, "p95_us": ordered[p95_index] / 1000}


def plot_results(results, path):
    from matplotlib.figure import Figure

    figure = Figure(figsize=(7.2, 4), layout="constrained")
    axes = figure.subplots()
    labels = ["Median", "95th percentile"]
    for offset, key, label, color in (
        (-0.18, "sqlite", "SQLite", "#35618a"),
        (0.18, "deque_with_snapshot", "Deque + snapshot", "#228068"),
    ):
        values = [results[key]["median_us"], results[key]["p95_us"]]
        bars = axes.bar([offset, 1 + offset], values, 0.32, label=label, color=color)
        axes.bar_label(bars, fmt="%.1f", padding=3)
    axes.set_xticks([0, 1], labels)
    axes.set_ylabel("Microseconds per set of three counts")
    axes.set_title(f"Login detection timing · {results['events']:,} synthetic events")
    axes.margins(y=0.2)
    axes.legend()
    figure.savefig(path, dpi=160)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=int, default=EVENT_COUNT)
    parser.add_argument("--output", type=Path, default=Path("benchmark-results"))
    args = parser.parse_args()
    if args.events < 1:
        parser.error("--events must be positive")

    events = list(generate_events(args.events))
    results = compare(events)
    results["seed"] = SEED
    results["events_per_second"] = EVENTS_PER_SECOND
    args.output.mkdir(parents=True, exist_ok=True)
    with (args.output / "login-events.csv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(("timestamp", "username", "source_ip", "success"))
        writer.writerows((timestamp, user, ip, int(success)) for timestamp, user, ip, success in events)
    (args.output / "timings.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    plot_results(results, args.output / "timings.png")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
