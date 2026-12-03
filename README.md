# Login Abuse Detector

A small Python project that records login attempts and warns when it sees repeated failures. A terminal client sends HTTP requests to a local FastAPI server. The server stores password hashes and login outcomes in SQLite.

## Run locally

From the project folder in PowerShell, with Python 3.12 installed:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install fastapi uvicorn "pwdlib[argon2]"
.\.venv\Scripts\python.exe -m uvicorn server.main:app --host 127.0.0.1 --port 8000
```

Open another terminal in the same folder:

```powershell
.\.venv\Scripts\python.exe -m client register
.\.venv\Scripts\python.exe -m client login
```

Use a test username and a throwaway password of at least eight characters. To see a warning, enter a wrong password five times for the same username within three minutes. Check the **server terminal**:

```text
repeated_login_failures subject='demo' count=5 window_seconds=180
```

## Detection rules

The detector checks completed failures within a 180-second window:

- Five failed attempts for one username.
- Failed attempts for one username from five distinct known IPs.
- Failed attempts from one IP across ten distinct usernames.

Warnings appear in the server log. Further failures can produce additional warnings while a count stays above its threshold. Warnings do not block a valid login.

## How it works

SQLite keeps the login history. The server loads recent failures into an in-memory deque when it starts. Each login reserves a slot and saves the group of attempts in its time window. Password verification runs outside the shared lock. On failure, the detector checks that saved window using the outcomes known at evaluation time. An attempt that is still pending does not count as a failure.

The cache is shared by requests in one server process. Local requests normally have the same source IP, so the tests use sample addresses to check the rule that needs multiple IPs.

## Run tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The tests compare the deque with SQLite and check expiration, reverse completion order, and saved arrival windows. They use temporary test data.

## Cache

Cache is a common design to avoid costly computation by implementing a teporary data memory to fast read recently useful data. Here we use a cache design and test if it can help reduce costs from repeatedly loading and saving into a database over a short period. In particular, we used a deque (two sided queue) design with snapshot window to ensure the detectors are tested against correct window.

In this project, the cache speeds up the detector's reads. SQLite still saves each login outcome.

### Test setup

- **Dataset:** 100,000 synthetic login events generated with seed 42 at four events per simulated second. The data includes successful logins, repeated failures, and missing source IPs.
- **Comparison:** Replay the same events through SQLite and the deque. At the end of each sampled second, compare the three counts within the same inclusive 180-second window. The benchmark checked 258 windows, and all three counts matched at every window.
- **Regression tests:** The [large-dataset test](tests/test_large_detection_dataset.py) repeats the count comparison. The [cache tests](tests/test_recent_failures.py) check the exact expiration boundary, requests completing in reverse order, and snapshots retaining their entries after the shared window advances. All five tests passed.
- **Timing:** Measure the three SQLite queries as one operation and the deque snapshot plus its three counts as the other. SQLite uses the current schema, which has no indexes for these queries. The measurements exclude HTTP, password verification, and database writes.

### Recorded results

- **SQLite:** 19.33 ms median and 21.44 ms at the 95th percentile.
- **Deque plus snapshot:** 0.0914 ms median and 0.1063 ms at the 95th percentile.
- **Deque update:** 0.331 microseconds on average per event, measured separately from the snapshot and counts.

On this run, the deque took about 1/210 of the median time for the three counts.

![SQLite and deque detection timings for 100,000 synthetic events](benchmarks/timings.png)

### Reproduce the benchmark

```powershell
.\.venv\Scripts\python.exe -m pip install matplotlib
.\.venv\Scripts\python.exe -m benchmarks.detection
```

The benchmark writes `login-events.csv`, `timings.json`, and `timings.png` to `benchmark-results/`. Use `--events` to change the dataset size.
