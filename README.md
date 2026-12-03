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
