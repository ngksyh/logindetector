import logging
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field
from pwdlib import PasswordHash

from .db import create_event, create_user, get_password_hash, init_db
from .detector import WINDOW_SECONDS, detect_repeated_failures, detect_many_ips_for_one_username, detect_many_usernames_from_one_ip

logger = logging.getLogger(__name__)
hasher = PasswordHash.recommended()
DUMMY_HASH = hasher.hash("unused password for timing")


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(lifespan=lifespan)


class RegistrationRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(max_length=128)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/register", status_code=201)
def register(request: RegistrationRequest):
    password_hash = hasher.hash(request.password)

    if not create_user(request.username, password_hash):
        raise HTTPException(status_code=409, detail="Username already exists")

    return {"username": request.username}


@app.post("/login")
def login(credentials: LoginRequest, request: Request):
    stored_hash = get_password_hash(credentials.username)
    password_matches = hasher.verify(credentials.password, stored_hash or DUMMY_HASH)
    login_succeeded = stored_hash is not None and password_matches

    attempted_at = int(time.time())
    source_ip = request.client.host if request.client else None
    create_event(attempted_at, credentials.username, source_ip, login_succeeded)

    if not login_succeeded:
        detectors = [(detect_repeated_failures, credentials.username, "repeated_login_failures"),
                     (detect_many_ips_for_one_username, credentials.username, "failed_logins_many_ips_per_username"),
                    (detect_many_usernames_from_one_ip, source_ip, "failed_logins_many_usernames_per_ip")]
        for detector, subject, warning in detectors:
            if subject is None:
                continue
            # Run the detector and log its result.
            count = detector(subject, attempted_at)
            if count is not None:
                logger.warning(
                    "%s subject=%r count=%d window_seconds=%d",
                    warning,
                    subject,
                    count,
                    WINDOW_SECONDS,
                )
        raise HTTPException(status_code=401, detail="Invalid username or password")
    return {"username": credentials.username}
