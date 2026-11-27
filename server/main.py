from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from pwdlib import PasswordHash

from .db import create_user, get_password_hash, init_db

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
def login(request: LoginRequest):
    stored_hash = get_password_hash(request.username)
    valid = hasher.verify(request.password, stored_hash or DUMMY_HASH)
    if stored_hash is None or not valid:
        raise HTTPException(status_code=401, detail="Invalid username or password")
    return {"username": request.username}
