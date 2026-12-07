import base64
import hashlib
import hmac
import os
import time
from datetime import datetime, timedelta, timezone

import jwt
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

load_dotenv()

JWT_SECRET = os.getenv("AUTH_JWT_SECRET", "")
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "")
ADMIN_PASSWORD_HASH = os.getenv("ADMIN_PASSWORD_HASH", "")
TOKEN_MINUTES = int(os.getenv("AUTH_TOKEN_MINUTES", "30"))

app = FastAPI(
    title="Fabi Identity Service",
    docs_url=None,
    redoc_url=None
)

origins = [
    "http://localhost:5173",
    "https://fabi-drenagem-linfatica-333p-two.vercel.app",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=256)


def verify_password(password: str, encoded_hash: str) -> bool:
    try:
        algorithm, rounds, salt_text, expected_text = encoded_hash.split("$", 3)

        if algorithm != "pbkdf2_sha256":
            return False

        salt = base64.urlsafe_b64decode(salt_text.encode())
        expected = base64.urlsafe_b64decode(expected_text.encode())

        actual = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode(),
            salt,
            int(rounds)
        )

        return hmac.compare_digest(actual, expected)

    except (ValueError, TypeError):
        return False


@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "identity"
    }


@app.post("/auth/login")
def login(credentials: LoginRequest):

    if (
        len(JWT_SECRET) < 32
        or not ADMIN_USERNAME
        or not ADMIN_PASSWORD_HASH
    ):
        raise HTTPException(
            status_code=503,
            detail="Serviço de autenticação não configurado."
        )

    valid_user = hmac.compare_digest(
        credentials.username,
        ADMIN_USERNAME
    )

    valid_password = verify_password(
        credentials.password,
        ADMIN_PASSWORD_HASH
    )

    # DIAGNÓSTICO TEMPORÁRIO
    if not (valid_user and valid_password):
        time.sleep(0.25)

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "username_match": valid_user,
                "password_match": valid_password,
                "configured_username": repr(ADMIN_USERNAME),
                "hash_fingerprint": hashlib.sha256(
                    ADMIN_PASSWORD_HASH.encode()
                ).hexdigest()[:12],
                "hash_length": len(ADMIN_PASSWORD_HASH)
            }
        )

    now = datetime.now(timezone.utc)

    token = jwt.encode(
        {
            "sub": ADMIN_USERNAME,
            "role": "admin",
            "iat": now,
            "exp": now + timedelta(minutes=TOKEN_MINUTES)
        },
        JWT_SECRET,
        algorithm="HS256"
    )

    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": TOKEN_MINUTES * 60
    }
