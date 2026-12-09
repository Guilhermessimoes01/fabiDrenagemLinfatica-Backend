import hashlib
import json
import logging
import os
import secrets
from contextlib import contextmanager
from datetime import date, datetime, time, timezone
from typing import Any, Literal

import jwt
import psycopg
from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, Header, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

load_dotenv()

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("records_service")

JWT_SECRET = os.getenv("AUTH_JWT_SECRET", "")
ENCRYPTION_KEY = os.getenv("RECORDS_ENCRYPTION_KEY", "")
DATABASE_URL = os.getenv("DATABASE_URL", "")

try:
    cipher = Fernet(ENCRYPTION_KEY.encode()) if ENCRYPTION_KEY else None
except (ValueError, TypeError):
    cipher = None

app = FastAPI(
    title="Fabi Records Service",
    docs_url=None,
    redoc_url=None,
)

origins = [
    origin.strip()
    for origin in os.getenv(
        "ALLOWED_ORIGINS",
        "http://localhost:5173",
    ).split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH"],
    allow_headers=["Authorization", "Content-Type"],
)


class RecordSubmission(BaseModel):
    model_config = ConfigDict(extra="allow")


class AppointmentSubmission(BaseModel):
    client_name: str = Field(min_length=2, max_length=160)
    phone: str = Field(min_length=8, max_length=30)
    appointment_date: date
    appointment_time: time
    notes: str = Field(default="", max_length=1000)


class AppointmentStatusUpdate(BaseModel):
    status: Literal["pending_confirmation", "confirmed"]


HEALTH_QUESTION_KEYS = (
    "medical_followup",
    "medications",
    "chronic_condition",
    "thrombosis",
    "heart_condition",
    "kidney_condition",
    "circulatory_condition",
    "cancer",
    "acute_infection",
    "recent_surgery",
    "pregnancy",
    "allergies",
    "sudden_symptoms",
)

HABIT_QUESTION_KEYS = (
    "regular_bowel",
    "physical_activity",
    "smoking",
    "alcohol",
    "regular_cycle",
    "contraceptive",
    "implants",
)

OBJECTIVE_CHOICES = (
    "Inchaço",
    "Bem-estar/relaxamento",
    "Pós-operatório",
    "Outro",
)


@contextmanager
def connection():
    if not DATABASE_URL:
        logger.error("DATABASE_URL não está configurada.")
        raise HTTPException(
            status_code=503,
            detail="Banco de dados não configurado.",
        )

    try:
        conn = psycopg.connect(
            DATABASE_URL,
            row_factory=dict_row,
            connect_timeout=10,
            sslmode="require",
        )
    except psycopg.Error as exc:
        error_message = str(exc).replace(
            DATABASE_URL,
            "[DATABASE_URL REDACTED]",
        )

        logger.error(
            "Falha ao conectar ao PostgreSQL. "
            "Tipo: %s | SQLSTATE: %s | Erro: %s",
            type(exc).__name__,
            getattr(exc, "sqlstate", None),
            error_message,
        )

        raise HTTPException(
            status_code=503,
            detail="Não foi possível conectar ao banco de dados.",
        ) from exc

    try:
        with conn.transaction():
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS records (
                    id TEXT PRIMARY KEY,
                    access_hash TEXT NOT NULL UNIQUE,
                    encrypted_data BYTEA NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_records_created_at
                ON records (created_at DESC)
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS appointments (
                    id TEXT PRIMARY KEY,
                    appointment_date TEXT NOT NULL,
                    appointment_time TEXT NOT NULL,
                    encrypted_data BYTEA NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending_confirmation',
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS idx_appointments_active_slot
                ON appointments (appointment_date, appointment_time)
                WHERE status <> 'cancelled'
                """
            )

            yield conn
    finally:
        conn.close()


def require_admin(
    authorization: str | None = Header(default=None),
) -> str:
    if not JWT_SECRET or len(JWT_SECRET) < 32:
        raise HTTPException(
            status_code=503,
            detail="Serviço de autenticação não configurado.",
        )

    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Autenticação administrativa necessária.",
        )

    try:
        claims = jwt.decode(
            authorization[7:],
            JWT_SECRET,
            algorithms=["HS256"],
        )

        if claims.get("role") != "admin" or not claims.get("sub"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Acesso administrativo necessário.",
            )

        return claims["sub"]

    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Sessão inválida ou expirada.",
        ) from exc


def encrypt_data(data: dict[str, Any]) -> bytes:
    if cipher is None:
        raise HTTPException(
            status_code=503,
            detail="Criptografia do serviço de fichas não configurada.",
        )

    return cipher.encrypt(
        json.dumps(data, ensure_ascii=False).encode("utf-8")
    )


def decrypt_data(encrypted: bytes) -> dict[str, Any]:
    if cipher is None:
        raise HTTPException(
            status_code=503,
            detail="Criptografia do serviço de fichas não configurada.",
        )

    try:
        return json.loads(
            cipher.decrypt(encrypted).decode("utf-8")
        )
    except (InvalidToken, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=500,
            detail="Não foi possível ler a ficha armazenada.",
        ) from exc


def record_from_row(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": row["id"],
        "created_at": row["created_at"],
        "data": decrypt_data(row["encrypted_data"]),
    }


@app.get("/health")
def health():
    with connection() as conn:
        conn.execute("SELECT 1")

    return {
        "status": "ok",
        "service": "records",
        "database": "connected",
    }


@app.post("/records", status_code=201)
def create_record(submission: RecordSubmission):
    data = submission.model_dump()

    required_fields = (
        "full_name",
        "form_date",
        "birth_date",
        "age",
        "phone",
        "profession",
        "emergency_contact",
        "concerns",
        "water",
        "previous_dlm",
    )
    missing_fields = [
        field for field in required_fields
        if not str(data.get(field, "")).strip()
    ]
    if not isinstance(data.get("objective"), list) or not data["objective"]:
        missing_fields.append("objective")
    elif any(choice not in OBJECTIVE_CHOICES for choice in data["objective"]):
        missing_fields.append("objective")
    if data.get("objective") and "Outro" in data["objective"] and not str(data.get("objective_details", "")).strip():
        missing_fields.append("objective_details")
    if data.get("previous_dlm") == "Sim" and not str(data.get("previous_sessions", "")).strip():
        missing_fields.append("previous_sessions")

    for section, keys in (
        ("health", HEALTH_QUESTION_KEYS),
        ("habits", HABIT_QUESTION_KEYS),
    ):
        answers = data.get(section)
        if not isinstance(answers, dict):
            missing_fields.extend(f"{section}.{key}" for key in keys)
            continue
        missing_fields.extend(
            f"{section}.{key}" for key in keys
            if answers.get(key) not in ("Sim", "Não")
        )

    if data.get("previous_dlm") not in ("Sim", "Não"):
        missing_fields.append("previous_dlm")

    if missing_fields:
        raise HTTPException(
            status_code=422,
            detail="Preencha todos os dados e responda às perguntas obrigatórias da ficha.",
        )

    try:
        age = int(data.get("age"))
        date.fromisoformat(str(data.get("form_date")))
        date.fromisoformat(str(data.get("birth_date")))
    except (TypeError, ValueError):
        raise HTTPException(
            status_code=422,
            detail="Informe uma idade válida e datas válidas de preenchimento e nascimento.",
        )

    if not 1 <= age <= 120:
        raise HTTPException(
            status_code=422,
            detail="A idade deve estar entre 1 e 120 anos.",
        )

    if age < 18:
        if data.get("minor_medical_authorization") not in ("Sim", "Não"):
            raise HTTPException(
                status_code=422,
                detail="Informe se a paciente menor de idade possui autorização médica.",
            )
    else:
        data["minor_medical_authorization"] = ""

    if not data.get("consent"):
        raise HTTPException(
            status_code=422,
            detail="Leia e aceite a declaração para enviar a ficha.",
        )

    if data.get("image_consent") not in ("", "Autorizo", "Não autorizo", None):
        raise HTTPException(
            status_code=422,
            detail="A opção de autorização de imagem é inválida.",
        )

    data.update({
        "reported_complaints": "",
        "clinical_notes": "",
        "admin_notes": "",
        "sessions": [{"date": "", "notes": ""} for _ in range(10)],
    })

    access_code = secrets.token_urlsafe(32)
    record_id = secrets.token_urlsafe(12)
    created_at = datetime.now(timezone.utc).isoformat()

    with connection() as conn:
        conn.execute(
            """
            INSERT INTO records (
                id,
                access_hash,
                encrypted_data,
                created_at
            )
            VALUES (%s, %s, %s, %s)
            """,
            (
                record_id,
                hashlib.sha256(access_code.encode()).hexdigest(),
                encrypt_data(data),
                created_at,
            ),
        )

    return {
        "id": record_id,
        "access_code": access_code,
        "created_at": created_at,
    }


@app.get("/records/access/{access_code}")
def get_client_record(access_code: str):
    if not 30 <= len(access_code) <= 100:
        raise HTTPException(
            status_code=404,
            detail="Ficha não encontrada. Confira o código de acesso.",
        )

    code_hash = hashlib.sha256(access_code.encode()).hexdigest()

    with connection() as conn:
        row = conn.execute(
            """
            SELECT id, encrypted_data, created_at
            FROM records
            WHERE access_hash = %s
            """,
            (code_hash,),
        ).fetchone()

    if row is None:
        raise HTTPException(
            status_code=404,
            detail="Ficha não encontrada. Confira o código de acesso.",
        )

    record = record_from_row(row)
    record["data"].pop("admin_notes", None)

    return record


@app.get("/admin/records")
def list_records(_: str = Depends(require_admin)):
    with connection() as conn:
        rows = conn.execute(
            """
            SELECT id, encrypted_data, created_at
            FROM records
            ORDER BY created_at DESC
            """
        ).fetchall()

    records = []

    for row in rows:
        data = decrypt_data(row["encrypted_data"])
        records.append({
            "id": row["id"],
            "created_at": row["created_at"],
            "full_name": data.get("full_name", ""),
            "phone": data.get("phone", ""),
        })

    return {"records": records}


@app.get("/admin/records/{record_id}")
def get_admin_record(
    record_id: str,
    _: str = Depends(require_admin),
):
    with connection() as conn:
        row = conn.execute(
            """
            SELECT id, encrypted_data, created_at
            FROM records
            WHERE id = %s
            """,
            (record_id,),
        ).fetchone()

    if row is None:
        raise HTTPException(
            status_code=404,
            detail="Ficha não encontrada.",
        )

    return record_from_row(row)


@app.put("/admin/records/{record_id}")
def update_admin_record(
    record_id: str,
    submission: RecordSubmission,
    _: str = Depends(require_admin),
):
    data = submission.model_dump()

    if not data.get("full_name"):
        raise HTTPException(
            status_code=422,
            detail="A ficha precisa manter o nome da cliente.",
        )

    with connection() as conn:
        result = conn.execute(
            """
            UPDATE records
            SET encrypted_data = %s
            WHERE id = %s
            """,
            (encrypt_data(data), record_id),
        )

    if result.rowcount == 0:
        raise HTTPException(
            status_code=404,
            detail="Ficha não encontrada.",
        )

    return {"status": "updated"}


@app.get("/admin/appointments")
def list_appointments(
    from_date: date,
    to_date: date,
    _: str = Depends(require_admin),
):
    if to_date < from_date or (to_date - from_date).days > 62:
        raise HTTPException(
            status_code=422,
            detail="O intervalo do calendário deve ser válido e ter no máximo 63 dias.",
        )

    with connection() as conn:
        rows = conn.execute(
            """
            SELECT id, appointment_date, appointment_time, encrypted_data,
                   status, created_at
            FROM appointments
            WHERE appointment_date >= %s AND appointment_date <= %s
            ORDER BY appointment_date, appointment_time
            """,
            (from_date.isoformat(), to_date.isoformat()),
        ).fetchall()

    return {
        "appointments": [
            {
                "id": row["id"],
                "appointment_date": row["appointment_date"],
                "appointment_time": row["appointment_time"],
                "status": row["status"],
                "created_at": row["created_at"],
                **decrypt_data(row["encrypted_data"]),
            }
            for row in rows
        ]
    }


@app.post("/admin/appointments", status_code=201)
def create_appointment(
    submission: AppointmentSubmission,
    _: str = Depends(require_admin),
):
    appointment_id = secrets.token_urlsafe(12)
    created_at = datetime.now(timezone.utc).isoformat()
    encrypted_data = encrypt_data({
        "client_name": submission.client_name.strip(),
        "phone": submission.phone.strip(),
        "notes": submission.notes.strip(),
    })

    try:
        with connection() as conn:
            conn.execute(
                """
                INSERT INTO appointments (
                    id, appointment_date, appointment_time, encrypted_data,
                    status, created_at
                )
                VALUES (%s, %s, %s, %s, 'pending_confirmation', %s)
                """,
                (
                    appointment_id,
                    submission.appointment_date.isoformat(),
                    submission.appointment_time.strftime("%H:%M"),
                    encrypted_data,
                    created_at,
                ),
            )
    except psycopg.errors.UniqueViolation as exc:
        raise HTTPException(
            status_code=409,
            detail="Esse horário já está ocupado. Escolha outro horário.",
        ) from exc

    return {
        "id": appointment_id,
        "appointment_date": submission.appointment_date.isoformat(),
        "appointment_time": submission.appointment_time.strftime("%H:%M"),
        "status": "pending_confirmation",
        "created_at": created_at,
        "client_name": submission.client_name.strip(),
        "phone": submission.phone.strip(),
        "notes": submission.notes.strip(),
    }


@app.patch("/admin/appointments/{appointment_id}")
def update_appointment_status(
    appointment_id: str,
    update: AppointmentStatusUpdate,
    _: str = Depends(require_admin),
):
    with connection() as conn:
        result = conn.execute(
            """
            UPDATE appointments
            SET status = %s
            WHERE id = %s
            """,
            (update.status, appointment_id),
        )

    if result.rowcount == 0:
        raise HTTPException(
            status_code=404,
            detail="Agendamento não encontrado.",
        )

    return {"id": appointment_id, "status": update.status}
