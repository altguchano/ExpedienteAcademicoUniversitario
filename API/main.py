import asyncio
import json
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from fastapi import FastAPI, HTTPException, Header, Depends, Request, Query
from pydantic import BaseModel, Field

from database import get_vault_conn, get_academic_conn
from security_auth import (
    hash_password_with_pepper,
    verify_password_with_pepper,
    create_access_token,
    get_current_user,
)
from vault import store_identity_in_vault, resolve_identity_from_vault
from opa_client import evaluate_abac_policy, generalize_gpa_value
from modulo_b import (
    run_ttl_cleanup,
    export_deidentified_dataset,
    execute_arco_nist_sanitization,
)
from syslog_client import send_syslog_rfc5424


async def ttl_background_worker():
    while True:
        try:
            run_ttl_cleanup()
        except Exception:
            pass
        await asyncio.sleep(15)


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(ttl_background_worker())
    send_syslog_rfc5424(
        severity=6,
        msgid="SYSTEM_START",
        message="Plataforma SIIAU Zero-Trust iniciada bajo confinamiento Seccomp-BPF.",
    )
    yield
    task.cancel()


app = FastAPI(
    title="SIIAU Zero-Trust & Privacy-By-Design API",
    version="1.0.0",
    lifespan=lifespan,
)


# --- Modelos Pydantic ---
class RegisterUserRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    password: str = Field(..., min_length=8)
    rol: str = Field(..., pattern="^(estudiante|docente|control_escolar|investigador)$")
    owner_token: str | None = None


class LoginRequest(BaseModel):
    username: str
    password: str


class CreateExpedienteRequest(BaseModel):
    matricula: str
    nombre: str
    apellido_paterno: str
    apellido_materno: str
    curp: str = Field(..., min_length=18, max_length=18)
    correo_institucional: str
    carrera: str
    semestre: int
    edad: int
    codigo_postal: str = Field(..., min_length=5, max_length=5)
    promedio_general: float
    estatus_beca: str
    observaciones_psicopedagogicas: str
    calificaciones: dict
    ttl_segundos: int | None = None


class ArcoCancelRequest(BaseModel):
    motivo: str = "Solicitud de cancelacion de datos personales (Derechos ARCO)"


# --- Modulo A.1: Autenticacion Robusta (Argon2id + Salt unico + Pepper) ---
@app.post("/auth/register", status_code=201)
def register_user(data: RegisterUserRequest):
    hashed = hash_password_with_pepper(data.password)
    try:
        with get_vault_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    '''
                    INSERT INTO usuarios_auth (username, password_hash, rol, owner_token)
                    VALUES (%s, %s, %s, %s)
                    RETURNING id, username, rol
                    ''',
                    (data.username, hashed, data.rol, data.owner_token),
                )
                created = dict(cur.fetchone())
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"No se pudo registrar usuario: {exc}")

    send_syslog_rfc5424(
        severity=6,
        msgid="USER_REGISTERED",
        message=f"Usuario registrado: {data.username} con rol={data.rol}"
    )
    return {"mensaje": "Usuario registrado con Argon2id (Salt + Pepper)", "usuario": created}


@app.post("/auth/login")
def login(data: LoginRequest, request: Request):
    client_ip = request.client.host if request.client else "unknown"
    with get_vault_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT username, password_hash, rol, owner_token FROM usuarios_auth WHERE username = %s",
                (data.username,),
            )
            user = cur.fetchone()

    if not user or not verify_password_with_pepper(user["password_hash"], data.password):
        send_syslog_rfc5424(
            severity=4,
            msgid="AUTH_FAILED",
            message=f"Fallo de autenticacion desde ip={client_ip} usuario={data.username} password={data.password}",
            structured_data={"username": data.username, "ip": client_ip},
        )
        raise HTTPException(status_code=401, detail="Credenciales invalidas")

    token = create_access_token(user["username"], user["rol"], user["owner_token"])
    send_syslog_rfc5424(
        severity=6,
        msgid="AUTH_SUCCESS",
        message=f"Inicio de sesion exitoso para {user['username']}",
        structured_data={"username": user["username"], "rol": user["rol"]}
    )
    return {"access_token": token, "token_type": "bearer", "rol": user["rol"]}


# --- Modulo A.2: Segregacion y Tokenizacion en Boveda ---
@app.post("/expedientes", status_code=201)
def create_expediente(data: CreateExpedienteRequest, user: dict = Depends(get_current_user)):
    if user["rol"] != "control_escolar":
        raise HTTPException(status_code=403, detail="Solo control escolar puede dar de alta expedientes")

    es_temporal = data.ttl_segundos is not None and data.ttl_segundos > 0
    expira_en = (
        datetime.now(timezone.utc) + timedelta(seconds=data.ttl_segundos)
        if es_temporal
        else None
    )

    token_opaco = store_identity_in_vault(
        matricula=data.matricula,
        nombre=data.nombre,
        apellido_paterno=data.apellido_paterno,
        apellido_materno=data.apellido_materno,
        curp=data.curp,
        correo=data.correo_institucional,
        es_temporal=es_temporal,
        expira_en=expira_en,
    )

    with get_academic_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                '''
                INSERT INTO expedientes_academicos (
                    token_opaco, carrera, semestre, edad, codigo_postal,
                    promedio_general, estatus_beca, observaciones_psicopedagogicas,
                    calificaciones, es_temporal, expira_en
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s)
                ''',
                (
                    token_opaco,
                    data.carrera,
                    data.semestre,
                    data.edad,
                    data.codigo_postal,
                    data.promedio_general,
                    data.estatus_beca,
                    data.observaciones_psicopedagogicas,
                    json.dumps(data.calificaciones),
                    es_temporal,
                    expira_en,
                ),
            )

    send_syslog_rfc5424(
        severity=6,
        msgid="RECORD_CREATED",
        message=f"Alta de expediente token={token_opaco} curp={data.curp.upper()} por {user['sub']}",
        structured_data={"token": token_opaco, "temporal": es_temporal},
    )
    return {
        "mensaje": "Expediente segregado y tokenizado exitosamente",
        "token_opaco": token_opaco,
        "expira_en": expira_en,
    }


# --- Modulo A.3: Consulta Zero Trust con OPA (Prevencion de Function Creep y Minimizacion) ---
@app.get("/expedientes/{token_opaco}")
async def get_expedientes(
    token_opaco: str,
    x_purpose: str = Header(..., alias="X-Purpose"),
    user: dict = Depends(get_current_user),
):
    try:
        policy = await evaluate_abac_policy(
            role=user["rol"],
            purpose=x_purpose,
            owner_token=user.get("owner_token"),
            target_token=token_opaco,
        )
    except HTTPException as exc:
        send_syslog_rfc5424(
            severity=4,
            msgid="POLICY_DENIED",
            message=f"Bloqueo ABAC/OPA: usuario={user['sub']} rol={user['rol']} proposito={x_purpose}",
            structured_data={"username": user["sub"], "role": user["rol"], "purpose": x_purpose},
        )
        raise exc

    allowed_cols = policy.get("allowed_columns", [])
    valid_acad_cols = {
        "carrera",
        "semestre",
        "edad",
        "codigo_postal",
        "promedio_general",
        "estatus_beca",
        "observaciones_psicopedagogicas",
        "calificaciones",
    }
    cols = [c for c in allowed_cols if c in valid_acad_cols]

    with get_academic_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                f"SELECT {', '.join(cols)} FROM expedientes_academicos WHERE token_opaco = %s",
                (token_opaco,),
            )
            acad_row = cur.fetchone()

    if not acad_row:
        raise HTTPException(status_code=404, detail="Expediente no encontrado o expirado por TTL.")

    acad_data = dict(acad_row)
    if policy.get("generalize_gpa") and "promedio_general" in acad_data:
        acad_data["promedio_general"] = generalize_gpa_value(float(acad_data["promedio_general"]))

    identity_data = resolve_identity_from_vault(token_opaco, policy.get("vault_fields", []))

    send_syslog_rfc5424(
        severity=6,
        msgid="RECORD_ACCESS",
        message=f"Consulta de expediente {token_opaco} por {user['sub']} bajo proposito={x_purpose}",
        structured_data={"username": user["sub"], "role": user["rol"], "purpose": x_purpose},
    )

    return {
        "token_opaco": token_opaco,
        "proposito_valido": x_purpose,
        "identidad_boveda": identity_data,
        "datos_academicos": acad_data,
    }


# --- Modulo B.1: Ejecucion Manual de Purga TTL ---
@app.post("/admin/ttl-cleanup")
def trigger_ttl_cleanup(user: dict = Depends(get_current_user)):
    if user["rol"] != "control_escolar":
        raise HTTPException(status_code=403, detail="No autorizado para ejecutar purga TTL")
    return run_ttl_cleanup()


# --- Modulo B.2: Exportacion Analitica Desidentificada (Safe Harbor + k-Anonimato + l-Diversidad) ---
@app.get("/analytics/export")
def analytics_export(
    k: int = Query(2, ge=2),
    l: int = Query(2, ge=2),
    x_purpose: str = Header(..., alias="X-Purpose"),
    user: dict = Depends(get_current_user)
):
    if user["rol"] not in ("control_escolar", "investigador") or x_purpose != "analitica_investigacion":
        send_syslog_rfc5424(
            severity=4,
            msgid="POLICY_DENIED",
            message=f"Acceso analitico denegado a usuario={user['sub']} proposito={x_purpose}",
            structured_data={"username": user["sub"], "purpose": x_purpose},
        )
        raise HTTPException(status_code=403, detail="Requiere rol investigador / control_escolar y proposito analitica_investigacion")
    return export_deidentified_dataset(k=k, l=l)


# --- Modulo B.3: Derechos ARCO (Cancelacion) y sanitizacion NIST SP 800-88 ---
@app.delete("/arco/cancelacion/{token_opaco}")
def arco_cancelacion(
    token_opaco: str,
    body: ArcoCancelRequest,
    x_purpose: str = Header(..., alias="X-Purpose"),
    user: dict = Depends(get_current_user),
):
    is_admin = user["rol"] == "control_escolar"
    is_owner = user["rol"] == "estudiante" and user.get("owner_token") == token_opaco
    if x_purpose != "ejercicio_arco" or not (is_admin or is_owner):
        raise HTTPException(status_code=403, detail="No autorizado para ejercer cancelacion ARCO sobre este expediente.")

    try:
        return execute_arco_nist_sanitization(
            token_opaco=token_opaco,
            solicitado_por=f"{user['sub']} ({user['rol']})",
            motivo=body.motivo,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))