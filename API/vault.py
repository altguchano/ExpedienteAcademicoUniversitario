import secrets
from datetime import datetime
from database import get_vault_conn


def generate_opaque_token() -> str:
    return f"tok_acad_{secrets.token_hex(16)}"


def store_identity_in_vault(
    matricula: str,
    nombre: str,
    apellido_paterno: str,
    apellido_materno: str,
    curp: str,
    correo: str,
    es_temporal: bool = False,
    expira_en: datetime | None = None
) -> str:
    token = generate_opaque_token()
    with get_vault_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                '''
                INSERT INTO boveda_identidades
                (token_opaco, matricula, nombre, apellido_paterno, apellido_materno, curp, correo_institucional, es_temporal, expira_en)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                ''',
                (token, matricula, nombre, apellido_paterno, apellido_materno, curp.upper(), correo.lower(), es_temporal, expira_en)
            )
            return token


def resolve_identity_from_vault(token_opaco: str, allowed_fields: list[str]) -> dict:
    if not allowed_fields:
        return {}
    valid_cols = {"matricula", "nombre", "apellido_paterno", "apellido_materno", "curp", "correo_institucional"}
    cols = [c for c in allowed_fields if c in valid_cols]

    if not cols:
        return {}
    query = f"SELECT {', '.join(cols)} FROM boveda_identidades WHERE token_opaco = %s"
    with get_vault_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(query, (token_opaco,))
            row = cur.fetchone()
            return dict(row) if row else {}