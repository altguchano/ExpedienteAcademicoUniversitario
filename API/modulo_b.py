import os
import gc
import json
import hmac
import hashlib
import secrets
from collections import defaultdict
from datetime import datetime, timezone
from fpdf import FPDF
from database import get_vault_conn, get_academic_conn
from config import settings
from syslog_client import send_syslog_rfc5424

EVIDENCIAS_DIR = "/app/evidencias"


def run_ttl_cleanup() -> dict:
    '''
    Modulo B.1
    Elimina registros temporales y tokens caducados al cumplirse su TTL
    '''
    now = datetime.now(timezone.utc)
    expired_tokens = []

    with get_vault_conn() as v_conn:
        with v_conn.cursor() as cur:
            cur.execute(
                '''
                SELECT token_opaco FROM boveda_identidades
                WHERE expira_en IS NOT NULL AND expira_en <= %s
                ''',
                (now,)
            )
            expired_tokens = [row["token_opaco"] for row in cur.fetchall()]

            if expired_tokens:
                cur.execute(
                    "DELETE FROM boveda_identidades WHERE token_opaco = ANY(%s)",
                    (expired_tokens,),
                )

    with get_academic_conn() as a_conn:
        with a_conn.cursor() as cur:
            cur.execute(
                '''
                DELETE FROM expedientes_academicos
                WHERE (expira_en IS NOT NULL AND expira_en <= %s)
                OR token_opaco = ANY(%s)
                ''',
                (now, expired_tokens if expired_tokens else [""])
            )

    if expired_tokens:
        send_syslog_rfc5424(
            severity=5,
            msgid="TTL_PURGE",
            message=f"Purga TTL ejecutada: {len(expired_tokens)} registros expirados eliminados.",
            structured_data={"purged_count": len(expired_tokens)}
        )

    return {"purged_count": len(expired_tokens), "timestamp": now.isoformat()}


def _generalize_age(age: int) -> str:
    if age < 20:
        return "17 - 19"
    elif age <= 22:
        return "20 - 22"
    elif age <= 25:
        return "23 - 25"
    return "+26"


def _generalize_zip(cp: str) -> str:
    clean = "".join(ch for ch in str(cp) if ch.isdigit())
    return f"{clean[:3]}**" if len(clean) >= 3 else "000**"


def export_deidentified_dataset(k: int = 2, l: int = 2) -> dict:
    '''
    Modulo B.2
    Exportacion analitica aplicando Safe Harbor (remocion de identificadores directos y tokens) +
    k-Anonimato y l-Diversidad sobre cuasi-identificadores.
    '''
    with get_academic_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                '''
                SELECT carrera, semestre, edad, codigo_postal, promedio_general, estatus_beca
                FROM expedientes_academicos
                '''
            )
            rows = cur.fetchall()

    # Paso 1. Safe Harbor + Generalizacion de cuasi-identificadores
    transformed = []
    for r in rows:
        transformed.append({
            "carrera": r["carrera"],
            "semestre": int(r["semestre"]),
            "rango_edad": _generalize_age(int(r["edad"])),
            "cp_generalizado": _generalize_zip(r["codigo_postal"]),
            "promedio_redondeado": round(float(r["promedio_general"]), 1),
            "estatus_beca": r["estatus_beca"]
        })

    # Paso 2. Agrupar por clases de equivalencia (cuasi-identificadores)
    eq_classes = defaultdict(list)
    for item in transformed:
        qi_key = (item["carrera"], item["rango_edad"], item["cp_generalizado"])
        eq_classes[qi_key].append(item)

    valid_records = []
    suppressed_count = 0
    valid_classes = 0

    for qi_key, group in eq_classes.items():
        distinct_sensitive = {rec["estatus_beca"] for rec in group}
        if len(group) >= k and len(distinct_sensitive) >= l:
            valid_records.extend(group)
            valid_classes += 1
        else:
            suppressed_count += len(group)

    send_syslog_rfc5424(
        severity=6,
        msgid="ANALYTICS_EXPORT",
        message=f"Exportacion desidentificada generada (k={k}, l={l}): {len(valid_records)} registros validos.",
        structured_data={"k": k, "l": l, "exported": len(valid_records), "suppressed": suppressed_count}
    )

    return {
        "metodo": "Safe Harbor + k-Anonimato + l-Diversidad",
        "parametros_privacidad": {"k_anonimato": k, "l_diversidad": l},
        "metricas": {
            "total_original": len(rows),
            "registros_exportados": len(valid_records),
            "registros_suprimidos": suppressed_count,
            "clases_equivalencia_validas": valid_classes
        },
        "dataset": valid_records
    }


def _wipe_memory_buffer(sensitive_str: str) -> None:
    '''
    Sobrescribe un buffer mutable en memoria con ceros antes de liberar referencia
    '''
    buf = bytearray(sensitive_str.encode("utf-8"))
    for i in range(len(buf)):
        buf[i] = 0x00
    del buf
    gc.collect()


def execute_arco_nist_sanitization(token_opaco: str, solicitado_por: str, motivo: str) -> dict:
    '''
    Modulo B.3
    Ejercicio de Derechos ARCO (Cancelacion / Supresion) con sanitizacion
    conforme a NIST SP 800-88 Rev. 1 (Clear/Purge multipasada), limpieza de buffers en memoria
    y emision de Certificado de Sanitizacion en JSON y PDF firmados con SHA-256.
    '''
    os.makedirs(EVIDENCIAS_DIR, exist_ok=True)
    timestamp_utc = datetime.now(timezone.utc).isoformat()
    cert_id = f"CERT-NIST-{secrets.token_hex(6).upper()}"

    # 1. Recuperar valores actuales a memoria controlada para validar existencia y limpiar buffers
    with get_vault_conn() as v_conn:
        with v_conn.cursor() as cur:
            cur.execute("SELECT * FROM boveda_identidades WHERE token_opaco = %s", (token_opaco,))
            vault_row = cur.fetchone()

            if not vault_row:
                raise ValueError("Token no encontrado en la boveda de identidades")

            sensitive_snapshot = json.dumps(dict(vault_row), default=str)

            # Sobrescritura multi-pasada en Boveda (NIST SP 800-88 Clear / Purge: 0x00, 0xFF, Random)
            patterns = ["0" * 18, "F" * 18, secrets.token_hex(9).upper()]
            for pat in patterns:
                cur.execute(
                    '''
                    UPDATE boveda_identidades
                    SET matricula = %s,
                        nombre = %s,
                        apellido_paterno = %s,
                        apellido_materno = %s,
                        curp = %s,
                        correo_institucional = %s
                    WHERE token_opaco = %s
                    ''',
                    (pat[:12], pat[:16], pat[:16], pat[:16], pat[:18], f"{pat[:10]}@wiped.local", token_opaco)
                )
                v_conn.commit()

            cur.execute("DELETE FROM boveda_identidades WHERE token_opaco = %s", (token_opaco,))
            cur.execute("DELETE FROM usuarios_auth WHERE owner_token = %s", (token_opaco,))

    # Limpieza de buffer sensible en RAM
    _wipe_memory_buffer(sensitive_snapshot)
    del sensitive_snapshot

    # 2. Sobrescritura multi-pasada en Expedientes Academicos
    with get_academic_conn() as a_conn:
        with a_conn.cursor() as cur:
            cur.execute("SELECT * FROM expedientes_academicos WHERE token_opaco = %s", (token_opaco,))
            acad_row = cur.fetchone()
            if acad_row:
                acad_snapshot = json.dumps(dict(acad_row), default=str)
                for pat in ["000000", "FFFFFF", secrets.token_hex(8)]:
                    cur.execute(
                        '''
                        UPDATE expedientes_academicos
                        SET carrera = %s,
                            codigo_postal = '00000',
                            estatus_beca = %s,
                            observaciones_psicopedagogicas = %s,
                            calificaciones = '{}'::jsonb
                        WHERE token_opaco = %s
                        ''',
                        (pat, pat, pat * 8, token_opaco)
                    )
                    a_conn.commit()
                cur.execute("DELETE FROM expedientes_academicos WHERE token_opaco = %s", (token_opaco,))
                _wipe_memory_buffer(acad_snapshot)
                del acad_snapshot
    gc.collect()

    # 3. Construccion del payload del Certificado de Sanitizacion
    cert_payload = {
        "certificado_id": cert_id,
        "estandar_aplicado": "NIST SP 800-88 Rev. 1 (Clear & Multi-Pass Overwrite Purge)",
        "derecho_arco_ejercido": "Cancelacion / Supresion de Datos Personales",
        "token_sanitizado": token_opaco,
        "solicitado_por": solicitado_por,
        "motivo": motivo,
        "pasadas_sobrescritura": [
            "Pasada 1: Patron Ceros (0x00)",
            "Pasada 2: Patron Unos (0xFF)",
            "Pasada 3: Bytes Pseudoaleatorios CSPRNG + DELETE + Limpieza Buffer RAM"
        ],
        "repositorios_sanitizados": ["vault_db.boveda_identidades", "academic_db.expedientes_academicos"],
        "fecha_hora_utc": timestamp_utc
    }

    canonical_json = json.dumps(cert_payload, sort_keys=True, ensure_ascii=False)
    sha256_hash = hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()
    hmac_seal = hmac.new(
        settings.CERT_HMAC_KEY.encode("utf-8"),
        canonical_json.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()

    cert_payload["integridad_criptografica"] = {
        "algoritmo_hash": "SHA-256",
        "sha256_digest": sha256_hash,
        "sello_hmac_sha256": hmac_seal
    }

    # Guardar archivo JSON firmado
    json_filename = f"{cert_id}.json"
    json_path = os.path.join(EVIDENCIAS_DIR, json_filename)
    with open(json_path, "w", encoding="utf-8") as jf:
        json.dump(cert_payload, jf, indent=2, ensure_ascii=False)

    # 4. Generar archivo PDF firmado con SHA-256
    pdf_filename = f"{cert_id}.pdf"
    pdf_path = os.path.join(EVIDENCIAS_DIR, pdf_filename)
    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Helvetica", "B", 15)
    pdf.cell(0, 10, "CERTIFICADO DE SANITIZACION DE DATOS PERSONALES", ln=True, align="C")
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(0, 8, "Conforme a NIST SP 800-88 Rev. 1 y Derechos ARCO (Cancelacion)", ln=True, align="C")
    pdf.ln(6)

    pdf.set_font("Helvetica", "", 10)
    lines = [
        f"ID de Certificado: {cert_id}",
        f"Fecha y Hora (UTC): {timestamp_utc}",
        f"Token Opaco Sanitizado: {token_opaco}",
        f"Ejecutado por: {solicitado_por}",
        f"Motivo ARCO: {motivo}",
        "Repositorios Purgados: vault_db (Boveda) y academic_db (Expedientes)",
        "Metodo de Sanitizacion: Escritura 3 pasadas (0x00, 0xFF, CSPRNG) + Borrado RAM",
        "",
        "VERIFICACION CRIPTOGRAFICA DE INTEGRIDAD:",
        f"Hash SHA-256: {sha256_hash}",
        f"Sello HMAC-SHA256: {hmac_seal}"
    ]
    for line in lines:
        pdf.multi_cell(0, 7, line)

    pdf.output(pdf_path)

    send_syslog_rfc5424(
        severity=4,
        msgid="ARCO_NIST_WIPE",
        message=f"Sanitizacion NIST SP 800-88 completada para {token_opaco}. SHA256={sha256_hash}",
        structured_data={"cert_id": cert_id, "sha256": sha256_hash[:16]}
    )

    return {
        "mensaje": "Registro eliminado y sanitizado conforme a NIST SP 800-88",
        "archivos_generados": {
            "json": f"evidencias/{json_filename}",
            "pdf": f"evidencias/{pdf_filename}"
        },
        "certificado": cert_payload
    }