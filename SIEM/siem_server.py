import asyncio
import re
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from contextlib import asynccontextmanager
from fastapi import FastAPI

SANITIZED_LOGS: deque[dict] = deque(maxlen=500)
SECURITY_ALERTS: list[dict] = []

# Ventanas deslizantes para correlación temporal (Módulo C.3)
FAILED_AUTH_WINDOW: dict[str, deque[float]] = defaultdict(deque)
RECORD_ACCESS_WINDOW: dict[str, deque[float]] = defaultdict(deque)

# Pipeline de sanitización Regex en ingesta (Módulo C.2)
PATTERNS = [
    (re.compile(r"\b[A-Z]{4}\d{6}[HM][A-Z]{5}[0-9A-Z]\d\b", re.IGNORECASE), "[CURP_REDACTED]"),
    (re.compile(r"\b(?:\d[ -]*?){13,16}\b"), "[CARD_REDACTED]"),
    (re.compile(r'(?i)(password|passwd|pwd|secret|pepper)\s*[:=]\s*["\']?[^\s"\'\]]+["\']?'), r"\1=[SECRET_REDACTED]"),
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[EMAIL_REDACTED]"),
]


def sanitize_syslog_message(raw_text: str) -> str:
    clean = raw_text
    for regex, replacement in PATTERNS:
        clean = regex.sub(replacement, clean)
    return clean


def evaluate_correlation_rules(msgid: str, structured_data: str, clean_msg: str) -> None:
    now = time.time()
    user_match = re.search(r'username="([^"]+)"', structured_data)
    username = user_match.group(1) if user_match else "desconocido"

    # Regla 1: Detección de Fuerza Bruta (>= 5 fallos AUTH_FAILED en 60 segundos)
    if msgid == "AUTH_FAILED":
        q = FAILED_AUTH_WINDOW[username]
        q.append(now)
        while q and (now - q[0]) > 60:
            q.popleft()
        if len(q) >= 5:
            SECURITY_ALERTS.append({
                "alerta_id": f"ALERT-BF-{len(SECURITY_ALERTS) + 1:03d}",
                "severidad": "CRITICAL",
                "regla": "CORR-01: Ataque de Fuerza Bruta Detectado",
                "objetivo": username,
                "eventos_en_ventana": len(q),
                "ventana_segundos": 60,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "detalle": f"Multiples intentos fallidos de autenticacion para '{username}'.",
            })
            q.clear()

    # Regla 2: Consultas Masivas de Expedientes (>= 5 accesos RECORD_ACCESS en 30 segundos)
    if msgid == "RECORD_ACCESS":
        q = RECORD_ACCESS_WINDOW[username]
        q.append(now)
        while q and (now - q[0]) > 30:
            q.popleft()
        if len(q) >= 5:
            SECURITY_ALERTS.append({
                "alerta_id": f"ALERT-EXFIL-{len(SECURITY_ALERTS) + 1:03d}",
                "severidad": "CRITICAL",
                "regla": "CORR-02: Consulta Masiva / Posible Exfiltracion de Expedientes",
                "objetivo": username,
                "eventos_en_ventana": len(q),
                "ventana_segundos": 30,
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "detalle": f"El usuario '{username}' consulto {len(q)} expedientes en menos de 30s.",
            })
            q.clear()


class SyslogUDPProtocol(asyncio.DatagramProtocol):
    def datagram_received(self, data: bytes, addr):
        raw_packet = data.decode("utf-8", errors="replace").strip()
        sanitized_packet = sanitize_syslog_message(raw_packet)

        # Parseo básico RFC 5424: <PRI>VER TIMESTAMP HOST APP PROCID MSGID SD MSG
        parts = sanitized_packet.split(" ", 7)
        msgid = parts[5] if len(parts) > 5 else "UNKNOWN"
        sd = parts[6] if len(parts) > 6 else "-"
        msg = parts[7] if len(parts) > 7 else sanitized_packet

        entry = {
            "ingested_at_utc": datetime.now(timezone.utc).isoformat(),
            "source_ip": addr[0],
            "msgid": msgid,
            "rfc5424_sanitized": sanitized_packet,
        }
        SANITIZED_LOGS.append(entry)
        evaluate_correlation_rules(msgid, sd, msg)


@asynccontextmanager
async def lifespan(app: FastAPI):
    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: SyslogUDPProtocol(),
        local_addr=("0.0.0.0", 8514),
    )
    yield
    transport.close()


app = FastAPI(title="SIIAU SIEM Collector (RFC 5424)", lifespan=lifespan)


@app.get("/logs")
def get_sanitized_logs():
    return {"total": len(SANITIZED_LOGS), "logs": list(SANITIZED_LOGS)}


@app.get("/alerts")
def get_security_alerts():
    return {"total_alertas": len(SECURITY_ALERTS), "alertas": SECURITY_ALERTS}