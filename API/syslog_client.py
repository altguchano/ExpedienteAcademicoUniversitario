import socket
import os
from datetime import datetime, timezone
from config import settings


def send_syslog_rfc5424(
    severity: int,
    msgid: str,
    message: str,
    structured_data: dict | None = None
) -> None:
    '''
    Envia eventos de auditoria bajo el estandar RFC 5424 via UDP al colector SIEM.
    Facility = 10 (security/authorization), PRI = (10 * 8) + severity
    '''
    facility = 10
    pri = (facility * 8) + max(0, min(7, severity))
    version = 1
    timestamp = datetime.now(timezone.utc).isoformat()
    hostname = "academic-api"
    app_name = "siiau-zerotrust"
    procid = str(os.getpid())

    if structured_data:
        pairs = " ".join(f'{k}="{str(v)}"' for k, v in structured_data.items())
        sd_field = f"[audit@32473 {pairs}]"
    else:
        sd_field = "-"

    rfc5424_packet = f"<{pri}>{version} {timestamp} {hostname} {app_name} {procid} {msgid} {sd_field} {message}"

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.sendto(rfc5424_packet.encode("utf-8"), (settings.SIEM_HOST, settings.SIEM_PORT))
        sock.close()
    except Exception:
        pass