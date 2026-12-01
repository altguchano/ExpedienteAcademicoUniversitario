import httpx
from fastapi import HTTPException
from config import settings


async def evaluate_abac_policy(
    role: str,
    purpose: str,
    owner_token: str | None = None,
    target_token: str | None = None
) -> dict:
    payload = {
        "input": {
            "role": role,
            "purpose": purpose,
            "owner_token": owner_token,
            "target_token": target_token
        }
    }

    async with httpx.AsyncClient(timeout=5.0) as client:
        resp = await client.post(settings.OPA_URL, json=payload)
        resp.raise_for_status()
        result = resp.json().get("result", {})

    if not result.get("allow", False):
        raise HTTPException(
            status_code=403,
            detail=f"Function Creep bloqueado por OPA: rol '{role}' no autorizado para proposito '{purpose}'."
        )
    return result


def generalize_gpa_value(gpa: float) -> str:
    if gpa >= 9.0:
        return "9.0 - 10.0 (Excelencia)"
    elif gpa >= 8.0:
        return "8.0 - 8.9 (Satisfactorio)"
    elif gpa >= 7.0:
        return "7.0 - 7.9 (Aprobado)"
    return "< 7.0 (Riesgo academico)"