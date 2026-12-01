from datetime import datetime, timedelta, timezone
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
import jwt
from fastapi import Header, HTTPException
from config import settings

ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16
)


def hash_password_with_pepper(plain_password: str) -> str:
    peppered = f"{plain_password}{settings.APP_PEPPER}"
    return ph.hash(peppered)


def verify_password_with_pepper(stored_hash: str, plain_password: str) -> bool:
    peppered = f"{plain_password}{settings.APP_PEPPER}"
    try:
        return ph.verify(stored_hash, peppered)
    except VerifyMismatchError:
        return False


def create_access_token(username: str, rol: str, owner_token: str | None) -> str:
    payload = {
        "sub": username,
        "rol": rol,
        "owner_token": owner_token,
        "exp": datetime.now(timezone.utc) + timedelta(hours=2)
    }
    return jwt.encode(payload, settings.JWT_SECRET, algorithm="HS256")


def get_current_user(authorization: str = Header(...)) -> dict:
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Formato de token invalido")
    token = authorization.split(" ", 1)[1]
    try:
        return jwt.decode(token, settings.JWT_SECRET, algorithms=["HS256"])
    except jwt.PyJWTError:
        raise HTTPException(status_code=401, detail="Token expirado o invalido")