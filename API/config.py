import os


class Settings:
    DB_USER: str = os.getenv("POSTGRES_USER", "sec_admin")
    DB_PASS: str = os.getenv("POSTGRES_PASSWORD", "18n!EUCHyW4F$&T#enSr")
    DB_HOST: str = "postgres-db"
    VAULT_DB: str = "vault_db"
    ACADEMIC_DB: str = "academic_db"
    OPA_URL: str = "http://opa:8181/v1/data/academic/authz"
    SIEM_HOST: str = "siem-collector"
    SIEM_PORT: int = 8514
    APP_PEPPER: str = os.getenv("APP_PEPPER", "")
    JWT_SECRET: str = os.getenv("JWT_SECRET", "")
    CERT_HMAC_KEY: str = os.getenv("CERT_HMAC_KEY", "")


settings = Settings()