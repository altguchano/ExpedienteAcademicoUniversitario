CREATE DATABASE vault_db;
CREATE DATABASE academic_db;

\c vault_db;

CREATE TABLE usuarios_auth (
    id SERIAL PRIMARY KEY,
    username VARCHAR(64) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    rol VARCHAR(32) NOT NULL,
    owner_token VARCHAR(64) NULL,
    creado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE boveda_identidades (
    token_opaco VARCHAR(64) PRIMARY KEY,
    matricula VARCHAR(20) UNIQUE NOT NULL,
    nombre VARCHAR(150) NOT NULL,
    apellido_paterno VARCHAR(150) NOT NULL,
    apellido_materno VARCHAR(150) NOT NULL,
    curp VARCHAR(18) UNIQUE NOT NULL,
    correo_institucional VARCHAR(120) NOT NULL,
    es_temporal BOOLEAN DEFAULT FALSE,
    expira_en TIMESTAMP NULL,
    creado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

\c academic_db;

CREATE TABLE expedientes_academicos (
    token_opaco VARCHAR(64) PRIMARY KEY,
    carrera VARCHAR(100) NOT NULL,
    semestre INT NOT NULL,
    edad INT NOT NULL,
    codigo_postal VARCHAR(5) NOT NULL,
    promedio_general NUMERIC(4,2) NOT NULL,
    estatus_beca VARCHAR(50) NOT NULL,
    observaciones_psicopedagogicas TEXT NOT NULL,
    calificaciones JSONB NOT NULL,
    es_temporal BOOLEAN DEFAULT FALSE,
    expira_en TIMESTAMP NULL,
    actualizado_en TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);