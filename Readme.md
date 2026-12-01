`Readme.md`

```markdown
# Sistema de Gestión Académica Zero-Trust y Privacidad por Diseño (SIIAU)

Plataforma contenerizada de gestión de expedientes académicos diseñada bajo los principios de arquitectura **Zero-Trust** y **Privacidad por Diseño (Privacy-by-Design)**. El sistema implementa aislamiento estricto de datos personales, control de acceso basado en atributos y propósito (ABAC), anonimización estadística formal, sanitización certificada conforme a NIST SP 800-88 Rev. 1, confinamiento a nivel de llamadas al sistema (Seccomp-BPF) y auditoría centralizada bajo el estándar Syslog RFC 5424.

---

## Arquitectura del Sistema

La infraestructura se despliega mediante Docker Compose sobre una red interna aislada (`zero-trust-net`) compuesta por cuatro microservicios:

1. **`postgres-db` (`siiau-postgres`)**: Motor PostgreSQL 16 que mantiene dos bases de datos lógicamente segregadas:
   - `vault_db`: Bóveda aislada que almacena únicamente credenciales de acceso (`usuarios_auth`) e información personal identificable (PII) normalizada en Primera Forma Normal (`nombre`, `apellido_paterno`, `apellido_materno`, `matricula`, `curp`, `correo_institucional`), vinculada mediante un identificador seudonimizado (`token_opaco`).
   - `academic_db`: Repositorio de datos académicos y socioeconómicos (`expedientes_academicos`) desprovisto de identificadores directos, referenciado exclusivamente mediante `token_opaco`.
2. **`opa` (`siiau-opa`)**: Motor de políticas **Open Policy Agent** (`v0.68.0`) que evalúa reglas declarativas en Rego (`opa/policy.rego`) en cada solicitud de lectura, validando rol, titularidad del expediente y propósito declarado (`X-Purpose`).
3. **`academic-api` (`siiau-api`)**: API REST desarrollada en FastAPI (Python 3.11) ejecutada bajo un usuario sin privilegios (`appuser`), sistema de archivos raíz de solo lectura (`read_only: true`), eliminación total de capacidades de Linux (`cap_drop: ALL`) y perfil restrictivo `seccomp-academic.json`.
4. **`siem-collector` (`siiau-siem`)**: Colector de seguridad que recibe eventos Syslog RFC 5424 por UDP (`8514/udp`), aplica un pipeline de sanitización con expresiones regulares durante la ingesta para redacción de datos sensibles y ejecuta reglas de correlación en ventanas de tiempo deslizantes, exponiendo consultas de bitácoras y alertas vía HTTP (`8001/tcp`).

---

## Controles de Seguridad y Privacidad Implementados

### Módulo A: Control de Acceso y Compartimentalización
- **Autenticación Robusta**: Almacenamiento de contraseñas mediante **Argon2id** combinando una sal (Salt) criptográfica única por usuario y una pimienta (Pepper) secreta configurada a nivel de entorno, complementado con tokens de sesión JWT firmados.
- **Segregación y Tokenización Opaca**: Separación física/lógica entre identidad y datos académicos mediante tokens opacos (`tok_acad_*`) generados con CSPRNG.
- **Prevención de Function Creep y Minimización**: Evaluación externa en OPA que exige el encabezado `X-Purpose` en cada consulta. Un usuario con rol `docente` solo puede consultar con propósito `consulta_tutoria`, recibiendo un subconjunto mínimo de columnas y el promedio generalizado; cualquier intento de consulta con propósito administrativo (`gestion_escolar`) es denegado con código HTTP 403.

### Módulo B: Ciclo de Vida, Anonimización y Derechos ARCO
- **Retención Temporal (TTL)**: Tarea asíncrona en segundo plano que verifica el campo `expira_en` y purga automáticamente tanto el token en la bóveda como el expediente asociado una vez vencido su tiempo de vida.
- **Exportación Analítica Desidentificada**: Aplicación de remoción de identificadores directos (*Safe Harbor*), generalización de cuasi-identificadores (`edad` agrupada en rangos y `codigo_postal` truncado a los primeros 3 dígitos) y validación matemática de **$k$-anonimato** y **$l$-diversidad** sobre el atributo sensible (`estatus_beca`), suprimiendo las clases de equivalencia que no alcanzan los umbrales mínimos.
- **Derechos ARCO y Sanitización NIST SP 800-88 Rev. 1**: Ante una solicitud de cancelación (`DELETE /arco/cancelacion/{token_opaco}`), el sistema realiza sobrescritura lógica en tres pasadas consecutivas (`0x00`, `0xFF` y bytes pseudoaleatorios CSPRNG) en ambas bases de datos antes de ejecutar `DELETE`, limpia explícitamente los buffers sensibles en memoria RAM y genera un **Certificado de Sanitización** en formatos JSON y PDF firmado con **SHA-256** y **HMAC-SHA256**.

### Módulo C: Endurecimiento en Tiempo de Ejecución y Observabilidad
- **Confinamiento Seccomp-BPF**: Perfil personalizado (`security/seccomp-academic.json`) con política por defecto `SCMP_ACT_ERRNO` que permite únicamente las llamadas al sistema estrictamente requeridas por el intérprete de Python y bloquea syscalls críticas (`ptrace`, `mount`, `unshare`, `setns`, `bpf`, `vfork`, entre otras).
- **Auditoría Syslog RFC 5424 y Redacción en Ingesta**: Todos los eventos críticos se transmiten bajo la estructura estándar RFC 5424 (`<PRI>VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID STRUCTURED-DATA MSG`). Antes de persistir cada registro, el colector SIEM enmascara patrones de CURP, contraseñas, correos electrónicos y números de tarjeta.
- **Correlación de Eventos en Tiempo Real**:
  - `CORR-01`: Detección de ataques de fuerza bruta ante 5 o más eventos `AUTH_FAILED` para un mismo usuario en una ventana de 60 segundos.
  - `CORR-02`: Detección de consultas masivas o posible exfiltración ante 5 o más eventos `RECORD_ACCESS` por un mismo usuario en menos de 30 segundos.

---

## Estructura del Repositorio

```text
Proyecto-Integrador-A/
├── API/
│   ├── Dockerfile
│   ├── config.py
│   ├── database.py
│   ├── main.py
│   ├── modulo_b.py
│   ├── opa_client.py
│   ├── requirements.txt
│   ├── security_auth.py
│   ├── syslog_client.py
│   └── vault.py
├── BD/
│   └── init.sql
├── SIEM/
│   ├── Dockerfile
│   ├── requirements.txt
│   └── siem_server.py
├── opa/
│   └── policy.rego
├── security/
│   └── seccomp-academic.json
├── evidencias/
├── docker-compose.yml
├── test_demo.py
├── .env.example
├── .gitignore
└── Readme.md

```

---

## Requisitos Previos

* Sistema operativo Linux con Docker Engine y Docker Compose v2 instalados.
* Python 3.10 o superior en el host para ejecutar el script de pruebas integrales (`test_demo.py`).

---

## Despliegue y Ejecución

1. **Configurar variables de entorno**:
Copia la plantilla de ejemplo y define claves secretas robustas para JWT, Pepper de Argon2id y firma HMAC de certificados:
```bash
cp .env.example .env

```


2. **Asignar permisos al directorio de evidencias y construir los contenedores**:
```bash
chmod 777 evidencias
sudo docker compose up -d --build

```


3. **Verificar el estado de los cuatro servicios**:
```bash
sudo docker ps

```


Deben encontrarse activos (`Up`) los contenedores `siiau-postgres` (`healthy`), `siiau-opa`, `siiau-siem` y `siiau-api`.

---

## Ejecución de Pruebas Integrales

Para validar de extremo a extremo los Módulos A, B y C, ejecuta el script de demostración desde la raíz del proyecto:

```bash
python3 test_demo.py

```

El flujo automatizado ejecuta:

1. Registro e inicio de sesión de usuarios con roles `control_escolar` y `docente`.
2. Alta de expedientes con segregación de identidad en `vault_db` y datos académicos en `academic_db`.
3. Consulta autorizada con minimización de datos y bloqueo de *Function Creep* mediante OPA.
4. Creación y purga automática de un expediente temporal por vencimiento de TTL.
5. Exportación de conjunto de datos analíticos validando $k$-anonimato y $l$-diversidad.
6. Ejercicio del derecho ARCO de cancelación con generación de certificados `.json` y `.pdf` en el directorio `evidencias/`.
7. Simulación de fuerza bruta y consultas masivas para disparar las alertas de correlación en el SIEM.

### Endpoints de Verificación del SIEM

* Bitácora de eventos RFC 5424 sanitizados: `GET http://localhost:8001/logs`
* Alertas de seguridad correlacionadas: `GET http://localhost:8001/alerts`
* Documentación interactiva OpenAPI de la API principal: `http://localhost:8000/docs`

```

```