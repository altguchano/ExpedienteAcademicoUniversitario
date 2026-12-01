package academic.authz

import rego.v1

default allow := false

allow if {
    input.role == "control_escolar"
    input.purpose == "gestion_escolar"
}

allow if {
    input.role == "docente"
    input.purpose == "consulta_tutoria"
}

allow if {
    input.role == "estudiante"
    input.purpose == "consulta_propia"
    input.owner_token == input.target_token
}

allowed_columns := ["carrera", "semestre", "promedio_general", "estatus_beca", "calificaciones"] if {
    input.role == "control_escolar"
    input.purpose == "gestion_escolar"
}

allowed_columns := ["carrera", "semestre", "promedio_general", "calificaciones"] if {
    input.role == "docente"
    input.purpose == "consulta_tutoria"
}

allowed_columns := ["carrera", "semestre", "promedio_general", "estatus_beca", "calificaciones"] if {
    input.role == "estudiante"
    input.purpose == "consulta_propia"
    input.owner_token == input.target_token
}

vault_fields := ["matricula", "nombre", "apellido_paterno", "apellido_materno", "curp", "correo_institucional"] if {
    input.role == "control_escolar"
}

vault_fields := ["matricula", "nombre", "apellido_paterno", "apellido_materno"] if {
    input.role == "docente"
}

vault_fields := ["matricula", "nombre", "apellido_paterno", "apellido_materno", "curp", "correo_institucional"] if {
    input.role == "estudiante"
}

generalize_gpa := true if {
    input.role == "docente"
} else := false