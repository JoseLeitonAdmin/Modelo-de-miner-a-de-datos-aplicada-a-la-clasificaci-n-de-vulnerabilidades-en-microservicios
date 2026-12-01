"""Catálogo de las 20 categorías OWASP y tabla de correspondencia CWE -> OWASP.

Este módulo es la única fuente de verdad sobre:
  * las 10 categorías de OWASP Top 10:2025 y las 10 de OWASP API Security Top 10:2023,
  * las clases (CWE) que el modelo aprende a reconocer,
  * la relación documentada CWE -> OWASP (multietiqueta: un CWE puede mapear a
    una categoría de cada estándar o a varias),
  * metadatos de reporte: severidad base, justificación y remediación.

La relación ``mapping_type`` indica si la correspondencia proviene de las listas
de CWE publicadas por OWASP ("oficial") o si es una asociación razonada por el
equipo cuando OWASP no publica una lista CWE para esa categoría ("propuesta"),
como ocurre en OWASP API Security Top 10:2023.
"""
from __future__ import annotations

OWASP_2025 = {
    "A01:2025": "Pérdida de control de acceso (Broken Access Control)",
    "A02:2025": "Configuración de seguridad incorrecta (Security Misconfiguration)",
    "A03:2025": "Fallas en la cadena de suministro de software (Software Supply Chain Failures)",
    "A04:2025": "Fallas criptográficas (Cryptographic Failures)",
    "A05:2025": "Inyección (Injection)",
    "A06:2025": "Diseño inseguro (Insecure Design)",
    "A07:2025": "Fallas de autenticación (Authentication Failures)",
    "A08:2025": "Fallas en la integridad del software o de los datos (Software or Data Integrity Failures)",
    "A09:2025": "Fallas en el registro, alerta y monitoreo de seguridad (Security Logging and Alerting Failures)",
    "A10:2025": "Manejo inadecuado de condiciones excepcionales (Mishandling of Exceptional Conditions)",
}

OWASP_API_2023 = {
    "API1:2023": "Autorización incorrecta a nivel de objeto (Broken Object Level Authorization)",
    "API2:2023": "Autenticación incorrecta (Broken Authentication)",
    "API3:2023": "Autorización incorrecta a nivel de propiedades del objeto (Broken Object Property Level Authorization)",
    "API4:2023": "Consumo ilimitado de recursos (Unrestricted Resource Consumption)",
    "API5:2023": "Autorización incorrecta a nivel de función (Broken Function Level Authorization)",
    "API6:2023": "Acceso ilimitado a flujos de negocio sensibles (Unrestricted Access to Sensitive Business Flows)",
    "API7:2023": "Falsificación de solicitudes del lado del servidor (Server Side Request Forgery)",
    "API8:2023": "Configuración de seguridad incorrecta (Security Misconfiguration)",
    "API9:2023": "Gestión inadecuada del inventario de API (Improper Inventory Management)",
    "API10:2023": "Consumo inseguro de API (Unsafe Consumption of APIs)",
}

SAFE_LABEL = "NONE"

# ---------------------------------------------------------------------------
# Clases que aprende el modelo (etiqueta = CWE) y su correspondencia OWASP.
# ---------------------------------------------------------------------------
CWE_CATALOG: dict[str, dict] = {
    "CWE-89": {
        "name": "Inyección SQL",
        "owasp_2025": ["A05:2025"],
        "owasp_api_2023": [],
        "mapping_type": "oficial",
        "severity": "Alta",
        "severity_justification": "Una consulta construida por concatenación permite leer, modificar o borrar datos arbitrarios de la base de datos.",
        "remediation": "Usar consultas parametrizadas / prepared statements o el API seguro del ORM (SQLAlchemy, TypeORM QueryBuilder con parámetros, JPA con :param). Nunca concatenar entradas del usuario en SQL.",
        "manual_review": False,
    },
    "CWE-78": {
        "name": "Inyección de comandos del sistema operativo",
        "owasp_2025": ["A05:2025"],
        "owasp_api_2023": [],
        "mapping_type": "oficial",
        "severity": "Crítica",
        "severity_justification": "La ejecución de comandos con datos del usuario puede comprometer por completo el contenedor o el host.",
        "remediation": "Evitar shell=True / exec con cadenas; usar listas de argumentos, librerías nativas en vez de comandos y validar contra listas blancas.",
        "manual_review": False,
    },
    "CWE-22": {
        "name": "Recorrido de rutas (Path Traversal)",
        "owasp_2025": ["A01:2025"],
        "owasp_api_2023": [],
        "mapping_type": "oficial",
        "severity": "Alta",
        "severity_justification": "Un nombre de archivo controlado por el usuario puede leer o sobrescribir archivos fuera del directorio previsto.",
        "remediation": "Normalizar la ruta (realpath / Path.resolve / normalize), verificar que permanece dentro del directorio base y usar identificadores en lugar de nombres de archivo del cliente.",
        "manual_review": False,
    },
    "CWE-639": {
        "name": "Autorización insuficiente sobre objetos (BOLA / IDOR)",
        "owasp_2025": ["A01:2025"],
        "owasp_api_2023": ["API1:2023"],
        "mapping_type": "oficial",
        "severity": "Alta",
        "severity_justification": "Un usuario autenticado podría leer o modificar recursos de otros usuarios cambiando el identificador en la petición.",
        "remediation": "Comprobar en cada operación que el recurso pertenece al usuario autenticado (owner_id == current_user.id) o que tiene un rol que lo autoriza; filtrar consultas por propietario.",
        "manual_review": True,
    },
    "CWE-285": {
        "name": "Autorización incorrecta a nivel de función",
        "owasp_2025": ["A01:2025"],
        "owasp_api_2023": ["API5:2023"],
        "mapping_type": "oficial",
        "severity": "Alta",
        "severity_justification": "Funciones administrativas o sensibles quedan accesibles sin verificar el rol del usuario.",
        "remediation": "Aplicar control de acceso basado en roles en cada endpoint privilegiado (@Roles/@PreAuthorize/Depends(require_role)) con política de denegación por defecto.",
        "manual_review": True,
    },
    "CWE-915": {
        "name": "Asignación masiva de propiedades (Mass Assignment)",
        "owasp_2025": ["A08:2025"],
        "owasp_api_2023": ["API3:2023"],
        "mapping_type": "oficial",
        "severity": "Media",
        "severity_justification": "El cliente puede modificar propiedades que no debería (rol, saldo, propietario) al copiar el cuerpo completo de la petición sobre la entidad.",
        "remediation": "Usar DTOs con lista blanca de campos (whitelist / forbidNonWhitelisted, response_model/exclude), y nunca copiar el body completo sobre la entidad persistida.",
        "manual_review": True,
    },
    "CWE-798": {
        "name": "Credenciales o secretos embebidos en el código",
        "owasp_2025": ["A07:2025"],
        "owasp_api_2023": ["API2:2023"],
        "mapping_type": "oficial",
        "severity": "Alta",
        "severity_justification": "Un secreto en el repositorio queda expuesto a cualquiera con acceso al código o a la imagen y permite falsificar tokens o acceder a servicios.",
        "remediation": "Mover los secretos a variables de entorno o a un gestor de secretos (Vault, AWS/GCP Secret Manager), rotar los secretos expuestos y añadir detección de secretos en CI.",
        "manual_review": False,
    },
    "CWE-287": {
        "name": "Autenticación incorrecta (verificación de tokens/credenciales débil)",
        "owasp_2025": ["A07:2025"],
        "owasp_api_2023": ["API2:2023"],
        "mapping_type": "oficial",
        "severity": "Alta",
        "severity_justification": "Tokens aceptados sin verificar firma/expiración o credenciales comparadas en claro permiten suplantar usuarios.",
        "remediation": "Verificar firma, algoritmo permitido, expiración y audiencia de los JWT; almacenar contraseñas con bcrypt/argon2 y comparar con funciones de tiempo constante.",
        "manual_review": False,
    },
    "CWE-16": {
        "name": "Configuración de seguridad incorrecta",
        "owasp_2025": ["A02:2025"],
        "owasp_api_2023": ["API8:2023"],
        "mapping_type": "oficial",
        "severity": "Media",
        "severity_justification": "Configuraciones permisivas (CORS *, depuración activa, contenedores como root, endpoints de administración expuestos) amplían la superficie de ataque.",
        "remediation": "Restringir orígenes CORS, desactivar debug en producción, ejecutar contenedores con usuario no privilegiado, limitar endpoints de actuator/admin y aplicar cabeceras de seguridad.",
        "manual_review": False,
    },
    "CWE-918": {
        "name": "Falsificación de solicitudes del lado del servidor (SSRF)",
        "owasp_2025": ["A01:2025"],
        "owasp_api_2023": ["API7:2023"],
        "mapping_type": "oficial",
        "severity": "Alta",
        "severity_justification": "El servicio realiza peticiones a URLs controladas por el usuario, lo que permite alcanzar servicios internos o metadatos de la nube.",
        "remediation": "Validar las URL contra una lista blanca de hosts/esquemas, bloquear rangos privados y de metadatos, y no reenviar respuestas crudas al cliente.",
        "manual_review": False,
    },
    "CWE-327": {
        "name": "Algoritmo criptográfico débil o roto",
        "owasp_2025": ["A04:2025"],
        "owasp_api_2023": [],
        "mapping_type": "oficial",
        "severity": "Media",
        "severity_justification": "MD5/SHA1/DES/ECB o generadores aleatorios no criptográficos permiten colisiones, fuerza bruta o predicción de tokens.",
        "remediation": "Usar bcrypt/argon2/PBKDF2 para contraseñas, SHA-256+ para integridad, AES-GCM para cifrado y generadores criptográficos (secrets, crypto.randomBytes, SecureRandom).",
        "manual_review": False,
    },
    "CWE-295": {
        "name": "Validación de certificados TLS deshabilitada / canal inseguro con terceros",
        "owasp_2025": ["A04:2025"],
        "owasp_api_2023": ["API10:2023"],
        "mapping_type": "propuesta",
        "severity": "Media",
        "severity_justification": "Consumir APIs externas sin verificar el certificado o sobre HTTP permite ataques de intermediario y respuestas manipuladas.",
        "remediation": "Mantener la verificación TLS activada (verify=True, rejectUnauthorized=true), usar HTTPS y validar/sanitizar las respuestas de APIs de terceros.",
        "manual_review": False,
    },
    "CWE-502": {
        "name": "Deserialización insegura / evaluación de datos no confiables",
        "owasp_2025": ["A08:2025"],
        "owasp_api_2023": [],
        "mapping_type": "oficial",
        "severity": "Crítica",
        "severity_justification": "Deserializar o evaluar datos del cliente (pickle, yaml.load, ObjectInputStream, eval) puede derivar en ejecución remota de código.",
        "remediation": "Usar formatos de datos seguros (JSON) con validación de esquema, yaml.safe_load, listas blancas de clases y nunca eval/Function sobre entradas externas.",
        "manual_review": False,
    },
    "CWE-1395": {
        "name": "Dependencia vulnerable, sin fijar o de origen no confiable",
        "owasp_2025": ["A03:2025"],
        "owasp_api_2023": [],
        "mapping_type": "oficial",
        "severity": "Media",
        "severity_justification": "Versiones con CVE conocidos, rangos abiertos (*, latest) o instalación desde orígenes no verificados exponen el servicio a la cadena de suministro.",
        "remediation": "Fijar versiones exactas con lockfiles y hashes, actualizar componentes con CVE (npm audit, pip-audit, OWASP Dependency-Check), usar imágenes base con digest y evitar curl | sh.",
        "manual_review": False,
    },
    "CWE-532": {
        "name": "Información sensible en registros (logs)",
        "owasp_2025": ["A09:2025"],
        "owasp_api_2023": [],
        "mapping_type": "oficial",
        "severity": "Media",
        "severity_justification": "Registrar contraseñas, tokens o datos personales expone credenciales a quien acceda a los logs o al sistema de monitoreo.",
        "remediation": "Enmascarar o excluir datos sensibles de los logs, usar logging estructurado con filtros de redacción y ajustar niveles DEBUG/TRACE en producción.",
        "manual_review": False,
    },
    "CWE-755": {
        "name": "Manejo inadecuado de excepciones (fail-open, errores silenciados o expuestos)",
        "owasp_2025": ["A10:2025"],
        "owasp_api_2023": ["API8:2023"],
        "mapping_type": "propuesta",
        "severity": "Media",
        "severity_justification": "Silenciar excepciones, continuar en estado inseguro (fail-open) o devolver trazas al cliente filtra información interna y puede saltarse controles.",
        "remediation": "Capturar excepciones específicas, fallar de forma segura (deny by default), registrar el error en servidor y devolver al cliente mensajes genéricos sin trazas.",
        "manual_review": False,
    },
    "CWE-770": {
        "name": "Consumo de recursos sin límites (paginación, tamaño, frecuencia)",
        "owasp_2025": ["A06:2025"],
        "owasp_api_2023": ["API4:2023"],
        "mapping_type": "propuesta",
        "severity": "Media",
        "severity_justification": "Sin límites de tamaño, paginación o frecuencia un cliente puede agotar memoria, CPU o la base de datos (denegación de servicio).",
        "remediation": "Imponer límites máximos (page size, tamaño de archivo/body, timeouts), rate limiting por usuario/IP y cuotas en el gateway.",
        "manual_review": False,
    },
}

ALL_LABELS = sorted(CWE_CATALOG) + [SAFE_LABEL]

# Categorías sin datos/mecanismos suficientes -> se declaran explícitamente.
NOT_EVALUATED = {
    "API6:2023": "Requiere conocer la lógica de negocio (flujos sensibles como compras o registros masivos); no es inferible de fragmentos de código aislados.",
    "API9:2023": "La gestión de inventario (versiones obsoletas, hosts no documentados) depende de la infraestructura desplegada y no del código fuente.",
}
PARTIALLY_EVALUATED = {
    "A06:2025": "Solo se evalúa la ausencia de límites de recursos (CWE-770); el diseño inseguro en general requiere modelado de amenazas.",
}


def owasp_labels_for(cwe: str) -> set[str]:
    """Conjunto de etiquetas OWASP (ambos estándares) asociadas a un CWE."""
    meta = CWE_CATALOG.get(cwe)
    if not meta:
        return set()
    return set(meta["owasp_2025"]) | set(meta["owasp_api_2023"])


def coverage_table() -> list[dict]:
    """Estado de evaluación de las 20 categorías OWASP con los CWE que las cubren."""
    rows = []
    for std, catalog, key in (("OWASP Top 10:2025", OWASP_2025, "owasp_2025"),
                              ("OWASP API Security Top 10:2023", OWASP_API_2023, "owasp_api_2023")):
        for code, name in catalog.items():
            cwes = sorted(c for c, m in CWE_CATALOG.items() if code in m[key])
            if code in NOT_EVALUATED:
                status, note = "No evaluada", NOT_EVALUATED[code]
            elif code in PARTIALLY_EVALUATED:
                status, note = "Evaluada parcialmente", PARTIALLY_EVALUATED[code]
            elif cwes:
                status, note = "Evaluada", ""
            else:
                status, note = "No evaluada", "Sin datos de entrenamiento suficientes."
            rows.append({"standard": std, "code": code, "name": name,
                         "cwes": cwes, "status": status, "note": note})
    return rows
