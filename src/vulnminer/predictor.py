import joblib
from pathlib import Path

OWASP_CATALOG = {
    "CWE-89": {
        "owasp_2025": "A05:2025",
        "owasp_api_2023": "No aplica",
        "title": "Posible Inyección SQL / NoSQL",
        "severity": "Alta",
        "justification": "Permite ejecución de consultas arbitrarias sobre la base de datos.",
        "remediation": "Utilizar consultas parametrizadas, ORM seguro (SQLAlchemy/TypeORM/Prisma) y validación estricta de entrada."
    },
    "CWE-639": {
        "owasp_2025": "A01:2025",
        "owasp_api_2023": "API1:2023",
        "title": "Autorización insuficiente a nivel de objeto (BOLA / IDOR)",
        "severity": "Alta",
        "justification": "Un usuario autenticado podría acceder o modificar recursos pertenecientes a otro usuario.",
        "remediation": "Verificar explícitamente que el ID del propietario del recurso coincida con el usuario autenticado antes de operar."
    },
    "CWE-798": {
        "owasp_2025": "A07:2025",
        "owasp_api_2023": "API2:2023",
        "title": "Credenciales o secretos codificados en duro (Hardcoded Secrets)",
        "severity": "Alta",
        "justification": "La exposición de claves JWT o credenciales compromete la autenticación del microservicio.",
        "remediation": "Extraer secretos a variables de entorno seguras o un gestor de secretos (Vault / AWS Secrets Manager)."
    },
    "CWE-16": {
        "owasp_2025": "A02:2025",
        "owasp_api_2023": "API8:2023",
        "title": "Configuración de seguridad incorrecta",
        "severity": "Media",
        "justification": "Configuraciones permisivas (CORS *, debug activo, usuario root en contenedor) amplían la superficie de ataque.",
        "remediation": "Restringir orígenes CORS, desactivar modo debug en producción y ejecutar contenedores con usuarios sin privilegios."
    },
    "CWE-918": {
        "owasp_2025": "A01:2025",
        "owasp_api_2023": "API7:2023",
        "title": "Falsificación de solicitudes del lado del servidor (SSRF)",
        "severity": "Alta",
        "justification": "El servidor realiza peticiones HTTP a URLs controladas por el usuario sin validación.",
        "remediation": "Validar URLs contra una lista blanca de dominios permitidos y bloquear rangos de red interna."
    },
    "CWE-327": {
        "owasp_2025": "A04:2025",
        "owasp_api_2023": "No aplica",
        "title": "Fallas criptográficas (Algoritmo débil o transporte sin TLS)",
        "severity": "Media",
        "justification": "El uso de MD5/SHA1 o HTTP plano expone datos sensibles a colisiones o interceptación.",
        "remediation": "Reemplazar MD5/SHA1 por bcrypt, Argon2 o SHA-256 y exigir HTTPS/TLS con verificación de certificados."
    }
}

def load_trained_pipeline(model_path: Path | None = None):
    if model_path is None:
        pkg_root = Path(__file__).resolve().parents[2]
        model_path = pkg_root / "models" / "vulnminer_pipeline.joblib"
    if not model_path.exists():
        raise FileNotFoundError(f"No se encontró el modelo entrenado en: {model_path}")
    return joblib.load(model_path)

def predict_blocks(blocks: list[dict], pipeline, standards: set[str], min_confidence: float = 0.50) -> list[dict]:
    if not blocks:
        return []

    codes = ["\n".join([l.rstrip() for l in b["code"].strip().splitlines() if l.strip()]) for b in blocks]
    preds = pipeline.predict(codes)
    probas = pipeline.predict_proba(codes).max(axis=1)

    findings = []
    for block, cwe, conf in zip(blocks, preds, probas):
        if cwe == "NONE" or conf < min_confidence:
            continue

        meta = OWASP_CATALOG.get(cwe)
        if not meta:
            continue

        owasp_2025 = meta["owasp_2025"] if "owasp2025" in standards else "No evaluado"
        owasp_api = meta["owasp_api_2023"] if "api2023" in standards else "No evaluado"

        status = "Requiere verificacion" if conf >= 0.65 else "Pendiente de revision (baja confianza)"

        findings.append({
            "id": f"HALLAZGO-{len(findings)+1:03d}",
            "service": block["service"],
            "file": block["file"],
            "line": block["line"],
            "cwe_id": cwe,
            "owasp_2025": owasp_2025,
            "owasp_api_2023": owasp_api,
            "problem": meta["title"],
            "evidence": block["code"][:240],
            "confidence": round(float(conf), 2),
            "severity": meta["severity"],
            "severity_justification": meta["justification"],
            "remediation": meta["remediation"],
            "status": status
        })
    return findings