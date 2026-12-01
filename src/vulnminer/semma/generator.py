"""Fase SAMPLE: generación del dataset de casos controlados a partir de plantillas.

Cada plantilla (``templates/*.py``) describe un fragmento de código o
configuración realista (una función/endpoint/método o una sección de
configuración) con marcadores ``<<nombre>>``. El generador produce varias
instancias por plantilla sustituyendo identificadores, rutas, hosts, secretos,
etc., e insertando líneas de ruido benignas, de modo que el modelo aprenda el
patrón de seguridad y no los nombres concretos.

Cada registro conserva ``template_id`` (grupo de origen) para poder particionar
por grupo y evitar filtraciones entre entrenamiento, validación y prueba.
"""
from __future__ import annotations

import hashlib
import importlib
import random
import re

from vulnminer.catalog import CWE_CATALOG, SAFE_LABEL

TEMPLATE_MODULES = [
    "vulnminer.semma.templates.python_templates",
    "vulnminer.semma.templates.typescript_templates",
    "vulnminer.semma.templates.java_templates",
    "vulnminer.semma.templates.config_templates",
]

ENTITIES = [
    # (plural, singular)
    ("users", "user"), ("orders", "order"), ("invoices", "invoice"), ("products", "product"),
    ("payments", "payment"), ("accounts", "account"), ("tickets", "ticket"), ("profiles", "profile"),
    ("carts", "cart"), ("reviews", "review"), ("documents", "document"), ("messages", "message"),
    ("shipments", "shipment"), ("rooms", "room"), ("bookings", "booking"), ("customers", "customer"),
]
FIELDS = ["email", "username", "status", "code", "name", "reference", "title", "category", "phone", "country"]
ID_SNAKE = ["id", "item_id", "resource_id", "record_id", "obj_id"]
ID_CAMEL = ["id", "itemId", "resourceId", "recordId", "objId"]
INPUT_SNAKE = ["user_input", "query", "term", "raw_value", "search", "filter_value", "param"]
INPUT_CAMEL = ["userInput", "query", "term", "rawValue", "search", "filterValue", "param"]
INTERNAL_HOSTS = ["inventory-service", "payments-api", "auth-service", "catalog-svc", "billing", "notification-service", "orders-api"]
EXTERNAL_HOSTS = ["api.partner-pay.com", "api.shipping-co.io", "hooks.example-crm.com", "api.exchange-rates.net", "geo.provider.org"]
SECRETS = ["s3cr3t_jwt_k3y_2026", "AdminPass123!", "sk_live_51HxQ2bLk9", "Pr0d#Passw0rd", "changeme_jwt_secret",
           "AKIAIOSFODNN7EXAMPLE", "ghp_x8D2kLmQ9vT4", "my-super-secret-key", "db_pass_9981", "P@ssw0rd2026"]
PASSWORDS = ["root", "admin123", "postgres", "Passw0rd!", "secret", "qwerty2026", "s3cret!"]
DB_NAMES = ["appdb", "shop", "orders_db", "users", "core", "inventory"]
PORTS = ["8080", "3000", "8000", "5000", "8081", "9090"]
NUMS = ["5", "10", "20", "25", "50", "100"]

NOISE = {
    "python": ["# TODO: revisar este flujo", "logger.debug(\"procesando solicitud\")", "# fixme: mover a servicio",
               "start = time.monotonic()", "# ver ticket JIRA-2211", "metrics.increment(\"requests\")"],
    "typescript": ["// TODO: revisar este flujo", "this.logger.debug('procesando solicitud');", "// fixme: mover a servicio",
                   "const startedAt = Date.now();", "// ver ticket JIRA-2211", "this.metrics.increment('requests');"],
    "javascript": ["// TODO: revisar este flujo", "logger.debug('procesando solicitud');", "// fixme: mover a servicio",
                   "const startedAt = Date.now();", "// ver ticket JIRA-2211", "metrics.increment('requests');"],
    "java": ["// TODO: revisar este flujo", "log.debug(\"procesando solicitud\");", "// fixme: mover a servicio",
             "long startedAt = System.currentTimeMillis();", "// ver ticket JIRA-2211", "metrics.increment(\"requests\");"],
    "yaml": ["# revisado por plataforma", "# TODO: parametrizar por entorno", "# ver runbook"],
    "properties": ["# revisado por plataforma", "# TODO: parametrizar por entorno", "# ver runbook"],
    "dockerfile": ["# imagen del servicio", "# TODO: optimizar capas", "LABEL maintainer=\"platform-team\""],
}

PLACEHOLDER_RE = re.compile(r"<<([a-zA-Z_]+)>>")


def _camel(s: str) -> str:
    return s[:1].upper() + s[1:]


def load_templates() -> list[dict]:
    templates = []
    for mod_name in TEMPLATE_MODULES:
        try:
            mod = importlib.import_module(mod_name)
        except ModuleNotFoundError:
            continue
        for t in mod.TEMPLATES:
            t = dict(t)
            t.setdefault("source_module", mod_name.rsplit(".", 1)[-1])
            templates.append(t)
    validate_templates(templates)
    return templates


def validate_templates(templates: list[dict]) -> None:
    ids = set()
    for t in templates:
        for key in ("id", "cwe", "language", "code"):
            if key not in t:
                raise ValueError(f"Plantilla sin campo '{key}': {t.get('id')}")
        if t["id"] in ids:
            raise ValueError(f"ID de plantilla duplicado: {t['id']}")
        ids.add(t["id"])
        if t["cwe"] != SAFE_LABEL and t["cwe"] not in CWE_CATALOG:
            raise ValueError(f"CWE desconocido en {t['id']}: {t['cwe']}")


def _context(rng: random.Random) -> dict[str, str]:
    plural, singular = rng.choice(ENTITIES)
    field = rng.choice(FIELDS)
    return {
        "entity": plural,
        "entity_s": singular,
        "Entity": _camel(singular),
        "Entities": _camel(plural),
        "field": field,
        "Field": _camel(field),
        "id_var": rng.choice(ID_SNAKE),
        "idVar": rng.choice(ID_CAMEL),
        "input_var": rng.choice(INPUT_SNAKE),
        "inputVar": rng.choice(INPUT_CAMEL),
        "host": rng.choice(INTERNAL_HOSTS),
        "ext_host": rng.choice(EXTERNAL_HOSTS),
        "secret": rng.choice(SECRETS),
        "password": rng.choice(PASSWORDS),
        "db": rng.choice(DB_NAMES),
        "port": rng.choice(PORTS),
        "num": rng.choice(NUMS),
        "svc": rng.choice(INTERNAL_HOSTS).replace("-", "_"),
    }


def render(template: dict, rng: random.Random) -> str:
    ctx = _context(rng)
    lang = template["language"]
    noise_pool = NOISE.get(lang, [])
    out_lines = []
    for line in template["code"].strip("\n").splitlines():
        if line.strip() == "<<noise>>":
            if noise_pool and rng.random() < 0.6:
                indent = line[: len(line) - len(line.lstrip())]
                out_lines.append(indent + rng.choice(noise_pool))
            continue
        out_lines.append(line)
    code = "\n".join(out_lines)
    code = PLACEHOLDER_RE.sub(lambda m: ctx.get(m.group(1), m.group(0)), code)
    leftover = PLACEHOLDER_RE.findall(code)
    if leftover:
        raise ValueError(f"Marcadores sin resolver en {template['id']}: {leftover}")
    return code


def normalize_for_hash(code: str) -> str:
    return re.sub(r"\s+", " ", code).strip().lower()


def generate_dataset(variants_vulnerable: int = 10, variants_safe: int = 5, seed: int = 42) -> list[dict]:
    """Genera registros etiquetados (sin duplicados exactos ni normalizados)."""
    rng = random.Random(seed)
    templates = load_templates()
    records, seen = [], set()
    for t in templates:
        n = t.get("variants", variants_safe if t["cwe"] == SAFE_LABEL else variants_vulnerable)
        produced, attempts = 0, 0
        while produced < n and attempts < n * 8:
            attempts += 1
            code = render(t, rng)
            h = hashlib.sha1(normalize_for_hash(code).encode()).hexdigest()
            if h in seen:
                continue
            seen.add(h)
            produced += 1
            cwe = t["cwe"]
            meta = CWE_CATALOG.get(cwe, {})
            records.append({
                "id": f"{t['id']}-{produced:02d}",
                "code_snippet": code,
                "language": t["language"],
                "framework": t.get("framework", "generic"),
                "artifact_type": t.get("artifact_type", "source"),
                "is_vulnerable": int(cwe != SAFE_LABEL),
                "cwe_id": cwe,
                "owasp_2025": "|".join(meta.get("owasp_2025", [])) or SAFE_LABEL,
                "owasp_api_2023": "|".join(meta.get("owasp_api_2023", [])) or SAFE_LABEL,
                "vulnerability_name": meta.get("name", "Implementación segura"),
                "safe_counterpart_of": t.get("pair", "") if cwe == SAFE_LABEL else "",
                "template_id": t["id"],
                "source": t.get("source", "casos_controlados_equipo"),
                "sha1": h,
            })
    return records
