"""Inferencia: aplica el pipeline entrenado a los bloques del proyecto y construye los hallazgos.

Flujo por bloque:
 1. ``predict_proba`` del modelo serializado (sin reentrenar).
 2. Regla de decisión con abstención:
      - P(CWE más probable) >= ``min_confidence``            -> hallazgo clasificado.
      - si no, pero P(vulnerable) = 1 - P(NONE) >= ``review_threshold``
                                                             -> hallazgo "Pendiente de revisión"
                                                                sin categoría asignada (evita asignaciones arbitrarias).
      - en otro caso                                         -> sin hallazgo.
    CWE secundarios con probabilidad >= ``secondary_threshold`` y respaldados por un indicador
    estático generan hallazgos adicionales (clasificación multietiqueta).
 3. Las categorías OWASP de ambos estándares se derivan de la tabla CWE->OWASP.
 4. La línea de evidencia se localiza por oclusión: se elimina cada línea del bloque
    y se mide cuánto cae la probabilidad de la clase predicha (explicación del modelo).
 5. La severidad se estima a partir del tipo de debilidad y del contexto (no de la confianza).
"""
from __future__ import annotations

from pathlib import Path

import joblib
import numpy as np

from vulnminer.catalog import CWE_CATALOG, OWASP_2025, OWASP_API_2023, SAFE_LABEL
from vulnminer.features import FEATURE_PATTERNS, clean_code
from vulnminer.scanner import Block

import os

DEFAULT_MODEL = Path(os.environ.get("VULNMINER_MODEL",
                                    Path(__file__).resolve().parents[2] / "models" / "vulnminer_pipeline.joblib"))
SEVERITY_ORDER = ["Baja", "Media", "Alta", "Crítica"]

# Indicadores estáticos que corroboran cada CWE (mecanismo complementario de evidencia, no clasifica).
CORROBORATING_FEATURES = {
    "CWE-89": ["sql_dynamic"],
    "CWE-78": ["shell_exec"],
    "CWE-22": ["file_access"],
    "CWE-639": ["path_param"],
    "CWE-285": ["privileged_action", "route_definition"],
    "CWE-915": ["body_binding"],
    "CWE-798": ["hardcoded_secret", "config_secret_literal"],
    "CWE-287": ["auth_weak_verification", "plaintext_password_compare"],
    "CWE-16": ["cors_wildcard", "debug_enabled", "container_privileged", "exposed_db_port"],
    "CWE-918": ["url_from_input"],
    "CWE-327": ["weak_crypto"],
    "CWE-295": ["tls_verification_disabled", "plain_http_external"],
    "CWE-502": ["unsafe_deserialization"],
    "CWE-1395": ["dependency_unpinned", "untrusted_install"],
    "CWE-532": ["sensitive_in_log", "verbose_logging_config"],
    "CWE-755": ["empty_or_failopen_handler", "error_details_exposed"],
    "CWE-770": ["pagination_param", "unbounded_resource"],
}


def load_trained_pipeline(model_path: Path | None = None):
    path = Path(model_path) if model_path else DEFAULT_MODEL
    if not path.exists():
        raise FileNotFoundError(
            f"No se encontró el modelo entrenado en {path}. Ejecute 'python scripts/run_semma.py' una vez para generarlo.")
    return joblib.load(path)


def decide(proba: np.ndarray, classes: list[str], min_confidence: float, review_threshold: float,
           secondary_threshold: float) -> dict:
    """Regla de decisión común a la CLI y a la fase ASSESS."""
    idx_none = classes.index(SAFE_LABEL)
    p_vuln = 1.0 - float(proba[idx_none])
    order = [i for i in np.argsort(proba)[::-1] if i != idx_none]
    top = order[0]
    p_top = float(proba[top])
    if p_top >= min_confidence and p_top > proba[idx_none]:
        secondary = [classes[i] for i in order[1:3] if proba[i] >= secondary_threshold]
        return {"decision": "classified", "cwe": classes[top], "confidence": p_top,
                "secondary": secondary, "p_vulnerable": p_vuln}
    if p_vuln >= review_threshold and p_top >= 0.35:
        cands = [(classes[i], float(proba[i])) for i in order[:3] if proba[i] >= 0.10]
        return {"decision": "review", "cwe": None, "confidence": p_vuln, "candidates": cands,
                "secondary": [], "p_vulnerable": p_vuln}
    return {"decision": "safe", "cwe": None, "confidence": float(proba[idx_none]), "secondary": [],
            "p_vulnerable": p_vuln}


def _locate_evidence(pipe, block: Block, class_idx: int, base_p: float) -> tuple[int, str, float]:
    """Oclusión de líneas: la línea cuya eliminación más reduce P(clase) es la evidencia principal."""
    lines = block.lines
    if len(lines) == 1:
        return lines[0][0], lines[0][1].strip(), base_p
    variants = []
    for k in range(len(lines)):
        variants.append(clean_code("\n".join(t for j, (_, t) in enumerate(lines) if j != k)))
    probs = pipe.predict_proba(variants)[:, class_idx]
    drops = base_p - probs
    # no elegir líneas de contexto puro (decoradores de clase) si hay alternativas con caída similar
    k = int(np.argmax(drops))
    return lines[k][0], lines[k][1].strip(), float(drops[k])


def _top_terms(pipe, code: str, class_idx: int, n: int = 6) -> list[str]:
    """Términos con mayor contribución (peso del modelo x valor de la característica)."""
    clf = pipe.named_steps["clf"]
    feats = pipe.named_steps["features"]
    x = feats.transform([code])
    x = x.toarray()[0] if hasattr(x, "toarray") else np.asarray(x)[0]
    weights = None
    if hasattr(clf, "coef_"):
        weights = clf.coef_[class_idx]
    elif hasattr(clf, "calibrated_classifiers_"):
        ests = [c.estimator for c in clf.calibrated_classifiers_ if hasattr(c.estimator, "coef_")]
        if ests:
            weights = np.mean([e.coef_[class_idx] for e in ests], axis=0)
    elif hasattr(clf, "feature_importances_"):
        weights = clf.feature_importances_
    elif hasattr(clf, "feature_log_prob_"):
        weights = clf.feature_log_prob_[class_idx] - clf.feature_log_prob_.mean(axis=0)
    if weights is None:
        return []
    contrib = x * weights
    names = _feature_names(pipe)
    top = np.argsort(contrib)[::-1][:n]
    return [names[i] for i in top if contrib[i] > 0]


def _feature_names(pipe) -> list[str]:
    cache = getattr(pipe, "_vm_feature_names", None)
    if cache is None:
        from vulnminer.features import feature_names
        cache = feature_names(pipe.named_steps["features"])
        pipe._vm_feature_names = cache
    return cache


def estimate_severity(cwe: str, block: Block) -> tuple[str, str]:
    base = CWE_CATALOG[cwe]["severity"]
    level = SEVERITY_ORDER.index(base)
    reasons = [CWE_CATALOG[cwe]["severity_justification"]]
    low_file = block.file.lower()
    if any(k in low_file for k in (".example", ".sample", "example.", "sample", "template")):
        level -= 1
        reasons.append("Se reduce un nivel: el archivo es una plantilla/ejemplo, no configuración desplegada.")
    if any(f"/{k}/" in f"/{low_file}" for k in ("test", "tests", "__tests__", "spec", "e2e", "fixtures")) or ".spec." in low_file or "test_" in low_file:
        level -= 1
        reasons.append("Se reduce un nivel: el código pertenece a pruebas automatizadas.")
    code = block.code
    if cwe in {"CWE-639", "CWE-285", "CWE-915", "CWE-770"} and FEATURE_PATTERNS["auth_dependency"].search(code) is None \
            and FEATURE_PATTERNS["route_definition"].search(code):
        level += 1
        reasons.append("Se eleva un nivel: el endpoint no muestra ningún mecanismo de autenticación.")
    level = max(0, min(level, len(SEVERITY_ORDER) - 1))
    return SEVERITY_ORDER[level], " ".join(reasons)


def predict_blocks(blocks: list[Block], pipeline, standards: set[str], min_confidence: float = 0.55,
                   review_threshold: float = 0.75, secondary_threshold: float = 0.20,
                   include_review: bool = True) -> list[dict]:
    if not blocks:
        return []
    classes = list(pipeline.classes_)
    codes = [clean_code(b.code) for b in blocks]
    probas = pipeline.predict_proba(codes)
    use_2025 = "owasp2025" in standards
    use_api = "api2023" in standards

    findings, seen = [], set()
    for block, code, proba in zip(blocks, codes, probas):
        d = decide(proba, classes, min_confidence, review_threshold, secondary_threshold)
        if d["decision"] == "safe" or (d["decision"] == "review" and not include_review):
            continue
        if d["decision"] == "classified":
            block_cwes = [d["cwe"]] + [c for c in d["secondary"] if c != d["cwe"]]
            # Multietiqueta: cada CWE con evidencia suficiente genera su propio hallazgo con su propia
            # línea de evidencia; las categorías OWASP de ambos estándares se derivan de la tabla CWE->OWASP.
            for rank, cwe in enumerate(block_cwes):
                cidx = classes.index(cwe)
                p_c = float(proba[cidx])
                corroborated = [f for f in CORROBORATING_FEATURES.get(cwe, []) if FEATURE_PATTERNS[f].search(block.code)]
                if rank > 0 and not corroborated:
                    continue  # etiqueta secundaria solo si hay evidencia estática que la respalde
                line, evidence_line, drop = _locate_evidence(pipeline, block, cidx, p_c)
                key = (block.file, line, cwe)
                if key in seen:
                    continue
                seen.add(key)
                meta = CWE_CATALOG[cwe]
                owasp25, api23 = meta["owasp_2025"], meta["owasp_api_2023"]
                severity, sev_just = estimate_severity(cwe, block)
                manual = meta["manual_review"] or bool(set(api23) & {"API1:2023", "API5:2023", "API6:2023"})
                status = "Requiere verificación manual / prueba dinámica" if manual else "Requiere verificación"
                findings.append({
                    "service": block.service,
                    "file": block.file,
                    "line": line,
                    "block_start_line": block.start_line,
                    "language": block.language,
                    "artifact_type": block.artifact_type,
                    "cwe_id": cwe,
                    "label_rank": "principal" if rank == 0 else "secundaria",
                    "secondary_cwes": [c for c in block_cwes if c != cwe],
                    "owasp_2025": owasp25 if use_2025 else [],
                    "owasp_2025_names": [OWASP_2025[c] for c in owasp25] if use_2025 else [],
                    "owasp_api_2023": api23 if use_api else [],
                    "owasp_api_2023_names": [OWASP_API_2023[c] for c in api23] if use_api else [],
                    "problem": meta["name"],
                    "evidence": {
                        "line": line,
                        "line_text": evidence_line[:300],
                        "snippet": block.code[:1500],
                        "snippet_start_line": block.start_line,
                        "occlusion_drop": round(drop, 3),
                        "model_top_terms": _top_terms(pipeline, code, cidx),
                        "static_indicators": corroborated,
                    },
                    "confidence": round(p_c, 3),
                    "probability_vulnerable": round(float(d["p_vulnerable"]), 3),
                    "severity": severity,
                    "severity_justification": sev_just,
                    "remediation": meta["remediation"],
                    "finding_type": "Potencial",
                    "status": status,
                    "corroborated_by_static_indicator": bool(corroborated),
                })
        else:
            key = (block.file, block.start_line, "REVIEW")
            if key in seen:
                continue
            seen.add(key)
            cands = [{"cwe": c, "name": CWE_CATALOG[c]["name"], "probability": round(p, 3)} for c, p in d["candidates"]]
            findings.append({
                "service": block.service,
                "file": block.file,
                "line": block.start_line,
                "block_start_line": block.start_line,
                "language": block.language,
                "artifact_type": block.artifact_type,
                "cwe_id": None,
                "secondary_cwes": [],
                "owasp_2025": [],
                "owasp_2025_names": [],
                "owasp_api_2023": [],
                "owasp_api_2023_names": [],
                "problem": "Patrón sospechoso sin evidencia suficiente para asignar una categoría",
                "evidence": {
                    "line": block.start_line,
                    "line_text": block.lines[0][1].strip()[:300],
                    "snippet": block.code[:1500],
                    "snippet_start_line": block.start_line,
                    "candidates": cands,
                    "model_top_terms": [],
                    "static_indicators": [],
                },
                "confidence": round(float(d["confidence"]), 3),
                "probability_vulnerable": round(float(d["p_vulnerable"]), 3),
                "severity": "Por determinar",
                "severity_justification": "No se asigna severidad hasta que un analista confirme la categoría.",
                "remediation": "Revisar manualmente el fragmento; candidatos del modelo: "
                               + ", ".join(f"{c['cwe']} ({c['probability']})" for c in cands),
                "finding_type": "Potencial",
                "status": "Pendiente de revisión",
                "corroborated_by_static_indicator": False,
            })

    sev_rank = {s: i for i, s in enumerate(["Crítica", "Alta", "Media", "Baja", "Por determinar"])}
    findings.sort(key=lambda f: (sev_rank.get(f["severity"], 9), -f["confidence"], f["service"], f["file"], f["line"]))
    for i, f in enumerate(findings, 1):
        f["id"] = f"VM-{i:03d}"
    return [{"id": f.pop("id"), **f} for f in findings]
