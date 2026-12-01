"""Generación de reportes JSON y HTML (examinables por microservicio y por categoría)."""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path

from jinja2 import Environment, select_autoescape

from vulnminer.catalog import OWASP_2025, OWASP_API_2023, coverage_table


def build_summary(findings: list[dict], services: list[dict]) -> dict:
    by_service = defaultdict(lambda: Counter())
    for f in findings:
        by_service[f["service"]][f["severity"]] += 1
        by_service[f["service"]]["total"] += 1
    cat_2025 = Counter(c for f in findings for c in f["owasp_2025"])
    cat_api = Counter(c for f in findings for c in f["owasp_api_2023"])
    return {
        "total_findings": len(findings),
        "classified": sum(1 for f in findings if f["cwe_id"]),
        "pending_review": sum(1 for f in findings if not f["cwe_id"]),
        "by_severity": dict(Counter(f["severity"] for f in findings)),
        "by_service": {s["name"]: dict(by_service.get(s["name"], {})) for s in services},
        "by_cwe": dict(Counter(f["cwe_id"] or "Pendiente de revisión" for f in findings)),
        "by_owasp_2025": {c: cat_2025.get(c, 0) for c in OWASP_2025},
        "by_owasp_api_2023": {c: cat_api.get(c, 0) for c in OWASP_API_2023},
    }


def export_reports(metadata: dict, services: list[dict], findings: list[dict], output_dir: Path,
                   formats: set[str]) -> list[Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    summary = build_summary(findings, services)
    coverage = coverage_table()
    generated = []
    if "json" in formats:
        path = output_dir / "analisis.json"
        payload = {
            "metadata": metadata,
            "services": services,
            "summary": summary,
            "owasp_coverage": coverage,
            "findings": findings,
        }
        path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        generated.append(path)
    if "html" in formats:
        path = output_dir / "analisis.html"
        env = Environment(autoescape=select_autoescape(default=True, default_for_string=True))
        html = env.from_string(HTML_TEMPLATE).render(
            meta=metadata, services=services, summary=summary, findings=findings, coverage=coverage,
            owasp_2025=OWASP_2025, owasp_api=OWASP_API_2023,
        )
        path.write_text(html, encoding="utf-8")
        generated.append(path)
    return generated


HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>VulnMiner · {{ meta.project }}</title>
<style>
  :root { --green:#1b6b3a; --green2:#2e8b57; --bg:#f5f7f6; --ink:#1d2b24; --muted:#5f6f66; --line:#dfe6e2;
          --crit:#7f1d1d; --alta:#b42318; --media:#b54708; --baja:#2f6f4e; --rev:#475467; }
  * { box-sizing: border-box; }
  body { margin:0; font-family: -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; background:var(--bg); color:var(--ink); }
  header { background: linear-gradient(90deg, var(--green), var(--green2)); color:#fff; padding:22px 32px; }
  header h1 { margin:0 0 4px; font-size:22px; }
  header p { margin:2px 0; opacity:.92; font-size:13px; }
  main { padding:24px 32px; max-width:1400px; margin:auto; }
  h2 { font-size:17px; margin:28px 0 10px; color:var(--green); border-bottom:2px solid var(--line); padding-bottom:4px; }
  .cards { display:grid; grid-template-columns: repeat(auto-fit, minmax(170px,1fr)); gap:12px; }
  .card { background:#fff; border:1px solid var(--line); border-radius:10px; padding:14px 16px; }
  .card .k { font-size:12px; color:var(--muted); }
  .card .v { font-size:26px; font-weight:700; margin-top:4px; }
  table { width:100%; border-collapse:collapse; background:#fff; border:1px solid var(--line); border-radius:8px; overflow:hidden; font-size:13px; }
  th, td { padding:8px 10px; border-bottom:1px solid var(--line); text-align:left; vertical-align:top; }
  th { background:#eef3f0; font-weight:600; }
  .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:11.5px; font-weight:600; margin:1px 2px 1px 0; }
  .sev-Crítica { background:#fde2e2; color:var(--crit); } .sev-Alta { background:#fee4e2; color:var(--alta); }
  .sev-Media { background:#fef0c7; color:var(--media); } .sev-Baja { background:#dcf1e4; color:var(--baja); }
  .sev-Por { background:#eaecf0; color:var(--rev); }
  .owasp { background:#e3efe8; color:var(--green); } .api { background:#e6edf7; color:#1f4e8c; } .cwe { background:#f2f4f7; color:#344054; }
  .st-ok { color:var(--baja); font-weight:600; } .st-partial { color:var(--media); font-weight:600; } .st-no { color:var(--rev); font-weight:600; }
  .filters { display:flex; flex-wrap:wrap; gap:10px; margin:6px 0 14px; }
  select, input { padding:7px 9px; border:1px solid #c9d3cd; border-radius:7px; font-size:13px; background:#fff; }
  .finding { background:#fff; border:1px solid var(--line); border-left:5px solid var(--rev); border-radius:10px; padding:14px 18px; margin-bottom:12px; }
  .finding.s-Crítica { border-left-color:var(--crit);} .finding.s-Alta { border-left-color:var(--alta);} .finding.s-Media { border-left-color:var(--media);} .finding.s-Baja { border-left-color:var(--baja);}
  .finding h3 { margin:0 0 6px; font-size:15px; }
  .meta { font-size:12.5px; color:var(--muted); margin-bottom:8px; }
  .grid2 { display:grid; grid-template-columns: 1fr 1fr; gap:14px; }
  @media (max-width: 900px) { .grid2 { grid-template-columns: 1fr; } }
  pre { background:#0f1f17; color:#d7e4dc; padding:10px; border-radius:8px; font-size:12px; overflow-x:auto; margin:6px 0; line-height:1.45; }
  pre .hl { background:#5b3a00; color:#ffe7b3; display:block; }
  .label { font-size:12px; font-weight:600; color:var(--muted); text-transform:uppercase; letter-spacing:.3px; margin-top:8px; }
  .status { display:inline-block; margin-top:8px; padding:4px 10px; border-radius:6px; background:#fff4e5; color:#93370d; font-weight:600; font-size:12.5px; }
  .muted { color:var(--muted); font-size:12px; }
  footer { text-align:center; color:var(--muted); font-size:12px; padding:24px; }
</style>
</head>
<body>
<header>
  <h1>VulnMiner · Reporte de seguridad de microservicios</h1>
  <p>Proyecto: <strong>{{ meta.project }}</strong> · Fecha: {{ meta.timestamp }} · Estándares: {{ meta.standards|join(", ") }}</p>
  <p>Modelo: {{ meta.model.name }} (F1 macro validación {{ meta.model.validation_f1_macro }}) · Aprendizaje supervisado · Sin LLM</p>
</header>
<main>
  <div class="cards">
    <div class="card"><div class="k">Microservicios identificados</div><div class="v">{{ meta.services_count }}</div></div>
    <div class="card"><div class="k">Archivos analizados</div><div class="v">{{ meta.files_count }}</div></div>
    <div class="card"><div class="k">Fragmentos clasificados</div><div class="v">{{ meta.blocks_count }}</div></div>
    <div class="card"><div class="k">Hallazgos potenciales</div><div class="v">{{ summary.total_findings }}</div></div>
    <div class="card"><div class="k">Pendientes de revisión</div><div class="v">{{ summary.pending_review }}</div></div>
    {% for s in ["Crítica","Alta","Media","Baja"] %}<div class="card"><div class="k">Severidad {{ s }}</div><div class="v"><span class="badge sev-{{ s }}">{{ summary.by_severity.get(s, 0) }}</span></div></div>{% endfor %}
  </div>

  <h2>Resultados por microservicio</h2>
  <table>
    <tr><th>Microservicio</th><th>Ruta</th><th>Lenguajes</th><th>Tecnologías</th><th>Archivos</th><th>Hallazgos</th><th>Crítica</th><th>Alta</th><th>Media</th><th>Baja</th><th>Pendientes</th></tr>
    {% for s in services %}{% set c = summary.by_service.get(s.name, {}) %}
    <tr><td><strong>{{ s.name }}</strong></td><td><code>{{ s.path }}</code></td><td>{{ s.languages|join(", ") or "—" }}</td><td>{{ s.technologies|join(", ") or "—" }}</td>
      <td>{{ s.files_analyzed }}</td><td><strong>{{ c.get("total", 0) }}</strong></td><td>{{ c.get("Crítica", 0) }}</td><td>{{ c.get("Alta", 0) }}</td><td>{{ c.get("Media", 0) }}</td><td>{{ c.get("Baja", 0) }}</td><td>{{ c.get("Por determinar", 0) }}</td></tr>
    {% endfor %}
  </table>

  <h2>Resultados por categoría OWASP (catálogo completo de 20 categorías)</h2>
  <table>
    <tr><th>Estándar</th><th>Código</th><th>Categoría</th><th>CWE cubiertos por el modelo</th><th>Estado de evaluación</th><th>Hallazgos</th></tr>
    {% for r in coverage %}
    <tr><td>{{ "Top 10:2025" if r.code.startswith("A") else "API Top 10:2023" }}</td><td><span class="badge {{ 'owasp' if r.code.startswith('A') else 'api' }}">{{ r.code }}</span></td><td>{{ r.name }}</td>
      <td>{{ r.cwes|join(", ") or "—" }}</td>
      <td><span class="{{ 'st-ok' if r.status == 'Evaluada' else ('st-partial' if r.status == 'Evaluada parcialmente' else 'st-no') }}">{{ r.status }}</span>{% if r.note %}<div class="muted">{{ r.note }}</div>{% endif %}</td>
      <td><strong>{{ summary.by_owasp_2025.get(r.code, summary.by_owasp_api_2023.get(r.code, 0)) }}</strong></td></tr>
    {% endfor %}
  </table>

  <h2>Hallazgos</h2>
  <div class="filters">
    <select id="fService"><option value="">Todos los microservicios</option>{% for s in services %}<option>{{ s.name }}</option>{% endfor %}</select>
    <select id="fCat"><option value="">Todas las categorías</option>{% for c in owasp_2025 %}<option>{{ c }}</option>{% endfor %}{% for c in owasp_api %}<option>{{ c }}</option>{% endfor %}<option value="REVIEW">Pendiente de revisión</option></select>
    <select id="fSev"><option value="">Todas las severidades</option><option>Crítica</option><option>Alta</option><option>Media</option><option>Baja</option><option>Por determinar</option></select>
    <input id="fText" placeholder="Buscar archivo o texto…">
    <span class="muted" id="fCount"></span>
  </div>
  {% for f in findings %}
  <div class="finding s-{{ f.severity }}" data-service="{{ f.service }}" data-severity="{{ f.severity }}"
       data-cats="{{ (f.owasp_2025 + f.owasp_api_2023)|join(' ') if f.cwe_id else 'REVIEW' }}">
    <h3>{{ f.id }} · {{ f.problem }}</h3>
    <div class="meta">Servicio <strong>{{ f.service }}</strong> · <code>{{ f.file }}</code> · línea {{ f.line }} · {{ f.language }}</div>
    <div>
      {% for c in f.owasp_2025 %}<span class="badge owasp" title="{{ owasp_2025[c] }}">{{ c }}</span>{% endfor %}
      {% for c in f.owasp_api_2023 %}<span class="badge api" title="{{ owasp_api[c] }}">{{ c }}</span>{% endfor %}
      {% if f.cwe_id %}<span class="badge cwe">{{ f.cwe_id }}</span>{% for c in f.secondary_cwes %}<span class="badge cwe">{{ c }} (secundario)</span>{% endfor %}{% else %}<span class="badge sev-Por">Sin categoría asignada</span>{% endif %}
      <span class="badge sev-{{ f.severity.split(' ')[0] }}">Severidad: {{ f.severity }}</span>
      <span class="badge cwe">Confianza del modelo: {{ "%.2f"|format(f.confidence) }}</span>
    </div>
    <div class="grid2">
      <div>
        <div class="label">Evidencia técnica</div>
        <pre>{% for ln in f.evidence.snippet.split("\n") %}{% set n = f.evidence.snippet_start_line %}<span class="{{ 'hl' if ln.strip() and ln.strip() == f.evidence.line_text else '' }}">{{ ln }}</span>
{% endfor %}</pre>
        {% if f.evidence.model_top_terms %}<div class="muted">Términos con mayor peso en la predicción: {{ f.evidence.model_top_terms|join(", ") }}</div>{% endif %}
        {% if f.evidence.static_indicators %}<div class="muted">Indicadores estáticos que corroboran: {{ f.evidence.static_indicators|join(", ") }}</div>{% endif %}
        {% if f.evidence.candidates %}<div class="muted">Candidatos del modelo: {% for c in f.evidence.candidates %}{{ c.cwe }} ({{ c.probability }}){% if not loop.last %}, {% endif %}{% endfor %}</div>{% endif %}
      </div>
      <div>
        <div class="label">Justificación de la severidad</div><div>{{ f.severity_justification }}</div>
        <div class="label">Recomendación de remediación</div><div>{{ f.remediation }}</div>
        <div class="status">Estado: {{ f.status }}</div>
        <div class="muted" style="margin-top:6px">Tipo: hallazgo {{ f.finding_type|lower }} (no confirmado). La confianza del modelo no equivale a la severidad.</div>
      </div>
    </div>
  </div>
  {% endfor %}
</main>
<footer>Generado por VulnMiner {{ meta.tool_version }} · ESPE · Desarrollo de Software Seguro · Laboratorio 1</footer>
<script>
  const sel = id => document.getElementById(id);
  function apply() {
    const s = sel("fService").value, c = sel("fCat").value, v = sel("fSev").value, t = sel("fText").value.toLowerCase();
    let n = 0;
    document.querySelectorAll(".finding").forEach(el => {
      const ok = (!s || el.dataset.service === s) && (!v || el.dataset.severity === v)
              && (!c || el.dataset.cats.split(" ").includes(c)) && (!t || el.textContent.toLowerCase().includes(t));
      el.style.display = ok ? "" : "none"; if (ok) n++;
    });
    sel("fCount").textContent = n + " hallazgo(s) visibles";
  }
  ["fService","fCat","fSev","fText"].forEach(id => sel(id).addEventListener("input", apply));
  apply();
</script>
</body>
</html>
"""
