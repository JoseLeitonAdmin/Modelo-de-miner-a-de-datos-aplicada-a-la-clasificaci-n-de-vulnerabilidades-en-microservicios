import json
from datetime import datetime
from pathlib import Path
from jinja2 import Template

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <title>Reporte de Seguridad VulnMiner - {{ project }}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; margin: 2rem; background: #f8fafc; color: #1e293b; }
    .header { background: #0f172a; color: #f8fafc; padding: 1.5rem 2rem; border-radius: 10px; margin-bottom: 1.5rem; }
    .stats { display: grid; grid-template-columns: repeat(3, 1fr); gap: 1rem; margin-bottom: 1.5rem; }
    .card { background: white; padding: 1rem 1.5rem; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
    .card h3 { margin: 0; font-size: 0.9rem; color: #64748b; }
    .card p { margin: 0.4rem 0 0; font-size: 1.8rem; font-weight: bold; }
    .filters { margin-bottom: 1rem; display: flex; gap: 1rem; }
    select { padding: 0.5rem; border-radius: 6px; border: 1px solid #cbd5e1; }
    table { width: 100%; border-collapse: collapse; background: white; border-radius: 8px; overflow: hidden; box-shadow: 0 1px 3px rgba(0,0,0,0.1); }
    th, td { padding: 0.9rem; text-align: left; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
    th { background: #1e293b; color: white; font-size: 0.85rem; }
    .badge { padding: 0.25rem 0.6rem; border-radius: 999px; font-size: 0.78rem; font-weight: 600; display: inline-block; }
    .Alta { background: #fee2e2; color: #991b1b; }
    .Media { background: #fef3c7; color: #92400e; }
    .owasp { background: #e0e7ff; color: #3730a3; margin-bottom: 0.2rem; }
    pre { background: #0f172a; color: #e2e8f0; padding: 0.6rem; border-radius: 6px; font-size: 0.8rem; overflow-x: auto; max-width: 340px; }
  </style>
</head>
<body>
  <div class="header">
    <h1>VULNMINER - Reporte de Seguridad en Microservicios</h1>
    <p>Proyecto: <strong>{{ project }}</strong> | Fecha: {{ timestamp }} | Estándares: OWASP Top 10:2025 &amp; OWASP API Security Top 10:2023</p>
  </div>

  <div class="stats">
    <div class="card"><h3>Microservicios Identificados</h3><p>{{ services_count }}</p></div>
    <div class="card"><h3>Archivos Analizados</h3><p>{{ files_count }}</p></div>
    <div class="card"><h3>Hallazgos Potenciales</h3><p>{{ findings|length }}</p></div>
  </div>

  <div class="filters">
    <select id="serviceFilter" onchange="filterTable()">
      <option value="">Todos los microservicios</option>
      {% for svc in services %}<option value="{{ svc }}">{{ svc }}</option>{% endfor %}
    </select>
    <select id="severityFilter" onchange="filterTable()">
      <option value="">Todas las severidades</option>
      <option value="Alta">Alta</option>
      <option value="Media">Media</option>
    </select>
  </div>

  <table id="findingsTable">
    <thead>
      <tr>
        <th>ID / Ubicación</th>
        <th>Clasificación OWASP / CWE</th>
        <th>Problema y Evidencia</th>
        <th>Severidad / Confianza</th>
        <th>Remediación y Estado</th>
      </tr>
    </thead>
    <tbody>
      {% for f in findings %}
      <tr data-service="{{ f.service }}" data-severity="{{ f.severity }}">
        <td><strong>{{ f.id }}</strong><br/>Servicio: <code>{{ f.service }}</code><br/>Archivo: <code>{{ f.file }}:{{ f.line }}</code></td>
        <td>
          <span class="badge owasp">{{ f.owasp_2025 }}</span><br/>
          <span class="badge owasp">{{ f.owasp_api_2023 }}</span><br/>
          <small>CWE: {{ f.cwe_id }}</small>
        </td>
        <td><strong>{{ f.problem }}</strong><pre>{{ f.evidence }}</pre></td>
        <td>
          <span class="badge {{ f.severity }}">{{ f.severity }}</span><br/>
          <small>{{ f.severity_justification }}</small><br/><br/>
          <strong>Confianza ML:</strong> {{ f.confidence }}
        </td>
        <td>{{ f.remediation }}<br/><br/><em>Estado: {{ f.status }}</em></td>
      </tr>
      {% endfor %}
    </tbody>
  </table>

  <script>
    function filterTable() {
      const svc = document.getElementById("serviceFilter").value;
      const sev = document.getElementById("severityFilter").value;
      document.querySelectorAll("#findingsTable tbody tr").forEach(row => {
        const matchSvc = !svc || row.dataset.service === svc;
        const matchSev = !sev || row.dataset.severity === sev;
        row.style.display = (matchSvc && matchSev) ? "" : "none";
      });
    }
  </script>
</body>
</html>
"""

def export_reports(summary: dict, findings: list[dict], output_dir: Path, formats: set[str]) -> list[Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    generated = []

    if "json" in formats:
        json_path = output_dir / "analisis.json"
        payload = {
            "metadata": summary,
            "not_evaluated_categories": [
                "A03:2025", "A06:2025", "A08:2025", "A09:2025", "A10:2025",
                "API3:2023", "API4:2023", "API5:2023", "API6:2023", "API9:2023", "API10:2023"
            ],
            "findings": findings
        }
        json_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        generated.append(json_path)

    if "html" in formats:
        html_path = output_dir / "analisis.html"
        services = sorted({f["service"] for f in findings})
        rendered = Template(HTML_TEMPLATE).render(
            project=summary["project"],
            timestamp=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            services_count=summary["services_count"],
            files_count=summary["files_count"],
            services=services,
            findings=findings
        )
        html_path.write_text(rendered, encoding="utf-8")
        generated.append(html_path)

    return generated