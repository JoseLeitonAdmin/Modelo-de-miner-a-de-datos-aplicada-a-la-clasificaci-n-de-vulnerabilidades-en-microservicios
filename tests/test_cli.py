import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from vulnminer.cli import app
from vulnminer.predictor import DEFAULT_MODEL

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "proyecto-microservicios"
pytestmark = pytest.mark.skipif(not DEFAULT_MODEL.exists(), reason="modelo no entrenado")


def test_scan_generates_json_and_html(tmp_path):
    res = CliRunner().invoke(app, ["scan", str(EXAMPLE), "--output", str(tmp_path), "--summary-only"])
    assert res.exit_code == 0, res.output
    data = json.loads((tmp_path / "analisis.json").read_text(encoding="utf-8"))
    assert data["metadata"]["services_count"] == 4
    assert len(data["owasp_coverage"]) == 20
    assert data["findings"], "debería encontrar hallazgos en el proyecto de ejemplo"
    required = {"id", "service", "file", "line", "problem", "evidence", "owasp_2025", "owasp_api_2023", "cwe_id",
                "confidence", "severity", "severity_justification", "remediation", "status"}
    for f in data["findings"]:
        assert required <= set(f)
    html = (tmp_path / "analisis.html").read_text(encoding="utf-8")
    assert "<script>alert" not in html


def test_html_escapes_scanned_code(tmp_path):
    proj = tmp_path / "p" / "svc"
    proj.mkdir(parents=True)
    (proj / "requirements.txt").write_text("fastapi\n")
    (proj / "main.py").write_text(
        "import os\n\n@app.get('/x')\ndef x(q: str):\n    os.system('echo ' + q + '</pre><script>alert(1)</script>')\n")
    out = tmp_path / "out"
    res = CliRunner().invoke(app, ["scan", str(tmp_path / "p"), "--output", str(out), "--summary-only", "--min-confidence", "0.05", "--review-threshold", "0.05"])
    assert res.exit_code == 0, res.output
    assert "<script>alert(1)</script>" not in (out / "analisis.html").read_text(encoding="utf-8")


def test_catalog_command():
    res = CliRunner().invoke(app, ["catalog"])
    assert res.exit_code == 0 and "API9:2023" in res.output
