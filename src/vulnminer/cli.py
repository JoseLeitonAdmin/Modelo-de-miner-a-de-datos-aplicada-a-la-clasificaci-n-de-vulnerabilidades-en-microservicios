"""Interfaz de línea de comandos de VulnMiner.

    cd proyecto-microservicios
    vulnminer scan . --standards owasp2025,api2023 --format json,html --output ./reportes
"""
from __future__ import annotations

import json
import time
from datetime import datetime
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from vulnminer import __version__
from vulnminer.catalog import coverage_table
from vulnminer.predictor import DEFAULT_MODEL, load_trained_pipeline, predict_blocks
from vulnminer.reporter import build_summary, export_reports
from vulnminer.scanner import scan_project

app = typer.Typer(help="VulnMiner: clasificación de vulnerabilidades OWASP en microservicios mediante minería de datos (sin LLM).",
                  add_completion=False, no_args_is_help=True)
console = Console(highlight=False)
SEP = "-" * 40
SEP2 = "=" * 40
VALID_STANDARDS = {"owasp2025", "api2023"}
VALID_FORMATS = {"json", "html"}


def _model_card(model_path: Path | None) -> dict:
    card_path = (Path(model_path).parent if model_path else DEFAULT_MODEL.parent) / "model_card.json"
    if card_path.exists():
        return json.loads(card_path.read_text(encoding="utf-8"))
    return {"model_name": "desconocido"}


@app.command()
def scan(
    target: Path = typer.Argument(Path("."), help="Directorio raíz del proyecto de microservicios."),
    standards: str = typer.Option("owasp2025,api2023", "--standards", "-s", help="Estándares: owasp2025, api2023."),
    format: str = typer.Option("json,html", "--format", "-f", help="Formatos de reporte: json, html."),
    output: Path = typer.Option(Path("./reportes"), "--output", "-o", help="Directorio de salida de los reportes."),
    model: Path = typer.Option(None, "--model", help="Ruta alternativa al pipeline .joblib entrenado."),
    min_confidence: float = typer.Option(0.55, "--min-confidence", help="Probabilidad mínima para asignar una categoría."),
    review_threshold: float = typer.Option(0.75, "--review-threshold", help="P(vulnerable) mínima para marcar 'Pendiente de revisión'."),
    include_tests: bool = typer.Option(False, "--include-tests", help="Analizar también archivos de pruebas."),
    no_review: bool = typer.Option(False, "--no-review", help="Omitir hallazgos pendientes de revisión."),
    details: bool = typer.Option(True, "--details/--summary-only", help="Mostrar cada hallazgo en consola."),
    fail_on: str = typer.Option("", "--fail-on", help="Código de salida 2 si hay hallazgos de esta severidad o mayor (Alta, Crítica...). Útil en CI."),
):
    """Analiza un proyecto de microservicios con el modelo entrenado y genera reportes JSON/HTML."""
    t0 = time.time()
    root = target.resolve()
    if not root.is_dir():
        console.print(f"[red]Error: el directorio {root} no existe.[/red]")
        raise typer.Exit(code=1)
    std = {s.strip().lower() for s in standards.split(",") if s.strip()}
    fmt = {f.strip().lower() for f in format.split(",") if f.strip()}
    if not std <= VALID_STANDARDS or not fmt <= VALID_FORMATS:
        console.print(f"[red]Valores no válidos. Estándares: {sorted(VALID_STANDARDS)}; formatos: {sorted(VALID_FORMATS)}[/red]")
        raise typer.Exit(code=1)

    try:
        pipeline = load_trained_pipeline(model)
    except FileNotFoundError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1)
    card = _model_card(model)

    out_dir = output if output.is_absolute() else (Path.cwd() / output)
    services, blocks = scan_project(root, include_tests=include_tests)
    blocks = [b for b in blocks if not (root / b.file).resolve().is_relative_to(out_dir.resolve())]
    findings = predict_blocks(blocks, pipeline, std, min_confidence=min_confidence,
                              review_threshold=review_threshold, include_review=not no_review)
    real_services = [s for s in services if s.name != "(infraestructura)"]
    files_count = sum(len(s.files) for s in services)

    console.print(SEP2)
    console.print("[bold]VULNMINER - SECURITY SCAN[/bold]")
    console.print(SEP2)
    console.print(f"\nProyecto: [bold]{root.name}[/bold]\n")
    console.print(f"Microservicios identificados: [bold]{len(real_services)}[/bold]")
    for s in real_services:
        console.print(f"  - {s.name} ({', '.join(sorted(s.technologies)) or 'tecnología no identificada'})")
    console.print(f"Archivos analizados: [bold]{files_count}[/bold]")
    console.print(f"Fragmentos clasificados por el modelo: {len(blocks)}")
    console.print(f"Modelo: {card.get('model_name')} | Estándares: {', '.join(sorted(std))}")
    pending = sum(1 for f in findings if not f["cwe_id"])
    console.print(f"Hallazgos potenciales: [bold yellow]{len(findings)}[/bold yellow] "
                  f"({len(findings) - pending} clasificados, {pending} pendientes de revisión)\n")

    if details:
        for f in findings:
            console.print(SEP)
            console.print(f"[bold]HALLAZGO {f['id']}[/bold]")
            console.print(SEP)
            console.print(f"Servicio: {f['service']}")
            console.print(f"Archivo: {f['file']}")
            console.print(f"Linea: {f['line']}")
            if f["cwe_id"]:
                if "owasp2025" in std:
                    console.print(f"OWASP Top 10: [cyan]{', '.join(f['owasp_2025']) or 'No aplica'}[/cyan]")
                if "api2023" in std:
                    console.print(f"OWASP API: [cyan]{', '.join(f['owasp_api_2023']) or 'No aplica'}[/cyan]")
                console.print(f"CWE: {f['cwe_id']}" + (f" (secundarios: {', '.join(f['secondary_cwes'])})" if f["secondary_cwes"] else ""))
            else:
                console.print("OWASP: [magenta]Pendiente de revisión (evidencia insuficiente para asignar categoría)[/magenta]")
            console.print(f"Problema potencial:\n{f['problem']}")
            console.print(f"Evidencia: [dim]{f['evidence']['line_text'][:110]}[/dim]")
            console.print(f"Confianza del modelo: {f['confidence']:.2f}")
            console.print(f"Severidad estimada: [bold]{f['severity']}[/bold]")
            console.print(f"Estado: {f['status']}\n")

    summary = build_summary(findings, [s.to_dict(root) for s in services])
    table = Table(title="Resumen por microservicio", show_lines=False)
    for col in ("Microservicio", "Hallazgos", "Crítica", "Alta", "Media", "Baja", "Pendientes"):
        table.add_column(col)
    for name, c in summary["by_service"].items():
        table.add_row(name, str(c.get("total", 0)), str(c.get("Crítica", 0)), str(c.get("Alta", 0)),
                      str(c.get("Media", 0)), str(c.get("Baja", 0)), str(c.get("Por determinar", 0)))
    console.print(table)
    cats = {**summary["by_owasp_2025"], **summary["by_owasp_api_2023"]}
    console.print("Categorías detectadas: " + (", ".join(f"{k}={v}" for k, v in cats.items() if v) or "ninguna"))

    metadata = {
        "tool": "VulnMiner",
        "tool_version": __version__,
        "project": root.name,
        "root": str(root),
        "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "standards": sorted(std),
        "services_count": len(real_services),
        "files_count": files_count,
        "blocks_count": len(blocks),
        "duration_seconds": round(time.time() - t0, 2),
        "thresholds": {"min_confidence": min_confidence, "review_threshold": review_threshold},
        "model": {"name": card.get("model_name"), "validation_f1_macro": card.get("validation_f1_macro"),
                  "test_f1_macro": card.get("test_f1_macro"), "trained_at": card.get("trained_at")},
        "disclaimer": "Hallazgos potenciales generados por un modelo de aprendizaje supervisado; requieren verificación. "
                      "La confianza del modelo no equivale a la severidad.",
    }
    generated = export_reports(metadata, [s.to_dict(root) for s in services], findings, out_dir, fmt)
    console.print(f"\n{SEP}\n[bold green]REPORTES GENERADOS[/bold green]\n{SEP}")
    for g in generated:
        try:
            console.print(str(g.relative_to(Path.cwd())))
        except ValueError:
            console.print(str(g))
    console.print(SEP2)

    if fail_on:
        order = ["Baja", "Media", "Alta", "Crítica"]
        if fail_on not in order:
            console.print(f"[red]--fail-on debe ser uno de {order}[/red]")
            raise typer.Exit(code=1)
        if any(f["severity"] in order[order.index(fail_on):] for f in findings):
            raise typer.Exit(code=2)


@app.command()
def catalog():
    """Muestra las 20 categorías OWASP, los CWE que cubre el modelo y su estado de evaluación."""
    table = Table(title="Catálogo OWASP Top 10:2025 + OWASP API Security Top 10:2023")
    for col in ("Código", "Categoría", "CWE", "Estado"):
        table.add_column(col)
    for r in coverage_table():
        table.add_row(r["code"], r["name"], ", ".join(r["cwes"]) or "—", r["status"])
    console.print(table)


@app.command()
def info(model: Path = typer.Option(None, "--model", help="Ruta alternativa al pipeline .joblib.")):
    """Muestra la ficha del modelo entrenado (algoritmo, hiperparámetros y métricas)."""
    console.print_json(json.dumps(_model_card(model), ensure_ascii=False))


if __name__ == "__main__":
    app()
