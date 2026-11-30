from pathlib import Path
import typer
from rich.console import Console
from rich.panel import Panel
from vulnminer.scanner import discover_microservices, iter_target_files, extract_code_blocks
from vulnminer.predictor import load_trained_pipeline, predict_blocks
from vulnminer.reporter import export_reports

app = typer.Typer(help="VulnMiner: Clasificador ML de vulnerabilidades OWASP en microservicios.")
console = Console()

@app.callback()
def main():
    """Herramienta CLI de análisis de seguridad en microservicios."""
    pass

@app.command()
def scan(
    target: Path = typer.Argument(Path("."), help="Directorio raíz del proyecto de microservicios."),
    standards: str = typer.Option("owasp2025,api2023", "--standards", help="Estándares OWASP separados por coma."),
    format: str = typer.Option("json,html", "--format", help="Formatos de salida: json, html."),
    output: Path = typer.Option(Path("./reportes"), "--output", help="Directorio de salida para reportes."),
    model: Path = typer.Option(None, "--model", help="Ruta opcional al archivo .joblib del modelo.")
):
    """Analiza un proyecto de microservicios usando el modelo entrenado y genera reportes."""
    root = target.resolve()
    if not root.exists() or not root.is_dir():
        console.print(f"[red]Error: El directorio {root} no existe.[/red]")
        raise typer.Exit(code=1)

    selected_standards = {s.strip().lower() for s in standards.split(",") if s.strip()}
    selected_formats = {f.strip().lower() for f in format.split(",") if f.strip()}

    pipeline = load_trained_pipeline(model)
    services = discover_microservices(root)

    all_blocks = []
    total_files = 0
    for svc_name, svc_path in services:
        files = iter_target_files(svc_path)
        total_files += len(files)
        for f in files:
            all_blocks.extend(extract_code_blocks(f, svc_name, svc_path))

    findings = predict_blocks(all_blocks, pipeline, selected_standards)

    console.print(Panel.fit(
        f"[bold cyan]VULNMINER SECURITY SCAN[/bold cyan]\n"
        f"Proyecto: [bold]{root.name}[/bold]\n"
        f"Microservicios identificados: [bold]{len(services)}[/bold] ({', '.join(s[0] for s in services)})\n"
        f"Archivos analizados: [bold]{total_files}[/bold]\n"
        f"Hallazgos potenciales: [bold yellow]{len(findings)}[/bold yellow]",
        border_style="cyan"
    ))

    for f in findings:
        console.print(f"\n[bold red]{f['id']}[/bold red]")
        console.print("=" * 35)
        console.print(f"Servicio: [bold]{f['service']}[/bold]")
        console.print(f"Archivo:  {f['file']} (Línea {f['line']})")
        console.print(f"OWASP Top 10: [cyan]{f['owasp_2025']}[/cyan] | OWASP API: [cyan]{f['owasp_api_2023']}[/cyan] | CWE: {f['cwe_id']}")
        console.print(f"Problema potencial: [bold]{f['problem']}[/bold]")
        console.print(f"Confianza del modelo: {f['confidence']} | Severidad estimada: [bold]{f['severity']}[/bold]")
        console.print(f"Estado: {f['status']}")

    summary = {
        "project": root.name,
        "services_count": len(services),
        "services": [s[0] for s in services],
        "files_count": total_files,
        "findings_count": len(findings)
    }
    generated_files = export_reports(summary, findings, output, selected_formats)

    console.print("\n[bold green]REPORTES GENERADOS[/bold green]")
    for g in generated_files:
        console.print(f"  -> {g}")

if __name__ == "__main__":
    app()