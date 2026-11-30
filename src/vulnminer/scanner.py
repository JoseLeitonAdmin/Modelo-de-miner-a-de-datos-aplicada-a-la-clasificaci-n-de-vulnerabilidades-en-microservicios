import re
from pathlib import Path

SERVICE_MARKERS = {"package.json", "pom.xml", "requirements.txt", "pyproject.toml", "Dockerfile"}
SUPPORTED_EXTENSIONS = {".py", ".ts", ".js", ".yml", ".yaml", ".env", ".properties"}
IGNORED_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", ".next", "reportes"}

def discover_microservices(root_path: Path) -> list[tuple[str, Path]]:
    """Detecta microservicios en subdirectorios de primer nivel buscando manifiestos."""
    services = []
    for entry in sorted(root_path.iterdir()):
        if entry.is_dir() and entry.name not in IGNORED_DIRS and not entry.name.startswith("."):
            has_marker = any((entry / marker).exists() for marker in SERVICE_MARKERS)
            has_src = (entry / "src").exists() or (entry / "app").exists()
            if has_marker or has_src:
                services.append((entry.name, entry))
    if not services:
        services.append((root_path.name, root_path))
    return services

def iter_target_files(service_path: Path) -> list[Path]:
    """Lista archivos de código fuente y configuración soportados dentro de un microservicio."""
    files = []
    for path in sorted(service_path.rglob("*")):
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        if path.is_file():
            if path.suffix.lower() in SUPPORTED_EXTENSIONS or path.name == "Dockerfile":
                files.append(path)
    return files

def extract_code_blocks(file_path: Path, service_name: str, service_root: Path) -> list[dict]:
    """Divide archivos en bloques lógicos (endpoints/funciones o bloques de configuración) conservando la línea inicial."""
    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return []

    lines = content.splitlines()
    if not lines:
        return []

    rel_path = str(file_path.relative_to(service_root))
    blocks = []

    # Archivos de configuración completos (YAML, Dockerfile, .env, properties)
    if file_path.suffix.lower() in {".yml", ".yaml", ".env", ".properties"} or file_path.name == "Dockerfile":
        blocks.append({
            "service": service_name,
            "file": rel_path,
            "line": 1,
            "code": "\n".join(lines[:60])
        })
        return blocks

    # Código fuente (.py, .ts, .js): segmentación por decoradores/funciones o ventanas
    func_pattern = re.compile(r'^\s*(@(app|router|Get|Post|Put|Patch|Delete|Module)|def\s+|async\s+def\s+|async\s+\w+\(|function\s+|export\s+function)')
    raw_starts = [i for i, line in enumerate(lines) if func_pattern.match(line)]
    starts = [s for idx, s in enumerate(raw_starts) if idx == 0 or s - raw_starts[idx - 1] > 2]

    if not starts:
        starts = list(range(0, len(lines), 15))

    for idx, start in enumerate(starts):
        end = starts[idx + 1] if idx + 1 < len(starts) else min(start + 20, len(lines))
        end = min(end, start + 22)
        snippet = "\n".join(lines[start:end]).strip()
        if len(snippet) >= 25:
            blocks.append({
                "service": service_name,
                "file": rel_path,
                "line": start + 1,
                "code": snippet
            })
    return blocks