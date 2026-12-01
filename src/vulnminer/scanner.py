"""Descubrimiento de microservicios, selección de archivos y segmentación en bloques.

El modelo se entrenó con fragmentos del tamaño de una función/endpoint o de una
sección de configuración; por eso el escáner divide cada archivo en bloques
equivalentes y conserva el número de línea original de cada línea del bloque.
"""
from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from vulnminer.features import clean_code

IGNORED_DIRS = {
    ".git", ".svn", ".hg", ".venv", "venv", "env", "node_modules", "__pycache__", "dist", "build", "target",
    ".next", ".nuxt", "out", "coverage", ".idea", ".vscode", ".pytest_cache", ".mypy_cache", ".gradle",
    "reportes", "reports", "site-packages", ".tox", "vendor", "bin", "obj",
}
TEST_DIRS = {"test", "tests", "__tests__", "spec", "specs", "e2e", "testing", "fixtures", "mocks"}
SERVICE_MANIFESTS = {"package.json", "pom.xml", "build.gradle", "build.gradle.kts", "requirements.txt",
                     "pyproject.toml", "Pipfile", "setup.py", "go.mod"}
SOURCE_EXT = {".py": "python", ".ts": "typescript", ".js": "javascript", ".mjs": "javascript",
              ".cjs": "javascript", ".java": "java"}
MAX_FILE_BYTES = 400_000
MAX_BLOCK_LINES = 40
WINDOW = 25
OVERLAP = 5


@dataclass
class Service:
    name: str
    path: Path
    languages: set[str] = field(default_factory=set)
    technologies: set[str] = field(default_factory=set)
    files: list[Path] = field(default_factory=list)

    def to_dict(self, root: Path) -> dict:
        return {
            "name": self.name,
            "path": str(self.path.relative_to(root)) if self.path != root else ".",
            "languages": sorted(self.languages),
            "technologies": sorted(self.technologies),
            "files_analyzed": len(self.files),
        }


@dataclass
class Block:
    service: str
    file: str            # ruta relativa a la raíz del proyecto
    language: str
    artifact_type: str   # source | config | dependency
    lines: list[tuple[int, str]]  # (número de línea 1-based, texto)

    @property
    def code(self) -> str:
        return "\n".join(t for _, t in self.lines)

    @property
    def start_line(self) -> int:
        return self.lines[0][0] if self.lines else 1


# ---------------------------------------------------------------------------
# Descubrimiento
# ---------------------------------------------------------------------------
def _is_ignored(path: Path, root: Path) -> bool:
    rel = path.relative_to(root).parts
    return any(p in IGNORED_DIRS or (p.startswith(".") and p not in {".env"} and len(p) > 1 and not p.startswith(".env")) for p in rel[:-1]) \
        or any(p in IGNORED_DIRS for p in rel)


def discover_microservices(root: Path, max_depth: int = 3) -> list[Service]:
    """Un microservicio es el directorio más superficial (bajo la raíz) que contiene un manifiesto
    de build/dependencias o un Dockerfile. Los archivos que no pertenecen a ningún servicio
    (p. ej. docker-compose.yml de la raíz) se agrupan en el pseudo-servicio de infraestructura."""
    candidates: list[Path] = []

    def walk(d: Path, depth: int):
        if depth > max_depth:
            return
        try:
            entries = sorted(d.iterdir())
        except OSError:
            return
        names = {e.name for e in entries if e.is_file()}
        if d != root and (names & SERVICE_MANIFESTS or "Dockerfile" in names):
            candidates.append(d)
            return  # no buscar servicios anidados dentro de un servicio
        for e in entries:
            if e.is_dir() and e.name not in IGNORED_DIRS and not e.name.startswith(".") \
                    and e.name.lower() not in TEST_DIRS and e.name not in {"docs", "doc", "postman", "scripts"}:
                walk(e, depth + 1)

    walk(root, 0)
    services = [Service(name=c.name if c.parent == root else str(c.relative_to(root)), path=c) for c in candidates]
    if not services:
        services = [Service(name=root.name, path=root)]
    for svc in services:
        svc.technologies = detect_technologies(svc.path)
    return services


def detect_technologies(path: Path) -> set[str]:
    tech: set[str] = set()
    pkg = path / "package.json"
    if pkg.exists():
        try:
            data = json.loads(pkg.read_text(encoding="utf-8", errors="ignore"))
            deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
        except (ValueError, AttributeError):
            deps = {}
        tech.add("Node.js")
        if "@nestjs/core" in deps:
            tech.add("NestJS")
        if "express" in deps:
            tech.add("Express")
        if "typescript" in deps:
            tech.add("TypeScript")
    for manifest in ("pom.xml", "build.gradle", "build.gradle.kts"):
        f = path / manifest
        if f.exists():
            txt = f.read_text(encoding="utf-8", errors="ignore")
            tech.add("Maven" if manifest == "pom.xml" else "Gradle")
            if "spring-boot" in txt:
                tech.add("Spring Boot")
    reqs = " ".join(p.read_text(encoding="utf-8", errors="ignore").lower()
                    for p in [path / "requirements.txt", path / "pyproject.toml", path / "Pipfile"] if p.exists())
    if reqs:
        tech.add("Python")
        for name, label in (("fastapi", "FastAPI"), ("flask", "Flask"), ("django", "Django")):
            if re.search(rf"\b{name}\b", reqs):
                tech.add(label)
    if (path / "Dockerfile").exists():
        tech.add("Docker")
    return tech


# ---------------------------------------------------------------------------
# Selección de archivos
# ---------------------------------------------------------------------------
def is_test_file(path: Path) -> bool:
    name = path.name.lower()
    if any(p.lower() in TEST_DIRS for p in path.parts[:-1]):
        return True
    return bool(re.search(r"(\.spec\.|\.test\.|^test_|_test\.py$|tests?\.java$|^conftest\.py$)", name))


def classify_file(path: Path) -> tuple[str, str] | None:
    """Devuelve (lenguaje, tipo de artefacto) o None si el archivo no se analiza."""
    name = path.name
    low = name.lower()
    if low.endswith((".d.ts", ".min.js", ".map")) or low in {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock"}:
        return None
    if path.suffix in SOURCE_EXT:
        return SOURCE_EXT[path.suffix], "source"
    if low == "dockerfile" or low.startswith("dockerfile.") or low.endswith(".dockerfile"):
        return "dockerfile", "config"
    if low == "package.json":
        return "json", "dependency"
    if re.match(r"requirements.*\.txt$", low):
        return "text", "dependency"
    if low == "pom.xml":
        return "xml", "dependency"
    if low in {"build.gradle", "build.gradle.kts"}:
        return "text", "dependency"
    if low.endswith((".yml", ".yaml")):
        return "yaml", "config"
    if low.endswith(".properties") or low == ".env" or low.startswith(".env."):
        return "properties", "config"
    if low in {"openapi.json", "swagger.json"}:
        return "json", "config"
    return None


def iter_target_files(root: Path, service_path: Path, include_tests: bool = False,
                      exclude: set[Path] | None = None) -> list[tuple[Path, str, str]]:
    files = []
    exclude = exclude or set()
    iterator = sorted(service_path.rglob("*")) if service_path != root else sorted(_root_files(root, exclude))
    for path in iterator:
        if not path.is_file() or path.stat().st_size > MAX_FILE_BYTES:
            continue
        rel_parts = path.relative_to(root).parts
        if any(p in IGNORED_DIRS for p in rel_parts):
            continue
        if any(path.is_relative_to(e) for e in exclude):
            continue
        if not include_tests and is_test_file(path.relative_to(service_path)):
            continue
        kind = classify_file(path)
        if kind:
            files.append((path, *kind))
    return files


def _root_files(root: Path, services: set[Path]):
    """Archivos de infraestructura fuera de los servicios (compose, .env, gateways sin manifiesto)."""
    for path in root.rglob("*"):
        if any(path.is_relative_to(s) for s in services):
            continue
        rel = path.relative_to(root).parts
        if any(p in IGNORED_DIRS or p in {"docs", "doc", "postman"} for p in rel):
            continue
        yield path


# ---------------------------------------------------------------------------
# Segmentación
# ---------------------------------------------------------------------------
def _numbered(lines: list[str], start: int, end: int) -> list[tuple[int, str]]:
    return [(i + 1, lines[i]) for i in range(start, end) if lines[i].strip()]


def _split_long(numbered: list[tuple[int, str]], header: list[tuple[int, str]] | None = None) -> list[list[tuple[int, str]]]:
    """Divide bloques largos en ventanas solapadas conservando la cabecera (firma/decoradores)."""
    if len(numbered) <= MAX_BLOCK_LINES:
        return [numbered]
    header = header or []
    chunks = []
    step = WINDOW - OVERLAP
    for s in range(0, len(numbered), step):
        part = numbered[s:s + WINDOW]
        if s > 0:
            part = [h for h in header if h not in part] + part
        chunks.append(part)
        if s + WINDOW >= len(numbered):
            break
    return chunks


def _module_level_chunks(lines: list[str], covered: set[int]) -> list[list[tuple[int, str]]]:
    """Agrupa el código de nivel de módulo (no cubierto por funciones) en bloques separados por líneas en blanco."""
    chunks, current = [], []
    for i, text in enumerate(lines):
        if i in covered:
            if current:
                chunks.append(current)
                current = []
            continue
        if not text.strip():
            if len(current) >= 8:
                chunks.append(current)
                current = []
            continue
        stripped = text.strip()
        if stripped.startswith(("import ", "from ", "package ", "#", "//", "/*", "*", "*/")) and not current:
            continue  # imports y comentarios sueltos no aportan
        current.append((i + 1, text))
        if len(current) >= WINDOW:
            chunks.append(current)
            current = []
    if current:
        chunks.append(current)
    return [c for c in chunks if len(c) >= 2 or len(c[0][1].strip()) > 30]


def segment_python(content: str) -> list[list[tuple[int, str]]]:
    lines = content.splitlines()
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return _windows(lines)
    blocks, covered = [], set()

    def visit(node, class_ctx: list[tuple[int, str]]):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.Import, ast.ImportFrom)):
                covered.update(range(child.lineno - 1, child.end_lineno or child.lineno))
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                start = min([d.lineno for d in child.decorator_list] + [child.lineno]) - 1
                end = child.end_lineno or child.lineno
                covered.update(range(start, end))
                body = _numbered(lines, start, end)
                header = _numbered(lines, start, child.body[0].lineno - 1) if child.body else body[:1]
                for chunk in _split_long(body, header):
                    blocks.append(class_ctx + chunk)
            elif isinstance(child, ast.ClassDef):
                start = min([d.lineno for d in child.decorator_list] + [child.lineno]) - 1
                ctx = _numbered(lines, start, child.lineno)
                covered.update(range(start, child.lineno))
                # atributos de clase (p. ej. settings, modelos) se tratan como bloque propio
                attrs = [n for n in child.body if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))]
                if attrs:
                    a_start = attrs[0].lineno - 1
                    a_end = max(n.end_lineno or n.lineno for n in attrs)
                    attr_lines = [(i + 1, lines[i]) for i in range(a_start, a_end)
                                  if lines[i].strip() and not any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and n.lineno <= i + 1 <= (n.end_lineno or 0) for n in child.body)]
                    covered.update(i - 1 for i, _ in attr_lines)
                    for chunk in _split_long(attr_lines):
                        blocks.append(ctx + chunk)
                visit(child, ctx)
    visit(tree, [])
    blocks.extend(_module_level_chunks(lines, covered))
    return blocks


_JAVA_SIG = re.compile(
    r"^\s*((public|protected|private|static|final|synchronized|abstract|default|native)\s+)*"
    r"(<[^>]+>\s+)?([\w.]+(<[^()]*>)?(\[\])*\s+)?\w+\s*\(")
_TS_SIG = re.compile(
    r"^\s*(export\s+)?(default\s+)?((public|private|protected|static|readonly|override|abstract)\s+)*(async\s+)?"
    r"(function\s*\*?\s*\w*\s*(<[^>]*>)?\s*\(|(get\s+|set\s+)?\w+\s*(<[^>]*>)?\s*\(|"
    r"(const|let|var)\s+\w+\s*(:[^=]+)?=\s*(async\s+)?(function\b|\(|\w+\s*=>))")
_ROUTE_CALL = re.compile(r"^\s*(app|router|server|api|\w+Router)\.(get|post|put|patch|delete|use|all)\s*\(")
_DECORATOR = re.compile(r"^\s*@\w+")
_CLASS_DECL = re.compile(r"^\s*(export\s+)?(default\s+)?((public|abstract|final|static|sealed|declare)\s+)*(class|interface|enum|record)\s+\w+")
_TYPE_DECL = re.compile(r"^\s*(export\s+)?(declare\s+)?(interface\s+\w+|type\s+\w+(<[^>]*>)?\s*=|(const\s+)?enum\s+\w+)")
_DECLARATIVE_LINE = re.compile(
    r"^\s*(@\w+(\(.*\))?[,;]?|[\w\s]*\b(class|interface|enum|record)\b.*|"
    r"((public|private|protected|readonly|static|final|declare|abstract)\s+)*[\w$]+[?!]?\s*:\s*[\w<>\[\]|'\" ,.()]+;?|"
    r"((public|private|protected|static|final)\s+)+[\w<>\[\],.?]+\s+\w+;|"
    r"[{}()\[\];,]*|\w+\s*[:=]\s*\w+,?|export\s+(default\s+)?\w+;?)\s*$")
_KEYWORDS = {"if", "for", "while", "switch", "catch", "return", "else", "do", "try", "new", "throw", "await",
             "with", "super", "this", "typeof", "delete", "yield", "case", "import", "export"}


def _is_callable_start(lines: list[str], i: int, language: str) -> bool:
    text = lines[i]
    first = re.match(r"\s*(\w+)", text)
    if not first or (first.group(1) in _KEYWORDS and not text.lstrip().startswith(("export ", "export\t"))):
        return False
    sig = _JAVA_SIG if language == "java" else _TS_SIG
    if not sig.match(text) and not _ROUTE_CALL.match(text):
        return False
    # la firma debe abrir un cuerpo { antes de terminar con ;
    joined = " ".join(lines[i:i + 10])
    joined = re.sub(r"\"(\\.|[^\"\\])*\"|'(\\.|[^'\\])*'|`(\\.|[^`\\])*`", "\"\"", joined)
    brace, semi = joined.find("{"), joined.find(";")
    if _ROUTE_CALL.match(text):
        # solo handlers con cuerpo; los app.use(x) de una línea se agrupan como configuración de módulo
        return bool(re.search(r"=>|\bfunction\b", " ".join(lines[i:i + 3])))
    return brace != -1 and (semi == -1 or brace < semi)


def _brace_end(lines: list[str], start: int) -> int:
    """Índice (exclusivo) de la línea donde se cierra el primer bloque { } que empieza en/tras ``start``."""
    depth, opened = 0, False
    in_block_comment = False
    for i in range(start, len(lines)):
        line = lines[i]
        line = re.sub(r"\"(\\.|[^\"\\])*\"|'(\\.|[^'\\])*'|`(\\.|[^`\\])*`", "\"\"", line)
        j = 0
        while j < len(line):
            two = line[j:j + 2]
            if in_block_comment:
                if two == "*/":
                    in_block_comment = False
                    j += 2
                    continue
                j += 1
                continue
            if two == "/*":
                in_block_comment = True
                j += 2
                continue
            if two == "//":
                break
            ch = line[j]
            if ch == "{":
                depth += 1
                opened = True
            elif ch == "}":
                depth -= 1
                if opened and depth <= 0:
                    return i + 1
            j += 1
        if not opened and i - start > 6:
            return start + 1  # firma sin cuerpo (interfaz/abstracto)
    return len(lines)


def segment_braces(content: str, language: str) -> list[list[tuple[int, str]]]:
    """Segmentación para Java/TypeScript/JavaScript: métodos/funciones/handlers con sus decoradores,
    anteponiendo como contexto los decoradores/anotaciones de la clase contenedora."""
    lines = content.splitlines()
    blocks, covered = [], set()
    class_stack: list[tuple[int, list[tuple[int, str]]]] = []  # (fin de clase, contexto)
    pending: list[int] = []
    i = 0
    while i < len(lines):
        while class_stack and i >= class_stack[-1][0]:
            class_stack.pop()
        text = lines[i]
        stripped = text.strip()
        # imports (también multilínea)
        if stripped.startswith(("import ", "package ")) or (stripped.startswith("export {") or stripped.startswith("export *")):
            j = i
            while j < len(lines) and not re.search(r"(;\s*$|\bfrom\s+['\"])", lines[j]) and j - i < 60:
                j += 1
            covered.update(range(i, j + 1))
            i = j + 1
            pending = []
            continue
        if _DECORATOR.match(text) and not stripped.startswith("@interface"):
            pending.append(i)
            depth = stripped.count("(") - stripped.count(")") + stripped.count("{") - stripped.count("}")
            while depth > 0 and i + 1 < len(lines):
                i += 1
                pending.append(i)
                depth += lines[i].count("(") - lines[i].count(")") + lines[i].count("{") - lines[i].count("}")
            i += 1
            continue
        if _TYPE_DECL.match(text):
            # declaraciones de tipos (sin código ejecutable): se omiten
            end = _brace_end(lines, i) if "{" in " ".join(lines[i:i + 2]) else i + 1
            if "{" not in " ".join(lines[i:i + 2]):
                while end < len(lines) and not lines[end - 1].rstrip().endswith(";") and end - i < 30:
                    end += 1
            covered.update(range(i, end))
            pending = []
            i = end
            continue
        if _CLASS_DECL.match(text) and not re.match(r"^\s*(export\s+)?(declare\s+)?interface\b", text):
            if len(pending) > 4:
                # decorador de clase con configuración (p. ej. @Module({...}), @Configuration con literales):
                # se analiza como bloque propio
                deco_block = _numbered(lines, pending[0], i + 1)
                blocks.extend(_split_long(deco_block))
            starts = [d for k, d in enumerate(pending) if k == 0 or _DECORATOR.match(lines[d])]
            ctx = [(d + 1, lines[d].rstrip()) for d in starts if not lines[d].strip().startswith("@Api")][:4]
            ctx.append((i + 1, text.rstrip().rstrip("{").rstrip()))
            covered.update(pending)
            covered.add(i)
            class_stack.append((_brace_end(lines, i), ctx))
            pending = []
            i += 1
            continue
        if _is_callable_start(lines, i, language):
            start = pending[0] if pending else i
            end = _brace_end(lines, i)
            body = _numbered(lines, start, end)
            header = _numbered(lines, start, i + 1)
            covered.update(range(start, end))
            ctx = class_stack[-1][1] if class_stack else []
            for chunk in _split_long(body, header):
                blocks.append(ctx + chunk)
            pending = []
            i = max(end, i + 1)
            continue
        if stripped and not stripped.startswith(("//", "*", "/*")):
            pending = []
        i += 1
    blocks.extend(_module_level_chunks(lines, covered))
    return [b for b in blocks if b]


def _windows(lines: list[str], size: int = 20) -> list[list[tuple[int, str]]]:
    numbered = [(i + 1, t) for i, t in enumerate(lines) if t.strip()]
    if len(numbered) <= MAX_BLOCK_LINES:
        return [numbered] if numbered else []
    return [numbered[s:s + size] for s in range(0, len(numbered), size - OVERLAP)
            if numbered[s:s + size]]


def segment_yaml(content: str) -> list[list[tuple[int, str]]]:
    """Divide YAML por claves de primer nivel; si una sección es grande, por claves de segundo nivel
    (p. ej. cada servicio de docker-compose)."""
    lines = content.splitlines()
    tops = [i for i, t in enumerate(lines) if re.match(r"^[A-Za-z_\"'][^#]*:", t)]
    if not tops:
        return _windows(lines)
    tops.append(len(lines))
    blocks = []
    for a, b in zip(tops, tops[1:]):
        section = _numbered(lines, a, b)
        if len(section) <= 30:
            blocks.append(section)
            continue
        # segundo nivel
        child_idx = [i for i in range(a + 1, b) if re.match(r"^(\s{2}|\t)[A-Za-z_\"'][^#]*:", lines[i])]
        if not child_idx:
            blocks.extend(_split_long(section, section[:1]))
            continue
        child_idx.append(b)
        head = (a + 1, lines[a])
        for c, d in zip(child_idx, child_idx[1:]):
            sub = _numbered(lines, c, d)
            for chunk in _split_long(sub, sub[:1]):
                blocks.append([head] + chunk)
    return [b for b in blocks if b]


def segment_properties(content: str) -> list[list[tuple[int, str]]]:
    """Agrupa .properties/.env por prefijo de clave (spring.datasource, server, management...)."""
    lines = content.splitlines()
    groups: dict[str, list[tuple[int, str]]] = {}
    order = []
    for i, t in enumerate(lines):
        s = t.strip()
        if not s or s.startswith(("#", "!")):
            continue
        key = re.split(r"[=:]", s, 1)[0].strip()
        prefix = ".".join(key.split(".")[:2]) if "." in key else key.split("_")[0]
        if prefix not in groups:
            groups[prefix] = []
            order.append(prefix)
        groups[prefix].append((i + 1, t))
    blocks, small = [], []
    for p in order:
        g = groups[p]
        if len(g) >= 3:
            blocks.extend(_split_long(g))
        else:
            small.extend(g)
    small.sort()
    for s in range(0, len(small), 15):
        blocks.append(small[s:s + 15])
    return [b for b in blocks if b]


def segment_pom(content: str) -> list[list[tuple[int, str]]]:
    lines = content.splitlines()
    blocks = []
    for m in re.finditer(r"<(dependencies|parent|plugins)>", content):
        start = content[:m.start()].count("\n")
        end_tag = f"</{m.group(1)}>"
        end_pos = content.find(end_tag, m.end())
        end = content[:end_pos].count("\n") + 1 if end_pos != -1 else len(lines)
        blocks.extend(_split_long(_numbered(lines, start, end)))
    return blocks or _windows(lines)


def segment_file(path: Path, language: str, artifact: str) -> list[list[tuple[int, str]]]:
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    if not content.strip():
        return []
    if language == "python":
        return segment_python(content)
    if language in {"java", "typescript", "javascript"}:
        return segment_braces(content, language)
    if language == "yaml":
        return segment_yaml(content)
    if language == "properties":
        return segment_properties(content)
    if language == "xml":
        return segment_pom(content)
    if language == "json" and artifact == "dependency":
        try:
            data = json.loads(content)
        except ValueError:
            return _windows(content.splitlines())
        lines = content.splitlines()
        blocks = []
        for section in ("dependencies", "devDependencies", "scripts"):
            idx = next((i for i, t in enumerate(lines) if re.match(rf'\s*"{section}"\s*:', t)), None)
            if idx is not None and section in data:
                end = _brace_end(lines, idx)
                blocks.extend(_split_long(_numbered(lines, idx, end)))
        return blocks
    return _windows(content.splitlines())


def is_declarative(code: str) -> bool:
    """True si el fragmento solo contiene declaraciones sin comportamiento (campos de entidades/DTOs,
    decoradores de mapeo, llaves). No aplica a bloques con llamadas, asignaciones con literales, etc."""
    lines = [l for l in code.splitlines() if l.strip()]
    return bool(lines) and all(_DECLARATIVE_LINE.match(l) for l in lines)


def extract_blocks(root: Path, service: Service, files: list[tuple[Path, str, str]]) -> list[Block]:
    blocks = []
    for path, language, artifact in files:
        rel = str(path.relative_to(root))
        for lines in segment_file(path, language, artifact):
            code = clean_code("\n".join(t for _, t in lines))
            if len(code.strip()) < 20:
                continue  # solo comentarios/docstrings
            if artifact == "source" and is_declarative(code):
                continue  # solo declaraciones (campos tipados, decoradores de mapeo): sin comportamiento
            blocks.append(Block(service=service.name, file=rel, language=language,
                                artifact_type=artifact, lines=lines))
    return blocks


def scan_project(root: Path, include_tests: bool = False) -> tuple[list[Service], list[Block]]:
    """Descubre servicios, selecciona archivos y devuelve todos los bloques a clasificar."""
    services = discover_microservices(root)
    all_blocks: list[Block] = []
    svc_paths = {s.path for s in services if s.path != root}
    for svc in services:
        files = iter_target_files(root, svc.path, include_tests=include_tests)
        svc.files = [f for f, _, _ in files]
        svc.languages = {lang for _, lang, art in files if art == "source"}
        all_blocks.extend(extract_blocks(root, svc, files))
    # infraestructura en la raíz (docker-compose, gateways sin manifiesto, .env)
    if svc_paths:
        infra = Service(name="(infraestructura)", path=root)
        files = [f for f in iter_target_files(root, root, include_tests=include_tests, exclude=svc_paths)
                 if f[2] != "source"]  # en la raíz solo infraestructura (compose, .env, gateways declarativos)
        if files:
            infra.files = [f for f, _, _ in files]
            infra.languages = {lang for _, lang, art in files if art == "source"}
            infra.technologies = {"Docker Compose"} if any("compose" in f.name for f in infra.files) else set()
            services.append(infra)
            all_blocks.extend(extract_blocks(root, infra, files))
    return services, all_blocks
