from pathlib import Path

from vulnminer.scanner import discover_microservices, scan_project, segment_braces, segment_python, segment_yaml

EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "proyecto-microservicios"


def test_discovers_services_and_technologies():
    services = {s.name: s for s in discover_microservices(EXAMPLE)}
    assert set(services) == {"api-gateway", "user-service", "product-service", "order-service"}
    assert "NestJS" in services["user-service"].technologies
    assert "Spring Boot" in services["product-service"].technologies
    assert "FastAPI" in services["order-service"].technologies


def test_scan_includes_root_infrastructure_and_languages():
    services, blocks = scan_project(EXAMPLE)
    names = {s.name for s in services}
    assert "(infraestructura)" in names
    assert any(b.file == "docker-compose.yml" for b in blocks)
    langs = {b.language for b in blocks}
    assert {"java", "python", "typescript", "javascript"} <= langs


def test_python_segmentation_keeps_decorators_and_lines():
    src = "import os\n\n@router.get('/x/{id}')\ndef get(id: int):\n    return db.get(id)\n"
    blocks = segment_python(src)
    assert blocks[0][0] == (3, "@router.get('/x/{id}')")


def test_ts_segmentation_prepends_class_context():
    src = """@Controller('users')
@UseGuards(JwtAuthGuard)
export class UsersController {
  @Get(':id')
  findOne(@Param('id') id: string) {
    return this.svc.find(id);
  }
}"""
    blocks = segment_braces(src, "typescript")
    assert blocks and blocks[0][0][1].startswith("@Controller")
    assert any("findOne" in t for _, t in blocks[0])


def test_yaml_segmentation_splits_compose_services():
    src = "services:\n" + "".join(f"  svc{i}:\n    image: x:{i}\n" + "    environment:\n      A: b\n" * 3 for i in range(6))
    assert len(segment_yaml(src)) >= 6
