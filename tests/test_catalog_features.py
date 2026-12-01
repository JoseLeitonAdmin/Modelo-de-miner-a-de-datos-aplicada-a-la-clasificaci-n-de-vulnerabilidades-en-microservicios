from vulnminer.catalog import ALL_LABELS, CWE_CATALOG, OWASP_2025, OWASP_API_2023, coverage_table, owasp_labels_for
from vulnminer.features import FEATURE_NAMES, code_tokenizer, extract_features
from vulnminer.semma.generator import load_templates, render
import random


def test_catalog_has_20_categories():
    assert len(OWASP_2025) == 10 and len(OWASP_API_2023) == 10
    assert len(coverage_table()) == 20


def test_mapping_codes_are_official():
    for meta in CWE_CATALOG.values():
        assert set(meta["owasp_2025"]) <= set(OWASP_2025)
        assert set(meta["owasp_api_2023"]) <= set(OWASP_API_2023)
    assert owasp_labels_for("CWE-639") == {"A01:2025", "API1:2023"}
    assert "NONE" in ALL_LABELS


def test_minimum_coverage_declared():
    rows = coverage_table()
    evaluated_2025 = [r for r in rows if r["code"].startswith("A") and r["status"].startswith("Evaluada")]
    evaluated_api = [r for r in rows if r["code"].startswith("API") and r["status"].startswith("Evaluada")]
    assert len(evaluated_2025) >= 5 and len(evaluated_api) >= 4
    assert any(r["status"] == "No evaluada" for r in rows)


def test_tokenizer_splits_identifiers_and_keeps_symbols():
    toks = code_tokenizer("findOneById(user_id) + `${x}`")
    assert {"find", "one", "by", "findonebyid", "user", "+", "${"} <= set(toks)


def test_static_features_detect_patterns():
    f = dict(zip(FEATURE_NAMES, extract_features('q = "SELECT * FROM t WHERE id=" + uid\nsubprocess.run(cmd, shell=True)')))
    assert f["sql_dynamic"] == 1 and f["shell_true"] == 1 and f["weak_crypto"] == 0


def test_templates_render_without_placeholders():
    rng = random.Random(0)
    for t in load_templates():
        assert "<<" not in render(t, rng)
