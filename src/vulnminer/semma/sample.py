"""Fase 1 - SAMPLE: construcción del dataset etiquetado y particiones sin filtraciones."""
from __future__ import annotations

from pathlib import Path

import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold

from vulnminer.catalog import CWE_CATALOG, OWASP_2025, OWASP_API_2023
from vulnminer.semma.generator import generate_dataset

PROJECT_ROOT = Path(__file__).resolve().parents[3]
DATA_DIR = PROJECT_ROOT / "data"
PROCESSED_DIR = DATA_DIR / "processed"
DATASET_CSV = DATA_DIR / "dataset_vulnminer.csv"
CWE_MAP_CSV = DATA_DIR / "cwe_owasp_mapping.csv"

DATA_DICTIONARY = [
    ("id", "texto", "Identificador único del registro: <template_id>-<nº de variante>."),
    ("code_snippet", "texto", "Fragmento de código o configuración (una función/endpoint/método o una sección de configuración)."),
    ("language", "categórica", "Lenguaje o formato: python, typescript, javascript, java, yaml, properties, dockerfile, json, xml, text."),
    ("framework", "categórica", "Framework o herramienta: fastapi, flask, django, nestjs, express, spring, compose, docker, npm, pip, maven, generic."),
    ("artifact_type", "categórica", "source (código fuente), config (configuración) o dependency (manifiesto de dependencias)."),
    ("is_vulnerable", "binaria", "1 si el fragmento contiene la debilidad indicada por cwe_id; 0 si es una implementación segura."),
    ("cwe_id", "categórica (objetivo)", "Clase a predecir: identificador CWE de la debilidad o NONE para código seguro."),
    ("owasp_2025", "multietiqueta", "Categorías OWASP Top 10:2025 derivadas del CWE (separadas por '|'); NONE si no aplica."),
    ("owasp_api_2023", "multietiqueta", "Categorías OWASP API Security Top 10:2023 derivadas del CWE (separadas por '|'); NONE si no aplica."),
    ("vulnerability_name", "texto", "Nombre descriptivo de la debilidad."),
    ("safe_counterpart_of", "categórica", "En registros seguros: CWE del cual es la contraparte corregida (negativo difícil). Vacío en código benigno genérico."),
    ("template_id", "categórica (grupo)", "Plantilla de origen. Se usa como grupo para particionar sin filtraciones."),
    ("source", "categórica", "Procedencia del registro."),
    ("sha1", "texto", "Hash del código normalizado (detección de duplicados)."),
    ("split", "categórica", "Partición asignada: train, val o test (solo en data/processed)."),
]


def build_dataset(seed: int = 42) -> pd.DataFrame:
    df = pd.DataFrame(generate_dataset(seed=seed))
    df = df.drop_duplicates(subset="sha1").reset_index(drop=True)
    return df


def group_split(df: pd.DataFrame, seed: int = 42) -> pd.DataFrame:
    """Partición ~70/15/15 estratificada por clase y agrupada por plantilla de origen.

    Todas las variantes de una misma plantilla quedan en la misma partición: el
    conjunto de prueba contiene *formas de código* que el modelo nunca vio, lo que
    evita la sobreestimación típica de los datasets sintéticos."""
    df = df.copy()
    sgkf = StratifiedGroupKFold(n_splits=7, shuffle=True, random_state=seed)
    folds = list(sgkf.split(df, df["cwe_id"], groups=df["template_id"]))
    df["split"] = "train"
    df.loc[df.index[folds[0][1]], "split"] = "test"
    df.loc[df.index[folds[1][1]], "split"] = "val"
    return df


def check_leakage(df: pd.DataFrame) -> dict:
    by_split = {s: set(g["template_id"]) for s, g in df.groupby("split")}
    hashes = {s: set(g["sha1"]) for s, g in df.groupby("split")}
    return {
        "templates_train_test": len(by_split.get("train", set()) & by_split.get("test", set())),
        "templates_train_val": len(by_split.get("train", set()) & by_split.get("val", set())),
        "templates_val_test": len(by_split.get("val", set()) & by_split.get("test", set())),
        "dup_code_train_test": len(hashes.get("train", set()) & hashes.get("test", set())),
        "dup_code_train_val": len(hashes.get("train", set()) & hashes.get("val", set())),
    }


def cwe_mapping_table() -> pd.DataFrame:
    rows = []
    for cwe, m in CWE_CATALOG.items():
        rows.append({
            "cwe_id": cwe,
            "cwe_name": m["name"],
            "owasp_2025": "|".join(m["owasp_2025"]) or "No aplica",
            "owasp_2025_name": "; ".join(OWASP_2025[c] for c in m["owasp_2025"]),
            "owasp_api_2023": "|".join(m["owasp_api_2023"]) or "No aplica",
            "owasp_api_2023_name": "; ".join(OWASP_API_2023[c] for c in m["owasp_api_2023"]),
            "tipo_relacion": m["mapping_type"],
        })
    return pd.DataFrame(rows)


def save_sample_outputs(df: pd.DataFrame) -> None:
    DATA_DIR.mkdir(exist_ok=True)
    PROCESSED_DIR.mkdir(exist_ok=True)
    df.drop(columns=["split"]).to_csv(DATASET_CSV, index=False)
    for split in ("train", "val", "test"):
        df[df["split"] == split].to_csv(PROCESSED_DIR / f"{split}.csv", index=False)
    cwe_mapping_table().to_csv(CWE_MAP_CSV, index=False)
    pd.DataFrame(DATA_DICTIONARY, columns=["columna", "tipo", "descripcion"]).to_csv(
        DATA_DIR / "diccionario_datos.csv", index=False)


def load_splits() -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    return tuple(pd.read_csv(PROCESSED_DIR / f"{s}.csv", keep_default_na=False) for s in ("train", "val", "test"))


def run(seed: int = 42) -> pd.DataFrame:
    df = group_split(build_dataset(seed=seed), seed=seed)
    save_sample_outputs(df)
    return df
