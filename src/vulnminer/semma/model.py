"""Fase 4 - MODEL: entrenamiento, ajuste de hiperparámetros, comparación y serialización."""
from __future__ import annotations

import json
import time
from datetime import datetime
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.base import clone
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import GridSearchCV, GroupKFold
from sklearn.naive_bayes import ComplementNB
from sklearn.pipeline import Pipeline
from sklearn.svm import LinearSVC

from vulnminer.catalog import SAFE_LABEL
from vulnminer.features import build_preprocessor, clean_code

PROJECT_ROOT = Path(__file__).resolve().parents[3]
MODELS_DIR = PROJECT_ROOT / "models"
PIPELINE_PATH = MODELS_DIR / "vulnminer_pipeline.joblib"
MODEL_CARD_PATH = MODELS_DIR / "model_card.json"
RESULTS_DIR = PROJECT_ROOT / "results"

RANDOM_STATE = 42


def candidate_models() -> dict[str, tuple[object, dict]]:
    """Algoritmos supervisados comparados y su rejilla de hiperparámetros."""
    return {
        "Regresión Logística": (
            LogisticRegression(class_weight="balanced", max_iter=4000, random_state=RANDOM_STATE),
            {"clf__C": [0.3, 1.0, 3.0]},
        ),
        "SVM lineal (calibrada)": (
            CalibratedClassifierCV(LinearSVC(class_weight="balanced", random_state=RANDOM_STATE), cv=3),
            {"clf__estimator__C": [0.03, 0.1, 0.5]},
        ),
        "Random Forest": (
            RandomForestClassifier(n_estimators=300, class_weight="balanced_subsample",
                                   random_state=RANDOM_STATE, n_jobs=-1),
            {"clf__max_features": ["sqrt", 0.1], "clf__min_samples_leaf": [1, 3]},
        ),
        "Naive Bayes Complementario": (
            ComplementNB(),
            {"clf__alpha": [0.05, 0.3, 1.0]},
        ),
    }


def make_pipeline(clf) -> Pipeline:
    return Pipeline([("features", build_preprocessor()), ("clf", clf)])


def prepare_xy(df: pd.DataFrame) -> tuple[pd.Series, pd.Series, pd.Series]:
    return df["code_snippet"].map(clean_code), df["cwe_id"], df["template_id"]


def binary_scores(y_true, y_pred) -> dict:
    t = np.asarray(y_true) != SAFE_LABEL
    p = np.asarray(y_pred) != SAFE_LABEL
    return {
        "bin_precision": precision_score(t, p, zero_division=0),
        "bin_recall": recall_score(t, p, zero_division=0),
        "bin_f1": f1_score(t, p, zero_division=0),
    }


def evaluate(pipe, X, y) -> dict:
    pred = pipe.predict(X)
    return {
        "accuracy": accuracy_score(y, pred),
        "precision_macro": precision_score(y, pred, average="macro", zero_division=0),
        "recall_macro": recall_score(y, pred, average="macro", zero_division=0),
        "f1_macro": f1_score(y, pred, average="macro", zero_division=0),
        "f1_weighted": f1_score(y, pred, average="weighted", zero_division=0),
        **binary_scores(y, pred),
    }


def tune_and_compare(train_df: pd.DataFrame, val_df: pd.DataFrame, n_folds: int = 4, verbose: bool = True):
    """GridSearchCV con validación cruzada agrupada por plantilla (GroupKFold) sobre train y
    comparación final de los mejores modelos sobre el conjunto de validación."""
    X_tr, y_tr, g_tr = prepare_xy(train_df)
    X_val, y_val, _ = prepare_xy(val_df)
    rows, fitted = [], {}
    for name, (clf, grid) in candidate_models().items():
        t0 = time.time()
        search = GridSearchCV(make_pipeline(clf), grid, scoring="f1_macro",
                              cv=GroupKFold(n_splits=n_folds), n_jobs=1, refit=True)
        search.fit(X_tr, y_tr, groups=g_tr)
        train_metrics = evaluate(search.best_estimator_, X_tr, y_tr)
        val_metrics = evaluate(search.best_estimator_, X_val, y_val)
        elapsed = time.time() - t0
        fitted[name] = search
        rows.append({
            "modelo": name,
            "mejores_hiperparametros": json.dumps({k.replace("clf__", ""): v for k, v in search.best_params_.items()}),
            "cv_f1_macro": search.best_score_,
            "train_f1_macro": train_metrics["f1_macro"],
            **{f"val_{k}": v for k, v in val_metrics.items()},
            "tiempo_s": round(elapsed, 1),
        })
        if verbose:
            print(f"{name:28s} CV-F1={search.best_score_:.3f}  val-F1={val_metrics['f1_macro']:.3f}  ({elapsed:.0f}s)")
    comparison = pd.DataFrame(rows).sort_values(["val_f1_macro", "val_bin_f1"], ascending=False).reset_index(drop=True)
    return comparison, fitted


def select_best(comparison: pd.DataFrame) -> str:
    """Criterio: mayor F1 macro en validación; desempate por F1 de detección binaria
    (vulnerable / no vulnerable) y, en último término, menor brecha train-val (sobreajuste)."""
    c = comparison.copy()
    c["gap"] = c["train_f1_macro"] - c["val_f1_macro"]
    c = c.sort_values(["val_f1_macro", "val_bin_f1", "gap"], ascending=[False, False, True])
    return c.iloc[0]["modelo"]


def fit_final(best_name: str, search: GridSearchCV, train_df: pd.DataFrame, val_df: pd.DataFrame) -> Pipeline:
    """Reentrena el modelo seleccionado con sus mejores hiperparámetros sobre train+val.
    El conjunto de prueba permanece intacto para la fase ASSESS."""
    full = pd.concat([train_df, val_df], ignore_index=True)
    X, y, _ = prepare_xy(full)
    pipe = clone(search.best_estimator_)
    pipe.fit(X, y)
    return pipe


def save_model(pipe: Pipeline, best_name: str, comparison: pd.DataFrame, extra: dict | None = None) -> None:
    MODELS_DIR.mkdir(exist_ok=True)
    joblib.dump(pipe, PIPELINE_PATH, compress=3)
    row = comparison[comparison["modelo"] == best_name].iloc[0]
    card = {
        "model_name": best_name,
        "hyperparameters": json.loads(row["mejores_hiperparametros"]),
        "classes": list(pipe.classes_),
        "trained_at": datetime.now().isoformat(timespec="seconds"),
        "sklearn_version": sklearn.__version__,
        "features": "TF-IDF (unigramas+bigramas de tokens de código) + 57 características estructurales (peso 2)",
        "validation_f1_macro": round(float(row["val_f1_macro"]), 4),
        "cv_f1_macro": round(float(row["cv_f1_macro"]), 4),
    }
    if extra:
        card.update(extra)
    MODEL_CARD_PATH.write_text(json.dumps(card, indent=2, ensure_ascii=False), encoding="utf-8")


def update_model_card(**fields) -> None:
    card = json.loads(MODEL_CARD_PATH.read_text(encoding="utf-8"))
    card.update(fields)
    MODEL_CARD_PATH.write_text(json.dumps(card, indent=2, ensure_ascii=False), encoding="utf-8")
