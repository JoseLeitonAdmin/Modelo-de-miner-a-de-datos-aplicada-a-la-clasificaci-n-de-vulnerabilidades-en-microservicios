"""Fase 5 - ASSESS: evaluación independiente del modelo y de la herramienta."""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.metrics import (classification_report, confusion_matrix, f1_score, hamming_loss,  # noqa: E402
                             precision_recall_fscore_support, precision_score, recall_score)
from sklearn.pipeline import FeatureUnion, Pipeline  # noqa: E402
from sklearn.preprocessing import MultiLabelBinarizer  # noqa: E402

from vulnminer.catalog import CWE_CATALOG, OWASP_2025, OWASP_API_2023, SAFE_LABEL, owasp_labels_for  # noqa: E402
from vulnminer.features import build_preprocessor  # noqa: E402
from vulnminer.predictor import decide  # noqa: E402
from vulnminer.semma.model import RESULTS_DIR, evaluate, prepare_xy  # noqa: E402

FIG_DIR = RESULTS_DIR / "figures"
DEFAULT_THRESHOLDS = {"min_confidence": 0.55, "review_threshold": 0.75, "secondary_threshold": 0.20}


def _save(fig, name: str) -> Path:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    path = FIG_DIR / name
    fig.savefig(path, dpi=130, bbox_inches="tight")
    return path


# ---------------------------------------------------------------------------
# Métricas multiclase (CWE)
# ---------------------------------------------------------------------------
def multiclass_report(pipe, df: pd.DataFrame) -> tuple[dict, pd.DataFrame, np.ndarray, list[str]]:
    X, y, _ = prepare_xy(df)
    pred = pipe.predict(X)
    metrics = evaluate(pipe, X, y)
    rep = pd.DataFrame(classification_report(y, pred, output_dict=True, zero_division=0)).T
    labels = sorted(set(y) | set(pred))
    cm = confusion_matrix(y, pred, labels=labels)
    return metrics, rep, cm, labels


def plot_confusion(cm: np.ndarray, labels: list[str], title: str, name: str):
    fig, ax = plt.subplots(figsize=(11, 9))
    im = ax.imshow(cm, cmap="Blues")
    ax.set_xticks(range(len(labels)), labels, rotation=60, ha="right")
    ax.set_yticks(range(len(labels)), labels)
    for i in range(len(labels)):
        for j in range(len(labels)):
            if cm[i, j]:
                ax.text(j, i, cm[i, j], ha="center", va="center",
                        color="white" if cm[i, j] > cm.max() / 2 else "black", fontsize=8)
    ax.set_xlabel("Predicción")
    ax.set_ylabel("Etiqueta real")
    ax.set_title(title)
    fig.colorbar(im, ax=ax, shrink=0.7)
    _save(fig, name)
    return fig


def binary_confusion(pipe, df: pd.DataFrame) -> np.ndarray:
    X, y, _ = prepare_xy(df)
    pred = pipe.predict(X)
    return confusion_matrix(y != SAFE_LABEL, pred != SAFE_LABEL, labels=[False, True])


# ---------------------------------------------------------------------------
# Métricas multietiqueta (OWASP) con la regla de decisión de la herramienta
# ---------------------------------------------------------------------------
def decisions(pipe, df: pd.DataFrame, thresholds: dict | None = None) -> pd.DataFrame:
    thresholds = thresholds or DEFAULT_THRESHOLDS
    X, y, _ = prepare_xy(df)
    probas = pipe.predict_proba(X)
    classes = list(pipe.classes_)
    rows = []
    for yt, p in zip(y, probas):
        d = decide(p, classes, **thresholds)
        pred_cwes = [d["cwe"]] + d["secondary"] if d["decision"] == "classified" else []
        rows.append({
            "true_cwe": yt,
            "decision": d["decision"],
            "pred_cwe": d["cwe"] or (SAFE_LABEL if d["decision"] == "safe" else "REVIEW"),
            "pred_cwes": pred_cwes,
            "confidence": d["confidence"],
            "true_owasp": sorted(owasp_labels_for(yt)),
            "pred_owasp": sorted({l for c in pred_cwes for l in owasp_labels_for(c)}),
        })
    return pd.DataFrame(rows)


def multilabel_report(dec: pd.DataFrame) -> tuple[dict, pd.DataFrame]:
    all_labels = list(OWASP_2025) + list(OWASP_API_2023)
    mlb = MultiLabelBinarizer(classes=all_labels)
    Y = mlb.fit_transform(dec["true_owasp"])
    P = mlb.transform(dec["pred_owasp"])
    present = Y.sum(axis=0) > 0
    p, r, f, s = precision_recall_fscore_support(Y, P, zero_division=0)
    per_label = pd.DataFrame({"categoria": all_labels, "precision": p, "recall": r, "f1": f, "soporte": s})
    per_label["evaluada"] = present
    summary = {
        "micro_precision": precision_score(Y, P, average="micro", zero_division=0),
        "micro_recall": recall_score(Y, P, average="micro", zero_division=0),
        "micro_f1": f1_score(Y, P, average="micro", zero_division=0),
        "macro_f1_categorias_evaluadas": f1_score(Y[:, present], P[:, present], average="macro", zero_division=0),
        "hamming_loss": hamming_loss(Y, P),
        "tasa_pendiente_revision": float((dec["decision"] == "review").mean()),
        "tasa_pendiente_revision_en_vulnerables": float((dec.loc[dec.true_cwe != SAFE_LABEL, "decision"] == "review").mean()),
        "falsos_positivos_en_seguros": float((dec.loc[dec.true_cwe == SAFE_LABEL, "decision"] == "classified").mean()),
    }
    return summary, per_label


def error_analysis(pipe, df: pd.DataFrame, dec: pd.DataFrame, n: int = 12) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    d = dec.copy()
    d["template_id"] = df["template_id"].values
    d["language"] = df["language"].values
    d["snippet"] = df["code_snippet"].str.slice(0, 160).str.replace("\n", " ⏎ ").values
    fp = d[(d.true_cwe == SAFE_LABEL) & (d.decision == "classified")].sort_values("confidence", ascending=False)
    fn = d[(d.true_cwe != SAFE_LABEL) & (d.decision == "safe")].sort_values("confidence", ascending=False)
    confusions = d[(d.true_cwe != SAFE_LABEL) & (d.decision == "classified") & (d.pred_cwe != d.true_cwe)]
    pairs = confusions.groupby(["true_cwe", "pred_cwe"]).size().sort_values(ascending=False).reset_index(name="n")
    cols = ["true_cwe", "pred_cwe", "confidence", "language", "template_id", "snippet"]
    return fp[cols].head(n), fn[cols].head(n), pairs


def threshold_curve(pipe, df: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for t in np.arange(0.30, 0.91, 0.05):
        dec = decisions(pipe, df, {**DEFAULT_THRESHOLDS, "min_confidence": float(t), "review_threshold": 1.01})
        tv = dec.true_cwe != SAFE_LABEL
        pv = dec.decision == "classified"
        correct = (dec.pred_cwe == dec.true_cwe) & pv
        rows.append({
            "umbral": round(float(t), 2),
            "precision_deteccion": precision_score(tv, pv, zero_division=0),
            "recall_deteccion": recall_score(tv, pv, zero_division=0),
            "precision_cwe": correct.sum() / max(pv.sum(), 1),
        })
    return pd.DataFrame(rows)


# ---------------------------------------------------------------------------
# Sobreajuste, ablación
# ---------------------------------------------------------------------------
def overfitting_table(train_model, final_model, train_df, val_df, test_df) -> pd.DataFrame:
    """Compara train/validación con el modelo ajustado solo en train y test con el modelo final.

    El modelo final se reentrena con train+val antes de evaluar test; por eso no debe
    usarse para puntuar train o validación, que pasarían a ser datos de entrenamiento.
    """
    rows = []
    for name, d, pipe in (("train", train_df, train_model),
                          ("val", val_df, train_model),
                          ("test", test_df, final_model)):
        X, y, _ = prepare_xy(d)
        m = evaluate(pipe, X, y)
        rows.append({"particion": name, **{k: round(v, 4) for k, v in m.items()}})
    return pd.DataFrame(rows)


def ablation(train_df, test_df, C: float = 1.0) -> pd.DataFrame:
    """Contribución de cada vista de características (mismo clasificador, mismos datos)."""
    full = build_preprocessor()
    variants = {
        "Solo TF-IDF (léxico)": FeatureUnion([full.transformer_list[0]]),
        "Solo características estructurales": FeatureUnion([full.transformer_list[1]]),
        "TF-IDF + estructurales (propuesto)": build_preprocessor(),
    }
    X, y, _ = prepare_xy(train_df)
    Xt, yt, _ = prepare_xy(test_df)
    rows = []
    for name, pre in variants.items():
        pipe = Pipeline([("features", pre),
                         ("clf", LogisticRegression(C=C, class_weight="balanced", max_iter=4000))])
        pipe.fit(X, y)
        m = evaluate(pipe, Xt, yt)
        rows.append({"variante": name, **{k: round(v, 4) for k, v in m.items()}})
    return pd.DataFrame(rows)


# ---------------------------------------------------------------------------
# Evaluación funcional sobre proyectos no usados en el entrenamiento
# ---------------------------------------------------------------------------
def resolve_ground_truth(project: Path, ground_truth: Path) -> list[dict]:
    """Convierte las anotaciones {file, match, cwe} en {file, line, cwe} buscando el texto en el archivo."""
    truth = json.loads(ground_truth.read_text(encoding="utf-8"))["expected"]
    out = []
    for t in truth:
        t = dict(t)
        if "line" not in t:
            lines = (project / t["file"]).read_text(encoding="utf-8").splitlines()
            t["line"] = next(i + 1 for i, l in enumerate(lines) if t["match"] in l)
        out.append(t)
    return out


def evaluate_project(project: Path, ground_truth: Path, pipe, tolerance: int = 6) -> dict:
    """Compara los hallazgos de la CLI con una verdad de referencia anotada manualmente.

    Un hallazgo es verdadero positivo si coincide archivo, CWE (o al menos una categoría OWASP)
    y la línea está dentro de ``tolerance`` líneas de la anotada."""
    from vulnminer.predictor import predict_blocks
    from vulnminer.scanner import scan_project

    truth = resolve_ground_truth(project, ground_truth)
    services, blocks = scan_project(project)
    findings = predict_blocks(blocks, pipe, {"owasp2025", "api2023"}, include_review=True)
    classified = [f for f in findings if f["cwe_id"]]
    matched_truth, tp_exact, tp_owasp = set(), 0, 0
    rows = []
    for f in classified:
        f_labels = set(f["owasp_2025"]) | set(f["owasp_api_2023"])
        hit = None
        for i, t in enumerate(truth):
            if i in matched_truth or t["file"] != f["file"] or abs(t["line"] - f["line"]) > tolerance:
                continue
            if t["cwe"] == f["cwe_id"]:
                hit = (i, "exacto")
                break
            if owasp_labels_for(t["cwe"]) & f_labels:
                hit = (i, "owasp")
        if hit:
            matched_truth.add(hit[0])
            tp_exact += hit[1] == "exacto"
            tp_owasp += hit[1] == "owasp"
        rows.append({"file": f["file"], "line": f["line"], "pred": f["cwe_id"], "confidence": f["confidence"],
                     "resultado": "TP (CWE exacto)" if hit and hit[1] == "exacto" else
                     "TP (categoría OWASP)" if hit else "FP"})
    review = [f for f in findings if not f["cwe_id"]]
    review_hits = sum(1 for i, t in enumerate(truth) if i not in matched_truth and any(
        r["file"] == t["file"] and r["line"] <= t["line"] <= r["line"] + 40 for r in review))
    for i, t in enumerate(truth):
        if i not in matched_truth:
            rows.append({"file": t["file"], "line": t["line"], "pred": None, "confidence": None,
                         "resultado": f"FN ({t['cwe']})"})
    tp = tp_exact + tp_owasp
    fp = len(classified) - tp
    fn = len(truth) - len(matched_truth)
    precision = tp / max(tp + fp, 1)
    recall = tp / max(len(truth), 1)
    covered_2025 = sorted({c for f in classified for c in f["owasp_2025"]
                           if any(r["pred"] == f["cwe_id"] and r["resultado"].startswith("TP") for r in rows)})
    covered_api = sorted({c for f in classified for c in f["owasp_api_2023"]
                          if any(r["pred"] == f["cwe_id"] and r["resultado"].startswith("TP") for r in rows)})
    return {
        "project": project.name,
        "services": [s.name for s in services],
        "blocks": len(blocks),
        "expected": len(truth),
        "classified_findings": len(classified),
        "review_findings": len(review),
        "tp_exact_cwe": tp_exact,
        "tp_owasp_category": tp_owasp,
        "fp": fp,
        "fn": fn,
        "fn_flagged_for_review": review_hits,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(2 * precision * recall / max(precision + recall, 1e-9), 4),
        "owasp2025_categories_correctly_detected": covered_2025,
        "api2023_categories_correctly_detected": covered_api,
        "detail": pd.DataFrame(rows),
    }


def grouped_cv_stability(pipe, df: pd.DataFrame, n_splits: int = 5) -> pd.DataFrame:
    """Estabilidad de la estimación: validación cruzada agrupada por plantilla sobre todo el dataset
    con la configuración seleccionada. Reporta media y desviación estándar por pliegue; complementa
    al conjunto de prueba, que con ~3 plantillas por clase tiene alta varianza por categoría."""
    from sklearn.base import clone
    from sklearn.model_selection import GroupKFold, cross_validate
    X, y, g = prepare_xy(df)
    scoring = {"f1_macro": "f1_macro", "precision_macro": "precision_macro", "recall_macro": "recall_macro",
               "accuracy": "accuracy"}
    cv = cross_validate(clone(pipe), X, y, groups=g, cv=GroupKFold(n_splits=n_splits), scoring=scoring)
    rows = []
    for k in scoring:
        vals = cv[f"test_{k}"]
        rows.append({"metrica": k, "media": round(vals.mean(), 4), "desv_std": round(vals.std(), 4),
                     "min": round(vals.min(), 4), "max": round(vals.max(), 4)})
    return pd.DataFrame(rows)
