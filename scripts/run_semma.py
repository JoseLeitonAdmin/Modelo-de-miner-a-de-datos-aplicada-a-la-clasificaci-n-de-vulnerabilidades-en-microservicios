"""Ejecuta de forma reproducible las cinco fases SEMMA y deja todos los artefactos en disco.

    python scripts/run_semma.py            # pipeline completo (Sample -> Assess)
    python scripts/run_semma.py --skip-sample

Artefactos: data/ (dataset, particiones, diccionario, mapeo CWE-OWASP), models/ (pipeline y ficha),
results/ (tablas CSV/JSON y figuras). Los notebooks de notebooks/ muestran y explican estos mismos pasos.
"""
from __future__ import annotations

import argparse
import json
import sys
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
warnings.filterwarnings("ignore")

import pandas as pd  # noqa: E402

from vulnminer.semma import assess, model, sample  # noqa: E402


def main(skip_sample: bool = False) -> None:
    results = model.RESULTS_DIR
    results.mkdir(exist_ok=True)

    print("== 1. SAMPLE ==")
    if not skip_sample:
        df = sample.run()
        leak = sample.check_leakage(df)
        print(f"registros={len(df)}  particiones={df['split'].value_counts().to_dict()}  fugas={leak}")
        (results / "sample_leakage_check.json").write_text(json.dumps(leak, indent=2))
    train_df, val_df, test_df = sample.load_splits()

    print("== 4. MODEL (incluye MODIFY dentro del pipeline) ==")
    comparison, fitted = model.tune_and_compare(train_df, val_df)
    comparison.to_csv(results / "model_comparison.csv", index=False)
    best = model.select_best(comparison)
    print(f"Modelo seleccionado: {best}")
    final = model.fit_final(best, fitted[best], train_df, val_df)
    model.save_model(final, best, comparison)

    print("== 5. ASSESS ==")
    metrics, rep, cm, labels = assess.multiclass_report(final, test_df)
    rep.to_csv(results / "test_classification_report.csv")
    assess.plot_confusion(cm, labels, f"Matriz de confusión (test) - {best}", "confusion_matrix_test.png")
    dec = assess.decisions(final, test_df)
    ml_summary, per_label = assess.multilabel_report(dec)
    per_label.to_csv(results / "test_owasp_per_category.csv", index=False)
    fp, fn, pairs = assess.error_analysis(final, test_df, dec)
    fp.to_csv(results / "test_false_positives.csv", index=False)
    fn.to_csv(results / "test_false_negatives.csv", index=False)
    pairs.to_csv(results / "test_confusion_pairs.csv", index=False)
    assess.threshold_curve(final, test_df).to_csv(results / "test_threshold_curve.csv", index=False)
    overfit = assess.overfitting_table(fitted[best].best_estimator_, final, train_df, val_df, test_df)
    overfit.to_csv(results / "overfitting.csv", index=False)
    abl = assess.ablation(train_df, test_df)
    abl.to_csv(results / "ablation.csv", index=False)
    stab = assess.grouped_cv_stability(final, pd.concat([train_df, val_df, test_df], ignore_index=True))
    stab.to_csv(results / "grouped_cv_stability.csv", index=False)
    print(stab.to_string(index=False))

    projects = {}
    gt_dir = ROOT / "examples"
    for gt in sorted(gt_dir.glob("ground_truth_*.json")):
        name = gt.stem.replace("ground_truth_", "")
        res = assess.evaluate_project(gt_dir / name, gt, final)
        res.pop("detail").to_csv(results / f"project_eval_{name}.csv", index=False)
        projects[name] = res
        print(f"Proyecto {name}: P={res['precision']} R={res['recall']} F1={res['f1']}")

    summary = {
        "selected_model": best,
        "test_multiclass": {k: round(v, 4) for k, v in metrics.items()},
        "test_multilabel_owasp": {k: round(v, 4) for k, v in ml_summary.items()},
        "unseen_projects": projects,
    }
    (results / "assess_summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False))
    model.update_model_card(test_f1_macro=round(metrics["f1_macro"], 4),
                            test_binary_f1=round(metrics["bin_f1"], 4),
                            test_owasp_micro_f1=round(ml_summary["micro_f1"], 4))
    print(json.dumps({k: v for k, v in summary.items() if k != "unseen_projects"}, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--skip-sample", action="store_true")
    main(ap.parse_args().skip_sample)
