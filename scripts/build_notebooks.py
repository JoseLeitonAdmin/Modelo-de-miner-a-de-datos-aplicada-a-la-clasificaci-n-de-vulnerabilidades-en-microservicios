"""Genera los notebooks SEMMA (notebooks/0X_*.ipynb). Ejecutarlos después con:
    python scripts/build_notebooks.py --execute
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import nbformat as nbf

ROOT = Path(__file__).resolve().parents[1]
NB_DIR = ROOT / "notebooks"

SETUP = """import sys, warnings
from pathlib import Path
ROOT = Path.cwd().parent if Path.cwd().name == "notebooks" else Path.cwd()
sys.path.insert(0, str(ROOT / "src"))
warnings.filterwarnings("ignore")
import pandas as pd, numpy as np
import matplotlib.pyplot as plt
pd.set_option("display.max_colwidth", 120); pd.set_option("display.width", 200)
plt.rcParams.update({"figure.dpi": 110, "axes.spines.top": False, "axes.spines.right": False})
GREEN = "#1b6b3a"; RED = "#b42318"; GREY = "#98a2b3"
"""


def md(s):
    return nbf.v4.new_markdown_cell(s.strip())


def code(s):
    return nbf.v4.new_code_cell(s.strip())


def nb_sample():
    return [
        md("""
# Fase 1 · SAMPLE — Muestreo y selección de datos
**Objetivo:** construir un dataset etiquetado y representativo de código fuente y configuración de microservicios,
vulnerable y seguro, asociado a categorías OWASP Top 10:2025 y OWASP API Security Top 10:2023.

**Fuentes y procedimiento de muestreo**
* *Casos controlados desarrollados por el equipo* (fuente admitida por la guía): ~940 plantillas de fragmentos
  realistas escritas a partir de los patrones documentados en los casos de prueba de **OWASP Benchmark** (Java),
  **NIST SARD/Juliet**, las fichas **CWE** (ejemplos "Demonstrative Examples") y la documentación de
  **OWASP API Security Top 10:2023**. Cubren Python (FastAPI/Flask/Django), TypeScript (NestJS), JavaScript
  (Express/Fastify/Koa), Java (Spring Boot) y configuración (application.yml/properties, Dockerfile, docker-compose,
  .env, package.json, requirements.txt, pom.xml, OpenAPI, gateways).
* Cada plantilla vulnerable tiene casi siempre una **contraparte segura** (mismo dominio, implementación correcta):
  son *negativos difíciles* que obligan al modelo a aprender el patrón de seguridad y no el dominio.
* Se añaden fragmentos **benignos genéricos** (DTOs, health checks, módulos, mappers…) para reflejar que en un
  proyecto real la mayoría del código no es vulnerable.
* Cada plantilla se instancia varias veces sustituyendo identificadores, rutas, hosts, secretos e insertando ruido
  benigno → variación léxica sin cambiar la etiqueta.

**Partición sin filtraciones:** todas las variantes de una plantilla comparten `template_id` y se asignan a la misma
partición (`StratifiedGroupKFold`, ≈70/15/15). Así validación y prueba contienen *formas de código nunca vistas*.
"""),
        code(SETUP),
        code("""from vulnminer.semma import sample
from vulnminer.semma.generator import load_templates
templates = load_templates()
print(f"Plantillas: {len(templates)}")
pd.Series([t["source_module"] for t in templates]).value_counts().rename("plantillas por módulo")"""),
        code("""df = sample.run(seed=42)   # genera, deduplica, particiona y guarda en data/
print("Registros:", len(df), "| vulnerables:", int(df.is_vulnerable.sum()), "| no vulnerables:", int((df.is_vulnerable == 0).sum()))
df.head(3)[["id", "language", "framework", "cwe_id", "owasp_2025", "owasp_api_2023", "template_id"]]"""),
        md("Cumple las condiciones mínimas: **≥ 500 registros** y **≥ 100 ejemplos no vulnerables**."),
        code("""assert len(df) >= 500 and (df.is_vulnerable == 0).sum() >= 100
pd.crosstab(df.cwe_id, df.split, margins=True)"""),
        md("### Verificación de independencia entre particiones"),
        code("""sample.check_leakage(df)"""),
        md("Ningún `template_id` ni código (hash normalizado) aparece en dos particiones → no hay filtración de información."),
        md("### Tabla de correspondencias CWE → OWASP\n`tipo_relacion = oficial`: el CWE figura en la lista publicada por OWASP para esa categoría; `propuesta`: asociación razonada por el equipo (OWASP API 2023 no publica listas de CWE)."),
        code("""pd.read_csv(ROOT / "data" / "cwe_owasp_mapping.csv")"""),
        md("### Diccionario de datos"),
        code("""pd.read_csv(ROOT / "data" / "diccionario_datos.csv")"""),
        code("""print(df[df.cwe_id == "CWE-89"].iloc[0].code_snippet)
print("-" * 60)
print(df[(df.cwe_id == "NONE") & (df.safe_counterpart_of == "CWE-89")].iloc[0].code_snippet)"""),
    ]


def nb_explore():
    return [
        md("""
# Fase 2 · EXPLORE — Análisis exploratorio de datos
Se examinan tamaño, balance de clases, cobertura OWASP, lenguajes, longitud de los fragmentos, patrones frecuentes,
duplicados, valores faltantes y consistencia de etiquetas."""),
        code(SETUP),
        code("""df = pd.read_csv(ROOT / "data" / "dataset_vulnminer.csv", keep_default_na=False)
df["lineas"] = df.code_snippet.str.count("\\n") + 1
df["caracteres"] = df.code_snippet.str.len()
print("Registros:", len(df)); print("Columnas:", list(df.columns))"""),
        md("## 1. Calidad: nulos, duplicados y consistencia de etiquetas"),
        code("""from vulnminer.catalog import CWE_CATALOG
quality = {
    "valores_faltantes": int((df.replace("", np.nan)[["code_snippet", "language", "cwe_id"]].isna()).sum().sum()),
    "duplicados_exactos_codigo": int(df.code_snippet.duplicated().sum()),
    "duplicados_normalizados (sha1)": int(df.sha1.duplicated().sum()),
    "is_vulnerable inconsistente con cwe_id": int(((df.cwe_id == "NONE") != (df.is_vulnerable == 0)).sum()),
    "owasp inconsistente con tabla CWE": int(sum(r.cwe_id != "NONE" and r.owasp_2025 != ("|".join(CWE_CATALOG[r.cwe_id]["owasp_2025"]) or "NONE") for r in df.itertuples())),
}
pd.Series(quality, name="conteo")"""),
        md("## 2. Estadística descriptiva de los fragmentos"),
        code("""df.groupby("artifact_type")[["lineas", "caracteres"]].describe().round(1)"""),
        md("## 3. Vulnerables vs no vulnerables (desbalance binario)"),
        code("""counts = df.is_vulnerable.map({0: "No vulnerable", 1: "Vulnerable"}).value_counts()
fig, ax = plt.subplots(figsize=(5, 3.2))
ax.bar(counts.index, counts.values, color=[GREEN if i == "No vulnerable" else RED for i in counts.index])
for i, v in enumerate(counts.values): ax.text(i, v, f"{v} ({v/len(df):.0%})", ha="center", va="bottom")
ax.set_title("Distribución vulnerable / no vulnerable"); ax.set_ylabel("registros"); plt.show()"""),
        md("**Interpretación:** ~46 % de los registros es código seguro. Es un balance deliberado: en un proyecto real predomina el código seguro y el modelo debe saber decir *no vulnerable*."),
        md("## 4. Distribución por clase CWE (desbalance multiclase)"),
        code("""vc = df.cwe_id.value_counts()
fig, ax = plt.subplots(figsize=(9, 4))
ax.barh(vc.index[::-1], vc.values[::-1], color=[GREY if c == "NONE" else GREEN for c in vc.index[::-1]])
ax.set_title("Registros por clase (CWE)"); ax.set_xlabel("registros"); plt.show()
print(f"Razón de desbalance (mayor/menor clase vulnerable): {vc.drop('NONE').max() / vc.drop('NONE').min():.1f}")"""),
        md("**Interpretación:** entre clases vulnerables el desbalance es moderado (≈3:1). CWE-1395 (dependencias) es la menos representada porque los manifiestos admiten poca variación. Se compensa con `class_weight='balanced'` en la fase MODIFY/MODEL."),
        md("## 5. Distribución por categoría OWASP (multietiqueta)"),
        code("""from vulnminer.catalog import OWASP_2025, OWASP_API_2023
o25 = df[df.owasp_2025 != "NONE"].owasp_2025.str.split("|").explode().value_counts().reindex(OWASP_2025, fill_value=0)
api = df[df.owasp_api_2023 != "NONE"].owasp_api_2023.str.split("|").explode().value_counts().reindex(OWASP_API_2023, fill_value=0)
fig, axes = plt.subplots(1, 2, figsize=(13, 4))
axes[0].bar(o25.index, o25.values, color=GREEN); axes[0].set_title("OWASP Top 10:2025"); axes[0].tick_params(axis="x", rotation=60)
axes[1].bar(api.index, api.values, color="#1f4e8c"); axes[1].set_title("OWASP API Security Top 10:2023"); axes[1].tick_params(axis="x", rotation=60)
plt.tight_layout(); plt.show()
pd.DataFrame({"OWASP 2025": o25}).T"""),
        md("**Interpretación:** mayor representación: A01 (control de acceso: BOLA, función, SSRF, path traversal), A02/A04/A05/A07. Menor: A03 y A06 (parcial). **API6 y API9 tienen 0 registros** y se declaran como *no evaluadas*. Los 18 de 20 restantes tienen ejemplos."),
        md("## 6. Distribución por lenguaje y tipo de artefacto"),
        code("""fig, axes = plt.subplots(1, 2, figsize=(12, 3.8))
lv = df.language.value_counts(); axes[0].bar(lv.index, lv.values, color=GREEN); axes[0].set_title("Registros por lenguaje/formato"); axes[0].tick_params(axis="x", rotation=45)
pd.crosstab(df.language, df.is_vulnerable).plot(kind="bar", stacked=True, ax=axes[1], color=[GREEN, RED]); axes[1].set_title("Vulnerables por lenguaje"); axes[1].legend(["no vuln.", "vuln."])
plt.tight_layout(); plt.show()"""),
        md("**Interpretación:** se cubren los 4 lenguajes del alcance (Java, Python, JavaScript, TypeScript) más formatos de configuración; el requisito mínimo es 2."),
        md("## 7. Longitud de los fragmentos"),
        code("""fig, ax = plt.subplots(figsize=(8, 3.5))
for lab, color in (("Vulnerable", RED), ("No vulnerable", GREEN)):
    sub = df[df.is_vulnerable == (lab == "Vulnerable")]
    ax.hist(sub.lineas, bins=range(1, 35), alpha=.6, label=lab, color=color)
ax.set_xlabel("líneas por fragmento"); ax.legend(); ax.set_title("Longitud de fragmentos"); plt.show()"""),
        md("**Interpretación:** las distribuciones de longitud se solapan; la longitud no delata la etiqueta (evita un atajo trivial para el modelo)."),
        md("## 8. Frecuencia de características / patrones relevantes por clase"),
        code("""from vulnminer.features import StaticCodeFeatureExtractor, FEATURE_NAMES
F = pd.DataFrame(StaticCodeFeatureExtractor().transform(df.code_snippet), columns=FEATURE_NAMES)
binary = [c for c in FEATURE_NAMES if F[c].isin([0, 1]).all()]
freq = F[binary].groupby(df.cwe_id).mean()
top = freq.max().sort_values(ascending=False).index[:24]
fig, ax = plt.subplots(figsize=(13, 6))
im = ax.imshow(freq[top].values, cmap="Greens", aspect="auto")
ax.set_xticks(range(len(top)), top, rotation=70, ha="right"); ax.set_yticks(range(len(freq)), freq.index)
fig.colorbar(im, ax=ax, label="fracción de fragmentos con el patrón"); ax.set_title("Frecuencia de indicadores estructurales por clase"); plt.show()"""),
        md("**Interpretación:** cada clase activa indicadores característicos (p. ej. `sql_dynamic` en CWE-89, `shell_exec` en CWE-78, `unsafe_deserialization` en CWE-502), pero **ninguno es exclusivo**: también aparecen en código seguro (NONE). Por eso no basta una regla y se necesita un modelo que combine evidencias."),
        code("""from collections import Counter
from vulnminer.features import code_tokenizer
def top_tokens(sub, n=12):
    c = Counter(t for s in sub for t in set(code_tokenizer(s)) if len(t) > 2)
    return [w for w, _ in c.most_common(n)]
pd.DataFrame({c: top_tokens(df[df.cwe_id == c].code_snippet) for c in ["CWE-89", "CWE-798", "CWE-918", "CWE-502", "NONE"]})"""),
        md("""## Conclusiones sobre calidad y representatividad
* Dataset sin valores faltantes, sin duplicados (exactos ni normalizados) y con etiquetas consistentes con la tabla CWE→OWASP.
* Supera los mínimos (≥500 registros, ≥100 no vulnerables) y cubre 4 lenguajes + 6 formatos de configuración.
* Desbalance multiclase moderado → `class_weight="balanced"` y métricas macro.
* **Limitación:** los datos provienen de casos controlados; aunque varían estructura, framework y vocabulario, no capturan toda la diversidad del código real. Por eso la evaluación (fase ASSESS) incluye un proyecto de microservicios escrito de forma independiente.
* 18 de 20 categorías OWASP tienen ejemplos; API6:2023 y API9:2023 se declaran no evaluadas."""),
    ]


def nb_modify():
    return [
        md("""
# Fase 3 · MODIFY — Preparación y transformación de datos
1. Limpieza: normalización de espacios/tabulaciones, eliminación de líneas vacías (`clean_code`).
2. Tokenización específica para código (`code_tokenizer`): identificadores completos + sub-tokens camelCase/snake_case, números largos → `<num>`, y símbolos relevantes (`+`, `${`, `==`, `*`…).
3. Representación léxica: **TF-IDF** de unigramas y bigramas de tokens (`min_df=2`, `max_df=0.9`, `sublinear_tf`).
4. Representación estructural: **57 características** independientes del lenguaje (consultas dinámicas, guardas de autenticación, validación de entrada, criptografía, manejo de excepciones, configuración, tokens/credenciales, endpoints REST, dependencias…) escaladas con `MaxAbsScaler` y ponderadas ×2.
5. Desbalance: `class_weight="balanced"` en el clasificador (no se sobremuestrea para no duplicar plantillas).
6. Todo se encapsula en un `Pipeline`/`FeatureUnion` de scikit-learn que se ajusta **solo con entrenamiento** y se serializa junto al modelo."""),
        code(SETUP),
        code("""from vulnminer.semma import sample
from vulnminer.features import clean_code, code_tokenizer, build_preprocessor, feature_names, FEATURE_NAMES
train_df, val_df, test_df = sample.load_splits()
print(len(train_df), len(val_df), len(test_df))"""),
        md("## Limpieza y tokenización (ejemplo)"),
        code("""raw = train_df[train_df.cwe_id == "CWE-89"].iloc[0].code_snippet
print(clean_code(raw)); print(code_tokenizer(clean_code(raw))[:40])"""),
        md("## Características estructurales (ejemplo)"),
        code("""from vulnminer.features import extract_features
v = extract_features(clean_code(raw))
pd.Series(v, index=FEATURE_NAMES)[lambda s: s > 0]"""),
        md("## Matriz de características (ajustada solo con train)"),
        code("""pre = build_preprocessor()
X_train = pre.fit_transform(train_df.code_snippet.map(clean_code))
X_val = pre.transform(val_df.code_snippet.map(clean_code))
X_test = pre.transform(test_df.code_snippet.map(clean_code))
names = feature_names(pre)
print("Forma train:", X_train.shape, "| val:", X_val.shape, "| test:", X_test.shape)
print("Vocabulario TF-IDF:", len(names) - len(FEATURE_NAMES), "| estructurales:", len(FEATURE_NAMES))
print(f"Densidad de la matriz: {X_train.nnz / (X_train.shape[0] * X_train.shape[1]):.4f}")"""),
        code("""import scipy.sparse as sp
(ROOT / "data" / "processed").mkdir(exist_ok=True)
sp.save_npz(ROOT / "data" / "processed" / "X_train.npz", sp.csr_matrix(X_train))
pd.Series(names).to_csv(ROOT / "data" / "processed" / "feature_names.csv", index=False, header=["feature"])
sample_matrix = pd.DataFrame(X_train[:8].toarray(), columns=names)
sample_matrix.loc[:, (sample_matrix != 0).any()].iloc[:, -20:].round(3)"""),
        md("## Tokens con mayor TF-IDF medio por clase"),
        code("""Xd = X_train.tocsc()
rows = {}
for c in ["CWE-89", "CWE-78", "CWE-798", "CWE-918", "CWE-1395", "NONE"]:
    idx = np.where(train_df.cwe_id.values == c)[0]
    m = np.asarray(Xd[idx].mean(axis=0)).ravel()[: len(names) - len(FEATURE_NAMES)]
    rows[c] = [names[i].replace("tok__", "") for i in m.argsort()[::-1][:10]]
pd.DataFrame(rows)"""),
        md("""## Justificación de las transformaciones
* **Sub-tokens**: `findOneById`, `find_one_by_id` comparten `find/one/by/id` → generalización entre lenguajes y convenciones.
* **Símbolos**: la concatenación (`+`) o interpolación (`${`, f-strings) dentro de consultas es la señal clave de inyección.
* **Bigramas**: capturan construcciones como `shell =`, `verify false`, `allow origins`.
* **Características estructurales**: aportan conocimiento de dominio independiente del vocabulario y mejoran la generalización a plantillas no vistas (ver ablación en ASSESS).
* **Ajuste solo con train** y particiones agrupadas → sin fuga de información del vocabulario hacia validación/prueba."""),
    ]


def nb_model():
    return [
        md("""
# Fase 4 · MODEL — Construcción y comparación de modelos
Se comparan **cuatro algoritmos supervisados** sobre el mismo pipeline de características:

| Algoritmo | Justificación | Hiperparámetros explorados |
|---|---|---|
| Regresión Logística | lineal, probabilidades calibradas, interpretable (coeficientes) | `C ∈ {0.3, 1, 3}` |
| SVM lineal (calibrada) | margen máximo, robusta en texto disperso de alta dimensión | `C ∈ {0.03, 0.1, 0.5}` |
| Random Forest | no lineal, captura interacciones entre indicadores | `max_features ∈ {sqrt, 0.1}`, `min_samples_leaf ∈ {1, 3}` |
| Naive Bayes Complementario | línea base clásica para texto desbalanceado | `alpha ∈ {0.05, 0.3, 1}` |

**Validación:** `GridSearchCV` con `GroupKFold(4)` agrupando por plantilla (los pliegues tampoco comparten plantillas) y métrica `f1_macro`. Los mejores de cada algoritmo se comparan en el conjunto de **validación**. El seleccionado se reentrena con train+val y se serializa. El conjunto de prueba no se toca hasta ASSESS."""),
        code(SETUP),
        code("""from vulnminer.semma import sample, model
train_df, val_df, test_df = sample.load_splits()
comparison, fitted = model.tune_and_compare(train_df, val_df)"""),
        code("""cols = ["modelo", "mejores_hiperparametros", "cv_f1_macro", "train_f1_macro", "val_precision_macro", "val_recall_macro", "val_f1_macro", "val_bin_precision", "val_bin_recall", "val_bin_f1", "tiempo_s"]
comparison[cols].round(3)"""),
        code("""fig, ax = plt.subplots(figsize=(10, 4))
x = np.arange(len(comparison)); w = .2
for k, (col, color) in enumerate([("cv_f1_macro", GREY), ("val_f1_macro", GREEN), ("val_bin_f1", "#1f4e8c"), ("train_f1_macro", "#d0d5dd")]):
    ax.bar(x + (k - 1.5) * w, comparison[col], w, label=col, color=color)
ax.set_xticks(x, comparison.modelo); ax.set_ylim(0, 1); ax.legend(ncol=4, fontsize=8); ax.set_title("Comparación experimental de algoritmos"); plt.show()"""),
        md("""**Criterio de selección:** mayor F1 macro en validación (todas las clases pesan igual, incluso las minoritarias); desempate por F1 de detección binaria (vulnerable/no vulnerable) y menor brecha train–validación (menor sobreajuste). Además se valora que el modelo produzca probabilidades útiles para la regla de abstención y sea interpretable."""),
        code("""best = model.select_best(comparison)
print("Modelo seleccionado:", best)
final = model.fit_final(best, fitted[best], train_df, val_df)
model.save_model(final, best, comparison)
comparison.to_csv(model.RESULTS_DIR / "model_comparison.csv", index=False)
print("Serializado en:", model.PIPELINE_PATH)"""),
        md("## Asignación de etiquetas OWASP (multietiqueta)\nEl modelo predice el CWE; las etiquetas de ambos estándares se derivan de la tabla CWE→OWASP. Si un segundo CWE supera 0.30 de probabilidad se añade como etiqueta secundaria. Si la probabilidad máxima no alcanza el umbral pero P(vulnerable) es alta, el hallazgo queda **Pendiente de revisión** sin categoría."),
        code("""from vulnminer.features import clean_code
from vulnminer.predictor import decide
from vulnminer.catalog import owasp_labels_for
ejemplo = test_df[test_df.cwe_id != "NONE"].sample(5, random_state=1)
P = final.predict_proba(ejemplo.code_snippet.map(clean_code))
for (_, r), p in zip(ejemplo.iterrows(), P):
    d = decide(p, list(final.classes_), 0.55, 0.65, 0.30)
    labs = sorted({l for c in ([d["cwe"]] + d["secondary"] if d["cwe"] else []) for l in owasp_labels_for(c)})
    print(f"real={r.cwe_id:9s} pred={str(d['cwe']):9s} conf={d['confidence']:.2f} decisión={d['decision']:10s} OWASP={labs}")"""),
        md("## Interpretabilidad: términos con mayor peso por clase"),
        code("""from vulnminer.features import feature_names
clf = final.named_steps["clf"]
names = feature_names(final.named_steps["features"])
if hasattr(clf, "coef_"):
    W = clf.coef_
elif hasattr(clf, "calibrated_classifiers_"):
    W = np.mean([c.estimator.coef_ for c in clf.calibrated_classifiers_], axis=0)
else:
    W = None
if W is not None:
    show = {c: [names[i] for i in W[list(final.classes_).index(c)].argsort()[::-1][:8]] for c in ["CWE-89", "CWE-639", "CWE-798", "CWE-918", "CWE-755", "NONE"]}
    display(pd.DataFrame(show))
else:
    imp = pd.Series(clf.feature_importances_, index=names).sort_values(ascending=False).head(25)
    display(imp)"""),
    ]


def nb_assess():
    return [
        md("""
# Fase 5 · ASSESS — Evaluación del modelo y de la herramienta
1. Métricas sobre el **conjunto de prueba independiente** (plantillas nunca vistas): precisión, recall, F1, F1 macro y por clase.
2. Matrices de confusión (multiclase y binaria).
3. Evaluación **multietiqueta por categoría OWASP** aplicando la misma regla de decisión que la CLI.
4. Análisis de falsos positivos y falsos negativos.
5. Sobreajuste y generalización (train vs val vs test, ablación de características, umbrales).
6. Pruebas funcionales de la CLI sobre un **proyecto de microservicios no usado en el entrenamiento**."""),
        code(SETUP),
        code("""import joblib, json
from IPython.display import Image, display
from vulnminer.semma import sample, assess, model
train_df, val_df, test_df = sample.load_splits()
pipe = joblib.load(model.PIPELINE_PATH)
card = json.loads(model.MODEL_CARD_PATH.read_text()); print("Modelo:", card["model_name"], card["hyperparameters"])"""),
        md("## 1. Métricas globales en test (multiclase CWE)"),
        code("""metrics, rep, cm, labels = assess.multiclass_report(pipe, test_df)
pd.Series(metrics).round(4)"""),
        code("""rep.round(3)"""),
        md("## 2. Matrices de confusión"),
        code("""assess.plot_confusion(cm, labels, f"Matriz de confusión (test) — {card['model_name']}", "confusion_matrix_test.png"); plt.show()
bcm = assess.binary_confusion(pipe, test_df)
pd.DataFrame(bcm, index=["real: no vulnerable", "real: vulnerable"], columns=["pred: no vulnerable", "pred: vulnerable"])"""),
        md("## 3. Evaluación multietiqueta por categoría OWASP (regla de decisión de la CLI)"),
        code("""dec = assess.decisions(pipe, test_df)
ml_summary, per_label = assess.multilabel_report(dec)
display(pd.Series(ml_summary).round(4))
per_label.round(3)"""),
        code("""ev = per_label[per_label.evaluada]
fig, ax = plt.subplots(figsize=(12, 4))
x = np.arange(len(ev)); w = .27
ax.bar(x - w, ev.precision, w, label="precision", color=GREY); ax.bar(x, ev.recall, w, label="recall", color="#1f4e8c"); ax.bar(x + w, ev.f1, w, label="F1", color=GREEN)
ax.set_xticks(x, ev.categoria, rotation=60); ax.set_ylim(0, 1); ax.legend(); ax.set_title("Desempeño por categoría OWASP (test)"); plt.show()"""),
        md("## 4. Análisis de errores"),
        code("""fp, fn, pairs = assess.error_analysis(pipe, test_df, dec)
print("Confusiones más frecuentes entre clases vulnerables:"); display(pairs.head(10))
print("Falsos positivos (código seguro marcado como vulnerable):"); display(fp)
print("Falsos negativos (vulnerables no detectados):"); display(fn)"""),
        md("## 5. Sobreajuste, ablación y umbrales"),
        code("""ov = assess.overfitting_table(pipe, train_df, val_df, test_df)
ov"""),
        md("El modelo final se reentrenó con train+val, por eso su F1 en esas particiones es alto; la cifra honesta de generalización es la de **test**. La brecha refleja memorización de plantillas: es el principal riesgo identificado."),
        code("""abl = assess.ablation(train_df, test_df)
abl[["variante", "f1_macro", "bin_f1", "precision_macro", "recall_macro"]]"""),
        md("### Estabilidad: validación cruzada agrupada (5 pliegues sobre todo el dataset)\nEl conjunto de prueba tiene ~3 plantillas por clase, por lo que las métricas por categoría varían mucho según qué plantillas caen en test. La validación cruzada agrupada da una estimación más estable (media ± desviación)."),
        code("""assess.grouped_cv_stability(pipe, pd.concat([train_df, val_df, test_df], ignore_index=True))"""),
        code("""curve = assess.threshold_curve(pipe, test_df)
fig, ax = plt.subplots(figsize=(7, 3.5))
ax.plot(curve.umbral, curve.precision_deteccion, "-o", label="precisión detección", color=GREY)
ax.plot(curve.umbral, curve.recall_deteccion, "-o", label="recall detección", color="#1f4e8c")
ax.plot(curve.umbral, curve.precision_cwe, "-o", label="precisión CWE", color=GREEN)
ax.axvline(0.55, ls="--", color=RED, lw=1); ax.set_xlabel("umbral de confianza"); ax.legend(); ax.set_title("Compromiso precisión/recall según umbral"); plt.show()"""),
        md("## 6. Prueba funcional sobre un proyecto de microservicios no usado en el entrenamiento\n`examples/proyecto-microservicios`: api-gateway (Express), user-service (NestJS), product-service (Spring Boot), order-service (FastAPI) y docker-compose, escrito a mano e independiente de las plantillas, con 34 debilidades anotadas en `examples/ground_truth_proyecto-microservicios.json`."),
        code("""res = assess.evaluate_project(ROOT / "examples" / "proyecto-microservicios", ROOT / "examples" / "ground_truth_proyecto-microservicios.json", pipe)
detail = res.pop("detail")
display(pd.Series({k: v for k, v in res.items()}))
detail.sort_values(["resultado", "file"])"""),
        code("""import subprocess, sys
out = subprocess.run([sys.executable, "-m", "vulnminer.cli", "scan", str(ROOT / "examples" / "proyecto-microservicios"), "--summary-only", "--output", str(ROOT / "results" / "reportes_ejemplo")],
                     capture_output=True, text=True, env={**__import__("os").environ, "PYTHONPATH": str(ROOT / "src"), "COLUMNS": "120"})
print(out.stdout[-3500:])"""),
        md("""## Conclusiones sobre la capacidad de generalización
Ver la sección de resultados del informe técnico (`docs/informe_tecnico.md`), que interpreta estas cifras. En resumen:
* Sobre plantillas nunca vistas el modelo mantiene una detección binaria útil y un F1 macro moderado; las clases con señales sintácticas claras (inyección SQL/comandos, deserialización, secretos, TLS deshabilitado) se reconocen mejor que las que dependen de la lógica (BOLA, autorización a nivel de función, asignación masiva).
* Las características estructurales mejoran la generalización frente a TF-IDF solo (ablación).
* La regla de abstención convierte predicciones inciertas en *Pendiente de revisión* en vez de asignar categorías arbitrarias.
* En el proyecto independiente, la herramienta localiza la mayoría de las debilidades anotadas con un número acotado de falsos positivos, que deben verificarse manualmente."""),
    ]


NOTEBOOKS = {
    "01_sample.ipynb": nb_sample,
    "02_explore.ipynb": nb_explore,
    "03_modify.ipynb": nb_modify,
    "04_model.ipynb": nb_model,
    "05_assess.ipynb": nb_assess,
}


def build(execute: bool, only: list[str] | None = None):
    NB_DIR.mkdir(exist_ok=True)
    for name, fn in NOTEBOOKS.items():
        if only and not any(o in name for o in only):
            continue
        nb = nbf.v4.new_notebook()
        nb.cells = fn()
        nb.metadata["kernelspec"] = {"name": "python3", "display_name": "Python 3", "language": "python"}
        path = NB_DIR / name
        if execute:
            from nbclient import NotebookClient
            print(f"Ejecutando {name}…", flush=True)
            NotebookClient(nb, timeout=3600, kernel_name="python3", resources={"metadata": {"path": str(NB_DIR)}}).execute()
        nbf.write(nb, path)
        print(f"Escrito {path}")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--execute", action="store_true")
    ap.add_argument("--only", nargs="*")
    a = ap.parse_args()
    build(a.execute, a.only)
