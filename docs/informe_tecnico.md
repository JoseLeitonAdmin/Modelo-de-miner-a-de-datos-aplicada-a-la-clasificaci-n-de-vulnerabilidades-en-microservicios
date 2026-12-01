# Informe técnico — VulnMiner

**ESPE · Desarrollo de Software Seguro · Laboratorio 1**  
**Fecha de evaluación:** 1 de diciembre de 2026

## Resumen ejecutivo

VulnMiner es una CLI de análisis estático asistida por aprendizaje supervisado. Procesa código y configuración de microservicios, clasifica fragmentos por CWE, deriva categorías OWASP y crea informes JSON y HTML. No utiliza modelos de lenguaje; las características estáticas son entradas del clasificador y no sustituyen su decisión.

El dataset contiene **5 543 registros**, entre ellos **2 566 fragmentos seguros**. Se compararon cuatro clasificadores; Regresión Logística obtuvo el mejor F1 macro en validación (**0,4617**) y fue serializada. En el conjunto de prueba independiente alcanzó F1 macro **0,6065**. El resultado demuestra funcionamiento experimental, no una garantía de detección: el rendimiento por clase varía y la revisión humana es necesaria.

## Objetivo y alcance

Clasificar posibles debilidades de código, API, manifiestos y configuración en microservicios. La herramienta admite Python, Java, TypeScript y JavaScript, además de YAML, properties, Dockerfile y manifiestos de dependencias. Detecta servicios, conserva rutas y líneas, presenta evidencia, estima severidad por separado de la confianza y genera los dos formatos de reporte solicitados.

La cobertura del catálogo excede los mínimos de la actividad. Se declaran explícitamente las categorías parciales y no evaluadas; disponer de una categoría en el catálogo no implica que el modelo pueda detectarla de forma fiable.

## Metodología SEMMA

1. **Sample.** `src/vulnminer/semma/generator.py` genera registros etiquetados con CWE, OWASP, lenguaje, tipo de artefacto y plantilla de origen. Se conserva una contraparte segura para varias debilidades. La partición 70/15/15 agrupa por plantilla (`StratifiedGroupKFold`) para que variantes de una misma plantilla no aparezcan a ambos lados de la evaluación. La auditoría almacenada en `results/sample_leakage_check.json` muestra cero plantillas o fragmentos duplicados entre particiones.
2. **Explore.** `notebooks/02_explore.ipynb` documenta distribución de clases, lenguajes, fuentes, duplicados y características del código; conserva gráficos y salidas para presentación.
3. **Modify.** `src/vulnminer/features.py` normaliza y tokeniza identificadores de código, crea TF-IDF de unigramas/bigramas y 57 variables estructurales. La transformación forma parte del pipeline serializado y se ajusta dentro del flujo de entrenamiento para evitar fuga de datos.
4. **Model.** Se comparan Regresión Logística, SVM lineal calibrada, Naive Bayes Complementario y Random Forest. La búsqueda usa validación cruzada agrupada por plantilla en train; la selección prioriza F1 macro en validation. El pipeline final se ajusta con train+validation; test permanece separado.
5. **Assess.** Se registran métricas multiclase por CWE, métricas binarias vulnerable/seguro, evaluación multietiqueta OWASP, matrices de confusión, falsos positivos/negativos, umbrales, ablación y una prueba en un proyecto de ejemplo con etiquetas de referencia. Los resultados están en `results/`.

## Dataset y modelo

| Propiedad | Resultado |
|---|---:|
| Registros etiquetados | 5 543 |
| Registros no vulnerables (`NONE`) | 2 566 |
| Clases de salida | 18 (17 CWE y `NONE`) |
| Particiones train / validation / test | 3 955 / 792 / 796 |
| Lenguajes de programación | Python, Java, TypeScript y JavaScript |
| Formatos adicionales | YAML, properties, Dockerfile, JSON, XML y texto |
| Clasificador seleccionado | Regresión Logística, `C=3.0` |
| Pipeline serializado | `models/vulnminer_pipeline.joblib` |

El detalle de columnas está en `data/diccionario_datos.csv`; las correspondencias CWE–OWASP están en `data/cwe_owasp_mapping.csv`. Las asociaciones marcadas como propuestas son razonadas por el proyecto y no deben confundirse con una correspondencia oficial publicada por OWASP.

## Resultados de evaluación

### Comparación y prueba independiente

La tabla de comparación es `results/model_comparison.csv`. El F1 macro de validación fue **0,4617** para Regresión Logística, **0,4512** para Naive Bayes Complementario, **0,4476** para SVM lineal calibrada y **0,3164** para Random Forest.

| Métrica en test | Resultado |
|---|---:|
| Accuracy multiclase | 0,6281 |
| Precision macro | 0,6087 |
| Recall macro | 0,6277 |
| F1 macro | 0,6065 |
| F1 binario vulnerable/seguro | 0,7055 |
| F1 micro multietiqueta OWASP | 0,6331 |

La diferencia entre validation y test, junto con la variación por categoría, aconseja no interpretar estos valores como rendimiento garantizado en repositorios arbitrarios. Los resultados completos, falsos positivos/negativos y matriz de confusión están en `results/assess_summary.json` y `results/`.

### Proyecto de ejemplo con etiquetas de referencia

`examples/proyecto-microservicios/` se mantuvo fuera del entrenamiento y tiene 34 debilidades anotadas en `examples/ground_truth_proyecto-microservicios.json`. La evaluación registrada encontró 25 coincidencias exactas de CWE y 2 coincidencias por categoría OWASP; precision **0,7714**, recall **0,7941** y F1 **0,7826** bajo la tolerancia de línea documentada en `src/vulnminer/semma/assess.py`. Hubo 8 falsos positivos y 7 falsos negativos. Esta prueba es un benchmark controlado pequeño, no una evaluación independiente de producción.

### Demostración sobre `proyectoPrueba`

El escaneo de `proyectoPrueba/secure-chat-backend` identificó **2 microservicios** (NestJS/TypeScript y FastAPI/Python), analizó **82 archivos** y clasificó **211 fragmentos**. Produjo **46 hallazgos potenciales**: 32 clasificados y 14 pendientes de revisión. Los reportes se guardan en:

* `results/proyectoPrueba/analisis.html`
* `results/proyectoPrueba/analisis.json`

Este proyecto no tiene una verdad de referencia etiquetada para esta tarea. Por tanto, las 46 alertas **no son 46 vulnerabilidades confirmadas** y no se reporta precision/recall para este escaneo. Cada hallazgo requiere verificación manual y, en los casos de autorización, pruebas dinámicas.

## Cobertura OWASP declarada

* **OWASP Top 10:2025:** nueve categorías evaluadas por las clases CWE disponibles; A06 se evalúa parcialmente, solo para consumo de recursos sin límites.
* **OWASP API Security Top 10:2023:** API1, API2, API3, API4, API5, API7, API8 y API10 evaluadas.
* **No evaluadas:** API6 (flujos de negocio sensibles) y API9 (inventario de API desplegadas). Requieren contexto de negocio o infraestructura que los fragmentos estáticos no proporcionan.

El comando `vulnminer catalog` imprime las 20 categorías con su estado y justificación. La tabla completa también aparece en ambos reportes.

## Entregables

* Dataset etiquetado, diccionario y correspondencias: `data/`.
* Cinco notebooks de las fases SEMMA: `notebooks/01_sample.ipynb`–`05_assess.ipynb`.
* Pipeline serializado y ficha técnica: `models/`.
* CLI instalable y código fuente: `src/vulnminer/`, configurado mediante `pyproject.toml`.
* Reportes JSON/HTML de la demostración: `results/proyectoPrueba/`.
* Métricas, tablas y figura de evaluación: `results/`.
* Pruebas automatizadas: `tests/`.

## Instalación, reproducción y demostración

Desde la carpeta `laboratorio1`:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest -q
vulnminer info
vulnminer catalog
vulnminer scan ../proyectoPrueba/secure-chat-backend \
  --output results/proyectoPrueba --format json,html --summary-only
```

El modelo distribuido permite ejecutar la CLI sin reentrenar. Para reproducir las fases y regenerar dataset, modelo y resultados:

```bash
python scripts/run_semma.py
python scripts/build_notebooks.py --execute
```

La ejecución completa de entrenamiento puede tardar varios minutos. Los notebooks y artefactos incluidos documentan una corrida ya evaluada.

## Limitaciones y uso responsable

* El análisis es estático y segmentado: no reconstruye flujo de datos completo entre funciones, archivos o servicios.
* La verdad de referencia y el dataset contienen casos controlados; el desempeño real puede diferir. El conjunto real `proyectoPrueba` carece de etiquetas para cuantificar sus falsos positivos/falsos negativos.
* Autorización, reglas de negocio, inventario de API y configuración efectiva dependen de ejecución/despliegue; algunos resultados exigen pruebas dinámicas.
* Una correlación aprendida puede reflejar patrones del corpus y no causalidad. Las características auxiliares corroboran evidencia, pero no prueban explotabilidad.
* Los reportes son triage para revisión, no un dictamen de seguridad ni sustituto de análisis humano.
