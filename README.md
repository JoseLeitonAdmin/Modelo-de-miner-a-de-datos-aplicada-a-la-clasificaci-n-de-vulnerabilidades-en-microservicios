# VulnMiner: minería de datos para clasificar vulnerabilidades en microservicios

**ESPE · Desarrollo de Software Seguro · Laboratorio 1**

VulnMiner es una herramienta de línea de comandos que analiza un proyecto de microservicios desde su directorio raíz. Clasifica posibles vulnerabilidades del código fuente, las API y los archivos de configuración según **OWASP Top 10:2025** y **OWASP API Security Top 10:2023**.

El componente central es un **modelo de aprendizaje supervisado** (scikit-learn), desarrollado con la metodología **SEMMA**. **No se usan LLM.** Las reglas estáticas solo sirven para extraer características y corroborar evidencias; nunca asignan categorías por sí mismas.

```
Sample ─► Explore ─► Modify ─► Model ─► Assess ─► modelo serializado ─► vulnminer scan . ─► JSON + HTML
```

## Estructura del repositorio

```text
laboratorio1/
├── data/
│   ├── dataset_vulnminer.csv       # dataset etiquetado (>5 000 registros)
│   ├── diccionario_datos.csv       # diccionario de datos
│   ├── cwe_owasp_mapping.csv       # correspondencias CWE → OWASP 2025 / API 2023
│   └── processed/                  # train/val/test (particionados por plantilla de origen)
├── models/
│   ├── vulnminer_pipeline.joblib   # pipeline serializado (preprocesamiento + clasificador)
│   └── model_card.json             # algoritmo, hiperparámetros y métricas
├── notebooks/                      # evidencia de las 5 fases SEMMA (ejecutados, con salidas)
│   ├── 01_sample.ipynb  02_explore.ipynb  03_modify.ipynb  04_model.ipynb  05_assess.ipynb
├── results/                        # tablas CSV/JSON y figuras de evaluación
├── docs/informe_tecnico.md         # informe técnico
├── examples/
│   ├── proyecto-microservicios/    # proyecto NO usado en el entrenamiento (Express, NestJS, Spring Boot, FastAPI)
│   └── ground_truth_proyecto-microservicios.json   # 34 debilidades anotadas
├── scripts/
│   ├── run_semma.py                # ejecuta las 5 fases de forma reproducible
│   └── build_notebooks.py          # genera y ejecuta los notebooks
├── src/vulnminer/
│   ├── cli.py                      # CLI (Typer + Rich)
│   ├── scanner.py                  # descubrimiento de microservicios, tecnologías y segmentación
│   ├── features.py                 # tokenizador de código, TF-IDF y 57 características estructurales
│   ├── predictor.py                # inferencia, abstención, multietiqueta, evidencia y severidad
│   ├── reporter.py                 # reportes JSON y HTML
│   ├── catalog.py                  # 20 categorías OWASP y tabla CWE → OWASP
│   └── semma/                      # generador de datos, sample, model, assess y plantillas
└── tests/                          # pruebas automatizadas (pytest)
```

## Instalación

Requiere Python 3.10 o superior.

```bash
cd laboratorio1
python3 -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
pip install -e ".[notebooks,dev]"
```

El modelo entrenado ya está en `models/`, así que **no hace falta reentrenar** para usar la herramienta. La instalación editable (`-e`) hace que la CLI lo encuentre automáticamente. Si quieres usar otro modelo, pasa `--model ruta.joblib` o define la variable de entorno `VULNMINER_MODEL`.

## Uso

Ejecuta el análisis desde el directorio raíz del proyecto:

```bash
cd proyecto-microservicios
vulnminer scan . --standards owasp2025,api2023 --format json,html --output ./reportes
```

| Opción | Descripción |
|---|---|
| `TARGET` | Directorio raíz del proyecto (por defecto `.`). |
| `--standards` | `owasp2025`, `api2023` o ambos. |
| `--format` | `json`, `html` o ambos. |
| `--output` | Carpeta de los reportes (`analisis.json`, `analisis.html`). |
| `--min-confidence` | Probabilidad mínima para asignar una categoría (0.55 por defecto). |
| `--review-threshold` | P(vulnerable) mínima para marcar un hallazgo como *Pendiente de revisión* (0.75). |
| `--include-tests` | Analizar también los archivos de pruebas. Por defecto se excluyen. |
| `--no-review` | No reportar los hallazgos pendientes de revisión. |
| `--summary-only` | Mostrar solo el resumen en consola. |
| `--fail-on Alta` | Devolver el código de salida 2 si hay hallazgos de esa severidad o mayor (útil en CI). |
| `--model` | Usar otro pipeline `.joblib`. |

Otros comandos:

* `vulnminer catalog`: muestra las 20 categorías OWASP, los CWE que cubre el modelo y el estado de evaluación de cada una.
* `vulnminer info`: muestra la ficha del modelo (algoritmo, hiperparámetros y métricas).

### Qué hace `scan`

1. **Descubre los microservicios.** Busca directorios con `package.json`, `pom.xml`, `build.gradle`, `requirements.txt`, `pyproject.toml` o `Dockerfile`, e identifica la tecnología de cada uno: NestJS, Express, Spring Boot, FastAPI, Flask o Django. Los archivos de la raíz, como `docker-compose.yml`, se agrupan como *(infraestructura)*.
2. **Selecciona los archivos.** Código `.java`, `.py`, `.ts` y `.js`, y configuración: `application.yml`/`.properties`, `Dockerfile`, `docker-compose.yml`, `.env*`, OpenAPI y los manifiestos de dependencias.
3. **Segmenta cada archivo** en unidades equivalentes a las del entrenamiento: funciones, métodos o endpoints con sus decoradores y el contexto de la clase, y secciones de configuración. Conserva el número de línea original.
4. **Aplica el pipeline serializado**: tokenización y TF-IDF, características estructurales y el clasificador.
5. **Decide para cada fragmento.** Hay tres resultados posibles:
   * **Hallazgo clasificado** (CWE y categorías OWASP de ambos estándares, multietiqueta). Requiere que la probabilidad sea al menos `min_confidence`.
   * **Pendiente de revisión.** El modelo cree que el fragmento es vulnerable, pero la evidencia no basta para asignarle una categoría.
   * **Sin hallazgo.**
6. **Localiza la línea de evidencia por oclusión.** Quita cada línea del fragmento y elige la que más reduce la probabilidad de la clase. También lista los términos con más peso en la predicción.
7. **Estima la severidad** a partir del tipo de debilidad y del contexto: archivos de prueba o de ejemplo, y endpoints sin autenticación. La severidad **no depende de la confianza** del modelo.
8. **Muestra el resumen en consola y genera los reportes** JSON y HTML. El HTML se puede filtrar por microservicio, categoría y severidad, y escapa el código analizado.

Cada hallazgo incluye:

* ID, microservicio, archivo, línea, descripción y evidencia (fragmento, línea, términos del modelo e indicadores estáticos).
* Categorías OWASP 2025 y API 2023, y el CWE.
* Confianza, severidad y su justificación.
* Remediación y estado de verificación: *Requiere verificación*, *Requiere verificación manual / prueba dinámica* (BOLA y autorización por función) o *Pendiente de revisión*.

## Reproducir el entrenamiento (SEMMA)

```bash
python scripts/run_semma.py                  # Sample → Assess; deja los artefactos en data/, models/ y results/
python scripts/build_notebooks.py --execute  # regenera y ejecuta los 5 notebooks
pytest                                       # pruebas automatizadas
```

## Entregables y demostración

* [Informe técnico](docs/informe_tecnico.md): metodología, métricas, resultados, limitaciones e instrucciones de demostración.
* [Guía breve de exposición](docs/guia_exposicion_ingeniero.md): resumen, comandos y archivos para presentar al ingeniero.
* [Ficha del modelo](models/model_card.json), [comparación de clasificadores](results/model_comparison.csv) y [evaluación independiente](results/assess_summary.json).
* Reporte del escaneo de `proyectoPrueba`: [HTML](results/proyectoPrueba/analisis.html) y [JSON](results/proyectoPrueba/analisis.json). Son hallazgos potenciales, no confirmaciones; ese proyecto no cuenta con una verdad de referencia independiente.

Desde `laboratorio1`, tras instalar el proyecto, se puede repetir la demostración:

```bash
vulnminer scan ../proyectoPrueba/secure-chat-backend --summary-only \
  --output results/proyectoPrueba --format json,html
```

## Cobertura OWASP

| Estándar | Categorías evaluadas |
|---|---|
| OWASP Top 10:2025 | A01, A02, A03, A04, A05, A07, A08, A09 y A10. A06 se evalúa parcialmente (solo consumo de recursos sin límites). |
| OWASP API Security Top 10:2023 | API1, API2, API3, API4, API5, API7, API8 y API10 |
| **No evaluadas** | API6:2023 (flujos de negocio sensibles) y API9:2023 (inventario de API). Dependen de la lógica de negocio o de la infraestructura desplegada. |

Clases del modelo: CWE-89, 78, 22, 639, 285, 915, 798, 287, 16, 918, 327, 295, 502, 1395, 532, 755 y 770, más NONE (código seguro). La tabla completa está en `data/cwe_owasp_mapping.csv`.

## Limitaciones

* El análisis es estático y por fragmentos. No sigue el flujo de datos entre archivos ni entre servicios.
* El dataset se construyó con casos controlados. El rendimiento en código real es menor que en el conjunto de prueba; los resultados se discuten en `docs/informe_tecnico.md`.
* Todos los hallazgos son **potenciales** y deben verificarse.
