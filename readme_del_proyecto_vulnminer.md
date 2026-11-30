# VulnMiner — Clasificación de Vulnerabilidades en Microservicios mediante Minería de Datos

Herramienta inteligente de línea de comandos (CLI) basada en **aprendizaje automático supervisado** y desarrollada bajo la metodología **SEMMA** (*Sample, Explore, Modify, Model, Assess*) para detectar y clasificar posibles vulnerabilidades de seguridad en arquitecturas de microservicios conforme a **OWASP Top 10:2025** y **OWASP API Security Top 10:2023**, sin depender de Modelos de Lenguaje de Gran Escala (LLM).

---

## Arquitectura del Repositorio

```text
laboratorio1/
├── data/
│   ├── processed/                # Particiones estratificadas (train.csv, val.csv, test.csv)
│   └── dataset_vulnminer.csv     # Dataset maestro etiquetado (600 registros)
├── models/
│   ├── preprocessor.joblib       # FeatureUnion serializado (TF-IDF + métricas estáticas)
│   └── vulnminer_pipeline.joblib # Pipeline completo entrenado (Regresión Logística)
├── notebooks/
│   ├── 01_sample.ipynb           # Fase 1: Muestreo y correspondencia CWE <-> OWASP
│   ├── 02_explore.ipynb          # Fase 2: Análisis exploratorio de datos (EDA)
│   ├── 03_modify.ipynb           # Fase 3: Ingeniería de características y transformación
│   ├── 04_model.ipynb            # Fase 4: Entrenamiento, GridSearchCV y selección
│   └── 05_assess.ipynb           # Fase 5: Evaluación independiente y matriz de confusión
├── src/
│   └── vulnminer/
│       ├── cli.py                # Interfaz CLI con Typer y Rich
│       ├── scanner.py            # Descubrimiento de microservicios y segmentación de bloques
│       ├── extractor.py          # Extractor de 12 características estáticas estructurales
│       ├── predictor.py          # Inferencia ML, umbrales de confianza y catálogo OWASP
│       └── reporter.py           # Generación de reportes estructurados JSON y HTML
├── tests/
│   └── sample_microservices/     # Proyecto de prueba multi-lenguaje (NestJS, FastAPI, Docker)
├── pyproject.toml                # Configuración del paquete instalable
└── README.md
```

---

## Tecnologías y Estándares Soportados

* **Lenguajes y configuraciones analizadas:** Python (`.py`), TypeScript/JavaScript (`.ts`, `.js`), YAML (`.yml`, `.yaml`), `Dockerfile`, `.env` y `.properties`.
* **Cobertura OWASP Top 10:2025:** `A01:2025`, `A02:2025`, `A04:2025`, `A05:2025`, `A07:2025`.
* **Cobertura OWASP API Security Top 10:2023:** `API1:2023`, `API2:2023`, `API7:2023`, `API8:2023`.

---

## Instalación

1. Clonar el repositorio y ubicarse en el directorio raíz:
   ```bash
   git clone <URL_DEL_REPOSITORIO>
   cd laboratorio1
   ```

2. Crear y activar un entorno virtual de Python ($\ge 3.10$):
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   ```

3. Instalar la herramienta CLI y sus dependencias en modo editable:
   ```bash
   pip install -e .
   ```

---

## Uso de la Herramienta CLI

Ejecutar desde el directorio raíz del proyecto de microservicios que se desea auditar:

```bash
cd tests/sample_microservices
vulnminer scan --standards owasp2025,api2023 --format json,html --output ./reportes
```

### Parámetros disponibles
* `TARGET`: Ruta al directorio raíz del proyecto (por defecto `.`).
* `--standards`: Estándares a evaluar (`owasp2025,api2023`).
* `--format`: Formatos de exportación (`json,html`).
* `--output`: Carpeta destino para los reportes generados (`./reportes`).
* `--model`: Ruta personalizada a un modelo `.joblib` alternativo.

---

## Restricciones Cumplidas
* **Cero uso de LLMs:** Clasificación ejecutada localmente mediante un modelo supervisado entrenado con `scikit-learn`.
* **Enfoque híbrido:** Combina extracción léxica (`TfidfVectorizer`) con métricas estructurales estáticas (`StaticCodeFeatureExtractor`), diferenciando la confianza del modelo de la severidad OWASP.