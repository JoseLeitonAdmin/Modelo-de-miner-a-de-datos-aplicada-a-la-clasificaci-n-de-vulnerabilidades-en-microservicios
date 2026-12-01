# Guía breve para exponer VulnMiner

## Qué decir

> VulnMiner analiza proyectos de microservicios con un modelo supervisado de scikit-learn, sin usar LLM. Sigue las cinco fases SEMMA, clasifica fragmentos por CWE y los relaciona con OWASP Top 10:2025 y OWASP API Security Top 10:2023. Genera reportes JSON y HTML con ubicación, evidencia y recomendaciones. Los resultados son alertas potenciales; necesitan revisión humana.

## Demostración

Ejecuta estos comandos desde la carpeta `laboratorio1`:

```bash
source .venv/bin/activate
pytest -q
vulnminer info
vulnminer catalog
vulnminer scan ../proyectoPrueba/secure-chat-backend \
  --output results/proyectoPrueba --format json,html --summary-only
```

Si aún no está instalado el entorno:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

La demostración ya ejecutada encontró 2 microservicios, analizó 82 archivos y generó 46 alertas potenciales: 32 clasificadas y 14 pendientes de revisión. No son vulnerabilidades confirmadas; `proyectoPrueba` no tiene etiquetas de referencia para medir la precisión de este escaneo.

## Archivos que mostrar

| Qué mostrar | Archivo |
|---|---|
| Instrucciones y arquitectura resumida | [README.md](../README.md) |
| Dataset etiquetado y ejemplos seguros | [dataset_vulnminer.csv](../data/dataset_vulnminer.csv) |
| Fases SEMMA | [notebooks/](../notebooks/) |
| Modelo entrenado | [vulnminer_pipeline.joblib](../models/vulnminer_pipeline.joblib) |
| Algoritmo y métricas del modelo | [model_card.json](../models/model_card.json) |
| Comparación de clasificadores | [model_comparison.csv](../results/model_comparison.csv) |
| Reporte visual de la demostración | [analisis.html](../results/proyectoPrueba/analisis.html) |
| Reporte procesable por herramientas | [analisis.json](../results/proyectoPrueba/analisis.json) |
| Informe técnico completo | [informe_tecnico.md](informe_tecnico.md) |

## Datos clave por si preguntan

* Dataset: 5.543 registros; 2.566 no vulnerables.
* Se compararon cuatro clasificadores; se seleccionó Regresión Logística.
* F1 macro: 0,4617 en validación y 0,6065 en test.
* El modelo cubre varias categorías OWASP; API6 y API9 se declaran no evaluadas.
* Es análisis estático: puede producir falsos positivos y no sustituye pruebas dinámicas ni revisión de seguridad.

Para regenerar dataset, entrenamiento y resultados (no es necesario durante la exposición):

```bash
python scripts/run_semma.py
```
