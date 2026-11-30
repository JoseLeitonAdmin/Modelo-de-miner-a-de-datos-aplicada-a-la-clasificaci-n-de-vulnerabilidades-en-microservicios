# Vulnerable: Security Misconfiguration - Usuario root (A02:2025 + API8:2023)
FROM python:3.11-slim
WORKDIR /app
COPY . .
RUN pip install -r requirements.txt
USER root
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--reload"]