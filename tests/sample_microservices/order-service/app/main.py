import hashlib
import requests
from fastapi import FastAPI, Depends, HTTPException

app = FastAPI()

# Vulnerable: SSRF (A01:2025 + API7:2023)
@app.post("/orders/webhook-preview")
def fetch_webhook_preview(webhook_url: str):
    resp = requests.get(webhook_url, timeout=5)
    return {"status": resp.status_code, "body": resp.text[:200]}

# Vulnerable: Cryptographic Failure - MD5 (A04:2025)
def hash_order_token(raw_token: str) -> str:
    return hashlib.md5(raw_token.encode()).hexdigest()

# Seguro: Consulta ORM parametrizada y control de propietario (No debe disparar alerta)
@app.get("/orders/{order_id}")
def get_order_safe(order_id: int, db=Depends(get_db), user=Depends(get_current_user)):
    record = db.query(Order).filter(Order.id == order_id).first()
    if not record or record.owner_id != user.id:
        raise HTTPException(status_code=403, detail="Access denied")
    return record