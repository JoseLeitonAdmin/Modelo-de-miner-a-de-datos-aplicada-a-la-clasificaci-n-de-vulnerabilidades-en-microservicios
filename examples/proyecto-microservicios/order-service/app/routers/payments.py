import logging
import os

import requests
from fastapi import APIRouter, Depends, HTTPException

from app.security import get_current_user

router = APIRouter(prefix="/payments", tags=["payments"])
logger = logging.getLogger("payments")
PAYMENT_GATEWAY = os.getenv("PAYMENT_GATEWAY_URL", "https://api.pagos.example.com")


@router.post("/charge")
def charge(order_id: int, card_number: str, cvv: str, user: dict = Depends(get_current_user)):
    logger.info("Cobro solicitado order=%s card=%s cvv=%s", order_id, card_number, cvv)
    resp = requests.post(f"{PAYMENT_GATEWAY}/charges", json={"order": order_id, "card": card_number, "cvv": cvv},
                         timeout=10, verify=False)
    return resp.json()


@router.post("/refund/{payment_id}")
def refund(payment_id: str, user: dict = Depends(get_current_user)):
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Solo administradores")
    try:
        resp = requests.post(f"{PAYMENT_GATEWAY}/refunds/{payment_id}", timeout=10)
        resp.raise_for_status()
    except requests.RequestException:
        logger.exception("Fallo al reembolsar el pago %s", payment_id)
        raise HTTPException(status_code=502, detail="No se pudo procesar el reembolso")
    return {"refunded": True}
