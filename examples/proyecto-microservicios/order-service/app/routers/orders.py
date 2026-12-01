import logging
import pickle
import subprocess

import yaml
from fastapi import APIRouter, Depends, HTTPException, Request, UploadFile
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import Order
from app.security import get_current_user

router = APIRouter(prefix="/orders", tags=["orders"])
logger = logging.getLogger("orders")


@router.get("/{order_id}")
def get_order(order_id: int, db: Session = Depends(get_db), user: dict = Depends(get_current_user)):
    order = db.query(Order).filter(Order.id == order_id).first()
    if order is None:
        raise HTTPException(status_code=404, detail="Pedido no encontrado")
    return order


@router.get("/mine/list")
def list_my_orders(db: Session = Depends(get_db), user: dict = Depends(get_current_user)):
    return db.query(Order).filter(Order.owner_id == user["id"]).limit(50).all()


@router.get("/report/by-status")
def report_by_status(status: str, db: Session = Depends(get_db), user: dict = Depends(get_current_user)):
    rows = db.execute(text(f"SELECT id, total FROM orders WHERE status = '{status}'"))
    return [dict(r._mapping) for r in rows]


@router.post("/import")
async def import_orders(file: UploadFile, user: dict = Depends(get_current_user)):
    content = await file.read()
    data = yaml.load(content)
    return {"imported": len(data)}


@router.post("/restore")
async def restore_cart(request: Request, user: dict = Depends(get_current_user)):
    body = await request.body()
    cart = pickle.loads(body)
    return {"items": len(cart)}


@router.post("/{order_id}/invoice")
def render_invoice(order_id: int, template: str, user: dict = Depends(get_current_user)):
    output = subprocess.check_output(f"wkhtmltopdf {template} /tmp/invoice_{order_id}.pdf", shell=True)
    return {"generated": True, "size": len(output)}
