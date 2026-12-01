from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.routers import orders, payments

app = FastAPI(title="order-service")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://shop.example.com"],
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)

app.include_router(orders.router)
app.include_router(payments.router)


@app.get("/health")
def health():
    return {"status": "ok"}
