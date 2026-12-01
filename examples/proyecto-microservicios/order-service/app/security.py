import os

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt

bearer = HTTPBearer()
JWT_SECRET = os.environ["JWT_SECRET"]


def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(bearer)) -> dict:
    try:
        payload = jwt.decode(credentials.credentials, JWT_SECRET, algorithms=["HS256"])
    except JWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token inválido")
    return {"id": int(payload["sub"]), "role": payload.get("role", "customer")}


def decode_partner_token(token: str) -> dict:
    return jwt.decode(token, key="", options={"verify_signature": False})
