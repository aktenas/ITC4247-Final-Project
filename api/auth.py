#authentication and authorization

import os
from datetime import datetime, timedelta
import bcrypt
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session
from database import get_db
from models import User

#symmetric signing key for HS256 tokens
SECRET_KEY = os.getenv("JWT_SECRET", "super-secret-key-for-itc4247-change-in-prod")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_HOURS = 2

#security dependency that requires an 'Authorization: Bearer <token>' header 
#returns HTTP 403 if missing
security = HTTPBearer()

#hashing a plaintext password
def hash_password(plain_password: str) -> str:
    return bcrypt.hashpw(plain_password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8") #Encode UTF-8 -> hash -> UTF-8 string

#comparing login attempt password against the hash
def verify_password(plain_password: str, hashed_password: str) -> bool:
    return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))

#creating a signed HS256 JWT token with the user's ID, role and expiration
def create_access_token(user_id: int, role: str) -> str:
    expire = datetime.utcnow() + timedelta(hours=ACCESS_TOKEN_EXPIRE_HOURS)
    payload = {"sub": str(user_id), "role": role, "exp": expire}
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

#validates the bearer JWT and loads the user
def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(security), #extracts token from requet header 
    db: Session = Depends(get_db),
) -> User:
    token = credentials.credentials
    try:
        #verifying signature, expiration
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id = int(payload.get("sub"))
    except (jwt.PyJWTError, ValueError, TypeError):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token",
        )

    #fetching the user again so deleted accounts cannot keep using previously issued JWT
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found",
        )
    return user


def require_manager(current_user: User = Depends(get_current_user)) -> User:
    if current_user.role != "manager": #enforces vertical access control
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Manager privileges required for this action",
        )
    return current_user
