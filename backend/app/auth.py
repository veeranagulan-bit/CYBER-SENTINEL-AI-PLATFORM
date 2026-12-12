from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import bcrypt
import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.config import settings
from app.database import db_manager, utc_now_iso

security_scheme = HTTPBearer(auto_error=False)

VALID_ROLES = ("Admin", "Security Analyst", "Viewer")


def hash_password(password: str) -> str:
    salt = bcrypt.gensalt()
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(
            plain_password.encode("utf-8"), hashed_password.encode("utf-8")
        )
    except Exception:
        return False


def create_access_token(data: Dict[str, Any], expires_delta: Optional[timedelta] = None) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + (
        expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def decode_access_token(token: str) -> Dict[str, Any]:
    try:
        return jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired authentication token",
        ) from exc


async def get_current_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_scheme),
) -> Dict[str, Any]:
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication credentials required",
        )
    payload = decode_access_token(credentials.credentials)
    email = payload.get("sub")
    if not email:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed token subject",
        )
    user = await db_manager.collection("users").find_one({"email": email})
    if not user or not user.get("is_active", True):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found or disabled",
        )
    return {
        "id": str(user.get("_id")),
        "email": user["email"],
        "full_name": user.get("full_name", "Analyst"),
        "role": user.get("role", "Viewer"),
        "is_active": user.get("is_active", True),
        "created_at": user.get("created_at"),
    }


def require_roles(allowed_roles: List[str]):
    async def role_dependency(
        current_user: Dict[str, Any] = Depends(get_current_user),
    ) -> Dict[str, Any]:
        if current_user["role"] not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission denied: requires one of {allowed_roles}, current role is '{current_user['role']}'",
            )
        return current_user

    return role_dependency


async def record_audit_log(
    actor_email: str,
    actor_role: str,
    action: str,
    resource: str,
    details: str = "",
) -> None:
    await db_manager.collection("audit_logs").insert_one(
        {
            "timestamp": utc_now_iso(),
            "actor_email": actor_email,
            "actor_role": actor_role,
            "action": action,
            "resource": resource,
            "details": details,
        }
    )


async def ensure_default_accounts() -> None:
    """Ensure initial RBAC users and default configuration exist if collections are empty."""
    users_col = db_manager.collection("users")
    count = await users_col.count_documents({})
    if count == 0:
        defaults = [
            {
                "email": "admin@cybersentinel.ai",
                "full_name": "Elena Vance (SOC Admin)",
                "role": "Admin",
                "password_hash": hash_password("SentinelAdmin!2026"),
                "is_active": True,
                "created_at": utc_now_iso(),
            },
            {
                "email": "analyst@cybersentinel.ai",
                "full_name": "Marcus Chen (Lead Analyst)",
                "role": "Security Analyst",
                "password_hash": hash_password("SentinelAnalyst!2026"),
                "is_active": True,
                "created_at": utc_now_iso(),
            },
            {
                "email": "viewer@cybersentinel.ai",
                "full_name": "Aria Patel (Auditor)",
                "role": "Viewer",
                "password_hash": hash_password("SentinelViewer!2026"),
                "is_active": True,
                "created_at": utc_now_iso(),
            },
        ]
        await users_col.insert_many(defaults)

    cfg_col = db_manager.collection("model_configs")
    cfg_count = await cfg_col.count_documents({})
    if cfg_count == 0:
        await cfg_col.insert_one(
            {
                "config_id": "active",
                "active_model": "CyberSentinel-Hybrid-XGBoost-RF",
                "anomaly_threshold": 0.62,
                "auto_create_alerts": True,
                "auto_block_enabled": False,
                "require_admin_approval_for_containment": True,
                "updated_at": utc_now_iso(),
            }
        )
