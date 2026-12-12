from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, EmailStr, Field

from app.auth import (
    VALID_ROLES,
    create_access_token,
    get_current_user,
    hash_password,
    record_audit_log,
    require_roles,
    verify_password,
)
from app.database import db_manager, utc_now_iso

router = APIRouter(prefix="/api/auth", tags=["Authentication & RBAC"])


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=8)
    full_name: str = Field(..., min_length=2, max_length=100)


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str = Field(..., min_length=8)


class ProfileUpdateRequest(BaseModel):
    full_name: str = Field(..., min_length=2, max_length=100)


class RoleUpdateRequest(BaseModel):
    role: str
    is_active: Optional[bool] = None


@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register_user(payload: RegisterRequest) -> Dict[str, Any]:
    users_col = db_manager.collection("users")
    existing = await users_col.find_one({"email": payload.email.lower()})
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists",
        )

    # First registered custom user gets Viewer unless elevated by Admin
    user_doc = {
        "email": payload.email.lower(),
        "full_name": payload.full_name.strip(),
        "role": "Viewer",
        "password_hash": hash_password(payload.password),
        "is_active": True,
        "created_at": utc_now_iso(),
    }
    res = await users_col.insert_one(user_doc)
    await record_audit_log(
        user_doc["email"],
        user_doc["role"],
        "USER_REGISTERED",
        f"user:{res['inserted_id']}",
        "New account registered via public signup",
    )
    token = create_access_token({"sub": user_doc["email"], "role": user_doc["role"]})
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": str(res["inserted_id"]),
            "email": user_doc["email"],
            "full_name": user_doc["full_name"],
            "role": user_doc["role"],
        },
    }


@router.post("/login")
async def login(payload: LoginRequest) -> Dict[str, Any]:
    users_col = db_manager.collection("users")
    user = await users_col.find_one({"email": payload.email.lower()})
    if not user or not verify_password(payload.password, user.get("password_hash", "")):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )
    if not user.get("is_active", True):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account has been deactivated by an administrator",
        )

    token = create_access_token({"sub": user["email"], "role": user.get("role", "Viewer")})
    await record_audit_log(
        user["email"],
        user.get("role", "Viewer"),
        "USER_LOGIN",
        "auth/session",
        "Authenticated session created",
    )
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": str(user.get("_id")),
            "email": user["email"],
            "full_name": user.get("full_name", ""),
            "role": user.get("role", "Viewer"),
        },
    }


@router.get("/me")
async def get_me(current_user: Dict[str, Any] = Depends(get_current_user)) -> Dict[str, Any]:
    return current_user


@router.put("/profile")
async def update_profile(
    payload: ProfileUpdateRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    await db_manager.collection("users").update_one(
        {"email": current_user["email"]},
        {"$set": {"full_name": payload.full_name.strip()}},
    )
    await record_audit_log(
        current_user["email"],
        current_user["role"],
        "PROFILE_UPDATED",
        f"user:{current_user['email']}",
        f"Updated display name to {payload.full_name.strip()}",
    )
    return {**current_user, "full_name": payload.full_name.strip()}


@router.post("/change-password")
async def change_password(
    payload: PasswordChangeRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, str]:
    users_col = db_manager.collection("users")
    user = await users_col.find_one({"email": current_user["email"]})
    if not user or not verify_password(payload.current_password, user.get("password_hash", "")):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Current password is incorrect",
        )
    await users_col.update_one(
        {"email": current_user["email"]},
        {"$set": {"password_hash": hash_password(payload.new_password)}},
    )
    await record_audit_log(
        current_user["email"],
        current_user["role"],
        "PASSWORD_CHANGED",
        f"user:{current_user['email']}",
        "User updated account password",
    )
    return {"status": "Password updated successfully"}


@router.get("/users")
async def list_users(
    current_user: Dict[str, Any] = Depends(require_roles(["Admin"])),
) -> List[Dict[str, Any]]:
    docs = await db_manager.collection("users").find({}).sort("created_at", -1).to_list(200)
    return [
        {
            "id": str(u.get("_id")),
            "email": u["email"],
            "full_name": u.get("full_name", ""),
            "role": u.get("role", "Viewer"),
            "is_active": u.get("is_active", True),
            "created_at": u.get("created_at"),
        }
        for u in docs
    ]


@router.patch("/users/{email}/role")
async def update_user_role(
    email: str,
    payload: RoleUpdateRequest,
    current_user: Dict[str, Any] = Depends(require_roles(["Admin"])),
) -> Dict[str, Any]:
    if payload.role not in VALID_ROLES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid role. Must be one of: {', '.join(VALID_ROLES)}",
        )
    target = await db_manager.collection("users").find_one({"email": email.lower()})
    if not target:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    updates: Dict[str, Any] = {"role": payload.role}
    if payload.is_active is not None:
        updates["is_active"] = payload.is_active

    await db_manager.collection("users").update_one(
        {"email": email.lower()},
        {"$set": updates},
    )
    await record_audit_log(
        current_user["email"],
        current_user["role"],
        "USER_ROLE_UPDATED",
        f"user:{email.lower()}",
        f"Role set to {payload.role}, active={updates.get('is_active', target.get('is_active', True))}",
    )
    return {"email": email.lower(), **updates}
