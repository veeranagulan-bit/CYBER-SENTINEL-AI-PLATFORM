from typing import Any, Dict, List
from fastapi import APIRouter, Depends
from pydantic import BaseModel

from app.auth import get_current_user, record_audit_log, require_roles
from app.database import db_manager, utc_now_iso
from app.ml.detector import detector_engine
from app.ws.manager import ws_manager

router = APIRouter(prefix="/api/settings", tags=["System Settings & Audit"])


class ModelConfigUpdate(BaseModel):
    anomaly_threshold: float
    auto_create_alerts: bool
    auto_block_enabled: bool = False
    require_admin_approval_for_containment: bool = True


class NotificationConfigUpdate(BaseModel):
    email_critical_alerts: bool = True
    webhook_url: str = ""
    slack_alerts_enabled: bool = False


@router.get("/system")
async def get_system_settings(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    cfg = await db_manager.collection("model_configs").find_one({"config_id": "active"}) or {}
    notif = await db_manager.collection("notifications").find_one({"user_email": current_user["email"]}) or {
        "email_critical_alerts": True,
        "webhook_url": "",
        "slack_alerts_enabled": False,
    }
    return {
        "system_health": {
            "database_mode": db_manager.mode,
            "mongodb_connected": db_manager.mongodb_connected,
            "ml_engine_loaded": detector_engine.loaded,
            "websocket_connections": len(ws_manager.active_connections),
        },
        "model_config": {k: v for k, v in cfg.items() if k != "_id"},
        "notification_preferences": {k: v for k, v in notif.items() if k != "_id"},
    }


@router.put("/model-config")
async def update_model_config(
    payload: ModelConfigUpdate,
    current_user: Dict[str, Any] = Depends(require_roles(["Admin"])),
) -> Dict[str, Any]:
    updates = {
        "config_id": "active",
        "anomaly_threshold": max(0.1, min(0.95, payload.anomaly_threshold)),
        "auto_create_alerts": payload.auto_create_alerts,
        "auto_block_enabled": payload.auto_block_enabled,
        "require_admin_approval_for_containment": payload.require_admin_approval_for_containment,
        "updated_at": utc_now_iso(),
        "updated_by": current_user["email"],
    }
    col = db_manager.collection("model_configs")
    existing = await col.find_one({"config_id": "active"})
    if existing:
        await col.update_one({"config_id": "active"}, {"$set": updates})
    else:
        await col.insert_one(updates)

    await record_audit_log(
        current_user["email"],
        current_user["role"],
        "MODEL_CONFIG_UPDATED",
        "model_configs/active",
        f"Threshold={updates['anomaly_threshold']}, auto_alerts={updates['auto_create_alerts']}",
    )
    return updates


@router.put("/notifications")
async def update_notifications(
    payload: NotificationConfigUpdate,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    col = db_manager.collection("notifications")
    doc = {
        "user_email": current_user["email"],
        "email_critical_alerts": payload.email_critical_alerts,
        "webhook_url": payload.webhook_url,
        "slack_alerts_enabled": payload.slack_alerts_enabled,
        "updated_at": utc_now_iso(),
    }
    existing = await col.find_one({"user_email": current_user["email"]})
    if existing:
        await col.update_one({"user_email": current_user["email"]}, {"$set": doc})
    else:
        await col.insert_one(doc)
    return doc


@router.get("/audit-logs")
async def list_audit_logs(
    current_user: Dict[str, Any] = Depends(require_roles(["Admin", "Security Analyst"])),
) -> List[Dict[str, Any]]:
    docs = await db_manager.collection("audit_logs").find({}).sort("timestamp", -1).to_list(200)
    return [{k: v for k, v in d.items() if k != "_id"} for d in docs]
