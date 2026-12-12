import uuid
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from app.auth import get_current_user, record_audit_log, require_roles
from app.database import db_manager, utc_now_iso

router = APIRouter(prefix="/api/alerts", tags=["Security Alerts"])


class AlertStatusUpdate(BaseModel):
    status: str
    notes: Optional[str] = None


@router.get("")
async def list_alerts(
    severity: str = Query("ALL"),
    status_filter: str = Query("ALL", alias="status"),
    search: str = Query(""),
    sort_by: str = Query("timestamp"),
    sort_order: str = Query("desc"),
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> List[Dict[str, Any]]:
    docs = await db_manager.collection("alerts").find({}).to_list(1000)
    q = search.strip().lower()
    results = []
    for a in docs:
        if severity != "ALL" and a.get("severity") != severity:
            continue
        if status_filter != "ALL" and a.get("status") != status_filter:
            continue
        if q:
            hay = " ".join(
                [
                    str(a.get("alert_id", "")),
                    str(a.get("src_ip", "")),
                    str(a.get("dst_ip", "")),
                    str(a.get("attack_type", "")),
                    str(a.get("severity", "")),
                ]
            ).lower()
            if q not in hay:
                continue
        results.append({k: v for k, v in a.items() if k != "_id"})

    reverse = sort_order.lower() != "asc"
    results.sort(key=lambda x: x.get(sort_by, ""), reverse=reverse)
    return results


@router.patch("/{alert_id}/status")
async def update_alert_status(
    alert_id: str,
    payload: AlertStatusUpdate,
    current_user: Dict[str, Any] = Depends(require_roles(["Admin", "Security Analyst"])),
) -> Dict[str, Any]:
    allowed = ("Open", "Acknowledged", "Investigating", "Resolved", "False Positive")
    if payload.status not in allowed:
        raise HTTPException(status_code=400, detail=f"Status must be one of {allowed}")

    col = db_manager.collection("alerts")
    existing = await col.find_one({"alert_id": alert_id})
    if not existing:
        raise HTTPException(status_code=404, detail="Alert not found")

    updates = {
        "status": payload.status,
        "updated_at": utc_now_iso(),
        "updated_by": current_user["email"],
    }
    if payload.notes:
        updates["analyst_notes"] = payload.notes

    await col.update_one({"alert_id": alert_id}, {"$set": updates})
    await record_audit_log(
        current_user["email"],
        current_user["role"],
        "ALERT_STATUS_UPDATED",
        alert_id,
        f"Alert marked {payload.status}",
    )
    updated = await col.find_one({"alert_id": alert_id})
    return {k: v for k, v in (updated or {}).items() if k != "_id"}


@router.post("/{alert_id}/escalate")
async def escalate_alert_to_incident(
    alert_id: str,
    current_user: Dict[str, Any] = Depends(require_roles(["Admin", "Security Analyst"])),
) -> Dict[str, Any]:
    alert = await db_manager.collection("alerts").find_one({"alert_id": alert_id})
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    incident_id = f"INC-{uuid.uuid4().hex[:6].upper()}"
    now = utc_now_iso()
    incident_doc = {
        "incident_id": incident_id,
        "title": f"{alert.get('attack_type', 'Security Threat')} from {alert.get('src_ip')}",
        "severity": alert.get("severity", "High"),
        "status": "NEW",
        "assigned_analyst": current_user["email"],
        "source_alert_id": alert_id,
        "src_ip": alert.get("src_ip"),
        "dst_ip": alert.get("dst_ip"),
        "attack_type": alert.get("attack_type"),
        "risk_score": alert.get("risk_score", 0),
        "evidence": [
            f"Escalated from Alert {alert_id}",
            f"Source {alert.get('src_ip')} -> Destination {alert.get('dst_ip')}:{alert.get('dst_port')} ({alert.get('protocol')})",
            f"ML Confidence: {round(float(alert.get('confidence', 0)) * 100, 1)}%",
        ],
        "notes": [],
        "timeline": [
            {
                "timestamp": now,
                "stage": "NEW",
                "actor": current_user["email"],
                "message": f"Incident created from alert {alert_id}",
            }
        ],
        "resolution_details": "",
        "created_at": now,
        "updated_at": now,
    }
    await db_manager.collection("incidents").insert_one(incident_doc)
    await db_manager.collection("alerts").update_one(
        {"alert_id": alert_id},
        {"$set": {"status": "Investigating", "incident_id": incident_id}},
    )
    await record_audit_log(
        current_user["email"],
        current_user["role"],
        "ALERT_ESCALATED",
        f"{alert_id} -> {incident_id}",
        f"Created incident {incident_id} from alert {alert_id}",
    )
    return {k: v for k, v in incident_doc.items() if k != "_id"}
