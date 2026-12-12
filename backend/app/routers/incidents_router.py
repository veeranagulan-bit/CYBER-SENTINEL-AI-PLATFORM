import uuid
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from app.auth import get_current_user, record_audit_log, require_roles
from app.database import db_manager, utc_now_iso

router = APIRouter(prefix="/api/incidents", tags=["Incident Management"])

INCIDENT_STAGES = ["NEW", "ACKNOWLEDGED", "INVESTIGATING", "CONTAINED", "RESOLVED"]


class IncidentCreate(BaseModel):
    title: str
    severity: str = "High"
    attack_type: str = "Suspicious Activity"
    src_ip: str = ""
    dst_ip: str = ""
    evidence: List[str] = []


class IncidentTransition(BaseModel):
    status: str
    note: Optional[str] = None
    resolution_details: Optional[str] = None
    assigned_analyst: Optional[str] = None
    admin_approval_token: Optional[str] = None


class IncidentNoteIn(BaseModel):
    note: str


@router.get("")
async def list_incidents(
    status_filter: str = Query("ALL", alias="status"),
    severity: str = Query("ALL"),
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> List[Dict[str, Any]]:
    docs = await db_manager.collection("incidents").find({}).sort("created_at", -1).to_list(500)
    results = []
    for inc in docs:
        if status_filter != "ALL" and inc.get("status") != status_filter:
            continue
        if severity != "ALL" and inc.get("severity") != severity:
            continue
        results.append({k: v for k, v in inc.items() if k != "_id"})
    return results


@router.post("")
async def create_incident(
    payload: IncidentCreate,
    current_user: Dict[str, Any] = Depends(require_roles(["Admin", "Security Analyst"])),
) -> Dict[str, Any]:
    now = utc_now_iso()
    inc_id = f"INC-{uuid.uuid4().hex[:6].upper()}"
    doc = {
        "incident_id": inc_id,
        "title": payload.title,
        "severity": payload.severity,
        "status": "NEW",
        "assigned_analyst": current_user["email"],
        "src_ip": payload.src_ip,
        "dst_ip": payload.dst_ip,
        "attack_type": payload.attack_type,
        "evidence": payload.evidence,
        "notes": [],
        "timeline": [
            {
                "timestamp": now,
                "stage": "NEW",
                "actor": current_user["email"],
                "message": "Incident opened manually by analyst",
            }
        ],
        "resolution_details": "",
        "created_at": now,
        "updated_at": now,
    }
    await db_manager.collection("incidents").insert_one(doc)
    await record_audit_log(
        current_user["email"],
        current_user["role"],
        "INCIDENT_CREATED",
        inc_id,
        payload.title,
    )
    return {k: v for k, v in doc.items() if k != "_id"}


@router.patch("/{incident_id}/transition")
async def transition_incident(
    incident_id: str,
    payload: IncidentTransition,
    current_user: Dict[str, Any] = Depends(require_roles(["Admin", "Security Analyst"])),
) -> Dict[str, Any]:
    if payload.status not in INCIDENT_STAGES:
        raise HTTPException(status_code=400, detail=f"Status must be one of {INCIDENT_STAGES}")

    # Containment and defensive actions require Admin role per security policy
    if payload.status == "CONTAINED" and current_user["role"] != "Admin":
        raise HTTPException(
            status_code=403,
            detail="Containment actions require Admin authorization approval",
        )

    col = db_manager.collection("incidents")
    inc = await col.find_one({"incident_id": incident_id})
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    now = utc_now_iso()
    timeline_entry = {
        "timestamp": now,
        "stage": payload.status,
        "actor": current_user["email"],
        "message": payload.note or f"Stage transitioned to {payload.status}",
    }
    updates: Dict[str, Any] = {
        "status": payload.status,
        "updated_at": now,
    }
    if payload.assigned_analyst:
        updates["assigned_analyst"] = payload.assigned_analyst
    if payload.resolution_details:
        updates["resolution_details"] = payload.resolution_details

    await col.update_one(
        {"incident_id": incident_id},
        {"$set": updates, "$push": {"timeline": timeline_entry}},
    )
    await record_audit_log(
        current_user["email"],
        current_user["role"],
        "INCIDENT_TRANSITION",
        incident_id,
        f"Moved to {payload.status}",
    )
    updated = await col.find_one({"incident_id": incident_id})
    return {k: v for k, v in (updated or {}).items() if k != "_id"}


@router.post("/{incident_id}/notes")
async def add_incident_note(
    incident_id: str,
    payload: IncidentNoteIn,
    current_user: Dict[str, Any] = Depends(require_roles(["Admin", "Security Analyst"])),
) -> Dict[str, Any]:
    col = db_manager.collection("incidents")
    inc = await col.find_one({"incident_id": incident_id})
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    now = utc_now_iso()
    entry = {
        "timestamp": now,
        "author": current_user["email"],
        "role": current_user["role"],
        "text": payload.note.strip(),
    }
    await col.update_one(
        {"incident_id": incident_id},
        {"$set": {"updated_at": now}, "$push": {"notes": entry}},
    )
    updated = await col.find_one({"incident_id": incident_id})
    return {k: v for k, v in (updated or {}).items() if k != "_id"}
