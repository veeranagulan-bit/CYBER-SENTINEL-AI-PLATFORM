import json
from typing import Any, Dict, List
from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel

from app.auth import get_current_user, record_audit_log, require_roles
from app.database import db_manager
from app.ml.detector import detector_engine
from app.routers.network_router import ingest_single_event

router = APIRouter(prefix="/api/detection", tags=["AI Threat Detection"])


class DetectionPayload(BaseModel):
    src_ip: str = "192.168.1.45"
    dst_ip: str = "10.0.10.12"
    src_port: int = 51422
    dst_port: int = 443
    protocol: str = "TCP"
    duration: float = 0.45
    src_bytes: float = 1400
    dst_bytes: float = 3200
    packet_count: int = 18
    syn_flag_ratio: float = 0.11
    failed_logins: int = 0
    unique_dst_ports: int = 1
    payload_entropy: float = 4.3
    persist_to_soc: bool = True


@router.get("/model-info")
async def get_model_info(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    if not detector_engine.loaded:
        detector_engine.load_or_train()
    cfg = await db_manager.collection("model_configs").find_one({"config_id": "active"}) or {}
    return {
        "metadata": detector_engine.metadata,
        "config": {k: v for k, v in cfg.items() if k != "_id"},
    }


@router.post("/predict")
async def predict_single(
    payload: DetectionPayload,
    current_user: Dict[str, Any] = Depends(require_roles(["Admin", "Security Analyst"])),
) -> Dict[str, Any]:
    data = payload.model_dump()
    persist = data.pop("persist_to_soc", True)

    if persist:
        res = await ingest_single_event({**data, "sensor": "ai-detection-api"}, current_user["email"])
        await record_audit_log(
            current_user["email"],
            current_user["role"],
            "AI_THREAT_SCAN",
            res["event"]["event_id"],
            f"Prediction: {res['prediction']['threat_category']} (risk {res['prediction']['risk_score']})",
        )
        return res

    cfg = await db_manager.collection("model_configs").find_one({"config_id": "active"}) or {}
    prediction = detector_engine.predict_event(
        data, anomaly_threshold=float(cfg.get("anomaly_threshold", 0.62))
    )
    return {"prediction": prediction, "event": None, "alert_created": None}


@router.post("/upload-json")
async def upload_json_events(
    file: UploadFile = File(...),
    current_user: Dict[str, Any] = Depends(require_roles(["Admin", "Security Analyst"])),
) -> Dict[str, Any]:
    raw_bytes = await file.read()
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSON file: {exc}") from exc

    records: List[Dict[str, Any]]
    if isinstance(parsed, dict):
        records = parsed.get("events", [parsed])
    elif isinstance(parsed, list):
        records = parsed
    else:
        raise HTTPException(status_code=400, detail="JSON must be an object or array of flow objects")

    results = []
    threats = 0
    for rec in records[:100]:
        if not isinstance(rec, dict):
            continue
        rec.setdefault("sensor", f"json:{file.filename}")
        out = await ingest_single_event(rec, current_user["email"])
        if out["prediction"]["threat_category"] != "Normal":
            threats += 1
        results.append(out)

    await record_audit_log(
        current_user["email"],
        current_user["role"],
        "JSON_BATCH_ANALYZED",
        file.filename or "upload.json",
        f"Processed {len(results)} JSON events ({threats} threats)",
    )
    return {
        "filename": file.filename,
        "processed_count": len(results),
        "threats_detected": threats,
        "results": results,
    }


@router.post("/upload-pcap")
async def upload_pcap_capture(
    file: UploadFile = File(...),
    current_user: Dict[str, Any] = Depends(require_roles(["Admin", "Security Analyst"])),
) -> Dict[str, Any]:
    raw_bytes = await file.read()
    try:
        flows = detector_engine.parse_pcap_bytes(raw_bytes, max_flows=100)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if not flows:
        raise HTTPException(
            status_code=400,
            detail="No IPv4 TCP/UDP flows could be extracted from this PCAP capture",
        )

    results = []
    threats = 0
    for flow in flows:
        flow["sensor"] = f"pcap:{file.filename}"
        out = await ingest_single_event(flow, current_user["email"])
        if out["prediction"]["threat_category"] != "Normal":
            threats += 1
        results.append(out)

    await record_audit_log(
        current_user["email"],
        current_user["role"],
        "PCAP_ANALYZED",
        file.filename or "capture.pcap",
        f"Parsed {len(results)} flows from authorized PCAP ({threats} threats)",
    )
    return {
        "filename": file.filename,
        "flows_extracted": len(results),
        "threats_detected": threats,
        "results": results,
    }
