from collections import Counter
from typing import Any, Dict, List
from fastapi import APIRouter, Depends

from app.auth import get_current_user
from app.database import db_manager
from app.ml.detector import detector_engine
from app.ws.manager import ws_manager

router = APIRouter(prefix="/api/dashboard", tags=["SOC Dashboard"])


@router.get("/summary")
async def get_dashboard_summary(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    events = await db_manager.collection("network_events").find({}).sort("timestamp", -1).to_list(2000)
    alerts = await db_manager.collection("alerts").find({}).sort("timestamp", -1).to_list(1000)
    incidents = await db_manager.collection("incidents").find({}).sort("created_at", -1).to_list(500)

    total_events = len(events)
    threats_detected = sum(1 for e in events if e.get("threat_category", "Normal") != "Normal")
    critical_alerts = sum(1 for a in alerts if a.get("severity") == "Critical" and a.get("status") != "Resolved")
    active_incidents = sum(1 for i in incidents if i.get("status") != "RESOLVED")

    # Compute network health directly from observed threat ratio (100% if no events yet)
    if total_events == 0:
        network_health = 100.0
    else:
        threat_ratio = threats_detected / total_events
        critical_penalty = min(30.0, critical_alerts * 3.5)
        network_health = round(max(12.0, 100.0 - (threat_ratio * 55.0) - critical_penalty), 1)

    cat_counts = Counter(
        a.get("attack_type", "Unknown") for a in alerts
    )
    sev_counts = Counter(a.get("severity", "Low") for a in alerts)

    # Group events into chronological buckets for traffic & threat charts
    buckets: Dict[str, Dict[str, Any]] = {}
    for ev in reversed(events[:240]):
        ts_str = str(ev.get("timestamp", ""))[:16].replace("T", " ")
        if not ts_str:
            continue
        if ts_str not in buckets:
            buckets[ts_str] = {
                "time": ts_str[-5:],
                "full_time": ts_str,
                "packets": 0,
                "bytes_kb": 0.0,
                "threats": 0,
                "benign": 0,
            }
        b = buckets[ts_str]
        b["packets"] += int(ev.get("packet_count", 0))
        b["bytes_kb"] = round(b["bytes_kb"] + (float(ev.get("src_bytes", 0)) + float(ev.get("dst_bytes", 0))) / 1024.0, 2)
        if ev.get("threat_category", "Normal") != "Normal":
            b["threats"] += 1
        else:
            b["benign"] += 1

    traffic_series: List[Dict[str, Any]] = list(buckets.values())[-24:]

    return {
        "metrics": {
            "total_network_events": total_events,
            "threats_detected": threats_detected,
            "critical_alerts": critical_alerts,
            "active_incidents": active_incidents,
            "network_health": network_health,
            "ai_model_status": "ACTIVE" if detector_engine.loaded else "INITIALIZING",
            "ai_model_name": detector_engine.metadata.get("model_name", "CyberSentinel-Hybrid-XGBoost-RF"),
            "ai_model_version": detector_engine.metadata.get("model_version", "2.4.0"),
        },
        "traffic_series": traffic_series,
        "threat_categories": [
            {"name": k, "value": v} for k, v in cat_counts.items()
        ],
        "severity_breakdown": [
            {"severity": s, "count": sev_counts.get(s, 0)}
            for s in ["Critical", "High", "Medium", "Low"]
        ],
        "recent_alerts": [{k: v for k, v in a.items() if k != "_id"} for a in alerts[:8]],
        "system_health": {
            "database_mode": db_manager.mode,
            "mongodb_connected": db_manager.mongodb_connected,
            "ml_engine_loaded": detector_engine.loaded,
            "websocket_clients": len(ws_manager.active_connections),
            "model_accuracy": detector_engine.metadata.get("metrics", {}).get("ensemble_accuracy", 0.0),
        },
    }
