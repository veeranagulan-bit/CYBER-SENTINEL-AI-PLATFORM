import json
import uuid
from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from app.auth import get_current_user, record_audit_log, require_roles
from app.database import db_manager, utc_now_iso
from app.ml.detector import detector_engine
from app.ws.manager import ws_manager

router = APIRouter(prefix="/api/network", tags=["Network Monitoring & Topology"])


class NetworkEventIn(BaseModel):
    src_ip: str
    dst_ip: str
    src_port: int = 49152
    dst_port: int = 443
    protocol: str = "TCP"
    direction: str = "inbound"
    packet_count: int = 12
    src_bytes: float = 1024
    dst_bytes: float = 2048
    duration: float = 0.5
    syn_flag_ratio: float = 0.1
    failed_logins: int = 0
    unique_dst_ports: int = 1
    payload_entropy: float = 4.2
    sensor: str = "zeek-sensor-01"
    timestamp: Optional[str] = None


async def ingest_single_event(raw: Dict[str, Any], actor_email: str) -> Dict[str, Any]:
    cfg = await db_manager.collection("model_configs").find_one({"config_id": "active"}) or {}
    threshold = float(cfg.get("anomaly_threshold", 0.62))
    auto_alerts = bool(cfg.get("auto_create_alerts", True))

    prediction = detector_engine.predict_event(raw, anomaly_threshold=threshold)
    ts = raw.get("timestamp") or utc_now_iso()
    event_id = f"EVT-{uuid.uuid4().hex[:8].upper()}"

    event_doc = {
        "event_id": event_id,
        "timestamp": ts,
        "src_ip": raw.get("src_ip", "0.0.0.0"),
        "dst_ip": raw.get("dst_ip", "0.0.0.0"),
        "src_port": int(raw.get("src_port", 0)),
        "dst_port": int(raw.get("dst_port", 0)),
        "protocol": str(raw.get("protocol", "TCP")).upper(),
        "direction": raw.get("direction", "inbound"),
        "packet_count": int(raw.get("packet_count", 1)),
        "src_bytes": float(raw.get("src_bytes", 0)),
        "dst_bytes": float(raw.get("dst_bytes", 0)),
        "duration": float(raw.get("duration", 0.1)),
        "sensor": raw.get("sensor", raw.get("source_format", "api-ingest")),
        "threat_category": prediction["threat_category"],
        "risk_score": prediction["risk_score"],
        "severity": prediction["severity"],
        "confidence": prediction["confidence"],
        "is_anomaly": prediction["is_anomaly"],
        "latency_ms": prediction["latency_ms"],
        "ingested_by": actor_email,
    }
    await db_manager.collection("network_events").insert_one(dict(event_doc))

    created_alert = None
    if auto_alerts and (prediction["threat_category"] != "Normal" or prediction["risk_score"] >= 65.0):
        alert_id = f"ALT-{uuid.uuid4().hex[:6].upper()}"
        alert_doc = {
            "alert_id": alert_id,
            "event_id": event_id,
            "timestamp": ts,
            "src_ip": event_doc["src_ip"],
            "dst_ip": event_doc["dst_ip"],
            "dst_port": event_doc["dst_port"],
            "protocol": event_doc["protocol"],
            "attack_type": prediction["threat_category"] if prediction["threat_category"] != "Normal" else "Anomalous Behavior",
            "risk_score": prediction["risk_score"],
            "severity": prediction["severity"],
            "confidence": prediction["confidence"],
            "status": "Open",
            "explanations": prediction["explanations"],
            "model_name": prediction["model_name"],
            "model_version": prediction["model_version"],
            "sensor": event_doc["sensor"],
        }
        await db_manager.collection("alerts").insert_one(dict(alert_doc))
        created_alert = alert_doc

        # Update or create locally observed IOC record
        iocs_col = db_manager.collection("iocs")
        existing_ioc = await iocs_col.find_one({"indicator": event_doc["src_ip"]})
        if existing_ioc:
            related = list(set(existing_ioc.get("related_alerts", []) + [alert_id]))
            await iocs_col.update_one(
                {"indicator": event_doc["src_ip"]},
                {
                    "$set": {
                        "last_detected": ts,
                        "threat_category": alert_doc["attack_type"],
                        "risk_score": max(float(existing_ioc.get("risk_score", 0)), prediction["risk_score"]),
                        "observation_count": int(existing_ioc.get("observation_count", 1)) + 1,
                        "related_alerts": related,
                    }
                },
            )
        else:
            await iocs_col.insert_one(
                {
                    "ioc_id": f"IOC-{uuid.uuid4().hex[:6].upper()}",
                    "indicator": event_doc["src_ip"],
                    "indicator_type": "IPv4",
                    "source_classification": "Locally Observed Telemetry",
                    "external_reputation_status": "Not Queried (No External Feed Configured)",
                    "threat_category": alert_doc["attack_type"],
                    "risk_score": prediction["risk_score"],
                    "first_detected": ts,
                    "last_detected": ts,
                    "observation_count": 1,
                    "related_alerts": [alert_id],
                }
            )

    await ws_manager.broadcast(
        {
            "type": "network_event",
            "event": {k: v for k, v in event_doc.items() if k != "_id"},
            "alert": {k: v for k, v in created_alert.items() if k != "_id"} if created_alert else None,
        }
    )

    return {
        "event": {k: v for k, v in event_doc.items() if k != "_id"},
        "prediction": prediction,
        "alert_created": {k: v for k, v in created_alert.items() if k != "_id"} if created_alert else None,
    }


@router.get("/events")
async def list_network_events(
    search: str = Query("", description="Search by IP, protocol, sensor, or category"),
    protocol: str = Query("ALL"),
    direction: str = Query("ALL"),
    threat_only: bool = Query(False),
    limit: int = Query(100, ge=1, le=500),
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    events = await db_manager.collection("network_events").find({}).sort("timestamp", -1).to_list(1000)

    filtered = []
    q = search.strip().lower()
    for ev in events:
        if protocol != "ALL" and str(ev.get("protocol", "")).upper() != protocol.upper():
            continue
        if direction != "ALL" and str(ev.get("direction", "")).lower() != direction.lower():
            continue
        if threat_only and ev.get("threat_category", "Normal") == "Normal":
            continue
        if q:
            haystack = " ".join(
                [
                    str(ev.get("src_ip", "")),
                    str(ev.get("dst_ip", "")),
                    str(ev.get("protocol", "")),
                    str(ev.get("dst_port", "")),
                    str(ev.get("threat_category", "")),
                    str(ev.get("sensor", "")),
                ]
            ).lower()
            if q not in haystack:
                continue
        filtered.append({k: v for k, v in ev.items() if k != "_id"})

    inbound_bytes = sum(float(e.get("dst_bytes", 0)) for e in filtered)
    outbound_bytes = sum(float(e.get("src_bytes", 0)) for e in filtered)
    total_packets = sum(int(e.get("packet_count", 0)) for e in filtered)

    return {
        "events": filtered[:limit],
        "total_matching": len(filtered),
        "stats": {
            "inbound_bytes": round(inbound_bytes, 2),
            "outbound_bytes": round(outbound_bytes, 2),
            "total_packets": total_packets,
        },
    }


@router.post("/ingest")
async def ingest_network_events(
    events: List[NetworkEventIn],
    current_user: Dict[str, Any] = Depends(require_roles(["Admin", "Security Analyst"])),
) -> Dict[str, Any]:
    if not events:
        raise HTTPException(status_code=400, detail="At least one event payload is required")
    results = []
    alerts_triggered = 0
    for ev in events[:100]:
        res = await ingest_single_event(ev.model_dump(), current_user["email"])
        if res["alert_created"]:
            alerts_triggered += 1
        results.append(res)

    await record_audit_log(
        current_user["email"],
        current_user["role"],
        "TELEMETRY_INGESTED",
        "network_events",
        f"Ingested {len(results)} telemetry flows, triggered {alerts_triggered} alerts",
    )
    return {
        "ingested_count": len(results),
        "alerts_triggered": alerts_triggered,
        "results": results,
    }


@router.get("/topology")
async def get_network_topology(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    events = await db_manager.collection("network_events").find({}).sort("timestamp", -1).to_list(300)
    if not events:
        return {"nodes": [], "edges": [], "source": "live_database", "has_data": False}

    node_map: Dict[str, Dict[str, Any]] = {}
    edge_map: Dict[tuple, Dict[str, Any]] = {}

    for ev in events:
        src = str(ev.get("src_ip", "unknown"))
        dst = str(ev.get("dst_ip", "unknown"))
        is_threat = ev.get("threat_category", "Normal") != "Normal"
        risk = float(ev.get("risk_score", 0))

        for ip, default_role in [(src, "endpoint"), (dst, "server")]:
            if ip not in node_map:
                if ip.endswith(".1") or ip.startswith("10.0.0."):
                    ntype = "router"
                elif default_role == "server" or int(ev.get("dst_port", 0)) in (80, 443, 5432, 27017, 22):
                    ntype = "server"
                else:
                    ntype = "endpoint"
                node_map[ip] = {
                    "id": ip,
                    "label": ip,
                    "node_type": ntype,
                    "suspicious": False,
                    "max_risk": 0.0,
                    "packet_count": 0,
                }
            node_map[ip]["packet_count"] += int(ev.get("packet_count", 0))
            if is_threat and ip == src:
                node_map[ip]["suspicious"] = True
            node_map[ip]["max_risk"] = max(node_map[ip]["max_risk"], risk)

        ekey = (src, dst)
        if ekey not in edge_map:
            edge_map[ekey] = {
                "id": f"{src}->{dst}",
                "source": src,
                "target": dst,
                "protocol": ev.get("protocol", "TCP"),
                "packets": 0,
                "suspicious": False,
                "threat_category": "Normal",
            }
        edge_map[ekey]["packets"] += int(ev.get("packet_count", 0))
        if is_threat:
            edge_map[ekey]["suspicious"] = True
            edge_map[ekey]["threat_category"] = ev.get("threat_category", "Threat")

    return {
        "nodes": list(node_map.values())[:40],
        "edges": list(edge_map.values())[:80],
        "source": "live_database",
        "has_data": True,
    }
