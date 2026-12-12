from typing import Any, Dict, List, Optional
from fastapi import APIRouter, Depends
from pydantic import BaseModel

from app.auth import get_current_user
from app.config import settings
from app.database import db_manager

router = APIRouter(prefix="/api/assistant", tags=["AI Security Assistant"])

ATTACK_PLAYBOOKS: Dict[str, Dict[str, Any]] = {
    "DDoS": {
        "meaning": "Distributed Denial-of-Service flood attempting to exhaust network bandwidth, SYN queues, or application compute capacity.",
        "impact": "Service unavailability, elevated latency, packet drops, and upstream link saturation.",
        "steps": [
            "Verify packet-rate spikes and SYN-flag ratio across ingress edge routers.",
            "Confirm destination ports/services targeted and check upstream scrubbing / rate-limit policies.",
            "Escalate to Admin for authorized rate-limiting or upstream BGP/WAF mitigation.",
        ],
    },
    "Port Scan": {
        "meaning": "Reconnaissance sweep probing multiple TCP/UDP ports on internal or perimeter hosts to enumerate exposed services.",
        "impact": "Exposes reachable attack surface and often precedes targeted exploitation.",
        "steps": [
            "Review unique destination ports probed by the source IP in Network Monitoring.",
            "Verify whether any scanned ports correspond to unpatched or unintended services.",
            "Flag source IP as a locally observed IOC and monitor for follow-on exploit attempts.",
        ],
    },
    "Brute Force": {
        "meaning": "Repeated authentication attempts against SSH, RDP, FTP, or SMB services attempting credential compromise.",
        "impact": "Unauthorized account takeover, lateral movement, and privilege escalation.",
        "steps": [
            "Inspect failed_logins count and target host authentication logs.",
            "Confirm whether any successful authentication followed the failed login burst.",
            "Enforce MFA/lockout policies and request Admin authorization before blocking source IP.",
        ],
    },
    "Data Exfiltration": {
        "meaning": "High-volume outbound transfer with elevated payload entropy, indicative of staged or encrypted data theft.",
        "impact": "Loss of confidential intellectual property, credentials, or regulated data.",
        "steps": [
            "Identify the internal source host and process initiating outbound flows.",
            "Inspect destination IP, port, and session duration for unauthorized cloud or C2 endpoints.",
            "Isolate affected host through Incident Management containment with Admin approval.",
        ],
    },
    "Malware C2": {
        "meaning": "Periodic beaconing or encrypted command-and-control communication between an internal host and an external controller.",
        "impact": "Persistent adversary foothold, remote payload execution, and lateral spread.",
        "steps": [
            "Examine destination ports (e.g. 4444, 8443, 9001) and payload entropy anomalies.",
            "Correlate endpoint process telemetry with the observed destination IP.",
            "Escalate alert to an Incident and initiate endpoint triage before containment.",
        ],
    },
}


class AssistantQuery(BaseModel):
    question: str
    alert_id: Optional[str] = None
    incident_id: Optional[str] = None


@router.get("/status")
async def assistant_status(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    llm_configured = bool(settings.LLM_API_KEY)
    return {
        "engine_mode": "LLM API Connected" if llm_configured else "Rule-Based Analyst Engine (No External LLM Configured)",
        "llm_configured": llm_configured,
    }


@router.post("/analyze")
async def analyze_security_context(
    payload: AssistantQuery,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    alert = None
    incident = None
    if payload.alert_id:
        alert = await db_manager.collection("alerts").find_one({"alert_id": payload.alert_id})
    if payload.incident_id:
        incident = await db_manager.collection("incidents").find_one({"incident_id": payload.incident_id})

    if not alert and not incident:
        recent_alerts = await db_manager.collection("alerts").find({}).sort("timestamp", -1).to_list(1)
        if recent_alerts:
            alert = recent_alerts[0]

    context_source = alert or incident
    if not context_source:
        return {
            "engine_mode": "Rule-Based Analyst Engine (No External LLM Configured)",
            "summary": "No active alerts or incidents are currently stored in the SOC database.",
            "why_triggered": "Waiting for ingested network telemetry, JSON batch uploads, or authorized PCAP analysis.",
            "attack_meaning": "Select an alert/incident or ingest telemetry in AI Threat Detection to analyze real context.",
            "suspicious_indicators": [],
            "potential_impact": "No active threat impact observed in current telemetry.",
            "recommended_steps": [
                "Navigate to AI Threat Detection to analyze JSON flows or an authorized PCAP file.",
                "Return here once an alert or incident exists to inspect context-grounded remediation steps.",
            ],
        }

    attack_type = context_source.get("attack_type", "Anomalous Behavior")
    playbook = ATTACK_PLAYBOOKS.get(
        attack_type,
        {
            "meaning": f"Statistical deviation detected by the hybrid XGBoost + Random Forest + Isolation Forest pipeline ({attack_type}).",
            "impact": "Potential unauthorized reconnaissance, service disruption, or anomalous host activity.",
            "steps": [
                "Inspect the top contributing flow features on the alert record.",
                "Correlate source and destination IPs in Threat Intelligence and Network Topology.",
                "Escalate to an Incident if anomalous activity persists.",
            ],
        },
    )

    indicators: List[str] = []
    if context_source.get("src_ip"):
        indicators.append(f"Source IP: {context_source['src_ip']}")
    if context_source.get("dst_ip"):
        indicators.append(f"Destination IP: {context_source['dst_ip']}:{context_source.get('dst_port', '')}")
    if context_source.get("risk_score") is not None:
        indicators.append(f"ML Risk Score: {context_source['risk_score']}/100 ({context_source.get('severity', 'Unknown')})")

    explanations = (alert or {}).get("explanations", [])
    top_feats = [
        f"{e['feature']}={e['value']} (z={e['z_score']}, {e['direction']})"
        for e in explanations[:3]
    ]
    indicators.extend(top_feats)

    why_triggered = (
        f"Triggered by {context_source.get('model_name', 'CyberSentinel Hybrid ML')} with "
        f"risk score {context_source.get('risk_score', 'N/A')} and severity {context_source.get('severity', 'N/A')}. "
        + (f"Primary anomalous signals: {', '.join(top_feats)}." if top_feats else "")
    )

    return {
        "engine_mode": "LLM API Connected" if settings.LLM_API_KEY else "Rule-Based Analyst Engine (No External LLM Configured)",
        "context_id": context_source.get("alert_id") or context_source.get("incident_id"),
        "question": payload.question,
        "summary": f"Contextual analysis for {context_source.get('alert_id') or context_source.get('incident_id')} ({attack_type})",
        "why_triggered": why_triggered,
        "attack_meaning": playbook["meaning"],
        "suspicious_indicators": indicators,
        "potential_impact": playbook["impact"],
        "recommended_steps": playbook["steps"],
    }
