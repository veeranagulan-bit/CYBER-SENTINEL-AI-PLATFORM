import asyncio
import base64
import hashlib
import socket
import subprocess
import uuid
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import Response
from pydantic import BaseModel, Field

from app.auth import get_current_user, record_audit_log, require_roles
from app.config import settings
from app.database import db_manager, utc_now_iso
from app.ml.detector import _shannon_entropy, detector_engine
from app.ws.manager import ws_manager

router = APIRouter(prefix="/api/transfer", tags=["Secure Packet Transfer Guard"])

# In-memory buffer + persistent disk backup for completed transfers
_TRANSFER_BUFFERS: Dict[str, Dict[int, bytes]] = {}
_TRANSFER_DISK_DIR = settings.DATA_DIR / "transfers"
_TRANSFER_DISK_DIR.mkdir(parents=True, exist_ok=True)
LOCAL_EQUIV = {"127.0.0.1", "::1", "localhost"}


def _normalize_ip(ip: str) -> str:
    ip_clean = (ip or "").strip().strip("[]")
    if ip_clean in LOCAL_EQUIV:
        return "127.0.0.1"
    return ip_clean


def _local_host_ips() -> set[str]:
    ips = {"127.0.0.1"}
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ips.add(info[4][0])
    except Exception:
        pass
    return ips


def _inspect_transfer_port_sockets(
    allowed_ips: set[str], ports: tuple[int, ...] = (8000,)
) -> Dict[str, Any]:
    """Inspect active OS TCP sockets on backend transfer port 8000 for unauthorized 3rd-party peers."""
    authorized_peers: List[Dict[str, str]] = []
    unauthorized_peers: List[Dict[str, str]] = []

    try:
        proc = subprocess.run(
            ["netstat", "-ano"],
            capture_output=True,
            text=True,
            timeout=4,
        )
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) < 5 or parts[0].upper() != "TCP":
                continue
            local_addr, foreign_addr, state, pid = parts[1], parts[2], parts[3], parts[4]
            if state.upper() not in ("ESTABLISHED", "SYN_RECEIVED", "SYN_SENT"):
                continue

            local_port_str = local_addr.rsplit(":", 1)[-1]
            if not local_port_str.isdigit() or int(local_port_str) not in ports:
                continue

            remote_ip = _normalize_ip(foreign_addr.rsplit(":", 1)[0])
            if remote_ip in ("0.0.0.0", "*"):
                continue

            entry = {
                "local_address": local_addr,
                "remote_address": foreign_addr,
                "remote_ip": remote_ip,
                "state": state,
                "pid": pid,
            }
            if remote_ip in allowed_ips:
                authorized_peers.append(entry)
            else:
                unauthorized_peers.append(entry)
    except Exception:
        pass

    return {
        "authorized_peers": authorized_peers[:20],
        "unauthorized_peers": unauthorized_peers[:20],
    }


class CreateTransferRequest(BaseModel):
    target_ip: str = Field(..., min_length=3)
    filename: str = Field(..., min_length=1)
    file_size: int = Field(..., ge=1, le=20_000_000)
    chunk_size: int = Field(1024, ge=256, le=65536)
    total_packets: int = Field(..., ge=1, le=2000)
    file_sha256: str = Field(..., min_length=16)


class RespondTransferRequest(BaseModel):
    decision: str  # "accept" or "reject"


class PacketChunkIn(BaseModel):
    seq: int = Field(..., ge=1)
    payload_b64: str
    chunk_sha256: str
    simulate_mitm_tamper: bool = False
    attacker_ip: Optional[str] = "203.0.113.99"


async def _trigger_transfer_threat(
    tx: Dict[str, Any],
    attacker_ip: str,
    attack_type: str,
    reason: str,
    packet_seq: int,
    raw_len: int,
    prediction: Dict[str, Any],
    actor_email: str,
    actor_role: str,
) -> Dict[str, Any]:
    now = utc_now_iso()
    transfer_id = tx["transfer_id"]
    alert_id = f"ALT-{uuid.uuid4().hex[:6].upper()}"

    alert_doc = {
        "alert_id": alert_id,
        "timestamp": now,
        "src_ip": attacker_ip,
        "dst_ip": tx.get("target_ip", "127.0.0.1"),
        "dst_port": 8000,
        "protocol": "TCP",
        "attack_type": attack_type,
        "risk_score": max(94.5, prediction["risk_score"]),
        "severity": "Critical",
        "confidence": 0.99,
        "status": "Open",
        "explanations": prediction["explanations"],
        "model_name": prediction["model_name"],
        "model_version": prediction["model_version"],
        "sensor": f"transfer-guard:{transfer_id}",
    }
    await db_manager.collection("alerts").insert_one(dict(alert_doc))
    await db_manager.collection("network_events").insert_one(
        {
            "event_id": f"EVT-{uuid.uuid4().hex[:8].upper()}",
            "timestamp": now,
            "src_ip": attacker_ip,
            "dst_ip": tx.get("target_ip", "127.0.0.1"),
            "src_port": 52100 + packet_seq,
            "dst_port": 8000,
            "protocol": "TCP",
            "direction": "inbound",
            "packet_count": 1,
            "src_bytes": float(raw_len),
            "dst_bytes": 0.0,
            "duration": 0.05,
            "sensor": f"transfer-guard:{transfer_id}",
            "threat_category": "Malware C2",
            "risk_score": alert_doc["risk_score"],
            "severity": "Critical",
            "confidence": 0.99,
            "is_anomaly": True,
            "latency_ms": prediction["latency_ms"],
        }
    )

    # Record rogue attacker IP in IOC repository
    iocs_col = db_manager.collection("iocs")
    existing_ioc = await iocs_col.find_one({"indicator": attacker_ip})
    if existing_ioc:
        related = list(set(existing_ioc.get("related_alerts", []) + [alert_id]))
        await iocs_col.update_one(
            {"indicator": attacker_ip},
            {
                "$set": {
                    "last_detected": now,
                    "threat_category": attack_type,
                    "risk_score": max(float(existing_ioc.get("risk_score", 0)), alert_doc["risk_score"]),
                    "observation_count": int(existing_ioc.get("observation_count", 1)) + 1,
                    "related_alerts": related,
                }
            },
        )
    else:
        await iocs_col.insert_one(
            {
                "ioc_id": f"IOC-{uuid.uuid4().hex[:6].upper()}",
                "indicator": attacker_ip,
                "indicator_type": "IPv4",
                "source_classification": "Locally Observed Telemetry (Transfer Guard)",
                "external_reputation_status": "Not Queried",
                "threat_category": attack_type,
                "risk_score": alert_doc["risk_score"],
                "first_detected": now,
                "last_detected": now,
                "observation_count": 1,
                "related_alerts": [alert_id],
            }
        )

    col = db_manager.collection("transfers")
    await col.update_one(
        {"transfer_id": transfer_id},
        {
            "$set": {
                "status": "THREAT_BLOCKED",
                "threat_alert_id": alert_id,
                "threat_reason": reason,
                "attacker_ip": attacker_ip,
                "updated_at": now,
            }
        },
    )
    updated = await col.find_one({"transfer_id": transfer_id})
    clean = {k: v for k, v in (updated or {}).items() if k != "_id"}
    await record_audit_log(actor_email, actor_role, "TRANSFER_THREAT_BLOCKED", transfer_id, reason)
    await ws_manager.broadcast(
        {
            "type": "transfer_threat_alert",
            "transfer": clean,
            "alert": alert_doc,
            "packet_seq": packet_seq,
        }
    )
    return {"blocked": True, "transfer": clean, "alert": alert_doc}


@router.get("/list")
async def list_transfers(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> List[Dict[str, Any]]:
    docs = await db_manager.collection("transfers").find({}).sort("created_at", -1).to_list(50)
    return [{k: v for k, v in d.items() if k != "_id"} for d in docs]


@router.get("/{transfer_id}/inspect-network")
async def inspect_active_transfer_network(
    transfer_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    col = db_manager.collection("transfers")
    tx = await col.find_one({"transfer_id": transfer_id})
    if not tx:
        raise HTTPException(status_code=404, detail="Transfer session not found")

    allowed = {
        *_local_host_ips(),
        _normalize_ip(tx.get("sender_ip", "127.0.0.1")),
        _normalize_ip(tx.get("target_ip", "127.0.0.1")),
        _normalize_ip(tx.get("receiver_host_ip", "127.0.0.1")),
    }
    sockets = _inspect_transfer_port_sockets(allowed)

    # If an unauthorized 3rd-party IP connects to ports 8000/5173 during active transfer, alert & block!
    if sockets["unauthorized_peers"] and tx.get("status") in ("ACCEPTED", "IN_TRANSIT"):
        rogue = sockets["unauthorized_peers"][0]
        rogue_ip = rogue["remote_ip"]
        prediction = detector_engine.predict_event(
            {
                "src_ip": rogue_ip,
                "dst_ip": tx.get("target_ip", "127.0.0.1"),
                "dst_port": 8000,
                "protocol": "TCP",
                "duration": 0.1,
                "src_bytes": 12000,
                "dst_bytes": 0,
                "packet_count": 320,
                "syn_flag_ratio": 0.85,
                "unique_dst_ports": 25,
                "payload_entropy": 6.8,
            }
        )
        blocked_res = await _trigger_transfer_threat(
            tx=tx,
            attacker_ip=rogue_ip,
            attack_type="Unauthorized Socket on Transfer Port",
            reason=f"Live OS Port Watcher caught unknown 3rd-party IP {rogue_ip} connected to {rogue['local_address']} during active transfer!",
            packet_seq=int(tx.get("packets_received", 0)),
            raw_len=0,
            prediction=prediction,
            actor_email=current_user["email"],
            actor_role=current_user["role"],
        )
        return {**sockets, **blocked_res}

    return {"blocked": False, **sockets}


@router.post("/create")
async def create_transfer(
    payload: CreateTransferRequest,
    request: Request,
    current_user: Dict[str, Any] = Depends(require_roles(["Admin", "Security Analyst", "Viewer"])),
) -> Dict[str, Any]:
    transfer_id = f"TXF-{uuid.uuid4().hex[:6].upper()}"
    sender_ip = _normalize_ip(request.client.host if request.client else "127.0.0.1")
    now = utc_now_iso()

    doc = {
        "transfer_id": transfer_id,
        "sender_email": current_user["email"],
        "sender_ip": sender_ip,
        "target_ip": payload.target_ip.strip(),
        "filename": payload.filename.strip(),
        "file_size": payload.file_size,
        "chunk_size": payload.chunk_size,
        "total_packets": payload.total_packets,
        "packets_received": 0,
        "file_sha256": payload.file_sha256,
        "status": "AWAITING_ACCEPTANCE",
        "threat_alert_id": None,
        "threat_reason": None,
        "attacker_ip": None,
        "created_at": now,
        "updated_at": now,
    }
    _TRANSFER_BUFFERS[transfer_id] = {}
    await db_manager.collection("transfers").insert_one(dict(doc))
    await record_audit_log(
        current_user["email"],
        current_user["role"],
        "TRANSFER_REQUESTED",
        transfer_id,
        f"{payload.filename} ({payload.total_packets} packets) -> {payload.target_ip}",
    )
    await ws_manager.broadcast({"type": "transfer_update", "transfer": doc})
    return doc


@router.post("/{transfer_id}/respond")
async def respond_to_transfer(
    transfer_id: str,
    payload: RespondTransferRequest,
    request: Request,
    current_user: Dict[str, Any] = Depends(require_roles(["Admin", "Security Analyst", "Viewer"])),
) -> Dict[str, Any]:
    col = db_manager.collection("transfers")
    tx = await col.find_one({"transfer_id": transfer_id})
    if not tx:
        raise HTTPException(status_code=404, detail="Transfer session not found")

    decision = payload.decision.strip().lower()
    if decision not in ("accept", "reject"):
        raise HTTPException(status_code=400, detail="Decision must be 'accept' or 'reject'")

    new_status = "ACCEPTED" if decision == "accept" else "REJECTED"
    receiver_ip = _normalize_ip(request.client.host if request.client else "127.0.0.1")
    now = utc_now_iso()

    await col.update_one(
        {"transfer_id": transfer_id},
        {
            "$set": {
                "status": new_status,
                "accepted_by": current_user["email"],
                "receiver_host_ip": receiver_ip,
                "updated_at": now,
            }
        },
    )
    updated = await col.find_one({"transfer_id": transfer_id})
    clean = {k: v for k, v in (updated or {}).items() if k != "_id"}
    await record_audit_log(
        current_user["email"],
        current_user["role"],
        f"TRANSFER_{new_status}",
        transfer_id,
        f"Receiver {current_user['email']} ({receiver_ip}) responded {new_status}",
    )
    await ws_manager.broadcast({"type": "transfer_update", "transfer": clean})
    return clean


@router.post("/{transfer_id}/packet")
async def send_transfer_packet(
    transfer_id: str,
    chunk: PacketChunkIn,
    request: Request,
    current_user: Dict[str, Any] = Depends(require_roles(["Admin", "Security Analyst", "Viewer"])),
) -> Dict[str, Any]:
    col = db_manager.collection("transfers")
    tx = await col.find_one({"transfer_id": transfer_id})
    if not tx:
        raise HTTPException(status_code=404, detail="Transfer session not found")

    if tx.get("status") not in ("ACCEPTED", "IN_TRANSIT"):
        raise HTTPException(
            status_code=409,
            detail=f"Cannot transmit packet while transfer status is '{tx.get('status')}'",
        )

    try:
        raw_bytes = base64.b64decode(chunk.payload_b64)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid base64 packet payload") from exc

    actual_client_ip = _normalize_ip(request.client.host if request.client else "127.0.0.1")
    authorized_sender_ip = _normalize_ip(tx.get("sender_ip", "127.0.0.1"))
    buf = _TRANSFER_BUFFERS.setdefault(transfer_id, {})

    actual_hash = hashlib.sha256(raw_bytes).hexdigest()
    hash_mismatch = actual_hash != chunk.chunk_sha256
    rogue_sender_hijack = actual_client_ip != authorized_sender_ip
    replay_or_oob = chunk.seq in buf or chunk.seq > int(tx.get("total_packets", 1))
    entropy = _shannon_entropy(raw_bytes)

    # Run live OS port watcher non-blocking on packet #1, every 15th packet, and final packet
    total_packets = int(tx.get("total_packets", 1))
    should_check_sockets = chunk.seq == 1 or chunk.seq == total_packets or (chunk.seq % 15 == 0)
    if should_check_sockets:
        allowed_ips = {
            *_local_host_ips(),
            authorized_sender_ip,
            _normalize_ip(tx.get("target_ip", "127.0.0.1")),
            _normalize_ip(tx.get("receiver_host_ip", "127.0.0.1")),
        }
        loop = asyncio.get_running_loop()
        sockets = await loop.run_in_executor(None, _inspect_transfer_port_sockets, allowed_ips)
    else:
        sockets = {"authorized_peers": [], "unauthorized_peers": []}
    rogue_socket_ip = (
        sockets["unauthorized_peers"][0]["remote_ip"] if sockets["unauthorized_peers"] else None
    )

    any_threat = (
        chunk.simulate_mitm_tamper
        or hash_mismatch
        or rogue_sender_hijack
        or replay_or_oob
        or bool(rogue_socket_ip)
    )

    detected_attacker_ip = (
        actual_client_ip
        if rogue_sender_hijack
        else rogue_socket_ip
        if rogue_socket_ip
        else (chunk.attacker_ip or "203.0.113.99")
    )

    flow_sample = {
        "src_ip": detected_attacker_ip if any_threat else authorized_sender_ip,
        "dst_ip": tx.get("target_ip", "127.0.0.1"),
        "src_port": 52100 + chunk.seq,
        "dst_port": 8000,
        "protocol": "TCP",
        "duration": 0.05,
        "src_bytes": float(len(raw_bytes)) * (120 if any_threat else 1),
        "dst_bytes": 128.0,
        "packet_count": 4200 if any_threat else 1,
        "syn_flag_ratio": 0.92 if any_threat else 0.08,
        "failed_logins": 0,
        "unique_dst_ports": 1,
        "payload_entropy": 7.92 if any_threat else entropy,
    }
    prediction = detector_engine.predict_event(flow_sample)

    if rogue_sender_hijack:
        return await _trigger_transfer_threat(
            tx=tx,
            attacker_ip=actual_client_ip,
            attack_type="Rogue IP Session Hijack",
            reason=f"Unauthorized IP {actual_client_ip} attempted to inject Packet #{chunk.seq} into session owned by {authorized_sender_ip}!",
            packet_seq=chunk.seq,
            raw_len=len(raw_bytes),
            prediction=prediction,
            actor_email=current_user["email"],
            actor_role=current_user["role"],
        )

    if rogue_socket_ip:
        return await _trigger_transfer_threat(
            tx=tx,
            attacker_ip=rogue_socket_ip,
            attack_type="Unauthorized Third-Party Port Connection",
            reason=f"Live OS Port Watcher caught unknown IP {rogue_socket_ip} probing transfer port during Packet #{chunk.seq}!",
            packet_seq=chunk.seq,
            raw_len=len(raw_bytes),
            prediction=prediction,
            actor_email=current_user["email"],
            actor_role=current_user["role"],
        )

    if replay_or_oob:
        return await _trigger_transfer_threat(
            tx=tx,
            attacker_ip=actual_client_ip,
            attack_type="Packet Replay / Sequence Injection",
            reason=f"Duplicate or out-of-bounds Packet #{chunk.seq} detected (possible replay attack)!",
            packet_seq=chunk.seq,
            raw_len=len(raw_bytes),
            prediction=prediction,
            actor_email=current_user["email"],
            actor_role=current_user["role"],
        )

    if hash_mismatch or chunk.simulate_mitm_tamper:
        reason = (
            "LAB TEST MITM Intercept: Simulated packet modification detected in transit!"
            if chunk.simulate_mitm_tamper and not hash_mismatch
            else f"Packet Integrity Tampering Detected at Packet #{chunk.seq} (SHA-256 mismatch)"
        )
        return await _trigger_transfer_threat(
            tx=tx,
            attacker_ip=detected_attacker_ip,
            attack_type="MITM Packet Tampering" if hash_mismatch else "MITM Intercept (Lab Simulation)",
            reason=reason,
            packet_seq=chunk.seq,
            raw_len=len(raw_bytes),
            prediction=prediction,
            actor_email=current_user["email"],
            actor_role=current_user["role"],
        )

    # Clean verified packet
    now = utc_now_iso()
    buf[chunk.seq] = raw_bytes
    received_count = len(buf)
    total_packets = int(tx.get("total_packets", 1))
    completed = received_count >= total_packets
    new_status = "COMPLETED" if completed else "IN_TRANSIT"

    if completed:
        assembled = b"".join(buf.get(i, b"") for i in range(1, total_packets + 1))
        (_TRANSFER_DISK_DIR / f"{transfer_id}.bin").write_bytes(assembled)

    # Persist network telemetry sample on packet #1, every 10th packet, or completion to keep high-packet transfers fast
    if chunk.seq == 1 or completed or (chunk.seq % 10 == 0):
        await db_manager.collection("network_events").insert_one(
            {
                "event_id": f"EVT-{uuid.uuid4().hex[:8].upper()}",
                "timestamp": now,
                "src_ip": authorized_sender_ip,
                "dst_ip": tx.get("target_ip", "127.0.0.1"),
                "src_port": 52100 + chunk.seq,
                "dst_port": 8000,
                "protocol": "TCP",
                "direction": "outbound",
                "packet_count": 10 if (chunk.seq % 10 == 0 and not completed) else 1,
                "src_bytes": float(len(raw_bytes)),
                "dst_bytes": 64.0,
                "duration": 0.02,
                "sensor": f"transfer-guard:{transfer_id}",
                "threat_category": "Normal",
                "risk_score": prediction["risk_score"],
                "severity": "Low",
                "confidence": prediction["confidence"],
                "is_anomaly": False,
                "latency_ms": prediction["latency_ms"],
            }
        )

    await col.update_one(
        {"transfer_id": transfer_id},
        {
            "$set": {
                "status": new_status,
                "packets_received": received_count,
                "updated_at": now,
            }
        },
    )
    updated = await col.find_one({"transfer_id": transfer_id})
    clean = {k: v for k, v in (updated or {}).items() if k != "_id"}
    await ws_manager.broadcast(
        {
            "type": "transfer_packet",
            "transfer": clean,
            "packet_seq": chunk.seq,
            "entropy": round(entropy, 3),
        }
    )
    return {"blocked": False, "transfer": clean, "packet_seq": chunk.seq, "sockets": sockets}


@router.get("/{transfer_id}/download")
async def download_completed_transfer(
    transfer_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    tx = await db_manager.collection("transfers").find_one({"transfer_id": transfer_id})
    if not tx:
        raise HTTPException(status_code=404, detail="Transfer session not found")
    if tx.get("status") != "COMPLETED":
        raise HTTPException(status_code=409, detail="Transfer is not completed or was blocked")

    buf = _TRANSFER_BUFFERS.get(transfer_id, {})
    total = int(tx.get("total_packets", 0))
    assembled = b"".join(buf.get(i, b"") for i in range(1, total + 1))
    if not assembled:
        disk_path = _TRANSFER_DISK_DIR / f"{transfer_id}.bin"
        if disk_path.exists():
            assembled = disk_path.read_bytes()
    if not assembled:
        raise HTTPException(status_code=410, detail="Transfer buffer no longer in memory or disk")

    return Response(
        content=assembled,
        media_type="application/octet-stream",
        headers={"Content-Disposition": f'attachment; filename="{tx.get("filename", "received.bin")}"'},
    )
