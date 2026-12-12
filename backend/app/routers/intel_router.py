import asyncio
import ipaddress
import json
import socket
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from app.auth import get_current_user, record_audit_log, require_roles
from app.config import settings
from app.database import db_manager, utc_now_iso
from app.ws.manager import ws_manager

router = APIRouter(prefix="/api/intel", tags=["Threat Intelligence & Live IP Tracker"])

SAFE_PROBE_PORTS = [22, 53, 80, 443, 3389, 8080]


class TrackIpRequest(BaseModel):
    ip: str
    run_port_check: bool = True
    notes: str = ""


def _reverse_dns(ip_str: str) -> str:
    try:
        host, _aliases, _addrs = socket.gethostbyaddr(ip_str)
        return host
    except Exception:
        return "No PTR record resolved"


def _scan_local_os_connections(target_ip: str) -> List[Dict[str, Any]]:
    """Inspect active host OS TCP/UDP connections matching target_ip via netstat."""
    matches: List[Dict[str, Any]] = []
    try:
        proc = subprocess.run(
            ["netstat", "-ano"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            proto = parts[0].upper()
            if proto not in ("TCP", "UDP"):
                continue
            local_addr = parts[1]
            foreign_addr = parts[2]
            if proto == "TCP" and len(parts) >= 5:
                state = parts[3]
                pid = parts[4]
            else:
                state = "STATELESS"
                pid = parts[3]

            # Match exact IP before :port
            foreign_ip = foreign_addr.rsplit(":", 1)[0].strip("[]")
            local_ip = local_addr.rsplit(":", 1)[0].strip("[]")
            if target_ip in (foreign_ip, local_ip):
                matches.append(
                    {
                        "protocol": proto,
                        "local_address": local_addr,
                        "remote_address": foreign_addr,
                        "state": state,
                        "pid": pid,
                    }
                )
    except Exception:
        pass
    return matches[:30]


async def _probe_single_port(ip_str: str, port: int, timeout: float = 0.7) -> Dict[str, Any]:
    started = time.perf_counter()
    try:
        conn = asyncio.open_connection(ip_str, port)
        reader, writer = await asyncio.wait_for(conn, timeout=timeout)
        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return {"port": port, "status": "open", "latency_ms": latency_ms}
    except asyncio.TimeoutError:
        return {"port": port, "status": "filtered_or_timeout", "latency_ms": None}
    except ConnectionRefusedError:
        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        return {"port": port, "status": "closed", "latency_ms": latency_ms}
    except Exception:
        return {"port": port, "status": "unreachable", "latency_ms": None}


def _fetch_json(url: str, headers: Dict[str, str] | None = None, timeout: float = 5.0) -> Dict[str, Any] | None:
    req = urllib.request.Request(url, headers=headers or {"User-Agent": "CyberSentinelAI/2.4"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def _lookup_public_intel(ip_str: str) -> Dict[str, Any]:
    """Query live public Geo/ASN and RDAP registry data without fabricating missing fields."""
    geo_raw = _fetch_json(
        f"http://ip-api.com/json/{ip_str}?fields=status,message,country,regionName,city,isp,org,as,proxy,hosting,query"
    )
    rdap_raw = _fetch_json(f"https://rdap.org/ip/{ip_str}")

    geo_info: Dict[str, Any] = {
        "available": bool(geo_raw and geo_raw.get("status") == "success"),
        "country": geo_raw.get("country") if geo_raw else None,
        "region": geo_raw.get("regionName") if geo_raw else None,
        "city": geo_raw.get("city") if geo_raw else None,
        "isp": geo_raw.get("isp") if geo_raw else None,
        "org": geo_raw.get("org") if geo_raw else None,
        "asn": geo_raw.get("as") if geo_raw else None,
        "is_proxy_or_vpn": geo_raw.get("proxy") if geo_raw else None,
        "is_hosting_datacenter": geo_raw.get("hosting") if geo_raw else None,
    }

    abuse_emails: List[str] = []
    if rdap_raw and isinstance(rdap_raw.get("entities"), list):
        for ent in rdap_raw["entities"]:
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) > 1:
                for item in vcard[1]:
                    if isinstance(item, list) and item[0] == "email":
                        abuse_emails.append(str(item[3]))

    rdap_info: Dict[str, Any] = {
        "available": bool(rdap_raw),
        "handle": rdap_raw.get("handle") if rdap_raw else None,
        "network_name": rdap_raw.get("name") if rdap_raw else None,
        "cidr": (
            f"{rdap_raw.get('startAddress')} - {rdap_raw.get('endAddress')}"
            if rdap_raw and rdap_raw.get("startAddress")
            else None
        ),
        "abuse_contacts": sorted(set(abuse_emails))[:3],
    }

    abuse_key = settings.ABUSEIPDB_API_KEY or settings.EXTERNAL_THREAT_INTEL_API_KEY
    abuseipdb: Dict[str, Any] = {
        "configured": bool(abuse_key),
        "status": "Not configured (add ABUSEIPDB_API_KEY in backend/.env for global abuse score)",
    }
    if abuse_key:
        ab_raw = _fetch_json(
            f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip_str}&maxAgeInDays=90",
            headers={"Key": abuse_key, "Accept": "application/json"},
        )
        if ab_raw and "data" in ab_raw:
            d = ab_raw["data"]
            abuseipdb = {
                "configured": True,
                "status": "Queried Live",
                "abuse_confidence_score": d.get("abuseConfidenceScore"),
                "total_reports": d.get("totalReports"),
                "usage_type": d.get("usageType"),
                "last_reported_at": d.get("lastReportedAt"),
            }
        else:
            abuseipdb["status"] = "API key configured but query failed or rate-limited"

    return {"geo": geo_info, "rdap": rdap_info, "abuseipdb": abuseipdb}


@router.get("/indicators")
async def list_threat_indicators(
    search: str = Query(""),
    category: str = Query("ALL"),
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    docs = await db_manager.collection("iocs").find({}).sort("last_detected", -1).to_list(500)
    q = search.strip().lower()
    items: List[Dict[str, Any]] = []
    for ioc in docs:
        if category != "ALL" and ioc.get("threat_category") != category:
            continue
        if q:
            hay = " ".join(
                [
                    str(ioc.get("indicator", "")),
                    str(ioc.get("threat_category", "")),
                    str(ioc.get("ioc_id", "")),
                ]
            ).lower()
            if q not in hay:
                continue
        items.append({k: v for k, v in ioc.items() if k != "_id"})

    return {
        "indicators": items,
        "external_feed_configured": bool(settings.ABUSEIPDB_API_KEY or settings.EXTERNAL_THREAT_INTEL_API_KEY),
        "external_feed_note": (
            "External AbuseIPDB threat feed active + live RDAP/Geo lookup enabled."
            if (settings.ABUSEIPDB_API_KEY or settings.EXTERNAL_THREAT_INTEL_API_KEY)
            else "Live OS socket inspection + public RDAP/ASN/Geo lookup enabled. Add ABUSEIPDB_API_KEY for global crowd-sourced abuse scores."
        ),
    }


@router.get("/watchlist")
async def list_tracked_ips(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> List[Dict[str, Any]]:
    docs = await db_manager.collection("tracked_ips").find({}).sort("last_checked_at", -1).to_list(100)
    return [{k: v for k, v in d.items() if k != "_id"} for d in docs]


@router.post("/track-ip")
async def track_and_inspect_ip(
    payload: TrackIpRequest,
    current_user: Dict[str, Any] = Depends(require_roles(["Admin", "Security Analyst", "Viewer"])),
) -> Dict[str, Any]:
    raw_ip = payload.ip.strip()
    try:
        ip_obj = ipaddress.ip_address(raw_ip)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid IPv4/IPv6 address: {raw_ip}") from exc

    ip_norm = str(ip_obj)
    scope = (
        "Loopback"
        if ip_obj.is_loopback
        else "Private / LAN"
        if ip_obj.is_private
        else "Multicast / Reserved"
        if (ip_obj.is_multicast or ip_obj.is_reserved)
        else "Public Internet"
    )

    loop = asyncio.get_running_loop()
    reverse_dns_future = loop.run_in_executor(None, _reverse_dns, ip_norm)
    os_conns_future = loop.run_in_executor(None, _scan_local_os_connections, ip_norm)

    if scope == "Public Internet":
        public_intel_future = loop.run_in_executor(None, _lookup_public_intel, ip_norm)
    else:
        public_intel_future = asyncio.sleep(
            0,
            result={
                "geo": {"available": False, "note": f"Skipped external lookup for {scope} address"},
                "rdap": {"available": False, "note": f"Skipped RDAP for {scope} address"},
                "abuseipdb": {"configured": False, "status": f"Not applicable for {scope} IP"},
            },
        )

    port_tasks = (
        [_probe_single_port(ip_norm, p) for p in SAFE_PROBE_PORTS]
        if payload.run_port_check
        else []
    )

    reverse_dns, os_conns, public_intel = await asyncio.gather(
        reverse_dns_future, os_conns_future, public_intel_future
    )
    port_results = await asyncio.gather(*port_tasks) if port_tasks else []

    # Correlate with existing SOC events & alerts in DB
    soc_events = await db_manager.collection("network_events").find(
        {"$or": [{"src_ip": ip_norm}, {"dst_ip": ip_norm}]}
    ).to_list(100)
    soc_alerts = await db_manager.collection("alerts").find(
        {"$or": [{"src_ip": ip_norm}, {"dst_ip": ip_norm}]}
    ).to_list(100)

    open_ports = [p for p in port_results if p["status"] == "open"]
    latencies = [p["latency_ms"] for p in port_results if p["latency_ms"] is not None]
    avg_latency = round(sum(latencies) / len(latencies), 2) if latencies else None

    # Compute transparent deterministic observed risk indicators (never fabricated)
    signals: List[str] = []
    if os_conns:
        signals.append(f"{len(os_conns)} active host OS socket connection(s) observed right now")
    if open_ports:
        signals.append(f"Open standard ports detected: {', '.join(str(p['port']) for p in open_ports)}")
    if soc_alerts:
        signals.append(f"{len(soc_alerts)} correlated SOC alert(s) in local database")
    if public_intel["geo"].get("is_proxy_or_vpn"):
        signals.append("Flagged as proxy/VPN exit node by Geo-ASN provider")
    if public_intel["abuseipdb"].get("abuse_confidence_score"):
        signals.append(
            f"AbuseIPDB confidence score: {public_intel['abuseipdb']['abuse_confidence_score']}%"
        )
    if not signals:
        signals.append("No active OS sockets or local SOC alerts observed for this IP at check time")

    now = utc_now_iso()
    record = {
        "track_id": f"TRK-{uuid.uuid4().hex[:6].upper()}",
        "ip": ip_norm,
        "ip_version": f"IPv{ip_obj.version}",
        "network_scope": scope,
        "reverse_dns": reverse_dns,
        "active_os_connections": os_conns,
        "active_os_connection_count": len(os_conns),
        "port_probe": port_results,
        "open_ports": [p["port"] for p in open_ports],
        "avg_tcp_latency_ms": avg_latency,
        "public_intelligence": public_intel,
        "soc_correlation": {
            "recorded_events": len(soc_events),
            "recorded_alerts": len(soc_alerts),
            "alert_ids": [a.get("alert_id") for a in soc_alerts[:10]],
        },
        "observed_findings": signals,
        "notes": payload.notes.strip(),
        "last_checked_at": now,
        "tracked_by": current_user["email"],
    }

    col = db_manager.collection("tracked_ips")
    existing = await col.find_one({"ip": ip_norm})
    if existing:
        history = existing.get("check_history", [])[-9:]
        history.append(
            {
                "timestamp": now,
                "os_connections": len(os_conns),
                "open_ports": [p["port"] for p in open_ports],
                "avg_latency_ms": avg_latency,
            }
        )
        record["check_count"] = int(existing.get("check_count", 1)) + 1
        record["first_tracked_at"] = existing.get("first_tracked_at", now)
        record["check_history"] = history
        await col.update_one({"ip": ip_norm}, {"$set": dict(record)})
    else:
        record["check_count"] = 1
        record["first_tracked_at"] = now
        record["check_history"] = [
            {
                "timestamp": now,
                "os_connections": len(os_conns),
                "open_ports": [p["port"] for p in open_ports],
                "avg_latency_ms": avg_latency,
            }
        ]
        await col.insert_one(dict(record))

    await record_audit_log(
        current_user["email"],
        current_user["role"],
        "LIVE_IP_TRACKED",
        ip_norm,
        f"Scope={scope}, OS_conns={len(os_conns)}, open_ports={record['open_ports']}",
    )
    await ws_manager.broadcast({"type": "ip_tracked", "record": record})
    return record
