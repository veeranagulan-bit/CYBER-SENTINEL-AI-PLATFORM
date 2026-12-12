from collections import Counter
from typing import Any, Dict, List
from fastapi import APIRouter, Depends, Query

from app.auth import get_current_user
from app.database import db_manager
from app.ml.detector import detector_engine

router = APIRouter(prefix="/api/analytics", tags=["Security Analytics"])


@router.get("/overview")
async def get_analytics_overview(
    start_date: str = Query(""),
    end_date: str = Query(""),
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    events = await db_manager.collection("network_events").find({}).sort("timestamp", 1).to_list(2000)
    alerts = await db_manager.collection("alerts").find({}).sort("timestamp", 1).to_list(1000)

    def in_range(ts: str) -> bool:
        if start_date and ts[:10] < start_date:
            return False
        if end_date and ts[:10] > end_date:
            return False
        return True

    filtered_events = [e for e in events if in_range(str(e.get("timestamp", "")))]
    filtered_alerts = [a for a in alerts if in_range(str(a.get("timestamp", "")))]

    by_day: Dict[str, Dict[str, Any]] = {}
    for ev in filtered_events:
        day = str(ev.get("timestamp", ""))[:10] or "Unknown"
        row = by_day.setdefault(day, {"date": day, "events": 0, "threats": 0, "avg_latency_ms": 0.0, "_lat_sum": 0.0})
        row["events"] += 1
        if ev.get("threat_category", "Normal") != "Normal":
            row["threats"] += 1
        row["_lat_sum"] += float(ev.get("latency_ms", 0.0))
        row["avg_latency_ms"] = round(row["_lat_sum"] / row["events"], 2)

    trend_series: List[Dict[str, Any]] = []
    for row in by_day.values():
        row.pop("_lat_sum", None)
        trend_series.append(row)

    cat_dist = Counter(a.get("attack_type", "Unknown") for a in filtered_alerts)
    sev_dist = Counter(a.get("severity", "Low") for a in filtered_alerts)
    fp_count = sum(1 for a in filtered_alerts if a.get("status") == "False Positive")
    total_alerts = len(filtered_alerts)
    fp_rate = round((fp_count / total_alerts) * 100.0, 2) if total_alerts > 0 else 0.0

    latencies = [float(e.get("latency_ms", 0.0)) for e in filtered_events if e.get("latency_ms") is not None]
    avg_latency = round(sum(latencies) / len(latencies), 2) if latencies else 0.0

    return {
        "trends": trend_series,
        "category_distribution": [{"category": k, "count": v} for k, v in cat_dist.items()],
        "severity_distribution": [{"severity": s, "count": sev_dist.get(s, 0)} for s in ["Critical", "High", "Medium", "Low"]],
        "false_positive_analysis": {
            "total_alerts": total_alerts,
            "false_positives": fp_count,
            "false_positive_rate_pct": fp_rate,
            "confirmed_or_open": total_alerts - fp_count,
        },
        "model_performance": detector_engine.metadata.get("metrics", {}),
        "detection_latency": {
            "avg_ms": avg_latency,
            "sample_size": len(latencies),
        },
    }
