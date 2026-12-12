import csv
import io
from typing import Any, Dict, List
from fastapi import APIRouter, Depends, Query
from fastapi.responses import StreamingResponse
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas

from app.auth import get_current_user
from app.database import db_manager, utc_now_iso
from app.ml.detector import detector_engine

router = APIRouter(prefix="/api/reports", tags=["SOC Reports & Exports"])


async def _collect_report_data(report_type: str) -> Dict[str, Any]:
    events = await db_manager.collection("network_events").find({}).sort("timestamp", -1).to_list(1000)
    alerts = await db_manager.collection("alerts").find({}).sort("timestamp", -1).to_list(1000)
    incidents = await db_manager.collection("incidents").find({}).sort("created_at", -1).to_list(500)
    return {
        "generated_at": utc_now_iso(),
        "report_type": report_type,
        "totals": {
            "network_events": len(events),
            "alerts": len(alerts),
            "incidents": len(incidents),
            "critical_alerts": sum(1 for a in alerts if a.get("severity") == "Critical"),
            "resolved_incidents": sum(1 for i in incidents if i.get("status") == "RESOLVED"),
        },
        "model_metrics": detector_engine.metadata.get("metrics", {}),
        "alerts": [{k: v for k, v in a.items() if k != "_id"} for a in alerts[:100]],
        "incidents": [{k: v for k, v in i.items() if k != "_id"} for i in incidents[:100]],
        "events": [{k: v for k, v in e.items() if k != "_id"} for e in events[:100]],
    }


@router.get("/summary")
async def get_report_summary(
    report_type: str = Query("security_summary"),
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return await _collect_report_data(report_type)


@router.get("/export/csv")
async def export_report_csv(
    report_type: str = Query("alerts"),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    data = await _collect_report_data(report_type)
    buf = io.StringIO()
    writer = csv.writer(buf)

    if report_type == "incidents":
        writer.writerow(["Incident ID", "Title", "Severity", "Status", "Analyst", "Src IP", "Dst IP", "Created At"])
        for i in data["incidents"]:
            writer.writerow([i.get("incident_id"), i.get("title"), i.get("severity"), i.get("status"), i.get("assigned_analyst"), i.get("src_ip"), i.get("dst_ip"), i.get("created_at")])
    elif report_type == "traffic":
        writer.writerow(["Event ID", "Timestamp", "Src IP", "Dst IP", "Protocol", "Dst Port", "Packets", "Threat Category", "Risk Score"])
        for e in data["events"]:
            writer.writerow([e.get("event_id"), e.get("timestamp"), e.get("src_ip"), e.get("dst_ip"), e.get("protocol"), e.get("dst_port"), e.get("packet_count"), e.get("threat_category"), e.get("risk_score")])
    else:
        writer.writerow(["Alert ID", "Timestamp", "Src IP", "Dst IP", "Attack Type", "Severity", "Risk Score", "Status"])
        for a in data["alerts"]:
            writer.writerow([a.get("alert_id"), a.get("timestamp"), a.get("src_ip"), a.get("dst_ip"), a.get("attack_type"), a.get("severity"), a.get("risk_score"), a.get("status")])

    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="cyber-sentinel-{report_type}.csv"'},
    )


@router.get("/export/pdf")
async def export_report_pdf(
    report_type: str = Query("security_summary"),
    current_user: Dict[str, Any] = Depends(get_current_user),
):
    data = await _collect_report_data(report_type)
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=letter)
    width, height = letter

    y = height - 50
    c.setFont("Helvetica-Bold", 16)
    c.drawString(48, y, "CYBER SENTINEL AI - Security Operations Report")
    y -= 20
    c.setFont("Helvetica", 10)
    c.drawString(48, y, f"Report Type: {report_type} | Generated: {data['generated_at']} | Requested by: {current_user['email']}")
    y -= 24

    c.setFont("Helvetica-Bold", 12)
    c.drawString(48, y, "Executive Summary")
    y -= 16
    c.setFont("Helvetica", 10)
    totals = data["totals"]
    c.drawString(56, y, f"Total Network Events: {totals['network_events']}   |   Total Alerts: {totals['alerts']}   |   Critical Alerts: {totals['critical_alerts']}")
    y -= 15
    c.drawString(56, y, f"Total Incidents: {totals['incidents']}   |   Resolved Incidents: {totals['resolved_incidents']}")
    y -= 24

    metrics = data.get("model_metrics", {})
    c.setFont("Helvetica-Bold", 12)
    c.drawString(48, y, "AI Detection Engine Performance")
    y -= 16
    c.setFont("Helvetica", 10)
    c.drawString(56, y, f"Ensemble Accuracy: {metrics.get('ensemble_accuracy', 'N/A')}  |  Precision: {metrics.get('ensemble_precision', 'N/A')}  |  F1: {metrics.get('ensemble_f1', 'N/A')}")
    y -= 24

    c.setFont("Helvetica-Bold", 12)
    c.drawString(48, y, "Recent Security Alerts")
    y -= 16
    c.setFont("Helvetica", 9)
    if not data["alerts"]:
        c.drawString(56, y, "No alerts recorded in live database.")
    else:
        for alert in data["alerts"][:22]:
            if y < 60:
                c.showPage()
                y = height - 50
                c.setFont("Helvetica", 9)
            line = f"{alert.get('alert_id')} | {alert.get('severity')} | {alert.get('attack_type')} | {alert.get('src_ip')} -> {alert.get('dst_ip')} | Risk: {alert.get('risk_score')} | {alert.get('status')}"
            c.drawString(56, y, line[:105])
            y -= 14

    c.save()
    buf.seek(0)
    return StreamingResponse(
        buf,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="cyber-sentinel-{report_type}.pdf"'},
    )
