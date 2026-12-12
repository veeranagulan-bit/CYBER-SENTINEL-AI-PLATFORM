import React, { useEffect, useState } from "react";
import { FileDown, FileSpreadsheet, FileText } from "lucide-react";
import { CyberCard } from "../components/CyberCard";
import { DemoBanner } from "../components/DemoBanner";
import { LiquidGlassButton } from "../components/LiquidGlassButton";
import { useMode } from "../context/ModeContext";
import { DashboardLayout } from "../layouts/DashboardLayout";
import { api } from "../services/api";
import { DEMO_ALERTS, DEMO_EVENTS, DEMO_INCIDENTS } from "../services/demoData";

export const Reports: React.FC = () => {
  const { isDemoMode } = useMode();
  const [reportType, setReportType] = useState("security_summary");
  const [summary, setSummary] = useState<any>(null);
  const [msg, setMsg] = useState("");

  useEffect(() => {
    if (isDemoMode) {
      setSummary({
        report_type: reportType,
        totals: {
          network_events: DEMO_EVENTS.length,
          alerts: DEMO_ALERTS.length,
          incidents: DEMO_INCIDENTS.length,
          critical_alerts: DEMO_ALERTS.filter((a) => a.severity === "Critical").length,
          resolved_incidents: DEMO_INCIDENTS.filter((i) => i.status === "RESOLVED").length,
        },
        model_metrics: { ensemble_accuracy: 0.986, ensemble_f1: 0.984 },
      });
      return;
    }

    api
      .get("/api/reports/summary", { params: { report_type: reportType } })
      .then((res) => setSummary(res.data))
      .catch(() => setSummary(null));
  }, [isDemoMode, reportType]);

  const downloadExport = async (format: "csv" | "pdf") => {
    setMsg("");
    if (isDemoMode) {
      if (format === "csv") {
        const rows = [
          ["Alert ID", "Attack Type", "Severity", "Src IP", "Dst IP", "Risk Score"],
          ...DEMO_ALERTS.map((a) => [a.alert_id, a.attack_type, a.severity, a.src_ip, a.dst_ip, String(a.risk_score)]),
        ];
        const csv = rows.map((r) => r.join(",")).join("\n");
        const blob = new Blob([csv], { type: "text/csv" });
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = `demo-${reportType}.csv`;
        link.click();
        URL.revokeObjectURL(url);
      } else {
        setMsg("PDF generation runs on the live FastAPI ReportLab service. Switch to Live Mode to export PDF.");
      }
      return;
    }

    try {
      const res = await api.get(`/api/reports/export/${format}`, {
        params: { report_type: reportType },
        responseType: "blob",
      });
      const url = URL.createObjectURL(res.data);
      const link = document.createElement("a");
      link.href = url;
      link.download = `cyber-sentinel-${reportType}.${format}`;
      link.click();
      URL.revokeObjectURL(url);
    } catch {
      setMsg(`Failed to download ${format.toUpperCase()} report.`);
    }
  };

  return (
    <DashboardLayout
      title="Reports & Executive Exports"
      subtitle="Generate Security Summary, Incident, Threat, Traffic, and Model Evaluation reports"
    >
      <DemoBanner />

      <CyberCard className="mb-6 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap gap-2">
          {[
            ["security_summary", "Security Summary"],
            ["incidents", "Incident Report"],
            ["alerts", "Threat Report"],
            ["traffic", "Network Traffic"],
            ["model_evaluation", "Model Evaluation"],
          ].map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setReportType(key)}
              className={`px-3.5 py-1.5 rounded-full text-xs font-medium border transition ${
                reportType === key
                  ? "bg-indigo-500/25 border-indigo-400/60 text-white"
                  : "bg-white/[0.03] border-white/10 text-hero-sub"
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="flex gap-2.5">
          <LiquidGlassButton size="sm" variant="secondary" onClick={() => downloadExport("csv")}>
            <FileSpreadsheet className="w-4 h-4 text-emerald-400" />
            Export CSV
          </LiquidGlassButton>
          <LiquidGlassButton size="sm" variant="primary" onClick={() => downloadExport("pdf")}>
            <FileDown className="w-4 h-4" />
            Export PDF
          </LiquidGlassButton>
        </div>
      </CyberCard>
      {msg && <p className="mb-4 text-xs text-amber-300">{msg}</p>}

      {summary ? (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <CyberCard>
            <div className="flex items-center gap-2 text-xs text-muted-foreground">
              <FileText className="w-4 h-4 text-indigo-300" />
              Telemetry Volume
            </div>
            <p className="text-2xl font-heading font-semibold mt-2">
              {summary.totals?.network_events ?? 0} Events
            </p>
          </CyberCard>
          <CyberCard>
            <span className="text-xs text-muted-foreground">Alerts & Critical Count</span>
            <p className="text-2xl font-heading font-semibold mt-2">
              {summary.totals?.alerts ?? 0} Alerts ({summary.totals?.critical_alerts ?? 0} Critical)
            </p>
          </CyberCard>
          <CyberCard>
            <span className="text-xs text-muted-foreground">Incidents & Model Accuracy</span>
            <p className="text-2xl font-heading font-semibold mt-2">
              {summary.totals?.incidents ?? 0} Incidents •{" "}
              {summary.model_metrics?.ensemble_accuracy
                ? `${(summary.model_metrics.ensemble_accuracy * 100).toFixed(1)}%`
                : "N/A"}
            </p>
          </CyberCard>
        </div>
      ) : (
        <CyberCard className="py-10 text-center text-sm text-muted-foreground">
          Report preview unavailable while backend is disconnected.
        </CyberCard>
      )}
    </DashboardLayout>
  );
};
