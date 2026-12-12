import React, { useCallback, useEffect, useState } from "react";
import { Download } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { CyberCard } from "../components/CyberCard";
import { DemoBanner } from "../components/DemoBanner";
import { useMode } from "../context/ModeContext";
import { DashboardLayout } from "../layouts/DashboardLayout";
import { api } from "../services/api";

const DEMO_ANALYTICS = {
  trends: [
    { date: "2026-12-07", events: 8400, threats: 42, avg_latency_ms: 3.8 },
    { date: "2026-12-08", events: 9120, threats: 51, avg_latency_ms: 3.9 },
    { date: "2026-12-09", events: 7850, threats: 33, avg_latency_ms: 3.5 },
    { date: "2026-12-10", events: 11200, threats: 78, avg_latency_ms: 4.2 },
    { date: "2026-12-11", events: 11720, threats: 110, avg_latency_ms: 4.1 },
  ],
  category_distribution: [
    { category: "DDoS", count: 94 },
    { category: "Port Scan", count: 86 },
    { category: "Brute Force", count: 62 },
    { category: "Data Exfiltration", count: 39 },
    { category: "Malware C2", count: 33 },
  ],
  false_positive_analysis: {
    total_alerts: 191,
    false_positives: 6,
    false_positive_rate_pct: 3.14,
    confirmed_or_open: 185,
  },
  model_performance: {
    ensemble_accuracy: 0.986,
    ensemble_precision: 0.984,
    ensemble_recall: 0.985,
    ensemble_f1: 0.984,
  },
  detection_latency: { avg_ms: 3.9, sample_size: 48290 },
};

export const Analytics: React.FC = () => {
  const { isDemoMode } = useMode();
  const [data, setData] = useState<any>(isDemoMode ? DEMO_ANALYTICS : null);
  const [startDate, setStartDate] = useState("");
  const [endDate, setEndDate] = useState("");

  const loadAnalytics = useCallback(async () => {
    if (isDemoMode) {
      setData(DEMO_ANALYTICS);
      return;
    }
    try {
      const res = await api.get("/api/analytics/overview", {
        params: { start_date: startDate, end_date: endDate },
      });
      setData(res.data);
    } catch {
      setData(null);
    }
  }, [isDemoMode, startDate, endDate]);

  useEffect(() => {
    loadAnalytics();
  }, [loadAnalytics]);

  const exportJson = () => {
    if (!data) return;
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "cyber-sentinel-analytics.json";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <DashboardLayout
      title="Security Analytics"
      subtitle="Attack trends, model validation metrics, false-positive analysis, and inference latency"
    >
      <DemoBanner />

      <CyberCard className="mb-6 flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-3 text-xs">
          <label className="flex items-center gap-2 text-muted-foreground">
            From:
            <input
              type="date"
              value={startDate}
              onChange={(e) => setStartDate(e.target.value)}
              className="rounded-xl bg-white/[0.03] border border-white/10 px-3 py-1.5 text-foreground"
            />
          </label>
          <label className="flex items-center gap-2 text-muted-foreground">
            To:
            <input
              type="date"
              value={endDate}
              onChange={(e) => setEndDate(e.target.value)}
              className="rounded-xl bg-white/[0.03] border border-white/10 px-3 py-1.5 text-foreground"
            />
          </label>
        </div>
        <button
          type="button"
          onClick={exportJson}
          className="inline-flex items-center gap-2 rounded-full px-4 py-2 text-xs font-medium liquid-glass hover:bg-white/10"
        >
          <Download className="w-3.5 h-3.5" />
          Export Analytics JSON
        </button>
      </CyberCard>

      {!data ? (
        <CyberCard className="py-12 text-center text-sm text-muted-foreground">
          Analytics unavailable while backend is disconnected.
        </CyberCard>
      ) : (
        <>
          {/* KPI Row */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
            <CyberCard>
              <span className="text-xs text-muted-foreground">Ensemble Accuracy</span>
              <p className="text-2xl font-heading font-semibold mt-2">
                {((data.model_performance?.ensemble_accuracy || 0) * 100).toFixed(2)}%
              </p>
            </CyberCard>
            <CyberCard>
              <span className="text-xs text-muted-foreground">Weighted F1 Score</span>
              <p className="text-2xl font-heading font-semibold mt-2">
                {((data.model_performance?.ensemble_f1 || 0) * 100).toFixed(2)}%
              </p>
            </CyberCard>
            <CyberCard>
              <span className="text-xs text-muted-foreground">False Positive Rate</span>
              <p className="text-2xl font-heading font-semibold mt-2">
                {data.false_positive_analysis?.false_positive_rate_pct ?? 0}%
              </p>
            </CyberCard>
            <CyberCard>
              <span className="text-xs text-muted-foreground">Avg Detection Latency</span>
              <p className="text-2xl font-heading font-semibold mt-2">
                {data.detection_latency?.avg_ms ?? 0} ms
              </p>
            </CyberCard>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <CyberCard>
              <h2 className="font-heading text-base font-medium mb-4">
                Traffic & Attack Trends
              </h2>
              {data.trends?.length === 0 ? (
                <p className="text-xs text-muted-foreground py-12 text-center">
                  No dated telemetry records in selected range.
                </p>
              ) : (
                <div style={{ width: "100%", height: 260 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <LineChart data={data.trends}>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.06)" />
                      <XAxis dataKey="date" stroke="#9ca3af" fontSize={11} />
                      <YAxis stroke="#9ca3af" fontSize={11} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "rgba(13, 10, 28, 0.94)",
                          borderColor: "rgba(99, 102, 241, 0.35)",
                          borderRadius: "12px",
                          color: "#f3f2ee",
                        }}
                      />
                      <Line type="monotone" dataKey="events" stroke="#6366F1" strokeWidth={2} />
                      <Line type="monotone" dataKey="threats" stroke="#EF4444" strokeWidth={2} />
                    </LineChart>
                  </ResponsiveContainer>
                </div>
              )}
            </CyberCard>

            <CyberCard>
              <h2 className="font-heading text-base font-medium mb-4">
                Threat Category Frequency
              </h2>
              {data.category_distribution?.length === 0 ? (
                <p className="text-xs text-muted-foreground py-12 text-center">
                  No alerts categorized yet.
                </p>
              ) : (
                <div style={{ width: "100%", height: 260 }}>
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={data.category_distribution}>
                      <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.06)" />
                      <XAxis dataKey="category" stroke="#9ca3af" fontSize={11} />
                      <YAxis stroke="#9ca3af" fontSize={11} allowDecimals={false} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: "rgba(13, 10, 28, 0.94)",
                          borderColor: "rgba(99, 102, 241, 0.35)",
                          borderRadius: "12px",
                          color: "#f3f2ee",
                        }}
                      />
                      <Bar dataKey="count" fill="#A855F7" radius={[8, 8, 0, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </CyberCard>
          </div>
        </>
      )}
    </DashboardLayout>
  );
};
