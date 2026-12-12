import React, { useCallback, useEffect, useState } from "react";
import { motion } from "framer-motion";
import {
  Activity,
  Cpu,
  Flame,
  HeartPulse,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Link } from "react-router-dom";
import { AnimatedCounter } from "../components/AnimatedCounter";
import { CyberCard } from "../components/CyberCard";
import { DemoBanner } from "../components/DemoBanner";
import { TrafficChart } from "../components/TrafficChart";
import { useMode } from "../context/ModeContext";
import { useWebSocket } from "../hooks/useWebSocket";
import { DashboardLayout } from "../layouts/DashboardLayout";
import { api } from "../services/api";
import { DEMO_DASHBOARD_SUMMARY } from "../services/demoData";
import { DashboardSummary } from "../types";

const PIE_COLORS = ["#6366F1", "#A855F7", "#FCD34D", "#EF4444", "#22C55E"];

const EMPTY_SUMMARY: DashboardSummary = {
  metrics: {
    total_network_events: 0,
    threats_detected: 0,
    critical_alerts: 0,
    active_incidents: 0,
    network_health: 100,
    ai_model_status: "STANDBY",
    ai_model_name: "Unavailable",
    ai_model_version: "-",
  },
  traffic_series: [],
  threat_categories: [],
  severity_breakdown: [
    { severity: "Critical", count: 0 },
    { severity: "High", count: 0 },
    { severity: "Medium", count: 0 },
    { severity: "Low", count: 0 },
  ],
  recent_alerts: [],
  system_health: {
    database_mode: "disconnected",
    mongodb_connected: false,
    ml_engine_loaded: false,
    websocket_clients: 0,
    model_accuracy: 0,
  },
};

export const Dashboard: React.FC = () => {
  const { isDemoMode } = useMode();
  const { connected, lastMessage } = useWebSocket(!isDemoMode);
  const [summary, setSummary] = useState<DashboardSummary>(
    isDemoMode ? DEMO_DASHBOARD_SUMMARY : EMPTY_SUMMARY
  );
  const [loading, setLoading] = useState(false);

  const loadSummary = useCallback(async () => {
    if (isDemoMode) {
      setSummary(DEMO_DASHBOARD_SUMMARY);
      return;
    }
    setLoading(true);
    try {
      const res = await api.get<DashboardSummary>("/api/dashboard/summary");
      setSummary(res.data);
    } catch {
      setSummary(EMPTY_SUMMARY);
    } finally {
      setLoading(false);
    }
  }, [isDemoMode]);

  useEffect(() => {
    loadSummary();
  }, [loadSummary]);

  useEffect(() => {
    if (!isDemoMode && lastMessage?.type === "network_event") {
      loadSummary();
    }
  }, [lastMessage, isDemoMode, loadSummary]);

  const m = summary.metrics;

  const metricCards = [
    {
      label: "Total Network Events",
      value: m.total_network_events,
      icon: Activity,
      tone: "text-indigo-300",
      critical: false,
    },
    {
      label: "Threats Detected",
      value: m.threats_detected,
      icon: ShieldAlert,
      tone: "text-amber-300",
      critical: false,
    },
    {
      label: "Critical Alerts",
      value: m.critical_alerts,
      icon: ShieldAlert,
      tone: "text-red-400",
      critical: m.critical_alerts > 0,
    },
    {
      label: "Active Incidents",
      value: m.active_incidents,
      icon: Flame,
      tone: "text-purple-300",
      critical: false,
    },
    {
      label: "Network Health",
      value: m.network_health,
      decimals: 1,
      suffix: "%",
      icon: HeartPulse,
      tone: "text-emerald-400",
      critical: false,
    },
  ];

  return (
    <DashboardLayout
      title="Security Operations Dashboard"
      subtitle="AI-Powered Real-Time Threat Telemetry, Alerts, and Infrastructure Health"
    >
      <DemoBanner wsConnected={connected} />

      {/* Top 6 Metric Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-6 gap-4 mb-6">
        {metricCards.map((card, i) => {
          const Icon = card.icon;
          return (
            <motion.div
              key={card.label}
              initial={{ opacity: 0, y: 12 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.3, delay: i * 0.04 }}
            >
              <CyberCard critical={card.critical} className="h-full">
                <div className="flex items-center justify-between">
                  <span className="text-xs text-muted-foreground">{card.label}</span>
                  <span className="liquid-glass w-8 h-8 rounded-lg inline-flex items-center justify-center">
                    <Icon className={`w-4 h-4 ${card.tone}`} />
                  </span>
                </div>
                <div className="mt-3 text-2xl font-heading font-semibold text-foreground">
                  <AnimatedCounter
                    value={card.value}
                    decimals={card.decimals ?? 0}
                    suffix={card.suffix ?? ""}
                  />
                </div>
              </CyberCard>
            </motion.div>
          );
        })}

        {/* Card 6: AI Model Status */}
        <motion.div
          initial={{ opacity: 0, y: 12 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.3, delay: 0.22 }}
        >
          <CyberCard className="h-full">
            <div className="flex items-center justify-between">
              <span className="text-xs text-muted-foreground">AI Model Status</span>
              <span className="liquid-glass w-8 h-8 rounded-lg inline-flex items-center justify-center">
                <Cpu className="w-4 h-4 text-emerald-400" />
              </span>
            </div>
            <div className="mt-3 flex items-center gap-2">
              <span
                className={`w-2.5 h-2.5 rounded-full ${
                  m.ai_model_status === "ACTIVE" ? "bg-emerald-400 animate-pulse" : "bg-amber-400"
                }`}
              />
              <span className="text-lg font-heading font-semibold text-foreground">
                {m.ai_model_status}
              </span>
            </div>
            <p className="text-[11px] text-muted-foreground mt-1 truncate">
              {m.ai_model_name} v{m.ai_model_version}
            </p>
          </CyberCard>
        </motion.div>
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 mb-6">
        <CyberCard className="xl:col-span-8">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="font-heading text-base font-medium text-foreground">
                Live Network Traffic & Threat Detection Timeline
              </h2>
              <p className="text-xs text-muted-foreground">
                {loading
                  ? "Refreshing backend telemetry..."
                  : "Packet volume versus detected threat events over time"}
              </p>
            </div>
            {isDemoMode && (
              <span className="text-[10px] px-2.5 py-1 rounded-full bg-amber-500/15 text-amber-300 border border-amber-500/30">
                DEMO SAMPLE
              </span>
            )}
          </div>
          <TrafficChart data={summary.traffic_series} height={270} />
        </CyberCard>

        <CyberCard className="xl:col-span-4">
          <h2 className="font-heading text-base font-medium text-foreground mb-1">
            Threat Category Distribution
          </h2>
          <p className="text-xs text-muted-foreground mb-4">
            Classified attacks by ML category
          </p>
          {summary.threat_categories.length === 0 ? (
            <div className="h-[250px] flex items-center justify-center text-xs text-muted-foreground border border-dashed border-white/10 rounded-xl">
              No categorized threats recorded yet.
            </div>
          ) : (
            <div style={{ width: "100%", height: 250 }}>
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={summary.threat_categories}
                    dataKey="value"
                    nameKey="name"
                    innerRadius={52}
                    outerRadius={82}
                    paddingAngle={4}
                  >
                    {summary.threat_categories.map((_, idx) => (
                      <Cell key={idx} fill={PIE_COLORS[idx % PIE_COLORS.length]} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: "rgba(13, 10, 28, 0.94)",
                      borderColor: "rgba(99, 102, 241, 0.35)",
                      borderRadius: "12px",
                      color: "#f3f2ee",
                      fontSize: "12px",
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>
          )}
        </CyberCard>
      </div>

      {/* Bottom Row: Severity Breakdown, Recent Alerts, System Health */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <CyberCard className="lg:col-span-4">
          <h2 className="font-heading text-base font-medium text-foreground mb-1">
            Severity Breakdown
          </h2>
          <p className="text-xs text-muted-foreground mb-4">Active alert distribution</p>
          <div style={{ width: "100%", height: 210 }}>
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={summary.severity_breakdown}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.06)" />
                <XAxis dataKey="severity" stroke="#9ca3af" fontSize={11} tickLine={false} />
                <YAxis stroke="#9ca3af" fontSize={11} tickLine={false} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: "rgba(13, 10, 28, 0.94)",
                    borderColor: "rgba(99, 102, 241, 0.35)",
                    borderRadius: "12px",
                    color: "#f3f2ee",
                    fontSize: "12px",
                  }}
                />
                <Bar dataKey="count" fill="#6366F1" radius={[8, 8, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </CyberCard>

        <CyberCard className="lg:col-span-5">
          <div className="flex items-center justify-between mb-4">
            <h2 className="font-heading text-base font-medium text-foreground">
              Recent Security Alerts
            </h2>
            <Link to="/alerts" className="text-xs text-indigo-300 hover:text-indigo-200">
              View All →
            </Link>
          </div>
          {summary.recent_alerts.length === 0 ? (
            <div className="py-12 text-center text-xs text-muted-foreground border border-dashed border-white/10 rounded-xl">
              No recent alerts. Ingest telemetry or upload a JSON/PCAP sample in AI Threat Detection.
            </div>
          ) : (
            <div className="space-y-2.5 max-h-[220px] overflow-y-auto pr-1">
              {summary.recent_alerts.slice(0, 6).map((a) => (
                <div
                  key={a.alert_id}
                  className="rounded-xl bg-white/[0.025] border border-white/[0.06] px-3.5 py-2.5 flex items-center justify-between gap-3 text-xs"
                >
                  <div className="min-w-0">
                    <p className="font-medium text-foreground truncate">
                      {a.attack_type}{" "}
                      <span className="text-muted-foreground font-mono">({a.src_ip})</span>
                    </p>
                    <p className="text-[11px] text-muted-foreground">
                      {a.alert_id} • Risk {a.risk_score}
                    </p>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded-full text-[10px] font-semibold shrink-0 ${
                      a.severity === "Critical"
                        ? "bg-red-500/20 text-red-300"
                        : a.severity === "High"
                        ? "bg-amber-500/20 text-amber-300"
                        : "bg-indigo-500/20 text-indigo-300"
                    }`}
                  >
                    {a.severity}
                  </span>
                </div>
              ))}
            </div>
          )}
        </CyberCard>

        <CyberCard className="lg:col-span-3">
          <div className="flex items-center gap-2 mb-4">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            <h2 className="font-heading text-base font-medium text-foreground">System Health</h2>
          </div>
          <div className="space-y-3 text-xs">
            <div className="flex items-center justify-between py-1.5 border-b border-white/[0.06]">
              <span className="text-muted-foreground">Storage Engine</span>
              <span className="text-foreground font-medium">
                {summary.system_health.mongodb_connected
                  ? "MongoDB"
                  : summary.system_health.database_mode}
              </span>
            </div>
            <div className="flex items-center justify-between py-1.5 border-b border-white/[0.06]">
              <span className="text-muted-foreground">ML Pipeline</span>
              <span className="text-emerald-400 font-medium">
                {summary.system_health.ml_engine_loaded ? "Loaded" : "Standby"}
              </span>
            </div>
            <div className="flex items-center justify-between py-1.5 border-b border-white/[0.06]">
              <span className="text-muted-foreground">Ensemble Accuracy</span>
              <span className="text-foreground font-medium">
                {summary.system_health.model_accuracy
                  ? `${(summary.system_health.model_accuracy * 100).toFixed(1)}%`
                  : "N/A"}
              </span>
            </div>
            <div className="flex items-center justify-between py-1.5">
              <span className="text-muted-foreground">Active WS Clients</span>
              <span className="text-foreground font-medium">
                {summary.system_health.websocket_clients}
              </span>
            </div>
          </div>
        </CyberCard>
      </div>
    </DashboardLayout>
  );
};
