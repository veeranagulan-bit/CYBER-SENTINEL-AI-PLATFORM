import React, { useCallback, useEffect, useState } from "react";
import { ArrowUpDown, Flame, Search, ShieldAlert, X } from "lucide-react";
import { CyberCard } from "../components/CyberCard";
import { DemoBanner } from "../components/DemoBanner";
import { LiquidGlassButton } from "../components/LiquidGlassButton";
import { useAuth } from "../context/AuthContext";
import { useMode } from "../context/ModeContext";
import { DashboardLayout } from "../layouts/DashboardLayout";
import { api } from "../services/api";
import { DEMO_ALERTS } from "../services/demoData";
import { SecurityAlert } from "../types";

export const Alerts: React.FC = () => {
  const { isDemoMode } = useMode();
  const { user } = useAuth();
  const [alerts, setAlerts] = useState<SecurityAlert[]>(isDemoMode ? DEMO_ALERTS : []);
  const [severity, setSeverity] = useState("ALL");
  const [statusFilter, setStatusFilter] = useState("ALL");
  const [search, setSearch] = useState("");
  const [sortBy, setSortBy] = useState<"timestamp" | "risk_score">("timestamp");
  const [sortOrder, setSortOrder] = useState<"desc" | "asc">("desc");
  const [selected, setSelected] = useState<SecurityAlert | null>(null);
  const [actionMsg, setActionMsg] = useState("");

  const loadAlerts = useCallback(async () => {
    if (isDemoMode) {
      const q = search.trim().toLowerCase();
      let list = DEMO_ALERTS.filter((a) => {
        if (severity !== "ALL" && a.severity !== severity) return false;
        if (statusFilter !== "ALL" && a.status !== statusFilter) return false;
        if (
          q &&
          !`${a.alert_id} ${a.src_ip} ${a.dst_ip} ${a.attack_type}`.toLowerCase().includes(q)
        ) {
          return false;
        }
        return true;
      });
      list = [...list].sort((a, b) => {
        const av = a[sortBy];
        const bv = b[sortBy];
        if (av < bv) return sortOrder === "asc" ? -1 : 1;
        if (av > bv) return sortOrder === "asc" ? 1 : -1;
        return 0;
      });
      setAlerts(list);
      return;
    }

    try {
      const res = await api.get<SecurityAlert[]>("/api/alerts", {
        params: { severity, status: statusFilter, search, sort_by: sortBy, sort_order: sortOrder },
      });
      setAlerts(res.data);
    } catch {
      setAlerts([]);
    }
  }, [isDemoMode, severity, statusFilter, search, sortBy, sortOrder]);

  useEffect(() => {
    loadAlerts();
  }, [loadAlerts]);

  const updateAlertStatus = async (alertId: string, nextStatus: SecurityAlert["status"]) => {
    setActionMsg("");
    if (isDemoMode) {
      setAlerts((prev) =>
        prev.map((a) => (a.alert_id === alertId ? { ...a, status: nextStatus } : a))
      );
      if (selected?.alert_id === alertId) setSelected({ ...selected, status: nextStatus });
      setActionMsg(`DEMO MODE: Updated ${alertId} in local preview state.`);
      return;
    }
    try {
      const res = await api.patch(`/api/alerts/${alertId}/status`, { status: nextStatus });
      setSelected(res.data);
      loadAlerts();
      setActionMsg(`Alert ${alertId} updated to ${nextStatus}.`);
    } catch (err: any) {
      setActionMsg(err?.response?.data?.detail || "Action requires Analyst or Admin role.");
    }
  };

  const escalateToIncident = async (alertId: string) => {
    setActionMsg("");
    if (isDemoMode) {
      setActionMsg("DEMO MODE: Switch to Live Mode to create persisted SOC incidents.");
      return;
    }
    try {
      const res = await api.post(`/api/alerts/${alertId}/escalate`);
      setActionMsg(`Escalated ${alertId} to Incident ${res.data.incident_id}.`);
      loadAlerts();
    } catch (err: any) {
      setActionMsg(err?.response?.data?.detail || "Escalation requires Analyst or Admin role.");
    }
  };

  const canModify = isDemoMode || user?.role === "Admin" || user?.role === "Security Analyst";

  return (
    <DashboardLayout
      title="Security Alerts Management"
      subtitle="Prioritize, investigate, and escalate ML-detected security alerts"
    >
      <DemoBanner />

      {/* Filter Bar */}
      <CyberCard className="mb-6">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap gap-2">
            {["ALL", "Critical", "High", "Medium", "Low"].map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => setSeverity(sev)}
                className={`px-3.5 py-1.5 rounded-full text-xs font-medium transition ${
                  severity === sev
                    ? "bg-indigo-500/25 text-white border border-indigo-400/50"
                    : "bg-white/[0.03] text-hero-sub border border-white/10 hover:bg-white/[0.06]"
                }`}
              >
                {sev === "ALL" ? "All Severities" : sev}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-muted-foreground absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search ID, IP, attack..."
                className="rounded-xl bg-white/[0.03] border border-white/10 pl-9 pr-3 py-1.5 text-xs text-foreground focus:outline-none focus:border-indigo-400"
              />
            </div>

            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              className="rounded-xl bg-[#0e0b22] border border-white/10 px-3 py-1.5 text-xs text-foreground"
            >
              <option value="ALL">All Statuses</option>
              <option value="Open">Open</option>
              <option value="Acknowledged">Acknowledged</option>
              <option value="Investigating">Investigating</option>
              <option value="Resolved">Resolved</option>
              <option value="False Positive">False Positive</option>
            </select>

            <button
              type="button"
              onClick={() => {
                if (sortBy === "timestamp") {
                  setSortBy("risk_score");
                } else {
                  setSortBy("timestamp");
                  setSortOrder(sortOrder === "desc" ? "asc" : "desc");
                }
              }}
              className="inline-flex items-center gap-1.5 rounded-xl border border-white/10 px-3 py-1.5 text-xs text-hero-sub hover:text-white"
            >
              <ArrowUpDown className="w-3.5 h-3.5" />
              Sort: {sortBy === "risk_score" ? "Risk" : "Time"} ({sortOrder})
            </button>
          </div>
        </div>
        {actionMsg && <p className="mt-3 text-xs text-indigo-300">{actionMsg}</p>}
      </CyberCard>

      {/* Alerts Table */}
      <CyberCard className="overflow-x-auto">
        {alerts.length === 0 ? (
          <div className="py-12 text-center text-sm text-muted-foreground">
            No alerts match the selected filters.
          </div>
        ) : (
          <table className="w-full text-left text-xs">
            <thead className="border-b border-white/10 text-muted-foreground uppercase text-[11px]">
              <tr>
                <th className="py-3 pr-4">Alert ID</th>
                <th className="py-3 pr-4">Severity</th>
                <th className="py-3 pr-4">Attack Type</th>
                <th className="py-3 pr-4">Source IP</th>
                <th className="py-3 pr-4">Destination IP</th>
                <th className="py-3 pr-4">Risk Score</th>
                <th className="py-3 pr-4">Timestamp</th>
                <th className="py-3 pr-4">Status</th>
                <th className="py-3">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {alerts.map((a) => (
                <tr key={a.alert_id} className="hover:bg-white/[0.02]">
                  <td className="py-3 pr-4 font-mono text-indigo-300">{a.alert_id}</td>
                  <td className="py-3 pr-4">
                    <span
                      className={`px-2 py-0.5 rounded-full text-[10px] font-semibold ${
                        a.severity === "Critical"
                          ? "bg-red-500/20 text-red-300"
                          : a.severity === "High"
                          ? "bg-amber-500/20 text-amber-300"
                          : "bg-indigo-500/20 text-indigo-300"
                      }`}
                    >
                      {a.severity}
                    </span>
                  </td>
                  <td className="py-3 pr-4 font-medium text-foreground">{a.attack_type}</td>
                  <td className="py-3 pr-4 font-mono">{a.src_ip}</td>
                  <td className="py-3 pr-4 font-mono">{a.dst_ip}</td>
                  <td className="py-3 pr-4 font-semibold">{a.risk_score}</td>
                  <td className="py-3 pr-4 font-mono text-muted-foreground whitespace-nowrap">
                    {a.timestamp?.replace("T", " ").slice(0, 19)}
                  </td>
                  <td className="py-3 pr-4">{a.status}</td>
                  <td className="py-3">
                    <button
                      type="button"
                      onClick={() => setSelected(a)}
                      className="px-3 py-1 rounded-full bg-indigo-500/15 hover:bg-indigo-500/30 text-indigo-200 transition"
                    >
                      Investigate
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </CyberCard>

      {/* Alert Detail Modal */}
      {selected && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="liquid-glass bg-[#0a0818]/95 rounded-2xl max-w-2xl w-full p-6 border border-white/15 shadow-2xl space-y-4">
            <div className="flex items-start justify-between gap-4">
              <div>
                <div className="flex items-center gap-2 text-xs text-indigo-300 font-mono">
                  <ShieldAlert className="w-4 h-4 text-red-400" />
                  {selected.alert_id}
                </div>
                <h3 className="font-heading text-xl font-medium text-foreground mt-1">
                  {selected.attack_type} — {selected.src_ip} → {selected.dst_ip}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setSelected(null)}
                className="p-1.5 rounded-lg hover:bg-white/10 text-muted-foreground"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
              <div className="rounded-xl bg-white/[0.03] p-3">
                <span className="text-muted-foreground">Risk Score</span>
                <p className="text-base font-semibold mt-0.5">{selected.risk_score}/100</p>
              </div>
              <div className="rounded-xl bg-white/[0.03] p-3">
                <span className="text-muted-foreground">Severity</span>
                <p className="text-base font-semibold mt-0.5">{selected.severity}</p>
              </div>
              <div className="rounded-xl bg-white/[0.03] p-3">
                <span className="text-muted-foreground">Confidence</span>
                <p className="text-base font-semibold mt-0.5">
                  {(selected.confidence * 100).toFixed(1)}%
                </p>
              </div>
              <div className="rounded-xl bg-white/[0.03] p-3">
                <span className="text-muted-foreground">Status</span>
                <p className="text-base font-semibold mt-0.5">{selected.status}</p>
              </div>
            </div>

            {selected.explanations && selected.explanations.length > 0 && (
              <div>
                <p className="text-xs font-medium text-hero-sub mb-2">
                  Top Contributing Telemetry Features
                </p>
                <div className="space-y-1.5 text-xs">
                  {selected.explanations.slice(0, 4).map((e) => (
                    <div
                      key={e.feature}
                      className="flex items-center justify-between rounded-lg bg-white/[0.025] px-3 py-2"
                    >
                      <span className="font-mono text-indigo-300">{e.feature}</span>
                      <span className="text-muted-foreground">
                        observed={e.value} (z={e.z_score})
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {canModify && (
              <div className="pt-3 border-t border-white/10 flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-wrap gap-2">
                  {(["Acknowledged", "Investigating", "Resolved", "False Positive"] as const).map(
                    (st) => (
                      <button
                        key={st}
                        type="button"
                        onClick={() => updateAlertStatus(selected.alert_id, st)}
                        className="px-3 py-1.5 rounded-full text-xs border border-white/15 bg-white/[0.03] hover:bg-white/10"
                      >
                        Mark {st}
                      </button>
                    )
                  )}
                </div>
                <LiquidGlassButton
                  size="sm"
                  variant="primary"
                  onClick={() => escalateToIncident(selected.alert_id)}
                >
                  <Flame className="w-3.5 h-3.5" />
                  Escalate to Incident
                </LiquidGlassButton>
              </div>
            )}
          </div>
        </div>
      )}
    </DashboardLayout>
  );
};
