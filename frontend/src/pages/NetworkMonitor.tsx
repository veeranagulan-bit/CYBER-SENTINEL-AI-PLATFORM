import React, { useCallback, useEffect, useMemo, useState } from "react";
import { ArrowDownLeft, ArrowUpRight, RefreshCw, Search, Send } from "lucide-react";
import { CyberCard } from "../components/CyberCard";
import { DemoBanner } from "../components/DemoBanner";
import { LiquidGlassButton } from "../components/LiquidGlassButton";
import { TrafficChart } from "../components/TrafficChart";
import { useAuth } from "../context/AuthContext";
import { useMode } from "../context/ModeContext";
import { useWebSocket } from "../hooks/useWebSocket";
import { DashboardLayout } from "../layouts/DashboardLayout";
import { api } from "../services/api";
import { DEMO_EVENTS } from "../services/demoData";
import { NetworkEvent } from "../types";

export const NetworkMonitor: React.FC = () => {
  const { isDemoMode } = useMode();
  const { user } = useAuth();
  const { connected, lastMessage } = useWebSocket(!isDemoMode);

  const [events, setEvents] = useState<NetworkEvent[]>(isDemoMode ? DEMO_EVENTS : []);
  const [search, setSearch] = useState("");
  const [protocol, setProtocol] = useState("ALL");
  const [direction, setDirection] = useState("ALL");
  const [threatOnly, setThreatOnly] = useState(false);
  const [loading, setLoading] = useState(false);
  const [ingestMessage, setIngestMessage] = useState("");

  const fetchEvents = useCallback(async () => {
    if (isDemoMode) {
      const q = search.trim().toLowerCase();
      const filtered = DEMO_EVENTS.filter((e) => {
        if (protocol !== "ALL" && e.protocol !== protocol) return false;
        if (direction !== "ALL" && e.direction !== direction) return false;
        if (threatOnly && e.threat_category === "Normal") return false;
        if (
          q &&
          !`${e.src_ip} ${e.dst_ip} ${e.protocol} ${e.dst_port} ${e.threat_category}`
            .toLowerCase()
            .includes(q)
        ) {
          return false;
        }
        return true;
      });
      setEvents(filtered);
      return;
    }

    setLoading(true);
    try {
      const res = await api.get("/api/network/events", {
        params: { search, protocol, direction, threat_only: threatOnly, limit: 150 },
      });
      setEvents(res.data.events || []);
    } catch {
      setEvents([]);
    } finally {
      setLoading(false);
    }
  }, [isDemoMode, search, protocol, direction, threatOnly]);

  useEffect(() => {
    fetchEvents();
  }, [fetchEvents]);

  useEffect(() => {
    if (!isDemoMode && lastMessage?.type === "network_event" && lastMessage.event) {
      setEvents((prev) => [lastMessage.event as NetworkEvent, ...prev].slice(0, 150));
    }
  }, [lastMessage, isDemoMode]);

  const stats = useMemo(() => {
    const inbound = events.reduce((acc, e) => acc + (e.dst_bytes || 0), 0);
    const outbound = events.reduce((acc, e) => acc + (e.src_bytes || 0), 0);
    const packets = events.reduce((acc, e) => acc + (e.packet_count || 0), 0);
    return { inbound, outbound, packets };
  }, [events]);

  const chartSeries = useMemo(() => {
    return [...events]
      .reverse()
      .slice(-20)
      .map((e) => ({
        time: (e.timestamp || "").slice(11, 19) || e.event_id,
        packets: e.packet_count,
        threats: e.threat_category !== "Normal" ? e.packet_count : 0,
      }));
  }, [events]);

  const submitTelemetryProbe = async () => {
    setIngestMessage("");
    try {
      const res = await api.post("/api/network/ingest", [
        {
          src_ip: "10.0.14.22",
          dst_ip: "10.0.10.12",
          src_port: 51924,
          dst_port: 443,
          protocol: "TCP",
          direction: "internal",
          packet_count: 24,
          src_bytes: 2800,
          dst_bytes: 9400,
          duration: 0.42,
          syn_flag_ratio: 0.08,
          failed_logins: 0,
          unique_dst_ports: 1,
          payload_entropy: 4.1,
          sensor: "manual-probe",
        },
      ]);
      setIngestMessage(`Ingested ${res.data.ingested_count} real telemetry flow via FastAPI + ML.`);
      fetchEvents();
    } catch (err: any) {
      setIngestMessage(err?.response?.data?.detail || "Ingestion requires Analyst or Admin role.");
    }
  };

  return (
    <DashboardLayout
      title="Real-Time Network Monitoring"
      subtitle="Live packet telemetry, protocol inspection, and WebSocket event stream"
    >
      <DemoBanner wsConnected={connected} />

      {/* Traffic Volume Summary */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-6">
        <CyberCard>
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span>Incoming Traffic Volume</span>
            <ArrowDownLeft className="w-4 h-4 text-emerald-400" />
          </div>
          <p className="mt-2 text-2xl font-heading font-semibold text-foreground">
            {(stats.inbound / 1024).toFixed(1)} KB
          </p>
        </CyberCard>
        <CyberCard>
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span>Outgoing Traffic Volume</span>
            <ArrowUpRight className="w-4 h-4 text-indigo-400" />
          </div>
          <p className="mt-2 text-2xl font-heading font-semibold text-foreground">
            {(stats.outbound / 1024).toFixed(1)} KB
          </p>
        </CyberCard>
        <CyberCard>
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span>Observed Packets (Filtered)</span>
            <span className="text-[11px] text-indigo-300">{events.length} flows</span>
          </div>
          <p className="mt-2 text-2xl font-heading font-semibold text-foreground">
            {stats.packets.toLocaleString()}
          </p>
        </CyberCard>
      </div>

      {/* Live Chart */}
      <CyberCard className="mb-6">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div>
            <h2 className="font-heading text-base font-medium text-foreground">
              Flow Packet Rate & Anomalous Spikes
            </h2>
            <p className="text-xs text-muted-foreground">
              {isDemoMode
                ? "Sample flow stream (DEMO MODE)"
                : connected
                ? "Subscribed to /ws/telemetry live WebSocket updates"
                : "Polling backend database (no synthetic traffic generated)"}
            </p>
          </div>
          {!isDemoMode && user && (user.role === "Admin" || user.role === "Security Analyst") && (
            <LiquidGlassButton size="sm" variant="secondary" onClick={submitTelemetryProbe}>
              <Send className="w-3.5 h-3.5" />
              Send Authorized Sensor Probe
            </LiquidGlassButton>
          )}
        </div>
        {ingestMessage && (
          <p className="text-xs text-indigo-300 mb-3">{ingestMessage}</p>
        )}
        <TrafficChart data={chartSeries} height={220} />
      </CyberCard>

      {/* Search & Filters */}
      <CyberCard className="mb-6">
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-center">
          <div className="md:col-span-5 relative">
            <Search className="w-4 h-4 text-muted-foreground absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search Source IP, Dest IP, Port, Sensor, or Category..."
              className="w-full rounded-xl bg-white/[0.03] border border-white/10 pl-10 pr-4 py-2 text-sm text-foreground focus:outline-none focus:border-indigo-400"
            />
          </div>
          <div className="md:col-span-2">
            <select
              value={protocol}
              onChange={(e) => setProtocol(e.target.value)}
              className="w-full rounded-xl bg-[#0e0b22] border border-white/10 px-3 py-2 text-sm text-foreground"
            >
              <option value="ALL">All Protocols</option>
              <option value="TCP">TCP</option>
              <option value="UDP">UDP</option>
              <option value="ICMP">ICMP</option>
            </select>
          </div>
          <div className="md:col-span-2">
            <select
              value={direction}
              onChange={(e) => setDirection(e.target.value)}
              className="w-full rounded-xl bg-[#0e0b22] border border-white/10 px-3 py-2 text-sm text-foreground"
            >
              <option value="ALL">All Directions</option>
              <option value="inbound">Inbound</option>
              <option value="outbound">Outbound</option>
              <option value="internal">Internal</option>
            </select>
          </div>
          <label className="md:col-span-2 inline-flex items-center gap-2 text-xs text-hero-sub cursor-pointer">
            <input
              type="checkbox"
              checked={threatOnly}
              onChange={(e) => setThreatOnly(e.target.checked)}
              className="rounded border-white/20 bg-transparent"
            />
            Threats Only
          </label>
          <div className="md:col-span-1 flex justify-end">
            <button
              type="button"
              onClick={fetchEvents}
              className="p-2 rounded-xl border border-white/10 hover:bg-white/5 text-hero-sub"
              aria-label="Refresh Events"
            >
              <RefreshCw className={`w-4 h-4 ${loading ? "animate-spin" : ""}`} />
            </button>
          </div>
        </div>
      </CyberCard>

      {/* Telemetry Table */}
      <CyberCard className="overflow-x-auto">
        {events.length === 0 ? (
          <div className="py-12 text-center text-sm text-muted-foreground">
            No network telemetry events match the current filter. Ingest JSON or PCAP data in AI Threat Detection.
          </div>
        ) : (
          <table className="w-full text-left text-xs">
            <thead className="border-b border-white/10 text-muted-foreground uppercase tracking-wider text-[11px]">
              <tr>
                <th className="py-3 pr-4">Timestamp</th>
                <th className="py-3 pr-4">Source IP</th>
                <th className="py-3 pr-4">Destination IP</th>
                <th className="py-3 pr-4">Proto / Port</th>
                <th className="py-3 pr-4">Packets</th>
                <th className="py-3 pr-4">Volume</th>
                <th className="py-3 pr-4">ML Classification</th>
                <th className="py-3">Risk</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {events.map((ev) => (
                <tr key={ev.event_id} className="hover:bg-white/[0.02]">
                  <td className="py-3 pr-4 font-mono text-muted-foreground whitespace-nowrap">
                    {ev.timestamp?.replace("T", " ").slice(0, 19)}
                  </td>
                  <td className="py-3 pr-4 font-mono text-foreground">{ev.src_ip}</td>
                  <td className="py-3 pr-4 font-mono text-foreground">{ev.dst_ip}</td>
                  <td className="py-3 pr-4">
                    <span className="px-2 py-0.5 rounded bg-white/[0.05] font-mono">
                      {ev.protocol}:{ev.dst_port}
                    </span>
                  </td>
                  <td className="py-3 pr-4">{ev.packet_count.toLocaleString()}</td>
                  <td className="py-3 pr-4">
                    {((ev.src_bytes + ev.dst_bytes) / 1024).toFixed(1)} KB
                  </td>
                  <td className="py-3 pr-4">
                    <span
                      className={`px-2.5 py-0.5 rounded-full text-[11px] font-medium ${
                        ev.threat_category === "Normal"
                          ? "bg-emerald-500/15 text-emerald-300"
                          : "bg-red-500/20 text-red-300"
                      }`}
                    >
                      {ev.threat_category}
                    </span>
                  </td>
                  <td className="py-3 font-semibold">{ev.risk_score}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </CyberCard>
    </DashboardLayout>
  );
};
