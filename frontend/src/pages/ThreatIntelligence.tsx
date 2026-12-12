import React, { useCallback, useEffect, useState } from "react";
import {
  Activity,
  Globe,
  Info,
  Radar,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
} from "lucide-react";
import { CyberCard } from "../components/CyberCard";
import { DemoBanner } from "../components/DemoBanner";
import { LiquidGlassButton } from "../components/LiquidGlassButton";
import { useMode } from "../context/ModeContext";
import { DashboardLayout } from "../layouts/DashboardLayout";
import { api } from "../services/api";
import { DEMO_IOCS } from "../services/demoData";
import { ThreatIOC } from "../types";

export const ThreatIntelligence: React.FC = () => {
  const { isDemoMode } = useMode();
  const [indicators, setIndicators] = useState<ThreatIOC[]>(isDemoMode ? DEMO_IOCS : []);
  const [watchlist, setWatchlist] = useState<any[]>([]);
  const [trackedResult, setTrackedResult] = useState<any>(null);
  const [targetIp, setTargetIp] = useState("8.8.8.8");
  const [runPortCheck, setRunPortCheck] = useState(true);
  const [tracking, setTracking] = useState(false);
  const [trackError, setTrackError] = useState("");

  const [search, setSearch] = useState("");
  const [category, setCategory] = useState("ALL");
  const [externalNote, setExternalNote] = useState(
    "Live OS socket inspection + public RDAP/ASN/Geo lookup enabled."
  );

  const loadIOCs = useCallback(async () => {
    if (isDemoMode) {
      const q = search.trim().toLowerCase();
      setIndicators(
        DEMO_IOCS.filter((i) => {
          if (category !== "ALL" && i.threat_category !== category) return false;
          if (q && !`${i.indicator} ${i.threat_category} ${i.ioc_id}`.toLowerCase().includes(q)) {
            return false;
          }
          return true;
        })
      );
      return;
    }

    try {
      const [iocRes, watchRes] = await Promise.all([
        api.get("/api/intel/indicators", { params: { search, category } }),
        api.get("/api/intel/watchlist"),
      ]);
      setIndicators(iocRes.data.indicators || []);
      if (iocRes.data.external_feed_note) setExternalNote(iocRes.data.external_feed_note);
      setWatchlist(watchRes.data || []);
    } catch {
      setIndicators([]);
    }
  }, [isDemoMode, search, category]);

  useEffect(() => {
    loadIOCs();
  }, [loadIOCs]);

  const handleTrackIp = async (ipOverride?: string) => {
    const ipToTrack = (ipOverride ?? targetIp).trim();
    if (!ipToTrack) return;
    setTargetIp(ipToTrack);
    setTrackError("");

    if (isDemoMode) {
      setTrackError(
        "Live IP Tracking runs real OS socket inspection, TCP port timing, and public RDAP/ASN lookups on the backend. Switch to Live Mode and sign in to run live tracking."
      );
      return;
    }

    setTracking(true);
    try {
      const res = await api.post("/api/intel/track-ip", {
        ip: ipToTrack,
        run_port_check: runPortCheck,
      });
      setTrackedResult(res.data);
      loadIOCs();
    } catch (err: any) {
      setTrackError(err?.response?.data?.detail || "Unable to track IP address.");
    } finally {
      setTracking(false);
    }
  };

  return (
    <DashboardLayout
      title="Threat Intelligence & Live IP Tracker"
      subtitle="Real-time IP inspection (OS sockets, Reverse DNS, TCP latency, RDAP/ASN/Geo) & IOC correlation"
    >
      <DemoBanner />

      {/* Real Live IP Tracker Panel */}
      <CyberCard className="mb-6">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div>
            <h2 className="font-heading text-lg font-medium text-foreground flex items-center gap-2">
              <Globe className="w-5 h-5 text-indigo-300" />
              Live IP Tracker & Telemetry Inspector
            </h2>
            <p className="text-xs text-muted-foreground mt-0.5">
              Inspects live host OS sockets, reverse DNS, authorized TCP port response, public RDAP/ASN ownership, and SOC alert history.
            </p>
          </div>
          <div className="flex items-center gap-2 text-[11px]">
            {["8.8.8.8", "1.1.1.1", "127.0.0.1"].map((sample) => (
              <button
                key={sample}
                type="button"
                onClick={() => handleTrackIp(sample)}
                className="px-2.5 py-1 rounded-full bg-white/[0.04] hover:bg-indigo-500/20 border border-white/10 font-mono"
              >
                {sample}
              </button>
            ))}
          </div>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            handleTrackIp();
          }}
          className="flex flex-col md:flex-row gap-3 items-stretch md:items-center"
        >
          <input
            type="text"
            required
            value={targetIp}
            onChange={(e) => setTargetIp(e.target.value)}
            placeholder="Enter IPv4 or IPv6 address (e.g. 8.8.8.8 or 192.168.1.1)"
            className="flex-1 rounded-xl bg-white/[0.03] border border-white/10 px-4 py-2.5 text-sm font-mono text-foreground focus:outline-none focus:border-indigo-400"
          />
          <label className="inline-flex items-center gap-2 text-xs text-hero-sub px-2 cursor-pointer">
            <input
              type="checkbox"
              checked={runPortCheck}
              onChange={(e) => setRunPortCheck(e.target.checked)}
            />
            Check standard ports (22, 53, 80, 443, 3389, 8080)
          </label>
          <LiquidGlassButton type="submit" variant="primary" withArrow disabled={tracking}>
            {tracking ? "Tracking IP..." : "Track & Inspect IP"}
          </LiquidGlassButton>
        </form>

        {trackError && <p className="mt-3 text-xs text-amber-300">{trackError}</p>}

        {trackedResult && (
          <div className="mt-6 pt-5 border-t border-white/10 space-y-5">
            {/* Summary Badges */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
              <div className="rounded-xl bg-white/[0.03] p-3 border border-white/10">
                <span className="text-muted-foreground">Target & Scope</span>
                <p className="font-mono font-semibold text-foreground mt-1">
                  {trackedResult.ip} ({trackedResult.network_scope})
                </p>
              </div>
              <div className="rounded-xl bg-white/[0.03] p-3 border border-white/10">
                <span className="text-muted-foreground">Reverse DNS (PTR)</span>
                <p className="font-mono text-indigo-300 mt-1 truncate">
                  {trackedResult.reverse_dns}
                </p>
              </div>
              <div className="rounded-xl bg-white/[0.03] p-3 border border-white/10">
                <span className="text-muted-foreground">Live Host OS Sockets</span>
                <p className="font-semibold text-foreground mt-1">
                  {trackedResult.active_os_connection_count} Active Connection(s)
                </p>
              </div>
              <div className="rounded-xl bg-white/[0.03] p-3 border border-white/10">
                <span className="text-muted-foreground">TCP Avg Latency</span>
                <p className="font-semibold text-foreground mt-1">
                  {trackedResult.avg_tcp_latency_ms !== null
                    ? `${trackedResult.avg_tcp_latency_ms} ms`
                    : "No TCP response"}
                </p>
              </div>
            </div>

            {/* Key Findings */}
            <div className="rounded-xl bg-indigo-500/[0.07] border border-indigo-400/25 p-4 text-xs">
              <p className="font-semibold text-indigo-200 mb-2">Observed Findings</p>
              <ul className="space-y-1 list-disc list-inside text-hero-sub">
                {(trackedResult.observed_findings || []).map((f: string, idx: number) => (
                  <li key={idx}>{f}</li>
                ))}
              </ul>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 text-xs">
              {/* Public Geo & ASN */}
              <div className="rounded-xl bg-white/[0.02] border border-white/10 p-4 space-y-1.5">
                <h3 className="font-semibold text-foreground flex items-center gap-1.5 mb-2">
                  <Globe className="w-3.5 h-3.5 text-indigo-300" />
                  Public Geo / ASN / Ownership
                </h3>
                {trackedResult.public_intelligence?.geo?.available ? (
                  <>
                    <p><span className="text-muted-foreground">Location:</span> {trackedResult.public_intelligence.geo.city}, {trackedResult.public_intelligence.geo.country}</p>
                    <p><span className="text-muted-foreground">ISP:</span> {trackedResult.public_intelligence.geo.isp}</p>
                    <p><span className="text-muted-foreground">ASN:</span> {trackedResult.public_intelligence.geo.asn}</p>
                    <p><span className="text-muted-foreground">Proxy / VPN:</span> {String(trackedResult.public_intelligence.geo.is_proxy_or_vpn)}</p>
                    <p><span className="text-muted-foreground">Hosting/DC:</span> {String(trackedResult.public_intelligence.geo.is_hosting_datacenter)}</p>
                    {trackedResult.public_intelligence?.rdap?.available && (
                      <>
                        <p><span className="text-muted-foreground">RDAP Net:</span> {trackedResult.public_intelligence.rdap.network_name}</p>
                        <p><span className="text-muted-foreground">Range:</span> <span className="font-mono">{trackedResult.public_intelligence.rdap.cidr}</span></p>
                      </>
                    )}
                  </>
                ) : (
                  <p className="text-muted-foreground">
                    {trackedResult.public_intelligence?.geo?.note || "Public Geo/RDAP lookup unavailable (offline or private IP)."}
                  </p>
                )}
                <p className="pt-2 border-t border-white/[0.06] text-[11px] text-muted-foreground">
                  AbuseIPDB: {trackedResult.public_intelligence?.abuseipdb?.status}
                </p>
              </div>

              {/* Port Probe Results */}
              <div className="rounded-xl bg-white/[0.02] border border-white/10 p-4">
                <h3 className="font-semibold text-foreground flex items-center gap-1.5 mb-2">
                  <Server className="w-3.5 h-3.5 text-amber-300" />
                  Standard Port Reachability
                </h3>
                <div className="space-y-1.5">
                  {(trackedResult.port_probe || []).map((p: any) => (
                    <div key={p.port} className="flex items-center justify-between">
                      <span className="font-mono">Port {p.port}</span>
                      <span
                        className={`px-2 py-0.5 rounded-full text-[10px] ${
                          p.status === "open"
                            ? "bg-emerald-500/20 text-emerald-300"
                            : p.status === "closed"
                            ? "bg-white/[0.06] text-muted-foreground"
                            : "bg-amber-500/15 text-amber-300"
                        }`}
                      >
                        {p.status} {p.latency_ms !== null ? `(${p.latency_ms} ms)` : ""}
                      </span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Active OS Sockets & SOC History */}
              <div className="rounded-xl bg-white/[0.02] border border-white/10 p-4 space-y-2">
                <h3 className="font-semibold text-foreground flex items-center gap-1.5">
                  <Activity className="w-3.5 h-3.5 text-emerald-400" />
                  Host OS Sockets & SOC Alerts
                </h3>
                <p className="text-muted-foreground">
                  SOC DB Events: <strong className="text-foreground">{trackedResult.soc_correlation?.recorded_events}</strong> • Alerts:{" "}
                  <strong className="text-foreground">{trackedResult.soc_correlation?.recorded_alerts}</strong>
                </p>
                {trackedResult.active_os_connections?.length === 0 ? (
                  <p className="text-muted-foreground">
                    No active TCP/UDP sockets on this machine currently connected to {trackedResult.ip}.
                  </p>
                ) : (
                  <div className="space-y-1 max-h-36 overflow-y-auto font-mono text-[11px]">
                    {trackedResult.active_os_connections.map((c: any, i: number) => (
                      <div key={i} className="rounded bg-white/[0.03] px-2 py-1">
                        {c.protocol} {c.local_address} → {c.remote_address} [{c.state}] PID:{c.pid}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </div>
        )}
      </CyberCard>

      {/* Tracked IP Watchlist */}
      {!isDemoMode && watchlist.length > 0 && (
        <CyberCard className="mb-6 overflow-x-auto">
          <h2 className="font-heading text-base font-medium mb-3 flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-indigo-300" />
            Tracked IP Watchlist (Continuous Monitoring)
          </h2>
          <table className="w-full text-left text-xs">
            <thead className="border-b border-white/10 text-muted-foreground uppercase text-[11px]">
              <tr>
                <th className="py-2 pr-4">IP Address</th>
                <th className="py-2 pr-4">Scope / PTR</th>
                <th className="py-2 pr-4">OS Sockets</th>
                <th className="py-2 pr-4">Open Ports</th>
                <th className="py-2 pr-4">Checks</th>
                <th className="py-2 pr-4">Last Checked</th>
                <th className="py-2">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {watchlist.map((w) => (
                <tr key={w.ip}>
                  <td className="py-2.5 pr-4 font-mono text-foreground">{w.ip}</td>
                  <td className="py-2.5 pr-4 text-muted-foreground">
                    {w.network_scope} • {w.reverse_dns}
                  </td>
                  <td className="py-2.5 pr-4">{w.active_os_connection_count}</td>
                  <td className="py-2.5 pr-4 font-mono">
                    {(w.open_ports || []).join(", ") || "None"}
                  </td>
                  <td className="py-2.5 pr-4">{w.check_count}</td>
                  <td className="py-2.5 pr-4 font-mono text-muted-foreground">
                    {w.last_checked_at?.replace("T", " ").slice(0, 19)}
                  </td>
                  <td className="py-2.5">
                    <button
                      type="button"
                      onClick={() => handleTrackIp(w.ip)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-full bg-indigo-500/15 hover:bg-indigo-500/30 text-indigo-200"
                    >
                      <RefreshCw className="w-3 h-3" />
                      Re-Track
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </CyberCard>
      )}

      {/* Provenance Note & Observed IOC Repository */}
      <div className="mb-5 rounded-xl border border-indigo-400/25 bg-indigo-500/[0.08] px-4 py-3 flex items-start gap-3 text-xs text-hero-sub">
        <Info className="w-4 h-4 text-indigo-300 shrink-0 mt-0.5" />
        <div>
          <strong className="text-foreground">Provenance Transparency:</strong> {externalNote}
        </div>
      </div>

      <CyberCard className="mb-6">
        <div className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-muted-foreground absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search locally observed IOC IP, ID, or threat category..."
              className="w-full rounded-xl bg-white/[0.03] border border-white/10 pl-10 pr-4 py-2 text-sm text-foreground focus:outline-none focus:border-indigo-400"
            />
          </div>
          <select
            value={category}
            onChange={(e) => setCategory(e.target.value)}
            className="rounded-xl bg-[#0e0b22] border border-white/10 px-3 py-2 text-sm text-foreground"
          >
            <option value="ALL">All Categories</option>
            <option value="DDoS">DDoS</option>
            <option value="Port Scan">Port Scan</option>
            <option value="Brute Force">Brute Force</option>
            <option value="Data Exfiltration">Data Exfiltration</option>
            <option value="Malware C2">Malware C2</option>
          </select>
        </div>
      </CyberCard>

      {indicators.length === 0 ? (
        <CyberCard className="py-12 text-center text-sm text-muted-foreground">
          No locally observed IOCs recorded yet. Threats detected via telemetry ingestion appear here automatically.
        </CyberCard>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5">
          {indicators.map((ioc) => (
            <CyberCard key={ioc.ioc_id}>
              <div className="flex items-start justify-between gap-2 mb-3">
                <div className="flex items-center gap-2">
                  <Radar className="w-4 h-4 text-amber-300" />
                  <span className="font-mono text-base font-semibold text-foreground">
                    {ioc.indicator}
                  </span>
                </div>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-white/[0.05] text-muted-foreground">
                  {ioc.ioc_id}
                </span>
              </div>

              <div className="space-y-2 text-xs">
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Threat Category</span>
                  <span className="text-red-300 font-medium">{ioc.threat_category}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Origin Scope</span>
                  <span className="text-indigo-300">{ioc.source_classification}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Peak Risk Score</span>
                  <span className="font-semibold text-foreground">{ioc.risk_score}/100</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-muted-foreground">Last Detected</span>
                  <span className="font-mono text-muted-foreground">
                    {ioc.last_detected?.replace("T", " ").slice(0, 19)}
                  </span>
                </div>
              </div>

              <div className="mt-4 pt-3 border-t border-white/[0.06] flex items-center justify-between gap-2">
                <div className="flex flex-wrap gap-1.5">
                  {ioc.related_alerts.map((aid) => (
                    <span
                      key={aid}
                      className="text-[10px] font-mono px-2 py-0.5 rounded-full bg-indigo-500/15 text-indigo-300 border border-indigo-500/25"
                    >
                      {aid}
                    </span>
                  ))}
                </div>
                {!isDemoMode && (
                  <button
                    type="button"
                    onClick={() => handleTrackIp(ioc.indicator)}
                    className="text-[11px] text-indigo-300 hover:text-white shrink-0"
                  >
                    Track Live →
                  </button>
                )}
              </div>
            </CyberCard>
          ))}
        </div>
      )}
    </DashboardLayout>
  );
};
