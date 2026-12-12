import React from "react";
import { AlertTriangle, Radio, ShieldCheck } from "lucide-react";
import { useNavigate } from "react-router-dom";
import { useMode } from "../context/ModeContext";

export const DemoBanner: React.FC<{ wsConnected?: boolean }> = ({ wsConnected }) => {
  const { isDemoMode, setDemoMode, backendOnline, backendHealth } = useMode();
  const navigate = useNavigate();

  if (isDemoMode) {
    return (
      <div className="mb-5 rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 text-sm">
          <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
          <span className="font-semibold tracking-wide text-amber-300">DEMO MODE</span>
          <span className="text-hero-sub">
            Displaying labeled sample SOC telemetry. No live production actions are executed.
          </span>
        </div>
        <button
          onClick={() => {
            setDemoMode(false);
            navigate("/login");
          }}
          className="text-xs font-medium px-3 py-1.5 rounded-full bg-amber-400/20 hover:bg-amber-400/30 text-amber-200 transition"
        >
          Switch to Live Mode
        </button>
      </div>
    );
  }

  if (!backendOnline) {
    return (
      <div className="mb-5 rounded-xl border border-red-500/40 bg-red-500/10 px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 text-sm">
          <AlertTriangle className="w-4 h-4 text-red-400 shrink-0" />
          <span className="font-semibold text-red-300">BACKEND DISCONNECTED</span>
          <span className="text-hero-sub">
            Cannot reach FastAPI telemetry service. Live values are unavailable rather than fabricated.
          </span>
        </div>
        <button
          onClick={() => setDemoMode(true)}
          className="text-xs font-medium px-3 py-1.5 rounded-full bg-white/10 hover:bg-white/20 text-foreground transition"
        >
          Open Sample Demo Mode
        </button>
      </div>
    );
  }

  return (
    <div className="mb-5 rounded-xl border border-white/10 bg-white/[0.02] px-4 py-2 flex flex-wrap items-center justify-between gap-3 text-xs">
      <div className="flex items-center gap-3 text-hero-sub">
        <span className="inline-flex items-center gap-1.5 text-emerald-400 font-medium">
          <ShieldCheck className="w-3.5 h-3.5" />
          LIVE BACKEND CONNECTED
        </span>
        <span className="text-muted-foreground">
          Storage:{" "}
          <strong className="text-foreground">
            {backendHealth?.mongodb_connected ? "MongoDB" : "Local Persistent Store"}
          </strong>
        </span>
        <span className="inline-flex items-center gap-1.5 text-muted-foreground">
          <Radio
            className={`w-3.5 h-3.5 ${wsConnected ? "text-emerald-400" : "text-amber-400"}`}
          />
          WebSocket: {wsConnected ? "Streaming" : "Standby"}
        </span>
      </div>
      <span className="text-muted-foreground">
        ML Engine: {backendHealth?.ml_engine_loaded ? "Active" : "Loading"}
      </span>
    </div>
  );
};
