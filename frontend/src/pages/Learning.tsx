import React from "react";
import { BookOpen, Cpu, FileCode2, ShieldCheck } from "lucide-react";
import { useNavigate } from "react-router-dom";
import { CyberCard } from "../components/CyberCard";
import { LiquidGlassButton } from "../components/LiquidGlassButton";
import { Navbar } from "../components/Navbar";
import { useMode } from "../context/ModeContext";

const MODULES = [
  {
    title: "Hybrid ML Detection Architecture",
    badge: "XGBoost + Random Forest + Isolation Forest",
    body: "Cyber Sentinel AI extracts 12 statistical network flow features—including duration, directional byte volumes, SYN flag ratios, failed logins, unique destination ports, and Shannon payload entropy—to classify threats and detect zero-day anomalies.",
    icon: Cpu,
  },
  {
    title: "Zeek, Suricata & Authorized PCAP Ingestion",
    badge: "Telemetry Formats",
    body: "Upload JSON flow batches or standard libpcap (.pcap) packet captures through the AI Threat Detection workspace. Every ingested flow is scored, logged with millisecond latency, and streamed over WebSockets.",
    icon: FileCode2,
  },
  {
    title: "Governed Incident Containment",
    badge: "RBAC Security Policy",
    body: "Incidents progress strictly through NEW → ACKNOWLEDGED → INVESTIGATING → CONTAINED → RESOLVED. Containment actions require backend-verified Admin authorization to prevent accidental or unauthorized blocking.",
    icon: ShieldCheck,
  },
  {
    title: "SOC Analyst Playbooks",
    badge: "Threat Taxonomy",
    body: "Covers DDoS floods, Port Scans, Credential Brute Force, High-Entropy Data Exfiltration, and Malware C2 Beaconing with explainable z-score feature deviations.",
    icon: BookOpen,
  },
];

export const Learning: React.FC = () => {
  const { setDemoMode } = useMode();
  const navigate = useNavigate();

  return (
    <div className="min-h-screen bg-background text-foreground flex flex-col">
      <Navbar />
      <main className="flex-1 max-w-6xl mx-auto w-full px-6 py-14">
        <div className="max-w-3xl mb-12">
          <span className="text-xs font-semibold uppercase tracking-[0.2em] text-indigo-400">
            SOC Knowledge Base
          </span>
          <h1 className="font-heading text-4xl md:text-5xl font-normal mt-3">
            Cyber Sentinel AI <span className="hero-gradient-text">Playbooks & Architecture</span>
          </h1>
          <p className="text-hero-sub text-base mt-4 leading-relaxed opacity-85">
            Learn how our hybrid machine learning engine, telemetry parsers, and role-based incident
            containment pipeline protect enterprise infrastructure.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6 mb-10">
          {MODULES.map((mod) => {
            const Icon = mod.icon;
            return (
              <CyberCard key={mod.title}>
                <div className="flex items-center justify-between mb-4">
                  <span className="liquid-glass w-10 h-10 rounded-xl inline-flex items-center justify-center text-indigo-300">
                    <Icon className="w-5 h-5" />
                  </span>
                  <span className="text-[11px] px-2.5 py-1 rounded-full bg-white/[0.05] text-indigo-300 border border-white/10">
                    {mod.badge}
                  </span>
                </div>
                <h2 className="font-heading text-xl font-medium text-foreground">{mod.title}</h2>
                <p className="text-sm text-muted-foreground mt-2.5 leading-relaxed">{mod.body}</p>
              </CyberCard>
            );
          })}
        </div>

        <div className="flex flex-wrap gap-4">
          <LiquidGlassButton
            variant="primary"
            withArrow
            onClick={() => {
              setDemoMode(true);
              navigate("/detection");
            }}
          >
            Try AI Threat Detection
          </LiquidGlassButton>
          <LiquidGlassButton variant="secondary" onClick={() => navigate("/login")}>
            Sign In to Live SOC
          </LiquidGlassButton>
        </div>
      </main>
    </div>
  );
};
