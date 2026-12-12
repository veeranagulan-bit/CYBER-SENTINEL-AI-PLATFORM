import React from "react";
import { motion } from "framer-motion";
import {
  Activity,
  Bot,
  Cpu,
  FileText,
  Flame,
  Lock,
  Network,
  Play,
  Radar,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { Link, useNavigate } from "react-router-dom";
import { BackgroundVideo } from "../components/BackgroundVideo";
import { CyberCard } from "../components/CyberCard";
import { HeroSection } from "../components/HeroSection";
import { LiquidGlassButton } from "../components/LiquidGlassButton";
import { LogoMarquee } from "../components/LogoMarquee";
import { Navbar } from "../components/Navbar";
import { useAuth } from "../context/AuthContext";
import { useMode } from "../context/ModeContext";
import { useReducedMotion } from "../hooks/useReducedMotion";

const CAPABILITIES = [
  {
    title: "Hybrid ML Threat Detection",
    desc: "Ensemble XGBoost, Random Forest, and Isolation Forest models inspect flow entropy, SYN ratios, and packet anomalies in milliseconds.",
    icon: Cpu,
    path: "/detection",
    tag: "XGBoost + RF",
  },
  {
    title: "Real-Time Network Telemetry",
    desc: "Live WebSocket flow streaming with Zeek, Suricata, JSON, and authorized PCAP ingestion across inbound, outbound, and lateral traffic.",
    icon: Activity,
    path: "/network",
    tag: "WebSocket Stream",
  },
  {
    title: "Interactive Network Topology",
    desc: "Dynamic React Flow visualization mapping servers, edge routers, endpoints, and anomalous communication paths.",
    icon: Network,
    path: "/topology",
    tag: "React Flow",
  },
  {
    title: "Threat Intelligence & IOCs",
    desc: "Distinguishes locally observed indicators from external intelligence feeds with full alert correlation and zero fabricated reputation.",
    icon: Radar,
    path: "/threat-intelligence",
    tag: "IOC Correlation",
  },
  {
    title: "Incident Containment Lifecycle",
    desc: "Structured SOC workflow from NEW through RESOLVED with role-gated containment approvals and immutable audit trails.",
    icon: Flame,
    path: "/incidents",
    tag: "RBAC Enforced",
  },
  {
    title: "AI Security Analyst Assistant",
    desc: "Explains why alerts triggered, maps attack categories, highlights elevated features, and recommends defensive next steps.",
    icon: Bot,
    path: "/assistant",
    tag: "Context Aware",
  },
];

const PIPELINE_STEPS = [
  {
    step: "01",
    title: "Telemetry Ingestion",
    detail: "Collects Zeek, Suricata, JSON flows, and authorized PCAP captures.",
  },
  {
    step: "02",
    title: "Ensemble Inference",
    detail: "Scores risk (0–100) and computes z-score feature explanations.",
  },
  {
    step: "03",
    title: "SOC Alert Triage",
    detail: "Prioritizes Critical/High alerts and links locally observed IOCs.",
  },
  {
    step: "04",
    title: "Governed Containment",
    detail: "Requires Admin approval before executing defensive containment.",
  },
];

export const Landing: React.FC = () => {
  const { user } = useAuth();
  const { setDemoMode } = useMode();
  const navigate = useNavigate();
  const reducedMotion = useReducedMotion();

  const openModule = (path: string) => {
    if (!user) setDemoMode(true);
    navigate(path);
  };

  return (
    <div className="min-h-screen bg-background text-foreground overflow-x-hidden">
      {/* Page 1: Full-Screen Cinematic Hero Section */}
      <section className="min-h-screen flex flex-col overflow-visible relative">
        <BackgroundVideo />
        <Navbar />

        <div className="flex-1 flex items-center justify-center relative">
          <HeroSection />
        </div>

        <LogoMarquee />
      </section>

      {/* Capabilities Section */}
      <section id="features" className="relative py-24 px-6 md:px-10 max-w-7xl mx-auto">
        <motion.div
          initial={reducedMotion ? false : { opacity: 0, y: 20 }}
          whileInView={{ opacity: 1, y: 0 }}
          viewport={{ once: true, amount: 0.25 }}
          transition={{ duration: 0.6 }}
          className="max-w-3xl mb-14"
        >
          <span className="text-xs font-semibold tracking-[0.2em] uppercase text-indigo-400">
            Enterprise SOC Architecture
          </span>
          <h2 className="font-heading text-3xl sm:text-5xl font-normal tracking-tight mt-3 text-foreground">
            Built for High-Velocity{" "}
            <span className="hero-gradient-text">Security Operations</span>
          </h2>
          <p className="text-hero-sub text-base md:text-lg mt-4 leading-relaxed opacity-85">
            Every telemetry event, anomaly score, alert triage decision, and incident
            containment step runs on verifiable data with strict role-based controls.
          </p>
        </motion.div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-6">
          {CAPABILITIES.map((cap, i) => {
            const Icon = cap.icon;
            return (
              <motion.div
                key={cap.title}
                initial={reducedMotion ? false : { opacity: 0, y: 22 }}
                whileInView={{ opacity: 1, y: 0 }}
                viewport={{ once: true, amount: 0.15 }}
                transition={{ duration: 0.45, delay: reducedMotion ? 0 : i * 0.06 }}
              >
                <CyberCard
                  onClick={() => openModule(cap.path)}
                  className="h-full flex flex-col justify-between group"
                >
                  <div>
                    <div className="flex items-center justify-between mb-4">
                      <span className="liquid-glass w-11 h-11 rounded-xl inline-flex items-center justify-center text-indigo-300">
                        <Icon className="w-5 h-5" />
                      </span>
                      <span className="text-[11px] font-medium px-2.5 py-1 rounded-full bg-white/[0.04] border border-white/10 text-muted-foreground">
                        {cap.tag}
                      </span>
                    </div>
                    <h3 className="font-heading text-xl font-medium text-foreground group-hover:text-indigo-300 transition-colors">
                      {cap.title}
                    </h3>
                    <p className="text-sm text-muted-foreground mt-2.5 leading-relaxed">
                      {cap.desc}
                    </p>
                  </div>
                  <div className="mt-5 pt-3 border-t border-white/[0.06] text-xs font-medium text-indigo-300 flex items-center justify-between">
                    <span>Open Module</span>
                    <span className="transition-transform group-hover:translate-x-1">→</span>
                  </div>
                </CyberCard>
              </motion.div>
            );
          })}
        </div>
      </section>

      {/* Solutions & Detection Pipeline */}
      <section id="solutions" className="py-20 px-6 md:px-10 max-w-7xl mx-auto">
        <motion.div
          initial={reducedMotion ? false : { opacity: 0, y: 20 }}
          whileInView={{ opacity: 1, y: 0 }}
          viewport={{ once: true, amount: 0.2 }}
          transition={{ duration: 0.6 }}
          className="cyber-card p-8 md:p-12 relative overflow-hidden"
        >
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-10 items-center">
            <div className="lg:col-span-5">
              <span className="inline-flex items-center gap-2 text-xs font-semibold uppercase tracking-[0.18em] text-amber-300">
                <Lock className="w-3.5 h-3.5" />
                Zero-Trust Defense Pipeline
              </span>
              <h2 className="font-heading text-3xl md:text-4xl font-normal mt-3 text-foreground">
                From Raw Packet Capture to Governed Resolution
              </h2>
              <p className="text-sm md:text-base text-hero-sub opacity-85 mt-4 leading-relaxed">
                CYBER SENTINEL AI bridges packet-level telemetry and executive SOC reporting—backed
                by FastAPI, MongoDB, WebSockets, and scikit-learn/XGBoost pipelines.
              </p>

              <div className="mt-7 flex flex-wrap gap-3">
                <LiquidGlassButton
                  variant="primary"
                  withArrow
                  onClick={() => navigate(user ? "/dashboard" : "/register")}
                >
                  {user ? "Launch SOC Console" : "Create Analyst Account"}
                </LiquidGlassButton>
                <LiquidGlassButton
                  variant="secondary"
                  onClick={() => {
                    setDemoMode(true);
                    navigate("/dashboard");
                  }}
                >
                  <Play className="w-4 h-4 text-amber-300" />
                  Launch Demo SOC
                </LiquidGlassButton>
              </div>
            </div>

            <div className="lg:col-span-7 grid grid-cols-1 sm:grid-cols-2 gap-4">
              {PIPELINE_STEPS.map((item, idx) => (
                <motion.div
                  key={item.step}
                  initial={reducedMotion ? false : { opacity: 0, y: 16 }}
                  whileInView={{ opacity: 1, y: 0 }}
                  viewport={{ once: true, amount: 0.2 }}
                  transition={{ duration: 0.4, delay: reducedMotion ? 0 : idx * 0.08 }}
                  className="rounded-2xl border border-white/10 bg-white/[0.02] p-5"
                >
                  <span className="text-xs font-mono text-indigo-400">STEP {item.step}</span>
                  <h3 className="font-heading text-lg font-medium text-foreground mt-1.5">
                    {item.title}
                  </h3>
                  <p className="text-xs text-muted-foreground mt-2 leading-relaxed">
                    {item.detail}
                  </p>
                </motion.div>
              ))}
            </div>
          </div>
        </motion.div>
      </section>

      {/* Footer */}
      <footer className="border-t border-white/10 py-10 px-6 md:px-10 max-w-7xl mx-auto flex flex-col md:flex-row items-center justify-between gap-4 text-xs text-muted-foreground">
        <div className="flex items-center gap-2.5">
          <ShieldCheck className="w-4 h-4 text-indigo-400" />
          <span>
            <strong className="text-foreground">CYBER SENTINEL AI</strong> — AI-Powered Real-Time
            Cybersecurity Threat Detection and Prevention System
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-5">
          <Link to="/learning" className="hover:text-white transition">
            Documentation & Playbooks
          </Link>
          <button
            type="button"
            onClick={() => openModule("/reports")}
            className="hover:text-white transition inline-flex items-center gap-1"
          >
            <FileText className="w-3.5 h-3.5" />
            Reports
          </button>
          <button
            type="button"
            onClick={() => openModule("/alerts")}
            className="hover:text-white transition inline-flex items-center gap-1"
          >
            <ShieldAlert className="w-3.5 h-3.5" />
            Alerts
          </button>
          <Link to="/login" className="hover:text-white transition">
            SOC Login
          </Link>
        </div>
      </footer>
    </div>
  );
};
