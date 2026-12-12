import React, { useEffect, useState } from "react";
import { motion } from "framer-motion";
import { Cpu, FileJson, FileUp, ShieldAlert, Sparkles } from "lucide-react";
import { CyberCard } from "../components/CyberCard";
import { DemoBanner } from "../components/DemoBanner";
import { LiquidGlassButton } from "../components/LiquidGlassButton";
import { useMode } from "../context/ModeContext";
import { DashboardLayout } from "../layouts/DashboardLayout";
import { api } from "../services/api";
import { DetectionPrediction } from "../types";

const PRESETS: Record<string, Record<string, any>> = {
  benign: {
    src_ip: "10.0.12.18",
    dst_ip: "10.0.30.10",
    src_port: 51422,
    dst_port: 443,
    protocol: "TCP",
    duration: 0.45,
    src_bytes: 1200,
    dst_bytes: 4800,
    packet_count: 18,
    syn_flag_ratio: 0.1,
    failed_logins: 0,
    unique_dst_ports: 1,
    payload_entropy: 4.1,
  },
  ddos: {
    src_ip: "185.220.101.44",
    dst_ip: "10.0.10.12",
    src_port: 49900,
    dst_port: 443,
    protocol: "TCP",
    duration: 0.9,
    src_bytes: 580000,
    dst_bytes: 120,
    packet_count: 9600,
    syn_flag_ratio: 0.95,
    failed_logins: 0,
    unique_dst_ports: 1,
    payload_entropy: 2.3,
  },
  exfiltration: {
    src_ip: "10.0.24.88",
    dst_ip: "45.134.26.19",
    src_port: 58201,
    dst_port: 8443,
    protocol: "TCP",
    duration: 85.0,
    src_bytes: 2800000,
    dst_bytes: 2100,
    packet_count: 3400,
    syn_flag_ratio: 0.08,
    failed_logins: 0,
    unique_dst_ports: 1,
    payload_entropy: 7.75,
  },
};

export const ThreatDetection: React.FC = () => {
  const { isDemoMode } = useMode();
  const [form, setForm] = useState(PRESETS.ddos);
  const [prediction, setPrediction] = useState<DetectionPrediction | null>(null);
  const [batchResults, setBatchResults] = useState<any[]>([]);
  const [modelMeta, setModelMeta] = useState<any>(null);
  const [batchSummary, setBatchSummary] = useState<string>("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (isDemoMode) return;
    api
      .get("/api/detection/model-info")
      .then((res) => setModelMeta(res.data.metadata))
      .catch(() => setModelMeta(null));
  }, [isDemoMode]);

  const runPrediction = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setBatchSummary("");

    if (isDemoMode) {
      setError("Demo Mode does not run synthetic predictions. Switch to Live Mode with an Analyst or Admin account to run the real XGBoost + Random Forest pipeline.");
      return;
    }

    setLoading(true);
    try {
      const res = await api.post("/api/detection/predict", { ...form, persist_to_soc: true });
      setPrediction(res.data.prediction);
      if (res.data.alert_created) {
        setBatchSummary(
          `Alert ${res.data.alert_created.alert_id} generated and persisted to SOC.`
        );
      }
    } catch (err: any) {
      setError(
        err?.response?.data?.detail ||
          "Prediction failed. Ensure you are signed in as Security Analyst or Admin."
      );
    } finally {
      setLoading(false);
    }
  };

  const handleFileUpload = async (
    e: React.ChangeEvent<HTMLInputElement>,
    kind: "json" | "pcap"
  ) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setError("");
    setBatchSummary("");

    if (isDemoMode) {
      setError("Switch to Live Mode to upload JSON or authorized PCAP captures to the ML engine.");
      return;
    }

    const fd = new FormData();
    fd.append("file", file);
    setLoading(true);
    try {
      const endpoint =
        kind === "json" ? "/api/detection/upload-json" : "/api/detection/upload-pcap";
      const res = await api.post(endpoint, fd, {
        headers: { "Content-Type": "multipart/form-data" },
      });
      setBatchResults(res.data.results || []);
      const firstResult = res.data.results?.[0];
      if (firstResult?.prediction) setPrediction(firstResult.prediction);
      const count = res.data.processed_count ?? res.data.flows_extracted ?? 0;
      setBatchSummary(
        `Analyzed ${count} flows from ${file.name} (${res.data.threats_detected} threats detected).`
      );
    } catch (err: any) {
      setError(err?.response?.data?.detail || `Failed to process ${kind.toUpperCase()} file.`);
    } finally {
      setLoading(false);
      e.target.value = "";
    }
  };

  return (
    <DashboardLayout
      title="AI Threat Detection Engine"
      subtitle="Hybrid XGBoost + Random Forest + Isolation Forest flow inspection & PCAP/JSON ingestion"
    >
      <DemoBanner />

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        {/* Left: Input Form & File Upload */}
        <div className="xl:col-span-5 space-y-6">
          <CyberCard>
            <div className="flex items-center justify-between mb-3">
              <div className="flex items-center gap-2">
                <Cpu className="w-4 h-4 text-indigo-300" />
                <h2 className="font-heading text-base font-medium">Flow Feature Inspection</h2>
              </div>
              <div className="flex gap-1.5 text-[11px]">
                {Object.keys(PRESETS).map((key) => (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setForm(PRESETS[key])}
                    className="px-2.5 py-1 rounded-full bg-white/[0.04] hover:bg-indigo-500/20 border border-white/10 capitalize"
                  >
                    {key}
                  </button>
                ))}
              </div>
            </div>
            <p className="text-[11px] text-muted-foreground mb-4">
              ML classifies based on flow metrics (packets, bytes, SYN ratio, entropy). To inspect an IP&apos;s live OS sockets, DNS, ports &amp; ASN/RDAP ownership, use <strong className="text-indigo-300">Threat Intelligence → Live IP Tracker</strong>.
            </p>

            <form onSubmit={runPrediction} className="grid grid-cols-2 gap-3 text-xs">
              {[
                ["src_ip", "Source IP", "text"],
                ["dst_ip", "Destination IP", "text"],
                ["dst_port", "Dest Port", "number"],
                ["protocol", "Protocol", "text"],
                ["packet_count", "Packet Count", "number"],
                ["src_bytes", "Source Bytes", "number"],
                ["syn_flag_ratio", "SYN Ratio (0-1)", "number"],
                ["payload_entropy", "Entropy (0-8)", "number"],
                ["failed_logins", "Failed Logins", "number"],
                ["unique_dst_ports", "Unique Ports", "number"],
              ].map(([key, label, type]) => (
                <div key={key}>
                  <label className="block text-muted-foreground mb-1">{label}</label>
                  <input
                    type={type}
                    step="any"
                    value={form[key]}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        [key]: type === "number" ? Number(e.target.value) : e.target.value,
                      })
                    }
                    className="w-full rounded-xl bg-white/[0.03] border border-white/10 px-3 py-2 text-foreground focus:outline-none focus:border-indigo-400"
                  />
                </div>
              ))}

              <div className="col-span-2 pt-2">
                <LiquidGlassButton
                  type="submit"
                  variant="primary"
                  withArrow
                  disabled={loading}
                  className="w-full"
                >
                  {loading ? "Running Hybrid ML Inference..." : "Analyze Flow with AI Engine"}
                </LiquidGlassButton>
              </div>
            </form>
          </CyberCard>

          <CyberCard>
            <h2 className="font-heading text-base font-medium mb-3">
              Batch Telemetry & Authorized PCAP Upload
            </h2>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <label className="cursor-pointer rounded-xl border border-dashed border-indigo-400/35 bg-indigo-500/[0.06] hover:bg-indigo-500/[0.12] p-4 flex flex-col items-center text-center gap-2 transition">
                <FileJson className="w-5 h-5 text-indigo-300" />
                <span className="text-xs font-medium text-foreground">Upload JSON Events</span>
                <span className="text-[11px] text-muted-foreground">Zeek / Suricata / Flow JSON</span>
                <input
                  type="file"
                  accept=".json,application/json"
                  className="hidden"
                  onChange={(e) => handleFileUpload(e, "json")}
                />
              </label>

              <label className="cursor-pointer rounded-xl border border-dashed border-purple-400/35 bg-purple-500/[0.06] hover:bg-purple-500/[0.12] p-4 flex flex-col items-center text-center gap-2 transition">
                <FileUp className="w-5 h-5 text-purple-300" />
                <span className="text-xs font-medium text-foreground">Upload Authorized PCAP</span>
                <span className="text-[11px] text-muted-foreground">Standard libpcap (.pcap)</span>
                <input
                  type="file"
                  accept=".pcap"
                  className="hidden"
                  onChange={(e) => handleFileUpload(e, "pcap")}
                />
              </label>
            </div>
            {error && <p className="mt-3 text-xs text-red-300">{error}</p>}
            {batchSummary && <p className="mt-3 text-xs text-emerald-300">{batchSummary}</p>}
          </CyberCard>
        </div>

        {/* Right: Prediction Result & Feature Explanations */}
        <div className="xl:col-span-7 space-y-6">
          <CyberCard critical={prediction?.severity === "Critical"}>
            {!prediction ? (
              <div className="py-16 text-center space-y-3">
                <Sparkles className="w-8 h-8 text-indigo-300 mx-auto opacity-80" />
                <h3 className="font-heading text-lg text-foreground">
                  Ready for Real-Time ML Classification
                </h3>
                <p className="text-xs text-muted-foreground max-w-md mx-auto">
                  Submit a flow vector, JSON batch, or authorized `.pcap` file to inspect real
                  ensemble probabilities, Isolation Forest anomaly score, and feature explanations.
                </p>
                {modelMeta && (
                  <p className="text-[11px] text-indigo-300">
                    Loaded: {modelMeta.model_name} v{modelMeta.model_version} (Validation Accuracy:{" "}
                    {(modelMeta.metrics?.ensemble_accuracy * 100).toFixed(2)}%)
                  </p>
                )}
              </div>
            ) : (
              <motion.div
                initial={{ opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                className="space-y-6"
              >
                <div className="flex flex-wrap items-start justify-between gap-4 border-b border-white/10 pb-4">
                  <div>
                    <span className="text-[11px] uppercase tracking-widest text-muted-foreground">
                      {prediction.model_name} v{prediction.model_version}
                    </span>
                    <h3 className="font-heading text-2xl font-semibold text-foreground mt-1 flex items-center gap-2">
                      <ShieldAlert
                        className={`w-6 h-6 ${
                          prediction.threat_category === "Normal"
                            ? "text-emerald-400"
                            : "text-red-400"
                        }`}
                      />
                      {prediction.detection_result}: {prediction.threat_category}
                    </h3>
                  </div>
                  <div className="text-right">
                    <span className="text-xs text-muted-foreground">Risk Score</span>
                    <div className="text-3xl font-heading font-semibold text-foreground">
                      {prediction.risk_score}
                      <span className="text-sm text-muted-foreground">/100</span>
                    </div>
                  </div>
                </div>

                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
                  <div className="rounded-xl bg-white/[0.03] p-3 border border-white/10">
                    <span className="text-muted-foreground">Confidence</span>
                    <p className="text-base font-semibold mt-1">
                      {(prediction.confidence * 100).toFixed(1)}%
                    </p>
                  </div>
                  <div className="rounded-xl bg-white/[0.03] p-3 border border-white/10">
                    <span className="text-muted-foreground">Severity</span>
                    <p className="text-base font-semibold mt-1">{prediction.severity}</p>
                  </div>
                  <div className="rounded-xl bg-white/[0.03] p-3 border border-white/10">
                    <span className="text-muted-foreground">Anomaly Status</span>
                    <p className="text-base font-semibold mt-1">
                      {prediction.is_anomaly ? "Anomalous" : "Nominal"}
                    </p>
                  </div>
                  <div className="rounded-xl bg-white/[0.03] p-3 border border-white/10">
                    <span className="text-muted-foreground">Inference Latency</span>
                    <p className="text-base font-semibold mt-1">{prediction.latency_ms} ms</p>
                  </div>
                </div>

                {/* Feature Explanations */}
                <div>
                  <h4 className="font-heading text-sm font-medium text-foreground mb-3">
                    Explainable Feature Attribution (vs Benign Baseline)
                  </h4>
                  <div className="space-y-2.5">
                    {prediction.explanations.map((exp) => {
                      const pct = Math.min(100, Math.round(exp.contribution_score * 45));
                      return (
                        <div key={exp.feature} className="space-y-1 text-xs">
                          <div className="flex items-center justify-between">
                            <span className="font-mono text-hero-sub">{exp.feature}</span>
                            <span className="text-muted-foreground">
                              val: <strong className="text-foreground">{exp.value}</strong> (mean{" "}
                              {exp.baseline_mean}, z={exp.z_score})
                            </span>
                          </div>
                          <div className="h-2 rounded-full bg-white/[0.06] overflow-hidden">
                            <motion.div
                              initial={{ width: 0 }}
                              animate={{ width: `${pct}%` }}
                              transition={{ duration: 0.5 }}
                              className={`h-full rounded-full ${
                                exp.direction === "elevated"
                                  ? "bg-gradient-to-r from-indigo-500 to-amber-400"
                                  : "bg-indigo-400"
                              }`}
                            />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>
              </motion.div>
            )}
          </CyberCard>

          {batchResults.length > 0 && (
            <CyberCard className="overflow-x-auto">
              <h3 className="font-heading text-base font-medium mb-3">
                Batch Upload Results ({batchResults.length} Flows Analyzed)
              </h3>
              <table className="w-full text-left text-xs">
                <thead className="border-b border-white/10 text-muted-foreground uppercase text-[11px]">
                  <tr>
                    <th className="py-2 pr-3">Flow</th>
                    <th className="py-2 pr-3">Category</th>
                    <th className="py-2 pr-3">Severity</th>
                    <th className="py-2 pr-3">Risk</th>
                    <th className="py-2">Inspect</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06]">
                  {batchResults.slice(0, 30).map((item, idx) => (
                    <tr key={idx} className="hover:bg-white/[0.02]">
                      <td className="py-2 pr-3 font-mono">
                        {item.event?.src_ip} → {item.event?.dst_ip}:{item.event?.dst_port}
                      </td>
                      <td className="py-2 pr-3">
                        <span
                          className={
                            item.prediction?.threat_category === "Normal"
                              ? "text-emerald-300"
                              : "text-red-300 font-medium"
                          }
                        >
                          {item.prediction?.threat_category}
                        </span>
                      </td>
                      <td className="py-2 pr-3">{item.prediction?.severity}</td>
                      <td className="py-2 pr-3 font-semibold">{item.prediction?.risk_score}</td>
                      <td className="py-2">
                        <button
                          type="button"
                          onClick={() => setPrediction(item.prediction)}
                          className="text-indigo-300 hover:underline"
                        >
                          View Details
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </CyberCard>
          )}
        </div>
      </div>
    </DashboardLayout>
  );
};
