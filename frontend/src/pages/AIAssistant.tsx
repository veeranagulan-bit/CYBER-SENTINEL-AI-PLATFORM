import React, { useEffect, useState } from "react";
import { Bot, Send, ShieldCheck } from "lucide-react";
import { CyberCard } from "../components/CyberCard";
import { DemoBanner } from "../components/DemoBanner";
import { LiquidGlassButton } from "../components/LiquidGlassButton";
import { useMode } from "../context/ModeContext";
import { DashboardLayout } from "../layouts/DashboardLayout";
import { api } from "../services/api";
import { DEMO_ALERTS } from "../services/demoData";
import { SecurityAlert } from "../types";

export const AIAssistant: React.FC = () => {
  const { isDemoMode } = useMode();
  const [alerts, setAlerts] = useState<SecurityAlert[]>(isDemoMode ? DEMO_ALERTS : []);
  const [selectedAlertId, setSelectedAlertId] = useState<string>(
    isDemoMode ? DEMO_ALERTS[0].alert_id : ""
  );
  const [question, setQuestion] = useState(
    "Explain why this alert triggered, its potential impact, and recommended defensive steps."
  );
  const [engineMode, setEngineMode] = useState(
    "Rule-Based Analyst Engine (No External LLM Configured)"
  );
  const [analysis, setAnalysis] = useState<any>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (isDemoMode) {
      setAlerts(DEMO_ALERTS);
      setSelectedAlertId(DEMO_ALERTS[0].alert_id);
      return;
    }
    api.get("/api/assistant/status").then((res) => setEngineMode(res.data.engine_mode)).catch(() => {});
    api
      .get<SecurityAlert[]>("/api/alerts")
      .then((res) => {
        setAlerts(res.data);
        if (res.data[0]) setSelectedAlertId(res.data[0].alert_id);
      })
      .catch(() => setAlerts([]));
  }, [isDemoMode]);

  const runAnalysis = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    if (isDemoMode) {
      const target = DEMO_ALERTS.find((a) => a.alert_id === selectedAlertId) || DEMO_ALERTS[0];
      setAnalysis({
        engine_mode: "Rule-Based Analyst Engine (DEMO MODE Sample Context)",
        context_id: target.alert_id,
        summary: `Contextual analysis for ${target.alert_id} (${target.attack_type})`,
        why_triggered: `Triggered by ${target.model_name} with risk score ${target.risk_score}/100 and severity ${target.severity}.`,
        attack_meaning: `${target.attack_type} indicates suspicious high-risk network behavior targeting ${target.dst_ip}:${target.dst_port}.`,
        suspicious_indicators: [
          `Source IP: ${target.src_ip}`,
          `Destination: ${target.dst_ip}:${target.dst_port}`,
          ...(target.explanations || []).map((ex) => `${ex.feature}=${ex.value} (z=${ex.z_score})`),
        ],
        potential_impact: "Service degradation, credential probing, or unauthorized data transfer if unmitigated.",
        recommended_steps: [
          "Validate observed flow indicators in Network Monitoring.",
          "Escalate to an Incident and assign an investigator.",
          "Request Admin authorization before applying perimeter containment.",
        ],
      });
      setLoading(false);
      return;
    }

    try {
      const res = await api.post("/api/assistant/analyze", {
        question,
        alert_id: selectedAlertId || undefined,
      });
      setAnalysis(res.data);
    } catch {
      setAnalysis(null);
    } finally {
      setLoading(false);
    }
  };

  return (
    <DashboardLayout
      title="AI Security Assistant"
      subtitle="Context-grounded alert explanation, threat meaning, and defensive investigation steps"
    >
      <DemoBanner />

      <div className="mb-5 rounded-xl border border-indigo-400/25 bg-indigo-500/[0.08] px-4 py-2.5 flex items-center justify-between text-xs">
        <div className="flex items-center gap-2 text-indigo-200">
          <Bot className="w-4 h-4" />
          <span>Active Engine: <strong>{engineMode}</strong></span>
        </div>
        <span className="text-muted-foreground hidden sm:inline">
          Uses real stored alert & feature context
        </span>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <CyberCard className="lg:col-span-5 space-y-4">
          <h2 className="font-heading text-base font-medium">Select Alert Context</h2>
          <form onSubmit={runAnalysis} className="space-y-4 text-xs">
            <div>
              <label className="block text-muted-foreground mb-1.5">Target Security Alert</label>
              <select
                value={selectedAlertId}
                onChange={(e) => setSelectedAlertId(e.target.value)}
                className="w-full rounded-xl bg-[#0e0b22] border border-white/10 px-3 py-2.5 text-foreground"
              >
                {alerts.length === 0 ? (
                  <option value="">No alerts available yet</option>
                ) : (
                  alerts.map((a) => (
                    <option key={a.alert_id} value={a.alert_id}>
                      {a.alert_id} — {a.attack_type} ({a.src_ip}, Risk {a.risk_score})
                    </option>
                  ))
                )}
              </select>
            </div>

            <div>
              <label className="block text-muted-foreground mb-1.5">Analyst Inquiry</label>
              <textarea
                rows={4}
                value={question}
                onChange={(e) => setQuestion(e.target.value)}
                className="w-full rounded-xl bg-white/[0.03] border border-white/10 p-3 text-foreground focus:outline-none focus:border-indigo-400"
              />
            </div>

            <LiquidGlassButton type="submit" variant="primary" disabled={loading} className="w-full">
              <Send className="w-4 h-4" />
              {loading ? "Analyzing Context..." : "Generate Investigation Brief"}
            </LiquidGlassButton>
          </form>
        </CyberCard>

        <CyberCard className="lg:col-span-7">
          {!analysis ? (
            <div className="py-16 text-center text-sm text-muted-foreground">
              Select an alert and click <strong>Generate Investigation Brief</strong> to review structured threat guidance.
            </div>
          ) : (
            <div className="space-y-4 text-xs">
              <div className="border-b border-white/10 pb-3">
                <span className="text-[11px] text-indigo-300">{analysis.engine_mode}</span>
                <h3 className="font-heading text-lg font-medium text-foreground mt-1">
                  {analysis.summary}
                </h3>
              </div>

              <div>
                <h4 className="font-semibold text-hero-sub uppercase tracking-wider text-[11px] mb-1">
                  Why Alert Triggered
                </h4>
                <p className="text-foreground leading-relaxed">{analysis.why_triggered}</p>
              </div>

              <div>
                <h4 className="font-semibold text-hero-sub uppercase tracking-wider text-[11px] mb-1">
                  Attack Category Meaning
                </h4>
                <p className="text-hero-sub leading-relaxed">{analysis.attack_meaning}</p>
              </div>

              <div>
                <h4 className="font-semibold text-hero-sub uppercase tracking-wider text-[11px] mb-1.5">
                  Suspicious Indicators
                </h4>
                <div className="flex flex-wrap gap-2">
                  {(analysis.suspicious_indicators || []).map((ind: string, idx: number) => (
                    <span
                      key={idx}
                      className="px-2.5 py-1 rounded-full bg-white/[0.04] border border-white/10 font-mono text-[11px]"
                    >
                      {ind}
                    </span>
                  ))}
                </div>
              </div>

              <div>
                <h4 className="font-semibold text-hero-sub uppercase tracking-wider text-[11px] mb-1">
                  Potential Impact
                </h4>
                <p className="text-amber-200/90 leading-relaxed">{analysis.potential_impact}</p>
              </div>

              <div>
                <h4 className="font-semibold text-hero-sub uppercase tracking-wider text-[11px] mb-1.5 flex items-center gap-1.5">
                  <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                  Recommended Defensive Steps
                </h4>
                <ol className="space-y-1.5 list-decimal list-inside text-foreground">
                  {(analysis.recommended_steps || []).map((step: string, i: number) => (
                    <li key={i}>{step}</li>
                  ))}
                </ol>
              </div>
            </div>
          )}
        </CyberCard>
      </div>
    </DashboardLayout>
  );
};
