import React, { useCallback, useEffect, useState } from "react";
import { CheckCircle2, Flame, MessageSquarePlus, Plus, Shield } from "lucide-react";
import { CyberCard } from "../components/CyberCard";
import { DemoBanner } from "../components/DemoBanner";
import { LiquidGlassButton } from "../components/LiquidGlassButton";
import { useAuth } from "../context/AuthContext";
import { useMode } from "../context/ModeContext";
import { DashboardLayout } from "../layouts/DashboardLayout";
import { api } from "../services/api";
import { DEMO_INCIDENTS } from "../services/demoData";
import { IncidentStage, SecurityIncident } from "../types";

const STAGES: IncidentStage[] = [
  "NEW",
  "ACKNOWLEDGED",
  "INVESTIGATING",
  "CONTAINED",
  "RESOLVED",
];

export const Incidents: React.FC = () => {
  const { isDemoMode } = useMode();
  const { user } = useAuth();
  const [incidents, setIncidents] = useState<SecurityIncident[]>(
    isDemoMode ? DEMO_INCIDENTS : []
  );
  const [selected, setSelected] = useState<SecurityIncident | null>(
    isDemoMode ? DEMO_INCIDENTS[0] : null
  );
  const [noteText, setNoteText] = useState("");
  const [resolutionText, setResolutionText] = useState("");
  const [feedback, setFeedback] = useState("");
  const [showCreate, setShowCreate] = useState(false);
  const [newTitle, setNewTitle] = useState("");
  const [newSeverity, setNewSeverity] = useState<"Critical" | "High" | "Medium" | "Low">("High");

  const loadIncidents = useCallback(async () => {
    if (isDemoMode) {
      setIncidents(DEMO_INCIDENTS);
      setSelected((prev) => prev || DEMO_INCIDENTS[0]);
      return;
    }
    try {
      const res = await api.get<SecurityIncident[]>("/api/incidents");
      setIncidents(res.data);
      if (res.data.length > 0) {
        setSelected((prev) => {
          if (!prev) return res.data[0];
          return res.data.find((i) => i.incident_id === prev.incident_id) || res.data[0];
        });
      }
    } catch {
      setIncidents([]);
    }
  }, [isDemoMode]);

  useEffect(() => {
    loadIncidents();
  }, [loadIncidents]);

  const handleTransition = async (stage: IncidentStage) => {
    if (!selected) return;
    setFeedback("");
    if (isDemoMode) {
      setFeedback("DEMO MODE: Switch to Live Mode to persist incident lifecycle transitions.");
      return;
    }
    try {
      const res = await api.patch(`/api/incidents/${selected.incident_id}/transition`, {
        status: stage,
        resolution_details: stage === "RESOLVED" ? resolutionText : undefined,
      });
      setSelected(res.data);
      loadIncidents();
      setFeedback(`Incident ${selected.incident_id} moved to ${stage}.`);
    } catch (err: any) {
      setFeedback(err?.response?.data?.detail || "Transition denied by backend RBAC policy.");
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected || !noteText.trim()) return;
    setFeedback("");
    if (isDemoMode) {
      setFeedback("DEMO MODE: Notes are read-only in sample demo mode.");
      return;
    }
    try {
      const res = await api.post(`/api/incidents/${selected.incident_id}/notes`, {
        note: noteText,
      });
      setSelected(res.data);
      setNoteText("");
      loadIncidents();
    } catch (err: any) {
      setFeedback(err?.response?.data?.detail || "Unable to add note.");
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTitle.trim()) return;
    setFeedback("");
    if (isDemoMode) {
      setFeedback("DEMO MODE: Switch to Live Mode to create incidents.");
      return;
    }
    try {
      const res = await api.post("/api/incidents", {
        title: newTitle,
        severity: newSeverity,
      });
      setShowCreate(false);
      setNewTitle("");
      setSelected(res.data);
      loadIncidents();
    } catch (err: any) {
      setFeedback(err?.response?.data?.detail || "Failed to create incident.");
    }
  };

  const canModify = !isDemoMode && (user?.role === "Admin" || user?.role === "Security Analyst");

  return (
    <DashboardLayout
      title="Incident Management"
      subtitle="Lifecycle orchestration: NEW → ACKNOWLEDGED → INVESTIGATING → CONTAINED → RESOLVED"
    >
      <DemoBanner />

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left List */}
        <div className="lg:col-span-4 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="font-heading text-base font-medium">Active & Historical Incidents</h2>
            {canModify && (
              <button
                type="button"
                onClick={() => setShowCreate(!showCreate)}
                className="inline-flex items-center gap-1 text-xs px-3 py-1.5 rounded-full bg-indigo-500/20 hover:bg-indigo-500/30 text-indigo-200"
              >
                <Plus className="w-3.5 h-3.5" />
                New
              </button>
            )}
          </div>

          {showCreate && (
            <CyberCard>
              <form onSubmit={handleCreate} className="space-y-3 text-xs">
                <input
                  type="text"
                  required
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                  placeholder="Incident title..."
                  className="w-full rounded-xl bg-white/[0.03] border border-white/10 px-3 py-2 text-foreground"
                />
                <select
                  value={newSeverity}
                  onChange={(e) => setNewSeverity(e.target.value as any)}
                  className="w-full rounded-xl bg-[#0e0b22] border border-white/10 px-3 py-2 text-foreground"
                >
                  <option value="Critical">Critical</option>
                  <option value="High">High</option>
                  <option value="Medium">Medium</option>
                  <option value="Low">Low</option>
                </select>
                <LiquidGlassButton type="submit" size="sm" variant="primary" className="w-full">
                  Open Incident
                </LiquidGlassButton>
              </form>
            </CyberCard>
          )}

          {incidents.length === 0 ? (
            <CyberCard className="text-xs text-muted-foreground py-10 text-center">
              No incidents recorded yet. Escalate an alert from the Security Alerts page.
            </CyberCard>
          ) : (
            <div className="space-y-3">
              {incidents.map((inc) => (
                <CyberCard
                  key={inc.incident_id}
                  critical={inc.severity === "Critical"}
                  onClick={() => setSelected(inc)}
                  className={
                    selected?.incident_id === inc.incident_id
                      ? "border-indigo-400/60 bg-indigo-500/10"
                      : ""
                  }
                >
                  <div className="flex items-center justify-between text-xs mb-1">
                    <span className="font-mono text-indigo-300">{inc.incident_id}</span>
                    <span className="px-2 py-0.5 rounded-full text-[10px] bg-white/[0.06] font-semibold">
                      {inc.status}
                    </span>
                  </div>
                  <p className="text-sm font-medium text-foreground">{inc.title}</p>
                  <p className="text-[11px] text-muted-foreground mt-1">
                    Analyst: {inc.assigned_analyst} • {inc.severity}
                  </p>
                </CyberCard>
              ))}
            </div>
          )}
        </div>

        {/* Right Detail */}
        <div className="lg:col-span-8">
          {!selected ? (
            <CyberCard className="py-16 text-center text-sm text-muted-foreground">
              Select an incident to inspect evidence, timeline, and containment stages.
            </CyberCard>
          ) : (
            <CyberCard className="space-y-6">
              <div className="flex flex-wrap items-start justify-between gap-4 border-b border-white/10 pb-4">
                <div>
                  <div className="flex items-center gap-2 text-xs font-mono text-indigo-300">
                    <Flame className="w-4 h-4 text-amber-400" />
                    {selected.incident_id} • {selected.severity}
                  </div>
                  <h2 className="font-heading text-xl font-medium text-foreground mt-1">
                    {selected.title}
                  </h2>
                  <p className="text-xs text-muted-foreground mt-1">
                    Assigned Analyst: {selected.assigned_analyst}
                  </p>
                </div>
                <span className="px-3 py-1 rounded-full text-xs font-semibold bg-indigo-500/20 text-indigo-200 border border-indigo-400/40">
                  {selected.status}
                </span>
              </div>

              {/* Stage Progress Stepper */}
              <div>
                <p className="text-xs text-muted-foreground mb-2.5">
                  Incident Workflow Progression (Containment requires Admin approval)
                </p>
                <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
                  {STAGES.map((stage) => {
                    const active = selected.status === stage;
                    return (
                      <button
                        key={stage}
                        type="button"
                        onClick={() => handleTransition(stage)}
                        className={`px-2.5 py-2 rounded-xl text-[11px] font-semibold border transition ${
                          active
                            ? "bg-indigo-500/30 border-indigo-400 text-white"
                            : "bg-white/[0.02] border-white/10 text-hero-sub hover:bg-white/[0.06]"
                        }`}
                      >
                        {stage}
                      </button>
                    );
                  })}
                </div>
                {feedback && <p className="mt-2.5 text-xs text-amber-300">{feedback}</p>}
              </div>

              {/* Evidence & Resolution */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="rounded-xl bg-white/[0.02] border border-white/10 p-4">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-hero-sub mb-2 flex items-center gap-1.5">
                    <Shield className="w-3.5 h-3.5 text-indigo-300" />
                    Evidence Artifacts
                  </h3>
                  {selected.evidence.length === 0 ? (
                    <p className="text-xs text-muted-foreground">No evidence attached yet.</p>
                  ) : (
                    <ul className="space-y-1.5 text-xs text-hero-sub list-disc list-inside">
                      {selected.evidence.map((ev, i) => (
                        <li key={i}>{ev}</li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="rounded-xl bg-white/[0.02] border border-white/10 p-4">
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-hero-sub mb-2 flex items-center gap-1.5">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    Resolution Details
                  </h3>
                  <textarea
                    rows={3}
                    value={resolutionText || selected.resolution_details}
                    onChange={(e) => setResolutionText(e.target.value)}
                    placeholder="Document root cause and mitigation before resolving..."
                    className="w-full rounded-lg bg-white/[0.03] border border-white/10 p-2 text-xs text-foreground focus:outline-none focus:border-indigo-400"
                  />
                </div>
              </div>

              {/* Timeline & Investigation Notes */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-hero-sub mb-2">
                    Audit Timeline
                  </h3>
                  <div className="space-y-2 max-h-48 overflow-y-auto pr-1 text-xs">
                    {selected.timeline.map((t, i) => (
                      <div
                        key={i}
                        className="rounded-lg bg-white/[0.02] border border-white/[0.06] p-2.5"
                      >
                        <div className="flex justify-between text-[11px] text-indigo-300 font-mono">
                          <span>{t.stage}</span>
                          <span>{t.timestamp?.slice(11, 19)}</span>
                        </div>
                        <p className="text-hero-sub mt-1">{t.message}</p>
                        <p className="text-[10px] text-muted-foreground">{t.actor}</p>
                      </div>
                    ))}
                  </div>
                </div>

                <div>
                  <h3 className="text-xs font-semibold uppercase tracking-wider text-hero-sub mb-2">
                    Investigation Notes
                  </h3>
                  <div className="space-y-2 max-h-32 overflow-y-auto pr-1 text-xs mb-3">
                    {selected.notes.length === 0 ? (
                      <p className="text-muted-foreground">No analyst notes logged yet.</p>
                    ) : (
                      selected.notes.map((n, i) => (
                        <div key={i} className="rounded-lg bg-white/[0.025] p-2.5">
                          <p className="text-foreground">{n.text}</p>
                          <p className="text-[10px] text-muted-foreground mt-1">
                            {n.author} • {n.timestamp?.slice(11, 19)}
                          </p>
                        </div>
                      ))
                    )}
                  </div>
                  <form onSubmit={handleAddNote} className="flex gap-2">
                    <input
                      type="text"
                      value={noteText}
                      onChange={(e) => setNoteText(e.target.value)}
                      placeholder="Add investigation note..."
                      className="flex-1 rounded-xl bg-white/[0.03] border border-white/10 px-3 py-1.5 text-xs text-foreground"
                    />
                    <button
                      type="submit"
                      className="px-3 py-1.5 rounded-xl bg-indigo-500/20 hover:bg-indigo-500/30 text-indigo-200 text-xs inline-flex items-center gap-1"
                    >
                      <MessageSquarePlus className="w-3.5 h-3.5" />
                      Add
                    </button>
                  </form>
                </div>
              </div>
            </CyberCard>
          )}
        </div>
      </div>
    </DashboardLayout>
  );
};
