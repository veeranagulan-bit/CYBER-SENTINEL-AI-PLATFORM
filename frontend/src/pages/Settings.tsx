import React, { useEffect, useState } from "react";
import { Bell, Cpu, KeyRound, ShieldCheck, Users } from "lucide-react";
import { CyberCard } from "../components/CyberCard";
import { DemoBanner } from "../components/DemoBanner";
import { LiquidGlassButton } from "../components/LiquidGlassButton";
import { useAuth } from "../context/AuthContext";
import { useMode } from "../context/ModeContext";
import { DashboardLayout } from "../layouts/DashboardLayout";
import { api } from "../services/api";
import { User, UserRole } from "../types";

export const Settings: React.FC = () => {
  const { user, refreshUser } = useAuth();
  const { isDemoMode } = useMode();

  const [fullName, setFullName] = useState(user?.full_name || "");
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [emailAlerts, setEmailAlerts] = useState(true);
  const [webhookUrl, setWebhookUrl] = useState("");
  const [threshold, setThreshold] = useState(0.62);
  const [autoAlerts, setAutoAlerts] = useState(true);
  const [users, setUsers] = useState<User[]>([]);
  const [auditLogs, setAuditLogs] = useState<any[]>([]);
  const [statusMsg, setStatusMsg] = useState("");

  useEffect(() => {
    setFullName(user?.full_name || "");
    if (isDemoMode || !user) return;

    api
      .get("/api/settings/system")
      .then((res) => {
        setThreshold(res.data.model_config?.anomaly_threshold ?? 0.62);
        setAutoAlerts(res.data.model_config?.auto_create_alerts ?? true);
        setEmailAlerts(res.data.notification_preferences?.email_critical_alerts ?? true);
        setWebhookUrl(res.data.notification_preferences?.webhook_url ?? "");
      })
      .catch(() => {});

    if (user.role === "Admin") {
      api.get<User[]>("/api/auth/users").then((res) => setUsers(res.data)).catch(() => {});
    }
    if (user.role === "Admin" || user.role === "Security Analyst") {
      api.get("/api/settings/audit-logs").then((res) => setAuditLogs(res.data)).catch(() => {});
    }
  }, [user, isDemoMode]);

  const saveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    setStatusMsg("");
    try {
      await api.put("/api/auth/profile", { full_name: fullName });
      await refreshUser();
      setStatusMsg("Profile updated.");
    } catch (err: any) {
      setStatusMsg(err?.response?.data?.detail || "Failed to update profile.");
    }
  };

  const changePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setStatusMsg("");
    try {
      await api.post("/api/auth/change-password", {
        current_password: currentPassword,
        new_password: newPassword,
      });
      setCurrentPassword("");
      setNewPassword("");
      setStatusMsg("Password updated.");
    } catch (err: any) {
      setStatusMsg(err?.response?.data?.detail || "Password update failed.");
    }
  };

  const saveNotifications = async (e: React.FormEvent) => {
    e.preventDefault();
    setStatusMsg("");
    try {
      await api.put("/api/settings/notifications", {
        email_critical_alerts: emailAlerts,
        webhook_url: webhookUrl,
      });
      setStatusMsg("Notification settings saved.");
    } catch {
      setStatusMsg("Unable to save notifications.");
    }
  };

  const saveModelConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    setStatusMsg("");
    try {
      await api.put("/api/settings/model-config", {
        anomaly_threshold: threshold,
        auto_create_alerts: autoAlerts,
      });
      setStatusMsg("Model threshold configuration updated.");
    } catch (err: any) {
      setStatusMsg(err?.response?.data?.detail || "Admin role required to modify model config.");
    }
  };

  const updateUserRole = async (email: string, role: UserRole) => {
    setStatusMsg("");
    try {
      await api.patch(`/api/auth/users/${encodeURIComponent(email)}/role`, { role });
      setUsers((prev) => prev.map((u) => (u.email === email ? { ...u, role } : u)));
      setStatusMsg(`Updated ${email} role to ${role}.`);
    } catch (err: any) {
      setStatusMsg(err?.response?.data?.detail || "Failed to change role.");
    }
  };

  return (
    <DashboardLayout
      title="User Management & System Settings"
      subtitle="Backend-enforced RBAC roles (Admin, Security Analyst, Viewer), security config, and audit logs"
    >
      <DemoBanner />
      {statusMsg && (
        <div className="mb-5 rounded-xl border border-indigo-400/35 bg-indigo-500/15 px-4 py-2.5 text-xs text-indigo-200">
          {statusMsg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
        {/* Profile */}
        <CyberCard>
          <h2 className="font-heading text-base font-medium mb-4 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-indigo-300" />
            Profile Settings
          </h2>
          <form onSubmit={saveProfile} className="space-y-3 text-xs">
            <div>
              <label className="block text-muted-foreground mb-1">Display Name</label>
              <input
                type="text"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                disabled={isDemoMode}
                className="w-full rounded-xl bg-white/[0.03] border border-white/10 px-3 py-2 text-foreground"
              />
            </div>
            <div>
              <label className="block text-muted-foreground mb-1">Assigned Role</label>
              <input
                type="text"
                disabled
                value={user?.role || "Demo Viewer"}
                className="w-full rounded-xl bg-white/[0.02] border border-white/10 px-3 py-2 text-indigo-300"
              />
            </div>
            {!isDemoMode && (
              <LiquidGlassButton type="submit" size="sm" variant="primary">
                Save Profile
              </LiquidGlassButton>
            )}
          </form>
        </CyberCard>

        {/* Password */}
        <CyberCard>
          <h2 className="font-heading text-base font-medium mb-4 flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-purple-300" />
            Password Security
          </h2>
          <form onSubmit={changePassword} className="space-y-3 text-xs">
            <input
              type="password"
              placeholder="Current password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              disabled={isDemoMode}
              className="w-full rounded-xl bg-white/[0.03] border border-white/10 px-3 py-2 text-foreground"
            />
            <input
              type="password"
              placeholder="New password (min 8 chars)"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              disabled={isDemoMode}
              className="w-full rounded-xl bg-white/[0.03] border border-white/10 px-3 py-2 text-foreground"
            />
            {!isDemoMode && (
              <LiquidGlassButton type="submit" size="sm" variant="secondary">
                Update Password
              </LiquidGlassButton>
            )}
          </form>
        </CyberCard>

        {/* Notifications */}
        <CyberCard>
          <h2 className="font-heading text-base font-medium mb-4 flex items-center gap-2">
            <Bell className="w-4 h-4 text-amber-300" />
            Notification Settings
          </h2>
          <form onSubmit={saveNotifications} className="space-y-3 text-xs">
            <label className="flex items-center gap-2 text-hero-sub cursor-pointer">
              <input
                type="checkbox"
                checked={emailAlerts}
                onChange={(e) => setEmailAlerts(e.target.checked)}
                disabled={isDemoMode}
              />
              Notify on Critical Alerts
            </label>
            <input
              type="url"
              placeholder="SOC Webhook URL (optional)"
              value={webhookUrl}
              onChange={(e) => setWebhookUrl(e.target.value)}
              disabled={isDemoMode}
              className="w-full rounded-xl bg-white/[0.03] border border-white/10 px-3 py-2 text-foreground"
            />
            {!isDemoMode && (
              <LiquidGlassButton type="submit" size="sm" variant="secondary">
                Save Notifications
              </LiquidGlassButton>
            )}
          </form>
        </CyberCard>

        {/* Model Config */}
        <CyberCard>
          <h2 className="font-heading text-base font-medium mb-4 flex items-center gap-2">
            <Cpu className="w-4 h-4 text-emerald-400" />
            ML Engine Configuration (Admin Only)
          </h2>
          <form onSubmit={saveModelConfig} className="space-y-3 text-xs">
            <div>
              <label className="block text-muted-foreground mb-1">
                Anomaly Threshold: <strong>{threshold}</strong>
              </label>
              <input
                type="range"
                min="0.2"
                max="0.9"
                step="0.02"
                value={threshold}
                onChange={(e) => setThreshold(Number(e.target.value))}
                disabled={isDemoMode || user?.role !== "Admin"}
                className="w-full"
              />
            </div>
            <label className="flex items-center gap-2 text-hero-sub cursor-pointer">
              <input
                type="checkbox"
                checked={autoAlerts}
                onChange={(e) => setAutoAlerts(e.target.checked)}
                disabled={isDemoMode || user?.role !== "Admin"}
              />
              Auto-generate SOC alerts on ML detections
            </label>
            {!isDemoMode && user?.role === "Admin" && (
              <LiquidGlassButton type="submit" size="sm" variant="primary">
                Apply Model Settings
              </LiquidGlassButton>
            )}
          </form>
        </CyberCard>
      </div>

      {/* Admin User Management */}
      {!isDemoMode && user?.role === "Admin" && (
        <CyberCard className="mb-6 overflow-x-auto">
          <h2 className="font-heading text-base font-medium mb-4 flex items-center gap-2">
            <Users className="w-4 h-4 text-indigo-300" />
            User Role Management (Backend RBAC)
          </h2>
          <table className="w-full text-left text-xs">
            <thead className="border-b border-white/10 text-muted-foreground uppercase text-[11px]">
              <tr>
                <th className="py-2.5 pr-4">Name</th>
                <th className="py-2.5 pr-4">Email</th>
                <th className="py-2.5 pr-4">Role</th>
                <th className="py-2.5">Change Role</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {users.map((u) => (
                <tr key={u.email}>
                  <td className="py-2.5 pr-4">{u.full_name}</td>
                  <td className="py-2.5 pr-4 font-mono">{u.email}</td>
                  <td className="py-2.5 pr-4 text-indigo-300">{u.role}</td>
                  <td className="py-2.5">
                    <select
                      value={u.role}
                      onChange={(e) => updateUserRole(u.email, e.target.value as UserRole)}
                      className="rounded-lg bg-[#0e0b22] border border-white/10 px-2.5 py-1 text-xs"
                    >
                      <option value="Admin">Admin</option>
                      <option value="Security Analyst">Security Analyst</option>
                      <option value="Viewer">Viewer</option>
                    </select>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </CyberCard>
      )}

      {/* Audit Logs */}
      {!isDemoMode && (user?.role === "Admin" || user?.role === "Security Analyst") && (
        <CyberCard className="overflow-x-auto">
          <h2 className="font-heading text-base font-medium mb-4">Security Audit Logs</h2>
          {auditLogs.length === 0 ? (
            <p className="text-xs text-muted-foreground">No audit events logged yet.</p>
          ) : (
            <table className="w-full text-left text-xs">
              <thead className="border-b border-white/10 text-muted-foreground uppercase text-[11px]">
                <tr>
                  <th className="py-2 pr-4">Timestamp</th>
                  <th className="py-2 pr-4">Actor</th>
                  <th className="py-2 pr-4">Action</th>
                  <th className="py-2 pr-4">Resource</th>
                  <th className="py-2">Details</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-white/[0.06]">
                {auditLogs.slice(0, 25).map((log, i) => (
                  <tr key={i}>
                    <td className="py-2 pr-4 font-mono text-muted-foreground">
                      {log.timestamp?.replace("T", " ").slice(0, 19)}
                    </td>
                    <td className="py-2 pr-4">{log.actor_email}</td>
                    <td className="py-2 pr-4 text-indigo-300 font-mono">{log.action}</td>
                    <td className="py-2 pr-4 font-mono">{log.resource}</td>
                    <td className="py-2 text-muted-foreground">{log.details}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </CyberCard>
      )}
    </DashboardLayout>
  );
};
