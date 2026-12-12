import React, { useState } from "react";
import { motion } from "framer-motion";
import { AlertCircle, KeyRound, Lock, Mail, Play } from "lucide-react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { LiquidGlassButton } from "../components/LiquidGlassButton";
import { Navbar } from "../components/Navbar";
import { useAuth } from "../context/AuthContext";
import { useMode } from "../context/ModeContext";

const ROLE_CREDENTIALS = [
  { role: "Admin", email: "admin@cybersentinel.ai", pass: "SentinelAdmin!2026" },
  { role: "Security Analyst", email: "analyst@cybersentinel.ai", pass: "SentinelAnalyst!2026" },
  { role: "Viewer", email: "viewer@cybersentinel.ai", pass: "SentinelViewer!2026" },
];

export const Login: React.FC = () => {
  const { login } = useAuth();
  const { setDemoMode, backendOnline } = useMode();
  const navigate = useNavigate();
  const location = useLocation();
  const redirectTo = (location.state as { from?: string } | null)?.from || "/dashboard";

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      await login(email, password);
      setDemoMode(false);
      navigate(redirectTo, { replace: true });
    } catch (err: any) {
      setError(
        err?.response?.data?.detail ||
          "Unable to authenticate. Ensure the backend service is running and credentials are valid."
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-background text-foreground flex flex-col">
      <Navbar />
      <div className="flex-1 flex items-center justify-center px-6 py-12 relative">
        <div className="hero-blur opacity-50" aria-hidden="true" />

        <motion.div
          initial={{ opacity: 0, y: 16 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.45 }}
          className="relative z-10 w-full max-w-md cyber-card p-8"
        >
          <div className="flex items-center justify-between mb-6">
            <div>
              <h1 className="font-heading text-2xl font-medium text-foreground">
                SOC Authentication
              </h1>
              <p className="text-xs text-muted-foreground mt-1">
                Sign in with your verified Cyber Sentinel AI credentials
              </p>
            </div>
            <span className="liquid-glass w-10 h-10 rounded-xl inline-flex items-center justify-center text-indigo-300">
              <Lock className="w-5 h-5" />
            </span>
          </div>

          {!backendOnline && (
            <div className="mb-4 rounded-xl border border-amber-500/35 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-200">
              Backend API is currently unreachable. Start FastAPI on port 8000 for live JWT auth, or explore Sample Demo Mode below.
            </div>
          )}

          {error && (
            <div className="mb-4 rounded-xl border border-red-500/40 bg-red-500/10 px-3.5 py-2.5 text-xs text-red-200 flex items-start gap-2">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-red-400" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-hero-sub mb-1.5">
                Email Address
              </label>
              <div className="relative">
                <Mail className="w-4 h-4 text-muted-foreground absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="analyst@cybersentinel.ai"
                  className="w-full rounded-xl bg-white/[0.03] border border-white/10 pl-10 pr-4 py-2.5 text-sm text-foreground focus:outline-none focus:border-indigo-400"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-hero-sub mb-1.5">
                Password
              </label>
              <div className="relative">
                <KeyRound className="w-4 h-4 text-muted-foreground absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="••••••••••••"
                  className="w-full rounded-xl bg-white/[0.03] border border-white/10 pl-10 pr-4 py-2.5 text-sm text-foreground focus:outline-none focus:border-indigo-400"
                />
              </div>
            </div>

            <LiquidGlassButton
              type="submit"
              variant="primary"
              withArrow
              disabled={submitting}
              className="w-full"
            >
              {submitting ? "Authenticating..." : "Sign In to SOC Console"}
            </LiquidGlassButton>
          </form>

          <div className="mt-5 pt-5 border-t border-white/10 space-y-3">
            <LiquidGlassButton
              type="button"
              variant="secondary"
              onClick={() => {
                setDemoMode(true);
                navigate("/dashboard");
              }}
              className="w-full"
            >
              <Play className="w-4 h-4 text-amber-300" />
              View Live Demo (Sample Data)
            </LiquidGlassButton>

            <div className="rounded-xl bg-white/[0.02] border border-white/10 p-3">
              <p className="text-[11px] font-medium text-hero-sub mb-2">
                Seeded Local RBAC Accounts (click to autofill):
              </p>
              <div className="space-y-1.5">
                {ROLE_CREDENTIALS.map((cred) => (
                  <button
                    key={cred.role}
                    type="button"
                    onClick={() => {
                      setEmail(cred.email);
                      setPassword(cred.pass);
                    }}
                    className="w-full text-left text-[11px] px-2.5 py-1.5 rounded-lg hover:bg-white/[0.06] flex items-center justify-between text-muted-foreground hover:text-white transition"
                  >
                    <span className="font-medium text-indigo-300">{cred.role}</span>
                    <span className="font-mono">{cred.email}</span>
                  </button>
                ))}
              </div>
            </div>

            <p className="text-center text-xs text-muted-foreground">
              Need a new analyst account?{" "}
              <Link to="/register" className="text-indigo-300 hover:text-indigo-200 font-medium">
                Sign Up
              </Link>
            </p>
          </div>
        </motion.div>
      </div>
    </div>
  );
};
