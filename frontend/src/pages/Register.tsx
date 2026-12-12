import React, { useState } from "react";
import { motion } from "framer-motion";
import { AlertCircle, KeyRound, Mail, ShieldPlus, User } from "lucide-react";
import { Link, useNavigate } from "react-router-dom";
import { LiquidGlassButton } from "../components/LiquidGlassButton";
import { Navbar } from "../components/Navbar";
import { useAuth } from "../context/AuthContext";
import { useMode } from "../context/ModeContext";

export const Register: React.FC = () => {
  const { register } = useAuth();
  const { setDemoMode } = useMode();
  const navigate = useNavigate();

  const [fullName, setFullName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setSubmitting(true);
    try {
      await register(fullName, email, password);
      setDemoMode(false);
      navigate("/dashboard", { replace: true });
    } catch (err: any) {
      setError(
        err?.response?.data?.detail ||
          "Registration failed. Ensure the backend API is running and password is at least 8 characters."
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
                Create SOC Account
              </h1>
              <p className="text-xs text-muted-foreground mt-1">
                New accounts start with Viewer access until elevated by an Admin
              </p>
            </div>
            <span className="liquid-glass w-10 h-10 rounded-xl inline-flex items-center justify-center text-indigo-300">
              <ShieldPlus className="w-5 h-5" />
            </span>
          </div>

          {error && (
            <div className="mb-4 rounded-xl border border-red-500/40 bg-red-500/10 px-3.5 py-2.5 text-xs text-red-200 flex items-start gap-2">
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5 text-red-400" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-hero-sub mb-1.5">
                Full Name
              </label>
              <div className="relative">
                <User className="w-4 h-4 text-muted-foreground absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  required
                  minLength={2}
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Jordan Rivera"
                  className="w-full rounded-xl bg-white/[0.03] border border-white/10 pl-10 pr-4 py-2.5 text-sm text-foreground focus:outline-none focus:border-indigo-400"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-hero-sub mb-1.5">
                Work Email
              </label>
              <div className="relative">
                <Mail className="w-4 h-4 text-muted-foreground absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="jordan@organization.io"
                  className="w-full rounded-xl bg-white/[0.03] border border-white/10 pl-10 pr-4 py-2.5 text-sm text-foreground focus:outline-none focus:border-indigo-400"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-hero-sub mb-1.5">
                Password (min 8 chars)
              </label>
              <div className="relative">
                <KeyRound className="w-4 h-4 text-muted-foreground absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  type="password"
                  required
                  minLength={8}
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
              {submitting ? "Creating Account..." : "Register Account"}
            </LiquidGlassButton>
          </form>

          <p className="mt-6 text-center text-xs text-muted-foreground">
            Already registered?{" "}
            <Link to="/login" className="text-indigo-300 hover:text-indigo-200 font-medium">
              Login here
            </Link>
          </p>
        </motion.div>
      </div>
    </div>
  );
};
