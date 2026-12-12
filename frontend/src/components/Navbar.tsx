import React, { useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  Activity,
  ChevronDown,
  Cpu,
  LayoutDashboard,
  LogOut,
  Menu,
  Network,
  ShieldAlert,
  Sparkles,
  X,
} from "lucide-react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { useMode } from "../context/ModeContext";

export const CyberSentinelLogo: React.FC = () => (
  <Link to="/" className="inline-flex items-center gap-2.5 group shrink-0" aria-label="Cyber Sentinel AI Home">
    <svg
      width="32"
      height="32"
      viewBox="0 0 36 36"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className="h-8 w-8 shrink-0 transition-transform duration-300 group-hover:scale-105"
    >
      <defs>
        <linearGradient id="csShieldGrad" x1="4" y1="4" x2="32" y2="32" gradientUnits="userSpaceOnUse">
          <stop stopColor="#6366F1" />
          <stop offset="0.55" stopColor="#A855F7" />
          <stop offset="1" stopColor="#FCD34D" />
        </linearGradient>
      </defs>
      <path
        d="M18 3L5.5 8.2V17.4C5.5 25.1 10.8 31.6 18 33.5C25.2 31.6 30.5 25.1 30.5 17.4V8.2L18 3Z"
        fill="rgba(99,102,241,0.14)"
        stroke="url(#csShieldGrad)"
        strokeWidth="1.7"
      />
      <circle cx="18" cy="17.5" r="3.2" stroke="#A5B4FC" strokeWidth="1.5" />
      <path d="M18 10.5V14.2M18 20.8V24.5M11.5 17.5H14.8M21.2 17.5H24.5" stroke="#FCD34D" strokeWidth="1.4" strokeLinecap="round" />
      <circle cx="18" cy="10.2" r="1.1" fill="#FCD34D" />
      <circle cx="18" cy="24.8" r="1.1" fill="#6366F1" />
      <circle cx="11.2" cy="17.5" r="1.1" fill="#A855F7" />
      <circle cx="24.8" cy="17.5" r="1.1" fill="#A855F7" />
    </svg>
    <div className="flex flex-col leading-none">
      <span className="font-heading text-sm md:text-base font-semibold tracking-wider text-foreground">
        CYBER SENTINEL <span className="hero-gradient-text">AI</span>
      </span>
      <span className="text-[10px] tracking-[0.2em] text-muted-foreground uppercase hidden sm:block">
        Threat Operations
      </span>
    </div>
  </Link>
);

export const Navbar: React.FC = () => {
  const { user, logout } = useAuth();
  const { setDemoMode } = useMode();
  const navigate = useNavigate();
  const location = useLocation();
  const [openDropdown, setOpenDropdown] = useState<"features" | "solutions" | null>(null);
  const [mobileOpen, setMobileOpen] = useState(false);

  const scrollToSection = (id: string) => {
    setOpenDropdown(null);
    setMobileOpen(false);
    if (location.pathname !== "/") {
      navigate(`/#${id}`);
      return;
    }
    const el = document.getElementById(id);
    if (el) el.scrollIntoView({ behavior: "smooth" });
  };

  const openDemoPath = (path: string) => {
    setOpenDropdown(null);
    setMobileOpen(false);
    if (!user) {
      setDemoMode(true);
    }
    navigate(path);
  };

  return (
    <header className="relative z-40 w-full">
      <nav
        className="w-full px-6 md:px-8 py-5 flex flex-row items-center justify-between gap-4"
        aria-label="Main Navigation"
      >
        {/* Left: Logo */}
        <CyberSentinelLogo />

        {/* Center: Desktop Links */}
        <div className="hidden lg:flex items-center gap-7 text-sm font-medium text-hero-sub">
          <Link
            to="/"
            className="hover:text-white transition-colors"
          >
            Home
          </Link>

          {/* Features Dropdown */}
          <div
            className="relative"
            onMouseEnter={() => setOpenDropdown("features")}
            onMouseLeave={() => setOpenDropdown(null)}
          >
            <button
              type="button"
              onClick={() => setOpenDropdown(openDropdown === "features" ? null : "features")}
              className="inline-flex items-center gap-1 hover:text-white transition-colors py-1"
              aria-expanded={openDropdown === "features"}
            >
              Features
              <ChevronDown className="w-3.5 h-3.5 opacity-75" />
            </button>
            <AnimatePresence>
              {openDropdown === "features" && (
                <motion.div
                  initial={{ opacity: 0, y: 8 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: 8 }}
                  transition={{ duration: 0.18 }}
                  className="absolute left-0 top-full pt-2 w-64"
                >
                  <div className="cyber-card p-2 space-y-1 shadow-2xl">
                    <button
                      type="button"
                      onClick={() => scrollToSection("features")}
                      className="w-full text-left px-3 py-2 rounded-xl hover:bg-white/5 flex items-center gap-2.5 text-xs text-hero-sub hover:text-white transition"
                    >
                      <Sparkles className="w-4 h-4 text-indigo-400" />
                      <span>Platform Capabilities</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => openDemoPath("/detection")}
                      className="w-full text-left px-3 py-2 rounded-xl hover:bg-white/5 flex items-center gap-2.5 text-xs text-hero-sub hover:text-white transition"
                    >
                      <Cpu className="w-4 h-4 text-purple-400" />
                      <span>AI Threat Detection Engine</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => openDemoPath("/network")}
                      className="w-full text-left px-3 py-2 rounded-xl hover:bg-white/5 flex items-center gap-2.5 text-xs text-hero-sub hover:text-white transition"
                    >
                      <Activity className="w-4 h-4 text-emerald-400" />
                      <span>Real-Time Network Monitor</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => openDemoPath("/topology")}
                      className="w-full text-left px-3 py-2 rounded-xl hover:bg-white/5 flex items-center gap-2.5 text-xs text-hero-sub hover:text-white transition"
                    >
                      <Network className="w-4 h-4 text-amber-300" />
                      <span>Interactive Topology Map</span>
                    </button>
                  </div>
                </motion.div>
              )}
            </AnimatePresence>
          </div>

          {/* Solutions Dropdown */}
          <div
            className="relative"
            onMouseEnter={() => setOpenDropdown("solutions")}
            onMouseLeave={() => setOpenDropdown(null)}
          >
            <button
              type="button"
              onClick={() => setOpenDropdown(openDropdown === "solutions" ? null : "solutions")}
              className="inline-flex items-center gap-1 hover:text-white transition-colors py-1"
              aria-expanded={openDropdown === "solutions"}
            >
              Solutions
              <ChevronDown className="w-3.5 h-3.5 opacity-75" />
            </button>
            <AnimatePresence>
              {openDropdown === "solutions" && (
                <motion.div
                  initial={{ opacity: 0, y: 8 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: 8 }}
                  transition={{ duration: 0.18 }}
                  className="absolute left-0 top-full pt-2 w-64"
                >
                  <div className="cyber-card p-2 space-y-1 shadow-2xl">
                    <button
                      type="button"
                      onClick={() => scrollToSection("solutions")}
                      className="w-full text-left px-3 py-2 rounded-xl hover:bg-white/5 flex items-center gap-2.5 text-xs text-hero-sub hover:text-white transition"
                    >
                      <LayoutDashboard className="w-4 h-4 text-indigo-400" />
                      <span>Enterprise SOC Suite</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => openDemoPath("/alerts")}
                      className="w-full text-left px-3 py-2 rounded-xl hover:bg-white/5 flex items-center gap-2.5 text-xs text-hero-sub hover:text-white transition"
                    >
                      <ShieldAlert className="w-4 h-4 text-red-400" />
                      <span>Alert Triage & Escalation</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => openDemoPath("/incidents")}
                      className="w-full text-left px-3 py-2 rounded-xl hover:bg-white/5 flex items-center gap-2.5 text-xs text-hero-sub hover:text-white transition"
                    >
                      <Activity className="w-4 h-4 text-amber-400" />
                      <span>Incident Response Lifecycle</span>
                    </button>
                  </div>
                </motion.div>
              )}
            </AnimatePresence>
          </div>

          <button
            type="button"
            onClick={() => openDemoPath("/threat-intelligence")}
            className="hover:text-white transition-colors"
          >
            Threat Intelligence
          </button>
          <button
            type="button"
            onClick={() => openDemoPath("/analytics")}
            className="hover:text-white transition-colors"
          >
            Analytics
          </button>
          <Link to="/learning" className="hover:text-white transition-colors">
            Learning
          </Link>
        </div>

        {/* Right: Auth Actions */}
        <div className="hidden lg:flex items-center gap-4">
          {user ? (
            <>
              <Link
                to="/dashboard"
                className="liquid-glass rounded-full px-4 py-2 text-sm font-medium text-white hover:bg-white/10 transition-all duration-300"
              >
                Open SOC Console
              </Link>
              <button
                type="button"
                onClick={logout}
                className="inline-flex items-center gap-1.5 text-sm text-muted-foreground hover:text-white transition"
              >
                <LogOut className="w-4 h-4" />
                Logout
              </button>
            </>
          ) : (
            <>
              <Link
                to="/login"
                className="text-sm font-medium text-hero-sub hover:text-white transition-colors px-2 py-1"
              >
                Login
              </Link>
              <Link
                to="/register"
                className="liquid-glass rounded-full px-4 py-2 text-sm font-medium text-white hover:bg-white/10 hover:scale-[1.02] transition-all duration-300"
              >
                Sign Up
              </Link>
            </>
          )}
        </div>

        {/* Mobile Menu Toggle */}
        <button
          type="button"
          onClick={() => setMobileOpen(!mobileOpen)}
          className="lg:hidden liquid-glass p-2.5 rounded-xl text-foreground"
          aria-label="Toggle Menu"
        >
          {mobileOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
        </button>
      </nav>

      {/* Subtle Divider under Navbar */}
      <div className="navbar-divider w-full" />

      {/* Mobile Animated Navigation Drawer */}
      <AnimatePresence>
        {mobileOpen && (
          <motion.div
            initial={{ opacity: 0, height: 0 }}
            animate={{ opacity: 1, height: "auto" }}
            exit={{ opacity: 0, height: 0 }}
            transition={{ duration: 0.24 }}
            className="lg:hidden overflow-hidden bg-[#070514]/95 backdrop-blur-xl border-b border-white/10 px-6 pb-6 pt-3 space-y-3"
          >
            <Link
              to="/"
              onClick={() => setMobileOpen(false)}
              className="block py-2 text-sm text-hero-sub hover:text-white"
            >
              Home
            </Link>
            <button
              type="button"
              onClick={() => scrollToSection("features")}
              className="block w-full text-left py-2 text-sm text-hero-sub hover:text-white"
            >
              Features
            </button>
            <button
              type="button"
              onClick={() => scrollToSection("solutions")}
              className="block w-full text-left py-2 text-sm text-hero-sub hover:text-white"
            >
              Solutions
            </button>
            <button
              type="button"
              onClick={() => openDemoPath("/threat-intelligence")}
              className="block w-full text-left py-2 text-sm text-hero-sub hover:text-white"
            >
              Threat Intelligence
            </button>
            <button
              type="button"
              onClick={() => openDemoPath("/analytics")}
              className="block w-full text-left py-2 text-sm text-hero-sub hover:text-white"
            >
              Analytics
            </button>
            <Link
              to="/learning"
              onClick={() => setMobileOpen(false)}
              className="block py-2 text-sm text-hero-sub hover:text-white"
            >
              Learning
            </Link>
            <div className="pt-3 border-t border-white/10 flex items-center gap-3">
              {user ? (
                <Link
                  to="/dashboard"
                  onClick={() => setMobileOpen(false)}
                  className="liquid-glass flex-1 text-center rounded-full px-4 py-2.5 text-sm font-medium text-white"
                >
                  Open SOC Console
                </Link>
              ) : (
                <>
                  <Link
                    to="/login"
                    onClick={() => setMobileOpen(false)}
                    className="flex-1 text-center rounded-full border border-white/15 px-4 py-2.5 text-sm text-hero-sub"
                  >
                    Login
                  </Link>
                  <Link
                    to="/register"
                    onClick={() => setMobileOpen(false)}
                    className="liquid-glass flex-1 text-center rounded-full px-4 py-2.5 text-sm font-medium text-white"
                  >
                    Sign Up
                  </Link>
                </>
              )}
            </div>
          </motion.div>
        )}
      </AnimatePresence>
    </header>
  );
};
