import React, { useState } from "react";
import {
  Activity,
  BarChart3,
  Bot,
  Cpu,
  FileText,
  Flame,
  LayoutDashboard,
  LogOut,
  Menu,
  Network,
  Radar,
  Send,
  Settings,
  ShieldAlert,
  X,
} from "lucide-react";
import { Link, NavLink, useNavigate } from "react-router-dom";
import { useAuth } from "../context/AuthContext";
import { useMode } from "../context/ModeContext";
import { CyberSentinelLogo } from "../components/Navbar";

const NAV_ITEMS = [
  { to: "/dashboard", label: "Security Dashboard", icon: LayoutDashboard },
  { to: "/network", label: "Network Monitoring", icon: Activity },
  { to: "/transfer", label: "Packet Transfer Guard", icon: Send },
  { to: "/detection", label: "AI Threat Detection", icon: Cpu },
  { to: "/threat-intelligence", label: "Threat Intelligence", icon: Radar },
  { to: "/alerts", label: "Security Alerts", icon: ShieldAlert },
  { to: "/incidents", label: "Incident Management", icon: Flame },
  { to: "/topology", label: "Network Topology", icon: Network },
  { to: "/analytics", label: "Security Analytics", icon: BarChart3 },
  { to: "/assistant", label: "AI Security Assistant", icon: Bot },
  { to: "/reports", label: "Reports & Exports", icon: FileText },
  { to: "/settings", label: "Users & Settings", icon: Settings },
];

export const DashboardLayout: React.FC<{
  title: string;
  subtitle?: string;
  children: React.ReactNode;
}> = ({ title, subtitle, children }) => {
  const { user, logout } = useAuth();
  const { isDemoMode, setDemoMode } = useMode();
  const navigate = useNavigate();
  const [sidebarOpen, setSidebarOpen] = useState(false);

  const handleLogout = () => {
    logout();
    setDemoMode(false);
    navigate("/");
  };

  const renderLinks = (onSelect?: () => void) => (
    <nav className="space-y-1 px-3 py-4" aria-label="SOC Navigation">
      {NAV_ITEMS.map((item) => {
        const Icon = item.icon;
        return (
          <NavLink
            key={item.to}
            to={item.to}
            onClick={onSelect}
            className={({ isActive }) =>
              `flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-sm font-medium transition-all ${
                isActive
                  ? "bg-indigo-500/20 text-white border border-indigo-500/40 shadow-[0_0_20px_-10px_rgba(99,102,241,0.7)]"
                  : "text-hero-sub hover:text-white hover:bg-white/[0.04]"
              }`
            }
          >
            <Icon className="w-4 h-4 shrink-0 text-indigo-300" />
            <span className="truncate">{item.label}</span>
          </NavLink>
        );
      })}
    </nav>
  );

  return (
    <div className="min-h-screen bg-background text-foreground flex overflow-x-hidden">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:w-64 lg:flex-col border-r border-white/10 bg-[#060411]/90 backdrop-blur-xl shrink-0">
        <div className="px-5 py-5 border-b border-white/10">
          <CyberSentinelLogo />
        </div>
        <div className="flex-1 overflow-y-auto">{renderLinks()}</div>
        <div className="p-4 border-t border-white/10 space-y-2.5">
          {user ? (
            <div className="text-xs">
              <p className="font-medium text-foreground truncate">{user.full_name}</p>
              <p className="text-muted-foreground truncate">{user.email}</p>
              <span className="inline-block mt-1.5 px-2.5 py-0.5 rounded-full text-[10px] font-semibold bg-indigo-500/20 text-indigo-300 border border-indigo-500/30">
                {user.role}
              </span>
            </div>
          ) : (
            <div className="text-xs text-amber-300">
              Viewing Sample Demo Console
            </div>
          )}
          <div className="flex items-center gap-2 pt-1">
            <Link
              to="/"
              className="flex-1 text-center text-xs px-3 py-1.5 rounded-lg border border-white/10 hover:bg-white/5 text-hero-sub"
            >
              Landing
            </Link>
            {user ? (
              <button
                type="button"
                onClick={handleLogout}
                className="flex-1 inline-flex items-center justify-center gap-1 text-xs px-3 py-1.5 rounded-lg bg-red-500/15 hover:bg-red-500/25 text-red-300"
              >
                <LogOut className="w-3.5 h-3.5" />
                Logout
              </button>
            ) : (
              <Link
                to="/login"
                onClick={() => setDemoMode(false)}
                className="flex-1 text-center text-xs px-3 py-1.5 rounded-lg bg-indigo-500/20 hover:bg-indigo-500/30 text-indigo-200"
              >
                Sign In
              </Link>
            )}
          </div>
        </div>
      </aside>

      {/* Mobile Sidebar Drawer */}
      {sidebarOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-sm"
            onClick={() => setSidebarOpen(false)}
          />
          <aside className="relative z-10 w-72 max-w-[85vw] bg-[#070514] border-r border-white/10 flex flex-col h-full">
            <div className="px-5 py-4 border-b border-white/10 flex items-center justify-between">
              <CyberSentinelLogo />
              <button
                type="button"
                onClick={() => setSidebarOpen(false)}
                className="p-2 rounded-lg text-hero-sub hover:text-white"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <div className="flex-1 overflow-y-auto">
              {renderLinks(() => setSidebarOpen(false))}
            </div>
          </aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="px-6 py-4 border-b border-white/10 bg-[#060411]/70 backdrop-blur-md flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setSidebarOpen(true)}
              className="lg:hidden liquid-glass p-2 rounded-xl"
              aria-label="Open SOC Sidebar"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="min-w-0">
              <h1 className="font-heading text-lg md:text-xl font-semibold text-foreground truncate">
                {title}
              </h1>
              {subtitle && (
                <p className="text-xs text-muted-foreground truncate">{subtitle}</p>
              )}
            </div>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={() => {
                if (isDemoMode) {
                  setDemoMode(false);
                  if (!user) navigate("/login");
                } else {
                  setDemoMode(true);
                }
              }}
              className={`px-3 py-1.5 rounded-full text-xs font-medium border transition ${
                isDemoMode
                  ? "border-amber-400/40 bg-amber-500/15 text-amber-300"
                  : "border-white/15 bg-white/[0.03] text-hero-sub hover:text-white"
              }`}
            >
              {isDemoMode ? "DEMO MODE (Switch to Live)" : "Enable Demo Sample"}
            </button>
          </div>
        </header>

        <main className="flex-1 p-5 md:p-7 overflow-y-auto">{children}</main>
      </div>
    </div>
  );
};
