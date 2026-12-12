import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { api } from "../services/api";

interface BackendHealth {
  status: string;
  database_mode: string;
  mongodb_connected: boolean;
  ml_engine_loaded: boolean;
  websocket_clients: number;
}

interface ModeContextValue {
  isDemoMode: boolean;
  setDemoMode: (val: boolean) => void;
  backendOnline: boolean;
  backendHealth: BackendHealth | null;
  checkBackendHealth: () => Promise<void>;
}

const ModeContext = createContext<ModeContextValue | undefined>(undefined);

export const ModeProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [isDemoMode, setIsDemoMode] = useState<boolean>(() => {
    return localStorage.getItem("cs_demo_mode") === "true";
  });
  const [backendOnline, setBackendOnline] = useState<boolean>(false);
  const [backendHealth, setBackendHealth] = useState<BackendHealth | null>(null);

  const setDemoMode = useCallback((val: boolean) => {
    setIsDemoMode(val);
    localStorage.setItem("cs_demo_mode", String(val));
  }, []);

  const checkBackendHealth = useCallback(async () => {
    try {
      const res = await api.get<BackendHealth>("/api/health", { timeout: 4000 });
      setBackendOnline(true);
      setBackendHealth(res.data);
    } catch {
      setBackendOnline(false);
      setBackendHealth(null);
    }
  }, []);

  useEffect(() => {
    checkBackendHealth();
    const timer = window.setInterval(checkBackendHealth, 25000);
    return () => window.clearInterval(timer);
  }, [checkBackendHealth]);

  return (
    <ModeContext.Provider
      value={{ isDemoMode, setDemoMode, backendOnline, backendHealth, checkBackendHealth }}
    >
      {children}
    </ModeContext.Provider>
  );
};

export function useMode(): ModeContextValue {
  const ctx = useContext(ModeContext);
  if (!ctx) throw new Error("useMode must be used within ModeProvider");
  return ctx;
}
