import React, { createContext, useContext, useEffect, useState } from "react";
import { api } from "../services/api";
import { User } from "../types";

interface AuthContextValue {
  user: User | null;
  token: string | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<void>;
  register: (fullName: string, email: string, password: string) => Promise<void>;
  logout: () => void;
  refreshUser: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<User | null>(null);
  const [token, setToken] = useState<string | null>(() => localStorage.getItem("cs_token"));
  const [loading, setLoading] = useState<boolean>(true);

  const refreshUser = async () => {
    const saved = localStorage.getItem("cs_token");
    if (!saved) {
      setUser(null);
      setLoading(false);
      return;
    }
    try {
      const res = await api.get<User>("/api/auth/me");
      setUser(res.data);
      setToken(saved);
    } catch {
      localStorage.removeItem("cs_token");
      setUser(null);
      setToken(null);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    refreshUser();
  }, []);

  const login = async (email: string, password: string) => {
    const res = await api.post("/api/auth/login", { email, password });
    const { access_token, user: loggedInUser } = res.data;
    localStorage.setItem("cs_token", access_token);
    setToken(access_token);
    setUser(loggedInUser);
  };

  const register = async (fullName: string, email: string, password: string) => {
    const res = await api.post("/api/auth/register", {
      full_name: fullName,
      email,
      password,
    });
    const { access_token, user: createdUser } = res.data;
    localStorage.setItem("cs_token", access_token);
    setToken(access_token);
    setUser(createdUser);
  };

  const logout = () => {
    localStorage.removeItem("cs_token");
    setToken(null);
    setUser(null);
  };

  return (
    <AuthContext.Provider value={{ user, token, loading, login, register, logout, refreshUser }}>
      {children}
    </AuthContext.Provider>
  );
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used within AuthProvider");
  return ctx;
}
