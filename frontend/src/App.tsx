import React from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { ProtectedRoute } from "./components/ProtectedRoute";
import { AuthProvider } from "./context/AuthContext";
import { ModeProvider } from "./context/ModeContext";
import { AIAssistant } from "./pages/AIAssistant";
import { Alerts } from "./pages/Alerts";
import { Analytics } from "./pages/Analytics";
import { Dashboard } from "./pages/Dashboard";
import { Incidents } from "./pages/Incidents";
import { Landing } from "./pages/Landing";
import { Learning } from "./pages/Learning";
import { Login } from "./pages/Login";
import { NetworkMonitor } from "./pages/NetworkMonitor";
import { NetworkTopology } from "./pages/NetworkTopology";
import { Register } from "./pages/Register";
import { Reports } from "./pages/Reports";
import { SecureTransfer } from "./pages/SecureTransfer";
import { Settings } from "./pages/Settings";
import { ThreatDetection } from "./pages/ThreatDetection";
import { ThreatIntelligence } from "./pages/ThreatIntelligence";

export function App() {
  return (
    <BrowserRouter>
      <ModeProvider>
        <AuthProvider>
          <Routes>
            <Route path="/" element={<Landing />} />
            <Route path="/login" element={<Login />} />
            <Route path="/register" element={<Register />} />
            <Route path="/learning" element={<Learning />} />

            <Route
              path="/dashboard"
              element={
                <ProtectedRoute>
                  <Dashboard />
                </ProtectedRoute>
              }
            />
            <Route
              path="/network"
              element={
                <ProtectedRoute>
                  <NetworkMonitor />
                </ProtectedRoute>
              }
            />
            <Route
              path="/detection"
              element={
                <ProtectedRoute>
                  <ThreatDetection />
                </ProtectedRoute>
              }
            />
            <Route
              path="/threat-intelligence"
              element={
                <ProtectedRoute>
                  <ThreatIntelligence />
                </ProtectedRoute>
              }
            />
            <Route
              path="/alerts"
              element={
                <ProtectedRoute>
                  <Alerts />
                </ProtectedRoute>
              }
            />
            <Route
              path="/incidents"
              element={
                <ProtectedRoute>
                  <Incidents />
                </ProtectedRoute>
              }
            />
            <Route
              path="/topology"
              element={
                <ProtectedRoute>
                  <NetworkTopology />
                </ProtectedRoute>
              }
            />
            <Route
              path="/analytics"
              element={
                <ProtectedRoute>
                  <Analytics />
                </ProtectedRoute>
              }
            />
            <Route
              path="/assistant"
              element={
                <ProtectedRoute>
                  <AIAssistant />
                </ProtectedRoute>
              }
            />
            <Route
              path="/reports"
              element={
                <ProtectedRoute>
                  <Reports />
                </ProtectedRoute>
              }
            />
            <Route
              path="/transfer"
              element={
                <ProtectedRoute>
                  <SecureTransfer />
                </ProtectedRoute>
              }
            />
            <Route
              path="/settings"
              element={
                <ProtectedRoute>
                  <Settings />
                </ProtectedRoute>
              }
            />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </AuthProvider>
      </ModeProvider>
    </BrowserRouter>
  );
}

export default App;
