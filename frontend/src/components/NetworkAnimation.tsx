import React, { useEffect, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import { useReducedMotion } from "../hooks/useReducedMotion";

interface NodeSpec {
  id: string;
  label: string;
  x: number;
  y: number;
  status: "normal" | "suspicious";
  role: string;
}

const NODES: NodeSpec[] = [
  { id: "edge-gw", label: "Edge Gateway", x: 130, y: 95, status: "normal", role: "Zeek Sensor" },
  { id: "api-gw", label: "API Cluster", x: 470, y: 90, status: "normal", role: "FastAPI Node" },
  { id: "ext-actor", label: "185.220.101.44", x: 95, y: 265, status: "suspicious", role: "SYN Flood Source" },
  { id: "db-core", label: "MongoDB Vault", x: 505, y: 255, status: "normal", role: "Encrypted Store" },
  { id: "ids-sur", label: "Suricata Core", x: 175, y: 375, status: "normal", role: "DPI Engine" },
  { id: "c2-probe", label: "45.134.26.19", x: 445, y: 375, status: "suspicious", role: "Blocked Exfil" },
];

const STATUS_MESSAGES = [
  { text: "Network traffic detected", tone: "indigo" },
  { text: "AI threat analysis running", tone: "purple" },
  { text: "Threat blocked", tone: "amber" },
  { text: "Security monitoring active", tone: "emerald" },
  { text: "System protected", tone: "emerald" },
];

export const NetworkAnimation: React.FC<{ compact?: boolean }> = ({ compact = false }) => {
  const reducedMotion = useReducedMotion();
  const [selectedNode, setSelectedNode] = useState<NodeSpec | null>(null);
  const [statusIdx, setStatusIdx] = useState(0);

  useEffect(() => {
    if (reducedMotion) return;
    const timer = window.setInterval(() => {
      setStatusIdx((prev) => (prev + 1) % STATUS_MESSAGES.length);
    }, 3200);
    return () => window.clearInterval(timer);
  }, [reducedMotion]);

  const currentStatus = STATUS_MESSAGES[statusIdx];
  const centerX = 300;
  const centerY = 230;

  return (
    <div className={`relative w-full ${compact ? "max-w-[480px]" : "max-w-[580px]"} mx-auto select-none`}>
      {/* Floating cyber threat indicator pill */}
      <div className="mb-3 flex items-center justify-between px-2">
        <AnimatePresence mode="wait">
          <motion.div
            key={currentStatus.text}
            initial={reducedMotion ? false : { opacity: 0, y: 6 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0, y: -6 }}
            transition={{ duration: 0.35 }}
            className="liquid-glass rounded-full px-3.5 py-1.5 inline-flex items-center gap-2 text-xs text-hero-sub"
          >
            <span
              className={`w-2 h-2 rounded-full ${
                currentStatus.tone === "emerald"
                  ? "bg-emerald-400"
                  : currentStatus.tone === "amber"
                  ? "bg-amber-400"
                  : "bg-indigo-400"
              } ${reducedMotion ? "" : "animate-pulse"}`}
            />
            <span>{currentStatus.text}</span>
          </motion.div>
        </AnimatePresence>

        {selectedNode ? (
          <span className="text-[11px] text-indigo-300 bg-indigo-500/10 border border-indigo-500/25 rounded-full px-3 py-1">
            {selectedNode.label} • {selectedNode.role}
          </span>
        ) : (
          <span className="text-[11px] text-muted-foreground hidden sm:inline">
            Click any node to inspect telemetry role
          </span>
        )}
      </div>

      {/* Interactive SVG Neural Defense Topology */}
      <div className="cyber-card p-3 md:p-4 relative overflow-hidden">
        <svg
          viewBox="0 0 600 450"
          className="w-full h-auto block"
          role="img"
          aria-label="Interactive AI Cybersecurity Network Visualization"
        >
          <defs>
            <radialGradient id="aiCoreGlow" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="rgba(99,102,241,0.45)" />
              <stop offset="60%" stopColor="rgba(168,85,247,0.12)" />
              <stop offset="100%" stopColor="rgba(3,2,10,0)" />
            </radialGradient>
            <linearGradient id="scanSweep" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stopColor="#6366F1" stopOpacity="0.8" />
              <stop offset="50%" stopColor="#A855F7" stopOpacity="0.2" />
              <stop offset="100%" stopColor="#FCD34D" stopOpacity="0.7" />
            </linearGradient>
          </defs>

          {/* Subtle grid lines */}
          <g stroke="rgba(255,255,255,0.035)" strokeWidth="1">
            {[90, 180, 270, 360].map((y) => (
              <line key={`h-${y}`} x1="20" y1={y} x2="580" y2={y} />
            ))}
            {[120, 240, 360, 480].map((x) => (
              <line key={`v-${x}`} x1={x} y1="20" x2={x} y2="430" />
            ))}
          </g>

          {/* AI core ambient aura */}
          <circle cx={centerX} cy={centerY} r="135" fill="url(#aiCoreGlow)" />

          {/* Expanding radar waves */}
          {!reducedMotion && (
            <>
              <motion.circle
                cx={centerX}
                cy={centerY}
                r={45}
                fill="none"
                stroke="rgba(99,102,241,0.35)"
                strokeWidth="1.2"
                initial={{ r: 45, opacity: 0.65 }}
                animate={{ r: [45, 145], opacity: [0.65, 0] }}
                transition={{ duration: 3.4, repeat: Infinity, ease: "easeOut" }}
              />
              <motion.circle
                cx={centerX}
                cy={centerY}
                r={45}
                fill="none"
                stroke="rgba(168,85,247,0.28)"
                strokeWidth="1.2"
                initial={{ r: 45, opacity: 0.55 }}
                animate={{ r: [45, 145], opacity: [0.55, 0] }}
                transition={{ duration: 3.4, delay: 1.7, repeat: Infinity, ease: "easeOut" }}
              />
            </>
          )}

          {/* Rotating scanning ring */}
          <motion.g
            style={{ originX: `${centerX}px`, originY: `${centerY}px` }}
            animate={reducedMotion ? undefined : { rotate: 360 }}
            transition={{ duration: 16, repeat: Infinity, ease: "linear" }}
          >
            <circle
              cx={centerX}
              cy={centerY}
              r="76"
              fill="none"
              stroke="url(#scanSweep)"
              strokeWidth="1.5"
              strokeDasharray="16 10 4 10"
            />
          </motion.g>

          {/* Connection lines & animated data packets */}
          {NODES.map((node, idx) => {
            const isThreat = node.status === "suspicious";
            const strokeColor = isThreat
              ? "rgba(239, 68, 68, 0.48)"
              : "rgba(99, 102, 241, 0.42)";
            const packetColor = isThreat ? "#EF4444" : "#22C55E";

            return (
              <g key={node.id}>
                <line
                  x1={node.x}
                  y1={node.y}
                  x2={centerX}
                  y2={centerY}
                  stroke={strokeColor}
                  strokeWidth={isThreat ? 1.8 : 1.4}
                  strokeDasharray={isThreat ? "5 5" : "none"}
                />
                {!reducedMotion && (
                  <motion.circle
                    r={3.2}
                    cx={node.x}
                    cy={node.y}
                    fill={packetColor}
                    initial={{ cx: node.x, cy: node.y, opacity: 0.95 }}
                    animate={{
                      cx: [node.x, centerX],
                      cy: [node.y, centerY],
                      opacity: [0.95, 0.2],
                    }}
                    transition={{
                      duration: isThreat ? 1.8 : 2.5,
                      delay: idx * 0.35,
                      repeat: Infinity,
                      ease: "easeInOut",
                    }}
                  />
                )}
              </g>
            );
          })}

          {/* Central AI Security Node */}
          <g>
            <circle
              cx={centerX}
              cy={centerY}
              r="42"
              fill="rgba(16, 13, 35, 0.92)"
              stroke="#6366F1"
              strokeWidth="2"
            />
            <circle
              cx={centerX}
              cy={centerY}
              r="30"
              fill="rgba(99, 102, 241, 0.16)"
              stroke="rgba(252, 211, 77, 0.45)"
              strokeWidth="1"
            />
            <text
              x={centerX}
              y={centerY - 3}
              textAnchor="middle"
              fill="#F3F2EE"
              fontSize="11"
              fontWeight="600"
              letterSpacing="0.06em"
            >
              SENTINEL
            </text>
            <text
              x={centerX}
              y={centerY + 12}
              textAnchor="middle"
              fill="#A5B4FC"
              fontSize="9"
            >
              AI CORE
            </text>
          </g>

          {/* Outer Network Nodes */}
          {NODES.map((node) => {
            const isThreat = node.status === "suspicious";
            const dotColor = isThreat ? "#EF4444" : "#22C55E";
            const isSelected = selectedNode?.id === node.id;

            return (
              <g
                key={`node-${node.id}`}
                className="cursor-pointer"
                onClick={() => setSelectedNode(node)}
              >
                {!reducedMotion && (
                  <motion.circle
                    cx={node.x}
                    cy={node.y}
                    r="16"
                    fill={isThreat ? "rgba(239,68,68,0.16)" : "rgba(34,197,94,0.14)"}
                    animate={{ scale: [1, 1.35, 1], opacity: [0.55, 0.15, 0.55] }}
                    transition={{ duration: isThreat ? 1.5 : 2.8, repeat: Infinity }}
                  />
                )}
                <circle
                  cx={node.x}
                  cy={node.y}
                  r="14"
                  fill="rgba(17, 24, 39, 0.9)"
                  stroke={isSelected ? "#FCD34D" : dotColor}
                  strokeWidth={isSelected ? 2.2 : 1.6}
                />
                <circle cx={node.x} cy={node.y} r="4.5" fill={dotColor} />
                <text
                  x={node.x}
                  y={node.y + 27}
                  textAnchor="middle"
                  fill="#F3F2EE"
                  fontSize="10.5"
                  fontWeight="500"
                >
                  {node.label}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
};
