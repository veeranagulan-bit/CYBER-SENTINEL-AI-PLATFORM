import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AnimatePresence, motion } from "framer-motion";
import {
  AlertOctagon,
  CheckCircle2,
  Download,
  FileUp,
  Laptop,
  Send,
  ShieldAlert,
  ShieldCheck,
  Skull,
  Split,
  XCircle,
} from "lucide-react";
import { CyberCard } from "../components/CyberCard";
import { DemoBanner } from "../components/DemoBanner";
import { LiquidGlassButton } from "../components/LiquidGlassButton";
import { useMode } from "../context/ModeContext";
import { useWebSocket } from "../hooks/useWebSocket";
import { DashboardLayout } from "../layouts/DashboardLayout";
import { api } from "../services/api";

async function sha256Hex(buffer: ArrayBuffer): Promise<string> {
  const hashBuffer = await crypto.subtle.digest("SHA-256", buffer);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function arrayBufferToBase64(buffer: ArrayBuffer): string {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export const SecureTransfer: React.FC = () => {
  const { isDemoMode } = useMode();
  const { connected, lastMessage } = useWebSocket(!isDemoMode);

  const [roleTab, setRoleTab] = useState<"sender" | "receiver">("sender");
  const [targetIp, setTargetIp] = useState("127.0.0.1");
  const [chunkSize, setChunkSize] = useState(16384);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [customText, setCustomText] = useState(
    "CYBER_SENTINEL_CONFIDENTIAL_PAYLOAD: Network telemetry keys and authorized SOC audit manifest."
  );
  const [simulateMitmNext, setSimulateMitmNext] = useState(false);

  const [transfers, setTransfers] = useState<any[]>([]);
  const [activeTransfer, setActiveTransfer] = useState<any>(null);
  const [liveAlert, setLiveAlert] = useState<any>(null);
  const [socketAudit, setSocketAudit] = useState<{
    authorized_peers: any[];
    unauthorized_peers: any[];
  } | null>(null);
  const [statusMsg, setStatusMsg] = useState("");
  const [sending, setSending] = useState(false);

  // Persist queued chunks across route navigation in memory + sessionStorage (up to 2 MB)
  const pendingPayloadsRef = useRef<
    Map<string, Array<{ seq: number; b64: string; hash: string }>>
  >(new Map());
  const transmittingIdsRef = useRef<Set<string>>(new Set());

  const savePendingChunks = (
    txId: string,
    chunks: Array<{ seq: number; b64: string; hash: string }>
  ) => {
    pendingPayloadsRef.current.set(txId, chunks);
    try {
      const serialized = JSON.stringify(chunks);
      if (serialized.length < 2_500_000) {
        sessionStorage.setItem(`cs_tx_${txId}`, serialized);
      }
    } catch {
      // ignore storage quota
    }
  };

  const getPendingChunks = (txId: string) => {
    const mem = pendingPayloadsRef.current.get(txId);
    if (mem) return mem;
    try {
      const raw = sessionStorage.getItem(`cs_tx_${txId}`);
      if (raw) {
        const parsed = JSON.parse(raw);
        pendingPayloadsRef.current.set(txId, parsed);
        return parsed;
      }
    } catch {
      // ignore
    }
    return null;
  };

  const clearPendingChunks = (txId: string) => {
    pendingPayloadsRef.current.delete(txId);
    try {
      sessionStorage.removeItem(`cs_tx_${txId}`);
    } catch {
      // ignore
    }
  };

  const effectiveBuffer = useMemo(() => {
    if (selectedFile) return null;
    return new TextEncoder().encode(customText).buffer;
  }, [selectedFile, customText]);

  const previewSize = selectedFile ? selectedFile.size : effectiveBuffer?.byteLength || 0;
  const previewTotalPackets = Math.max(1, Math.ceil(previewSize / chunkSize));

  const loadTransfers = useCallback(async () => {
    if (isDemoMode) return;
    try {
      const res = await api.get("/api/transfer/list");
      const list = res.data || [];
      setTransfers(list);
      setActiveTransfer((prev: any) => {
        if (!list.length) return prev;
        if (!prev) return list[0];
        return list.find((t: any) => t.transfer_id === prev.transfer_id) || prev;
      });
    } catch {
      // ignore
    }
  }, [isDemoMode]);

  useEffect(() => {
    loadTransfers();
  }, [loadTransfers]);

  const streamPackets = useCallback(
    async (txId: string) => {
      if (transmittingIdsRef.current.has(txId)) return;
      const chunks = getPendingChunks(txId);
      if (!chunks || !chunks.length) return;

      transmittingIdsRef.current.add(txId);
      setSending(true);
      setStatusMsg(`Receiver accepted! Streaming ${chunks.length} split packet(s)...`);

      try {
        for (let i = 0; i < chunks.length; i++) {
          const ch = chunks[i];
          const shouldTamper = simulateMitmNext && i === Math.floor(chunks.length / 2);

          const res = await api.post(`/api/transfer/${txId}/packet`, {
            seq: ch.seq,
            payload_b64: ch.b64,
            chunk_sha256: shouldTamper ? "0000tampered_hash_mismatch0000" : ch.hash,
            simulate_mitm_tamper: shouldTamper,
            attacker_ip: "203.0.113.99",
          });

          setActiveTransfer(res.data.transfer);
          if (res.data.sockets) {
            setSocketAudit(res.data.sockets);
          }
          if (res.data.blocked) {
            setLiveAlert(res.data.alert);
            setStatusMsg(
              `BLOCKED AT PACKET #${ch.seq}: ${res.data.transfer.threat_reason}`
            );
            setSimulateMitmNext(false);
            clearPendingChunks(txId);
            break;
          }
          if (res.data.transfer?.status === "COMPLETED") {
            setStatusMsg(
              `Transfer ${txId} completed & verified (${chunks.length}/${chunks.length} packets)! Ready to download in Receiver Mode.`
            );
            clearPendingChunks(txId);
          }
          const paceMs = chunks.length > 20 ? 15 : chunks.length > 1 ? 60 : 0;
          if (paceMs > 0) {
            await new Promise((r) => setTimeout(r, paceMs));
          }
        }
        loadTransfers();
      } catch (err: any) {
        setStatusMsg(err?.response?.data?.detail || "Packet transmission interrupted.");
      } finally {
        transmittingIdsRef.current.delete(txId);
        setSending(false);
      }
    },
    [simulateMitmNext, loadTransfers]
  );

  // Polling fallback so accepted transfers ALWAYS start streaming even if WS missed an event or tab changed
  useEffect(() => {
    if (isDemoMode) return;
    const timer = window.setInterval(async () => {
      try {
        const res = await api.get("/api/transfer/list");
        const list = res.data || [];
        setTransfers(list);
        for (const t of list) {
          if (t.status === "ACCEPTED" && getPendingChunks(t.transfer_id)) {
            setActiveTransfer(t);
            streamPackets(t.transfer_id);
            break;
          }
        }
      } catch {
        // ignore
      }
    }, 1200);
    return () => window.clearInterval(timer);
  }, [isDemoMode, streamPackets]);

  useEffect(() => {
    if (!lastMessage || isDemoMode) return;

    if (
      lastMessage.type === "transfer_update" ||
      lastMessage.type === "transfer_packet" ||
      lastMessage.type === "transfer_threat_alert"
    ) {
      const tx = (lastMessage as any).transfer;
      if (tx) {
        setActiveTransfer((prev: any) =>
          !prev || prev.transfer_id === tx.transfer_id ? tx : prev
        );
        setTransfers((prev) => {
          const exists = prev.some((p) => p.transfer_id === tx.transfer_id);
          return exists
            ? prev.map((p) => (p.transfer_id === tx.transfer_id ? tx : p))
            : [tx, ...prev];
        });

        if (tx.status === "ACCEPTED" && getPendingChunks(tx.transfer_id)) {
          streamPackets(tx.transfer_id);
        }
      }
      if (lastMessage.type === "transfer_threat_alert" && lastMessage.alert) {
        setLiveAlert(lastMessage.alert);
      }
    }
  }, [lastMessage, isDemoMode, streamPackets]);

  const handleRequestTransfer = async (e: React.FormEvent) => {
    e.preventDefault();
    setStatusMsg("");
    setLiveAlert(null);

    if (isDemoMode) {
      setStatusMsg(
        "Switch to Live Mode and sign in to run real chunked packet transfers between tabs or LAN laptops."
      );
      return;
    }

    const rawBuffer = selectedFile
      ? await selectedFile.arrayBuffer()
      : new TextEncoder().encode(customText).buffer;

    if (rawBuffer.byteLength === 0) {
      setStatusMsg("Please select a non-empty file or enter payload text.");
      return;
    }

    const totalPackets = Math.max(1, Math.ceil(rawBuffer.byteLength / chunkSize));
    if (totalPackets > 2000) {
      setStatusMsg("Please choose 16 KB or 64 KB chunk size so total packets stay <= 2000.");
      return;
    }

    const fileHash = await sha256Hex(rawBuffer);
    const chunks: Array<{ seq: number; b64: string; hash: string }> = [];
    for (let i = 0; i < totalPackets; i++) {
      const slice = rawBuffer.slice(i * chunkSize, (i + 1) * chunkSize);
      const hash = await sha256Hex(slice);
      chunks.push({
        seq: i + 1,
        b64: arrayBufferToBase64(slice),
        hash,
      });
    }

    try {
      const res = await api.post("/api/transfer/create", {
        target_ip: targetIp,
        filename: selectedFile ? selectedFile.name : "sentinel_payload.txt",
        file_size: rawBuffer.byteLength,
        chunk_size: chunkSize,
        total_packets: totalPackets,
        file_sha256: fileHash,
      });
      savePendingChunks(res.data.transfer_id, chunks);
      setActiveTransfer(res.data);
      setStatusMsg(
        `Transfer ${res.data.transfer_id} split into ${totalPackets} packets. Waiting for Receiver (${targetIp}) to click Accept...`
      );
      loadTransfers();
    } catch (err: any) {
      setStatusMsg(err?.response?.data?.detail || "Failed to initiate transfer.");
    }
  };

  const handleRespond = async (txId: string, decision: "accept" | "reject") => {
    setStatusMsg("");
    try {
      const res = await api.post(`/api/transfer/${txId}/respond`, { decision });
      setActiveTransfer(res.data);
      loadTransfers();
      if (
        decision === "accept" &&
        getPendingChunks(txId)
      ) {
        streamPackets(txId);
      }
    } catch (err: any) {
      setStatusMsg(err?.response?.data?.detail || "Failed to respond to transfer.");
    }
  };

  const handleDownload = async (tx: any) => {
    try {
      const res = await api.get(`/api/transfer/${tx.transfer_id}/download`, {
        responseType: "blob",
      });
      const url = URL.createObjectURL(res.data);
      const a = document.createElement("a");
      a.href = url;
      a.download = tx.filename || "received_file";
      a.click();
      URL.revokeObjectURL(url);
    } catch {
      setStatusMsg("Unable to download completed transfer file.");
    }
  };

  const txStatus = activeTransfer?.status || "IDLE";
  const isBlocked = txStatus === "THREAT_BLOCKED";
  const isFlowing = txStatus === "IN_TRANSIT" || txStatus === "ACCEPTED";
  const isCompleted = txStatus === "COMPLETED";

  return (
    <DashboardLayout
      title="Secure Packet Transfer Guard"
      subtitle="Split data into verifiable packets, require receiver acceptance, and detect in-transit MITM tampering"
    >
      <DemoBanner wsConnected={connected} />

      {/* Critical In-Transit Intrusion Alert Banner */}
      <AnimatePresence>
        {(isBlocked || liveAlert) && (
          <motion.div
            initial={{ opacity: 0, y: -12 }}
            animate={{ opacity: 1, y: 0 }}
            exit={{ opacity: 0 }}
            className="mb-6 rounded-2xl border border-red-500/60 bg-red-500/15 p-4 flex flex-wrap items-center justify-between gap-4 shadow-[0_0_30px_-8px_rgba(239,68,68,0.6)]"
          >
            <div className="flex items-start gap-3">
              <AlertOctagon className="w-6 h-6 text-red-400 shrink-0 mt-0.5 animate-pulse" />
              <div className="text-xs">
                <p className="text-sm font-semibold text-red-300">
                  CRITICAL SECURITY ALERT: IN-TRANSIT ATTACK / TAMPERING DETECTED
                </p>
                <p className="text-red-100 mt-1">
                  {activeTransfer?.threat_reason || liveAlert?.attack_type} • Rogue Source:{" "}
                  <span className="font-mono font-semibold">
                    {activeTransfer?.attacker_ip || liveAlert?.src_ip}
                  </span>{" "}
                  • Alert ID:{" "}
                  <span className="font-mono">
                    {activeTransfer?.threat_alert_id || liveAlert?.alert_id}
                  </span>
                </p>
              </div>
            </div>
            <span className="px-3 py-1 rounded-full bg-red-500/30 text-red-200 text-xs font-semibold">
              TRANSFER QUARANTINED
            </span>
          </motion.div>
        )}
      </AnimatePresence>

      {/* Live Animated Packet Flow Diagram */}
      <CyberCard critical={isBlocked} className="mb-6">
        <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
          <div>
            <h2 className="font-heading text-base font-medium text-foreground">
              Live Transfer & Intrusion Flow Diagram
            </h2>
            <p className="text-xs text-muted-foreground">
              Real-time visualization from Sender → Cyber Sentinel AI Packet Inspector → Receiver Laptop
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="px-2.5 py-1 rounded-full text-[11px] bg-emerald-500/10 text-emerald-300 border border-emerald-500/25">
              Guards: SHA-256 + Sender IP Lock + Replay + Port Watcher
            </span>
            {activeTransfer && (
              <span
                className={`px-3 py-1 rounded-full text-xs font-semibold ${
                  isBlocked
                    ? "bg-red-500/20 text-red-300"
                    : isCompleted
                    ? "bg-emerald-500/20 text-emerald-300"
                    : "bg-indigo-500/20 text-indigo-300"
                }`}
              >
                {activeTransfer.transfer_id} • {txStatus} ({activeTransfer.packets_received}/
                {activeTransfer.total_packets} pkts)
              </span>
            )}
          </div>
        </div>

        <svg
          viewBox="0 0 900 250"
          className="w-full h-auto rounded-xl bg-black/25 border border-white/[0.06]"
          role="img"
          aria-label="Live Sender to Receiver Packet Inspection Flow"
        >
          {/* Connection Paths */}
          <line
            x1="160"
            y1="100"
            x2="450"
            y2="100"
            stroke={isBlocked ? "#EF4444" : "#6366F1"}
            strokeWidth="2.5"
            strokeDasharray={isFlowing ? "6 4" : "none"}
          />
          <line
            x1="450"
            y1="100"
            x2="740"
            y2="100"
            stroke={isBlocked ? "#EF4444" : isCompleted ? "#22C55E" : "#A855F7"}
            strokeWidth="2.5"
            strokeDasharray={isFlowing ? "6 4" : "none"}
          />

          {/* Moving Packet Badges during Active Transfer */}
          {isFlowing && !isBlocked && (
            <>
              <motion.g
                initial={{ x: 170 }}
                animate={{ x: [170, 420] }}
                transition={{ duration: 0.9, repeat: Infinity, ease: "linear" }}
              >
                <rect x="-26" y="84" width="52" height="20" rx="6" fill="#6366F1" />
                <text x="0" y="98" textAnchor="middle" fill="#fff" fontSize="9.5" fontWeight="600">
                  PKT #{Math.max(1, (activeTransfer?.packets_received || 0) + 1)}
                </text>
              </motion.g>
              <motion.g
                initial={{ x: 470 }}
                animate={{ x: [470, 710] }}
                transition={{ duration: 0.9, delay: 0.45, repeat: Infinity, ease: "linear" }}
              >
                <rect x="-26" y="84" width="52" height="20" rx="6" fill="#22C55E" />
                <text x="0" y="98" textAnchor="middle" fill="#fff" fontSize="9.5" fontWeight="600">
                  VERIFIED
                </text>
              </motion.g>
            </>
          )}

          {/* Rogue Attacker Node (Appears in the middle when MITM / Tamper detected!) */}
          {isBlocked && (
            <g>
              <line
                x1="450"
                y1="100"
                x2="450"
                y2="195"
                stroke="#EF4444"
                strokeWidth="2.2"
                strokeDasharray="4 4"
              />
              <motion.circle
                cx={450}
                cy={198}
                r={26}
                fill="rgba(239,68,68,0.22)"
                stroke="#EF4444"
                strokeWidth="2"
                initial={{ scale: 0.9, opacity: 0.7 }}
                animate={{ scale: [0.95, 1.15, 0.95], opacity: [0.85, 0.4, 0.85] }}
                transition={{ duration: 1.4, repeat: Infinity }}
              />
              <text x="450" y="195" textAnchor="middle" fill="#FCA5A5" fontSize="10" fontWeight="700">
                ATTACKER
              </text>
              <text x="450" y="209" textAnchor="middle" fill="#FECACA" fontSize="8.5">
                {activeTransfer?.attacker_ip || "203.0.113.99"}
              </text>
            </g>
          )}

          {/* Node 1: Sender Laptop */}
          <g>
            <rect
              x="40"
              y="58"
              width="140"
              height="84"
              rx="14"
              fill="rgba(17,24,39,0.92)"
              stroke="#6366F1"
              strokeWidth="1.6"
            />
            <text x="110" y="86" textAnchor="middle" fill="#A5B4FC" fontSize="10" fontWeight="600">
              SENDER LAPTOP
            </text>
            <text x="110" y="104" textAnchor="middle" fill="#F3F2EE" fontSize="11" fontWeight="600">
              {activeTransfer?.sender_ip || "Local Host"}
            </text>
            <text x="110" y="122" textAnchor="middle" fill="#9CA3AF" fontSize="9.5">
              {activeTransfer ? `${activeTransfer.total_packets} Split Packets` : `${previewTotalPackets} Packets Ready`}
            </text>
          </g>

          {/* Node 2: AI Guard Inspector */}
          <g>
            <circle
              cx="450"
              cy="100"
              r="44"
              fill={isBlocked ? "rgba(127,29,29,0.8)" : "rgba(16,13,35,0.95)"}
              stroke={isBlocked ? "#EF4444" : "#A855F7"}
              strokeWidth="2"
            />
            <text x="450" y="95" textAnchor="middle" fill="#F3F2EE" fontSize="10.5" fontWeight="700">
              SENTINEL AI
            </text>
            <text x="450" y="111" textAnchor="middle" fill={isBlocked ? "#FCA5A5" : "#C4B5FD"} fontSize="9">
              {isBlocked ? "THREAT BLOCKED" : "SHA-256 + ML"}
            </text>
          </g>

          {/* Node 3: Receiver Laptop */}
          <g>
            <rect
              x="720"
              y="58"
              width="140"
              height="84"
              rx="14"
              fill="rgba(17,24,39,0.92)"
              stroke={isCompleted ? "#22C55E" : "#A855F7"}
              strokeWidth="1.6"
            />
            <text x="790" y="86" textAnchor="middle" fill="#C4B5FD" fontSize="10" fontWeight="600">
              RECEIVER LAPTOP
            </text>
            <text x="790" y="104" textAnchor="middle" fill="#F3F2EE" fontSize="11" fontWeight="600">
              {activeTransfer?.target_ip || targetIp}
            </text>
            <text x="790" y="122" textAnchor="middle" fill="#9CA3AF" fontSize="9.5">
              {isCompleted ? "File Verified" : txStatus}
            </text>
          </g>
        </svg>

        {socketAudit && (
          <div className="mt-4 pt-3 border-t border-white/[0.06] grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
            <div className="rounded-xl bg-white/[0.02] border border-white/10 px-3.5 py-2.5">
              <span className="text-muted-foreground">Authorized Transfer Port Peers (8000):</span>{" "}
              <strong className="text-emerald-300">{socketAudit.authorized_peers.length}</strong>
            </div>
            <div className="rounded-xl bg-white/[0.02] border border-white/10 px-3.5 py-2.5">
              <span className="text-muted-foreground">Unauthorized 3rd-Party Connections:</span>{" "}
              <strong
                className={
                  socketAudit.unauthorized_peers.length > 0 ? "text-red-400" : "text-emerald-300"
                }
              >
                {socketAudit.unauthorized_peers.length}
              </strong>
            </div>
          </div>
        )}
      </CyberCard>

      {/* Role Toggle Tabs */}
      <div className="flex gap-2 mb-5">
        <button
          type="button"
          onClick={() => setRoleTab("sender")}
          className={`px-4 py-2 rounded-full text-xs font-medium border transition ${
            roleTab === "sender"
              ? "bg-indigo-500/25 border-indigo-400 text-white"
              : "bg-white/[0.03] border-white/10 text-hero-sub"
          }`}
        >
          Sender Mode (Split & Send Data)
        </button>
        <button
          type="button"
          onClick={() => setRoleTab("receiver")}
          className={`px-4 py-2 rounded-full text-xs font-medium border transition ${
            roleTab === "receiver"
              ? "bg-indigo-500/25 border-indigo-400 text-white"
              : "bg-white/[0.03] border-white/10 text-hero-sub"
          }`}
        >
          Receiver Mode (Accept / Reject Incoming)
        </button>
      </div>

      {statusMsg && (
        <div className="mb-5 rounded-xl border border-indigo-400/35 bg-indigo-500/15 px-4 py-2.5 text-xs text-indigo-100 flex flex-wrap items-center justify-between gap-2">
          <span>{statusMsg}</span>
          {activeTransfer?.status === "ACCEPTED" &&
            getPendingChunks(activeTransfer?.transfer_id) &&
            !sending && (
              <button
                type="button"
                onClick={() => streamPackets(activeTransfer.transfer_id)}
                className="px-3 py-1 rounded-full bg-indigo-500/35 hover:bg-indigo-500/50 text-white font-medium"
              >
                Start Sending Packets Now
              </button>
            )}
        </div>
      )}

      {roleTab === "sender" ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <CyberCard className="lg:col-span-7">
            <h2 className="font-heading text-base font-medium mb-4 flex items-center gap-2">
              <Laptop className="w-4 h-4 text-indigo-300" />
              Configure Target Laptop & Data Payload
            </h2>
            <form onSubmit={handleRequestTransfer} className="space-y-4 text-xs">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-muted-foreground mb-1">
                    Target Laptop IP Address
                  </label>
                  <input
                    type="text"
                    required
                    value={targetIp}
                    onChange={(e) => setTargetIp(e.target.value)}
                    placeholder="e.g. 192.168.1.24 or 127.0.0.1"
                    className="w-full rounded-xl bg-white/[0.03] border border-white/10 px-3.5 py-2.5 font-mono text-foreground"
                  />
                </div>
                <div>
                  <label className="block text-muted-foreground mb-1">
                    Packet Split Chunk Size
                  </label>
                  <select
                    value={chunkSize}
                    onChange={(e) => setChunkSize(Number(e.target.value))}
                    className="w-full rounded-xl bg-[#0e0b22] border border-white/10 px-3.5 py-2.5 text-foreground"
                  >
                    <option value={512}>512 Bytes / packet</option>
                    <option value={1024}>1 KB (1024 B) / packet</option>
                    <option value={4096}>4 KB / packet</option>
                    <option value={16384}>16 KB / packet (Fast)</option>
                    <option value={65536}>64 KB / packet (Ultra Fast)</option>
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-muted-foreground mb-1.5">
                  Select File to Send (Optional — or edit payload text below)
                </label>
                <label className="cursor-pointer rounded-xl border border-dashed border-indigo-400/35 bg-indigo-500/[0.05] hover:bg-indigo-500/[0.1] p-4 flex items-center justify-between gap-3">
                  <div className="flex items-center gap-2.5">
                    <FileUp className="w-4 h-4 text-indigo-300" />
                    <span className="text-foreground">
                      {selectedFile
                        ? `${selectedFile.name} (${selectedFile.size.toLocaleString()} bytes)`
                        : "Choose any file from your laptop"}
                    </span>
                  </div>
                  {selectedFile && (
                    <button
                      type="button"
                      onClick={(e) => {
                        e.preventDefault();
                        setSelectedFile(null);
                      }}
                      className="text-red-300 hover:underline"
                    >
                      Clear
                    </button>
                  )}
                  <input
                    type="file"
                    className="hidden"
                    onChange={(e) => setSelectedFile(e.target.files?.[0] || null)}
                  />
                </label>
              </div>

              {!selectedFile && (
                <div>
                  <label className="block text-muted-foreground mb-1">
                    Or Type Text Data Payload
                  </label>
                  <textarea
                    rows={3}
                    value={customText}
                    onChange={(e) => setCustomText(e.target.value)}
                    className="w-full rounded-xl bg-white/[0.03] border border-white/10 p-3 font-mono text-foreground"
                  />
                </div>
              )}

              {/* Lab MITM Tamper Simulation Toggle */}
              <div className="rounded-xl border border-amber-500/30 bg-amber-500/[0.06] p-3 flex items-center justify-between gap-3">
                <div className="flex items-start gap-2">
                  <Skull className="w-4 h-4 text-amber-300 shrink-0 mt-0.5" />
                  <div>
                    <p className="font-semibold text-amber-200">
                      LAB TEST: Simulate MITM Hacker Attack During Transfer
                    </p>
                    <p className="text-[11px] text-muted-foreground">
                      Injects a tampered packet mid-stream so you can verify Sentinel AI blocks it and fires an alert.
                    </p>
                  </div>
                </div>
                <input
                  type="checkbox"
                  checked={simulateMitmNext}
                  onChange={(e) => setSimulateMitmNext(e.target.checked)}
                  className="h-4 w-4"
                />
              </div>

              <LiquidGlassButton
                type="submit"
                variant="primary"
                withArrow
                disabled={sending}
                className="w-full"
              >
                <Send className="w-4 h-4" />
                {sending ? "Streaming Verified Packets..." : "Request Send (Wait for Receiver Accept)"}
              </LiquidGlassButton>
            </form>
          </CyberCard>

          <CyberCard className="lg:col-span-5 space-y-4">
            <h2 className="font-heading text-base font-medium flex items-center gap-2">
              <Split className="w-4 h-4 text-purple-300" />
              Packet Split Summary
            </h2>
            <div className="space-y-2.5 text-xs">
              <div className="flex justify-between py-2 border-b border-white/[0.06]">
                <span className="text-muted-foreground">Payload Size</span>
                <span className="font-mono font-semibold">{previewSize.toLocaleString()} bytes</span>
              </div>
              <div className="flex justify-between py-2 border-b border-white/[0.06]">
                <span className="text-muted-foreground">Packet Chunk Size</span>
                <span className="font-mono">{chunkSize} bytes</span>
              </div>
              <div className="flex justify-between py-2 border-b border-white/[0.06]">
                <span className="text-muted-foreground">Total Split Packets</span>
                <span className="text-lg font-heading font-semibold text-indigo-300">
                  {previewTotalPackets} Packet{previewTotalPackets > 1 ? "s" : ""}
                </span>
              </div>
              <div className="flex justify-between py-2">
                <span className="text-muted-foreground">Two-Laptop LAN Tip</span>
                <span className="text-right text-hero-sub max-w-[220px]">
                  Open <span className="font-mono">Receiver Mode</span> in a 2nd browser tab (or on Laptop B via Wi-Fi IP) to click Accept.
                </span>
              </div>
            </div>
          </CyberCard>
        </div>
      ) : (
        <CyberCard className="space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="font-heading text-base font-medium flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              Incoming Transfer Requests (Receiver Gate)
            </h2>
            <button
              type="button"
              onClick={loadTransfers}
              className="text-xs text-indigo-300 hover:text-white"
            >
              Refresh
            </button>
          </div>

          {transfers.length === 0 ? (
            <div className="py-12 text-center text-xs text-muted-foreground">
              No incoming transfers yet. Initiate one from Sender Mode.
            </div>
          ) : (
            <div className="space-y-3">
              {transfers.map((tx) => (
                <div
                  key={tx.transfer_id}
                  onClick={() => setActiveTransfer(tx)}
                  className="rounded-xl bg-white/[0.025] border border-white/10 p-4 flex flex-wrap items-center justify-between gap-4 text-xs cursor-pointer hover:border-indigo-400/40"
                >
                  <div>
                    <p className="font-semibold text-foreground">
                      {tx.filename} <span className="font-mono text-indigo-300">({tx.transfer_id})</span>
                    </p>
                    <p className="text-muted-foreground mt-1">
                      From {tx.sender_ip} ({tx.sender_email}) → Target {tx.target_ip} •{" "}
                      {tx.file_size} bytes split into <strong>{tx.total_packets} packets</strong>
                    </p>
                    <p className="text-[11px] text-hero-sub mt-1">
                      Status: <strong>{tx.status}</strong> ({tx.packets_received}/{tx.total_packets} received)
                    </p>
                  </div>

                  <div className="flex items-center gap-2">
                    {tx.status === "AWAITING_ACCEPTANCE" && (
                      <>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleRespond(tx.transfer_id, "accept");
                          }}
                          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full bg-emerald-500/20 hover:bg-emerald-500/30 text-emerald-200 font-medium"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          Accept
                        </button>
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleRespond(tx.transfer_id, "reject");
                          }}
                          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full bg-red-500/20 hover:bg-red-500/30 text-red-200 font-medium"
                        >
                          <XCircle className="w-3.5 h-3.5" />
                          Reject
                        </button>
                      </>
                    )}
                    {tx.status === "COMPLETED" && (
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          handleDownload(tx);
                        }}
                        className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-full bg-indigo-500/20 hover:bg-indigo-500/30 text-indigo-200 font-medium"
                      >
                        <Download className="w-3.5 h-3.5" />
                        Download Verified File
                      </button>
                    )}
                    {tx.status === "THREAT_BLOCKED" && (
                      <span className="inline-flex items-center gap-1 text-red-300 font-semibold">
                        <ShieldAlert className="w-4 h-4" />
                        Quarantined
                      </span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </CyberCard>
      )}
    </DashboardLayout>
  );
};
