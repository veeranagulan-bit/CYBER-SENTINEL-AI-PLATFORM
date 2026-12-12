import React, { useEffect, useState } from "react";
import {
  Background,
  Controls,
  Edge,
  Node,
  ReactFlow,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { Network } from "lucide-react";
import { CyberCard } from "../components/CyberCard";
import { DemoBanner } from "../components/DemoBanner";
import { useMode } from "../context/ModeContext";
import { DashboardLayout } from "../layouts/DashboardLayout";
import { api } from "../services/api";
import { DEMO_TOPOLOGY } from "../services/demoData";

interface TopoResponse {
  nodes: Array<{
    id: string;
    label: string;
    node_type: string;
    suspicious: boolean;
    max_risk: number;
    packet_count: number;
  }>;
  edges: Array<{
    id: string;
    source: string;
    target: string;
    protocol: string;
    packets: number;
    suspicious: boolean;
    threat_category: string;
  }>;
}

export const NetworkTopology: React.FC = () => {
  const { isDemoMode } = useMode();
  const [nodes, setNodes] = useState<Node[]>([]);
  const [edges, setEdges] = useState<Edge[]>([]);

  useEffect(() => {
    const buildGraph = (topo: TopoResponse) => {
      const rfNodes: Node[] = topo.nodes.map((n, idx) => {
        const angle = (idx / Math.max(1, topo.nodes.length)) * Math.PI * 2;
        const radius = n.node_type === "router" ? 40 : 210 + (idx % 2) * 55;
        return {
          id: n.id,
          position: {
            x: 340 + Math.cos(angle) * radius,
            y: 230 + Math.sin(angle) * radius,
          },
          data: {
            label: `${n.label} (${n.node_type.toUpperCase()})`,
          },
          style: {
            background: n.suspicious
              ? "rgba(239, 68, 68, 0.18)"
              : n.node_type === "router"
              ? "rgba(99, 102, 241, 0.25)"
              : "rgba(17, 24, 39, 0.88)",
            color: "#f3f2ee",
            border: n.suspicious
              ? "1.5px solid rgba(239, 68, 68, 0.75)"
              : "1px solid rgba(99, 102, 241, 0.45)",
            borderRadius: "14px",
            padding: "8px 12px",
            fontSize: "11px",
            backdropFilter: "blur(8px)",
          },
        };
      });

      const rfEdges: Edge[] = topo.edges.map((e) => ({
        id: e.id,
        source: e.source,
        target: e.target,
        label: e.suspicious ? `${e.threat_category} (${e.packets} pkts)` : `${e.protocol} (${e.packets})`,
        animated: true,
        style: {
          stroke: e.suspicious ? "#EF4444" : "#6366F1",
          strokeWidth: e.suspicious ? 2.2 : 1.5,
        },
        labelStyle: {
          fill: e.suspicious ? "#FCA5A5" : "#A5B4FC",
          fontSize: 10,
        },
        labelBgStyle: {
          fill: "#090717",
          fillOpacity: 0.85,
        },
      }));

      setNodes(rfNodes);
      setEdges(rfEdges);
    };

    if (isDemoMode) {
      buildGraph(DEMO_TOPOLOGY);
      return;
    }

    api
      .get<TopoResponse>("/api/network/topology")
      .then((res) => buildGraph(res.data))
      .catch(() => {
        setNodes([]);
        setEdges([]);
      });
  }, [isDemoMode]);

  return (
    <DashboardLayout
      title="Interactive Network Topology"
      subtitle="Live React Flow asset graph mapping servers, routers, endpoints, and anomalous edges"
    >
      <DemoBanner />

      <CyberCard className="p-0 overflow-hidden">
        <div className="px-5 py-3.5 border-b border-white/10 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex items-center gap-2 text-hero-sub">
            <Network className="w-4 h-4 text-indigo-300" />
            <span>
              {isDemoMode
                ? "DEMO MODE — Sample Infrastructure Topology"
                : "Live Topology Built from Observed Network Events"}
            </span>
          </div>
          <div className="flex items-center gap-4">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-indigo-400" /> Nominal Flow
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-red-500" /> Suspicious Node / Path
            </span>
          </div>
        </div>

        {nodes.length === 0 ? (
          <div className="h-[520px] flex items-center justify-center text-sm text-muted-foreground px-6 text-center">
            No live topology relationships observed yet. Ingest network telemetry or switch to Demo Mode to inspect sample topology.
          </div>
        ) : (
          <div style={{ width: "100%", height: 540 }}>
            <ReactFlow nodes={nodes} edges={edges} fitView>
              <Background color="rgba(255,255,255,0.06)" gap={22} />
              <Controls />
            </ReactFlow>
          </div>
        )}
      </CyberCard>
    </DashboardLayout>
  );
};
