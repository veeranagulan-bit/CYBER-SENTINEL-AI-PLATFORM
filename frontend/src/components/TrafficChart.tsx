import React from "react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

interface TrafficChartProps {
  data: Array<Record<string, any>>;
  xKey?: string;
  height?: number;
  primaryKey?: string;
  primaryLabel?: string;
  secondaryKey?: string;
  secondaryLabel?: string;
}

export const TrafficChart: React.FC<TrafficChartProps> = ({
  data,
  xKey = "time",
  height = 260,
  primaryKey = "packets",
  primaryLabel = "Packets",
  secondaryKey = "threats",
  secondaryLabel = "Threats",
}) => {
  if (!data || data.length === 0) {
    return (
      <div
        style={{ height }}
        className="flex items-center justify-center text-sm text-muted-foreground border border-dashed border-white/10 rounded-xl"
      >
        No telemetry time-series data recorded yet.
      </div>
    );
  }

  return (
    <div style={{ width: "100%", height }}>
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 10, right: 12, left: -10, bottom: 0 }}>
          <defs>
            <linearGradient id="csTrafficFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#6366F1" stopOpacity={0.45} />
              <stop offset="95%" stopColor="#6366F1" stopOpacity={0.02} />
            </linearGradient>
            <linearGradient id="csThreatFill" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#EF4444" stopOpacity={0.45} />
              <stop offset="95%" stopColor="#EF4444" stopOpacity={0.02} />
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.06)" />
          <XAxis dataKey={xKey} stroke="#9ca3af" fontSize={11} tickLine={false} />
          <YAxis stroke="#9ca3af" fontSize={11} tickLine={false} />
          <Tooltip
            contentStyle={{
              backgroundColor: "rgba(13, 10, 28, 0.94)",
              borderColor: "rgba(99, 102, 241, 0.35)",
              borderRadius: "12px",
              color: "#f3f2ee",
              fontSize: "12px",
            }}
          />
          <Area
            type="monotone"
            dataKey={primaryKey}
            name={primaryLabel}
            stroke="#6366F1"
            strokeWidth={2}
            fill="url(#csTrafficFill)"
          />
          {secondaryKey && (
            <Area
              type="monotone"
              dataKey={secondaryKey}
              name={secondaryLabel}
              stroke="#EF4444"
              strokeWidth={2}
              fill="url(#csThreatFill)"
            />
          )}
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
};
