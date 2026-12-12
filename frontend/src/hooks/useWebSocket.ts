import { useEffect, useRef, useState } from "react";
import { getWebSocketUrl } from "../services/api";

export interface TelemetryMessage {
  type: string;
  event?: any;
  alert?: any;
  message?: string;
}

export function useWebSocket(enabled: boolean) {
  const [connected, setConnected] = useState(false);
  const [lastMessage, setLastMessage] = useState<TelemetryMessage | null>(null);
  const wsRef = useRef<WebSocket | null>(null);

  useEffect(() => {
    if (!enabled) {
      setConnected(false);
      return;
    }

    let cancelled = false;
    let pingTimer: number | undefined;

    try {
      const ws = new WebSocket(getWebSocketUrl());
      wsRef.current = ws;

      ws.onopen = () => {
        if (cancelled) return;
        setConnected(true);
        pingTimer = window.setInterval(() => {
          if (ws.readyState === WebSocket.OPEN) {
            ws.send("ping");
          }
        }, 20000);
      };

      ws.onmessage = (evt) => {
        if (cancelled) return;
        try {
          const parsed = JSON.parse(evt.data);
          if (parsed?.type !== "pong") {
            setLastMessage(parsed);
          }
        } catch {
          // ignore malformed frames
        }
      };

      ws.onclose = () => {
        if (!cancelled) setConnected(false);
      };

      ws.onerror = () => {
        if (!cancelled) setConnected(false);
      };
    } catch {
      setConnected(false);
    }

    return () => {
      cancelled = true;
      if (pingTimer) window.clearInterval(pingTimer);
      if (wsRef.current) {
        wsRef.current.close();
        wsRef.current = null;
      }
    };
  }, [enabled]);

  return { connected, lastMessage };
}
