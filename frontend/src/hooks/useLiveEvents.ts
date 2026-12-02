import { useEffect, useRef, useState, useCallback } from "react";
import { NetworkEvent } from "@/lib/api";
import api from "@/lib/api";

const MAX_EVENTS = 2000; // Problem 8: raised from 500 to 2000

export interface DesktopPush {
  type: "desktop_push";
  severity: string;
  title: string;
  body: string;
  timestamp: string;
  src_ip: string;
  event_id: string;
}

export function useLiveEvents() {
  const [events, setEvents]   = useState<NetworkEvent[]>([]);
  const [connected, setConnected] = useState(false);
  const [lastPush, setLastPush]   = useState<DesktopPush | null>(null);
  const [epsHistory, setEpsHistory] = useState<number[]>(Array(30).fill(0)); // Problem 9
  const wsRef    = useRef<WebSocket | null>(null);
  const retryRef = useRef<ReturnType<typeof setTimeout>>();
  const permRef  = useRef<NotificationPermission>("default");
  const newEventCount = useRef(0); // Problem 9: tracks events per window

  // Request browser notification permission once on mount
  useEffect(() => {
    if ("Notification" in window) {
      Notification.requestPermission().then(p => { permRef.current = p; });
    }
  }, []);

  // Seed dashboard with recent events on first load
  useEffect(() => {
    const token = localStorage.getItem("nids_token");
    if (!token) return;
    api.get<NetworkEvent[]>("/api/events/recent", { params: { count: 100 } })
      .then(r => { if (r.data?.length) setEvents(r.data.slice(0, MAX_EVENTS)); })
      .catch(() => {});
  }, []);

  // Problem 9: eps ticker — count events every 2.5s accurately
  useEffect(() => {
    const id = setInterval(() => {
      const count = newEventCount.current;
      newEventCount.current = 0;
      setEpsHistory(prev => [...prev.slice(1), count]);
    }, 2500);
    return () => clearInterval(id);
  }, []);

  const fireDesktopNotification = useCallback((push: DesktopPush) => {
    setLastPush(push);
    // Problem 12 & 13: always re-check permission before firing
    if ("Notification" in window) {
      if (Notification.permission === "granted") {
        const n = new Notification(push.title, {
          body: push.body,
          icon: "/favicon.ico",
          badge: "/favicon.ico",
          tag: `nids-${push.severity}-${Date.now()}`, // unique tag so notifications don't replace each other
          requireInteraction: push.severity === "critical" || push.severity === "high",
        });
        n.onclick = () => { window.focus(); window.location.hash = "/alerts"; n.close(); };
      } else if (Notification.permission === "default") {
        // Re-request if still default
        Notification.requestPermission().then(p => {
          permRef.current = p;
        });
      }
    }
  }, []);

  const connect = useCallback(() => {
    const token = localStorage.getItem("nids_token");
    if (!token) return;

    const wsBase = import.meta.env.VITE_WS_URL ||
      `${window.location.protocol === "https:" ? "wss:" : "ws:"}//${window.location.host}`;
    const ws = new WebSocket(`${wsBase}/api/events/ws`);
    wsRef.current = ws;

    ws.onopen = () => {
      ws.send(JSON.stringify({ type: "auth", token }));
      setConnected(true);
    };

    ws.onmessage = (e) => {
      try {
        const msg = JSON.parse(e.data);
        if (msg.type === "desktop_push") {
          fireDesktopNotification(msg as DesktopPush);
          return;
        }
        const event = msg as NetworkEvent;
        newEventCount.current += 1; // Problem 9: count for eps
        setEvents(prev => [event, ...prev].slice(0, MAX_EVENTS));
      } catch { /* ignore parse errors */ }
    };

    ws.onclose = () => {
      setConnected(false);
      retryRef.current = setTimeout(connect, 3000);
    };
    ws.onerror = () => ws.close();
  }, [fireDesktopNotification]);

  useEffect(() => {
    connect();
    return () => { clearTimeout(retryRef.current); wsRef.current?.close(); };
  }, [connect]);

  return {
    events,
    connected,
    lastPush,
    epsHistory, // Problem 9: expose eps history for sparkline
    clearEvents: () => setEvents([]),
    dismissPush: () => setLastPush(null),
  };
}
