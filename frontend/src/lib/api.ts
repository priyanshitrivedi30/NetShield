import axios from "axios";

const API_BASE = import.meta.env.VITE_API_URL || "";
const api = axios.create({ baseURL: API_BASE });

api.interceptors.request.use((config) => {
  const token = localStorage.getItem("nids_token");
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

api.interceptors.response.use(
  (r) => r,
  (err) => {
    if (err.response?.status === 401) {
      localStorage.removeItem("nids_token");
      window.location.href = "/login";
    }
    return Promise.reject(err);
  }
);

export default api;

export interface NetworkEvent {
  id: string;
  timestamp: string;
  source: "suricata" | "tshark";
  event_type: string;
  src_ip?: string;
  dst_ip?: string;
  src_port?: number;
  dst_port?: number;
  protocol?: string;
  severity: "low" | "medium" | "high" | "critical";
  alert_data?: { signature?: string; category?: string; action?: string };
  http_data?: { method?: string; uri?: string; status_code?: number };
  dns_data?: { query?: string; query_type?: string };
  tls_data?: { sni?: string; ja3?: string };
  ml_scores?: {
    anomaly_score?: number;
    isolation_forest_score?: number;
    ip_baseline_score?: number;
    conn_rate_per_min?: number;
    unique_ports_per_min?: number;
    label?: string;
    status?: string;
    progress?: number;
  };
  acknowledged: boolean;
  notes?: string;
}

export interface AlertStats {
  total: number;
  by_severity: Record<string, number>;
  by_source: Record<string, number>;
  by_event_type: Record<string, number>;
}

export interface ScanResult {
  target_ip: string;
  scan_type: string;
  output: string;
  error?: string;
}

export interface AnomalyStatus {
  ready: boolean;
  warmup_samples_seen: number;
  warmup_samples_needed: number;
  warmup_pct: number;
  description: string;
}

export interface BackendHealth {
  status: string;
  checks: { redis?: string; postgres?: string; [key: string]: string | undefined };
}

export const login = (username: string, password: string) =>
  api.post<{ access_token: string; token_type: string }>(
    "/api/auth/token",
    new URLSearchParams({ username, password }),
    { headers: { "Content-Type": "application/x-www-form-urlencoded" } }
  );

export const fetchAlerts = (params?: Record<string, string | number | boolean>) =>
  api.get<NetworkEvent[]>("/api/alerts", { params }).then((r) => r.data);

export const fetchStats = (since?: string) =>
  api.get<AlertStats>("/api/alerts/stats", { params: since ? { since } : {} }).then((r) => r.data);

export const acknowledgeAlert = (id: string, notes?: string) =>
  api.patch<NetworkEvent>(`/api/alerts/${id}`, { acknowledged: true, notes }).then((r) => r.data);

export const scanAlertTarget = (alertId: string, scanType = "quick") =>
  api.post<ScanResult>(`/api/scan/alert/${alertId}?scan_type=${scanType}`).then((r) => r.data);

export const scanIP = (target_ip: string, scan_type = "quick") =>
  api.post<ScanResult>("/api/scan/ip", { target_ip, scan_type }).then((r) => r.data);

export const fetchSensorHealth = () =>
  api.get("/api/scan/sensor-health").then((r) => r.data);

export const uploadPcap = (file: File) => {
  const fd = new FormData();
  fd.append("file", file);
  return api.post("/api/pcap/upload", fd).then((r) => r.data);
};

export const fetchAnomalyStatus = () =>
  api.get<AnomalyStatus>("/api/anomaly/status").then((r) => r.data);

export const fetchBackendHealth = () =>
  api.get<BackendHealth>("/health").then((r) => r.data);

export const fetchRecentEvents = (count = 50) =>
  api.get<NetworkEvent[]>("/api/events/recent", { params: { count } }).then((r) => r.data);