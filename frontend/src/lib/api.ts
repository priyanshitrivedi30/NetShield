import axios from "axios";

// Empty base URL = same origin. nginx (frontend container) forwards /api to the backend.
const api = axios.create({ baseURL: import.meta.env.VITE_API_URL || "" });

api.interceptors.request.use((config) => {
  const token = localStorage.getItem("nids_token");
  if (token) config.headers.Authorization = `Bearer ${token}`;
  return config;
});

api.interceptors.response.use(
  (r) => r,
  (err) => {
    // An expired token on a page other than login sends you back to the login page.
    if (err.response?.status === 401 && !window.location.pathname.startsWith("/login")) {
      localStorage.removeItem("nids_token");
      window.location.href = "/login";
    }
    return Promise.reject(err);
  }
);

export default api;

export type Severity = "low" | "medium" | "high" | "critical";

export interface Alert {
  id: string;
  timestamp: string;
  source: string;
  event_type: string;
  src_ip?: string;
  dst_ip?: string;
  src_port?: number;
  dst_port?: number;
  protocol?: string;
  severity: Severity;
  alert_data?: { signature?: string; signature_id?: number | string; category?: string; action?: string };
  http_data?: Record<string, unknown>;
  dns_data?: Record<string, unknown>;
  tls_data?: Record<string, unknown>;
  geo_src?: Record<string, unknown>;
  geo_dst?: Record<string, unknown>;
  acknowledged: boolean;
  status: "new" | "investigating" | "resolved" | "false_positive";
  notes?: string;
}

export interface AlertStats {
  total: number;
  by_severity: Record<string, number>;
  by_source: Record<string, number>;
  by_event_type: Record<string, number>;
  top_source_ips: Record<string, number>;
  by_protocol: Record<string, number>;
  top_destination_ports: Record<string, number>;
}

export const login = (username: string, password: string) =>
  api.post<{ access_token: string; token_type: string }>(
    "/api/auth/token",
    new URLSearchParams({ username, password }),
    { headers: { "Content-Type": "application/x-www-form-urlencoded" } }
  );

export const fetchAlerts = (params?: Record<string, string | number | boolean>) =>
  api.get<Alert[]>("/api/alerts", { params }).then((r) => r.data);

export const fetchStats = () =>
  api.get<AlertStats>("/api/alerts/stats").then((r) => r.data);

export const acknowledgeAlert = (id: string) =>
  api.patch<Alert>(`/api/alerts/${id}`, { acknowledged: true }).then((r) => r.data);

export const updateAlert = (id: string, changes: { acknowledged?: boolean; notes?: string; status?: Alert["status"] }) =>
  api.patch<Alert>(`/api/alerts/${id}`, changes).then((r) => r.data);

export const setAlertStatus = (id: string, status: Alert["status"]) =>
  api.patch<Alert>(`/api/alerts/${id}`, { status }).then((r) => r.data);

export const fetchDailySummary = () => api.get<{
  date: string; total_alerts: number;
  common_attacks: { signature: string; count: number }[];
  top_source_ips: { ip: string; count: number }[];
  protocol_distribution: Record<string, number>;
}>("/api/analytics/daily").then((r) => r.data);

export const fetchAlertTrends = (period: "24h" | "7d") => api.get<{ period: string; timezone: string; points: { time: string; count: number }[] }>("/api/analytics/trends", { params: { period } }).then((r) => r.data);
export const fetchAlertHistory = (id: string) => api.get<{ username: string; from_status: string; to_status: string; changed_at: string }[]>(`/api/alerts/${id}/history`).then((r) => r.data);

export const uploadPcap = (file: File) => {
  const body = new FormData(); body.append("file", file);
  return api.post<PcapReport>("/api/pcap", body).then((r) => r.data);
};

export interface PcapReport {
  id: string; filename: string; packets_examined: number;
  packet_counts: Record<string, number>; protocol_counts: Record<string, number>;
  top_source_ips: { ip: string; packets: number }[]; top_destination_ips: { ip: string; packets: number }[];
  top_ports: { port: string; packets: number }[];
  communications: { source: string; destination: string; packets: number }[];
  first_seen: string | null; last_seen: string | null; suspicious_first_seen: string | null; suspicious_last_seen: string | null;
  created_at: string; packet_rows_truncated: boolean;
  suspicious_patterns: { pattern: string; count: number }[];
}

export interface PcapPacket { number: number; timestamp: string; src_ip: string; dst_ip: string; src_port: number | null; dst_port: number | null; protocol: string; tcp_flags: string }
export const fetchPcapHistory = () => api.get<PcapReport[]>("/api/pcap").then((r) => r.data);
export const fetchPcapPackets = (id: string, params: Record<string, string | number>) => api.get<{ total: number; truncated: boolean; packets: PcapPacket[] }>(`/api/pcap/${id}/packets`, { params }).then((r) => r.data);

export const lookupReputation = (ip: string) => api.get(`/api/reputation/${encodeURIComponent(ip)}`).then((r) => r.data);

export const downloadFile = async (path: string, filename: string) => {
  const response = await api.get(path, { responseType: "blob" });
  const url = URL.createObjectURL(response.data); const link = document.createElement("a");
  link.href = url; link.download = filename; link.click(); URL.revokeObjectURL(url);
};
