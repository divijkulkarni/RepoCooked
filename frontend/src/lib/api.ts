import type {
  DashboardSummary,
  Finding,
  FindingListResponse,
  SampleRepo,
  ScanDetail,
  ScanSummary,
  SettingsStatus,
} from "../types/api";

export const API_BASE = (import.meta.env.VITE_API_BASE_URL || "").replace(/\/$/, "");

export async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...init?.headers,
    },
  });
  if (res.status === 401 && !API_BASE) {
    window.location.assign("/api/auth/login");
    throw new Error("Sign in with GitHub.");
  }
  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const body = await res.json();
      if (body?.detail) detail = Array.isArray(body.detail)
        ? body.detail.map((v: {msg?: string}) => v.msg || "Invalid value").join(" · ")
        : String(body.detail);
    } catch {
      // ignore non-JSON body
    }
    throw new Error(detail);
  }
  if (!res.headers.get("content-type")?.includes("application/json")) {
    throw new Error("Expected an API response. Check the backend connection and Vite proxy.");
  }
  return (await res.json()) as T;
}

export const api = {
  getDashboardSummary: () => request<DashboardSummary>("/api/dashboard/summary"),
  getSamples: () => request<SampleRepo[]>("/api/samples"),
  listScans: (limit = 25) => request<ScanSummary[]>(`/api/scans?limit=${limit}`),
  getScan: (scanId: string) => request<ScanDetail>(`/api/scans/${encodeURIComponent(scanId)}`),
  cancelScan: (id: string) => request<{status:string}>(`/api/scans/${encodeURIComponent(id)}/cancel`, { method: "POST" }),
  createScan: (payload: {
    profile?: string;
    scan_mode?: string;
    check_lock_advisories?: boolean;
    github_app?: boolean;
    pull_request?: number;
    url?: string;
    sample_name?: string;
    branch?: string;
    enable_ai?: boolean;
    selected_analyzers?: string[];
  }) =>
    request<ScanSummary>("/api/scans", {
      method: "POST",
      body: JSON.stringify(payload),
    }),
  getFindings: (
    scanId: string,
    params?: { severity?: string; analyzer?: string; search?: string; cluster_id?: number }
  ) => {
    const qs = new URLSearchParams();
    if (params?.severity && params.severity !== "all") qs.set("severity", params.severity);
    if (params?.analyzer && params.analyzer !== "all") qs.set("analyzer", params.analyzer);
    if (params?.search?.trim()) qs.set("search", params.search.trim());
    if (params?.cluster_id !== undefined) qs.set("cluster_id", String(params.cluster_id));
    const query = qs.toString() ? `?${qs.toString()}` : "";
    return request<FindingListResponse>(`/api/findings/${encodeURIComponent(scanId)}${query}`);
  },
  getFinding: (findingId: string) => request<Finding>(`/api/finding/${encodeURIComponent(findingId)}`),
  feedback: (id: string, label: "actionable" | "false_positive" | "clear" | "suppress", reason?: string) =>
    request<Finding>(`/api/finding/${encodeURIComponent(id)}/feedback?label=${label}`, {method: "POST", body: reason ? JSON.stringify({reason}) : undefined}),
  comment: (id: string) =>
    request<{url: string}>(`/api/finding/${encodeURIComponent(id)}/comment`, {method: "POST"}),
  explainFinding: (findingId: string) =>
    request<Finding>(`/api/finding/${encodeURIComponent(findingId)}/explain`, { method: "POST" }),
  getSettingsStatus: (probe=true) => request<SettingsStatus>("/api/settings/status"+(probe?"":"?probe=false")),
  reportUrl: (scanId: string, format: "json" | "html" | "sarif" | "sbom", download = false) =>
    `${API_BASE}/api/reports/${encodeURIComponent(scanId)}?format=${format}${download ? "&download=true" : ""}`,
};
