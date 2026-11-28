// Typed API client. The access token lives in sessionStorage (cleared when the tab closes)
// and is sent as a bearer header; the backend never uses cookies, so CSRF does not apply.
import type {
  ApiKey,
  AuditEntry,
  Authorization,
  AuthProfile,
  DashboardSummary,
  Endpoint,
  Explanation,
  Finding,
  FindingDetail,
  ImportResult,
  Page,
  Report,
  Scan,
  ScanLog,
  Scanner,
  ScanProfile,
  Settings,
  Target,
  Token,
  User,
} from "@/types/api";

const TOKEN_KEY = "apishield.token";
const BASE = "/api/v1";

export class ApiError extends Error {
  status: number;
  detail: unknown;
  constructor(status: number, message: string, detail?: unknown) {
    super(message);
    this.status = status;
    this.detail = detail;
  }
}

export const tokenStore = {
  get: (): string | null => sessionStorage.getItem(TOKEN_KEY),
  set: (t: string) => sessionStorage.setItem(TOKEN_KEY, t),
  clear: () => sessionStorage.removeItem(TOKEN_KEY),
};

let onUnauthorized: () => void = () => {};
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn;
}

function messageFrom(detail: unknown, fallback: string): string {
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return detail
      .map(
        (d: { loc?: unknown[]; msg?: string }) => `${(d.loc ?? []).slice(1).join(".") || "input"}: ${d.msg}`,
      )
      .join("; ");
  }
  return fallback;
}

type Query = Record<string, string | number | boolean | string[] | undefined | null>;

function qs(params?: Query): string {
  if (!params) return "";
  const sp = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "") continue;
    if (Array.isArray(v)) v.forEach((x) => sp.append(k, x));
    else sp.append(k, String(v));
  }
  const s = sp.toString();
  return s ? `?${s}` : "";
}

async function request<T>(method: string, path: string, body?: unknown, params?: Query): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  const token = tokenStore.get();
  if (token) headers.Authorization = `Bearer ${token}`;
  let payload: BodyInit | undefined;
  if (body instanceof FormData) payload = body;
  else if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }
  const res = await fetch(`${BASE}${path}${qs(params)}`, {
    method,
    headers,
    body: payload,
    credentials: "omit",
  });
  if (res.status === 401 && token) {
    tokenStore.clear();
    onUnauthorized();
  }
  if (!res.ok) {
    let detail: unknown;
    try {
      detail = (await res.json()).detail;
    } catch {
      detail = undefined;
    }
    throw new ApiError(res.status, messageFrom(detail, `Request failed (${res.status})`), detail);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

async function download(path: string): Promise<{ blob: Blob; filename: string }> {
  const token = tokenStore.get();
  const res = await fetch(`${BASE}${path}`, { headers: token ? { Authorization: `Bearer ${token}` } : {} });
  if (!res.ok) throw new ApiError(res.status, `Download failed (${res.status})`);
  const cd = res.headers.get("content-disposition") ?? "";
  const filename = /filename="([^"]+)"/.exec(cd)?.[1] ?? "report";
  return { blob: await res.blob(), filename };
}

export const api = {
  auth: {
    login: (email: string, password: string) => request<Token>("POST", "/auth/login", { email, password }),
    register: (b: { email: string; password: string; full_name?: string; workspace_name?: string }) =>
      request<Token>("POST", "/auth/register", b),
    me: () => request<User>("GET", "/auth/me"),
    logout: () => request<void>("POST", "/auth/logout"),
    changePassword: (current_password: string, new_password: string) =>
      request<void>("POST", "/auth/password", { current_password, new_password }),
  },
  apiKeys: {
    list: () => request<ApiKey[]>("GET", "/api-keys"),
    create: (name: string, expires_in_days?: number) =>
      request<ApiKey>("POST", "/api-keys", { name, expires_in_days }),
    revoke: (id: string) => request<void>("DELETE", `/api-keys/${id}`),
  },
  users: {
    list: () => request<User[]>("GET", "/users"),
    create: (b: { email: string; password: string; full_name?: string; role: string }) =>
      request<User>("POST", "/users", b),
    update: (id: string, b: Partial<Pick<User, "role" | "is_active" | "full_name">>) =>
      request<User>("PATCH", `/users/${id}`, b),
  },
  targets: {
    list: (params?: Query) => request<Page<Target>>("GET", "/targets", undefined, params),
    get: (id: string) => request<Target>("GET", `/targets/${id}`),
    create: (b: Record<string, unknown>) => request<Target>("POST", "/targets", b),
    update: (id: string, b: Record<string, unknown>) => request<Target>("PATCH", `/targets/${id}`, b),
    remove: (id: string) => request<void>("DELETE", `/targets/${id}`),
    authorizations: (id: string) => request<Authorization[]>("GET", `/targets/${id}/authorizations`),
    authorize: (id: string, b: { authorized_by: string; statement: string; valid_until?: string | null }) =>
      request<Authorization>("POST", `/targets/${id}/authorizations`, { confirm: true, ...b }),
    revokeAuthorization: (id: string, authId: string) =>
      request<void>("DELETE", `/targets/${id}/authorizations/${authId}`),
    profiles: (id: string) => request<AuthProfile[]>("GET", `/targets/${id}/auth-profiles`),
    createProfile: (id: string, b: Record<string, unknown>) =>
      request<AuthProfile>("POST", `/targets/${id}/auth-profiles`, b),
    updateProfile: (id: string, pid: string, b: Record<string, unknown>) =>
      request<AuthProfile>("PATCH", `/targets/${id}/auth-profiles/${pid}`, b),
    deleteProfile: (id: string, pid: string) =>
      request<void>("DELETE", `/targets/${id}/auth-profiles/${pid}`),
    endpoints: (id: string, params?: Query) =>
      request<Page<Endpoint>>("GET", `/targets/${id}/endpoints`, undefined, params),
    endpoint: (id: string, eid: string) => request<Endpoint>("GET", `/targets/${id}/endpoints/${eid}`),
    createEndpoint: (id: string, b: Record<string, unknown>) =>
      request<Endpoint>("POST", `/targets/${id}/endpoints`, b),
    deleteEndpoint: (id: string, eid: string) => request<void>("DELETE", `/targets/${id}/endpoints/${eid}`),
    importText: (id: string, content: string, replace = false) =>
      request<ImportResult>("POST", `/targets/${id}/import`, { content, replace }),
    importFile: (id: string, file: File, replace = false) => {
      const fd = new FormData();
      fd.append("file", file);
      return request<ImportResult>("POST", `/targets/${id}/import/file`, fd, { replace });
    },
    scans: (id: string) => request<Scan[]>("GET", `/targets/${id}/scans`),
  },
  scans: {
    list: (params?: Query) => request<Page<Scan>>("GET", "/scans", undefined, params),
    get: (id: string) => request<Scan>("GET", `/scans/${id}`),
    create: (b: Record<string, unknown>) => request<Scan>("POST", "/scans", b),
    cancel: (id: string) => request<Scan>("POST", `/scans/${id}/cancel`),
    logs: (id: string) => request<ScanLog[]>("GET", `/scans/${id}/logs`),
    summary: (id: string) => request<{ summary: string }>("GET", `/scans/${id}/summary`),
    profiles: () => request<ScanProfile[]>("GET", "/scan-profiles"),
    createProfile: (b: Record<string, unknown>) => request<ScanProfile>("POST", "/scan-profiles", b),
    deleteProfile: (slug: string) => request<void>("DELETE", `/scan-profiles/${slug}`),
    scanners: () => request<Scanner[]>("GET", "/scanners"),
  },
  findings: {
    list: (params?: Query) => request<Page<Finding>>("GET", "/findings", undefined, params),
    get: (id: string) => request<FindingDetail>("GET", `/findings/${id}`),
    setStatus: (id: string, status: string, note = "") =>
      request<FindingDetail>("POST", `/findings/${id}/status`, { status, note }),
    note: (id: string, note: string) => request<FindingDetail>("POST", `/findings/${id}/notes`, { note }),
    assign: (id: string, assignee_id: string | null) =>
      request<FindingDetail>("POST", `/findings/${id}/assign`, { assignee_id }),
    cvss: (id: string, vector: string | null) =>
      request<FindingDetail>("POST", `/findings/${id}/cvss`, { vector }),
    explain: (id: string, b: { use_ai: boolean; consent: boolean; include_evidence: boolean }) =>
      request<Explanation>("POST", `/findings/${id}/explain`, b),
  },
  reports: {
    list: (scan_id?: string) => request<Report[]>("GET", "/reports", undefined, { scan_id }),
    create: (b: {
      scan_id: string;
      format: string;
      redaction: string;
      include_evidence: boolean;
      title?: string;
    }) => request<Report>("POST", "/reports", b),
    remove: (id: string) => request<void>("DELETE", `/reports/${id}`),
    download: (id: string) => download(`/reports/${id}/download`),
  },
  dashboard: {
    summary: (days = 30) => request<DashboardSummary>("GET", "/dashboard/summary", undefined, { days }),
  },
  ai: {
    status: () =>
      request<{ enabled: boolean; provider: string | null; external: boolean }>("GET", "/ai/status"),
  },
  settings: {
    get: () => request<Settings>("GET", "/settings/me"),
    update: (b: Partial<Settings>) => request<Settings>("PATCH", "/settings/me", b),
  },
  integrations: {
    workflow: (params: Query) =>
      fetch(`${BASE}/integrations/github-actions/workflow${qs(params)}`, {
        headers: { Authorization: `Bearer ${tokenStore.get() ?? ""}` },
      }).then(async (r) => {
        if (!r.ok) throw new ApiError(r.status, "Could not generate workflow");
        return r.text();
      }),
  },
  audit: { list: (params?: Query) => request<Page<AuditEntry>>("GET", "/audit-logs", undefined, params) },
};

export function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
