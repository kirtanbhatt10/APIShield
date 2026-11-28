// Types mirroring backend/src/apishield/schemas.py

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "confirmed" | "high" | "medium" | "low" | "needs_manual_verification";
export type FindingStatus =
  "new" | "confirmed" | "accepted_risk" | "false_positive" | "in_remediation" | "resolved" | "reopened";
export type ScanStatus = "pending" | "queued" | "running" | "completed" | "failed" | "cancelled";
export type Role = "admin" | "analyst" | "viewer";
export type AuthType = "none" | "bearer" | "jwt" | "api_key" | "basic" | "oauth2" | "custom_header";

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface User {
  id: string;
  email: string;
  full_name: string;
  role: Role;
  is_active: boolean;
  workspace_id: string;
  created_at: string;
  last_login_at: string | null;
}

export interface Token {
  access_token: string;
  token_type: string;
  expires_in: number;
}

export interface ScopeFields {
  allowed_hosts: string[];
  allowed_ports: number[];
  allowed_paths: string[];
  denied_paths: string[];
  allowed_methods: string[];
  max_requests: number;
  max_concurrency: number;
  request_timeout: number;
  max_duration_seconds: number;
  rate_limit_rps: number;
  lab_mode: boolean;
}

export interface Target extends ScopeFields {
  id: string;
  name: string;
  description: string;
  base_url: string;
  target_type: string;
  environment: string;
  enabled: boolean;
  default_headers: Record<string, string>;
  spec_format: string | null;
  spec_title: string | null;
  spec_version: string | null;
  spec_servers: string[];
  created_at: string;
  updated_at: string;
  authorized: boolean;
  authorization_current: boolean;
  endpoint_count: number;
  open_findings: number;
  last_scan_at: string | null;
}

export interface Authorization {
  id: string;
  authorized_by: string;
  statement: string;
  scope_snapshot: Record<string, unknown>;
  valid_until: string | null;
  revoked_at: string | null;
  created_at: string;
}

export interface AuthProfile {
  id: string;
  name: string;
  role_label: string;
  privilege_level: number;
  auth_type: AuthType;
  header_name: string | null;
  location: string;
  secret_hint: string;
  has_secret: boolean;
  is_default: boolean;
  rotated_at: string | null;
  created_at: string;
}

export interface EndpointParam {
  name: string;
  in: string;
  required?: boolean;
  schema?: Record<string, unknown>;
  description?: string;
}

export interface Endpoint {
  id: string;
  method: string;
  path: string;
  name: string;
  summary: string;
  operation_id: string | null;
  tags: string[];
  parameters: EndpointParam[];
  request_body: { content_type?: string; schema?: Record<string, unknown> } | null;
  responses: Record<string, { description?: string }>;
  requires_auth: boolean | null;
  deprecated: boolean;
  source: string;
  example_headers: Record<string, string>;
  example_body: string | null;
  expected_status: number | null;
  finding_count: number;
  last_tested_at: string | null;
}

export interface ImportResult {
  format: string;
  title: string;
  version: string;
  servers: string[];
  imported: number;
  updated: number;
  warnings: string[];
}

export interface Scan {
  id: string;
  target_id: string;
  profile_slug: string;
  categories: string[];
  status: ScanStatus;
  progress: number;
  current_step: string;
  intrusive_confirmed: boolean;
  cancel_requested: boolean;
  created_at: string;
  queued_at: string | null;
  started_at: string | null;
  finished_at: string | null;
  error: string | null;
  requests_made: number;
  requests_blocked: number;
  endpoints_tested: number;
  findings_count: number;
  security_score: number | null;
  source: string;
  target_name: string | null;
  severity_counts: Partial<Record<Severity, number>>;
}

export interface ScanLog {
  id: string;
  created_at: string;
  level: string;
  message: string;
}

export interface ScanProfile {
  slug: string;
  name: string;
  description: string;
  level: string;
  categories: string[];
  intrusive: boolean;
  builtin: boolean;
}

export interface Scanner {
  id: string;
  name: string;
  category: string;
  owasp: string | null;
  min_profile: string;
  intrusive: boolean;
  description: string;
}

export interface Finding {
  id: string;
  target_id: string;
  endpoint_id: string | null;
  first_scan_id: string | null;
  last_scan_id: string | null;
  assignee_id: string | null;
  rule_id: string;
  title: string;
  category: string;
  owasp: string | null;
  severity: Severity;
  confidence: Confidence;
  status: FindingStatus;
  method: string | null;
  url: string;
  path: string;
  parameter: string | null;
  occurrences: number;
  first_seen_at: string;
  last_seen_at: string;
  resolved_at: string | null;
  target_name: string | null;
}

export interface Evidence {
  id: string;
  scan_id: string | null;
  created_at: string;
  label: string;
  request_method: string | null;
  request_url: string | null;
  request_headers: Record<string, string>;
  request_body: string | null;
  response_status: number | null;
  response_headers: Record<string, string>;
  response_excerpt: string | null;
  elapsed_ms: number | null;
  observation: string;
  data: Record<string, unknown>;
}

export interface HistoryEntry {
  id: string;
  created_at: string;
  action: string;
  from_status: string | null;
  to_status: string | null;
  note: string;
  actor_id: string | null;
  scan_id: string | null;
  actor_email: string | null;
}

export interface FindingDetail extends Finding {
  description: string;
  impact: string;
  reproduction: string[];
  remediation: string;
  references: string[];
  cwe: string | null;
  cvss_vector: string | null;
  cvss_score: number | null;
  evidence: Evidence[];
  history: HistoryEntry[];
}

export interface Report {
  id: string;
  scan_id: string;
  title: string;
  format: "html" | "json" | "pdf";
  redaction: string;
  include_evidence: boolean;
  size_bytes: number;
  sha256: string;
  created_at: string;
}

export interface Explanation {
  source: "deterministic" | "ai";
  provider: string | null;
  model: string | null;
  ai_generated: boolean;
  summary: string;
  impact: string;
  remediation: string;
  false_positive_notes: string;
  developer_guidance: string;
  warnings: string[];
}

export interface ApiKey {
  id: string;
  name: string;
  prefix: string;
  created_at: string;
  last_used_at: string | null;
  expires_at: string | null;
  revoked_at: string | null;
  key?: string;
}

export interface Settings {
  theme: "dark" | "light";
  ai_consent: boolean;
  preferences: Record<string, unknown>;
}

export interface AuditEntry {
  id: string;
  created_at: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  actor_id: string | null;
  ip_address: string | null;
  details: Record<string, unknown>;
}

export interface DashboardSummary {
  targets: number;
  scans: { total: number; completed: number; active: number; failed: number; cancelled: number };
  open_findings: Record<Severity, number>;
  findings_by_status: Record<FindingStatus, number>;
  resolved: number;
  open_by_category: Record<string, number>;
  security_score: number | null;
  trend: Array<{ date: string; resolved: number } & Record<Severity, number>>;
  top_endpoints: Array<{
    target_id: string;
    method: string;
    path: string;
    count: number;
    target_name: string;
  }>;
  recent_scans: Array<{
    id: string;
    target_id: string;
    target_name: string;
    status: ScanStatus;
    profile: string;
    created_at: string;
    finished_at: string | null;
    findings_count: number;
    security_score: number | null;
  }>;
  recent_findings: Array<{
    id: string;
    title: string;
    severity: Severity;
    confidence: Confidence;
    status: FindingStatus;
    method: string | null;
    path: string;
    target_name: string;
    first_seen_at: string;
  }>;
}
