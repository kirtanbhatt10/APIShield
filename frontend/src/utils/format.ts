import { type ClassValue, clsx } from "clsx";
import { twMerge } from "tailwind-merge";
import type { Confidence, FindingStatus, ScanStatus, Severity } from "@/types/api";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "#f04438",
  high: "#fb6514",
  medium: "#eaaa08",
  low: "#2e90fa",
  info: "#98a2b3",
};

export const CONFIDENCE_LABEL: Record<Confidence, string> = {
  confirmed: "Confirmed",
  high: "High",
  medium: "Medium",
  low: "Low",
  needs_manual_verification: "Needs verification",
};

export const STATUS_LABEL: Record<FindingStatus, string> = {
  new: "New",
  confirmed: "Confirmed",
  accepted_risk: "Accepted risk",
  false_positive: "False positive",
  in_remediation: "In remediation",
  resolved: "Resolved",
  reopened: "Reopened",
};

// Mirrors FINDING_TRANSITIONS in backend/src/apishield/models/enums.py
export const TRANSITIONS: Record<FindingStatus, FindingStatus[]> = {
  new: ["confirmed", "false_positive", "accepted_risk", "in_remediation", "resolved"],
  confirmed: ["in_remediation", "accepted_risk", "resolved", "false_positive"],
  in_remediation: ["resolved", "accepted_risk", "confirmed"],
  accepted_risk: ["reopened"],
  false_positive: ["reopened"],
  resolved: ["reopened"],
  reopened: ["confirmed", "in_remediation", "resolved", "false_positive", "accepted_risk"],
};

export const SCAN_ACTIVE: ScanStatus[] = ["pending", "queued", "running"];

export const CATEGORY_LABEL: Record<string, string> = {
  bola: "Object level authorization",
  authentication: "Authentication",
  property_authorization: "Property level authorization",
  resource_consumption: "Resource consumption",
  function_authorization: "Function level authorization",
  business_flows: "Sensitive business flows",
  ssrf: "SSRF",
  misconfiguration: "Security misconfiguration",
  inventory: "Inventory management",
  unsafe_consumption: "Unsafe API consumption",
  injection: "Injection",
  information_disclosure: "Information disclosure",
  transport: "Transport security",
  cors: "CORS",
  http_security: "HTTP security",
};

export function formatDate(value: string | null | undefined, withTime = true): string {
  if (!value) return "—";
  const d = new Date(value);
  return withTime
    ? d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })
    : d.toLocaleDateString(undefined, { dateStyle: "medium" });
}

export function timeAgo(value: string | null | undefined): string {
  if (!value) return "never";
  const s = Math.round((Date.now() - new Date(value).getTime()) / 1000);
  if (s < 60) return "just now";
  const units: [number, string][] = [
    [60, "minute"],
    [3600, "hour"],
    [86400, "day"],
    [2592000, "month"],
  ];
  let label = `${Math.floor(s / 31536000)} years ago`;
  for (let i = units.length - 1; i >= 0; i--) {
    const [size, unit] = units[i];
    if (s >= size) {
      const n = Math.floor(s / size);
      label = `${n} ${unit}${n === 1 ? "" : "s"} ago`;
      break;
    }
  }
  return label;
}

export function duration(start: string | null, end: string | null): string {
  if (!start) return "—";
  const ms = (end ? new Date(end) : new Date()).getTime() - new Date(start).getTime();
  const s = Math.max(0, Math.round(ms / 1000));
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`;
}

export function bytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

export function scoreColor(score: number | null | undefined): string {
  if (score === null || score === undefined) return "text-muted-foreground";
  if (score >= 80) return "text-emerald-400";
  if (score >= 50) return "text-amber-400";
  return "text-red-400";
}
