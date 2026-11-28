import { AlertTriangle, Inbox, Loader2, RefreshCw } from "lucide-react";
import * as React from "react";
import { Badge, Button, Card, CardContent, Skeleton } from "@/components/ui/primitives";
import type { Confidence, FindingStatus, ScanStatus, Severity } from "@/types/api";
import { CONFIDENCE_LABEL, cn, SEVERITY_COLOR, STATUS_LABEL } from "@/utils/format";

export function PageHeader({
  title,
  description,
  actions,
}: {
  title: string;
  description?: React.ReactNode;
  actions?: React.ReactNode;
}) {
  return (
    <div className="mb-6 flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
        {description ? <p className="text-muted-foreground mt-1 max-w-3xl text-sm">{description}</p> : null}
      </div>
      {actions ? <div className="flex flex-wrap gap-2">{actions}</div> : null}
    </div>
  );
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[11px] font-bold tracking-wide uppercase"
      style={{ background: `${SEVERITY_COLOR[severity]}22`, color: SEVERITY_COLOR[severity] }}
    >
      <span className="size-1.5 rounded-full" style={{ background: SEVERITY_COLOR[severity] }} />
      {severity}
    </span>
  );
}

export function ConfidenceBadge({ confidence }: { confidence: Confidence }) {
  const v =
    confidence === "confirmed" || confidence === "high"
      ? "default"
      : confidence === "needs_manual_verification"
        ? "warning"
        : "secondary";
  return <Badge variant={v}>{CONFIDENCE_LABEL[confidence]}</Badge>;
}

export function FindingStatusBadge({ status }: { status: FindingStatus }) {
  const v =
    status === "resolved"
      ? "success"
      : status === "false_positive" || status === "accepted_risk"
        ? "secondary"
        : status === "reopened"
          ? "danger"
          : status === "in_remediation"
            ? "info"
            : "outline";
  return <Badge variant={v}>{STATUS_LABEL[status]}</Badge>;
}

export function ScanStatusBadge({ status }: { status: ScanStatus }) {
  const map: Record<ScanStatus, "success" | "danger" | "secondary" | "info" | "warning"> = {
    completed: "success",
    failed: "danger",
    cancelled: "secondary",
    running: "info",
    queued: "warning",
    pending: "warning",
  };
  return (
    <Badge variant={map[status]}>
      {status === "running" ? <Loader2 className="size-3 animate-spin" /> : null}
      {status}
    </Badge>
  );
}

export function MethodBadge({ method }: { method: string | null | undefined }) {
  const m = (method ?? "").toUpperCase();
  const color: Record<string, string> = {
    GET: "text-sky-400 bg-sky-500/10",
    POST: "text-emerald-400 bg-emerald-500/10",
    PUT: "text-amber-400 bg-amber-500/10",
    PATCH: "text-violet-400 bg-violet-500/10",
    DELETE: "text-red-400 bg-red-500/10",
  };
  if (!m) return null;
  return (
    <span
      className={cn(
        "inline-block min-w-[52px] rounded px-1.5 py-0.5 text-center font-mono text-[11px] font-bold",
        color[m] ?? "bg-muted text-muted-foreground",
      )}
    >
      {m}
    </span>
  );
}

export function EmptyState({
  title,
  description,
  action,
  icon: Icon = Inbox,
}: {
  title: string;
  description?: string;
  action?: React.ReactNode;
  icon?: React.ComponentType<{ className?: string }>;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed px-6 py-14 text-center">
      <Icon className="text-muted-foreground mb-3 size-8" />
      <p className="text-sm font-medium">{title}</p>
      {description ? <p className="text-muted-foreground mt-1 max-w-md text-sm">{description}</p> : null}
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}

export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const message = error instanceof Error ? error.message : "Something went wrong";
  return (
    <div
      role="alert"
      className="flex flex-col items-center justify-center rounded-xl border border-red-500/30 bg-red-500/5 px-6 py-10 text-center"
    >
      <AlertTriangle className="mb-3 size-7 text-red-400" />
      <p className="text-sm font-medium">Could not load data</p>
      <p className="text-muted-foreground mt-1 max-w-md text-sm">{message}</p>
      {onRetry ? (
        <Button variant="outline" size="sm" className="mt-4" onClick={onRetry}>
          <RefreshCw /> Retry
        </Button>
      ) : null}
    </div>
  );
}

export function LoadingRows({ rows = 5 }: { rows?: number }) {
  return (
    <div className="space-y-2" aria-busy="true" aria-label="Loading">
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} className="h-10 w-full" />
      ))}
    </div>
  );
}

export function StatCard({
  label,
  value,
  hint,
  accent,
  icon: Icon,
}: {
  label: string;
  value: React.ReactNode;
  hint?: React.ReactNode;
  accent?: string;
  icon?: React.ComponentType<{ className?: string }>;
}) {
  return (
    <Card>
      <CardContent className="p-4">
        <div className="flex items-center justify-between">
          <p className="text-muted-foreground text-xs font-medium">{label}</p>
          {Icon ? <Icon className="text-muted-foreground size-4" /> : null}
        </div>
        <p
          className="mt-2 text-2xl font-semibold tabular-nums"
          style={accent ? { color: accent } : undefined}
        >
          {value}
        </p>
        {hint ? <p className="text-muted-foreground mt-1 text-xs">{hint}</p> : null}
      </CardContent>
    </Card>
  );
}

export function Pagination({
  page,
  pageSize,
  total,
  onPage,
}: {
  page: number;
  pageSize: number;
  total: number;
  onPage: (p: number) => void;
}) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  if (total <= pageSize) return null;
  return (
    <nav className="mt-4 flex items-center justify-between text-sm" aria-label="Pagination">
      <span className="text-muted-foreground">
        {(page - 1) * pageSize + 1}–{Math.min(page * pageSize, total)} of {total}
      </span>
      <div className="flex gap-2">
        <Button variant="outline" size="sm" disabled={page <= 1} onClick={() => onPage(page - 1)}>
          Previous
        </Button>
        <Button variant="outline" size="sm" disabled={page >= pages} onClick={() => onPage(page + 1)}>
          Next
        </Button>
      </div>
    </nav>
  );
}

export function CodeBlock({ children, className }: { children: React.ReactNode; className?: string }) {
  return (
    <pre
      className={cn(
        "overflow-x-auto rounded-lg border bg-[#060b16] p-3 font-mono text-[12px] leading-relaxed [overflow-wrap:anywhere] whitespace-pre-wrap text-slate-200",
        className,
      )}
    >
      {children}
    </pre>
  );
}

export function Field({
  label,
  error,
  hint,
  children,
  htmlFor,
}: {
  label: string;
  error?: string;
  hint?: string;
  children: React.ReactNode;
  htmlFor?: string;
}) {
  return (
    <div className="space-y-1.5">
      <label htmlFor={htmlFor} className="text-muted-foreground text-xs font-medium">
        {label}
      </label>
      {children}
      {error ? (
        <p className="text-xs text-red-400" role="alert">
          {error}
        </p>
      ) : hint ? (
        <p className="text-muted-foreground text-xs">{hint}</p>
      ) : null}
    </div>
  );
}

export class ErrorBoundary extends React.Component<{ children: React.ReactNode }, { error: Error | null }> {
  state = { error: null as Error | null };
  static getDerivedStateFromError(error: Error) {
    return { error };
  }
  render() {
    if (this.state.error) {
      return (
        <div className="p-8">
          <ErrorState error={this.state.error} onRetry={() => this.setState({ error: null })} />
        </div>
      );
    }
    return this.props.children;
  }
}
