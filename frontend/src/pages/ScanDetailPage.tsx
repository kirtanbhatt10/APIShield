import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FileDown, StopCircle } from "lucide-react";
import * as React from "react";
import { Link, useParams } from "react-router-dom";
import { toast } from "sonner";
import {
  ConfidenceBadge,
  ErrorState,
  FindingStatusBadge,
  LoadingRows,
  MethodBadge,
  PageHeader,
  ScanStatusBadge,
  SeverityBadge,
  StatCard,
} from "@/components/common";
import { ConfirmDialog } from "@/components/ui/dialog";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  Table,
  Td,
  Th,
} from "@/components/ui/primitives";
import { useAuth } from "@/hooks/auth";
import { api } from "@/services/api";
import { cn, duration, formatDate, SCAN_ACTIVE, scoreColor } from "@/utils/format";

export function ScanDetailPage() {
  const { id = "" } = useParams();
  const qc = useQueryClient();
  const { can } = useAuth();
  const [confirm, setConfirm] = React.useState(false);
  const scan = useQuery({
    queryKey: ["scan", id],
    queryFn: () => api.scans.get(id),
    refetchInterval: (q) => (q.state.data && SCAN_ACTIVE.includes(q.state.data.status) ? 1500 : false),
  });
  const active = scan.data ? SCAN_ACTIVE.includes(scan.data.status) : false;
  const logs = useQuery({
    queryKey: ["scan-logs", id],
    queryFn: () => api.scans.logs(id),
    refetchInterval: active ? 1500 : false,
  });
  const findings = useQuery({
    queryKey: ["findings", { scan_id: id }],
    queryFn: () => api.findings.list({ scan_id: id, page_size: 200 }),
    enabled: Boolean(scan.data) && !active,
  });
  const summary = useQuery({
    queryKey: ["scan-summary", id],
    queryFn: () => api.scans.summary(id),
    enabled: Boolean(scan.data) && !active,
  });
  const cancel = useMutation({
    mutationFn: () => api.scans.cancel(id),
    onSuccess: () => {
      toast.success("Cancellation requested");
      setConfirm(false);
      void qc.invalidateQueries({ queryKey: ["scan", id] });
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const logRef = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => {
    if (logRef.current) logRef.current.scrollTop = logRef.current.scrollHeight;
  }, [logs.data?.length]);

  if (scan.isLoading) return <LoadingRows rows={6} />;
  if (scan.isError) return <ErrorState error={scan.error} onRetry={() => void scan.refetch()} />;
  const s = scan.data!;
  return (
    <>
      <PageHeader
        title={`Scan · ${s.target_name}`}
        description={
          <span className="flex flex-wrap items-center gap-2">
            <ScanStatusBadge status={s.status} /> profile {s.profile_slug}
            {s.intrusive_confirmed ? <Badge variant="danger">intrusive</Badge> : null}· created{" "}
            {formatDate(s.created_at)} · via {s.source}
          </span>
        }
        actions={
          <>
            {active && can("analyst") ? (
              <Button variant="destructive" onClick={() => setConfirm(true)} disabled={s.cancel_requested}>
                <StopCircle /> {s.cancel_requested ? "Cancelling…" : "Cancel scan"}
              </Button>
            ) : null}
            {!active ? (
              <Button asChild variant="outline">
                <Link to={`/reports?scan=${s.id}`}>
                  <FileDown /> Report
                </Link>
              </Button>
            ) : null}
          </>
        }
      />
      {active ? (
        <Card className="mb-4">
          <CardContent className="p-4">
            <div className="mb-2 flex justify-between text-sm">
              <span>{s.current_step || s.status}</span>
              <span className="tabular-nums">{s.progress.toFixed(0)}%</span>
            </div>
            <div
              className="bg-muted h-2 overflow-hidden rounded-full"
              role="progressbar"
              aria-valuenow={s.progress}
              aria-valuemin={0}
              aria-valuemax={100}
            >
              <div
                className="bg-primary h-full transition-all duration-500"
                style={{ width: `${s.progress}%` }}
              />
            </div>
          </CardContent>
        </Card>
      ) : null}
      {s.error ? (
        <div
          role="alert"
          className="mb-4 rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm text-red-300"
        >
          {s.error}
        </div>
      ) : null}
      <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
        <StatCard
          label="Security score"
          value={<span className={scoreColor(s.security_score)}>{s.security_score ?? "—"}</span>}
        />
        <StatCard label="Findings" value={s.findings_count} />
        <StatCard label="Requests sent" value={s.requests_made} />
        <StatCard
          label="Blocked by scope"
          value={s.requests_blocked}
          accent={s.requests_blocked ? "#eaaa08" : undefined}
        />
        <StatCard label="Duration" value={duration(s.started_at, s.finished_at)} />
      </div>
      {summary.data ? <p className="text-muted-foreground mt-4 text-sm">{summary.data.summary}</p> : null}
      <div className="mt-4 grid gap-4 xl:grid-cols-[1fr_420px]">
        <Card>
          <CardHeader>
            <CardTitle>Findings</CardTitle>
          </CardHeader>
          {active ? (
            <CardContent className="text-muted-foreground text-sm">
              Findings are saved when the scan finishes.
            </CardContent>
          ) : findings.isLoading ? (
            <CardContent>
              <LoadingRows />
            </CardContent>
          ) : !findings.data?.items.length ? (
            <CardContent className="text-muted-foreground text-sm">
              No findings within the tested scope and limits.
            </CardContent>
          ) : (
            <Table>
              <thead>
                <tr>
                  <Th>Severity</Th>
                  <Th>Finding</Th>
                  <Th>Confidence</Th>
                  <Th>Status</Th>
                </tr>
              </thead>
              <tbody>
                {findings.data.items.map((f) => (
                  <tr key={f.id} className="hover:bg-muted/40">
                    <Td>
                      <SeverityBadge severity={f.severity} />
                    </Td>
                    <Td>
                      <Link to={`/findings/${f.id}`} className="hover:text-primary">
                        {f.title}
                      </Link>
                      <div className="mt-0.5 flex items-center gap-2">
                        <MethodBadge method={f.method} />
                        <span className="text-muted-foreground truncate font-mono text-[11px]">{f.path}</span>
                      </div>
                    </Td>
                    <Td>
                      <ConfidenceBadge confidence={f.confidence} />
                    </Td>
                    <Td>
                      <FindingStatusBadge status={f.status} />
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Scan log</CardTitle>
          </CardHeader>
          <CardContent>
            <div
              ref={logRef}
              className="max-h-[480px] overflow-y-auto rounded-lg border bg-[#060b16] p-3 font-mono text-[11px] leading-relaxed"
              aria-live="polite"
            >
              {logs.data?.map((l) => (
                <div key={l.id} className="flex gap-2">
                  <span className="shrink-0 text-slate-500">
                    {new Date(l.created_at).toLocaleTimeString()}
                  </span>
                  <span
                    className={cn(
                      "break-all",
                      l.level === "error"
                        ? "text-red-400"
                        : l.level === "warning"
                          ? "text-amber-300"
                          : "text-slate-300",
                    )}
                  >
                    {l.message}
                  </span>
                </div>
              ))}
              {!logs.data?.length ? <span className="text-slate-500">Waiting for worker…</span> : null}
            </div>
          </CardContent>
        </Card>
      </div>
      <ConfirmDialog
        open={confirm}
        onOpenChange={setConfirm}
        title="Cancel this scan?"
        description="The scan stops after in-flight requests finish. Findings gathered so far are saved."
        confirmLabel="Cancel scan"
        destructive
        busy={cancel.isPending}
        onConfirm={() => cancel.mutate()}
      />
    </>
  );
}
