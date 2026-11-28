import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Plus, Radar } from "lucide-react";
import * as React from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import {
  EmptyState,
  ErrorState,
  Field,
  LoadingRows,
  PageHeader,
  Pagination,
  ScanStatusBadge,
  SeverityBadge,
} from "@/components/common";
import { Dialog, DialogContent } from "@/components/ui/dialog";
import { Badge, Button, Card, Input, Select, Table, Td, Th } from "@/components/ui/primitives";
import { useAuth } from "@/hooks/auth";
import { api } from "@/services/api";
import type { ScanStatus, Severity } from "@/types/api";
import { duration, formatDate, SCAN_ACTIVE, scoreColor, SEVERITIES } from "@/utils/format";

export function NewScanDialog({
  open,
  onOpenChange,
  initialTarget,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
  initialTarget?: string;
}) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const targets = useQuery({
    queryKey: ["targets", { all: true }],
    queryFn: () => api.targets.list({ page_size: 200 }),
    enabled: open,
  });
  const profiles = useQuery({ queryKey: ["scan-profiles"], queryFn: api.scans.profiles, enabled: open });
  const scanners = useQuery({ queryKey: ["scanners"], queryFn: api.scans.scanners, enabled: open });
  const [targetId, setTargetId] = React.useState(initialTarget ?? "");
  const [profile, setProfile] = React.useState("standard");
  const [intrusive, setIntrusive] = React.useState(false);
  const [callback, setCallback] = React.useState("");
  const [objectIds, setObjectIds] = React.useState("");
  const [cats, setCats] = React.useState<string[]>([]);
  React.useEffect(() => {
    if (initialTarget) setTargetId(initialTarget);
  }, [initialTarget]);
  const target = targets.data?.items.find((t) => t.id === targetId);
  const authProfiles = useQuery({
    queryKey: ["profiles", targetId],
    queryFn: () => api.targets.profiles(targetId),
    enabled: open && Boolean(targetId),
  });
  const selectedProfile = profiles.data?.find((p) => p.slug === profile);
  const create = useMutation({
    mutationFn: () => {
      let object_ids: Record<string, Record<string, string>> = {};
      if (objectIds.trim()) object_ids = JSON.parse(objectIds) as Record<string, Record<string, string>>;
      return api.scans.create({
        target_id: targetId,
        profile,
        categories: cats.length ? cats : null,
        intrusive_confirmed: intrusive,
        ssrf_callback_url: callback || null,
        object_ids,
      });
    },
    onSuccess: (s) => {
      toast.success("Scan queued");
      void qc.invalidateQueries({ queryKey: ["scans"] });
      onOpenChange(false);
      navigate(`/scans/${s.id}`);
    },
    onError: (e: Error) =>
      toast.error(e instanceof SyntaxError ? "Object IDs must be valid JSON" : e.message),
  });
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        title="New scan"
        description="Scans respect the target's scope, request budget, rate limit and duration limit."
        className="max-w-2xl"
      >
        <div className="space-y-4">
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Target" htmlFor="ns-target">
              <Select id="ns-target" value={targetId} onChange={(e) => setTargetId(e.target.value)}>
                <option value="">Select a target…</option>
                {targets.data?.items.map((t) => (
                  <option key={t.id} value={t.id} disabled={!t.authorization_current || !t.enabled}>
                    {t.name}
                    {!t.authorization_current ? " (authorization required)" : ""}
                  </option>
                ))}
              </Select>
            </Field>
            <Field label="Profile" htmlFor="ns-profile">
              <Select
                id="ns-profile"
                value={profile}
                onChange={(e) => {
                  setProfile(e.target.value);
                  setIntrusive(false);
                }}
              >
                {profiles.data?.map((p) => (
                  <option key={p.slug} value={p.slug}>
                    {p.name}
                    {p.builtin ? "" : " (custom)"}
                  </option>
                ))}
              </Select>
            </Field>
          </div>
          {selectedProfile ? (
            <p className="text-muted-foreground text-xs">{selectedProfile.description}</p>
          ) : null}
          {target ? (
            <div className="bg-muted/30 text-muted-foreground rounded-lg border p-3 text-xs">
              Scope: {target.allowed_hosts.join(", ")} · ports {target.allowed_ports.join(", ")} · budget{" "}
              {target.max_requests} requests at {target.rate_limit_rps} req/s · {target.endpoint_count}{" "}
              endpoints · {authProfiles.data?.length ?? 0} user contexts
              {(authProfiles.data?.length ?? 0) < 2 ? " (add two to enable BOLA comparisons)" : ""}
            </div>
          ) : null}
          <details className="rounded-lg border p-3">
            <summary className="cursor-pointer text-sm font-medium">
              Limit to scanner categories (optional)
            </summary>
            <div className="mt-3 grid gap-1 sm:grid-cols-2">
              {scanners.data?.map((s) => (
                <label key={s.id} className="flex items-center gap-2 text-xs">
                  <input
                    type="checkbox"
                    checked={cats.includes(s.id)}
                    onChange={(e) =>
                      setCats(e.target.checked ? [...cats, s.id] : cats.filter((c) => c !== s.id))
                    }
                  />
                  {s.name}
                  <span className="text-muted-foreground">({s.min_profile})</span>
                  {s.intrusive ? <Badge variant="danger">intrusive</Badge> : null}
                </label>
              ))}
            </div>
          </details>
          <details className="rounded-lg border p-3">
            <summary className="cursor-pointer text-sm font-medium">Advanced options</summary>
            <div className="mt-3 space-y-3">
              <Field
                label='Object identifiers per context (JSON, e.g. {"alice": {"user_id": "1"}})'
                htmlFor="ns-ids"
                hint="Tells BOLA checks which object belongs to which user. Without it, findings are marked for manual verification."
              >
                <Input
                  id="ns-ids"
                  className="font-mono text-xs"
                  value={objectIds}
                  onChange={(e) => setObjectIds(e.target.value)}
                />
              </Field>
              <Field label="SSRF callback URL you control (comprehensive only)" htmlFor="ns-cb">
                <Input
                  id="ns-cb"
                  placeholder="https://callbacks.your-domain.example"
                  value={callback}
                  onChange={(e) => setCallback(e.target.value)}
                />
              </Field>
            </div>
          </details>
          {profile === "comprehensive" ? (
            <label className="flex items-start gap-2 rounded-lg border border-red-500/30 bg-red-500/5 p-3 text-sm">
              <input
                type="checkbox"
                className="mt-1"
                checked={intrusive}
                onChange={(e) => setIntrusive(e.target.checked)}
              />
              <span>
                <span className="flex items-center gap-1 font-medium text-red-300">
                  <AlertTriangle className="size-4" /> Run intrusive tests
                </span>
                <span className="text-muted-foreground text-xs">
                  Intrusive tests may create records (e.g. mass-assignment probes). Only enable against
                  non-production environments you are authorized to modify.
                </span>
              </span>
            </label>
          ) : null}
          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button onClick={() => create.mutate()} disabled={!targetId || create.isPending}>
              <Radar /> {create.isPending ? "Starting…" : "Start scan"}
            </Button>
          </div>
        </div>
      </DialogContent>
    </Dialog>
  );
}

function SeverityCounts({ counts }: { counts: Partial<Record<Severity, number>> }) {
  const present = SEVERITIES.filter((s) => counts[s]);
  if (!present.length) return <span className="text-muted-foreground text-xs">—</span>;
  return (
    <div className="flex flex-wrap gap-1">
      {present.map((s) => (
        <span key={s} className="inline-flex items-center gap-1 text-xs">
          <SeverityBadge severity={s} />
          {counts[s]}
        </span>
      ))}
    </div>
  );
}

export function ScanTable({ statusFilter, title }: { statusFilter?: ScanStatus; title?: string }) {
  const [page, setPage] = React.useState(1);
  const [status, setStatus] = React.useState<string>(statusFilter ?? "");
  const [targetQ, setTargetQ] = React.useState("");
  const q = useQuery({
    queryKey: ["scans", { page, status }],
    queryFn: () => api.scans.list({ page, page_size: 20, status }),
    refetchInterval: (query) =>
      query.state.data?.items.some((s) => SCAN_ACTIVE.includes(s.status)) ? 2000 : false,
  });
  const items = (q.data?.items ?? []).filter((s) =>
    targetQ ? (s.target_name ?? "").toLowerCase().includes(targetQ.toLowerCase()) : true,
  );
  return (
    <>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        {title ? <h2 className="mr-auto text-sm font-semibold">{title}</h2> : null}
        <Input
          className="w-56"
          placeholder="Filter by target"
          value={targetQ}
          onChange={(e) => setTargetQ(e.target.value)}
          aria-label="Filter by target"
        />
        <Select
          className="w-40"
          value={status}
          onChange={(e) => {
            setStatus(e.target.value);
            setPage(1);
          }}
          aria-label="Status filter"
        >
          <option value="">All statuses</option>
          {["pending", "queued", "running", "completed", "failed", "cancelled"].map((s) => (
            <option key={s}>{s}</option>
          ))}
        </Select>
      </div>
      {q.isLoading ? (
        <LoadingRows />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : items.length === 0 ? (
        <EmptyState title="No scans" description="Start a scan against an authorized target." />
      ) : (
        <Card>
          <Table>
            <thead>
              <tr>
                <Th>Status</Th>
                <Th>Target</Th>
                <Th>Profile</Th>
                <Th>Created</Th>
                <Th>Duration</Th>
                <Th>Requests</Th>
                <Th>Findings</Th>
                <Th>Score</Th>
              </tr>
            </thead>
            <tbody>
              {items.map((s) => (
                <tr key={s.id} className="hover:bg-muted/40">
                  <Td>
                    <Link to={`/scans/${s.id}`} aria-label={`Open scan ${s.id}`}>
                      <ScanStatusBadge status={s.status} />
                    </Link>
                    {SCAN_ACTIVE.includes(s.status) ? (
                      <div className="bg-muted mt-1 h-1 w-20 overflow-hidden rounded">
                        <div
                          className="bg-primary h-full transition-all"
                          style={{ width: `${s.progress}%` }}
                        />
                      </div>
                    ) : null}
                  </Td>
                  <Td>
                    <Link to={`/scans/${s.id}`} className="hover:text-primary">
                      {s.target_name}
                    </Link>
                  </Td>
                  <Td>
                    {s.profile_slug}
                    {s.intrusive_confirmed ? (
                      <Badge variant="danger" className="ml-1">
                        intrusive
                      </Badge>
                    ) : null}
                  </Td>
                  <Td className="text-xs">{formatDate(s.created_at)}</Td>
                  <Td className="text-xs">{duration(s.started_at, s.finished_at)}</Td>
                  <Td className="text-xs tabular-nums">
                    {s.requests_made}
                    {s.requests_blocked ? (
                      <span className="text-amber-400"> ({s.requests_blocked} blocked)</span>
                    ) : null}
                  </Td>
                  <Td>
                    <SeverityCounts counts={s.severity_counts} />
                  </Td>
                  <Td className={`font-semibold ${scoreColor(s.security_score)}`}>
                    {s.security_score ?? "—"}
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        </Card>
      )}
      {q.data ? <Pagination page={page} pageSize={20} total={q.data.total} onPage={setPage} /> : null}
    </>
  );
}

export function ScansPage() {
  const { can } = useAuth();
  const [params, setParams] = useSearchParams();
  const open = params.get("new") === "1";
  return (
    <>
      <PageHeader
        title="Scans"
        description="Run passive, standard or comprehensive scans. Progress updates live; scans can be cancelled at any time."
        actions={
          can("analyst") ? (
            <Button onClick={() => setParams({ new: "1" })}>
              <Plus /> New scan
            </Button>
          ) : null
        }
      />
      <ScanTable />
      <NewScanDialog
        open={open}
        onOpenChange={(v) => setParams(v ? { new: "1" } : {})}
        initialTarget={params.get("target") ?? undefined}
      />
    </>
  );
}

export function HistoryPage() {
  return (
    <>
      <PageHeader
        title="Scan history"
        description="Every scan run in this workspace, with its outcome and recorded traffic."
      />
      <ScanTable />
    </>
  );
}
