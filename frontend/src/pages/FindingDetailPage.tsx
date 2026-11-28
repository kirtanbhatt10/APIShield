import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Bot, ExternalLink, Sparkles } from "lucide-react";
import * as React from "react";
import { Link, useParams } from "react-router-dom";
import { toast } from "sonner";
import {
  CodeBlock,
  ConfidenceBadge,
  ErrorState,
  Field,
  FindingStatusBadge,
  LoadingRows,
  MethodBadge,
  PageHeader,
  SeverityBadge,
} from "@/components/common";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  Input,
  Select,
  Textarea,
} from "@/components/ui/primitives";
import { useAuth } from "@/hooks/auth";
import { api } from "@/services/api";
import type { Evidence, Explanation, FindingStatus } from "@/types/api";
import { CATEGORY_LABEL, formatDate, STATUS_LABEL, TRANSITIONS } from "@/utils/format";

function EvidenceBlock({ ev }: { ev: Evidence }) {
  const req = ev.request_method
    ? [
        `${ev.request_method} ${ev.request_url ?? ""}`,
        ...Object.entries(ev.request_headers).map(([k, v]) => `${k}: ${v}`),
        ...(ev.request_body ? ["", ev.request_body] : []),
      ].join("\n")
    : null;
  const res =
    ev.response_status !== null
      ? [
          `HTTP ${ev.response_status}${ev.elapsed_ms ? `  (${ev.elapsed_ms} ms)` : ""}`,
          ...Object.entries(ev.response_headers).map(([k, v]) => `${k}: ${v}`),
          ...(ev.response_excerpt ? ["", ev.response_excerpt] : []),
        ].join("\n")
      : null;
  return (
    <div className="rounded-lg border p-3">
      <div className="mb-2 flex items-center justify-between">
        <p className="text-sm font-medium">{ev.label}</p>
        <span className="text-muted-foreground text-[11px]">{formatDate(ev.created_at)}</span>
      </div>
      {ev.observation ? <p className="text-muted-foreground mb-2 text-sm">{ev.observation}</p> : null}
      <div className="grid gap-2 lg:grid-cols-2">
        {req ? (
          <div>
            <p className="text-muted-foreground mb-1 text-[11px] font-semibold uppercase">Request</p>
            <CodeBlock>{req}</CodeBlock>
          </div>
        ) : null}
        {res ? (
          <div>
            <p className="text-muted-foreground mb-1 text-[11px] font-semibold uppercase">Response</p>
            <CodeBlock>{res}</CodeBlock>
          </div>
        ) : null}
      </div>
      {Object.keys(ev.data).length ? (
        <CodeBlock className="mt-2">{JSON.stringify(ev.data, null, 2)}</CodeBlock>
      ) : null}
    </div>
  );
}

function Assistant({ findingId }: { findingId: string }) {
  const status = useQuery({ queryKey: ["ai-status"], queryFn: api.ai.status });
  const settings = useQuery({ queryKey: ["settings"], queryFn: api.settings.get });
  const [withEvidence, setWithEvidence] = React.useState(false);
  const [result, setResult] = React.useState<Explanation | null>(null);
  const explain = useMutation({
    mutationFn: (useAi: boolean) =>
      api.findings.explain(findingId, {
        use_ai: useAi,
        consent: useAi && Boolean(settings.data?.ai_consent),
        include_evidence: withEvidence,
      }),
    onSuccess: setResult,
    onError: (e: Error) => toast.error(e.message),
  });
  const aiReady = status.data?.enabled && (!status.data.external || settings.data?.ai_consent);
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Bot className="size-4" /> Security assistant
        </CardTitle>
        <p className="text-muted-foreground text-xs">
          Explains this finding. It cannot change targets or run scans.{" "}
          {status.data?.enabled
            ? `AI provider: ${status.data.provider}${status.data.external ? " (external — requires consent in Settings)" : " (local)"}.`
            : "No AI provider configured; deterministic guidance is used."}
        </p>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="flex flex-wrap gap-2">
          <Button
            variant="outline"
            size="sm"
            onClick={() => explain.mutate(false)}
            disabled={explain.isPending}
          >
            Explain (deterministic)
          </Button>
          <Button size="sm" onClick={() => explain.mutate(true)} disabled={!aiReady || explain.isPending}>
            <Sparkles /> Explain with AI
          </Button>
        </div>
        {aiReady ? (
          <label className="text-muted-foreground flex items-center gap-2 text-xs">
            <input
              type="checkbox"
              checked={withEvidence}
              onChange={(e) => setWithEvidence(e.target.checked)}
            />
            Include redacted evidence excerpts (bodies are never sent whole)
          </label>
        ) : null}
        {result ? (
          <div className="space-y-3 text-sm">
            {result.ai_generated ? (
              <Badge variant="info">
                AI-generated · {result.provider} {result.model} — verify before acting
              </Badge>
            ) : (
              <Badge variant="secondary">Deterministic guidance</Badge>
            )}
            {result.warnings.map((w) => (
              <p key={w} className="text-xs text-amber-300">
                {w}
              </p>
            ))}
            {(
              [
                ["Summary", result.summary],
                ["Impact", result.impact],
                ["Remediation", result.remediation],
                ["Developer guidance", result.developer_guidance],
                ["False-positive considerations", result.false_positive_notes],
              ] as const
            ).map(([k, v]) => (
              <div key={k}>
                <p className="text-muted-foreground text-[11px] font-semibold uppercase">{k}</p>
                <p className="whitespace-pre-wrap">{v}</p>
              </div>
            ))}
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}

export function FindingDetailPage() {
  const { id = "" } = useParams();
  const qc = useQueryClient();
  const { can } = useAuth();
  const f = useQuery({ queryKey: ["finding", id], queryFn: () => api.findings.get(id) });
  const [next, setNext] = React.useState<FindingStatus | "">("");
  const [note, setNote] = React.useState("");
  const [cvss, setCvss] = React.useState("");
  const update = (data: Awaited<ReturnType<typeof api.findings.get>>) => {
    qc.setQueryData(["finding", id], data);
    void qc.invalidateQueries({ queryKey: ["findings"] });
    void qc.invalidateQueries({ queryKey: ["dashboard"] });
  };
  const status = useMutation({
    mutationFn: () => api.findings.setStatus(id, next, note),
    onSuccess: (d) => {
      update(d);
      toast.success(`Status changed to ${STATUS_LABEL[d.status]}`);
      setNext("");
      setNote("");
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const addNote = useMutation({
    mutationFn: () => api.findings.note(id, note),
    onSuccess: (d) => {
      update(d);
      setNote("");
      toast.success("Note added");
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const setScore = useMutation({
    mutationFn: () => api.findings.cvss(id, cvss || null),
    onSuccess: (d) => {
      update(d);
      toast.success(d.cvss_score !== null ? `CVSS ${d.cvss_score}` : "CVSS cleared");
    },
    onError: (e: Error) => toast.error(e.message),
  });
  if (f.isLoading) return <LoadingRows rows={8} />;
  if (f.isError) return <ErrorState error={f.error} onRetry={() => void f.refetch()} />;
  const d = f.data!;
  const needsNote = next === "accepted_risk" || next === "false_positive";
  return (
    <>
      <PageHeader
        title={d.title}
        description={
          <span className="flex flex-wrap items-center gap-2">
            <SeverityBadge severity={d.severity} />
            <ConfidenceBadge confidence={d.confidence} />
            <FindingStatusBadge status={d.status} />
            <span>{CATEGORY_LABEL[d.category] ?? d.category}</span>
            {d.owasp ? <Badge variant="outline">{d.owasp}</Badge> : null}
            {d.cwe ? <Badge variant="outline">{d.cwe}</Badge> : null}
            {d.cvss_score !== null ? <Badge variant="outline">CVSS {d.cvss_score}</Badge> : null}
          </span>
        }
      />
      <div className="grid gap-4 xl:grid-cols-[1fr_380px]">
        <div className="space-y-4">
          <Card>
            <CardContent className="space-y-4 p-5">
              <div className="flex flex-wrap items-center gap-2 text-sm">
                <MethodBadge method={d.method} />
                <code className="font-mono break-all">{d.path}</code>
                {d.parameter ? <Badge variant="secondary">param: {d.parameter}</Badge> : null}
                <span className="text-muted-foreground">
                  on{" "}
                  <Link to={`/targets/${d.target_id}`} className="text-primary hover:underline">
                    {d.target_name}
                  </Link>
                </span>
              </div>
              <section>
                <h3 className="text-muted-foreground mb-1 text-xs font-semibold uppercase">Description</h3>
                <p className="text-sm whitespace-pre-wrap">{d.description}</p>
              </section>
              {d.impact ? (
                <section>
                  <h3 className="text-muted-foreground mb-1 text-xs font-semibold uppercase">Impact</h3>
                  <p className="text-sm">{d.impact}</p>
                </section>
              ) : null}
              {d.reproduction.length ? (
                <section>
                  <h3 className="text-muted-foreground mb-1 text-xs font-semibold uppercase">Reproduction</h3>
                  <ol className="list-decimal space-y-1 pl-5 text-sm">
                    {d.reproduction.map((s) => (
                      <li key={s}>{s}</li>
                    ))}
                  </ol>
                </section>
              ) : null}
              <section>
                <h3 className="text-muted-foreground mb-1 text-xs font-semibold uppercase">
                  Suggested remediation
                </h3>
                <p className="text-sm">{d.remediation}</p>
              </section>
              {d.references.length ? (
                <section>
                  <h3 className="text-muted-foreground mb-1 text-xs font-semibold uppercase">References</h3>
                  <ul className="space-y-1 text-sm">
                    {d.references.map((r) => (
                      <li key={r}>
                        <a
                          href={r}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="text-primary inline-flex items-center gap-1 break-all hover:underline"
                        >
                          {r} <ExternalLink className="size-3" />
                        </a>
                      </li>
                    ))}
                  </ul>
                </section>
              ) : null}
            </CardContent>
          </Card>
          <Card>
            <CardHeader>
              <CardTitle>Evidence ({d.evidence.length})</CardTitle>
              <p className="text-muted-foreground text-xs">
                Credentials, tokens, cookies and sensitive fields are redacted before storage.
              </p>
            </CardHeader>
            <CardContent className="space-y-3">
              {d.evidence.length === 0 ? (
                <p className="text-muted-foreground text-sm">No evidence stored.</p>
              ) : null}
              {d.evidence.map((ev) => (
                <EvidenceBlock key={ev.id} ev={ev} />
              ))}
            </CardContent>
          </Card>
        </div>
        <div className="space-y-4">
          {can("analyst") ? (
            <Card>
              <CardHeader>
                <CardTitle>Triage</CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                <Field label="Change status" htmlFor="f-status">
                  <Select
                    id="f-status"
                    value={next}
                    onChange={(e) => setNext(e.target.value as FindingStatus)}
                  >
                    <option value="">Select…</option>
                    {TRANSITIONS[d.status].map((s) => (
                      <option key={s} value={s}>
                        {STATUS_LABEL[s]}
                      </option>
                    ))}
                  </Select>
                </Field>
                <Field label={needsNote ? "Justification (required)" : "Note"} htmlFor="f-note">
                  <Textarea id="f-note" value={note} onChange={(e) => setNote(e.target.value)} />
                </Field>
                <div className="flex gap-2">
                  <Button
                    onClick={() => status.mutate()}
                    disabled={!next || (needsNote && !note.trim()) || status.isPending}
                  >
                    Update status
                  </Button>
                  <Button
                    variant="outline"
                    onClick={() => addNote.mutate()}
                    disabled={!note.trim() || addNote.isPending}
                  >
                    Add note
                  </Button>
                </div>
                <Field
                  label="Analyst CVSS v3.1 vector (optional)"
                  htmlFor="f-cvss"
                  hint="APIShield computes the score from your vector; it never invents one."
                >
                  <div className="flex gap-2">
                    <Input
                      id="f-cvss"
                      className="font-mono text-xs"
                      placeholder="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"
                      value={cvss}
                      onChange={(e) => setCvss(e.target.value)}
                    />
                    <Button variant="outline" onClick={() => setScore.mutate()} disabled={setScore.isPending}>
                      Set
                    </Button>
                  </div>
                </Field>
              </CardContent>
            </Card>
          ) : null}
          <Assistant findingId={d.id} />
          <Card>
            <CardHeader>
              <CardTitle>Timeline</CardTitle>
            </CardHeader>
            <CardContent>
              <dl className="mb-4 grid grid-cols-2 gap-2 text-xs">
                <dt className="text-muted-foreground">First seen</dt>
                <dd>{formatDate(d.first_seen_at)}</dd>
                <dt className="text-muted-foreground">Last seen</dt>
                <dd>{formatDate(d.last_seen_at)}</dd>
                <dt className="text-muted-foreground">Occurrences</dt>
                <dd>{d.occurrences}</dd>
                <dt className="text-muted-foreground">Rule</dt>
                <dd className="font-mono">{d.rule_id}</dd>
              </dl>
              <ol className="space-y-3 border-l pl-4">
                {[...d.history].reverse().map((h) => (
                  <li key={h.id} className="text-xs">
                    <p className="font-medium">
                      {h.action === "status" ? `${h.from_status ?? "—"} → ${h.to_status}` : h.action}
                      {h.scan_id ? (
                        <Link to={`/scans/${h.scan_id}`} className="text-primary ml-2 hover:underline">
                          scan
                        </Link>
                      ) : null}
                    </p>
                    {h.note ? <p className="text-muted-foreground">{h.note}</p> : null}
                    <p className="text-muted-foreground text-[11px]">
                      {formatDate(h.created_at)} {h.actor_email ? `· ${h.actor_email}` : ""}
                    </p>
                  </li>
                ))}
              </ol>
            </CardContent>
          </Card>
        </div>
      </div>
    </>
  );
}
