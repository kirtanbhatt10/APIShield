import { useQuery } from "@tanstack/react-query";
import { Lock, Search, Unlock } from "lucide-react";
import * as React from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  CodeBlock,
  EmptyState,
  ErrorState,
  FindingStatusBadge,
  LoadingRows,
  MethodBadge,
  PageHeader,
  SeverityBadge,
} from "@/components/common";
import { Badge, Card, CardContent, CardHeader, CardTitle, Input, Select } from "@/components/ui/primitives";
import { api } from "@/services/api";
import type { Endpoint } from "@/types/api";
import { cn, formatDate } from "@/utils/format";

function EndpointDetail({ targetId, endpoint }: { targetId: string; endpoint: Endpoint }) {
  const findings = useQuery({
    queryKey: ["findings", { target_id: targetId, endpoint: endpoint.id }],
    queryFn: () => api.findings.list({ target_id: targetId, q: endpoint.path, page_size: 50 }),
  });
  const related = (findings.data?.items ?? []).filter((f) => f.endpoint_id === endpoint.id);
  const scans = useQuery({
    queryKey: ["target-scans", targetId],
    queryFn: () => api.targets.scans(targetId),
  });
  const lastCompleted = scans.data?.find((s) => s.status === "completed");
  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <div className="flex items-center gap-2">
            <MethodBadge method={endpoint.method} />
            <code className="font-mono text-sm break-all">{endpoint.path}</code>
          </div>
          <p className="text-muted-foreground text-sm">{endpoint.summary || endpoint.name}</p>
          <div className="mt-1 flex flex-wrap gap-1">
            {endpoint.requires_auth === true ? (
              <Badge variant="warning">
                <Lock className="size-3" /> auth required
              </Badge>
            ) : endpoint.requires_auth === false ? (
              <Badge variant="secondary">
                <Unlock className="size-3" /> public
              </Badge>
            ) : (
              <Badge variant="outline">auth undocumented</Badge>
            )}
            {endpoint.deprecated ? <Badge variant="danger">deprecated</Badge> : null}
            {endpoint.tags.map((t) => (
              <Badge key={t} variant="secondary">
                {t}
              </Badge>
            ))}
            <Badge variant="outline">source: {endpoint.source}</Badge>
          </div>
        </CardHeader>
        <CardContent className="space-y-4">
          <section>
            <h4 className="text-muted-foreground mb-2 text-xs font-semibold uppercase">Parameters</h4>
            {endpoint.parameters.length === 0 ? (
              <p className="text-muted-foreground text-sm">None documented.</p>
            ) : (
              <ul className="divide-y rounded-lg border">
                {endpoint.parameters.map((p) => (
                  <li
                    key={`${p.in}:${p.name}`}
                    className="flex flex-wrap items-center gap-2 px-3 py-2 text-sm"
                  >
                    <code className="font-mono">{p.name}</code>
                    <Badge variant="secondary">{p.in}</Badge>
                    {p.required ? <Badge variant="warning">required</Badge> : null}
                    <span className="text-muted-foreground text-xs">{String(p.schema?.type ?? "")}</span>
                    {p.description ? (
                      <span className="text-muted-foreground w-full text-xs">{p.description}</span>
                    ) : null}
                  </li>
                ))}
              </ul>
            )}
          </section>
          {endpoint.request_body ? (
            <section>
              <h4 className="text-muted-foreground mb-2 text-xs font-semibold uppercase">
                Request body ({endpoint.request_body.content_type})
              </h4>
              <CodeBlock>
                {JSON.stringify(endpoint.request_body.schema ?? {}, null, 2).slice(0, 4000)}
              </CodeBlock>
            </section>
          ) : null}
          <section>
            <h4 className="text-muted-foreground mb-2 text-xs font-semibold uppercase">Responses</h4>
            {Object.keys(endpoint.responses).length === 0 ? (
              <p className="text-muted-foreground text-sm">None documented.</p>
            ) : (
              <ul className="space-y-1 text-sm">
                {Object.entries(endpoint.responses).map(([code, r]) => (
                  <li key={code}>
                    <code className="mr-2 font-mono">{code}</code>
                    <span className="text-muted-foreground">{r.description}</span>
                  </li>
                ))}
              </ul>
            )}
          </section>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Testing history</CardTitle>
        </CardHeader>
        <CardContent className="text-sm">
          {lastCompleted ? (
            <p className="text-muted-foreground">
              Last completed scan of this target:{" "}
              <Link className="text-primary hover:underline" to={`/scans/${lastCompleted.id}`}>
                {formatDate(lastCompleted.finished_at)}
              </Link>{" "}
              ({scans.data?.length ?? 0} scans total)
            </p>
          ) : (
            <p className="text-muted-foreground">This target has not been scanned yet.</p>
          )}
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Associated vulnerabilities ({related.length})</CardTitle>
        </CardHeader>
        <CardContent>
          {findings.isLoading ? (
            <LoadingRows rows={2} />
          ) : related.length === 0 ? (
            <p className="text-muted-foreground text-sm">No findings recorded for this endpoint.</p>
          ) : (
            <ul className="divide-y">
              {related.map((f) => (
                <li key={f.id} className="flex items-center gap-3 py-2">
                  <SeverityBadge severity={f.severity} />
                  <Link to={`/findings/${f.id}`} className="hover:text-primary flex-1 text-sm">
                    {f.title}
                  </Link>
                  <FindingStatusBadge status={f.status} />
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

export function ExplorerPage() {
  const [params, setParams] = useSearchParams();
  const targetId = params.get("target") ?? "";
  const endpointId = params.get("endpoint") ?? "";
  const [q, setQ] = React.useState("");
  const [method, setMethod] = React.useState("");
  const [group, setGroup] = React.useState<"tag" | "none">("tag");
  const targets = useQuery({
    queryKey: ["targets", { all: true }],
    queryFn: () => api.targets.list({ page_size: 200 }),
  });
  const effectiveTarget = targetId || targets.data?.items[0]?.id || "";
  const endpoints = useQuery({
    queryKey: ["endpoints", effectiveTarget, { q, method }],
    queryFn: () => api.targets.endpoints(effectiveTarget, { q, method, page_size: 200 }),
    enabled: Boolean(effectiveTarget),
  });
  const items = React.useMemo(() => endpoints.data?.items ?? [], [endpoints.data]);
  const selected = items.find((e) => e.id === endpointId) ?? items[0];
  const groups = React.useMemo(() => {
    const m = new Map<string, Endpoint[]>();
    for (const e of items) {
      const key = group === "tag" ? (e.tags[0] ?? "untagged") : "All endpoints";
      m.set(key, [...(m.get(key) ?? []), e]);
    }
    return [...m.entries()].sort(([a], [b]) => a.localeCompare(b));
  }, [items, group]);

  if (targets.isLoading) return <LoadingRows />;
  if (targets.isError) return <ErrorState error={targets.error} />;
  if (!targets.data?.items.length) {
    return (
      <>
        <PageHeader title="API Explorer" />
        <EmptyState
          title="No targets"
          description="Add a target and import its specification to explore endpoints."
        />
      </>
    );
  }
  return (
    <>
      <PageHeader
        title="API Explorer"
        description="Browse imported endpoints, schemas, authentication requirements and related findings."
      />
      <div className="mb-4 flex flex-wrap gap-2">
        <Select
          className="w-64"
          value={effectiveTarget}
          onChange={(e) => setParams({ target: e.target.value })}
          aria-label="Target"
        >
          {targets.data.items.map((t) => (
            <option key={t.id} value={t.id}>
              {t.name}
            </option>
          ))}
        </Select>
        <div className="relative w-64">
          <Search className="text-muted-foreground absolute top-2.5 left-3 size-4" />
          <Input
            className="pl-9"
            placeholder="Search path or name"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            aria-label="Search endpoints"
          />
        </div>
        <Select
          className="w-32"
          value={method}
          onChange={(e) => setMethod(e.target.value)}
          aria-label="Method filter"
        >
          <option value="">All methods</option>
          {["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].map((m) => (
            <option key={m}>{m}</option>
          ))}
        </Select>
        <Select
          className="w-40"
          value={group}
          onChange={(e) => setGroup(e.target.value as "tag" | "none")}
          aria-label="Grouping"
        >
          <option value="tag">Group by tag</option>
          <option value="none">No grouping</option>
        </Select>
      </div>
      {endpoints.isLoading ? (
        <LoadingRows />
      ) : endpoints.isError ? (
        <ErrorState error={endpoints.error} />
      ) : items.length === 0 ? (
        <EmptyState title="No endpoints" description="Import a specification on the target page." />
      ) : (
        <div className="grid gap-4 lg:grid-cols-[360px_1fr]">
          <Card className="max-h-[75vh] overflow-y-auto">
            {groups.map(([name, eps]) => (
              <div key={name}>
                <p className="bg-card text-muted-foreground sticky top-0 border-b px-3 py-2 text-[11px] font-semibold uppercase">
                  {name} ({eps.length})
                </p>
                {eps.map((e) => (
                  <button
                    key={e.id}
                    type="button"
                    onClick={() => setParams({ target: effectiveTarget, endpoint: e.id })}
                    className={cn(
                      "hover:bg-muted/50 flex w-full cursor-pointer items-center gap-2 border-b px-3 py-2 text-left",
                      selected?.id === e.id && "bg-primary/10",
                    )}
                  >
                    <MethodBadge method={e.method} />
                    <span className="flex-1 truncate font-mono text-xs">{e.path}</span>
                    {e.finding_count ? <Badge variant="danger">{e.finding_count}</Badge> : null}
                  </button>
                ))}
              </div>
            ))}
          </Card>
          {selected ? <EndpointDetail targetId={effectiveTarget} endpoint={selected} /> : null}
        </div>
      )}
    </>
  );
}
