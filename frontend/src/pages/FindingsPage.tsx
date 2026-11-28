import { useQuery } from "@tanstack/react-query";
import { Search, X } from "lucide-react";
import * as React from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  ConfidenceBadge,
  EmptyState,
  ErrorState,
  FindingStatusBadge,
  LoadingRows,
  MethodBadge,
  PageHeader,
  Pagination,
  SeverityBadge,
} from "@/components/common";
import { Button, Card, Input, Select, Table, Td, Th } from "@/components/ui/primitives";
import { api } from "@/services/api";
import { CATEGORY_LABEL, SEVERITIES, STATUS_LABEL, timeAgo } from "@/utils/format";

export function FindingsPage() {
  const [params, setParams] = useSearchParams();
  const get = (k: string) => params.get(k) ?? "";
  const set = (k: string, v: string) => {
    const next = new URLSearchParams(params);
    if (v) next.set(k, v);
    else next.delete(k);
    if (k !== "page") next.delete("page");
    setParams(next);
  };
  const page = Number(get("page") || 1);
  const [q, setQ] = React.useState(get("q"));
  React.useEffect(() => {
    const t = setTimeout(() => {
      if (q !== get("q")) set("q", q);
    }, 300);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [q]);
  const targets = useQuery({
    queryKey: ["targets", { all: true }],
    queryFn: () => api.targets.list({ page_size: 200 }),
  });
  const filters = {
    q: get("q"),
    severity: get("severity") ? [get("severity")] : undefined,
    status: get("status") ? [get("status")] : undefined,
    category: get("category") ? [get("category")] : undefined,
    target_id: get("target"),
    open_only: get("open_only") === "1",
    sort: get("sort") || "severity",
    page,
    page_size: 25,
  };
  const query = useQuery({ queryKey: ["findings", filters], queryFn: () => api.findings.list(filters) });
  const active = ["q", "severity", "status", "category", "target", "open_only"].some((k) => get(k));

  return (
    <>
      <PageHeader
        title="Vulnerabilities"
        description="Deduplicated findings across all scans. Triage, track remediation and review evidence."
      />
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <div className="relative w-64">
          <Search className="text-muted-foreground absolute top-2.5 left-3 size-4" />
          <Input
            className="pl-9"
            placeholder="Search title, path or rule"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            aria-label="Search findings"
          />
        </div>
        <Select
          className="w-36"
          value={get("severity")}
          onChange={(e) => set("severity", e.target.value)}
          aria-label="Severity"
        >
          <option value="">Any severity</option>
          {SEVERITIES.map((s) => (
            <option key={s} value={s}>
              {s}
            </option>
          ))}
        </Select>
        <Select
          className="w-40"
          value={get("status")}
          onChange={(e) => set("status", e.target.value)}
          aria-label="Status"
        >
          <option value="">Any status</option>
          {Object.entries(STATUS_LABEL).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </Select>
        <Select
          className="w-52"
          value={get("category")}
          onChange={(e) => set("category", e.target.value)}
          aria-label="Category"
        >
          <option value="">Any category</option>
          {Object.entries(CATEGORY_LABEL).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </Select>
        <Select
          className="w-44"
          value={get("target")}
          onChange={(e) => set("target", e.target.value)}
          aria-label="Target"
        >
          <option value="">Any target</option>
          {targets.data?.items.map((t) => (
            <option key={t.id} value={t.id}>
              {t.name}
            </option>
          ))}
        </Select>
        <Select
          className="w-44"
          value={get("sort") || "severity"}
          onChange={(e) => set("sort", e.target.value)}
          aria-label="Sort"
        >
          <option value="severity">Sort: severity</option>
          <option value="confidence">Sort: confidence</option>
          <option value="last_seen">Sort: last seen</option>
          <option value="first_seen">Sort: first seen</option>
          <option value="title">Sort: title</option>
        </Select>
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={get("open_only") === "1"}
            onChange={(e) => set("open_only", e.target.checked ? "1" : "")}
          />
          Open only
        </label>
        {active ? (
          <Button
            variant="ghost"
            size="sm"
            onClick={() => {
              setQ("");
              setParams({});
            }}
          >
            <X /> Clear
          </Button>
        ) : null}
      </div>
      {query.isLoading ? (
        <LoadingRows rows={8} />
      ) : query.isError ? (
        <ErrorState error={query.error} onRetry={() => void query.refetch()} />
      ) : query.data!.items.length === 0 ? (
        <EmptyState
          title={active ? "No findings match these filters" : "No findings yet"}
          description="Run a scan to populate vulnerabilities."
        />
      ) : (
        <Card>
          <Table>
            <thead>
              <tr>
                <Th>Severity</Th>
                <Th>Finding</Th>
                <Th>Target</Th>
                <Th>Confidence</Th>
                <Th>Status</Th>
                <Th>Last seen</Th>
              </tr>
            </thead>
            <tbody>
              {query.data!.items.map((f) => (
                <tr key={f.id} className="hover:bg-muted/40">
                  <Td>
                    <SeverityBadge severity={f.severity} />
                  </Td>
                  <Td className="max-w-md">
                    <Link to={`/findings/${f.id}`} className="hover:text-primary font-medium">
                      {f.title}
                    </Link>
                    <div className="mt-0.5 flex items-center gap-2">
                      <MethodBadge method={f.method} />
                      <span className="text-muted-foreground truncate font-mono text-[11px]">{f.path}</span>
                      {f.owasp ? <span className="text-muted-foreground text-[11px]">{f.owasp}</span> : null}
                    </div>
                  </Td>
                  <Td className="text-xs">{f.target_name}</Td>
                  <Td>
                    <ConfidenceBadge confidence={f.confidence} />
                  </Td>
                  <Td>
                    <FindingStatusBadge status={f.status} />
                  </Td>
                  <Td className="text-muted-foreground text-xs">
                    {timeAgo(f.last_seen_at)}
                    {f.occurrences > 1 ? ` · ×${f.occurrences}` : ""}
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        </Card>
      )}
      {query.data ? (
        <Pagination
          page={page}
          pageSize={25}
          total={query.data.total}
          onPage={(p) => set("page", String(p))}
        />
      ) : null}
    </>
  );
}
