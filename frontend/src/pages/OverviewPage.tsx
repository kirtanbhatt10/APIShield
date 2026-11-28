import { useQuery } from "@tanstack/react-query";
import { Activity, CheckCircle2, Radar, ShieldAlert, Target as TargetIcon } from "lucide-react";
import { Link } from "react-router-dom";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  EmptyState,
  ErrorState,
  MethodBadge,
  PageHeader,
  ScanStatusBadge,
  SeverityBadge,
  StatCard,
} from "@/components/common";
import {
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Skeleton,
} from "@/components/ui/primitives";
import { api } from "@/services/api";
import { CATEGORY_LABEL, scoreColor, SEVERITIES, SEVERITY_COLOR, timeAgo } from "@/utils/format";

const tooltipStyle = {
  background: "var(--card)",
  border: "1px solid var(--border)",
  borderRadius: 8,
  fontSize: 12,
  color: "var(--foreground)",
};

export function OverviewPage() {
  const q = useQuery({
    queryKey: ["dashboard"],
    queryFn: () => api.dashboard.summary(30),
    refetchInterval: 15000,
  });
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />;
  const d = q.data;
  const loading = q.isLoading || !d;

  if (!loading && d.targets === 0) {
    return (
      <>
        <PageHeader title="Overview" description="Security posture across your authorized API targets." />
        <EmptyState
          icon={TargetIcon}
          title="No targets yet"
          description="Register an API you own or are authorized to test, import its specification, record authorization and run your first scan."
          action={
            <Button asChild>
              <Link to="/targets?new=1">Add your first target</Link>
            </Button>
          }
        />
      </>
    );
  }

  const openTotal = d ? SEVERITIES.reduce((a, s) => a + d.open_findings[s], 0) : 0;
  const pie = d
    ? SEVERITIES.map((s) => ({ name: s, value: d.open_findings[s] })).filter((x) => x.value > 0)
    : [];
  const categories = d
    ? Object.entries(d.open_by_category)
        .map(([k, v]) => ({ name: CATEGORY_LABEL[k] ?? k, value: v }))
        .sort((a, b) => b.value - a.value)
        .slice(0, 8)
    : [];

  return (
    <>
      <PageHeader
        title="Overview"
        description="Security posture across your authorized API targets. Every number is computed from recorded scans and findings."
        actions={
          <Button asChild>
            <Link to="/scans?new=1">
              <Radar /> New scan
            </Link>
          </Button>
        }
      />
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
        {loading ? (
          Array.from({ length: 6 }, (_, i) => <Skeleton key={i} className="h-[92px]" />)
        ) : (
          <>
            <StatCard
              label="Security score"
              value={<span className={scoreColor(d.security_score)}>{d.security_score ?? "—"}</span>}
              hint="Open findings, confidence-weighted"
              icon={ShieldAlert}
            />
            <StatCard label="Targets" value={d.targets} icon={TargetIcon} />
            <StatCard
              label="Scans"
              value={d.scans.total}
              hint={`${d.scans.completed} completed · ${d.scans.failed} failed`}
              icon={Radar}
            />
            <StatCard label="Active scans" value={d.scans.active} icon={Activity} />
            <StatCard label="Open findings" value={openTotal} hint="Excludes resolved & triaged" />
            <StatCard label="Resolved" value={d.resolved} icon={CheckCircle2} accent="#12b886" />
          </>
        )}
      </div>

      <div className="mt-3 grid grid-cols-2 gap-3 md:grid-cols-5">
        {SEVERITIES.map((s) => (
          <Link key={s} to={`/findings?severity=${s}&open_only=1`} className="group">
            <Card className="group-hover:border-primary/40 transition-colors">
              <CardContent className="flex items-center justify-between p-4">
                <SeverityBadge severity={s} />
                <span className="text-xl font-semibold tabular-nums" style={{ color: SEVERITY_COLOR[s] }}>
                  {loading ? "…" : d.open_findings[s]}
                </span>
              </CardContent>
            </Card>
          </Link>
        ))}
      </div>

      <div className="mt-6 grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Vulnerability trend</CardTitle>
            <CardDescription>New findings by severity and resolutions per day (last 30 days)</CardDescription>
          </CardHeader>
          <CardContent className="h-64">
            {loading ? (
              <Skeleton className="h-full" />
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={d.trend} margin={{ left: -20, right: 8 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
                  <XAxis
                    dataKey="date"
                    tickFormatter={(v: string) => v.slice(5)}
                    fontSize={11}
                    stroke="var(--muted-foreground)"
                  />
                  <YAxis allowDecimals={false} fontSize={11} stroke="var(--muted-foreground)" />
                  <Tooltip contentStyle={tooltipStyle} />
                  {(["critical", "high", "medium", "low"] as const).map((s) => (
                    <Area
                      isAnimationActive={false}
                      key={s}
                      type="monotone"
                      dataKey={s}
                      stackId="1"
                      stroke={SEVERITY_COLOR[s]}
                      fill={SEVERITY_COLOR[s]}
                      fillOpacity={0.25}
                    />
                  ))}
                  <Area
                    isAnimationActive={false}
                    type="monotone"
                    dataKey="resolved"
                    stroke="#12b886"
                    fill="none"
                    strokeDasharray="4 3"
                  />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Risk distribution</CardTitle>
            <CardDescription>Open findings by severity</CardDescription>
          </CardHeader>
          <CardContent className="h-64">
            {loading ? (
              <Skeleton className="h-full" />
            ) : pie.length === 0 ? (
              <div className="text-muted-foreground flex h-full items-center justify-center text-sm">
                No open findings
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    isAnimationActive={false}
                    data={pie}
                    dataKey="value"
                    nameKey="name"
                    innerRadius={55}
                    outerRadius={85}
                    paddingAngle={2}
                  >
                    {pie.map((p) => (
                      <Cell
                        key={p.name}
                        fill={SEVERITY_COLOR[p.name as keyof typeof SEVERITY_COLOR]}
                        stroke="none"
                      />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={tooltipStyle} />
                </PieChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle>Open findings by category</CardTitle>
            <CardDescription>Mapped to OWASP API Security Top 10 (2023) where applicable</CardDescription>
          </CardHeader>
          <CardContent className="h-64">
            {loading ? (
              <Skeleton className="h-full" />
            ) : categories.length === 0 ? (
              <div className="text-muted-foreground flex h-full items-center justify-center text-sm">
                No open findings
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={categories} layout="vertical" margin={{ left: 40, right: 16 }}>
                  <XAxis type="number" allowDecimals={false} fontSize={11} stroke="var(--muted-foreground)" />
                  <YAxis
                    type="category"
                    dataKey="name"
                    width={150}
                    fontSize={11}
                    stroke="var(--muted-foreground)"
                  />
                  <Tooltip contentStyle={tooltipStyle} cursor={{ fill: "var(--muted)" }} />
                  <Bar isAnimationActive={false} dataKey="value" fill="var(--accent)" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Most vulnerable endpoints</CardTitle>
            <CardDescription>Endpoints with the most open findings</CardDescription>
          </CardHeader>
          <CardContent>
            {loading ? (
              <Skeleton className="h-48" />
            ) : d.top_endpoints.length === 0 ? (
              <p className="text-muted-foreground py-10 text-center text-sm">
                No endpoint-specific findings.
              </p>
            ) : (
              <ul className="divide-y">
                {d.top_endpoints.map((e) => (
                  <li key={`${e.target_id}${e.method}${e.path}`} className="flex items-center gap-3 py-2.5">
                    <MethodBadge method={e.method} />
                    <div className="min-w-0 flex-1">
                      <p className="truncate font-mono text-xs">{e.path}</p>
                      <p className="text-muted-foreground text-[11px]">{e.target_name}</p>
                    </div>
                    <span className="text-sm font-semibold tabular-nums">{e.count}</span>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader className="flex-row items-center justify-between">
            <CardTitle>Recent scan activity</CardTitle>
            <Link to="/history" className="text-primary text-xs hover:underline">
              View all
            </Link>
          </CardHeader>
          <CardContent>
            {loading ? (
              <Skeleton className="h-48" />
            ) : d.recent_scans.length === 0 ? (
              <p className="text-muted-foreground py-10 text-center text-sm">No scans yet.</p>
            ) : (
              <ul className="divide-y">
                {d.recent_scans.map((s) => (
                  <li key={s.id}>
                    <Link to={`/scans/${s.id}`} className="flex items-center gap-3 py-2.5 hover:opacity-80">
                      <ScanStatusBadge status={s.status} />
                      <div className="min-w-0 flex-1">
                        <p className="truncate text-sm">{s.target_name}</p>
                        <p className="text-muted-foreground text-[11px]">
                          {s.profile} · {timeAgo(s.created_at)}
                        </p>
                      </div>
                      <span className="text-muted-foreground text-xs">{s.findings_count} findings</span>
                      <span
                        className={`w-8 text-right text-sm font-semibold ${scoreColor(s.security_score)}`}
                      >
                        {s.security_score ?? "—"}
                      </span>
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="flex-row items-center justify-between">
            <CardTitle>Recent findings</CardTitle>
            <Link to="/findings" className="text-primary text-xs hover:underline">
              View all
            </Link>
          </CardHeader>
          <CardContent>
            {loading ? (
              <Skeleton className="h-48" />
            ) : d.recent_findings.length === 0 ? (
              <p className="text-muted-foreground py-10 text-center text-sm">No findings recorded.</p>
            ) : (
              <ul className="divide-y">
                {d.recent_findings.map((f) => (
                  <li key={f.id}>
                    <Link
                      to={`/findings/${f.id}`}
                      className="flex items-center gap-3 py-2.5 hover:opacity-80"
                    >
                      <SeverityBadge severity={f.severity} />
                      <div className="min-w-0 flex-1">
                        <p className="truncate text-sm">{f.title}</p>
                        <p className="text-muted-foreground truncate font-mono text-[11px]">
                          {f.method} {f.path} · {f.target_name}
                        </p>
                      </div>
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      </div>
    </>
  );
}
