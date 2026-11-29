import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "@/App";
import { AppLayout } from "@/layouts/AppLayout";
import { FindingDetailPage } from "@/pages/FindingDetailPage";
import { FindingsPage } from "@/pages/FindingsPage";
import { OverviewPage } from "@/pages/OverviewPage";
import { ReportsPage } from "@/pages/ReportsPage";
import { ScanDetailPage } from "@/pages/ScanDetailPage";
import { ScopeEditor } from "@/pages/TargetDetailPage";
import { NewTargetDialog, TargetsPage } from "@/pages/TargetsPage";
import type { DashboardSummary, Finding, FindingDetail, Scan, Target } from "@/types/api";
import { mockApi, page, renderApp, USER } from "./utils";

afterEach(() => {
  vi.unstubAllGlobals();
  sessionStorage.clear();
});

const target: Target = {
  id: "t1",
  name: "Payments API",
  description: "",
  base_url: "https://api.example.com",
  target_type: "openapi",
  environment: "staging",
  enabled: true,
  default_headers: {},
  allowed_hosts: ["api.example.com"],
  allowed_ports: [443],
  allowed_paths: ["/*"],
  denied_paths: [],
  allowed_methods: ["GET"],
  max_requests: 500,
  max_concurrency: 4,
  request_timeout: 10,
  max_duration_seconds: 900,
  rate_limit_rps: 5,
  lab_mode: false,
  spec_format: "openapi",
  spec_title: "Payments",
  spec_version: "1",
  spec_servers: [],
  created_at: "2026-01-01T00:00:00Z",
  updated_at: "2026-01-01T00:00:00Z",
  authorized: true,
  authorization_current: true,
  endpoint_count: 12,
  open_findings: 3,
  last_scan_at: null,
};

const finding: Finding = {
  id: "f1",
  target_id: "t1",
  endpoint_id: null,
  first_scan_id: "s1",
  last_scan_id: "s1",
  assignee_id: null,
  rule_id: "bola.cross-user-object-access",
  title: "Object of one user readable by another user",
  category: "bola",
  owasp: "API1:2023",
  severity: "high",
  confidence: "high",
  status: "new",
  method: "GET",
  url: "https://api.example.com/users/1",
  path: "/users/{id}",
  parameter: "id",
  occurrences: 1,
  first_seen_at: "2026-01-01T00:00:00Z",
  last_seen_at: "2026-01-01T00:00:00Z",
  resolved_at: null,
  target_name: "Payments API",
};

const summary: DashboardSummary = {
  targets: 1,
  scans: { total: 4, completed: 3, active: 1, failed: 0, cancelled: 0 },
  open_findings: { critical: 1, high: 2, medium: 3, low: 4, info: 5 },
  findings_by_status: {
    new: 1,
    confirmed: 0,
    accepted_risk: 0,
    false_positive: 0,
    in_remediation: 0,
    resolved: 2,
    reopened: 0,
  },
  resolved: 2,
  open_by_category: { bola: 2 },
  security_score: 42,
  trend: [{ date: "2026-01-01", critical: 1, high: 0, medium: 0, low: 0, info: 0, resolved: 0 }],
  top_endpoints: [
    { target_id: "t1", method: "GET", path: "/users/{id}", count: 2, target_name: "Payments API" },
  ],
  recent_scans: [],
  recent_findings: [],
};

const scan: Scan = {
  id: "s1",
  target_id: "t1",
  profile_slug: "standard",
  categories: [],
  status: "running",
  progress: 40,
  current_step: "Running Injection indicators",
  intrusive_confirmed: false,
  cancel_requested: false,
  created_at: "2026-01-01T00:00:00Z",
  queued_at: null,
  started_at: "2026-01-01T00:00:00Z",
  finished_at: null,
  error: null,
  requests_made: 120,
  requests_blocked: 3,
  endpoints_tested: 12,
  findings_count: 0,
  security_score: null,
  source: "dashboard",
  target_name: "Payments API",
  severity_counts: {},
};

describe("authentication & navigation", () => {
  it("redirects anonymous users to the login page", async () => {
    mockApi({});
    sessionStorage.clear();
    const { MemoryRouter } = await import("react-router-dom");
    const { QueryClient, QueryClientProvider } = await import("@tanstack/react-query");
    const { AuthProvider } = await import("@/hooks/auth");
    const { render } = await import("@testing-library/react");
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter initialEntries={["/findings"]}>
          <AuthProvider>
            <App />
          </AuthProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(await screen.findByRole("heading", { name: /sign in to apishield/i })).toBeInTheDocument();
  });

  it("validates the login form before calling the API", async () => {
    const { calls } = mockApi({});
    sessionStorage.clear();
    const { LoginPage } = await import("@/pages/AuthPages");
    renderApp(<LoginPage />);
    sessionStorage.clear();
    await userEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByText("Enter a valid email")).toBeInTheDocument();
    expect(calls.filter((c) => c.path.includes("/auth/login"))).toHaveLength(0);
  });

  it("renders all navigation entries without dead links", async () => {
    mockApi({ "GET /auth/me": USER });
    renderApp(<AppLayout />);
    const nav = await screen.findByRole("navigation", { name: "Main" });
    for (const label of [
      "Overview",
      "Targets",
      "API Explorer",
      "Scans",
      "Vulnerabilities",
      "Security Reports",
      "Scan History",
      "Integrations",
      "Settings",
      "Documentation",
    ]) {
      expect(within(nav).getByRole("link", { name: label })).toHaveAttribute("href");
    }
  });
});

describe("dashboard", () => {
  it("renders metrics from the backend summary", async () => {
    mockApi({ "GET /auth/me": USER, "GET /dashboard/summary": summary });
    renderApp(<OverviewPage />);
    expect(await screen.findByText("42")).toBeInTheDocument();
    expect(screen.getByText("/users/{id}")).toBeInTheDocument();
    expect(screen.getByText("Open findings")).toBeInTheDocument();
  });

  it("shows an empty state when there are no targets", async () => {
    mockApi({ "GET /auth/me": USER, "GET /dashboard/summary": { ...summary, targets: 0 } });
    renderApp(<OverviewPage />);
    expect(await screen.findByText("No targets yet")).toBeInTheDocument();
  });

  it("shows an error state with retry", async () => {
    mockApi({ "GET /auth/me": USER, "GET /dashboard/summary": new Response("{}", { status: 500 }) });
    renderApp(<OverviewPage />);
    expect(await screen.findByRole("alert")).toHaveTextContent("Could not load data");
    expect(screen.getByRole("button", { name: /retry/i })).toBeInTheDocument();
  });
});

describe("targets", () => {
  it("lists targets with authorization state", async () => {
    mockApi({ "GET /auth/me": USER, "GET /targets": page([target]) });
    renderApp(<TargetsPage />);
    expect(await screen.findByText("Payments API")).toBeInTheDocument();
    expect(screen.getByText("Current")).toBeInTheDocument();
  });

  it("shows loading skeletons first", () => {
    mockApi({ "GET /auth/me": USER, "GET /targets": () => new Promise(() => {}) });
    renderApp(<TargetsPage />);
    expect(screen.getByLabelText("Loading")).toBeInTheDocument();
  });

  it("validates and creates a target", async () => {
    const { calls } = mockApi({ "GET /auth/me": USER, "POST /targets": target });
    renderApp(<NewTargetDialog open onOpenChange={() => {}} />);
    await userEvent.click(screen.getByRole("button", { name: "Create target" }));
    expect(await screen.findByText("Name is required")).toBeInTheDocument();
    await userEvent.type(screen.getByLabelText("Name"), "Payments API");
    await userEvent.type(screen.getByLabelText("Base URL"), "https://api.example.com");
    await userEvent.click(screen.getByRole("button", { name: "Create target" }));
    await waitFor(() =>
      expect(calls.some((c) => c.method === "POST" && c.path === "/api/v1/targets")).toBe(true),
    );
    const post = calls.find((c) => c.method === "POST")!;
    expect(post.body).toMatchObject({
      name: "Payments API",
      base_url: "https://api.example.com",
      lab_mode: false,
    });
  });

  it("edits a target's scope and sends the parsed values", async () => {
    const { calls } = mockApi({
      "GET /auth/me": USER,
      "PATCH /targets/t1": { ...target, authorization_current: false },
    });
    renderApp(<ScopeEditor target={target} />);
    const hosts = await screen.findByLabelText(/Allowed hosts/);
    // Fields stay read-only until the current user's role is known.
    await waitFor(() => expect(hosts).toBeEnabled());
    await userEvent.clear(hosts);
    await userEvent.type(hosts, "api.example.com{enter}eu.api.example.com");
    await userEvent.type(screen.getByLabelText(/Denied paths/), "/admin/*");
    const ports = screen.getByLabelText("Allowed ports");
    await userEvent.clear(ports);
    await userEvent.type(ports, "443, 8443");
    await userEvent.click(screen.getByRole("checkbox", { name: "POST" }));
    const maxRequests = screen.getByLabelText("Max requests");
    await userEvent.clear(maxRequests);
    await userEvent.type(maxRequests, "200");
    await userEvent.click(screen.getByRole("button", { name: "Save scope" }));
    await waitFor(() =>
      expect(calls.some((c) => c.method === "PATCH" && c.path === "/api/v1/targets/t1")).toBe(true),
    );
    expect(calls.find((c) => c.method === "PATCH")!.body).toMatchObject({
      allowed_hosts: ["api.example.com", "eu.api.example.com"],
      allowed_ports: [443, 8443],
      denied_paths: ["/admin/*"],
      allowed_methods: ["GET", "POST"],
      max_requests: 200,
    });
  });
});

describe("scans", () => {
  it("displays live progress and allows cancellation", async () => {
    const { calls } = mockApi({
      "GET /auth/me": USER,
      "GET /scans/s1": scan,
      "GET /scans/s1/logs": [
        { id: "l1", created_at: "2026-01-01T00:00:01Z", level: "info", message: "Starting scanner cors" },
      ],
      "POST /scans/s1/cancel": { ...scan, cancel_requested: true },
    });
    renderApp(<ScanDetailPage />, { path: "/scans/:id", route: "/scans/s1" });
    expect(await screen.findByText("Running Injection indicators")).toBeInTheDocument();
    expect(screen.getByRole("progressbar")).toHaveAttribute("aria-valuenow", "40");
    expect(await screen.findByText("Starting scanner cors")).toBeInTheDocument();
    await userEvent.click(screen.getByRole("button", { name: /cancel scan/i }));
    const dialog = await screen.findByRole("dialog");
    await userEvent.click(within(dialog).getByRole("button", { name: "Cancel scan" }));
    await waitFor(() => expect(calls.some((c) => c.path.endsWith("/scans/s1/cancel"))).toBe(true));
  });
});

describe("findings", () => {
  it("applies filters to the API query", async () => {
    const { calls } = mockApi({
      "GET /auth/me": USER,
      "GET /targets": page([target]),
      "GET /findings": page([finding]),
    });
    renderApp(<FindingsPage />, { path: "/findings", route: "/findings" });
    expect(await screen.findByText(finding.title)).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Severity"), "critical");
    await waitFor(() => expect(calls.some((c) => c.path.includes("severity=critical"))).toBe(true));
  });

  it("shows details, evidence and allowed transitions", async () => {
    const detail: FindingDetail = {
      ...finding,
      description: "Context bob received alice's object.",
      impact: "Data exposure",
      reproduction: ["As alice: GET /users/1", "As bob: GET /users/1"],
      remediation: "Authorize object access.",
      references: ["https://owasp.org/API-Security/"],
      cwe: "CWE-639",
      cvss_vector: null,
      cvss_score: null,
      evidence: [
        {
          id: "e1",
          scan_id: "s1",
          created_at: "2026-01-01T00:00:00Z",
          label: "As other user",
          request_method: "GET",
          request_url: "https://api.example.com/users/1",
          request_headers: { Authorization: "[REDACTED]" },
          request_body: null,
          response_status: 200,
          response_headers: {},
          response_excerpt: '{"id": 1}',
          elapsed_ms: 12,
          observation: "",
          data: {},
        },
      ],
      history: [
        {
          id: "h1",
          created_at: "2026-01-01T00:00:00Z",
          action: "detected",
          from_status: null,
          to_status: "new",
          note: "Detected",
          actor_id: null,
          scan_id: "s1",
          actor_email: null,
        },
      ],
    };
    mockApi({
      "GET /auth/me": USER,
      "GET /findings/f1": detail,
      "GET /ai/status": { enabled: false, provider: null, external: true },
      "GET /settings/me": { theme: "dark", ai_consent: false, preferences: {} },
    });
    renderApp(<FindingDetailPage />, { path: "/findings/:id", route: "/findings/f1" });
    expect(await screen.findByText("Context bob received alice's object.")).toBeInTheDocument();
    expect(screen.getByText(/Authorization: \[REDACTED\]/)).toBeInTheDocument();
    const select = screen.getByLabelText("Change status");
    const options = within(select)
      .getAllByRole("option")
      .map((o) => o.textContent);
    expect(options).toContain("Confirmed");
    expect(options).not.toContain("Reopened");
    expect(screen.getByRole("button", { name: /explain with ai/i })).toBeDisabled();
  });
});

describe("reports", () => {
  it("generates and downloads a report", async () => {
    const createObjectURL = vi.fn(() => "blob:x");
    vi.stubGlobal("URL", Object.assign(URL, { createObjectURL, revokeObjectURL: vi.fn() }));
    const { calls } = mockApi({
      "GET /auth/me": USER,
      "GET /scans": page([{ ...scan, status: "completed" }]),
      "GET /reports": [],
      "POST /reports": {
        id: "r1",
        scan_id: "s1",
        title: "Payments",
        format: "pdf",
        redaction: "standard",
        include_evidence: true,
        size_bytes: 10,
        sha256: "x",
        created_at: "2026-01-01T00:00:00Z",
      },
      "GET /reports/r1/download": () =>
        new Response("%PDF", { headers: { "content-disposition": 'attachment; filename="Payments.pdf"' } }),
    });
    renderApp(<ReportsPage />);
    await userEvent.selectOptions(await screen.findByLabelText("Format"), "pdf");
    await userEvent.click(screen.getByRole("button", { name: /generate & download/i }));
    await waitFor(() => expect(createObjectURL).toHaveBeenCalled());
    expect(calls.find((c) => c.method === "POST")!.body).toMatchObject({ scan_id: "s1", format: "pdf" });
  });
});
