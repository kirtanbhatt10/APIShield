import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, CircleAlert, KeyRound, Radar, Trash2, Upload } from "lucide-react";
import * as React from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { toast } from "sonner";
import {
  CodeBlock,
  EmptyState,
  ErrorState,
  Field,
  FindingStatusBadge,
  LoadingRows,
  MethodBadge,
  PageHeader,
  ScanStatusBadge,
  SeverityBadge,
} from "@/components/common";
import { ConfirmDialog, Dialog, DialogContent } from "@/components/ui/dialog";
import {
  Badge,
  Button,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Input,
  Select,
  Switch,
  Table,
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
  Td,
  Textarea,
  Th,
} from "@/components/ui/primitives";
import { useAuth } from "@/hooks/auth";
import { api } from "@/services/api";
import type { AuthType, Target } from "@/types/api";
import { formatDate, scoreColor, timeAgo } from "@/utils/format";

const list = (s: string) =>
  s
    .split(/[\n,]/)
    .map((x) => x.trim())
    .filter(Boolean);

export function ScopeEditor({ target }: { target: Target }) {
  const qc = useQueryClient();
  const { can } = useAuth();
  const [v, setV] = React.useState(() => ({
    allowed_hosts: target.allowed_hosts.join("\n"),
    allowed_ports: target.allowed_ports.join(", "),
    allowed_paths: target.allowed_paths.join("\n"),
    denied_paths: target.denied_paths.join("\n"),
    allowed_methods: target.allowed_methods,
    max_requests: target.max_requests,
    max_concurrency: target.max_concurrency,
    request_timeout: target.request_timeout,
    max_duration_seconds: target.max_duration_seconds,
    rate_limit_rps: target.rate_limit_rps,
    lab_mode: target.lab_mode,
    enabled: target.enabled,
  }));
  const save = useMutation({
    mutationFn: () =>
      api.targets.update(target.id, {
        ...v,
        allowed_hosts: list(v.allowed_hosts),
        allowed_ports: list(v.allowed_ports).map(Number),
        allowed_paths: list(v.allowed_paths),
        denied_paths: list(v.denied_paths),
      }),
    onSuccess: (t) => {
      qc.setQueryData(["target", target.id], t);
      toast.success(
        t.authorization_current
          ? "Scope saved"
          : "Scope saved — re-confirm authorization before the next scan",
      );
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const readOnly = !can("analyst");
  const methods = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE", "TRACE"];
  return (
    <Card>
      <CardHeader>
        <CardTitle>Authorized scope and limits</CardTitle>
        <CardDescription>
          Every outbound request is validated against this scope, including redirects. Changing it invalidates
          the recorded authorization.
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-4 md:grid-cols-2">
        <Field label="Allowed hosts (one per line, *.domain allowed)" htmlFor="s-hosts">
          <Textarea
            id="s-hosts"
            disabled={readOnly}
            value={v.allowed_hosts}
            onChange={(e) => setV({ ...v, allowed_hosts: e.target.value })}
          />
        </Field>
        <Field label="Allowed paths (globs)" htmlFor="s-paths">
          <Textarea
            id="s-paths"
            disabled={readOnly}
            value={v.allowed_paths}
            onChange={(e) => setV({ ...v, allowed_paths: e.target.value })}
          />
        </Field>
        <Field label="Denied paths (globs, checked first)" htmlFor="s-denied">
          <Textarea
            id="s-denied"
            disabled={readOnly}
            value={v.denied_paths}
            onChange={(e) => setV({ ...v, denied_paths: e.target.value })}
          />
        </Field>
        <div className="space-y-4">
          <Field label="Allowed ports" htmlFor="s-ports">
            <Input
              id="s-ports"
              disabled={readOnly}
              value={v.allowed_ports}
              onChange={(e) => setV({ ...v, allowed_ports: e.target.value })}
            />
          </Field>
          <fieldset>
            <legend className="text-muted-foreground mb-1.5 text-xs font-medium">Allowed methods</legend>
            <div className="flex flex-wrap gap-2">
              {methods.map((m) => (
                <label
                  key={m}
                  className="flex cursor-pointer items-center gap-1.5 rounded border px-2 py-1 text-xs"
                >
                  <input
                    type="checkbox"
                    disabled={readOnly}
                    checked={v.allowed_methods.includes(m)}
                    onChange={(e) =>
                      setV({
                        ...v,
                        allowed_methods: e.target.checked
                          ? [...v.allowed_methods, m]
                          : v.allowed_methods.filter((x) => x !== m),
                      })
                    }
                  />
                  {m}
                </label>
              ))}
            </div>
          </fieldset>
        </div>
        <div className="grid grid-cols-2 gap-3 md:col-span-2 md:grid-cols-5">
          {(
            [
              ["max_requests", "Max requests"],
              ["max_concurrency", "Concurrency"],
              ["rate_limit_rps", "Requests / second"],
              ["request_timeout", "Timeout (s)"],
              ["max_duration_seconds", "Max duration (s)"],
            ] as const
          ).map(([k, label]) => (
            <Field key={k} label={label} htmlFor={`s-${k}`}>
              <Input
                id={`s-${k}`}
                type="number"
                disabled={readOnly}
                value={v[k]}
                onChange={(e) => setV({ ...v, [k]: Number(e.target.value) })}
              />
            </Field>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-6 md:col-span-2">
          <label className="flex items-center gap-2 text-sm">
            <Switch
              checked={v.enabled}
              disabled={readOnly}
              onCheckedChange={(x) => setV({ ...v, enabled: x })}
            />{" "}
            Enabled
          </label>
          <label className="flex items-center gap-2 text-sm">
            <Switch
              checked={v.lab_mode}
              disabled={readOnly}
              onCheckedChange={(x) => setV({ ...v, lab_mode: x })}
            />{" "}
            Isolated lab mode
          </label>
          {!readOnly ? (
            <Button className="ml-auto" onClick={() => save.mutate()} disabled={save.isPending}>
              {save.isPending ? "Saving…" : "Save scope"}
            </Button>
          ) : null}
        </div>
      </CardContent>
    </Card>
  );
}

function AuthorizationPanel({ target }: { target: Target }) {
  const qc = useQueryClient();
  const { can } = useAuth();
  const auths = useQuery({
    queryKey: ["authorizations", target.id],
    queryFn: () => api.targets.authorizations(target.id),
  });
  const [by, setBy] = React.useState("");
  const [statement, setStatement] = React.useState("");
  const [confirmed, setConfirmed] = React.useState(false);
  const record = useMutation({
    mutationFn: () => api.targets.authorize(target.id, { authorized_by: by, statement }),
    onSuccess: () => {
      toast.success("Authorization recorded for the current scope");
      setStatement("");
      setConfirmed(false);
      void qc.invalidateQueries({ queryKey: ["authorizations", target.id] });
      void qc.invalidateQueries({ queryKey: ["target", target.id] });
    },
    onError: (e: Error) => toast.error(e.message),
  });
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader>
          <CardTitle>Record authorization</CardTitle>
          <CardDescription>
            Active scanning is only allowed against systems you own or are explicitly permitted to test. The
            attestation is stored with a snapshot of the scope and recorded in the audit log.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          <Field label="Authorized by (person or organisation granting permission)" htmlFor="a-by">
            <Input id="a-by" value={by} onChange={(e) => setBy(e.target.value)} disabled={!can("analyst")} />
          </Field>
          <Field label="Statement / reference (contract, ticket, engagement letter)" htmlFor="a-st">
            <Textarea
              id="a-st"
              value={statement}
              onChange={(e) => setStatement(e.target.value)}
              disabled={!can("analyst")}
            />
          </Field>
          <label className="flex items-start gap-2 text-sm">
            <input
              type="checkbox"
              className="mt-1"
              checked={confirmed}
              onChange={(e) => setConfirmed(e.target.checked)}
            />
            I confirm I own this API or have explicit written permission to test it within the scope shown on
            the Scope tab.
          </label>
          <Button
            onClick={() => record.mutate()}
            disabled={!confirmed || by.trim().length < 2 || statement.trim().length < 10 || record.isPending}
          >
            Record authorization
          </Button>
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>Authorization history</CardTitle>
        </CardHeader>
        <CardContent>
          {auths.isLoading ? (
            <LoadingRows rows={2} />
          ) : !auths.data?.length ? (
            <p className="text-muted-foreground text-sm">No authorization recorded.</p>
          ) : (
            <ul className="space-y-3">
              {auths.data.map((a) => (
                <li key={a.id} className="rounded-lg border p-3 text-sm">
                  <div className="flex items-center justify-between">
                    <span className="font-medium">{a.authorized_by}</span>
                    {a.revoked_at ? (
                      <Badge variant="secondary">superseded</Badge>
                    ) : (
                      <Badge variant="success">active</Badge>
                    )}
                  </div>
                  <p className="text-muted-foreground mt-1">{a.statement}</p>
                  <p className="text-muted-foreground mt-1 text-[11px]">
                    Recorded {formatDate(a.created_at)}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

const AUTH_TYPES: { value: AuthType; label: string }[] = [
  { value: "bearer", label: "Bearer token" },
  { value: "jwt", label: "JWT" },
  { value: "oauth2", label: "OAuth 2.0 access token" },
  { value: "api_key", label: "API key" },
  { value: "basic", label: "Basic auth" },
  { value: "custom_header", label: "Custom header" },
  { value: "none", label: "Anonymous" },
];

function AuthProfilesPanel({ target }: { target: Target }) {
  const qc = useQueryClient();
  const { can } = useAuth();
  const profiles = useQuery({
    queryKey: ["profiles", target.id],
    queryFn: () => api.targets.profiles(target.id),
  });
  const [open, setOpen] = React.useState(false);
  const [f, setF] = React.useState({
    name: "",
    role_label: "user",
    privilege_level: 1,
    auth_type: "bearer" as AuthType,
    header_name: "",
    location: "header",
    secret: "",
    username: "",
    is_default: false,
  });
  const create = useMutation({
    mutationFn: () =>
      api.targets.createProfile(target.id, {
        ...f,
        header_name: f.header_name || null,
        username: f.username || null,
      }),
    onSuccess: () => {
      toast.success("Authentication profile saved (encrypted at rest)");
      setOpen(false);
      setF({ ...f, name: "", secret: "", username: "", is_default: false });
      void qc.invalidateQueries({ queryKey: ["profiles", target.id] });
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (pid: string) => api.targets.deleteProfile(target.id, pid),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["profiles", target.id] }),
  });
  const rotate = useMutation({
    mutationFn: ({ pid, secret }: { pid: string; secret: string }) =>
      api.targets.updateProfile(target.id, pid, { secret }),
    onSuccess: () => {
      toast.success("Credential rotated");
      void qc.invalidateQueries({ queryKey: ["profiles", target.id] });
    },
    onError: (e: Error) => toast.error(e.message),
  });
  return (
    <Card>
      <CardHeader className="flex-row items-start justify-between">
        <div>
          <CardTitle>User contexts</CardTitle>
          <CardDescription>
            Supply two regular users (and optionally an admin) to enable BOLA and function-level authorization
            comparisons. Secrets are encrypted and never returned by the API.
          </CardDescription>
        </div>
        {can("analyst") ? (
          <Button size="sm" onClick={() => setOpen(true)}>
            <KeyRound /> Add context
          </Button>
        ) : null}
      </CardHeader>
      <CardContent>
        {profiles.isLoading ? (
          <LoadingRows rows={2} />
        ) : !profiles.data?.length ? (
          <p className="text-muted-foreground text-sm">No user contexts. Scans will run anonymously.</p>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Name</Th>
                <Th>Type</Th>
                <Th>Role / privilege</Th>
                <Th>Secret</Th>
                <Th>Rotated</Th>
                <Th />
              </tr>
            </thead>
            <tbody>
              {profiles.data.map((p) => (
                <tr key={p.id}>
                  <Td className="font-medium">
                    {p.name} {p.is_default ? <Badge>default</Badge> : null}
                  </Td>
                  <Td>{p.auth_type}</Td>
                  <Td>
                    {p.role_label} · {["anonymous", "regular", "privileged"][p.privilege_level]}
                  </Td>
                  <Td className="font-mono text-xs">{p.has_secret ? p.secret_hint : "—"}</Td>
                  <Td className="text-muted-foreground text-xs">{timeAgo(p.rotated_at)}</Td>
                  <Td className="text-right">
                    {can("analyst") ? (
                      <div className="flex justify-end gap-1">
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => {
                            const secret = window.prompt(`New secret for “${p.name}”`);
                            if (secret) rotate.mutate({ pid: p.id, secret });
                          }}
                        >
                          Rotate
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          aria-label={`Delete ${p.name}`}
                          onClick={() => remove.mutate(p.id)}
                        >
                          <Trash2 />
                        </Button>
                      </div>
                    ) : null}
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </CardContent>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent
          title="Add user context"
          description="Credentials are encrypted with the instance encryption key."
        >
          <div className="space-y-3">
            <div className="grid grid-cols-2 gap-3">
              <Field label="Name" htmlFor="p-name">
                <Input
                  id="p-name"
                  value={f.name}
                  onChange={(e) => setF({ ...f, name: e.target.value })}
                  placeholder="alice"
                />
              </Field>
              <Field label="Type" htmlFor="p-type">
                <Select
                  id="p-type"
                  value={f.auth_type}
                  onChange={(e) => setF({ ...f, auth_type: e.target.value as AuthType })}
                >
                  {AUTH_TYPES.map((t) => (
                    <option key={t.value} value={t.value}>
                      {t.label}
                    </option>
                  ))}
                </Select>
              </Field>
              <Field label="Role label" htmlFor="p-role">
                <Input
                  id="p-role"
                  value={f.role_label}
                  onChange={(e) => setF({ ...f, role_label: e.target.value })}
                />
              </Field>
              <Field label="Privilege" htmlFor="p-priv">
                <Select
                  id="p-priv"
                  value={f.privilege_level}
                  onChange={(e) => setF({ ...f, privilege_level: Number(e.target.value) })}
                >
                  <option value={1}>Regular user</option>
                  <option value={2}>Privileged / admin</option>
                  <option value={0}>Anonymous</option>
                </Select>
              </Field>
            </div>
            {f.auth_type === "api_key" || f.auth_type === "custom_header" ? (
              <div className="grid grid-cols-2 gap-3">
                <Field label="Header / parameter name" htmlFor="p-hn">
                  <Input
                    id="p-hn"
                    value={f.header_name}
                    onChange={(e) => setF({ ...f, header_name: e.target.value })}
                    placeholder="X-API-Key"
                  />
                </Field>
                {f.auth_type === "api_key" ? (
                  <Field label="Location" htmlFor="p-loc">
                    <Select
                      id="p-loc"
                      value={f.location}
                      onChange={(e) => setF({ ...f, location: e.target.value })}
                    >
                      <option value="header">Header</option>
                      <option value="query">Query string</option>
                    </Select>
                  </Field>
                ) : null}
              </div>
            ) : null}
            {f.auth_type === "basic" ? (
              <Field label="Username" htmlFor="p-user">
                <Input
                  id="p-user"
                  autoComplete="off"
                  value={f.username}
                  onChange={(e) => setF({ ...f, username: e.target.value })}
                />
              </Field>
            ) : null}
            {f.auth_type !== "none" ? (
              <Field label={f.auth_type === "basic" ? "Password" : "Secret / token"} htmlFor="p-secret">
                <Input
                  id="p-secret"
                  type="password"
                  autoComplete="off"
                  value={f.secret}
                  onChange={(e) => setF({ ...f, secret: e.target.value })}
                />
              </Field>
            ) : null}
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={f.is_default}
                onChange={(e) => setF({ ...f, is_default: e.target.checked })}
              />{" "}
              Default (primary) context
            </label>
            <div className="flex justify-end gap-2 pt-2">
              <Button variant="outline" onClick={() => setOpen(false)}>
                Cancel
              </Button>
              <Button onClick={() => create.mutate()} disabled={!f.name || create.isPending}>
                Save
              </Button>
            </div>
          </div>
        </DialogContent>
      </Dialog>
    </Card>
  );
}

function ImportPanel({ target }: { target: Target }) {
  const qc = useQueryClient();
  const [text, setText] = React.useState("");
  const [file, setFile] = React.useState<File | null>(null);
  const [replace, setReplace] = React.useState(false);
  const imp = useMutation({
    mutationFn: () =>
      file
        ? api.targets.importFile(target.id, file, replace)
        : api.targets.importText(target.id, text, replace),
    onSuccess: (r) => {
      toast.success(`Imported ${r.imported} new and updated ${r.updated} endpoints from ${r.format}`);
      r.warnings.slice(0, 3).forEach((w) => toast.warning(w));
      setText("");
      setFile(null);
      void qc.invalidateQueries({ queryKey: ["endpoints", target.id] });
      void qc.invalidateQueries({ queryKey: ["target", target.id] });
    },
    onError: (e: Error) => toast.error(e.message),
  });
  return (
    <Card>
      <CardHeader>
        <CardTitle>Import API description</CardTitle>
        <CardDescription>
          OpenAPI 3.x, Swagger 2.0 (JSON/YAML) or Postman v2. Files are size-limited and parsed safely; remote
          $refs and collection scripts are never executed. Imports never expand the target's scope.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <input
          type="file"
          accept=".json,.yaml,.yml"
          aria-label="Specification file"
          onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          className="file:bg-muted block w-full text-sm file:mr-3 file:cursor-pointer file:rounded-md file:border-0 file:px-3 file:py-1.5 file:text-sm"
        />
        <p className="text-muted-foreground text-center text-xs">or paste</p>
        <Textarea
          className="min-h-40 font-mono text-xs"
          placeholder='{"openapi": "3.0.3", ...}'
          value={text}
          onChange={(e) => setText(e.target.value)}
          aria-label="Specification content"
        />
        <div className="flex items-center justify-between">
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={replace} onChange={(e) => setReplace(e.target.checked)} /> Remove
            endpoints not in this document
          </label>
          <Button onClick={() => imp.mutate()} disabled={(!file && text.length < 2) || imp.isPending}>
            <Upload /> {imp.isPending ? "Importing…" : "Import"}
          </Button>
        </div>
      </CardContent>
    </Card>
  );
}

function ManualEndpoint({ target }: { target: Target }) {
  const qc = useQueryClient();
  const [f, setF] = React.useState({
    method: "GET",
    path: "/",
    name: "",
    body: "",
    requires_auth: "unknown",
  });
  const create = useMutation({
    mutationFn: () =>
      api.targets.createEndpoint(target.id, {
        method: f.method,
        path: f.path,
        name: f.name,
        request_body: f.body || null,
        requires_auth: f.requires_auth === "unknown" ? null : f.requires_auth === "yes",
      }),
    onSuccess: () => {
      toast.success("Endpoint added");
      setF({ ...f, path: "/", name: "", body: "" });
      void qc.invalidateQueries({ queryKey: ["endpoints", target.id] });
    },
    onError: (e: Error) => toast.error(e.message),
  });
  return (
    <Card>
      <CardHeader>
        <CardTitle>Add endpoint manually</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="grid grid-cols-[110px_1fr] gap-2">
          <Select
            value={f.method}
            onChange={(e) => setF({ ...f, method: e.target.value })}
            aria-label="Method"
          >
            {["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"].map((m) => (
              <option key={m}>{m}</option>
            ))}
          </Select>
          <Input
            value={f.path}
            onChange={(e) => setF({ ...f, path: e.target.value })}
            aria-label="Path"
            placeholder="/users/{id}"
          />
        </div>
        <Input
          value={f.name}
          onChange={(e) => setF({ ...f, name: e.target.value })}
          placeholder="Name"
          aria-label="Endpoint name"
        />
        <Select
          value={f.requires_auth}
          onChange={(e) => setF({ ...f, requires_auth: e.target.value })}
          aria-label="Requires authentication"
        >
          <option value="unknown">Authentication requirement unknown</option>
          <option value="yes">Requires authentication</option>
          <option value="no">Public</option>
        </Select>
        {["POST", "PUT", "PATCH"].includes(f.method) ? (
          <Textarea
            className="font-mono text-xs"
            placeholder='{"example": "body"}'
            value={f.body}
            onChange={(e) => setF({ ...f, body: e.target.value })}
            aria-label="Example request body"
          />
        ) : null}
        <Button onClick={() => create.mutate()} disabled={!f.path.startsWith("/") || create.isPending}>
          Add endpoint
        </Button>
      </CardContent>
    </Card>
  );
}

export function TargetDetailPage() {
  const { id = "" } = useParams();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const { can } = useAuth();
  const [del, setDel] = React.useState(false);
  const t = useQuery({ queryKey: ["target", id], queryFn: () => api.targets.get(id) });
  const endpoints = useQuery({
    queryKey: ["endpoints", id],
    queryFn: () => api.targets.endpoints(id, { page_size: 200 }),
    enabled: t.isSuccess,
  });
  const scans = useQuery({
    queryKey: ["target-scans", id],
    queryFn: () => api.targets.scans(id),
    enabled: t.isSuccess,
  });
  const findings = useQuery({
    queryKey: ["findings", { target_id: id }],
    queryFn: () => api.findings.list({ target_id: id, page_size: 50 }),
    enabled: t.isSuccess,
  });
  const remove = useMutation({
    mutationFn: () => api.targets.remove(id),
    onSuccess: () => {
      toast.success("Target deleted");
      void qc.invalidateQueries({ queryKey: ["targets"] });
      navigate("/targets");
    },
    onError: (e: Error) => toast.error(e.message),
  });
  if (t.isLoading) return <LoadingRows rows={8} />;
  if (t.isError) return <ErrorState error={t.error} onRetry={() => void t.refetch()} />;
  const target = t.data!;

  return (
    <>
      <PageHeader
        title={target.name}
        description={
          <span className="font-mono text-xs">
            {target.base_url}
            {target.spec_title
              ? ` · ${target.spec_title} ${target.spec_version ?? ""} (${target.spec_format})`
              : ""}
          </span>
        }
        actions={
          <>
            {can("analyst") ? (
              <Button variant="outline" onClick={() => setDel(true)}>
                <Trash2 /> Delete
              </Button>
            ) : null}
            <Button asChild disabled={!target.authorization_current}>
              <Link to={`/scans?new=1&target=${target.id}`}>
                <Radar /> Scan
              </Link>
            </Button>
          </>
        }
      />
      {!target.authorization_current ? (
        <div className="mb-4 flex items-center gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-sm text-amber-300">
          <CircleAlert className="size-4 shrink-0" />
          {target.authorized
            ? "The scope changed after authorization was recorded. Re-confirm authorization before scanning."
            : "Record authorization (Authorization tab) before active scanning."}
        </div>
      ) : (
        <div className="mb-4 flex items-center gap-2 text-sm text-emerald-400">
          <CheckCircle2 className="size-4" /> Authorized for the current scope
        </div>
      )}
      <Tabs defaultValue="endpoints">
        <TabsList>
          <TabsTrigger value="endpoints">Endpoints ({target.endpoint_count})</TabsTrigger>
          <TabsTrigger value="scope">Scope</TabsTrigger>
          <TabsTrigger value="auth">Authentication</TabsTrigger>
          <TabsTrigger value="authorization">Authorization</TabsTrigger>
          <TabsTrigger value="scans">Scan history</TabsTrigger>
          <TabsTrigger value="findings">Findings ({target.open_findings} open)</TabsTrigger>
        </TabsList>
        <TabsContent value="endpoints" className="space-y-4">
          <div className="grid gap-4 lg:grid-cols-2">
            <ImportPanel target={target} />
            <ManualEndpoint target={target} />
          </div>
          <Card>
            {endpoints.isLoading ? (
              <div className="p-4">
                <LoadingRows />
              </div>
            ) : !endpoints.data?.items.length ? (
              <div className="p-4">
                <EmptyState
                  title="No endpoints"
                  description="Import a specification or add endpoints manually. Without endpoints, only base-URL checks run."
                />
              </div>
            ) : (
              <Table>
                <thead>
                  <tr>
                    <Th>Method</Th>
                    <Th>Path</Th>
                    <Th>Auth</Th>
                    <Th>Tags</Th>
                    <Th>Findings</Th>
                    <Th>Source</Th>
                  </tr>
                </thead>
                <tbody>
                  {endpoints.data.items.map((e) => (
                    <tr key={e.id} className="hover:bg-muted/40">
                      <Td>
                        <MethodBadge method={e.method} />
                      </Td>
                      <Td className="font-mono text-xs">
                        <Link
                          to={`/explorer?target=${target.id}&endpoint=${e.id}`}
                          className="hover:text-primary"
                        >
                          {e.path}
                        </Link>
                        {e.deprecated ? (
                          <Badge variant="warning" className="ml-2">
                            deprecated
                          </Badge>
                        ) : null}
                      </Td>
                      <Td className="text-xs">
                        {e.requires_auth === null ? "?" : e.requires_auth ? "required" : "public"}
                      </Td>
                      <Td className="text-muted-foreground text-xs">{e.tags.join(", ")}</Td>
                      <Td className="tabular-nums">{e.finding_count}</Td>
                      <Td className="text-muted-foreground text-xs">{e.source}</Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
          </Card>
        </TabsContent>
        <TabsContent value="scope">
          <ScopeEditor key={target.updated_at} target={target} />
          {target.spec_servers.length ? (
            <Card className="mt-4">
              <CardHeader>
                <CardTitle>Servers declared in the specification</CardTitle>
                <CardDescription>
                  Shown for reference only. They are not added to scope automatically.
                </CardDescription>
              </CardHeader>
              <CardContent>
                <CodeBlock>{target.spec_servers.join("\n")}</CodeBlock>
              </CardContent>
            </Card>
          ) : null}
        </TabsContent>
        <TabsContent value="auth">
          <AuthProfilesPanel target={target} />
        </TabsContent>
        <TabsContent value="authorization">
          <AuthorizationPanel target={target} />
        </TabsContent>
        <TabsContent value="scans">
          <Card>
            {!scans.data?.length ? (
              <div className="p-4">
                <EmptyState title="No scans yet" />
              </div>
            ) : (
              <Table>
                <thead>
                  <tr>
                    <Th>Status</Th>
                    <Th>Profile</Th>
                    <Th>Started</Th>
                    <Th>Requests</Th>
                    <Th>Findings</Th>
                    <Th>Score</Th>
                  </tr>
                </thead>
                <tbody>
                  {scans.data.map((s) => (
                    <tr key={s.id} className="hover:bg-muted/40">
                      <Td>
                        <Link to={`/scans/${s.id}`}>
                          <ScanStatusBadge status={s.status} />
                        </Link>
                      </Td>
                      <Td>{s.profile_slug}</Td>
                      <Td className="text-xs">{formatDate(s.created_at)}</Td>
                      <Td className="tabular-nums">{s.requests_made}</Td>
                      <Td className="tabular-nums">{s.findings_count}</Td>
                      <Td className={scoreColor(s.security_score)}>{s.security_score ?? "—"}</Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            )}
          </Card>
        </TabsContent>
        <TabsContent value="findings">
          <Card>
            {!findings.data?.items.length ? (
              <div className="p-4">
                <EmptyState title="No findings for this target" />
              </div>
            ) : (
              <Table>
                <tbody>
                  {findings.data.items.map((f) => (
                    <tr key={f.id} className="hover:bg-muted/40">
                      <Td className="w-24">
                        <SeverityBadge severity={f.severity} />
                      </Td>
                      <Td>
                        <Link to={`/findings/${f.id}`} className="hover:text-primary">
                          {f.title}
                        </Link>
                        <p className="text-muted-foreground font-mono text-[11px]">
                          {f.method} {f.path}
                        </p>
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
        </TabsContent>
      </Tabs>
      <ConfirmDialog
        open={del}
        onOpenChange={setDel}
        title={`Delete ${target.name}?`}
        description="This permanently removes the target, its endpoints, credentials, scans, findings and reports."
        confirmLabel="Delete target"
        destructive
        busy={remove.isPending}
        onConfirm={() => remove.mutate()}
      />
    </>
  );
}
