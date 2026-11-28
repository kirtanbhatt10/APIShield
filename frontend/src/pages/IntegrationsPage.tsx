import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, KeyRound, Trash2 } from "lucide-react";
import * as React from "react";
import { toast } from "sonner";
import { CodeBlock, Field, LoadingRows, PageHeader } from "@/components/common";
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
  Td,
  Th,
} from "@/components/ui/primitives";
import { api } from "@/services/api";
import { formatDate, timeAgo } from "@/utils/format";

function WorkflowGenerator() {
  const [spec, setSpec] = React.useState("./openapi.yaml");
  const [baseUrl, setBaseUrl] = React.useState("https://staging.example.com");
  const [profile, setProfile] = React.useState("standard");
  const [failOn, setFailOn] = React.useState("high");
  const [withAuth, setWithAuth] = React.useState(true);
  const [baseline, setBaseline] = React.useState(false);
  const wf = useQuery({
    queryKey: ["workflow", spec, baseUrl, profile, failOn, withAuth, baseline],
    queryFn: () =>
      api.integrations.workflow({
        spec,
        base_url: baseUrl,
        profile,
        fail_on: failOn,
        with_auth: withAuth,
        baseline,
      }),
    retry: false,
  });
  return (
    <Card>
      <CardHeader>
        <CardTitle>GitHub Actions</CardTitle>
        <CardDescription>
          Generates a workflow that uses only implemented CLI options. Store your scan token as the repository
          secret APISHIELD_SCAN_TOKEN. Scan only staging/test environments you are authorized to test.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Field label="Spec path in repo" htmlFor="w-spec">
            <Input id="w-spec" value={spec} onChange={(e) => setSpec(e.target.value)} />
          </Field>
          <Field label="Base URL to scan" htmlFor="w-url">
            <Input id="w-url" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} />
          </Field>
          <Field label="Profile" htmlFor="w-prof">
            <Select id="w-prof" value={profile} onChange={(e) => setProfile(e.target.value)}>
              <option value="passive">Passive</option>
              <option value="standard">Standard</option>
            </Select>
          </Field>
          <Field label="Fail on" htmlFor="w-fail">
            <Select id="w-fail" value={failOn} onChange={(e) => setFailOn(e.target.value)}>
              {["critical", "high", "medium", "low", "none"].map((x) => (
                <option key={x}>{x}</option>
              ))}
            </Select>
          </Field>
        </div>
        <div className="flex flex-wrap gap-6 text-sm">
          <label className="flex items-center gap-2">
            <Switch checked={withAuth} onCheckedChange={setWithAuth} /> Authenticated scan
          </label>
          <label className="flex items-center gap-2">
            <Switch checked={baseline} onCheckedChange={setBaseline} /> Compare with committed baseline
          </label>
        </div>
        {wf.isError ? (
          <p className="text-sm text-red-400">Check the inputs: only paths and http(s) URLs are accepted.</p>
        ) : (
          <div className="relative">
            <CodeBlock className="max-h-96">{wf.data ?? "…"}</CodeBlock>
            <Button
              size="sm"
              variant="secondary"
              className="absolute top-2 right-2"
              onClick={() => {
                void navigator.clipboard.writeText(wf.data ?? "");
                toast.success("Copied workflow");
              }}
            >
              <Copy /> Copy
            </Button>
          </div>
        )}
        <p className="text-muted-foreground text-xs">
          Save as <code>.github/workflows/apishield.yml</code>. Exit codes: 0 pass · 1 policy violation · 2
          invalid configuration · 3 execution failure.
        </p>
      </CardContent>
    </Card>
  );
}

function ApiKeys() {
  const qc = useQueryClient();
  const keys = useQuery({ queryKey: ["api-keys"], queryFn: api.apiKeys.list });
  const [name, setName] = React.useState("");
  const [days, setDays] = React.useState("90");
  const [created, setCreated] = React.useState<string | null>(null);
  const create = useMutation({
    mutationFn: () => api.apiKeys.create(name, days ? Number(days) : undefined),
    onSuccess: (k) => {
      setCreated(k.key ?? null);
      setName("");
      void qc.invalidateQueries({ queryKey: ["api-keys"] });
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const revoke = useMutation({
    mutationFn: api.apiKeys.revoke,
    onSuccess: () => {
      toast.success("API key revoked");
      void qc.invalidateQueries({ queryKey: ["api-keys"] });
    },
  });
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <KeyRound className="size-4" /> API keys
        </CardTitle>
        <CardDescription>
          For the CLI (server mode) and the Python SDK. Keys are stored as SHA-256 hashes and shown once.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="flex flex-wrap gap-2">
          <Input
            className="w-56"
            placeholder="Key name (e.g. ci-pipeline)"
            value={name}
            onChange={(e) => setName(e.target.value)}
            aria-label="Key name"
          />
          <Select className="w-40" value={days} onChange={(e) => setDays(e.target.value)} aria-label="Expiry">
            <option value="30">Expires in 30 days</option>
            <option value="90">Expires in 90 days</option>
            <option value="365">Expires in 1 year</option>
            <option value="">Never expires</option>
          </Select>
          <Button onClick={() => create.mutate()} disabled={!name || create.isPending}>
            Create key
          </Button>
        </div>
        {created ? (
          <div className="border-primary/40 bg-primary/5 rounded-lg border p-3">
            <p className="mb-2 text-sm font-medium">Copy this key now — it will not be shown again.</p>
            <div className="flex gap-2">
              <Input readOnly value={created} className="font-mono text-xs" aria-label="New API key" />
              <Button
                variant="secondary"
                onClick={() => {
                  void navigator.clipboard.writeText(created);
                  toast.success("Copied");
                }}
              >
                <Copy />
              </Button>
              <Button variant="ghost" onClick={() => setCreated(null)}>
                Done
              </Button>
            </div>
          </div>
        ) : null}
        {keys.isLoading ? (
          <LoadingRows rows={2} />
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>Name</Th>
                <Th>Prefix</Th>
                <Th>Created</Th>
                <Th>Last used</Th>
                <Th>Expires</Th>
                <Th />
              </tr>
            </thead>
            <tbody>
              {keys.data?.map((k) => (
                <tr key={k.id}>
                  <Td>{k.name}</Td>
                  <Td className="font-mono text-xs">{k.prefix}…</Td>
                  <Td className="text-xs">{formatDate(k.created_at, false)}</Td>
                  <Td className="text-xs">{timeAgo(k.last_used_at)}</Td>
                  <Td className="text-xs">
                    {k.revoked_at ? (
                      <Badge variant="secondary">revoked</Badge>
                    ) : (
                      formatDate(k.expires_at, false)
                    )}
                  </Td>
                  <Td className="text-right">
                    {!k.revoked_at ? (
                      <Button
                        variant="ghost"
                        size="icon"
                        aria-label={`Revoke ${k.name}`}
                        onClick={() => revoke.mutate(k.id)}
                      >
                        <Trash2 />
                      </Button>
                    ) : null}
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}

export function IntegrationsPage() {
  return (
    <>
      <PageHeader
        title="Integrations"
        description="Automate API security testing in CI/CD and connect tools through the API."
      />
      <div className="space-y-4">
        <WorkflowGenerator />
        <ApiKeys />
      </div>
    </>
  );
}
