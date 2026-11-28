import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import * as React from "react";
import { toast } from "sonner";
import { Field, LoadingRows, PageHeader, Pagination } from "@/components/common";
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
  Th,
} from "@/components/ui/primitives";
import { useAuth } from "@/hooks/auth";
import { useTheme } from "@/hooks/theme";
import { api } from "@/services/api";
import type { Role } from "@/types/api";
import { formatDate } from "@/utils/format";

function Preferences() {
  const qc = useQueryClient();
  const { theme, setTheme } = useTheme();
  const settings = useQuery({ queryKey: ["settings"], queryFn: api.settings.get });
  const ai = useQuery({ queryKey: ["ai-status"], queryFn: api.ai.status });
  const save = useMutation({
    mutationFn: api.settings.update,
    onSuccess: (s) => {
      qc.setQueryData(["settings"], s);
      toast.success("Settings saved");
    },
    onError: (e: Error) => toast.error(e.message),
  });
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card>
        <CardHeader>
          <CardTitle>Appearance</CardTitle>
        </CardHeader>
        <CardContent className="flex items-center justify-between">
          <span className="text-sm">Dark theme</span>
          <Switch
            checked={theme === "dark"}
            onCheckedChange={(v) => {
              setTheme(v ? "dark" : "light");
              save.mutate({ theme: v ? "dark" : "light" });
            }}
            aria-label="Dark theme"
          />
        </CardContent>
      </Card>
      <Card>
        <CardHeader>
          <CardTitle>AI assistant data sharing</CardTitle>
          <CardDescription>
            {ai.data?.enabled
              ? `Configured provider: ${ai.data.provider} (${ai.data.external ? "external service" : "local"}).`
              : "No AI provider is configured on this instance; explanations are deterministic."}{" "}
            Even with consent, only redacted finding details (and, if you choose per request, short redacted
            evidence excerpts) are sent. Credentials are never sent.
          </CardDescription>
        </CardHeader>
        <CardContent className="flex items-center justify-between">
          <span className="text-sm">Allow sending redacted findings to the external AI provider</span>
          {settings.isLoading ? null : (
            <Switch
              checked={settings.data?.ai_consent ?? false}
              onCheckedChange={(v) => save.mutate({ ai_consent: v })}
              aria-label="AI consent"
            />
          )}
        </CardContent>
      </Card>
    </div>
  );
}

function Security() {
  const [current, setCurrent] = React.useState("");
  const [next, setNext] = React.useState("");
  const change = useMutation({
    mutationFn: () => api.auth.changePassword(current, next),
    onSuccess: () => {
      toast.success("Password changed");
      setCurrent("");
      setNext("");
    },
    onError: (e: Error) => toast.error(e.message),
  });
  return (
    <Card className="max-w-md">
      <CardHeader>
        <CardTitle>Change password</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3">
        <Field label="Current password" htmlFor="pw-cur">
          <Input
            id="pw-cur"
            type="password"
            autoComplete="current-password"
            value={current}
            onChange={(e) => setCurrent(e.target.value)}
          />
        </Field>
        <Field label="New password" htmlFor="pw-new" hint="At least 12 characters">
          <Input
            id="pw-new"
            type="password"
            autoComplete="new-password"
            value={next}
            onChange={(e) => setNext(e.target.value)}
          />
        </Field>
        <Button onClick={() => change.mutate()} disabled={!current || next.length < 12 || change.isPending}>
          Update password
        </Button>
      </CardContent>
    </Card>
  );
}

function Users() {
  const qc = useQueryClient();
  const { user: me } = useAuth();
  const users = useQuery({ queryKey: ["users"], queryFn: api.users.list });
  const [f, setF] = React.useState({ email: "", password: "", full_name: "", role: "analyst" });
  const create = useMutation({
    mutationFn: () => api.users.create(f),
    onSuccess: () => {
      toast.success("User created");
      setF({ email: "", password: "", full_name: "", role: "analyst" });
      void qc.invalidateQueries({ queryKey: ["users"] });
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const update = useMutation({
    mutationFn: ({ id, body }: { id: string; body: { role?: Role; is_active?: boolean } }) =>
      api.users.update(id, body),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["users"] }),
    onError: (e: Error) => toast.error(e.message),
  });
  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>Add user</CardTitle>
          <CardDescription>
            Viewers are read-only; analysts manage targets, scans and findings; admins also manage users.
          </CardDescription>
        </CardHeader>
        <CardContent className="grid gap-2 sm:grid-cols-5">
          <Input
            placeholder="Email"
            value={f.email}
            onChange={(e) => setF({ ...f, email: e.target.value })}
            aria-label="Email"
          />
          <Input
            placeholder="Full name"
            value={f.full_name}
            onChange={(e) => setF({ ...f, full_name: e.target.value })}
            aria-label="Full name"
          />
          <Input
            type="password"
            placeholder="Initial password (12+)"
            value={f.password}
            onChange={(e) => setF({ ...f, password: e.target.value })}
            aria-label="Initial password"
            autoComplete="new-password"
          />
          <Select value={f.role} onChange={(e) => setF({ ...f, role: e.target.value })} aria-label="Role">
            <option value="viewer">Viewer</option>
            <option value="analyst">Analyst</option>
            <option value="admin">Admin</option>
          </Select>
          <Button
            onClick={() => create.mutate()}
            disabled={!f.email || f.password.length < 12 || create.isPending}
          >
            Add
          </Button>
        </CardContent>
      </Card>
      <Card>
        {users.isLoading ? (
          <CardContent className="p-4">
            <LoadingRows />
          </CardContent>
        ) : (
          <Table>
            <thead>
              <tr>
                <Th>User</Th>
                <Th>Role</Th>
                <Th>Status</Th>
                <Th>Last login</Th>
              </tr>
            </thead>
            <tbody>
              {users.data?.map((u) => (
                <tr key={u.id}>
                  <Td>
                    <p className="font-medium">{u.full_name || u.email}</p>
                    <p className="text-muted-foreground text-xs">{u.email}</p>
                  </Td>
                  <Td>
                    <Select
                      className="w-32"
                      value={u.role}
                      disabled={u.id === me?.id}
                      onChange={(e) => update.mutate({ id: u.id, body: { role: e.target.value as Role } })}
                      aria-label={`Role for ${u.email}`}
                    >
                      <option value="viewer">Viewer</option>
                      <option value="analyst">Analyst</option>
                      <option value="admin">Admin</option>
                    </Select>
                  </Td>
                  <Td>
                    <label className="flex items-center gap-2 text-xs">
                      <Switch
                        checked={u.is_active}
                        disabled={u.id === me?.id}
                        onCheckedChange={(v) => update.mutate({ id: u.id, body: { is_active: v } })}
                        aria-label={`Active ${u.email}`}
                      />
                      {u.is_active ? "Active" : "Disabled"}
                    </label>
                  </Td>
                  <Td className="text-xs">{formatDate(u.last_login_at)}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
        )}
      </Card>
    </div>
  );
}

function AuditLog() {
  const [page, setPage] = React.useState(1);
  const q = useQuery({ queryKey: ["audit", page], queryFn: () => api.audit.list({ page, page_size: 30 }) });
  return (
    <Card>
      {q.isLoading ? (
        <CardContent className="p-4">
          <LoadingRows />
        </CardContent>
      ) : (
        <>
          <Table>
            <thead>
              <tr>
                <Th>When</Th>
                <Th>Action</Th>
                <Th>Resource</Th>
                <Th>IP</Th>
                <Th>Details</Th>
              </tr>
            </thead>
            <tbody>
              {q.data?.items.map((a) => (
                <tr key={a.id}>
                  <Td className="text-xs whitespace-nowrap">{formatDate(a.created_at)}</Td>
                  <Td>
                    <Badge variant="secondary">{a.action}</Badge>
                  </Td>
                  <Td className="font-mono text-xs">
                    {a.resource_type} {a.resource_id?.slice(0, 8)}
                  </Td>
                  <Td className="text-xs">{a.ip_address}</Td>
                  <Td className="text-muted-foreground max-w-sm truncate font-mono text-[11px]">
                    {JSON.stringify(a.details)}
                  </Td>
                </tr>
              ))}
            </tbody>
          </Table>
          <div className="p-3">
            <Pagination page={page} pageSize={30} total={q.data?.total ?? 0} onPage={setPage} />
          </div>
        </>
      )}
    </Card>
  );
}

export function SettingsPage() {
  const { can } = useAuth();
  return (
    <>
      <PageHeader title="Settings" />
      <Tabs defaultValue="preferences">
        <TabsList>
          <TabsTrigger value="preferences">Preferences</TabsTrigger>
          <TabsTrigger value="security">Security</TabsTrigger>
          {can("admin") ? <TabsTrigger value="users">Users</TabsTrigger> : null}
          {can("admin") ? <TabsTrigger value="audit">Audit log</TabsTrigger> : null}
        </TabsList>
        <TabsContent value="preferences">
          <Preferences />
        </TabsContent>
        <TabsContent value="security">
          <Security />
        </TabsContent>
        {can("admin") ? (
          <TabsContent value="users">
            <Users />
          </TabsContent>
        ) : null}
        {can("admin") ? (
          <TabsContent value="audit">
            <AuditLog />
          </TabsContent>
        ) : null}
      </Tabs>
    </>
  );
}
