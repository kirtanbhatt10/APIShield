import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckCircle2, CircleAlert, Plus, Search } from "lucide-react";
import * as React from "react";
import { useForm } from "react-hook-form";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { z } from "zod";
import { EmptyState, ErrorState, Field, LoadingRows, PageHeader, Pagination } from "@/components/common";
import { Dialog, DialogContent } from "@/components/ui/dialog";
import { Badge, Button, Card, Input, Select, Switch, Table, Td, Th } from "@/components/ui/primitives";
import { useAuth } from "@/hooks/auth";
import { api } from "@/services/api";
import { timeAgo } from "@/utils/format";

const schema = z.object({
  name: z.string().min(1, "Name is required").max(120),
  base_url: z.url("Enter a full URL, e.g. https://api.example.com").refine((v) => /^https?:\/\//.test(v), {
    message: "Must start with http:// or https://",
  }),
  description: z.string().max(5000).optional(),
  environment: z.string().max(40),
  target_type: z.enum(["base_url", "openapi", "swagger", "postman", "manual"]),
  lab_mode: z.boolean(),
});
type Form = z.infer<typeof schema>;

export function NewTargetDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
}) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const form = useForm<Form>({
    resolver: zodResolver(schema),
    defaultValues: { environment: "development", target_type: "base_url", lab_mode: false },
  });
  const create = useMutation({
    mutationFn: (v: Form) => api.targets.create(v),
    onSuccess: (t) => {
      toast.success(`Target “${t.name}” created`);
      void qc.invalidateQueries({ queryKey: ["targets"] });
      onOpenChange(false);
      form.reset();
      navigate(`/targets/${t.id}`);
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const e = form.formState.errors;
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        title="Add target"
        description="Register an API you own or have explicit permission to test. Scope defaults to the base URL's host and port; nothing outside it is ever requested."
      >
        <form className="space-y-4" onSubmit={form.handleSubmit((v) => create.mutate(v))} noValidate>
          <Field label="Name" htmlFor="t-name" error={e.name?.message}>
            <Input id="t-name" placeholder="Payments API (staging)" {...form.register("name")} />
          </Field>
          <Field label="Base URL" htmlFor="t-url" error={e.base_url?.message}>
            <Input id="t-url" placeholder="https://staging-api.example.com" {...form.register("base_url")} />
          </Field>
          <div className="grid grid-cols-2 gap-3">
            <Field label="Environment" htmlFor="t-env">
              <Select id="t-env" {...form.register("environment")}>
                {["development", "staging", "testing", "production"].map((x) => (
                  <option key={x}>{x}</option>
                ))}
              </Select>
            </Field>
            <Field label="Source" htmlFor="t-type">
              <Select id="t-type" {...form.register("target_type")}>
                <option value="base_url">Base URL</option>
                <option value="openapi">OpenAPI</option>
                <option value="swagger">Swagger</option>
                <option value="postman">Postman</option>
                <option value="manual">Manual endpoints</option>
              </Select>
            </Field>
          </div>
          <Field label="Description" htmlFor="t-desc">
            <Input id="t-desc" {...form.register("description")} />
          </Field>
          <div className="flex items-start justify-between gap-4 rounded-lg border p-3">
            <div>
              <p className="text-sm font-medium">Isolated lab mode</p>
              <p className="text-muted-foreground text-xs">
                Allows loopback/private addresses. Requires the instance flag APISHIELD_ALLOW_PRIVATE_TARGETS.
                Cloud metadata addresses stay blocked.
              </p>
            </div>
            <Switch
              checked={form.watch("lab_mode")}
              onCheckedChange={(v) => form.setValue("lab_mode", v)}
              aria-label="Isolated lab mode"
            />
          </div>
          <div className="flex justify-end gap-2 pt-2">
            <Button variant="outline" onClick={() => onOpenChange(false)}>
              Cancel
            </Button>
            <Button type="submit" disabled={create.isPending}>
              {create.isPending ? "Creating…" : "Create target"}
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function TargetsPage() {
  const { can } = useAuth();
  const [params, setParams] = useSearchParams();
  const [q, setQ] = React.useState("");
  const [page, setPage] = React.useState(1);
  const open = params.get("new") === "1";
  const setOpen = (v: boolean) => setParams(v ? { new: "1" } : {});
  const query = useQuery({
    queryKey: ["targets", { q, page }],
    queryFn: () => api.targets.list({ q, page, page_size: 20 }),
  });

  return (
    <>
      <PageHeader
        title="Targets"
        description="APIs registered for testing, with their authorized scope. Active scans require a recorded authorization that matches the current scope."
        actions={
          can("analyst") ? (
            <Button onClick={() => setOpen(true)}>
              <Plus /> Add target
            </Button>
          ) : null
        }
      />
      <div className="relative mb-4 max-w-sm">
        <Search className="text-muted-foreground absolute top-2.5 left-3 size-4" />
        <Input
          placeholder="Search name or URL"
          className="pl-9"
          value={q}
          onChange={(e) => {
            setQ(e.target.value);
            setPage(1);
          }}
          aria-label="Search targets"
        />
      </div>
      {query.isLoading ? (
        <LoadingRows />
      ) : query.isError ? (
        <ErrorState error={query.error} onRetry={() => void query.refetch()} />
      ) : query.data!.items.length === 0 ? (
        <EmptyState
          title={q ? "No targets match your search" : "No targets yet"}
          description="Add an API base URL, then import an OpenAPI, Swagger or Postman description."
          action={
            can("analyst") && !q ? (
              <Button onClick={() => setOpen(true)}>
                <Plus /> Add target
              </Button>
            ) : null
          }
        />
      ) : (
        <Card>
          <Table>
            <thead>
              <tr>
                <Th>Name</Th>
                <Th>Base URL</Th>
                <Th>Endpoints</Th>
                <Th>Open findings</Th>
                <Th>Authorization</Th>
                <Th>Last scan</Th>
              </tr>
            </thead>
            <tbody>
              {query.data!.items.map((t) => (
                <tr key={t.id} className="hover:bg-muted/40">
                  <Td>
                    <Link to={`/targets/${t.id}`} className="hover:text-primary font-medium">
                      {t.name}
                    </Link>
                    <div className="mt-0.5 flex gap-1">
                      <Badge variant="secondary">{t.environment}</Badge>
                      {!t.enabled ? <Badge variant="warning">disabled</Badge> : null}
                      {t.lab_mode ? <Badge variant="info">lab</Badge> : null}
                    </div>
                  </Td>
                  <Td className="text-muted-foreground font-mono text-xs">{t.base_url}</Td>
                  <Td className="tabular-nums">{t.endpoint_count}</Td>
                  <Td className="tabular-nums">{t.open_findings}</Td>
                  <Td>
                    {t.authorization_current ? (
                      <span className="inline-flex items-center gap-1 text-xs text-emerald-400">
                        <CheckCircle2 className="size-3.5" /> Current
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-xs text-amber-400">
                        <CircleAlert className="size-3.5" /> {t.authorized ? "Re-confirm" : "Required"}
                      </span>
                    )}
                  </Td>
                  <Td className="text-muted-foreground text-xs">{timeAgo(t.last_scan_at)}</Td>
                </tr>
              ))}
            </tbody>
          </Table>
        </Card>
      )}
      {query.data ? <Pagination page={page} pageSize={20} total={query.data.total} onPage={setPage} /> : null}
      <NewTargetDialog open={open} onOpenChange={setOpen} />
    </>
  );
}
