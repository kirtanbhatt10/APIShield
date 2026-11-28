import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, FileText, Trash2 } from "lucide-react";
import * as React from "react";
import { useSearchParams } from "react-router-dom";
import { toast } from "sonner";
import { EmptyState, ErrorState, Field, LoadingRows, PageHeader } from "@/components/common";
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
  Table,
  Td,
  Th,
} from "@/components/ui/primitives";
import { useAuth } from "@/hooks/auth";
import { api, saveBlob } from "@/services/api";
import { bytes, formatDate } from "@/utils/format";

export function ReportsPage() {
  const qc = useQueryClient();
  const { can } = useAuth();
  const [params] = useSearchParams();
  const scans = useQuery({
    queryKey: ["scans", { finished: true }],
    queryFn: () => api.scans.list({ page_size: 100 }),
  });
  const finished = (scans.data?.items ?? []).filter((s) =>
    ["completed", "cancelled", "failed"].includes(s.status),
  );
  const [scanId, setScanId] = React.useState(params.get("scan") ?? "");
  const [format, setFormat] = React.useState("html");
  const [redaction, setRedaction] = React.useState("standard");
  const [evidence, setEvidence] = React.useState(true);
  const [title, setTitle] = React.useState("");
  const reports = useQuery({ queryKey: ["reports"], queryFn: () => api.reports.list() });
  const effectiveScan = scanId || finished[0]?.id || "";
  const create = useMutation({
    mutationFn: () =>
      api.reports.create({
        scan_id: effectiveScan,
        format,
        redaction,
        include_evidence: evidence,
        title: title || undefined,
      }),
    onSuccess: async (r) => {
      toast.success("Report generated");
      void qc.invalidateQueries({ queryKey: ["reports"] });
      const { blob, filename } = await api.reports.download(r.id);
      saveBlob(blob, filename);
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const download = useMutation({
    mutationFn: async (id: string) => {
      const { blob, filename } = await api.reports.download(id);
      saveBlob(blob, filename);
    },
    onError: (e: Error) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: api.reports.remove,
    onSuccess: () => void qc.invalidateQueries({ queryKey: ["reports"] }),
  });
  const scanName = (id: string) => {
    const s = scans.data?.items.find((x) => x.id === id);
    return s ? `${s.target_name} · ${formatDate(s.created_at)}` : id.slice(0, 8);
  };
  return (
    <>
      <PageHeader
        title="Security reports"
        description="Generate HTML, JSON or PDF reports from real scan data with redaction controls."
      />
      <div className="grid gap-4 lg:grid-cols-[380px_1fr]">
        <Card>
          <CardHeader>
            <CardTitle>Generate report</CardTitle>
            <CardDescription>
              Strict redaction masks all header values and request bodies and shortens response excerpts.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {scans.isLoading ? (
              <LoadingRows rows={3} />
            ) : finished.length === 0 ? (
              <p className="text-muted-foreground text-sm">Finish a scan to generate a report.</p>
            ) : (
              <>
                <Field label="Scan" htmlFor="r-scan">
                  <Select id="r-scan" value={effectiveScan} onChange={(e) => setScanId(e.target.value)}>
                    {finished.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.target_name} · {s.profile_slug} · {formatDate(s.created_at)} ({s.status})
                      </option>
                    ))}
                  </Select>
                </Field>
                <Field label="Title (optional)" htmlFor="r-title">
                  <Input id="r-title" value={title} onChange={(e) => setTitle(e.target.value)} />
                </Field>
                <div className="grid grid-cols-2 gap-3">
                  <Field label="Format" htmlFor="r-format">
                    <Select id="r-format" value={format} onChange={(e) => setFormat(e.target.value)}>
                      <option value="html">HTML</option>
                      <option value="pdf">PDF</option>
                      <option value="json">JSON</option>
                    </Select>
                  </Field>
                  <Field label="Redaction" htmlFor="r-red">
                    <Select id="r-red" value={redaction} onChange={(e) => setRedaction(e.target.value)}>
                      <option value="standard">Standard</option>
                      <option value="strict">Strict</option>
                    </Select>
                  </Field>
                </div>
                <label className="flex items-center gap-2 text-sm">
                  <input type="checkbox" checked={evidence} onChange={(e) => setEvidence(e.target.checked)} />{" "}
                  Include evidence
                </label>
                <Button
                  className="w-full"
                  onClick={() => create.mutate()}
                  disabled={!can("analyst") || !effectiveScan || create.isPending}
                >
                  <FileText /> {create.isPending ? "Generating…" : "Generate & download"}
                </Button>
              </>
            )}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Generated reports</CardTitle>
          </CardHeader>
          {reports.isLoading ? (
            <CardContent>
              <LoadingRows />
            </CardContent>
          ) : reports.isError ? (
            <CardContent>
              <ErrorState error={reports.error} />
            </CardContent>
          ) : !reports.data?.length ? (
            <CardContent>
              <EmptyState title="No reports yet" />
            </CardContent>
          ) : (
            <Table>
              <thead>
                <tr>
                  <Th>Title</Th>
                  <Th>Scan</Th>
                  <Th>Format</Th>
                  <Th>Size</Th>
                  <Th>Created</Th>
                  <Th />
                </tr>
              </thead>
              <tbody>
                {reports.data.map((r) => (
                  <tr key={r.id}>
                    <Td className="font-medium">{r.title}</Td>
                    <Td className="text-muted-foreground text-xs">{scanName(r.scan_id)}</Td>
                    <Td>
                      <Badge variant="secondary">{r.format.toUpperCase()}</Badge>
                      {r.redaction === "strict" ? (
                        <Badge variant="info" className="ml-1">
                          strict
                        </Badge>
                      ) : null}
                    </Td>
                    <Td className="text-xs">{bytes(r.size_bytes)}</Td>
                    <Td className="text-xs">{formatDate(r.created_at)}</Td>
                    <Td className="text-right">
                      <Button
                        variant="ghost"
                        size="icon"
                        aria-label={`Download ${r.title}`}
                        onClick={() => download.mutate(r.id)}
                      >
                        <Download />
                      </Button>
                      {can("analyst") ? (
                        <Button
                          variant="ghost"
                          size="icon"
                          aria-label={`Delete ${r.title}`}
                          onClick={() => remove.mutate(r.id)}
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
        </Card>
      </div>
    </>
  );
}
