import { useQuery } from "@tanstack/react-query";
import { ExternalLink } from "lucide-react";
import { CodeBlock, LoadingRows, PageHeader } from "@/components/common";
import {
  Badge,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  Table,
  Td,
  Th,
} from "@/components/ui/primitives";
import { api } from "@/services/api";

const REPO = "https://github.com/kirtanbhatt10/APIShield/blob/main/docs/";
const GUIDES = [
  ["QUICKSTART.md", "Quick start"],
  ["SCOPING_AND_SAFETY.md", "Scoping and safety model"],
  ["SECURITY_RULES.md", "Security rules & scoring"],
  ["SCANNER_ENGINE.md", "Scanner engine"],
  ["CLI_REFERENCE.md", "CLI reference"],
  ["PYTHON_SDK.md", "Python SDK"],
  ["CI_CD.md", "CI/CD integration"],
  ["REPORTING.md", "Reporting"],
  ["API_REFERENCE.md", "REST API reference"],
];

export function DocsPage() {
  const scanners = useQuery({ queryKey: ["scanners"], queryFn: api.scans.scanners });
  return (
    <>
      <PageHeader
        title="Documentation"
        description="How APIShield tests safely, what each scanner checks, and how to automate it."
      />
      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader>
            <CardTitle>Workflow</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2 text-sm">
            <ol className="list-decimal space-y-2 pl-5">
              <li>
                Add a target and confirm its scope (hosts, ports, paths, methods, request budget and rate).
              </li>
              <li>Import an OpenAPI, Swagger or Postman description, or add endpoints manually.</li>
              <li>
                Add one or more user contexts. Two regular users enable object-level authorization checks.
              </li>
              <li>Record authorization. Changing the scope later requires re-confirmation.</li>
              <li>Run a passive, standard or comprehensive scan, and watch progress live.</li>
              <li>Triage findings, export reports, and automate with the CLI or GitHub Actions.</li>
            </ol>
            <p className="text-muted-foreground pt-2">
              Interactive REST documentation is served at{" "}
              <a className="text-primary hover:underline" href="/api/docs">
                /api/docs
              </a>
              .
            </p>
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardTitle>Guides</CardTitle>
          </CardHeader>
          <CardContent>
            <ul className="space-y-1.5 text-sm">
              {GUIDES.map(([file, label]) => (
                <li key={file}>
                  <a
                    href={REPO + file}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-primary inline-flex items-center gap-1 hover:underline"
                  >
                    {label} <ExternalLink className="size-3" />
                  </a>
                </li>
              ))}
            </ul>
          </CardContent>
        </Card>
        <Card className="lg:col-span-3">
          <CardHeader>
            <CardTitle>Safety model</CardTitle>
            <CardDescription>What APIShield will and will not do</CardDescription>
          </CardHeader>
          <CardContent className="grid gap-4 text-sm md:grid-cols-2">
            <ul className="list-disc space-y-1 pl-5">
              <li>Every request, including each redirect hop, is checked against the target's scope.</li>
              <li>
                DNS answers are checked and pinned, which blocks private, loopback, link-local and metadata
                addresses.
              </li>
              <li>Request budgets, rate limits, concurrency, timeouts and duration limits always apply.</li>
              <li>Secrets are encrypted at rest and redacted from logs, evidence, reports and AI prompts.</li>
            </ul>
            <ul className="list-disc space-y-1 pl-5">
              <li>No brute force, credential stuffing, denial-of-service or destructive payloads.</li>
              <li>
                No identifier range enumeration. Only identifiers you configure or that are documented are
                used.
              </li>
              <li>Intrusive tests run only in comprehensive scans, and only with explicit confirmation.</li>
              <li>Findings carry confidence levels, and weak signals are marked for manual verification.</li>
            </ul>
          </CardContent>
        </Card>
        <Card className="lg:col-span-3">
          <CardHeader>
            <CardTitle>Scanners ({scanners.data?.length ?? "…"})</CardTitle>
            <CardDescription>Mapped to the OWASP API Security Top 10, 2023 edition</CardDescription>
          </CardHeader>
          {scanners.isLoading ? (
            <CardContent>
              <LoadingRows />
            </CardContent>
          ) : (
            <Table>
              <thead>
                <tr>
                  <Th>Scanner</Th>
                  <Th>OWASP</Th>
                  <Th>Profile</Th>
                  <Th>Description</Th>
                </tr>
              </thead>
              <tbody>
                {scanners.data?.map((s) => (
                  <tr key={s.id}>
                    <Td className="font-medium whitespace-nowrap">
                      {s.name} {s.intrusive ? <Badge variant="danger">intrusive</Badge> : null}
                    </Td>
                    <Td className="text-xs">{s.owasp ?? "—"}</Td>
                    <Td className="text-xs">{s.min_profile}</Td>
                    <Td className="text-muted-foreground text-xs">{s.description}</Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          )}
        </Card>
        <Card className="lg:col-span-3">
          <CardHeader>
            <CardTitle>CLI quick reference</CardTitle>
          </CardHeader>
          <CardContent>
            <CodeBlock>{`apishield scan --spec ./openapi.yaml --base-url https://staging.example.com \\
  --profile standard --i-am-authorized --bearer-env API_TOKEN \\
  --fail-on high --format json --output apishield-results.json

apishield target list            # server mode (APISHIELD_URL + APISHIELD_API_KEY)
apishield scan --target <id> --profile passive
apishield report --scan-id <id> --format pdf`}</CodeBlock>
          </CardContent>
        </Card>
      </div>
    </>
  );
}
