"""``apishield`` command-line interface.

Exit codes (stable, CI-friendly):
  0  success (scan completed, no policy violation)
  1  policy violation (findings exceeded --fail-on / --max-risk)
  2  invalid usage or configuration
  3  execution failure (scan failed, target unreachable, server error)
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
import tomllib
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.table import Table

from apishield import __version__

EXIT_OK, EXIT_POLICY, EXIT_CONFIG, EXIT_FAILURE = 0, 1, 2, 3
SEV_STYLE = {"critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan",
             "info": "dim"}

app = typer.Typer(name="apishield", no_args_is_help=True, add_completion=False,
                  help="APIShield: scoped, evidence-based API security testing. Only scan APIs "
                       "you own or are explicitly authorized to test.")
target_app = typer.Typer(no_args_is_help=True, help="Manage targets on an APIShield server.")
import_app = typer.Typer(no_args_is_help=True, help="Import API descriptions.")
findings_app = typer.Typer(no_args_is_help=True, help="Query findings on an APIShield server.")
db_app = typer.Typer(no_args_is_help=True, help="Database maintenance.")
app.add_typer(target_app, name="target")
app.add_typer(import_app, name="import")
app.add_typer(findings_app, name="findings")
app.add_typer(db_app, name="db")

out = Console()
err = Console(stderr=True)
_config: dict[str, Any] = {}


def fail(message: str, code: int = EXIT_CONFIG) -> typer.Exit:
    err.print(f"[red]error:[/red] {message}")
    return typer.Exit(code)


def load_config(path: Path | None) -> dict[str, Any]:
    candidate = path or (Path(os.environ["APISHIELD_CONFIG"]) if os.environ.get(
        "APISHIELD_CONFIG") else Path("apishield.toml"))
    if candidate.exists():
        try:
            return tomllib.loads(candidate.read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as exc:
            raise fail(f"Invalid config file {candidate}: {exc}") from exc
    if path is not None:
        raise fail(f"Config file {path} not found")
    return {}


def cfg(section: str, key: str, default: Any = None) -> Any:
    return (_config.get(section) or {}).get(key, default)


@app.callback()
def main(config: Annotated[Path | None, typer.Option(
        "--config", "-c", help="Path to apishield.toml (default: ./apishield.toml)")] = None) -> None:
    _config.clear()
    _config.update(load_config(config))


@app.command()
def version() -> None:
    """Print the APIShield version."""
    out.print(f"apishield {__version__}")


@app.command()
def rules(json_out: Annotated[bool, typer.Option("--json")] = False) -> None:
    """List built-in scanners and the profile that enables them."""
    from apishield.engine.registry import all_scanners
    from apishield.models.enums import CATEGORY_OWASP

    rows = [{"id": c.id, "name": c.name, "category": c.category.value,
             "owasp": CATEGORY_OWASP.get(c.category), "profile": c.min_profile,
             "intrusive": c.intrusive} for c in sorted(all_scanners().values(), key=lambda c: c.id)]
    if json_out:
        out.print_json(json.dumps(rows))
        return
    t = Table("ID", "Name", "Category", "OWASP 2023", "Min profile", "Intrusive")
    for r in rows:
        t.add_row(str(r["id"]), str(r["name"]), str(r["category"]), str(r["owasp"] or "-"),
                  str(r["profile"]), "yes" if r["intrusive"] else "")
    out.print(t)


# ---------------------------------------------------------------- scan
def _secret_from_env(var: str) -> str:
    value = os.environ.get(var)
    if not value:
        raise fail(f"Environment variable {var} is not set or empty")
    return value


def _bearer(name: str, token: str, privilege: int) -> Any:
    from apishield.engine.models import AuthContext

    header, prefix = "Authorization", "Bearer "  # noqa: S105 - header name, not a secret
    return AuthContext(name, "admin" if privilege == 2 else "user", privilege, "bearer",
                       {header: prefix + token}, secret=token, secret_header=header,
                       secret_prefix=prefix)


def _contexts(bearer_env: str | None, contexts: list[str], header_env: list[str]) -> list[Any]:
    from apishield.engine.models import AuthContext

    result: list[AuthContext] = []
    if bearer_env:
        tok = _secret_from_env(bearer_env)
        result.append(_bearer("primary", tok, 1))
    for spec in contexts:  # NAME=ENVVAR[:privilege]
        if "=" not in spec:
            raise fail(f"--context must look like NAME=ENVVAR[:privilege], got {spec!r}")
        name, rest = spec.split("=", 1)
        var, _, priv = rest.partition(":")
        if priv and priv not in ("0", "1", "2"):
            raise fail("Context privilege must be 0, 1 or 2")
        tok = _secret_from_env(var)
        result.append(_bearer(name, tok, int(priv or 1)))
    for spec in header_env:  # Header-Name=ENVVAR
        if "=" not in spec:
            raise fail(f"--header-env must look like Header-Name=ENVVAR, got {spec!r}")
        hname, var = spec.split("=", 1)
        tok = _secret_from_env(var)
        result.append(AuthContext(f"header:{hname}", "user", 1, "custom_header", {hname: tok},
                                  secret=tok, secret_header=hname))
    return result


def _local_scan(spec: Path | None, base_url: str | None, profile: str, contexts: list[Any],
                categories: list[str], rate_limit: float, max_requests: int, concurrency: int,
                timeout: float, max_duration: int, lab_mode: bool, allowed_hosts: list[str],
                allowed_paths: list[str], denied_paths: list[str], intrusive: bool,
                quiet: bool) -> dict[str, Any]:
    from apishield.engine.assemble import ScanPlan, execute
    from apishield.engine.base import ScanOptions
    from apishield.engine.http import ClientLimits
    from apishield.engine.models import EndpointSpec
    from apishield.importers.openapi import ImportErrorInvalid
    from apishield.importers.postman import detect_and_parse

    endpoints: list[EndpointSpec] = []
    raw = None
    servers: list[str] = []
    if spec is not None:
        if not spec.is_file():
            raise fail(f"Spec file {spec} not found")
        try:
            api = detect_and_parse(spec.read_bytes())
        except ImportErrorInvalid as exc:
            raise fail(f"Could not import {spec}: {exc}") from exc
        endpoints, servers = api.endpoints, api.servers
        raw = api.raw if api.format != "postman" else None
        for w in api.warnings[:5]:
            err.print(f"[yellow]import warning:[/yellow] {w}")
    target_url = base_url or (servers[0] if servers else None)
    if not target_url:
        raise fail("No --base-url given and the spec declares no server URL")
    if not target_url.startswith(("http://", "https://")):
        raise fail("--base-url must start with http:// or https://")
    if lab_mode and os.environ.get("APISHIELD_ALLOW_PRIVATE_TARGETS", "").lower() not in (
            "1", "true", "yes"):
        raise fail("--lab-mode also requires APISHIELD_ALLOW_PRIVATE_TARGETS=true "
                   "(isolated environments only)")
    plan = ScanPlan(
        base_url=target_url.rstrip("/"), endpoints=endpoints, allowed_hosts=allowed_hosts,
        allowed_paths=allowed_paths or ["/*"], denied_paths=denied_paths, lab_mode=lab_mode,
        limits=ClientLimits(max_requests=max_requests, max_concurrency=concurrency,
                            rate_limit_rps=rate_limit, timeout=timeout),
        max_duration=max_duration, auth_contexts=contexts,
        options=ScanOptions(profile=profile, categories=set(categories),
                            intrusive_confirmed=intrusive),
        spec=raw, spec_servers=servers)

    def log(level: str, msg: str) -> None:
        if not quiet and level in ("warning", "error"):
            err.print(f"[{'yellow' if level == 'warning' else 'red'}]{level}:[/] {msg}")

    def progress(value: float, step: str) -> None:
        if not quiet:
            err.print(f"[dim]{value * 100:5.1f}%[/dim] {step}")

    try:
        result = asyncio.run(execute(plan, log=log, progress=progress))
    except ValueError as exc:
        raise fail(str(exc)) from exc
    return {
        "tool": "APIShield", "version": __version__, "mode": "local",
        "target": plan.base_url, "spec": str(spec) if spec else None, "profile": profile,
        "status": result.status, "security_score": result.security_score,
        "requests_made": result.requests_made, "requests_blocked": result.requests_blocked,
        "endpoints_tested": result.endpoints_tested, "duration_seconds": result.duration_seconds,
        "scanners_run": result.scanners_run, "scanner_errors": result.scanner_errors,
        "notes": result.notes, "findings": [f.to_dict() for f in result.findings],
    }


def _remote_scan(target_id: str, profile: str, categories: list[str], intrusive: bool,
                 quiet: bool, poll: float = 2.0) -> dict[str, Any]:
    from apishield.cli.remote import RemoteError

    try:
        with _remote() as r:
            scan = r.call("POST", "/scans", json={"target_id": target_id, "profile": profile,
                                                  "categories": categories or None,
                                                  "intrusive_confirmed": intrusive})
            while scan["status"] in ("pending", "queued", "running"):
                if not quiet:
                    err.print(f"[dim]{scan['progress']:5.1f}%[/dim] {scan['current_step'] or scan['status']}")
                time.sleep(poll)
                scan = r.call("GET", f"/scans/{scan['id']}")
            findings = r.call("GET", "/findings", params={"scan_id": scan["id"],
                                                          "page_size": 200})["items"]
            detailed = [r.call("GET", f"/findings/{f['id']}") for f in findings]
    except RemoteError as exc:
        raise fail(str(exc), EXIT_FAILURE if (exc.status or 500) >= 500 or exc.status is None
                   else EXIT_CONFIG) from exc
    for f in detailed:
        f.setdefault("fingerprint", f["id"])
    return {"tool": "APIShield", "version": __version__, "mode": "server", "scan_id": scan["id"],
            "target": target_id, "profile": profile, "status": scan["status"],
            "security_score": scan["security_score"], "requests_made": scan["requests_made"],
            "requests_blocked": scan["requests_blocked"], "error": scan.get("error"),
            "findings": detailed}


def _print_human(result: dict[str, Any]) -> None:
    out.print(f"\n[bold]APIShield {result['version']}[/bold] · {result['target']} · profile "
              f"{result['profile']} · status [bold]{result['status']}[/bold]")
    out.print(f"Requests: {result['requests_made']} sent, {result['requests_blocked']} blocked by "
              f"scope · Security score: {result['security_score']}")
    if not result["findings"]:
        out.print("[green]No findings within the tested scope and limits.[/green]")
        return
    t = Table("Severity", "Confidence", "Finding", "Endpoint", "Rule", show_lines=False)
    for f in result["findings"]:
        t.add_row(f"[{SEV_STYLE[f['severity']]}]{f['severity'].upper()}[/]", f["confidence"],
                  f["title"], f"{f.get('method') or ''} {f['path']}".strip(), f["rule_id"])
    out.print(t)
    for n in result.get("notes", []):
        out.print(f"[yellow]note:[/yellow] {n}")


@app.command()
def scan(
    spec: Annotated[Path | None, typer.Option(help="OpenAPI/Swagger/Postman file to scan")] = None,
    base_url: Annotated[str | None, typer.Option(help="Target base URL (default: first server "
                                                      "in spec)")] = None,
    target: Annotated[str | None, typer.Option(help="Scan a target registered on the server")] = None,
    profile: Annotated[str | None, typer.Option(help="passive | standard | comprehensive (or a "
                                                     "custom server profile)")] = None,
    category: Annotated[list[str] | None, typer.Option("--category", help="Limit to scanner ids "
                                                                         "or categories")] = None,
    i_am_authorized: Annotated[bool, typer.Option(
        "--i-am-authorized", help="Confirm you own or are authorized to test the target")] = False,
    bearer_env: Annotated[str | None, typer.Option(help="Env var holding a bearer token")] = None,
    context: Annotated[list[str] | None, typer.Option(
        "--context", help="Extra user context NAME=ENVVAR[:privilege] (repeatable)")] = None,
    header_env: Annotated[list[str] | None, typer.Option(
        "--header-env", help="Credential header Header-Name=ENVVAR (repeatable)")] = None,
    allowed_host: Annotated[list[str] | None, typer.Option("--allowed-host")] = None,
    allowed_path: Annotated[list[str] | None, typer.Option("--allowed-path")] = None,
    denied_path: Annotated[list[str] | None, typer.Option("--denied-path")] = None,
    rate_limit: Annotated[float | None, typer.Option(help="Requests per second")] = None,
    max_requests: Annotated[int | None, typer.Option()] = None,
    concurrency: Annotated[int, typer.Option(min=1, max=20)] = 4,
    timeout: Annotated[float, typer.Option(min=1, max=120)] = 10,
    max_duration: Annotated[int, typer.Option(min=10)] = 900,
    lab_mode: Annotated[bool, typer.Option(help="Allow private/loopback targets (isolated labs "
                                                "only; needs APISHIELD_ALLOW_PRIVATE_TARGETS)")] = False,
    confirm_intrusive: Annotated[bool, typer.Option(help="Run intrusive tests (comprehensive "
                                                         "profile only)")] = False,
    fmt: Annotated[str, typer.Option("--format", help="human | json | sarif")] = "human",
    output: Annotated[Path | None, typer.Option(help="Write results to this file")] = None,
    fail_on: Annotated[str | None, typer.Option(help="critical|high|medium|low|none")] = None,
    max_risk: Annotated[int | None, typer.Option(min=0, max=100, help="Fail if 100 - security "
                                                                      "score exceeds this")] = None,
    baseline: Annotated[Path | None, typer.Option(help="Previous JSON results; known findings "
                                                       "are ignored by the gate")] = None,
    ignore_rule: Annotated[list[str] | None, typer.Option("--ignore-rule")] = None,
    quiet: Annotated[bool, typer.Option("--quiet", "-q")] = False,
) -> None:
    """Run a scan locally (from a spec / base URL) or on a server (--target)."""
    from apishield.cli.output import evaluate_gate, load_baseline, to_sarif

    profile = profile or cfg("scan", "profile", "standard")
    fail_on = fail_on or cfg("scan", "fail_on", "high")
    if fail_on not in ("critical", "high", "medium", "low", "info", "none"):
        raise fail("--fail-on must be critical, high, medium, low, info or none")
    if fmt not in ("human", "json", "sarif"):
        raise fail("--format must be human, json or sarif")
    if confirm_intrusive and profile != "comprehensive":
        raise fail("--confirm-intrusive requires --profile comprehensive")
    if target and (spec or base_url):
        raise fail("Use either --target (server mode) or --spec/--base-url (local mode)")
    try:
        known = load_baseline(str(baseline) if baseline else None)
    except (OSError, ValueError, KeyError) as exc:
        raise fail(f"Invalid baseline: {exc}") from exc

    if target:
        result = _remote_scan(target, profile, category or [], confirm_intrusive, quiet)
    else:
        if profile not in ("passive", "standard", "comprehensive"):
            raise fail("Local scans support passive, standard and comprehensive profiles")
        if not spec and not base_url:
            raise fail("Provide --spec and/or --base-url (or --target for server mode)")
        if not i_am_authorized:
            if not sys.stdin.isatty():
                raise fail("Non-interactive scans require --i-am-authorized, confirming you own "
                           "or are explicitly permitted to test this target")
            if not typer.confirm("Do you own this API or have explicit written permission to "
                                 "test it?", default=False):
                raise fail("Authorization not confirmed; nothing was sent")
        result = _local_scan(
            spec, base_url, profile, _contexts(bearer_env, context or [], header_env or []),
            category or [], rate_limit or float(cfg("scan", "rate_limit", 5)),
            max_requests or int(cfg("scan", "max_requests", 500)), concurrency, timeout,
            max_duration, lab_mode, allowed_host or [], allowed_path or [], denied_path or [],
            confirm_intrusive, quiet or fmt != "human")

    gate = evaluate_gate(result["findings"], fail_on=fail_on, max_risk=max_risk,
                         score=result.get("security_score"), baseline=known,
                         ignore_rules=set(ignore_rule or []))
    result["gate"] = {"fail_on": fail_on, "max_risk": max_risk, "failed": gate.failed,
                      "counted": gate.counted, "ignored": gate.ignored,
                      "reasons": gate.reasons[:50]}
    rendered = (json.dumps(to_sarif(result), indent=2) if fmt == "sarif"
                else json.dumps(result, indent=2, default=str) if fmt == "json" else None)
    if output:
        output.write_text(rendered or json.dumps(result, indent=2, default=str), encoding="utf-8")
        err.print(f"Results written to {output}")
    if rendered and not output:
        sys.stdout.write(rendered + "\n")
    elif fmt == "human":
        _print_human(result)

    if result["status"] not in ("completed",):
        err.print(f"[red]Scan finished with status {result['status']}[/red]")
        raise typer.Exit(EXIT_FAILURE)
    if result.get("scanner_errors"):
        err.print(f"[yellow]{len(result['scanner_errors'])} scanner(s) errored; see results[/yellow]")
    if gate.failed:
        err.print(f"[red]Policy gate failed[/red] ({len(gate.reasons)} reason(s)); "
                  f"{gate.ignored} finding(s) ignored by baseline/rules")
        raise typer.Exit(EXIT_POLICY)
    err.print("[green]Policy gate passed[/green]")


# ---------------------------------------------------------------- server mode
def _remote() -> Any:
    from apishield.cli.remote import Remote

    url = os.environ.get("APISHIELD_URL") or cfg("server", "url", "http://localhost:8000")
    key_env = cfg("server", "api_key_env", "APISHIELD_API_KEY")
    return Remote(url, os.environ.get(key_env, ""))


def _call(method: str, path: str, **kw: Any) -> Any:
    from apishield.cli.remote import RemoteError

    try:
        with _remote() as r:
            return r.call(method, path, **kw)
    except RemoteError as exc:
        code = EXIT_FAILURE if exc.status is None or exc.status >= 500 else EXIT_CONFIG
        raise fail(str(exc), code) from exc


def _emit(data: Any, as_json: bool, table: Table | None = None) -> None:
    if as_json or table is None:
        out.print_json(json.dumps(data, default=str))
    else:
        out.print(table)


@target_app.command("add")
def target_add(
    name: Annotated[str, typer.Option(prompt=True)],
    base_url: Annotated[str, typer.Option(prompt=True)],
    allowed_host: Annotated[list[str] | None, typer.Option("--allowed-host")] = None,
    environment: Annotated[str, typer.Option()] = "development",
    authorize: Annotated[bool, typer.Option(help="Record authorization now")] = False,
    authorized_by: Annotated[str | None, typer.Option()] = None,
    json_out: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Register a target on the server."""
    body: dict[str, Any] = {"name": name, "base_url": base_url, "environment": environment}
    if allowed_host:
        body["allowed_hosts"] = allowed_host
    t = _call("POST", "/targets", json=body)
    if authorize:
        if not authorized_by:
            raise fail("--authorize needs --authorized-by")
        _call("POST", f"/targets/{t['id']}/authorizations", json={
            "confirm": True, "authorized_by": authorized_by,
            "statement": "Authorization confirmed via apishield CLI by the operator."})
        t = _call("GET", f"/targets/{t['id']}")
    if json_out:
        _emit(t, True)
    else:
        out.print(f"Created target [bold]{t['name']}[/bold] ({t['id']}); "
                  f"authorized: {t['authorized']}")


@target_app.command("list")
def target_list(json_out: Annotated[bool, typer.Option("--json")] = False) -> None:
    """List targets."""
    data = _call("GET", "/targets", params={"page_size": 200})
    t = Table("ID", "Name", "Base URL", "Endpoints", "Open findings", "Authorized")
    for x in data["items"]:
        t.add_row(x["id"], x["name"], x["base_url"], str(x["endpoint_count"]),
                  str(x["open_findings"]), "yes" if x["authorization_current"] else "no")
    _emit(data, json_out, t)


@target_app.command("show")
def target_show(target_id: str, json_out: Annotated[bool, typer.Option("--json")] = False) -> None:
    """Show a target and its scope."""
    x = _call("GET", f"/targets/{target_id}")
    if json_out:
        _emit(x, True)
        return
    out.print(f"[bold]{x['name']}[/bold]  {x['base_url']}  ({x['environment']})")
    for k in ("allowed_hosts", "allowed_ports", "allowed_paths", "denied_paths",
              "allowed_methods", "max_requests", "rate_limit_rps", "lab_mode"):
        out.print(f"  {k}: {x[k]}")
    out.print(f"  endpoints: {x['endpoint_count']} · open findings: {x['open_findings']} · "
              f"authorization current: {x['authorization_current']}")


@import_app.command("openapi")
def import_openapi(
    file: Path,
    target: Annotated[str | None, typer.Option(help="Upload to this server target")] = None,
    replace: Annotated[bool, typer.Option()] = False,
    json_out: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """Parse an OpenAPI/Swagger/Postman file; with --target, import it on the server."""
    from apishield.importers.openapi import ImportErrorInvalid
    from apishield.importers.postman import detect_and_parse

    if not file.is_file():
        raise fail(f"{file} not found")
    content = file.read_bytes()
    if target:
        res = _call("POST", f"/targets/{target}/import",
                    json={"content": content.decode("utf-8", "replace"), "replace": replace})
        _emit(res, json_out) if json_out else out.print(
            f"Imported {res['imported']} new, updated {res['updated']} endpoints "
            f"({res['format']}: {res['title']})")
        return
    try:
        api = detect_and_parse(content)
    except ImportErrorInvalid as exc:
        raise fail(str(exc)) from exc
    if json_out:
        _emit({"format": api.format, "title": api.title, "version": api.version,
               "servers": api.servers, "warnings": api.warnings,
               "endpoints": [{"method": e.method, "path": e.path, "requires_auth": e.requires_auth,
                              "deprecated": e.deprecated} for e in api.endpoints]}, True)
        return
    out.print(f"[bold]{api.title}[/bold] {api.version} ({api.format}) · servers: "
              f"{', '.join(api.servers) or 'none'}")
    t = Table("Method", "Path", "Auth", "Deprecated")
    for e in api.endpoints:
        t.add_row(e.method, e.path, {True: "required", False: "none", None: "?"}[e.requires_auth],
                  "yes" if e.deprecated else "")
    out.print(t)
    for w in api.warnings:
        err.print(f"[yellow]warning:[/yellow] {w}")


@app.command()
def results(scan_id: Annotated[str, typer.Option("--scan-id")],
            json_out: Annotated[bool, typer.Option("--json")] = False) -> None:
    """Show a server scan's status and findings."""
    s = _call("GET", f"/scans/{scan_id}")
    f = _call("GET", "/findings", params={"scan_id": scan_id, "page_size": 200})
    if json_out:
        _emit({"scan": s, "findings": f["items"]}, True)
        return
    out.print(f"Scan {s['id']} · {s['target_name']} · {s['status']} · score "
              f"{s['security_score']} · {s['findings_count']} findings")
    t = Table("Severity", "Confidence", "Status", "Title", "Endpoint")
    for x in f["items"]:
        t.add_row(f"[{SEV_STYLE[x['severity']]}]{x['severity'].upper()}[/]", x["confidence"],
                  x["status"], x["title"], f"{x['method'] or ''} {x['path']}")
    out.print(t)


@findings_app.command("list")
def findings_list(
    severity: Annotated[list[str] | None, typer.Option("--severity")] = None,
    status: Annotated[list[str] | None, typer.Option("--status")] = None,
    target: Annotated[str | None, typer.Option()] = None,
    open_only: Annotated[bool, typer.Option("--open")] = False,
    limit: Annotated[int, typer.Option(min=1, max=200)] = 50,
    json_out: Annotated[bool, typer.Option("--json")] = False,
) -> None:
    """List findings with filters."""
    params: dict[str, Any] = {"page_size": limit, "open_only": open_only}
    if severity:
        params["severity"] = severity
    if status:
        params["status"] = status
    if target:
        params["target_id"] = target
    data = _call("GET", "/findings", params=params)
    t = Table("ID", "Severity", "Status", "Title", "Target", "Endpoint")
    for x in data["items"]:
        t.add_row(x["id"][:8], f"[{SEV_STYLE[x['severity']]}]{x['severity']}[/]", x["status"],
                  x["title"], x["target_name"] or "", f"{x['method'] or ''} {x['path']}")
    _emit(data, json_out, t)


@app.command()
def report(scan_id: Annotated[str, typer.Option("--scan-id")],
           fmt: Annotated[str, typer.Option("--format", help="html | json | pdf")] = "html",
           output: Annotated[Path | None, typer.Option()] = None,
           strict: Annotated[bool, typer.Option(help="Strict redaction")] = False,
           no_evidence: Annotated[bool, typer.Option("--no-evidence")] = False) -> None:
    """Generate and download a report for a server scan."""
    if fmt not in ("html", "json", "pdf"):
        raise fail("--format must be html, json or pdf")
    rep = _call("POST", "/reports", json={"scan_id": scan_id, "format": fmt,
                                          "redaction": "strict" if strict else "standard",
                                          "include_evidence": not no_evidence})
    content = _call("GET", f"/reports/{rep['id']}/download")
    path = output or Path(f"apishield-report-{scan_id[:8]}.{fmt}")
    path.write_bytes(content if isinstance(content, bytes) else json.dumps(content).encode())
    out.print(f"Report written to {path} ({len(content)} bytes, sha256 {rep['sha256'][:12]}…)")


# ---------------------------------------------------------------- operations
@app.command()
def server(host: Annotated[str, typer.Option()] = "127.0.0.1",
           port: Annotated[int, typer.Option()] = 8000,
           reload: Annotated[bool, typer.Option()] = False) -> None:
    """Run the APIShield API server (and bundled dashboard, if built)."""
    import uvicorn

    uvicorn.run("apishield.main:app", host=host, port=port, reload=reload, proxy_headers=False)


@app.command()
def worker() -> None:
    """Run a Redis-backed scan worker (APISHIELD_WORKER_MODE=redis)."""
    from apishield.workers import run_redis_worker

    run_redis_worker()


@db_app.command("upgrade")
def db_upgrade(revision: Annotated[str, typer.Argument()] = "head") -> None:
    """Apply database migrations."""
    from apishield.core.migrate import upgrade

    upgrade(None, revision)
    out.print(f"Database upgraded to {revision}")


if __name__ == "__main__":  # pragma: no cover
    app()
