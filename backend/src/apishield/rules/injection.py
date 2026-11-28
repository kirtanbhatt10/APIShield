"""Safe injection indicators: SQL, NoSQL, OS command, template and header (CRLF) injection.

Probes are inert strings that only trigger *error signatures* or *arithmetic echo*. No payload
executes commands, sleeps, reads files, modifies data or uses UNION/stacked queries.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from apishield.engine.base import BaseScanner, ScanContext, example_value
from apishield.engine.http import Exchange
from apishield.engine.models import EndpointSpec, EvidenceDraft, FindingDraft
from apishield.engine.registry import register
from apishield.models.enums import Category, Confidence, Severity
from apishield.rules.common import NOSQL_ERRORS, SHELL_ERRORS, SQL_ERRORS

INJ_REF = "https://owasp.org/www-community/Injection_Theory"
HEADER_MARK = "X-APIShield-Injected"


def _match(patterns: list[re.Pattern[str]], text: str) -> str | None:
    for p in patterns:
        m = p.search(text)
        if m:
            return m.group(0)
    return None


@dataclass
class Point:
    ep: EndpointSpec
    name: str
    location: str  # query | path
    value: str


@register
class InjectionScanner(BaseScanner):
    id = "injection"
    name = "Injection indicators"
    category = Category.INJECTION
    min_profile = "standard"
    description = "Error-based SQL/NoSQL/command indicators, template arithmetic echo and CRLF."

    async def scan(self, ctx: ScanContext) -> None:
        points: list[Point] = []
        for ep in ctx.safe_endpoints(("GET",)):
            for p in ep.params_in("query"):
                points.append(Point(ep, p["name"], "query", str(example_value(ep, p["name"]))))
            for name in ep.path_params:
                points.append(Point(ep, name, "path", str(example_value(ep, name))))
        points = points[:25]
        if not points:
            ctx.log("info", "No query/path parameters to probe for injection")
        for pt in points:
            ctx.client.check_cancel()
            baseline = await self._send(ctx, pt, pt.value)
            if baseline.status is None:
                continue
            base_text = baseline.text
            await self._sql(ctx, pt, base_text)
            await self._nosql(ctx, pt, base_text)
            await self._ssti(ctx, pt, base_text)
            await self._cmd(ctx, pt, base_text)
            if pt.location == "query":
                await self._crlf(ctx, pt)

    async def _send(self, ctx: ScanContext, pt: Point, value: str,
                    param_name: str | None = None) -> Exchange:
        auth = ctx.primary_auth
        if pt.location == "path":
            return await ctx.send(pt.ep, auth, url=ctx.url_for(pt.ep, {pt.name: value}, ctx=auth),
                                  cache=value == pt.value)
        return await ctx.send(pt.ep, auth, params={param_name or pt.name: value},
                              cache=False)

    def _report(self, ctx: ScanContext, pt: Point, rule: str, title: str, sev: Severity,
                conf: Confidence, desc: str, remediation: str, cwe: str, ex: Exchange,
                refs: list[str]) -> None:
        ctx.report(FindingDraft(
            rule_id=rule, title=title, category=self.category, severity=sev, confidence=conf,
            method=pt.ep.method, path=pt.ep.path, url=ex.url, parameter=pt.name,
            endpoint_id=pt.ep.id, description=desc,
            impact="Depending on the sink, attackers may read or alter data or execute code.",
            remediation=remediation,
            reproduction=[f"Send {pt.location} parameter `{pt.name}` with the probe value shown "
                          "in the evidence request.", "Compare with the baseline response."],
            references=refs, cwe=cwe,
            evidence=[EvidenceDraft.from_exchange(ex, "Probe response")]))

    async def _sql(self, ctx: ScanContext, pt: Point, base: str) -> None:
        for suffix in ("'", '"'):
            ex = await self._send(ctx, pt, pt.value + suffix)
            sig = _match(SQL_ERRORS, ex.text)
            if sig and not _match(SQL_ERRORS, base):
                control = await self._send(ctx, pt, pt.value + suffix * 2)  # balanced quotes
                confirmed = not _match(SQL_ERRORS, control.text)
                self._report(ctx, pt, "injection.sql-error", "SQL injection indicator "
                             "(database error on quote)", Severity.HIGH,
                             Confidence.HIGH if confirmed else Confidence.MEDIUM,
                             f"Appending `{suffix}` to `{pt.name}` produced a database error "
                             f"(`{sig[:80]}`) not present in the baseline"
                             + (", and a balanced quote did not, which indicates the input is "
                                "concatenated into a SQL statement." if confirmed else "."),
                             "Use parameterised queries / prepared statements everywhere and "
                             "suppress database errors in responses.", "CWE-89", ex,
                             ["https://cheatsheetseries.owasp.org/cheatsheets/"
                              "SQL_Injection_Prevention_Cheat_Sheet.html"])
                return

    async def _nosql(self, ctx: ScanContext, pt: Point, base: str) -> None:
        if pt.location != "query":
            return
        ex = await self._send(ctx, pt, "apishield", param_name=f"{pt.name}[$ne]")
        sig = _match(NOSQL_ERRORS, ex.text)
        if not sig:
            ex = await self._send(ctx, pt, '{"$gt":""}')
            sig = _match(NOSQL_ERRORS, ex.text)
        if sig and not _match(NOSQL_ERRORS, base):
            self._report(ctx, pt, "injection.nosql-error", "NoSQL injection indicator",
                         Severity.MEDIUM, Confidence.MEDIUM,
                         f"An operator-style value for `{pt.name}` produced a NoSQL driver error "
                         f"(`{sig[:80]}`), suggesting user input reaches the query structure.",
                         "Validate types strictly (reject objects where scalars are expected) "
                         "and sanitise query operators.", "CWE-943", ex,
                         [INJ_REF])

    async def _ssti(self, ctx: ScanContext, pt: Point, base: str) -> None:
        for template, a, b in (("apishield{{%d*%d}}", 7, 1337), ("apishield${%d*%d}", 7, 1337),
                               ("apishield<%%= %d*%d %%>", 7, 1337)):
            expected = f"apishield{a * b}"
            ex = await self._send(ctx, pt, template % (a, b))
            if expected in ex.text and expected not in base:
                second = await self._send(ctx, pt, template % (a, b + 1))
                confirmed = f"apishield{a * (b + 1)}" in second.text
                self._report(ctx, pt, "injection.template", "Server-side template injection "
                             "indicator", Severity.HIGH if confirmed else Severity.MEDIUM,
                             Confidence.CONFIRMED if confirmed else Confidence.MEDIUM,
                             f"The expression `{template % (a, b)}` sent in `{pt.name}` was "
                             f"evaluated to `{expected}` in the response"
                             + (" and a second expression evaluated consistently." if confirmed
                                else "."),
                             "Never render user input as a template; pass it as template data "
                             "with auto-escaping.", "CWE-1336", ex,
                             ["https://portswigger.net/web-security/server-side-template-injection"])
                return

    async def _cmd(self, ctx: ScanContext, pt: Point, base: str) -> None:
        for suffix in (";", "|", "`"):
            ex = await self._send(ctx, pt, pt.value + suffix)
            sig = _match(SHELL_ERRORS, ex.text)
            if sig and not _match(SHELL_ERRORS, base):
                self._report(ctx, pt, "injection.command-error", "OS command injection "
                             "indicator (shell error)", Severity.HIGH, Confidence.MEDIUM,
                             f"Appending `{suffix}` to `{pt.name}` produced a shell error "
                             f"(`{sig[:80]}`). Input appears to reach a shell. No command was "
                             "executed by this test; verify manually in an isolated environment.",
                             "Do not pass user input to shells; use argument arrays with "
                             "allowlisted values.", "CWE-78", ex,
                             ["https://cheatsheetseries.owasp.org/cheatsheets/"
                              "OS_Command_Injection_Defense_Cheat_Sheet.html"])
                return

    async def _crlf(self, ctx: ScanContext, pt: Point) -> None:
        ex = await self._send(ctx, pt, f"apishield\r\n{HEADER_MARK}: 1")
        if ex.header(HEADER_MARK.lower()) is not None:
            self._report(ctx, pt, "injection.header-crlf", "HTTP response header injection "
                         "(CRLF)", Severity.MEDIUM, Confidence.CONFIRMED,
                         f"A CR/LF sequence in `{pt.name}` created a new response header "
                         f"`{HEADER_MARK}`.",
                         "Strip or reject CR/LF in any value written to response headers.",
                         "CWE-113", ex,
                         ["https://owasp.org/www-community/attacks/HTTP_Response_Splitting"])
