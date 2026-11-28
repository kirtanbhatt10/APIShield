"""Runs a set of scanners against one target with isolation, limits and deduplication."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from apishield.engine.base import BaseScanner, ScanContext
from apishield.engine.http import BudgetExceeded, ScanCancelled
from apishield.engine.models import FindingDraft, security_score

ProgressFn = Callable[[float, str], None]


@dataclass
class EngineResult:
    findings: list[FindingDraft]
    status: str  # completed | cancelled | failed
    requests_made: int
    requests_blocked: int
    endpoints_tested: int
    duration_seconds: float
    scanners_run: list[str] = field(default_factory=list)
    scanner_errors: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    error: str | None = None

    @property
    def security_score(self) -> int:
        return security_score([(f.severity, f.confidence) for f in self.findings])


def deduplicate(findings: list[FindingDraft]) -> list[FindingDraft]:
    """Merge drafts with the same fingerprint, keeping the strongest confidence/severity."""
    merged: dict[str, FindingDraft] = {}
    for f in findings:
        fp = f.fingerprint
        if fp not in merged:
            merged[fp] = f
            continue
        cur = merged[fp]
        if (f.confidence.rank, f.severity.rank) > (cur.confidence.rank, cur.severity.rank):
            f.evidence = (f.evidence + cur.evidence)[:5]
            merged[fp] = f
        else:
            cur.evidence = (cur.evidence + f.evidence)[:5]
    return sorted(merged.values(), key=lambda x: (-x.severity.rank, -x.confidence.rank, x.title))


async def run_scan(
    ctx: ScanContext,
    scanners: list[type[BaseScanner]],
    *,
    max_duration: float = 900,
    progress: ProgressFn | None = None,
) -> EngineResult:
    start = time.monotonic()
    result = EngineResult([], "completed", 0, 0, len(ctx.endpoints), 0)
    total = max(1, len(scanners))

    async def _all() -> None:
        for i, cls in enumerate(scanners):
            ctx.client.check_cancel()
            scanner = cls()
            if progress:
                progress(i / total, f"Running {scanner.name}")
            ctx.log("info", f"Starting scanner {scanner.id}")
            try:
                await scanner.scan(ctx)
                result.scanners_run.append(scanner.id)
            except (ScanCancelled, BudgetExceeded):
                raise
            except Exception as exc:  # one broken scanner must not kill the scan
                result.scanner_errors[scanner.id] = f"{type(exc).__name__}: {exc}"[:500]
                ctx.log("error", f"Scanner {scanner.id} failed: {type(exc).__name__}: {exc}")

    try:
        await asyncio.wait_for(_all(), timeout=max_duration)
    except ScanCancelled:
        result.status = "cancelled"
        ctx.log("warning", "Scan cancelled by operator")
    except BudgetExceeded:
        result.notes.append("Request budget exhausted; remaining checks were skipped.")
        ctx.log("warning", "Maximum request budget reached — stopping safely")
    except TimeoutError:
        result.notes.append(f"Scan duration limit ({int(max_duration)}s) reached.")
        ctx.log("warning", "Scan duration limit reached — stopping safely")

    result.findings = deduplicate(ctx.findings)
    result.requests_made = ctx.client.requests_made
    result.requests_blocked = ctx.client.requests_blocked
    result.duration_seconds = round(time.monotonic() - start, 2)
    if progress:
        progress(1.0, "Finished" if result.status == "completed" else result.status.title())
    return result
