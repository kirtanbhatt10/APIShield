"""Build and run a scan from plain values. Used by the API worker, the CLI and tests."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import httpx

from apishield.core.config import get_settings
from apishield.engine.base import LogFn, ScanContext, ScanOptions
from apishield.engine.http import ClientLimits, ScopedClient
from apishield.engine.models import AuthContext, EndpointSpec
from apishield.engine.registry import PROFILE_ORDER, select_scanners
from apishield.engine.runner import EngineResult, ProgressFn, run_scan
from apishield.security.scope import Resolver, ScopeGuard, ScopePolicy, system_resolve


@dataclass
class ScanPlan:
    base_url: str
    endpoints: list[EndpointSpec]
    allowed_hosts: list[str] = field(default_factory=list)
    allowed_ports: list[int] = field(default_factory=list)
    allowed_paths: list[str] = field(default_factory=lambda: ["/*"])
    denied_paths: list[str] = field(default_factory=list)
    allowed_methods: list[str] = field(
        default_factory=lambda: ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"])
    lab_mode: bool = False
    limits: ClientLimits = field(default_factory=ClientLimits)
    max_duration: float = 900
    auth_contexts: list[AuthContext] = field(default_factory=list)
    default_headers: dict[str, str] = field(default_factory=dict)
    options: ScanOptions = field(default_factory=ScanOptions)
    spec: dict[str, Any] | None = None
    spec_servers: list[str] = field(default_factory=list)

    def policy(self) -> ScopePolicy:
        hosts = self.allowed_hosts or [urlsplit(self.base_url).hostname or ""]
        ports = list(self.allowed_ports)
        parsed = urlsplit(self.base_url)
        if parsed.port and not ports:
            ports = [parsed.port]
        # Lab mode needs BOTH the per-target flag and the instance-wide opt-in.
        allow_private = self.lab_mode and get_settings().allow_private_targets
        return ScopePolicy(allowed_hosts=hosts, allowed_ports=ports,
                           allowed_paths=self.allowed_paths or ["/*"],
                           denied_paths=self.denied_paths,
                           allowed_methods=frozenset(self.allowed_methods),
                           allow_private=allow_private)


async def execute(plan: ScanPlan, *, log: LogFn | None = None, progress: ProgressFn | None = None,
                  should_stop: Callable[[], bool] | None = None,
                  transport: httpx.AsyncBaseTransport | None = None,
                  resolver: Resolver = system_resolve) -> EngineResult:
    if plan.options.profile not in PROFILE_ORDER:
        raise ValueError(f"Unknown profile {plan.options.profile!r}")
    guard = ScopeGuard(plan.policy(), resolver=resolver)
    log = log or (lambda level, msg: None)
    scanners = select_scanners(plan.options.profile, plan.options.categories or None,
                               plan.options.intrusive_confirmed)
    log("info", f"Profile '{plan.options.profile}': {len(scanners)} scanners, "
                f"{len(plan.endpoints)} endpoints, budget {plan.limits.max_requests} requests")
    async with ScopedClient(guard, plan.limits, plan.default_headers, should_stop,
                            transport=transport) as client:
        endpoints = plan.endpoints[: plan.options.max_endpoints]
        ctx = ScanContext(base_url=plan.base_url, client=client, endpoints=endpoints,
                          auth_contexts=plan.auth_contexts, options=plan.options,
                          spec=plan.spec, spec_servers=plan.spec_servers, log=log)
        return await run_scan(ctx, scanners, max_duration=plan.max_duration, progress=progress)
