"""Scanner registry and built-in scan profiles."""

from __future__ import annotations

from dataclasses import dataclass

from apishield.engine.base import BaseScanner

PROFILE_ORDER = {"passive": 0, "standard": 1, "comprehensive": 2}

_SCANNERS: dict[str, type[BaseScanner]] = {}


def register(cls: type[BaseScanner]) -> type[BaseScanner]:
    if not cls.id or cls.id in _SCANNERS:
        raise ValueError(f"Scanner id {cls.id!r} missing or duplicated")
    _SCANNERS[cls.id] = cls
    return cls


def all_scanners() -> dict[str, type[BaseScanner]]:
    import apishield.rules  # noqa: F401  (side effect: registers built-in rules)

    return dict(_SCANNERS)


@dataclass(frozen=True)
class ProfileDef:
    slug: str
    name: str
    description: str
    level: str
    intrusive: bool = False


BUILTIN_PROFILES: dict[str, ProfileDef] = {
    "passive": ProfileDef(
        "passive", "Passive",
        "Specification analysis, TLS, security headers, CORS, inventory and other "
        "non-invasive configuration checks. Sends only ordinary GET/HEAD/OPTIONS requests.",
        "passive"),
    "standard": ProfileDef(
        "standard", "Standard",
        "Passive checks plus authentication behaviour, rate-limit observation, safe injection "
        "indicators, controlled authorization comparisons and information disclosure.",
        "standard"),
    "comprehensive": ProfileDef(
        "comprehensive", "Comprehensive",
        "Standard checks plus explicitly enabled deeper tests. Tests marked intrusive run only "
        "when the operator confirms them for this scan.",
        "comprehensive", intrusive=True),
}


def select_scanners(profile_level: str, categories: set[str] | None = None,
                    intrusive_confirmed: bool = False) -> list[type[BaseScanner]]:
    """Scanners for a profile. ``categories`` (scanner ids or category names) narrows it."""
    level = PROFILE_ORDER[profile_level]
    selected = []
    for cls in all_scanners().values():
        if PROFILE_ORDER[cls.min_profile] > level:
            continue
        if cls.intrusive and not intrusive_confirmed:
            continue
        if categories and cls.id not in categories and cls.category.value not in categories:
            continue
        selected.append(cls)
    return sorted(selected, key=lambda c: (PROFILE_ORDER[c.min_profile], c.id))
