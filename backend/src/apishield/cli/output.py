"""CLI result formatting: JSON, SARIF and gate evaluation."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

from apishield import __version__
from apishield.models.enums import SEVERITY_RANK, Severity

SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note",
               "info": "note"}


@dataclass
class GateResult:
    failed: bool
    reasons: list[str] = field(default_factory=list)
    counted: int = 0
    ignored: int = 0


def evaluate_gate(findings: list[dict[str, Any]], *, fail_on: str, max_risk: int | None,
                  score: int | None, baseline: set[str], ignore_rules: set[str]) -> GateResult:
    threshold = None if fail_on == "none" else SEVERITY_RANK[Severity(fail_on)]
    gate = GateResult(False)
    for f in findings:
        if f["fingerprint"] in baseline or f["rule_id"] in ignore_rules:
            gate.ignored += 1
            continue
        gate.counted += 1
        if threshold is not None and SEVERITY_RANK[Severity(f["severity"])] >= threshold:
            gate.failed = True
            gate.reasons.append(f"{f['severity'].upper()}: {f['title']} "
                                f"({f.get('method') or ''} {f.get('path')})".strip())
    if max_risk is not None and score is not None and (100 - score) > max_risk:
        gate.failed = True
        gate.reasons.append(f"Risk {100 - score} exceeds maximum {max_risk} "
                            f"(security score {score})")
    return gate


def load_baseline(path: str | None) -> set[str]:
    if not path:
        return set()
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, dict) and "findings" in data:
        return {f["fingerprint"] for f in data["findings"] if "fingerprint" in f}
    if isinstance(data, dict) and "fingerprints" in data:
        return set(data["fingerprints"])
    if isinstance(data, list):
        return {str(x) for x in data}
    raise ValueError("Baseline must be an APIShield JSON result or {'fingerprints': [...]}")


def to_sarif(result: dict[str, Any]) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for f in result["findings"]:
        rules.setdefault(f["rule_id"], {
            "id": f["rule_id"], "name": f["rule_id"].replace(".", "_"),
            "shortDescription": {"text": f["title"]},
            "fullDescription": {"text": f["description"][:1000]},
            "help": {"text": f["remediation"][:2000]},
            "helpUri": (f.get("references") or [None])[0],
            "properties": {"tags": ["security", f["category"]] + ([f["owasp"]] if f.get("owasp")
                                                                 else []),
                           "security-severity": {"critical": "9.5", "high": "8.0",
                                                 "medium": "5.5", "low": "3.0",
                                                 "info": "0.0"}[f["severity"]]},
        })
        results.append({
            "ruleId": f["rule_id"], "level": SARIF_LEVEL[f["severity"]],
            "message": {"text": f"{f['title']} — {f.get('method') or ''} {f['path']} "
                                f"(confidence: {f['confidence']})"},
            "locations": [{"physicalLocation": {"artifactLocation": {
                "uri": result.get("spec") or "openapi.yaml"}},
                "logicalLocations": [{"name": f"{f.get('method') or ''} {f['path']}".strip(),
                                      "kind": "resource"}]}],
            "partialFingerprints": {"apishield/v1": f["fingerprint"]},
        })
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
            "runs": [{"tool": {"driver": {"name": "APIShield", "version": __version__,
                                          "informationUri":
                                              "https://github.com/kirtanbhatt10/APIShield",
                                          "rules": list(rules.values())}},
                      "results": results}]}
