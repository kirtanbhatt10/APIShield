"""Finding persistence (deduplicated across scans) and lifecycle transitions."""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from apishield.engine.models import FindingDraft
from apishield.models import Finding, FindingEvidence, FindingHistory, Scan
from apishield.models.enums import FINDING_TRANSITIONS, FindingStatus

MAX_EVIDENCE_PER_FINDING = 20


class TransitionError(ValueError):
    pass


def persist_findings(db: Session, scan: Scan, drafts: list[FindingDraft]) -> list[Finding]:
    """Create or update findings for a completed scan.

    * New fingerprint  -> new finding (status NEW) + "detected" history.
    * Known fingerprint -> last_seen/occurrences updated, new evidence attached.
      If it was RESOLVED it becomes REOPENED (regression). FALSE_POSITIVE and ACCEPTED_RISK
      keep their analyst decision.
    Findings not seen in this scan are left untouched: a bounded scan cannot prove a fix.
    """
    now = datetime.now(UTC)
    out: list[Finding] = []
    existing = {f.fingerprint: f for f in db.scalars(
        select(Finding).where(Finding.target_id == scan.target_id,
                              Finding.fingerprint.in_([d.fingerprint for d in drafts])))}
    for d in drafts:
        f = existing.get(d.fingerprint)
        if f is None:
            f = Finding(
                workspace_id=scan.workspace_id, target_id=scan.target_id,
                endpoint_id=d.endpoint_id, first_scan_id=scan.id, last_scan_id=scan.id,
                rule_id=d.rule_id, fingerprint=d.fingerprint, title=d.title[:300],
                category=d.category.value, owasp=d.owasp, severity=d.severity.value,
                confidence=d.confidence.value, method=d.method, url=d.to_dict()["url"][:2048],
                path=d.path[:1024], parameter=d.parameter, description=d.description,
                impact=d.impact, reproduction=d.reproduction, remediation=d.remediation,
                references=d.references, cwe=d.cwe, first_seen_at=now, last_seen_at=now)
            db.add(f)
            db.flush()
            f.history.append(FindingHistory(action="detected", to_status=FindingStatus.NEW.value,
                                            scan_id=scan.id,
                                            note=f"Detected by rule {d.rule_id}"))
        else:
            f.last_scan_id = scan.id
            f.last_seen_at = now
            f.occurrences += 1
            # refresh rule-authored text (rules improve over time) and confidence
            f.title, f.description, f.remediation = d.title[:300], d.description, d.remediation
            f.impact, f.reproduction, f.references = d.impact, d.reproduction, d.references
            f.severity, f.confidence = d.severity.value, d.confidence.value
            if f.status == FindingStatus.RESOLVED.value:
                f.history.append(FindingHistory(
                    action="status", from_status=f.status, to_status=FindingStatus.REOPENED.value,
                    scan_id=scan.id, note="Seen again by a later scan (regression)"))
                f.status = FindingStatus.REOPENED.value
                f.resolved_at = None
            else:
                f.history.append(FindingHistory(action="seen", scan_id=scan.id,
                                                note="Observed again"))
        for ev in d.evidence[:5]:
            f.evidence.append(FindingEvidence(
                scan_id=scan.id, label=ev.label[:200], request_method=ev.request_method,
                request_url=(ev.request_url or "")[:2048] or None,
                request_headers=ev.request_headers, request_body=ev.request_body,
                response_status=ev.response_status, response_headers=ev.response_headers,
                response_excerpt=ev.response_excerpt, elapsed_ms=ev.elapsed_ms,
                observation=ev.observation, data=ev.data))
        if len(f.evidence) > MAX_EVIDENCE_PER_FINDING:
            for old in sorted(f.evidence, key=lambda e: e.created_at)[:-MAX_EVIDENCE_PER_FINDING]:
                f.evidence.remove(old)
        out.append(f)
    return out


def transition(finding: Finding, new: FindingStatus, actor_id: str | None, note: str) -> None:
    current = FindingStatus(finding.status)
    if new == current:
        raise TransitionError(f"Finding is already '{new.value}'")
    if new not in FINDING_TRANSITIONS[current]:
        allowed = ", ".join(sorted(s.value for s in FINDING_TRANSITIONS[current]))
        raise TransitionError(f"Cannot move from '{current.value}' to '{new.value}' "
                              f"(allowed: {allowed})")
    if new in (FindingStatus.ACCEPTED_RISK, FindingStatus.FALSE_POSITIVE) and not note.strip():
        raise TransitionError("A justification note is required for this status")
    finding.history.append(FindingHistory(action="status", from_status=current.value,
                                          to_status=new.value, actor_id=actor_id, note=note))
    finding.status = new.value
    finding.resolved_at = datetime.now(UTC) if new == FindingStatus.RESOLVED else None
