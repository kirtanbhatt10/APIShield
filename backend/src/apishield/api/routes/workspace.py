"""Integrations (GitHub Actions workflow generator, webhooks), user settings and audit log."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from apishield.api.deps import Page, Principal, admin, analyst, audit, pagination, viewer
from apishield.core.database import get_db
from apishield.core.security import CredentialCipher
from apishield.models import AuditLog, Integration, UserSettings
from apishield.schemas import (
    AuditOut,
    IntegrationIn,
    IntegrationOut,
    PageOut,
    SettingsIn,
    SettingsOut,
)

router = APIRouter(tags=["workspace"])

WORKFLOW = """name: API Security Scan

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  apishield:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: Install APIShield
        run: pip install "apishield @ git+https://github.com/kirtanbhatt10/APIShield.git#subdirectory=backend"

      - name: Run API security scan
        env:
          APISHIELD_SCAN_TOKEN: ${{{{ secrets.APISHIELD_SCAN_TOKEN }}}}
        run: |
          apishield scan \\
            --spec {spec} \\
            --base-url {base_url} \\
            --profile {profile} \\
            --i-am-authorized \\
            {auth}--fail-on {fail_on} \\
            {baseline}--format json \\
            --output apishield-results.json

      - name: Upload results
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: apishield-results
          path: apishield-results.json
"""


@router.get("/integrations/github-actions/workflow", response_class=PlainTextResponse)
def github_workflow(spec: str = Query("./openapi.yaml", max_length=200, pattern=r"^[\w./-]+$"),
                    base_url: str = Query("https://staging.example.com", max_length=300,
                                          pattern=r"^https?://[\w.:\-/]+$"),
                    profile: str = Query("standard", pattern="^(passive|standard)$"),
                    fail_on: str = Query("high", pattern="^(critical|high|medium|low|none)$"),
                    with_auth: bool = True, baseline: bool = False,
                    _: Principal = Depends(viewer)) -> str:
    """Generate a workflow using only options the CLI actually implements."""
    return WORKFLOW.format(
        spec=spec, base_url=base_url, profile=profile, fail_on=fail_on,
        auth="--bearer-env APISHIELD_SCAN_TOKEN \\\n            " if with_auth else "",
        baseline="--baseline .apishield-baseline.json \\\n            " if baseline else "")


def _int_out(i: Integration) -> IntegrationOut:
    out = IntegrationOut.model_validate(i)
    out.has_secret = bool(i.encrypted_secret)
    return out


@router.get("/integrations", response_model=list[IntegrationOut])
def list_integrations(p: Principal = Depends(viewer),
                      db: Session = Depends(get_db)) -> list[IntegrationOut]:
    return [_int_out(i) for i in db.scalars(
        select(Integration).where(Integration.workspace_id == p.workspace_id))]


@router.post("/integrations", response_model=IntegrationOut, status_code=201)
def create_integration(body: IntegrationIn, request: Request, p: Principal = Depends(analyst),
                       db: Session = Depends(get_db)) -> IntegrationOut:
    config: dict[str, Any] = {k: v for k, v in body.config.items()
                              if k in ("repository", "branch", "fail_on", "profile", "url",
                                       "events", "spec_path")}
    i = Integration(workspace_id=p.workspace_id, kind=body.kind, name=body.name, config=config,
                    encrypted_secret=CredentialCipher().encrypt(body.secret) if body.secret
                    else None)
    db.add(i)
    db.flush()
    audit(db, request, p, "integration.create", "integration", i.id, kind=body.kind)
    db.commit()
    return _int_out(i)


@router.delete("/integrations/{integration_id}", status_code=204)
def delete_integration(integration_id: str, request: Request, p: Principal = Depends(analyst),
                       db: Session = Depends(get_db)) -> None:
    i = db.get(Integration, integration_id)
    if i is None or i.workspace_id != p.workspace_id:
        raise HTTPException(404, "Integration not found")
    audit(db, request, p, "integration.delete", "integration", i.id)
    db.delete(i)
    db.commit()


def _settings_out(s: UserSettings) -> SettingsOut:
    return SettingsOut(theme="light" if s.theme == "light" else "dark", ai_consent=s.ai_consent,
                       preferences=s.preferences or {})


def _settings(db: Session, p: Principal) -> UserSettings:
    s = db.scalar(select(UserSettings).where(UserSettings.user_id == p.user.id))
    if s is None:
        s = UserSettings(user_id=p.user.id)
        db.add(s)
        db.flush()
    return s


@router.get("/settings/me", response_model=SettingsOut)
def get_settings_me(p: Principal = Depends(viewer), db: Session = Depends(get_db)) -> SettingsOut:
    s = _settings(db, p)
    db.commit()
    return _settings_out(s)


@router.patch("/settings/me", response_model=SettingsOut)
def update_settings_me(body: SettingsIn, request: Request, p: Principal = Depends(viewer),
                       db: Session = Depends(get_db)) -> SettingsOut:
    s = _settings(db, p)
    if body.theme is not None:
        s.theme = body.theme
    if body.ai_consent is not None:
        s.ai_consent = body.ai_consent
        audit(db, request, p, "settings.ai_consent", "user", p.user.id, value=body.ai_consent)
    if body.preferences is not None:
        if len(str(body.preferences)) > 10000:
            raise HTTPException(400, "Preferences too large")
        s.preferences = body.preferences
    db.commit()
    return _settings_out(s)


@router.get("/audit-logs", response_model=PageOut[AuditOut])
def audit_logs(page: Page = Depends(pagination), action: str | None = None,
               p: Principal = Depends(admin), db: Session = Depends(get_db)) -> PageOut[AuditOut]:
    stmt = select(AuditLog).where(AuditLog.workspace_id == p.workspace_id)
    if action:
        stmt = stmt.where(AuditLog.action.startswith(action))
    rows = list(db.scalars(stmt.order_by(AuditLog.created_at.desc()).offset(page.offset)
                           .limit(page.page_size + 1)))
    has_more = len(rows) > page.page_size
    rows = rows[: page.page_size]
    total = page.offset + len(rows) + (1 if has_more else 0)
    return PageOut(items=[AuditOut.model_validate(r) for r in rows], total=total,
                   page=page.page, page_size=page.page_size)
