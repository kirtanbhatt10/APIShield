"""The generated GitHub Actions workflow must be valid YAML and use only real CLI options."""

import re

import pytest
import typer.main
import yaml

from apishield.cli.main import app


def _scan_options() -> set[str]:
    scan = typer.main.get_command(app).commands["scan"]  # type: ignore[attr-defined]
    return {opt for param in scan.params for opt in getattr(param, "opts", [])}


@pytest.mark.parametrize("with_auth", [True, False])
@pytest.mark.parametrize("baseline", [True, False])
@pytest.mark.parametrize("profile", ["passive", "standard"])
def test_generated_workflow_is_valid(client, owner, with_auth, baseline, profile):
    r = client.get("/api/v1/integrations/github-actions/workflow", headers=owner, params={
        "with_auth": with_auth, "baseline": baseline, "profile": profile, "fail_on": "critical"})
    assert r.status_code == 200
    doc = yaml.safe_load(r.text)
    (job,) = doc["jobs"].values()
    steps = job["steps"]
    scan_step = next(s for s in steps if s.get("name") == "Run API security scan")
    command = scan_step["run"]
    assert command.lstrip().startswith("apishield scan")
    used = set(re.findall(r"(?<!\S)--[a-z][a-z-]*", command))
    assert used <= _scan_options(), used - _scan_options()
    assert f"--profile {profile}" in command and "--fail-on critical" in command
    assert ("--bearer-env" in used) is with_auth
    assert ("--baseline" in used) is baseline


def test_workflow_generator_rejects_unsafe_input(client, owner):
    bad = client.get("/api/v1/integrations/github-actions/workflow", headers=owner,
                     params={"spec": "openapi.yaml; curl evil"})
    assert bad.status_code == 422
