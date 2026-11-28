import json

import pytest
from typer.testing import CliRunner

from apishield import __version__
from apishield.cli.main import EXIT_CONFIG, EXIT_FAILURE, EXIT_OK, EXIT_POLICY, app
from tests.labs.vulnerable_api import ALICE, LAB_OPENAPI

runner = CliRunner()


@pytest.fixture()
def spec_file(tmp_path):
    p = tmp_path / "openapi.json"
    p.write_text(json.dumps(LAB_OPENAPI))
    return p


def lab_args(lab, spec_file, *extra):
    return ["scan", "--spec", str(spec_file), "--base-url", lab.url, "--lab-mode",
            "--i-am-authorized", "--rate-limit", "100", "--max-requests", "600", "-q",
            *extra]


def test_help_and_version():
    r = runner.invoke(app, ["--help"])
    assert r.exit_code == 0 and "scan" in r.stdout and "target" in r.stdout
    r = runner.invoke(app, ["version"])
    assert r.exit_code == 0 and __version__ in r.stdout


def test_rules_json():
    r = runner.invoke(app, ["rules", "--json"])
    assert r.exit_code == 0
    data = json.loads(r.stdout)
    assert any(x["id"] == "bola" and x["owasp"] == "API1:2023" for x in data)


def test_import_openapi_offline(spec_file):
    r = runner.invoke(app, ["import", "openapi", str(spec_file), "--json"])
    assert r.exit_code == 0, r.output
    data = json.loads(r.stdout)
    assert data["format"] == "openapi" and len(data["endpoints"]) == 10


def test_import_invalid_file(tmp_path):
    bad = tmp_path / "bad.yaml"
    bad.write_text("hello: world")
    r = runner.invoke(app, ["import", "openapi", str(bad)])
    assert r.exit_code == EXIT_CONFIG


def test_scan_requires_authorization_confirmation(vulnerable_lab, spec_file):
    r = runner.invoke(app, ["scan", "--spec", str(spec_file), "--base-url", vulnerable_lab.url,
                            "--lab-mode"])
    assert r.exit_code == EXIT_CONFIG
    assert "authorized" in r.output


def test_scan_invalid_options(spec_file):
    for args in (["--format", "xml"], ["--fail-on", "sometimes"],
                 ["--profile", "standard", "--confirm-intrusive"]):
        r = runner.invoke(app, ["scan", "--spec", str(spec_file), "--i-am-authorized", *args])
        assert r.exit_code == EXIT_CONFIG, (args, r.output)
    r = runner.invoke(app, ["scan", "--i-am-authorized"])
    assert r.exit_code == EXIT_CONFIG


def test_scan_missing_secret_env(vulnerable_lab, spec_file):
    r = runner.invoke(app, lab_args(vulnerable_lab, spec_file, "--bearer-env", "NOPE_NOT_SET"))
    assert r.exit_code == EXIT_CONFIG


def test_lab_scan_json_policy_violation_and_redaction(vulnerable_lab, spec_file, tmp_path,
                                                      monkeypatch):
    monkeypatch.setenv("LAB_ALICE", ALICE)
    out = tmp_path / "results.json"
    r = runner.invoke(app, lab_args(vulnerable_lab, spec_file, "--bearer-env", "LAB_ALICE",
                                    "--format", "json", "--output", str(out),
                                    "--fail-on", "high"))
    assert r.exit_code == EXIT_POLICY, r.output
    data = json.loads(out.read_text())
    assert data["status"] == "completed" and data["gate"]["failed"] is True
    assert {"injection.sql-error", "auth.jwt-none-accepted"} <= {f["rule_id"] for f in
                                                                 data["findings"]}
    assert ALICE not in out.read_text() and ALICE not in r.output

    # baseline: the same findings are now known -> gate passes
    r2 = runner.invoke(app, lab_args(vulnerable_lab, spec_file, "--bearer-env", "LAB_ALICE",
                                     "--format", "json", "--baseline", str(out),
                                     "--fail-on", "high"))
    assert r2.exit_code == EXIT_OK, r2.output
    assert json.loads(r2.stdout)["gate"]["ignored"] > 0


def test_lab_scan_fail_on_none_and_sarif(vulnerable_lab, spec_file):
    r = runner.invoke(app, lab_args(vulnerable_lab, spec_file, "--profile", "passive",
                                    "--format", "sarif", "--fail-on", "none"))
    assert r.exit_code == EXIT_OK, r.output
    sarif = json.loads(r.stdout)
    assert sarif["version"] == "2.1.0" and sarif["runs"][0]["results"]


def test_max_risk_gate(vulnerable_lab, spec_file):
    r = runner.invoke(app, lab_args(vulnerable_lab, spec_file, "--profile", "passive",
                                    "--fail-on", "none", "--max-risk", "0", "--format", "json"))
    assert r.exit_code == EXIT_POLICY


def test_lab_mode_needs_instance_flag(vulnerable_lab, spec_file, monkeypatch):
    monkeypatch.setenv("APISHIELD_ALLOW_PRIVATE_TARGETS", "false")
    r = runner.invoke(app, lab_args(vulnerable_lab, spec_file))
    assert r.exit_code == EXIT_CONFIG


def test_private_target_blocked_without_lab_mode(vulnerable_lab, spec_file):
    r = runner.invoke(app, ["scan", "--spec", str(spec_file), "--base-url", vulnerable_lab.url,
                            "--i-am-authorized", "-q", "--format", "json", "--fail-on", "none"])
    assert r.exit_code == EXIT_OK
    data = json.loads(r.stdout)
    assert data["requests_made"] == 0 and data["requests_blocked"] > 0


def test_server_mode_without_key(monkeypatch):
    monkeypatch.delenv("APISHIELD_API_KEY", raising=False)
    r = runner.invoke(app, ["target", "list"])
    assert r.exit_code == EXIT_CONFIG


def test_server_unreachable(monkeypatch):
    monkeypatch.setenv("APISHIELD_API_KEY", "ask_dummy")
    monkeypatch.setenv("APISHIELD_URL", "http://127.0.0.1:1")
    r = runner.invoke(app, ["target", "list"])
    assert r.exit_code == EXIT_FAILURE


def test_config_file(tmp_path):
    cfg = tmp_path / "apishield.toml"
    cfg.write_text("[scan\nbroken")
    r = runner.invoke(app, ["--config", str(cfg), "version"])
    assert r.exit_code == EXIT_CONFIG
