# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed
- Dependency audit workflow no longer fails on the project's own packages, which are not on PyPI.
- GitHub Actions example was invalid YAML (baseline step); it is fixed and moved to
  `examples/github-actions/` so it no longer fails on every push to this repository.

### Changed
- CodeQL workflow and the example's SARIF upload use `github/codeql-action` v4.

### Added
- Dashboard component test for editing a target's scope.
- Tests that the dashboard-generated workflow is valid YAML and uses only real CLI options.

## [0.1.0] - 2026-11-28

### Added
- Scoped asynchronous scanning engine with request budgets, pacing, concurrency limits,
  cancellation, duration limits, per-scanner isolation and cross-scan deduplication.
- Scope guard with strict URL parsing, path normalisation, address classification, DNS pinning
  (DNS-rebinding protection) and redirect re-validation; isolated lab mode.
- 17 scanners mapped to the OWASP API Security Top 10 (2023) plus injection indicators.
- OpenAPI 3.x, Swagger 2.0 and Postman v2 importers with hardened parsing.
- REST API with JWT and API-key authentication, RBAC, workspace isolation, audit log,
  authorization gate with scope snapshots and encrypted target credentials.
- Vulnerability management: lifecycle, notes, assignment, history, regression reopening and
  analyst-supplied CVSS v3.1 scoring.
- HTML, JSON and PDF reports with standard and strict redaction.
- React dashboard: overview, targets, API explorer, scans with live progress, vulnerabilities,
  reports, scan history, integrations, settings and documentation.
- `apishield` CLI (local and server modes) with JSON/SARIF output, gates, baselines and stable
  exit codes.
- `apishield-sdk` typed Python client.
- Optional AI assistant (OpenAI-compatible, Anthropic, Gemini, Ollama) with consent, redaction
  and deterministic fallback.
- Docker image, Docker Compose stack, GitHub Actions CI, CodeQL, dependency audits and release
  workflow.
