# Security policy

## Reporting a vulnerability in APIShield

Please report vulnerabilities **privately** using GitHub's
[private vulnerability reporting](https://github.com/kirtanbhatt10/APIShield/security/advisories/new)
for this repository. Do not open public issues, pull requests or discussions for security problems.

Include:

- affected version or commit,
- a description of the issue and its impact,
- steps to reproduce or a proof of concept against a local deployment,
- any suggested remediation.

The maintainer aims to acknowledge reports within 5 business days and to give a status update at least every
14 days until the issue is resolved. Please allow time for a fix before public disclosure;
we will credit reporters who wish to be credited.

## Scope

In scope: the `apishield` backend, CLI, SDK and dashboard in this repository — for example
authentication/authorization bypasses, tenant isolation failures, scope-enforcement or SSRF
bypasses, secret leakage in evidence/logs/reports, injection or XSS in the dashboard/reports.

Out of scope: the intentionally vulnerable lab under `backend/tests/labs/` (it is vulnerable by
design and must only run on localhost), findings that require a malicious administrator, and
denial of service through unrealistic resource exhaustion.

## Supported versions

Only the latest release on the `main` branch receives security fixes while the project is pre-1.0.

## Responsible use

APIShield must only be used against APIs you own or are explicitly authorized to test.
