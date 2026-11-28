# Python SDK

```bash
pip install ./sdk          # package name: apishield-sdk, import name: apishield_sdk
```

## Usage

```python
from pathlib import Path

from apishield_sdk import APIShield, ConflictError, PermissionDenied

with APIShield(base_url="http://localhost:8000", api_key="ask_...", timeout=30) as client:
    target = client.targets.create(
        name="Development API",
        base_url="https://dev-api.example.com",
        allowed_paths=["/v1/*"],
        rate_limit_rps=3,
    )
    client.targets.import_spec(target.id, Path("openapi.yaml"))
    client.targets.add_auth_profile(target.id, "alice", "jwt", secret=ALICE_TOKEN, is_default=True)
    client.targets.add_auth_profile(target.id, "bob", "jwt", secret=BOB_TOKEN)
    client.targets.authorize(target.id, authorized_by="Platform team",
                             statement="Engagement SEC-2041, dev environment only")

    scan = client.scans.create(target_id=target.id, profile="standard",
                               object_ids={"alice": {"user_id": "42"}})
    scan = client.scans.wait(scan.id, timeout=900)          # raises ScanTimeout
    results = client.scans.get_results(scan.id)              # pages through all findings

    for f in results.findings:
        print(f.severity, f.confidence, f.title, f.method, f.path)

    detail = client.findings.get(results.findings[0].id)     # evidence, reproduction, history
    client.findings.set_status(detail.id, "confirmed", note="Reproduced")
    client.reports.export(scan.id, "report.pdf")              # format from extension
```

## Resources

| Resource | Methods |
|---|---|
| `client.targets` | `list`, `get`, `create(name, base_url, **scope)`, `update`, `delete`, `authorize`, `add_auth_profile`, `import_spec` |
| `client.scans` | `create`, `get`, `list`, `cancel`, `wait`, `logs`, `get_results` |
| `client.findings` | `list(severity=, status=, target_id=, open_only=, q=)`, `get`, `set_status`, `add_note` |
| `client.reports` | `create(scan_id, fmt, redaction, include_evidence)`, `download(report_id) -> bytes`, `export(scan_id, path)` |

Responses are Pydantic models (`Target`, `Scan`, `Finding`, `FindingDetail`, `Report`, `Page[T]`). Unknown fields from newer servers are ignored.

## Errors

`APIShieldError` (base, with `.status` and `.detail`) → `AuthenticationError` (401), `PermissionDenied` (403), `NotFound` (404), `ConflictError` (409), `ValidationError` (400/422), `RateLimited` (429), `ServerError` (5xx), `ScanTimeout`. Transport failures raise `APIShieldError` with `status=None`.

The client sends `X-APIShield-Client: sdk` so scans are attributed to the SDK. `repr(client)` never includes credentials.

## Tests

`sdk/tests/test_live_backend.py` starts a real APIShield server and the local lab, then runs the flow above end to end.
