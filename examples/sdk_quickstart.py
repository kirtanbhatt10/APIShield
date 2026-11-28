"""Run a scan through the SDK.

Usage:
    export APISHIELD_API_KEY=ask_...            # create one under Integrations
    export TARGET_BASE_URL=https://dev-api.example.com
    python examples/sdk_quickstart.py path/to/openapi.yaml

Only point this at an API you own or are explicitly authorized to test.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from apishield_sdk import APIShield


def main() -> int:
    spec = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    with APIShield(base_url=os.environ.get("APISHIELD_URL", "http://localhost:8000"),
                   api_key=os.environ["APISHIELD_API_KEY"]) as client:
        target = client.targets.create(name="SDK example target",
                                       base_url=os.environ["TARGET_BASE_URL"])
        if spec:
            print(client.targets.import_spec(target.id, spec))
        client.targets.authorize(target.id, authorized_by=os.environ.get("USER", "operator"),
                                 statement="Authorized via examples/sdk_quickstart.py")
        scan = client.scans.wait(client.scans.create(target_id=target.id, profile="passive").id)
        print(f"Scan {scan.id}: {scan.status}, score {scan.security_score}")
        for finding in client.scans.get_results(scan.id).findings:
            print(f"[{finding.severity:>8}] {finding.title} — {finding.method or ''} {finding.path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
