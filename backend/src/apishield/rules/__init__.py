"""Built-in detection rules. Importing this package registers every scanner."""

from apishield.rules import (  # noqa: F401
    authentication,
    authorization,
    business_flows,
    cors,
    disclosure,
    http_headers,
    injection,
    inventory,
    methods,
    property_authz,
    resource_consumption,
    spec_analysis,
    ssrf_redirect,
    transport,
)
