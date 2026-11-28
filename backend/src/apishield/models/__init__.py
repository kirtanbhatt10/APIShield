"""ORM models. Importing this package registers every table on ``Base.metadata``."""

from apishield.models.finding import Finding, FindingEvidence, FindingHistory
from apishield.models.misc import AuditLog, Integration, Report
from apishield.models.scan import Scan, ScanLog, ScanProfile
from apishield.models.target import AuthenticationProfile, Endpoint, Target, TargetAuthorization
from apishield.models.user import APIKey, User, UserSettings, Workspace

__all__ = [
    "APIKey",
    "AuditLog",
    "AuthenticationProfile",
    "Endpoint",
    "Finding",
    "FindingEvidence",
    "FindingHistory",
    "Integration",
    "Report",
    "Scan",
    "ScanLog",
    "ScanProfile",
    "Target",
    "TargetAuthorization",
    "User",
    "UserSettings",
    "Workspace",
]
