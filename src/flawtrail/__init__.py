"""Flawtrail from Python: read engagements, hand in findings with proof, and keep the activity log.

>>> from flawtrail import Flawtrail
>>> ft = Flawtrail.sign_in("https://pentest.example.com")
>>> engagement = ft.engagements.get("PT-26-014")
>>> finding = engagement.findings.create("Any customer can read the orders of others")
>>> finding.evidence.add("shot.png")
"""

from ._address import VERSION as __version__
from ._async._client import AsyncFlawtrail
from ._async._engagements import AsyncEngagement, AsyncEngagementDetails
from ._async._findings import (
    AsyncFinding,
    AsyncKnownFinding,
    AsyncListedFinding,
    AsyncSubmittedFinding,
)
from ._async._log import AsyncLogEntry, AsyncRunning
from ._errors import (
    ApiError,
    BadRequest,
    CannotConnect,
    Conflict,
    FlawtrailError,
    FlawtrailWarning,
    KeyRefused,
    NotAllowed,
    NotFound,
    NotSignedIn,
    ServerError,
    SignInFailed,
    TooManyRequests,
    UnexpectedAnswer,
)
from ._inputs import Activity, FindingState, Proof, Scanner, Severity
from ._keys import KeyringStore, KeyStore
from ._models import (
    AddedEvidence,
    EvidenceItem,
    FindingField,
    ImportResult,
    Logged,
    Me,
    Note,
    Report,
    Request,
    SentReport,
    System,
    Target,
    TeamMember,
    Template,
    Tool,
    ToolAnswer,
    Upload,
)
from ._secrets import Cleaned, without_secrets
from ._sync._client import Flawtrail
from ._sync._engagements import Engagement, EngagementDetails
from ._sync._findings import Finding, KnownFinding, ListedFinding, SubmittedFinding
from ._sync._log import LogEntry, Running

__all__ = [
    "Activity",
    "AddedEvidence",
    "ApiError",
    "AsyncEngagement",
    "AsyncEngagementDetails",
    "AsyncFinding",
    "AsyncFlawtrail",
    "AsyncKnownFinding",
    "AsyncListedFinding",
    "AsyncLogEntry",
    "AsyncRunning",
    "AsyncSubmittedFinding",
    "BadRequest",
    "CannotConnect",
    "Cleaned",
    "Conflict",
    "Engagement",
    "EngagementDetails",
    "EvidenceItem",
    "Finding",
    "FindingField",
    "FindingState",
    "Flawtrail",
    "FlawtrailError",
    "FlawtrailWarning",
    "ImportResult",
    "KeyRefused",
    "KeyStore",
    "KeyringStore",
    "KnownFinding",
    "ListedFinding",
    "LogEntry",
    "Logged",
    "Me",
    "NotAllowed",
    "NotFound",
    "NotSignedIn",
    "Note",
    "Proof",
    "Report",
    "Request",
    "Running",
    "Scanner",
    "SentReport",
    "ServerError",
    "Severity",
    "SignInFailed",
    "SubmittedFinding",
    "System",
    "Target",
    "TeamMember",
    "Template",
    "TooManyRequests",
    "Tool",
    "ToolAnswer",
    "UnexpectedAnswer",
    "Upload",
    "__version__",
    "without_secrets",
]
