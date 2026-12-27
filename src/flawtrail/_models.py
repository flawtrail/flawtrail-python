"""What Flawtrail answers with, as objects.

The names are those of the API in Python's spelling: ``acceptsSubmissions`` is
``accepts_submissions``. Where a field has another name here, ``at`` says where it comes from.
What a newer Flawtrail sends beside it is in ``raw``.
"""

from __future__ import annotations

import functools
import re
import types
from collections.abc import Mapping
from dataclasses import MISSING, dataclass, field, fields
from datetime import datetime
from typing import Any, TypeVar, Union, cast, get_args, get_origin, get_type_hints

from ._errors import UnexpectedAnswer

M = TypeVar("M", bound="Model")


@dataclass(kw_only=True)
class Model:
    """Something Flawtrail answered."""

    raw: dict[str, Any] = field(default_factory=dict, repr=False, compare=False)
    """The answer as it came, with fields this version of the library doesn't know."""


def at(path: str, **more: Any) -> Any:
    """A field that has another name in the answer, or sits deeper: ``testPeriod.start``."""
    return field(metadata={"at": path}, **more)


def path_of(name: str, metadata: Mapping[Any, Any]) -> str:
    """Where a field is in the answer."""
    return str(metadata.get("at") or re.sub(r"_(\w)", lambda m: m.group(1).upper(), name))


_hints = functools.cache(get_type_hints)


def read(cls: type[M], data: Any, **context: Any) -> M:
    """The answer as an object. ``context`` goes to each object in it that has such a field."""
    if not isinstance(data, dict):
        raise UnexpectedAnswer(_unexpected(cls.__name__, "it isn't an object"))
    hints = _hints(cast("Any", cls))
    known = {f.name for f in fields(cls)}
    values: dict[str, Any] = {k: v for k, v in context.items() if k in known}
    for f in fields(cls):
        if f.name == "raw" or f.name.startswith("_"):
            continue
        value: Any = data
        for step in path_of(f.name, f.metadata).split("."):
            value = value.get(step, MISSING) if isinstance(value, dict) else MISSING
        if value is not MISSING:
            values[f.name] = _convert(hints[f.name], value, context)
        elif f.default is MISSING and f.default_factory is MISSING:
            raise UnexpectedAnswer(_unexpected(cls.__name__, f"{f.name} is missing"))
    return cls(raw=data, **values)


def read_all(cls: type[M], data: Any, **context: Any) -> list[M]:
    """A list of them."""
    if not isinstance(data, list):
        raise UnexpectedAnswer(_unexpected(cls.__name__, "it isn't a list"))
    return [read(cls, item, **context) for item in data]


def _unexpected(what: str, why: str) -> str:
    return (
        f"Flawtrail answered with a {what} that this library can't read: {why}. "
        "Update the older of the two: Flawtrail, or this library with pip install -U flawtrail."
    )


def _convert(hint: Any, value: Any, context: dict[str, Any]) -> Any:
    if value is None:
        return None
    if get_origin(hint) in (Union, types.UnionType):
        hint = next(a for a in get_args(hint) if a is not type(None))
    if get_origin(hint) is list and isinstance(value, list):
        return [_convert(get_args(hint)[0], v, context) for v in value]
    if hint is datetime:
        try:
            # Python 3.10 doesn't know the Z.
            return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError:
            raise UnexpectedAnswer(_unexpected("time", f"{value!r}")) from None
    if isinstance(hint, type) and issubclass(hint, Model):
        return read(hint, value, **context)
    return value


# Who you are


@dataclass(kw_only=True)
class Role(Model):
    key: str
    name: str


@dataclass(kw_only=True)
class TokenInfo(Model):
    id: str
    scope: str
    """``read`` or ``write``."""


@dataclass(kw_only=True)
class Person(Model):
    id: str
    name: str


@dataclass(kw_only=True)
class Connection(Model):
    """How somebody let this program in by signing in."""

    app: str
    person: Person
    everywhere: bool
    """It reaches all the person can write in, and not only what they chose."""
    direct: bool
    """It writes in their name."""
    ends_at: datetime | None = None
    """When it ends by itself. None when it never does."""


@dataclass(kw_only=True)
class Me(Model):
    """Who the key belongs to, and what it may do."""

    id: str
    name: str
    kind: str
    role: Role
    permissions: list[str]
    token: TokenInfo
    connection: Connection | None
    """None for a token from Settings."""


# Engagements


@dataclass(kw_only=True)
class System(Model):
    key: str
    name: str
    id: str | None = None
    kind: str | None = None
    url: str | None = None
    environment: str | None = None
    criticality: str | None = None


@dataclass(kw_only=True)
class Target(Model):
    """A line of the scope."""

    kind: str
    value: str
    notes: str
    system: str | None
    """The key of the system it belongs to."""


@dataclass(kw_only=True)
class TeamMember(Model):
    name: str
    role: str
    kind: str


@dataclass(kw_only=True)
class Template(Model):
    """A finding template. Its ``id`` goes in ``template_id``."""

    id: str
    title: str
    severity: str
    cwe: str
    category: str | None = None


@dataclass(kw_only=True)
class FindingField(Model):
    """Something the engagement wants filled in for each finding. Its ``key`` goes in ``fields``."""

    key: str
    label: str
    type: str
    required: bool
    help: str
    options: list[Any] | None = None


@dataclass(kw_only=True)
class EngagementFields(Model):
    id: str
    code: str
    title: str
    type: str
    status: str
    start_date: datetime | None
    end_date: datetime | None
    my_role: str | None
    systems: list[System]
    accepts_submissions: bool
    """Whether you can hand in work here now."""
    locked_away: bool = False
    """Everything secret about it is encrypted. Only the list says so: the rest answers 423."""


@dataclass(kw_only=True)
class EngagementDetailFields(EngagementFields):
    start_date: datetime | None = at("testPeriod.start")
    end_date: datetime | None = at("testPeriod.end")
    summary: str
    vendor: str | None
    rules: str
    """What you agree to when you test here, in words."""
    in_scope: list[Target] = at("scope.in")
    out_of_scope: list[Target] = at("scope.out")
    team: list[TeamMember]
    templates: list[Template]
    finding_fields: list[FindingField]


# Findings


@dataclass(kw_only=True)
class ListedFindingFields(Model):
    id: str
    ref: str | None
    """Its number, such as F-02. None while it waits in triage."""
    title: str
    severity: str
    state: str | None
    """Where it is in the review: triage, draft, in_review, changes_requested, ready, dismissed."""
    source: str | None
    number: int | None = None
    full_ref: str | None = None
    cvss_score: float | None = None
    status: str | None = None
    """How the owners are doing with it, after it was released."""
    system: System | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    released_at: datetime | None = None
    due_at: datetime | None = None
    overdue: bool = False
    evidence_count: int = 0
    affected_count: int = 0


@dataclass(kw_only=True)
class KnownFindingFields(Model):
    id: str
    ref: str | None
    title: str
    severity: str
    state: str
    source: str
    system: str | None
    """The key of the system."""
    fingerprint: str | None
    affected: list[str]


@dataclass(kw_only=True)
class Cvss(Model):
    vector: str
    score: float | None
    version: str | None


@dataclass(kw_only=True)
class Author(Model):
    name: str
    kind: str


@dataclass(kw_only=True)
class EvidenceItem(Model):
    """A piece of proof on a finding, by name."""

    id: str
    kind: str
    caption: str
    file_name: str | None
    internal: bool
    """Kept out of the report and away from system owners."""
    created_at: datetime


@dataclass(kw_only=True)
class FindingFields(Model):
    id: str
    engagement_id: str
    ref: str | None
    """Its number, such as F-02. None while it waits in triage."""
    title: str
    severity: str
    cvss: Cvss | None
    cwe: str
    owasp: str
    state: str
    """Where it is in the review: triage, draft, in_review, changes_requested, ready, dismissed."""
    status: str | None
    """How the owners are doing with it, after it was released."""
    system: System | None
    affected: list[str]
    references: list[str]
    tags: list[str]
    fields: dict[str, Any]
    description: str
    """Markdown, as are the next three."""
    impact: str
    steps: str
    recommendation: str
    evidence_items: list[EvidenceItem] = at("evidence")
    source: str
    fingerprint: str | None
    created_by: Author | None
    created_at: datetime
    released_at: datetime | None


@dataclass(kw_only=True)
class SubmittedFindingFields(Model):
    id: str = at("findingId")
    engagement_id: str
    merged: bool
    """It was added to a finding with the same fingerprint, and no new one was made."""
    state: str
    ref: str | None
    added_affected: int
    added_evidence: int
    message: str
    """What Flawtrail did with it, in a sentence."""


@dataclass(kw_only=True)
class AddedEvidence(Model):
    finding_id: str
    added_evidence: int
    added_affected: int


@dataclass(kw_only=True)
class Upload(Model):
    """A picture or PDF that Flawtrail keeps until it is used as proof."""

    file_id: str
    kind: str
    """``image`` or ``file``."""
    width: int | None = None
    height: int | None = None


@dataclass(kw_only=True)
class ImportResult(Model):
    batch_id: str
    tool: str
    created: int
    updated: int
    unchanged: int
    skipped: int
    warnings: list[str]


# The journal


@dataclass(kw_only=True)
class Note(Model):
    id: str = at("noteId")
    created_at: datetime


@dataclass(kw_only=True)
class LoggedFinding(Model):
    id: str
    ref: str | None
    title: str


@dataclass(kw_only=True)
class LogEntryFields(Model):
    id: str
    started_at: datetime
    ended_at: datetime | None
    tool: str
    command: str
    source: str
    target: str
    account: str
    description: str
    output: str
    outcome: str
    tags: list[str]
    who: str
    kind: str | None
    """``human`` or ``agent``."""
    app: str | None
    """What a person logged it with."""
    finding: LoggedFinding | None
    own: bool
    """Whether you can finish it."""


@dataclass(kw_only=True)
class Logged(Model):
    added: int
    known: int
    """How many were there already, by their key."""
    ids: list[str]
    """In the order you gave the entries."""
    warnings: list[str] = field(default_factory=list)
    """Which entries still look like they hold a password or a token."""


# The inbox


@dataclass(kw_only=True)
class SentReport(Model):
    id: str = at("reportId")
    merged: bool
    state: str
    added_affected: int
    added_evidence: int
    message: str


@dataclass(kw_only=True)
class ReportedFinding(Model):
    id: str
    ref: str | None
    engagement_id: str


@dataclass(kw_only=True)
class Report(Model):
    """What you reported to the inbox, and what came of it."""

    id: str
    title: str
    severity: str
    state: str
    """``waiting``, ``accepted`` or ``dismissed``."""
    fingerprint: str | None
    reason: str
    """Why it was dismissed."""
    created_at: datetime
    decided_at: datetime | None
    finding: ReportedFinding | None
    """What it became, when you are on that engagement."""


# Tools of plugins


@dataclass(kw_only=True)
class Tool(Model):
    name: str
    title: str
    description: str
    level: str
    """``read``, ``write``, or ``ask``: then a person decides before anything happens."""
    input_schema: dict[str, Any]


@dataclass(kw_only=True)
class ToolAnswer(Model):
    """What a tool answered, or that it waits for a person."""

    answer: Any = None
    """Can hold text that others wrote. None while it waits."""
    request_id: str | None = None
    """Set when nothing was done yet: a person reads it first. See ``ft.requests``."""
    state: str = "done"
    """``done`` or ``waiting``."""
    replaced: bool = False
    """It took the place of what you asked before."""
    notes: list[str] = field(default_factory=list)
    message: str = ""


@dataclass(kw_only=True)
class Request(Model):
    """Something you asked people for, and what came of it."""

    id: str = at("requestId")
    tool: str
    state: str
    """``waiting``, ``done`` or ``refused``."""
    answer: str
    decided_by: str | None
    decided_at: datetime | None
    asked_at: datetime
    input: dict[str, Any]
    """For one that is done: what the person sent, which they may have changed."""
