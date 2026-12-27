"""What you give the library: proof, entries for the activity log, files and texts."""

from __future__ import annotations

import codecs
import os
import re
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Protocol, TypeAlias

from ._errors import FlawtrailError
from ._secrets import without_secrets

FileLike: TypeAlias = str | os.PathLike[str] | bytes
"""A path, or the content itself as bytes."""
Text: TypeAlias = str | Mapping[str, Any]
"""Plain text, where a blank line starts a paragraph and "- " a list. Or a ProseMirror document."""
Severity: TypeAlias = Literal["critical", "high", "medium", "low", "info"] | str
FindingState: TypeAlias = (
    Literal["triage", "draft", "in_review", "changes_requested", "ready", "dismissed"] | str
)
Scanner: TypeAlias = Literal["burp", "nessus", "nuclei", "zap", "sarif"] | str

MEGABYTE = 1024 * 1024
UPLOAD_MAX = 25 * MEGABYTE
IMPORT_MAX = 25 * MEGABYTE
PROOF_TEXT_MAX = 64 * 1024


class HasId(Protocol):
    @property
    def id(self) -> str: ...


def id_of(thing: str | HasId | None) -> str | None:
    return thing if thing is None or isinstance(thing, str) else thing.id


def texts(value: str | Iterable[str]) -> list[str]:
    """A list, also when somebody gives one text: its letters are never what they meant."""
    return [value] if isinstance(value, str) else list(value)


def filled(body: Mapping[str, Any]) -> dict[str, Any]:
    """Without what wasn't given, so that Flawtrail decides about it."""
    return {k: v for k, v in body.items() if v is not None and v not in ([], {})}


# Files


def read_file(file: FileLike, limit: int) -> bytes:
    if isinstance(file, bytes):
        size, name = len(file), "This file"
    else:
        size, name = os.path.getsize(file), f"{os.fspath(file)}"
    if size > limit:
        raise FlawtrailError(
            f"{name} is larger than {limit // MEGABYTE} MB, and Flawtrail takes no more. "
            "Make it smaller, or split it."
        )
    return file if isinstance(file, bytes) else Path(file).read_bytes()


def as_text(data: bytes, name: str) -> str:
    """UTF-8, or what PowerShell writes when you send a tool's output to a file."""
    wide = data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
    try:
        text = data.decode("utf-16" if wide else "utf-8-sig")
    except UnicodeDecodeError:
        text = "\0"
    if "\0" in text:
        raise FlawtrailError(
            f"{name} isn't text in UTF-8. Save it as UTF-8. "
            "Pictures have to be PNG, JPEG, GIF or WebP, and documents PDF."
        )
    return text


def _kind_of(data: bytes) -> Literal["image", "file", "text"]:
    if data.startswith((b"\x89PNG\r\n\x1a\n", b"\xff\xd8\xff", b"GIF87a", b"GIF89a")) or (
        data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    ):
        return "image"
    return "file" if data.startswith(b"%PDF-") else "text"


# Proof


@dataclass(frozen=True, kw_only=True)
class Proof:
    """A piece of proof for a finding. Make one with ``Proof.file``, ``.http``, ``.text`` or
    ``.note``.

    ``internal`` keeps it out of the report and away from system owners. Leave out real
    passwords, tokens and personal data: nothing is taken out of proof for you.
    """

    kind: Literal["http", "text", "note", "image", "file"]
    caption: str = ""
    request: str = ""
    response: str = ""
    body: str = ""
    file_id: str | None = None
    file_name: str | None = None
    internal: bool = False
    source: FileLike | None = field(default=None, repr=False)

    @classmethod
    def file(
        cls,
        file: FileLike,
        *,
        caption: str = "",
        name: str | None = None,
        internal: bool = False,
    ) -> Proof:
        """A screenshot, a PDF, or a text file such as the output of a tool.

        What it is follows from its content, and it is read when it is sent. ``name`` is what it
        is called when somebody downloads it.
        """
        if name is None and not isinstance(file, bytes):
            name = Path(file).name
        return cls(kind="file", source=file, caption=caption, file_name=name, internal=internal)

    @classmethod
    def http(
        cls, request: str = "", response: str = "", *, caption: str = "", internal: bool = False
    ) -> Proof:
        """A raw HTTP request and what it answered. One of them is enough."""
        return cls(
            kind="http", request=request, response=response, caption=caption, internal=internal
        )

    @classmethod
    def text(cls, body: str, *, caption: str = "", internal: bool = False) -> Proof:
        """What a tool said. It is shown as code."""
        return cls(kind="text", body=body, caption=caption, internal=internal)

    @classmethod
    def note(cls, body: str, *, caption: str = "", internal: bool = False) -> Proof:
        """Something you want to say, as plain text."""
        return cls(kind="note", body=body, caption=caption, internal=internal)

    def to_api(self) -> dict[str, Any]:
        return filled(
            {
                "kind": self.kind,
                "caption": self.caption,
                "request": self.request or None,
                "response": self.response or None,
                "body": self.body or None,
                "fileId": self.file_id,
                "fileName": self.file_name,
                "internal": self.internal,
            }
        )


ProofLike: TypeAlias = Proof | str | os.PathLike[str]
"""Proof, or the path of a file with it."""


def proofs(
    given: ProofLike | Iterable[ProofLike], *, caption: str = "", internal: bool = False
) -> list[Proof]:
    """All of it as proof. The caption is for what was given as a path."""
    several = [given] if isinstance(given, Proof | str | os.PathLike) else given
    return [
        p if isinstance(p, Proof) else Proof.file(p, caption=caption, internal=internal)
        for p in several
    ]


def opened(proof: Proof) -> tuple[Proof, bytes | None]:
    """Reads the file of a piece of proof. Bytes: they have to be sent before the proof is."""
    if proof.source is None:
        return proof, None
    data = read_file(proof.source, UPLOAD_MAX)
    name = proof.file_name or "This file"
    kind = _kind_of(data)
    if kind != "text":
        return replace(proof, kind=kind, source=None), data
    text = as_text(data, name)
    if not text.strip():
        raise FlawtrailError(f"{name} is empty.")
    if length(text) > PROOF_TEXT_MAX:
        raise FlawtrailError(
            f"{name} is too long: a piece of proof holds {PROOF_TEXT_MAX:,} characters. "
            "Send the part that matters with Proof.text."
        )
    caption = proof.caption or proof.file_name or ""
    return Proof(kind="text", body=text, caption=caption, internal=proof.internal), None


# The activity log

LOG_MAX = {
    "tool": 100,
    "command": 4000,
    "source": 200,
    "target": 500,
    "account": 200,
    "description": 2000,
    "output": 10_000,
    "outcome": 200,
}
LOG_CALL_MAX = 200
_LONG = {"command", "description", "output"}
# Where a password or a token can be. The names of a tool and an address hold none.
_CLEANED = {"command", "target", "account", "description", "output", "outcome"}
# Colours that a terminal shows, and what no text has.
_NOT_TEXT = re.compile(
    r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]"
)


def length(text: str) -> int:
    """How long Flawtrail finds it: an emoji counts as two."""
    return len(text.encode("utf-16-le", "surrogatepass")) // 2


def log_text(field_name: str, text: str) -> str:
    """A text as an entry keeps it: without colours and secrets, and no longer than it can be."""
    text = _NOT_TEXT.sub("", re.sub(r"\r\n?", "\n", text))
    if field_name not in _LONG:
        text = re.sub(r"\s+", " ", text)
    text = text.strip()
    if field_name in _CLEANED:
        text = without_secrets(text).text
    most = LOG_MAX[field_name]
    if length(text) <= most:
        return text
    units = text.encode("utf-16-le", "surrogatepass")[: (most - 1) * 2]
    return units.decode("utf-16-le", "ignore").rstrip() + "…"


def moment(at: datetime) -> str:
    """A time as Flawtrail reads it."""
    if at.tzinfo is None:
        raise ValueError(
            "Give a time with its time zone, such as datetime.now(timezone.utc). "
            "An hour's difference is the usual reason for a wrong answer to: was that you?"
        )
    return at.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(kw_only=True)
class Activity:
    """Something that was done, for the activity log.

    Passwords and tokens are taken out of the texts before they are sent, and what is longer than
    an entry holds is cut.
    """

    tool: str = field(kw_only=False)
    """The program, or what you did: nmap, Burp Repeater, a phone call."""
    started_at: datetime = field(default_factory=now)
    """With its time zone."""
    ended_at: datetime | None = None
    """None: it took no time, or it still runs."""
    command: str = ""
    source: str = ""
    """The address it came from, as the target sees it."""
    target: str = ""
    account: str = ""
    """The account it was done with, by name only."""
    description: str = ""
    output: str = ""
    """The lines that matter. A whole request belongs on the finding, as proof."""
    outcome: str = ""
    tags: Sequence[str] = ()
    finding: str | HasId | None = None
    """The finding it led to."""
    key: str = field(default_factory=lambda: str(uuid.uuid4()))
    """Your own name for it. Sending an entry again with the same key adds nothing."""

    def to_api(self) -> dict[str, Any]:
        words = {k: log_text(k, getattr(self, k)) for k in LOG_MAX}
        return filled(
            {
                "key": self.key,
                "startedAt": moment(self.started_at),
                "endedAt": self.ended_at and moment(self.ended_at),
                **{k: v or None for k, v in words.items()},
                "tool": words["tool"],
                "tags": texts(self.tags),
                "findingId": id_of(self.finding),
            }
        )
