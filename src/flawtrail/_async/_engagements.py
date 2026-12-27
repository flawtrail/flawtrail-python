from __future__ import annotations

import os
import re
import shlex
import subprocess
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from .._errors import FlawtrailError
from .._inputs import (
    IMPORT_MAX,
    FileLike,
    HasId,
    Scanner,
    as_text,
    filled,
    id_of,
    log_text,
    read_file,
)
from .._models import (
    EngagementDetailFields,
    EngagementFields,
    ImportResult,
    Note,
    at,
    read,
    read_all,
)
from .._run_async import in_thread, run_program
from .._wire import part
from ._api import AsyncApi
from ._findings import AsyncFindings, AsyncKnownFinding
from ._log import AsyncActivityLog


class AsyncNotes:
    """The notes in the journal of an engagement."""

    def __init__(self, api: AsyncApi, engagement_id: str) -> None:
        self._api = api
        self._path = f"/engagements/{part(engagement_id)}/notes"

    async def add(self, body: str, *, finding: str | HasId | None = None) -> Note:
        """What was tested, ruled out or out of reach, for the next person."""
        note = filled({"body": body, "findingId": id_of(finding)})
        return read(Note, await self._api.post(self._path, note))


@dataclass(kw_only=True)
class AsyncEngagement(EngagementFields):
    """An engagement: one test."""

    _api: AsyncApi = field(repr=False, compare=False)

    @property
    def findings(self) -> AsyncFindings:
        return AsyncFindings(self._api, self.id)

    @property
    def notes(self) -> AsyncNotes:
        return AsyncNotes(self._api, self.id)

    @property
    def log(self) -> AsyncActivityLog:
        """The activity log: who ran what, against what, and when."""
        return AsyncActivityLog(self._api, self.id)

    async def read(self) -> AsyncEngagementDetails:
        """All of it as it is now: scope, systems, team, templates and known findings."""
        answer = await self._api.get(f"/engagements/{part(self.id)}")
        return read(AsyncEngagementDetails, answer, _api=self._api)

    async def import_scan(
        self,
        file: FileLike,
        *,
        name: str | None = None,
        tool: Scanner | None = None,
        include_informational: bool = False,
    ) -> ImportResult:
        """Hands in the export of a scanner: Burp Suite, Nessus, Nuclei, OWASP ZAP or SARIF.

        Each issue waits in triage, and what was there already is merged. ``file`` is a path, or
        the content as bytes. ``tool`` says which scanner, when Flawtrail can't tell.
        """
        called = name or ("scan" if isinstance(file, bytes) else Path(file).name)
        content = as_text(await in_thread(read_file, file, IMPORT_MAX), called)
        body = {
            "fileName": called,
            "content": content,
            "tool": tool,
            "includeInformational": include_informational,
        }
        answer = await self._api.post(f"/engagements/{part(self.id)}/imports", filled(body))
        return read(ImportResult, answer)

    async def run(
        self,
        command: Sequence[str | os.PathLike[str]],
        *,
        tool: str | None = None,
        target: str = "",
        source: str = "",
        account: str = "",
        description: str = "",
        tags: str | Iterable[str] = (),
        finding: str | HasId | None = None,
        capture: bool = False,
        log_output: bool = False,
        check: bool = False,
        input: str | None = None,
        timeout: float | None = None,
        cwd: str | os.PathLike[str] | None = None,
        env: Mapping[str, str] | None = None,
    ) -> subprocess.CompletedProcess[str]:
        """Runs a program and writes it in the activity log: the command, when it started and
        ended, and its exit code. Passwords and tokens in the command are taken out of the log.

        What it says goes to your terminal. ``capture`` gives it to you instead, as ``stdout`` and
        ``stderr``, and ``log_output`` does that and writes it in the log too. ``check`` raises an
        error when the exit code isn't 0. After ``timeout`` seconds it is stopped.
        """
        if isinstance(command, str):
            raise TypeError('Give the command as a list, such as ["nmap", "-sV", "10.20.3.14"].')
        words = [os.fspath(word) for word in command]
        written = log_text("command", shlex.join(words))
        entry = self.log(
            tool or Path(words[0]).stem,
            command=written,
            target=target,
            source=source,
            account=account,
            description=description,
            tags=tags,
            finding=finding,
        )
        try:
            async with entry:
                done = await run_program(
                    words,
                    capture=capture or log_output,
                    input=input,
                    timeout=timeout,
                    cwd=cwd,
                    env=env,
                )
                entry.outcome = f"Exit code {done.returncode}"
                if log_output:
                    entry.output = "\n".join(filter(None, [done.stdout, done.stderr]))
        except subprocess.TimeoutExpired as e:
            seconds = timeout or e.timeout
        else:
            if check and done.returncode:
                raise subprocess.CalledProcessError(
                    done.returncode, written, done.stdout, done.stderr
                )
            return done
        # The error that Python makes has the whole command in it, with any password.
        raise subprocess.TimeoutExpired(written, seconds)


@dataclass(kw_only=True)
class AsyncEngagementDetails(EngagementDetailFields, AsyncEngagement):
    """An engagement with its scope, systems, team, templates and known findings.

    Read the scope before you test: only what is in it, and only in the test period.
    """

    known_findings: list[AsyncKnownFinding] = at("findings")
    """What is recorded already, so that you don't report it again."""


class AsyncEngagements:
    """The engagements you can reach."""

    def __init__(self, api: AsyncApi) -> None:
        self._api = api

    async def list(self, *, include_closed: bool = False) -> list[AsyncEngagement]:
        """Those that are open, the newest first. Up to 200."""
        query = {"includeClosed": "true"} if include_closed else None
        rows = await self._api.get("/engagements", query)
        return read_all(AsyncEngagement, rows, _api=self._api)

    async def get(self, which: str) -> AsyncEngagementDetails:
        """One engagement, by its code, such as PT-26-014, or its ID."""
        if re.fullmatch(r"c[a-z0-9]{20,}", which):
            answer = await self._api.get(f"/engagements/{part(which)}")
            return read(AsyncEngagementDetails, answer, _api=self._api)
        for engagement in await self.list(include_closed=True):
            if engagement.code.lower() == which.strip().lower():
                return await engagement.read()
        raise FlawtrailError(
            f"There is no engagement {which!r} that you can reach. Check the code. An agent has to "
            "be on the team. When you signed in with the browser you chose what to let in, and an "
            "engagement that is kept away from AI only opens when you write in your name."
        )
