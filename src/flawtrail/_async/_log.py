from __future__ import annotations

import functools
import warnings
from asyncio import CancelledError
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import datetime
from subprocess import TimeoutExpired
from types import TracebackType
from typing import Any, ParamSpec, TypeVar
from uuid import uuid4

from .._errors import FlawtrailError, FlawtrailWarning
from .._inputs import LOG_CALL_MAX, Activity, HasId, id_of, log_text, moment, now, texts
from .._models import LogEntryFields, Logged, LoggedFinding, read, read_all
from .._run_async import check_kind
from .._wire import part
from ._api import AsyncApi

P = ParamSpec("P")
R = TypeVar("R")


@dataclass(kw_only=True)
class AsyncLogEntry(LogEntryFields):
    """An entry in the activity log."""

    _api: AsyncApi = field(repr=False, compare=False)
    _path: str = field(repr=False, compare=False)

    async def finish(
        self,
        *,
        outcome: str | None = None,
        output: str | None = None,
        description: str | None = None,
        finding: str | HasId | None = None,
        ended_at: datetime | None = None,
    ) -> None:
        """Says when it ended, which is now unless you say so, and what came of it.

        ``finding`` is the one it led to, in the same engagement.
        """
        ended = ended_at or self.ended_at or now()
        body = _changes(ended, outcome=outcome, output=output, description=description)
        led_to = id_of(finding)
        if led_to:
            body["findingId"] = led_to
        await self._api.patch(f"{self._path}/{part(self.id)}", body)
        self.ended_at = ended
        if led_to:
            # An ID alone doesn't say what it is called. The next time you read the log does.
            named = None if isinstance(finding, str) else finding
            ref, title = getattr(named, "ref", None), getattr(named, "title", "")
            self.finding = LoggedFinding(id=led_to, ref=ref, title=title)
        for name in ("outcome", "output", "description"):
            if name in body:
                setattr(self, name, body[name])


def _changes(ended_at: datetime, **words: str | None) -> dict[str, Any]:
    changed = {k: log_text(k, v) for k, v in words.items() if v is not None}
    return {"endedAt": moment(ended_at), **changed}


class AsyncRunning:
    """Something that is going on, for as long as a ``with`` block or a function lasts.

    Set ``outcome``, ``output``, ``description`` or ``finding`` while it runs. They are written when
    it ends.
    """

    def __init__(self, log: AsyncActivityLog, activity: Activity) -> None:
        self._log = log
        self._activity = activity
        #: What came of it, in a few words.
        self.outcome = activity.outcome
        #: The lines that matter.
        self.output = activity.output
        self.description = activity.description
        #: The finding it led to, or its ID. It has to be in the same engagement.
        self.finding: str | HasId | None = activity.finding
        #: The entry's ID, once it is written.
        self.id = ""

    async def __aenter__(self) -> AsyncRunning:
        # A key of its own each time, so that the same one can be used again.
        self._activity = replace(self._activity, started_at=now(), key=str(uuid4()))
        self.id = (await self._log.add(self._activity)).ids[0]
        return self

    async def __aexit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        how = _how_it_ended(error)
        given = self._activity
        body = _changes(
            # The clock may have been set back.
            max(now(), given.started_at),
            outcome=f"{self.outcome} ({how})" if self.outcome and error else self.outcome or how,
            output=self.output if self.output != given.output else None,
            description=self.description if self.description != given.description else None,
        )
        try:
            await self._log.change(self.id, body)
            # On its own, so that the end is there also when this finding can't be linked.
            if id_of(self.finding) != id_of(given.finding):
                await self._log.change(self.id, {"findingId": id_of(self.finding)})
        except FlawtrailError as problem:
            if error is None:
                raise
            # What went wrong in the block matters more.
            warnings.warn(
                f"The activity log doesn't have all of how {given.tool} ended: {problem}",
                FlawtrailWarning,
                stacklevel=2,
            )

    def __call__(self, function: Callable[P, Awaitable[R]]) -> Callable[P, Awaitable[R]]:
        """As a decorator: every call is an entry of its own."""
        check_kind(function)

        @functools.wraps(function)
        async def logged(*args: P.args, **kwargs: P.kwargs) -> R:
            async with AsyncRunning(self._log, self._activity):
                return await function(*args, **kwargs)

        return logged


def _how_it_ended(error: BaseException | None) -> str:
    """In words, without the message: that can have anything in it."""
    if error is None or (isinstance(error, SystemExit) and error.code in (None, 0)):
        return "Done"
    if isinstance(error, KeyboardInterrupt | CancelledError | GeneratorExit):
        return "Stopped before it was done"
    if isinstance(error, TimeoutExpired):
        # Python counts what was left to wait, such as 59.999983.
        return f"Stopped after {round(error.timeout, 1):g} seconds"
    return f"Ended with an error: {type(error).__name__}"


class AsyncActivityLog:
    """The activity log of an engagement: who ran what, from where, against what, and when.

    Call it for something that takes time, with ``with`` or as a decorator. Passwords and tokens
    are taken out of what you write, as far as they look like it.
    """

    def __init__(self, api: AsyncApi, engagement_id: str) -> None:
        self._api = api
        self._path = f"/engagements/{part(engagement_id)}/log"

    def __call__(
        self,
        tool: str,
        *,
        command: str = "",
        target: str = "",
        source: str = "",
        account: str = "",
        description: str = "",
        tags: str | Iterable[str] = (),
        finding: str | HasId | None = None,
    ) -> AsyncRunning:
        """Writes that something started, and when it ended and how. Nothing starts when the first
        can't be written.
        """
        return AsyncRunning(
            self,
            Activity(
                tool,
                command=command,
                target=target,
                source=source,
                account=account,
                description=description,
                tags=texts(tags),
                finding=finding,
            ),
        )

    async def add(self, *activities: Activity) -> Logged:
        """Writes what was already done, any number at once."""
        logged = Logged(added=0, known=0, ids=[])
        for i in range(0, len(activities), LOG_CALL_MAX):
            entries = [a.to_api() for a in activities[i : i + LOG_CALL_MAX]]
            # Each has a key, so sending them twice adds nothing.
            answer = await self._api.post(self._path, {"entries": entries}, repeatable=True)
            some = read(Logged, answer)
            logged.added += some.added
            logged.known += some.known
            logged.ids += some.ids
            logged.warnings += some.warnings
        return logged

    async def change(self, entry_id: str, body: dict[str, Any]) -> None:
        await self._api.patch(f"{self._path}/{part(entry_id)}", body)

    async def read(
        self,
        *,
        since: datetime | None = None,
        until: datetime | None = None,
        text: str | None = None,
        per_page: int = 100,
    ) -> AsyncIterator[AsyncLogEntry]:
        """The entries, the newest first. It asks for the next page when you get there.

        With ``since`` and ``until`` you get what was going on between them, so also what started
        earlier and hadn't ended. ``text`` is anywhere in the entry.
        """
        query = {
            "from": since and moment(since),
            "to": until and moment(until),
            "q": text,
            "limit": per_page,
        }
        after: str | None = None
        while True:
            page = await self._api.get(self._path, {**query, "after": after})
            context = {"_api": self._api, "_path": self._path}
            for entry in read_all(AsyncLogEntry, page["entries"], **context):
                yield entry
            after = page["next"]
            if not after:
                return
