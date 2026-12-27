# Made from _async/_tools.py by scripts/make_sync.py. Change that one, and run it again.
from __future__ import annotations

from typing import Any, Literal

from .._models import Request, Tool, ToolAnswer, read, read_all
from .._wire import part
from ._api import Api


class Tools:
    """What the plugins of this Flawtrail let programs do."""

    def __init__(self, api: Api) -> None:
        self._api = api

    def list(self) -> list[Tool]:
        """A key that only reads sees only the tools that read."""
        return read_all(Tool, self._api.get("/tools"))

    def use(self, name: str, **input: Any) -> ToolAnswer:
        """Uses a tool, with what its ``input_schema`` says.

        One that asks first does nothing yet: the answer has a ``request_id``, and a person reads
        it, may change it, and decides. ``ft.requests`` says what came of it.
        """
        return read(ToolAnswer, self._api.post(f"/tools/{part(name)}", input))


class Requests:
    """What you asked people for, with a tool that asks first."""

    def __init__(self, api: Api) -> None:
        self._api = api

    def list(
        self, state: Literal["waiting", "done", "refused"] | None = None
    ) -> list[Request]:
        return read_all(Request, self._api.get("/requests", {"state": state}))
