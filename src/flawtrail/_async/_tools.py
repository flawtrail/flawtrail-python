from __future__ import annotations

from typing import Any, Literal

from .._models import Request, Tool, ToolAnswer, read, read_all
from .._wire import part
from ._api import AsyncApi


class AsyncTools:
    """What the plugins of this Flawtrail let programs do."""

    def __init__(self, api: AsyncApi) -> None:
        self._api = api

    async def list(self) -> list[Tool]:
        """A key that only reads sees only the tools that read."""
        return read_all(Tool, await self._api.get("/tools"))

    async def use(self, name: str, **input: Any) -> ToolAnswer:
        """Uses a tool, with what its ``input_schema`` says.

        One that asks first does nothing yet: the answer has a ``request_id``, and a person reads
        it, may change it, and decides. ``ft.requests`` says what came of it.
        """
        return read(ToolAnswer, await self._api.post(f"/tools/{part(name)}", input))


class AsyncRequests:
    """What you asked people for, with a tool that asks first."""

    def __init__(self, api: AsyncApi) -> None:
        self._api = api

    async def list(
        self, state: Literal["waiting", "done", "refused"] | None = None
    ) -> list[Request]:
        return read_all(Request, await self._api.get("/requests", {"state": state}))
