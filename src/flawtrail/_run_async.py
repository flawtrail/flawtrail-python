"""What waiting is in the async client. ``_run_sync.py`` has the same names."""

from __future__ import annotations

import asyncio
import inspect
import os
import subprocess
from collections.abc import Callable, Mapping, Sequence
from typing import Any, TypeVar

T = TypeVar("T")

sleep = asyncio.sleep


async def in_thread(work: Callable[..., T], *args: Any, **more: Any) -> T:
    """For work that waits for a file, another program or a person."""
    return await asyncio.to_thread(work, *args, **more)


def check_kind(function: Callable[..., Any]) -> None:
    if not inspect.iscoroutinefunction(function):
        raise TypeError(
            f"{function.__qualname__} isn't an async function. Make it one, or use Flawtrail "
            "instead of AsyncFlawtrail."
        )


async def run_program(
    command: Sequence[str],
    *,
    capture: bool,
    input: str | None,
    timeout: float | None,
    cwd: str | os.PathLike[str] | None,
    env: Mapping[str, str] | None,
) -> subprocess.CompletedProcess[str]:
    pipe = asyncio.subprocess.PIPE
    process = await asyncio.create_subprocess_exec(
        *command,
        stdin=None if input is None else pipe,
        stdout=pipe if capture else None,
        stderr=pipe if capture else None,
        cwd=cwd,
        env=env,
    )
    sent = None if input is None else input.encode()
    try:
        out, err = await asyncio.wait_for(process.communicate(sent), timeout)
    except (asyncio.TimeoutError, TimeoutError):
        raise subprocess.TimeoutExpired(list(command), timeout or 0) from None
    finally:
        # Also when the task was cancelled: nothing keeps running against a target.
        if process.returncode is None:
            process.kill()
            await process.wait()
    return subprocess.CompletedProcess(
        list(command), process.returncode or 0, _text(out), _text(err)
    )


def _text(said: bytes | None) -> str | None:
    return None if said is None else said.decode("utf-8", "replace").replace("\r\n", "\n")
