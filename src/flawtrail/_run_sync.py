"""What waiting is in the sync client. ``_run_async.py`` has the same names."""

from __future__ import annotations

import inspect
import os
import subprocess
import time
from collections.abc import Callable, Mapping, Sequence
from typing import Any, TypeVar

T = TypeVar("T")

sleep = time.sleep


def in_thread(work: Callable[..., T], *args: Any, **more: Any) -> T:
    """Here it just runs."""
    return work(*args, **more)


def check_kind(function: Callable[..., Any]) -> None:
    if inspect.iscoroutinefunction(function):
        raise TypeError(
            f"{function.__qualname__} is an async function, and its entry would end before it "
            "did. Use AsyncFlawtrail."
        )


def run_program(
    command: Sequence[str],
    *,
    capture: bool,
    input: str | None,
    timeout: float | None,
    cwd: str | os.PathLike[str] | None,
    env: Mapping[str, str] | None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - it is what was asked for, and there is no shell
        list(command),
        capture_output=capture,
        input=input,
        timeout=timeout,
        cwd=cwd,
        env=env,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
