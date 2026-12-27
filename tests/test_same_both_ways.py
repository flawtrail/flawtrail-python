"""The two clients are the same, apart from ``await``."""

from __future__ import annotations

import inspect
import re
import sys
from pathlib import Path
from typing import Any

import pytest

import flawtrail

sys.path.insert(0, str(Path(__file__).parent.parent / "scripts"))
import make_sync


def test_the_sync_client_is_made_from_the_async_one() -> None:
    sources = {p.name: make_sync.made_from(p) for p in (make_sync.PACKAGE / "_async").glob("*.py")}
    made = {
        p.name: p.read_text(encoding="utf-8") for p in (make_sync.PACKAGE / "_sync").glob("*.py")
    }
    assert made == sources, "Run python scripts/make_sync.py"


PAIRS = [n for n in flawtrail.__all__ if n.startswith("Async")]


@pytest.mark.parametrize("name", PAIRS)
def test_they_have_the_same_methods_with_the_same_words(name: str) -> None:
    ours, theirs = getattr(flawtrail, name), getattr(flawtrail, name.removeprefix("Async"))
    assert _methods(ours) == _methods(theirs)


def _methods(cls: type[Any]) -> dict[str, str]:
    return {
        name.replace("aclose", "close"): re.sub(r"Async|Awaitable", "", str(inspect.signature(m)))
        for name, m in inspect.getmembers(cls, callable)
        if not name.startswith("_") and inspect.isroutine(m)
    }


def test_nothing_async_is_left_in_the_sync_client() -> None:
    for path in (make_sync.PACKAGE / "_sync").glob("*.py"):
        code = path.read_text(encoding="utf-8").split("\n", 1)[1]
        assert not re.search(r"\b(async|await)\b|Async(?!Flawtrail)", code), path.name
