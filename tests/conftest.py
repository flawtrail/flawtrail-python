from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

import fake as fake_server
from flawtrail import Engagement, Flawtrail
from flawtrail._async import _api as async_api
from flawtrail._sync import _api as sync_api


@pytest.fixture(autouse=True)
def _nothing_of_this_computer(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """No test finds the settings, the keys or the locks of whoever runs it."""
    for name in list(os.environ):
        if name.startswith("FLAWTRAIL_") or name.lower().endswith("_proxy"):
            monkeypatch.delenv(name)
    for name in ("LOCALAPPDATA", "XDG_CACHE_HOME", "HOME"):
        monkeypatch.setenv(name, str(tmp_path / "home"))
    monkeypatch.setenv("PYTHON_KEYRING_BACKEND", "keyring.backends.fail.Keyring")


@pytest.fixture(autouse=True)
def _every_client_is_closed(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    made: list[Flawtrail] = []
    start = Flawtrail._start

    def start_and_remember(self: Flawtrail, *args: Any, **more: Any) -> None:
        start(self, *args, **more)
        made.append(self)

    monkeypatch.setattr(Flawtrail, "_start", start_and_remember)
    yield
    for ft in made:
        ft.close()


@pytest.fixture
def fake() -> Iterator[fake_server.Fake]:
    fake, stop = fake_server.start()
    yield fake
    stop()


@pytest.fixture
def ft(fake: fake_server.Fake) -> Iterator[Flawtrail]:
    with Flawtrail(fake.url, fake_server.TOKEN) as ft:
        yield ft


@pytest.fixture
def engagement(ft: Flawtrail, fake: fake_server.Fake) -> Engagement:
    found = ft.engagements.get(fake_server.ENGAGEMENT)
    fake.asked.clear()
    return found


@pytest.fixture
def waits(monkeypatch: pytest.MonkeyPatch) -> list[float]:
    """How long it waited each time, without waiting."""
    waited: list[float] = []

    async def later(seconds: float) -> None:
        waited.append(seconds)

    monkeypatch.setattr(sync_api, "sleep", waited.append)
    monkeypatch.setattr(async_api, "sleep", later)
    return waited
