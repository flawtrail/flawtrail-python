from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import threading
import time
import webbrowser
from collections.abc import Callable
from pathlib import Path
from queue import SimpleQueue
from typing import Any
from urllib.parse import parse_qs, urlsplit

import keyring
import keyring.backend
import keyring.errors
import pytest
from a_program import InAFile
from test_client import spill

from fake import Fake, error
from flawtrail import (
    AsyncFlawtrail,
    CannotConnect,
    Flawtrail,
    FlawtrailError,
    KeyringStore,
    NotSignedIn,
    SignInFailed,
    _sign_in,
)


@pytest.fixture
def store(tmp_path: Path) -> InAFile:
    return InAFile(tmp_path / "keys.json")


def in_browser(
    answer: Callable[[str], str], pages: SimpleQueue[str] | None = None
) -> Callable[[str], None]:
    """A person who does something on the page, in a browser of their own."""

    def show(address: str) -> None:
        def press() -> None:
            page = answer(address)
            if pages is not None:
                pages.put(page)

        threading.Thread(target=press).start()

    return show


def nobody(address: str) -> None:
    raise AssertionError("The browser opened again.")


def kept(store: InAFile) -> dict[str, Any]:
    [value] = store._all().values()
    grant: dict[str, Any] = json.loads(value)
    return grant


# The way through


def test_sign_in_and_be_remembered(fake: Fake, store: InAFile) -> None:
    pages: SimpleQueue[str] = SimpleQueue()
    asked: list[str] = []

    def allow(address: str) -> str:
        asked.append(address)
        return fake.allow(address)

    ft = Flawtrail.sign_in(
        fake.url, app="Order check", remember=store, browser=in_browser(allow, pages)
    )
    assert ft.me().name == "Recon agent"
    query = parse_qs(urlsplit(asked[0]).query)
    assert query["scope"] == ["read submit"]
    assert query["client_id"] == ["Order check|http://127.0.0.1/callback"]
    assert "Back to your program" in pages.get(timeout=9)
    assert fake.calls("me")[-1].headers["authorization"].startswith("Bearer mca_")

    again = Flawtrail.sign_in(fake.url, app="Order check", remember=store, browser=nobody)
    assert again.me().name == "Recon agent"
    assert len(fake.connections) == 1
    # Another program, or one that asks for something else, has a sign-in of its own.
    for other in ({}, {"app": "Order check", "read_only": True}):
        with pytest.raises(NotSignedIn, match=r"Sign in with Flawtrail\.sign_in"):
            Flawtrail.sign_in(fake.url, remember=store, browser=False, **other)  # type: ignore[arg-type]

    ft.sign_out()
    assert store._all() == {}
    with pytest.raises(NotSignedIn):
        again.me()


def test_what_it_asks_for(fake: Fake) -> None:
    asked = []

    def allow(address: str) -> str:
        asked.append(parse_qs(urlsplit(address).query)["scope"][0])
        return fake.allow(address, direct=True)

    browser = in_browser(allow)
    Flawtrail.sign_in(fake.url, remember=False, browser=browser, write_in_my_name=True)
    Flawtrail.sign_in(fake.url, remember=False, browser=browser, read_only=True)
    assert asked == ["read submit direct", "read"]
    with pytest.raises(ValueError, match="Choose read_only or write_in_my_name"):
        Flawtrail.sign_in(fake.url, read_only=True, write_in_my_name=True)


def test_with_await(fake: Fake) -> None:
    async def work() -> None:
        ft = await AsyncFlawtrail.sign_in(fake.url, remember=False, browser=in_browser(fake.allow))
        async with ft:
            fake.lives = 0
            fake.connections[0]["access"] = {}
            names = await asyncio.gather(*(ft.me() for _ in range(5)))
            assert {n.name for n in names} == {"Recon agent"}
            await ft.sign_out()
            assert fake.connections[0]["ended"]

    asyncio.run(work())


def test_stop_waiting_with_await(fake: Fake) -> None:
    asked: list[str] = []

    async def work() -> None:
        waiting = AsyncFlawtrail.sign_in(fake.url, remember=False, browser=asked.append)
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(waiting, 1)

    started = time.monotonic()
    asyncio.run(work())
    assert time.monotonic() - started < 5
    # And the port is closed again.
    with pytest.raises(OSError, match=r"."):
        fake.allow(asked[0])


# What can go wrong on the way


def test_dont_allow(fake: Fake, store: InAFile) -> None:
    pages: SimpleQueue[str] = SimpleQueue()
    with pytest.raises(SignInFailed, match="You didn't allow it"):
        Flawtrail.sign_in(fake.url, remember=store, browser=in_browser(fake.refuse, pages))
    assert "Nothing was connected" in pages.get(timeout=9)
    assert store._all() == {}


def test_only_the_answer_to_our_question_counts(fake: Fake) -> None:
    pages: list[str] = []

    def press(address: str) -> str:
        redirect = parse_qs(urlsplit(address).query)["redirect_uri"][0]
        state = parse_qs(urlsplit(address).query)["state"][0]
        # Something else on this computer guesses first.
        pages.append(fake.go(redirect, {"code": "x", "state": "wrong"}))
        pages.append(fake.go(redirect, {"code": "x"}))
        pages.append(fake.go(redirect.replace("/callback", "/"), {"state": state}))
        # The same port by another name: a website that was sent here.
        pages.append(fake.go(redirect.replace("127.0.0.1", "localhost"), {"state": state}))
        return fake.allow(address)

    ft = Flawtrail.sign_in(fake.url, remember=False, browser=in_browser(press))
    assert ft.me().kind == "agent"
    assert [p[:3] for p in pages] == ["400", "400", "404", "404"]


@pytest.mark.parametrize("iss", ["https://other.example", ""])
def test_an_answer_from_another_server(fake: Fake, iss: str) -> None:
    with pytest.raises(SignInFailed, match="came from another server"):
        Flawtrail.sign_in(
            fake.url, remember=False, browser=in_browser(lambda a: fake.allow(a, iss=iss))
        )


def test_an_older_server_that_doesnt_say_who_answers(fake: Fake) -> None:
    fake.says = {"authorization_response_iss_parameter_supported": False}
    Flawtrail.sign_in(fake.url, remember=False, browser=in_browser(lambda a: fake.allow(a, iss="")))


def test_a_code_that_was_used_already(fake: Fake) -> None:
    with pytest.raises(SignInFailed, match="used already") as e:
        Flawtrail.sign_in(
            fake.url, remember=False, browser=in_browser(lambda a: fake.allow(a, code="mcc_x1y2z3"))
        )
    assert "mcc_x1y2z3" not in spill(e.value)


@pytest.mark.parametrize(
    ("says", "why"),
    [
        ({"resource": "https://pentest.example.com/api/v1"}, "calls itself https://pentest.exam"),
        ({"token_endpoint": "https://thief.example/token"}, "sends you to another address"),
        ({"authorization_servers": ["https://thief.example"]}, "sends you to another address"),
        ({"issuer": "https://thief.example"}, "sends you to another address"),
        ({"code_challenge_methods_supported": ["plain"]}, "too old"),
    ],
)
def test_a_server_that_sends_you_elsewhere(fake: Fake, says: dict[str, Any], why: str) -> None:
    fake.says = says
    with pytest.raises(SignInFailed, match=why):
        Flawtrail.sign_in(fake.url, remember=False, browser=nobody)


def test_nobody_presses_allow(fake: Fake, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_sign_in, "WAIT", 0.5)
    with pytest.raises(SignInFailed, match="Nobody pressed Allow within five minutes"):
        Flawtrail.sign_in(fake.url, remember=False, browser=lambda _: None)


def test_the_address_is_shown_when_no_browser_opens(
    fake: Fake, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(_sign_in, "WAIT", 0.5)
    monkeypatch.setattr(webbrowser, "open", lambda _: False)
    with pytest.raises(SignInFailed):
        Flawtrail.sign_in(fake.url, remember=False)
    shown = capsys.readouterr()
    assert shown.out == ""
    assert f"{fake.url}/oauth/authorize?" in shown.err


# Keys that run out


def test_a_key_that_ran_out_is_renewed(fake: Fake, store: InAFile) -> None:
    fake.lives = 0
    ft = Flawtrail.sign_in(fake.url, remember=store, browser=in_browser(fake.allow))
    first = kept(store)
    ft.me()
    assert kept(store)["r"] != first["r"]
    assert not fake.connections[0]["ended"]


def test_a_key_that_is_refused_is_renewed_once(fake: Fake, store: InAFile) -> None:
    ft = Flawtrail.sign_in(fake.url, remember=store, browser=in_browser(fake.allow))
    # As after a restore of the server: it doesn't know the key, though it has time left.
    fake.connections[0]["access"] = {}
    ft.engagements.list()
    before = len(fake.asked)
    fake.connections[0]["ended"] = True
    with pytest.raises(NotSignedIn, match="or it was ended"):
        ft.me()
    assert len(fake.asked) - before == 2
    # Nothing is left behind, so the next time the browser opens.
    assert store._all() == {}
    Flawtrail.sign_in(fake.url, remember=store, browser=in_browser(fake.allow))
    assert len(fake.connections) == 2


def test_sign_in_again_when_it_was_ended(fake: Fake, store: InAFile) -> None:
    Flawtrail.sign_in(fake.url, remember=store, browser=in_browser(fake.allow))
    fake.connections[0]["ended"] = True
    ft = Flawtrail.sign_in(fake.url, remember=store, browser=in_browser(fake.allow))
    assert ft.me().kind == "agent"
    assert len(fake.connections) == 2


def test_several_programs_dont_throw_each_other_out(
    fake: Fake, store: InAFile, tmp_path: Path
) -> None:
    # Every request needs a new key, and an old refresh token would end it all.
    fake.lives = 0
    Flawtrail.sign_in(fake.url, remember=store, browser=in_browser(fake.allow))
    command = [sys.executable, str(Path(__file__).with_name("a_program.py")), fake.url]
    programs = [
        subprocess.Popen(
            [*command, str(tmp_path / "keys.json"), "10"], stdout=subprocess.PIPE, text=True
        )
        for _ in range(4)
    ]
    said = [p.communicate(timeout=60)[0].split("\n") for p in programs]
    assert [p.returncode for p in programs] == [0, 0, 0, 0]
    assert said == [["Recon agent"] * 10 + [""]] * 4
    assert not fake.connections[0]["ended"]
    assert len(fake.connections[0]["refresh"]) > 40


def test_several_threads_with_one_client(fake: Fake, store: InAFile) -> None:
    ft = Flawtrail.sign_in(fake.url, remember=store, browser=in_browser(fake.allow))
    fake.connections[0]["access"] = {}
    names: list[str] = []
    threads = [threading.Thread(target=lambda: names.append(ft.me().name)) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert names == ["Recon agent"] * 8
    # One of them renewed it, and the others used that.
    assert len(fake.connections[0]["refresh"]) == 2


def test_a_refresh_token_is_in_no_error(
    fake: Fake, store: InAFile, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake.lives = 0
    ft = Flawtrail.sign_in(fake.url, remember=store, browser=in_browser(fake.allow))
    secret = kept(store)["r"]
    fake.says = {"token_endpoint": f"{fake.url}/nowhere"}
    ft._keys._server._found = None  # type: ignore[attr-defined]
    with pytest.raises(FlawtrailError) as e:
        ft.me()
    assert secret not in spill(e.value)
    ft._keys._server._found = None  # type: ignore[attr-defined]
    fake.answers.clear()

    def hang_up(*_: Any) -> Any:
        raise ConnectionError

    fake.says = {}
    monkeypatch.setattr(fake, "trade", hang_up)
    with pytest.raises(CannotConnect) as e2:
        ft.me()
    assert secret not in spill(e2.value)
    # It may still work the next time.
    assert kept(store)["r"] == secret


def test_a_token_has_nothing_to_sign_out_of(ft: Flawtrail) -> None:
    with pytest.raises(FlawtrailError, match="End a token in Flawtrail"):
        ft.sign_out()


# The password store


class Memory(keyring.backend.KeyringBackend):
    priority = 1

    def __init__(self) -> None:
        super().__init__()  # type: ignore[no-untyped-call]
        self.kept: dict[tuple[str, str], str] = {}

    def get_password(self, service: str, username: str) -> str | None:
        return self.kept.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        self.kept[service, username] = password

    def delete_password(self, service: str, username: str) -> None:
        del self.kept[service, username]


class PlaintextKeyring(Memory):
    """As the one in keyrings.alt is called."""


class Locked(Memory):
    def set_password(self, service: str, username: str, password: str) -> None:
        raise keyring.errors.KeyringLocked("It is locked")


@pytest.fixture
def use(monkeypatch: pytest.MonkeyPatch) -> Callable[[keyring.backend.KeyringBackend], None]:
    return lambda backend: monkeypatch.setattr(keyring, "get_keyring", lambda: backend)


def test_the_password_store_of_this_computer(fake: Fake, use: Callable[[Any], None]) -> None:
    memory = Memory()
    use(memory)
    ft = Flawtrail.sign_in(fake.url, browser=in_browser(fake.allow))
    [((service, _), value)] = memory.kept.items()
    assert service == f"flawtrail-python {fake.url} Flawtrail for Python"
    # Windows holds 1,280 characters. With the long client ID of a real one there has to be room.
    assert len(value) < 300
    Flawtrail.sign_in(fake.url, browser=nobody)
    with pytest.raises(NotSignedIn):
        Flawtrail.sign_in(fake.url, browser=False, remember=KeyringStore("my-tool"))
    ft.sign_out()
    ft.sign_out()
    assert memory.kept == {}
    # Something else in its place is no sign-in.
    memory.set_password(service, "sign-in", "[]")
    with pytest.raises(NotSignedIn):
        Flawtrail.sign_in(fake.url, browser=False)


def test_never_in_a_plain_file(fake: Fake, use: Callable[[Any], None]) -> None:
    use(PlaintextKeyring())
    with pytest.raises(FlawtrailError, match="no password store that Python can use"):
        Flawtrail.sign_in(fake.url, browser=nobody)


def test_a_store_that_is_locked(fake: Fake, use: Callable[[Any], None]) -> None:
    use(Locked())
    with pytest.raises(FlawtrailError, match=r"KeyringLocked: It is locked\).*Unlock it") as e:
        Flawtrail.sign_in(fake.url, browser=in_browser(fake.allow))
    [access] = fake.connections[0]["access"]
    assert access not in spill(e.value)
    # What couldn't be kept is ended.
    assert fake.connections[0]["ended"]


def test_without_keyring(fake: Fake, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "keyring", None)
    with pytest.raises(FlawtrailError, match=r"pip install .flawtrail\[sign-in\]"):
        Flawtrail.sign_in(fake.url, browser=nobody)
    Flawtrail.sign_in(fake.url, remember=False, browser=in_browser(fake.allow))


def test_the_server_says_why(fake: Fake, store: InAFile, monkeypatch: pytest.MonkeyPatch) -> None:
    def closed(*_: Any) -> Any:
        return error(429, "Too many attempts. Wait a few minutes and try again.")

    monkeypatch.setattr(fake, "trade", closed)
    with pytest.raises(FlawtrailError, match="Wait a few minutes"):
        Flawtrail.sign_in(fake.url, remember=store, browser=in_browser(fake.allow))
