from __future__ import annotations

import pickle
import subprocess
import sys
import traceback
from pathlib import Path

import pytest

from fake import HANG_UP, TOKEN, Fake, error
from flawtrail import (
    ApiError,
    BadRequest,
    CannotConnect,
    Conflict,
    Engagement,
    Flawtrail,
    FlawtrailError,
    KeyRefused,
    NotAllowed,
    NotFound,
    ServerError,
    TooManyRequests,
    UnexpectedAnswer,
)

# The address and the token


def test_from_the_environment(fake: Fake, monkeypatch: pytest.MonkeyPatch) -> None:
    with pytest.raises(FlawtrailError, match="Which Flawtrail"):
        Flawtrail()
    monkeypatch.setenv("FLAWTRAIL_URL", fake.url + "/engagements/x")
    with pytest.raises(FlawtrailError, match=r"no token.*Or sign in with the browser"):
        Flawtrail()
    monkeypatch.setenv("FLAWTRAIL_TOKEN", TOKEN)
    ft = Flawtrail()
    assert ft.url == fake.url
    assert ft.me().name == "Recon agent"
    assert repr(ft) == f"<Flawtrail {fake.url}>"


def test_a_token_isnt_sent_to_another_address(fake: Fake, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FLAWTRAIL_URL", "https://pentest.example.com")
    monkeypatch.setenv("FLAWTRAIL_TOKEN", TOKEN)
    with pytest.raises(FlawtrailError, match="so it isn't sent to http://127"):
        Flawtrail(fake.url)


@pytest.mark.parametrize(
    ("given", "origin"),
    [
        ("https://pentest.example.com", "https://pentest.example.com"),
        (" https://Pentest.Example.com:443/engagements?x=1 ", "https://pentest.example.com"),
        ("https://pentest.example.com:8443/", "https://pentest.example.com:8443"),
        ("https://prøve.example", "https://xn--prve-hra.example"),
        ("http://localhost:3000", "http://localhost:3000"),
        ("http://[::1]:3000", "http://[::1]:3000"),
    ],
)
def test_an_address(given: str, origin: str) -> None:
    assert Flawtrail(given, TOKEN).url == origin


@pytest.mark.parametrize(
    ("given", "why"),
    [
        ("pentest.example.com", "Give all of it"),
        ("ftp://pentest.example.com", "Give all of it"),
        ("https://", "Give all of it"),
        ("http://pentest.example.com", "isn't encrypted"),
        ("http://127.0.0.1.example.com", "isn't encrypted"),
        ("https://me:secret@pentest.example.com", "Leave the name and the password out"),
    ],
)
def test_not_an_address(given: str, why: str) -> None:
    with pytest.raises(FlawtrailError, match=why) as e:
        Flawtrail(given, TOKEN)
    assert "secret" not in str(e.value)


def test_a_certificate_authority_of_your_own(tmp_path: Path) -> None:
    wrong = tmp_path / "ca.pem"
    wrong.write_text("nothing")
    for file in (wrong, tmp_path / "nowhere.pem"):
        with pytest.raises(FlawtrailError, match="Give a file in PEM"):
            Flawtrail("https://pentest.example.com", TOKEN, ca=file)
    import certifi  # noqa: PLC0415 - httpx brings it

    Flawtrail("https://pentest.example.com", TOKEN, ca=certifi.where())


# Errors


@pytest.mark.parametrize(
    ("status", "kind"),
    [
        (400, BadRequest),
        (401, KeyRefused),
        (403, NotAllowed),
        (404, NotFound),
        (409, Conflict),
        (418, ApiError),
        (500, ServerError),
    ],
)
def test_no_with_the_words_of_the_server(
    ft: Flawtrail, fake: Fake, status: int, kind: type[ApiError]
) -> None:
    fake.next = [error(status, "This engagement is closed")]
    with pytest.raises(kind) as e:
        ft.me()
    assert type(e.value) is kind
    assert str(e.value).startswith("This engagement is closed")
    assert e.value.status == status
    assert e.value.call == "GET /api/v1/me"
    assert str(pickle.loads(pickle.dumps(e.value))) == str(e.value)


def test_what_is_wrong_in_a_request(engagement: Engagement) -> None:
    with pytest.raises(BadRequest, match=r"severity.*'huge'") as e:
        engagement.findings.create("IDOR", severity="huge")
    assert e.value.issues[0]["path"] == ["severity"]


@pytest.mark.parametrize("status", [200, 404])
def test_something_else_that_answers(ft: Flawtrail, fake: Fake, status: int) -> None:
    fake.next = [(status, {"Content-Type": "text/html"}, b"<h1>Sign in to the VPN</h1>")]
    with pytest.raises(FlawtrailError, match="isn't from Flawtrail"):
        ft.me()


def test_an_answer_this_version_doesnt_know(ft: Flawtrail, fake: Fake) -> None:
    fake.answers["me"] = lambda _: {"id": "cm0"}
    with pytest.raises(UnexpectedAnswer, match=r"name is missing.*Update the older"):
        ft.me()
    fake.answers["list-engagements"] = lambda _: {}
    with pytest.raises(UnexpectedAnswer, match="isn't a list"):
        ft.engagements.list()


def test_what_a_newer_flawtrail_sends_is_kept(ft: Flawtrail, fake: Fake) -> None:
    before = ft.me()
    fake.answers["me"] = lambda _: {**before.raw, "colour": "green"}
    assert ft.me().raw["colour"] == "green"


def test_a_redirect_isnt_followed(ft: Flawtrail, fake: Fake) -> None:
    fake.next = [(302, {"Location": "https://elsewhere.example/api/v1/me"}, {})]
    with pytest.raises(UnexpectedAnswer, match=r"elsewhere\.example.*Your key isn't sent there"):
        ft.me()
    assert len(fake.asked) == 1


# Trying again


def test_reading_is_tried_again(ft: Flawtrail, fake: Fake, waits: list[float]) -> None:
    fake.next = [HANG_UP, error(503, "Starting"), error(502, "Bad gateway")]
    assert ft.me().name == "Recon agent"
    assert waits == [0.5, 1, 2]
    fake.next = [error(503, "Starting")] * 4
    with pytest.raises(ServerError, match=r"Starting\. Try again in a while"):
        ft.me()


def test_a_finding_isnt_sent_twice(engagement: Engagement, fake: Fake, waits: list[float]) -> None:
    fake.next = [HANG_UP]
    with pytest.raises(CannotConnect, match="may have arrived: look in Flawtrail"):
        engagement.findings.create("IDOR")
    fake.next = [error(503, "Starting")]
    with pytest.raises(ServerError):
        engagement.findings.create("IDOR")
    assert len(fake.asked) == 2
    assert waits == []


def test_too_much_at_once(engagement: Engagement, fake: Fake, waits: list[float]) -> None:
    # Nothing was done then, so anything can be sent again.
    slow = (429, {"Retry-After": "7"}, {"statusMessage": "Too many attempts."})
    fake.next = [slow, error(429, "Too many attempts."), error(429, "Too many attempts.")]
    assert engagement.findings.create("IDOR").state == "triage"
    assert waits == [7, 10, 20]
    fake.next = [(429, {"Retry-After": "3600"}, {"statusMessage": "Too many attempts."})]
    with pytest.raises(TooManyRequests):
        engagement.findings.create("IDOR")
    assert waits == [7, 10, 20]


def test_nobody_there(waits: list[float]) -> None:
    ft = Flawtrail("http://127.0.0.1:9", TOKEN, retries=1)
    with pytest.raises(
        CannotConnect, match=r"Can't reach http://127\.0\.0\.1:9\. Check the address"
    ):
        ft.me()
    assert waits == [0.5]


# The key


def spill(error: BaseException) -> str:
    """All that a crash report could have in it, with what each function had in its hands."""
    # The first frame is the test itself, which knows the key.
    trace = error.__traceback__ and error.__traceback__.tb_next
    told = traceback.TracebackException(type(error), error, trace, capture_locals=True)
    return "".join(told.format())


@pytest.mark.parametrize("change", ["status", "nobody"])
def test_the_key_is_in_no_error(fake: Fake, change: str) -> None:
    ft = Flawtrail(fake.url if change == "status" else "http://127.0.0.1:9", TOKEN, retries=0)
    fake.next = [error(500, "No")]
    with pytest.raises(FlawtrailError) as e:
        ft.me()
    assert TOKEN[3:] not in spill(e.value)
    assert "Secret(…)" in spill(e.value)


def test_no_proxy_for_this_computer(fake: Fake, monkeypatch: pytest.MonkeyPatch) -> None:
    # It would see the key.
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    with Flawtrail(fake.url, TOKEN) as ft:
        assert ft.me().kind == "agent"


def test_importing_it_asks_for_little() -> None:
    """keyring is an extra: without it everything works but remembering who signed in."""
    code = "import sys, flawtrail; print('keyring' in sys.modules)"
    done = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True)
    assert done.stdout.strip() == "False"
