"""What both clients decide in the same way: what went wrong, and whether to try again."""

from __future__ import annotations

from collections.abc import Generator
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import quote

import httpx

from ._address import Place
from ._errors import BY_STATUS, ApiError, CannotConnect, ServerError, UnexpectedAnswer
from ._keys import Secret

LONGEST_WAIT = 120.0
# Node closes a quiet connection after five seconds. Sending on one that just closed would
# leave us not knowing whether it arrived.
LIMITS = httpx.Limits(max_connections=20, max_keepalive_connections=10, keepalive_expiry=2.0)


class KeyAuth(httpx.Auth):
    """Puts the key on a request, and shows it to nobody."""

    def __init__(self, key: Secret) -> None:
        self._key = key

    def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
        request.headers["Authorization"] = f"Bearer {self._key.reveal()}"
        yield request


class Failure:
    """No answer came."""

    def __init__(self, error: httpx.HTTPError, place: Place) -> None:
        why = str(error) or type(error).__name__
        where = place.origin
        self.untrusted = "CERTIFICATE_VERIFY_FAILED" in why
        #: It broke before anything was sent, so sending it again is harmless.
        self.never_sent = isinstance(
            error, httpx.ConnectError | httpx.ConnectTimeout | httpx.PoolTimeout | httpx.ProxyError
        )
        if self.untrusted:
            self.words = (
                f"The certificate of {where} isn't trusted on this computer. If your organisation "
                "has a certificate authority of its own, give its file with ca=. "
                f"({why})"
            )
        elif self.never_sent:
            self.words = (
                f"Can't reach {where}. Check the address, and whether you need a VPN. ({why})"
            )
        else:
            self.words = f"The connection to {where} broke before an answer came. ({why})"

    def error(self, repeatable: bool) -> CannotConnect:
        if repeatable or self.never_sent:
            return CannotConnect(self.words)
        return CannotConnect(
            f"{self.words} What you sent may have arrived: look in Flawtrail before you send it "
            "again."
        )


Outcome = httpx.Response | Failure


def wait_before(outcome: Outcome, attempt: int, repeatable: bool) -> float | None:
    """How long to wait before trying again. None: don't.

    What changes something is only sent again when it can't have arrived, or when a second time
    does no harm.
    """
    soon = 0.5 * 2.0**attempt
    if isinstance(outcome, Failure):
        return soon if not outcome.untrusted and (outcome.never_sent or repeatable) else None
    if outcome.status_code == 429:
        # Nothing was done. Flawtrail says how long to wait, but older versions don't.
        wait = _asked_to_wait(outcome.headers.get("Retry-After"))
        wait = 5.0 * 2.0**attempt if wait is None else wait
        return wait if wait <= LONGEST_WAIT else None
    return soon if repeatable and outcome.status_code in (502, 503, 504) else None


def _asked_to_wait(header: str | None) -> float | None:
    if not header:
        return None
    if header.strip().isdigit():
        return float(header)
    try:
        until = parsedate_to_datetime(header)
    except ValueError:
        return None
    if until.tzinfo is None:
        until = until.replace(tzinfo=timezone.utc)
    return max(0.0, (until - datetime.now(timezone.utc)).total_seconds())


def answer_of(outcome: Outcome, call: str, place: Place, repeatable: bool) -> Any:
    """What it answered, or the error that says why not."""
    if isinstance(outcome, Failure):
        raise outcome.error(repeatable)
    status = outcome.status_code
    if 300 <= status < 400:
        raise UnexpectedAnswer(
            f"{place.origin} sends you on to {outcome.headers.get('Location', 'another address')}. "
            "Your key isn't sent there. Give the address that Flawtrail itself is at."
        )
    data = _json(outcome)
    if status < 400:
        if data is None:
            raise UnexpectedAnswer(_not_flawtrail(place, status))
        return data
    said = data if isinstance(data, dict) else {}
    message = said.get("statusMessage") or said.get("message")
    more = said.get("data")
    issues = more.get("issues") if isinstance(more, dict) else None
    if not message and status < 500:
        message = _not_flawtrail(place, status)
    kind: type[ApiError] = BY_STATUS.get(status, ServerError if status >= 500 else ApiError)
    if kind is ServerError:
        message = f"{message or 'Flawtrail had a problem'}. Try again in a while."
    raise kind(status, str(message), call, issues if isinstance(issues, list) else None)


def _json(response: httpx.Response) -> Any:
    try:
        return response.json()
    except ValueError:
        return None


def _not_flawtrail(place: Place, status: int) -> str:
    return (
        f"The answer from {place.origin} ({status}) isn't from Flawtrail. Check the address, and "
        "whether a proxy or a sign-in page stands in front of it."
    )


def part(value: str) -> str:
    """An id as a part of an address."""
    return quote(value, safe="")
