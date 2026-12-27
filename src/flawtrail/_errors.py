"""What can go wrong. Each error says what happened and what to do about it."""

from __future__ import annotations

from typing import Any


class FlawtrailError(Exception):
    """Everything this library raises about Flawtrail. Catch this one to catch them all."""


class FlawtrailWarning(UserWarning):
    """Something that didn't stop your program, but that you should know."""


class NotSignedIn(FlawtrailError):
    """There is no key that works: nobody signed in yet, or it was ended."""


class SignInFailed(FlawtrailError):
    """Signing in with the browser didn't work, or the person pressed Don't allow."""


class CannotConnect(FlawtrailError):
    """Flawtrail couldn't be reached, or the connection broke before an answer came."""


class UnexpectedAnswer(FlawtrailError):
    """Something answered, but not the way Flawtrail does."""


class ApiError(FlawtrailError):
    """Flawtrail said no. The message is what the server said."""

    def __init__(
        self, status: int, message: str, call: str = "", issues: list[dict[str, Any]] | None = None
    ) -> None:
        super().__init__(status, message, call, issues)
        #: The HTTP status, such as 404.
        self.status = status
        #: What the server said, in its own words.
        self.message = message
        #: What was asked, such as ``GET /api/v1/me``.
        self.call = call
        #: For a 400: each field that is wrong, with its ``path`` and ``message``.
        self.issues = issues or []

    def __str__(self) -> str:
        return f"{self.message} ({self.status}, {self.call})" if self.call else self.message


class BadRequest(ApiError):
    """400: something you sent is wrong. The message names the field."""


class KeyRefused(ApiError):
    """401: the token is unknown, ended or for another address."""

    def __str__(self) -> str:
        return (
            f"{super().__str__()} Make a new one in Flawtrail, under Settings, Agents and tokens."
        )


class NotAllowed(ApiError):
    """403: the token only reads, or whoever it belongs to may not do this."""


class NotFound(ApiError):
    """404: it doesn't exist, or you can't reach it. Flawtrail doesn't say which."""


class Conflict(ApiError):
    """409: the engagement or finding no longer takes changes."""


class TooManyRequests(ApiError):
    """429: too much at once, also after waiting and trying again."""


class ServerError(ApiError):
    """5xx: something went wrong in Flawtrail or in front of it."""


BY_STATUS: dict[int, type[ApiError]] = {
    400: BadRequest,
    401: KeyRefused,
    403: NotAllowed,
    404: NotFound,
    409: Conflict,
    429: TooManyRequests,
}
