from __future__ import annotations

import os
import threading
from collections.abc import Callable
from types import TracebackType

from .._address import Place, origin_of, place_at
from .._errors import FlawtrailError
from .._inputs import UPLOAD_MAX, FileLike, read_file
from .._keys import KeyringStore, KeySource, KeyStore, Shelf, Token
from .._models import Me, Upload, read
from .._run_async import in_thread
from .._sign_in import SignedIn, sign_in
from ._api import AsyncApi
from ._engagements import AsyncEngagements
from ._findings import AsyncAllFindings
from ._inbox import AsyncInbox
from ._tools import AsyncRequests, AsyncTools

APP = "Flawtrail for Python"


class AsyncFlawtrail:
    """A Flawtrail, and your way in to it.

    With a token, for a script or a pipeline::

        ft = AsyncFlawtrail("https://pentest.example.com", token="sk_…")
        ft = AsyncFlawtrail()  # from FLAWTRAIL_URL and FLAWTRAIL_TOKEN

    As yourself, with the browser::

        ft = await AsyncFlawtrail.sign_in("https://pentest.example.com")

    ``ca`` is the file of your own certificate authority, in PEM. ``timeout`` is in seconds.
    ``retries`` is how often something is sent again when that does no harm. When Flawtrail says
    that it is too much at once, that is after the time it asks for, up to two minutes each time.
    """

    def __init__(
        self,
        url: str | None = None,
        token: str | None = None,
        *,
        ca: str | os.PathLike[str] | None = None,
        timeout: float = 60.0,
        retries: int = 3,
    ) -> None:
        address = _address(url)
        self._start(
            place_at(address, ca),
            Token(token or _token_for(address)),
            timeout=timeout,
            retries=retries,
        )

    def _start(self, place: Place, keys: KeySource, *, timeout: float, retries: int) -> None:
        self._keys = keys
        self._api = AsyncApi(place, keys, timeout=timeout, retries=retries)
        #: The address of this Flawtrail.
        self.url = place.origin
        #: The engagements you can reach.
        self.engagements = AsyncEngagements(self._api)
        #: Findings by their ID.
        self.findings = AsyncAllFindings(self._api)
        #: The shared inbox.
        self.inbox = AsyncInbox(self._api)
        #: What plugins let you do.
        self.tools = AsyncTools(self._api)
        #: What you asked people for.
        self.requests = AsyncRequests(self._api)

    @classmethod
    async def sign_in(
        cls,
        url: str | None = None,
        *,
        app: str = APP,
        read_only: bool = False,
        write_in_my_name: bool = False,
        remember: bool | KeyStore = True,
        browser: bool | Callable[[str], object] = True,
        ca: str | os.PathLike[str] | None = None,
        timeout: float = 60.0,
        retries: int = 3,
    ) -> AsyncFlawtrail:
        """Signs in with the browser: press Allow there, and it is remembered on this computer.

        ``app`` is what your program is called on that page and in the history. Each name has a
        sign-in of its own. ``write_in_my_name`` asks whether what it sends may be your own draft
        instead of waiting in triage. The page has that choice, and you still have to make it.
        Never ask for it when an AI uses your program. ``read_only`` asks for no more than reading.

        The key is kept in the password store of this computer. ``remember=False`` keeps it only
        as long as your program runs, and a ``KeyStore`` keeps it where you want. With
        ``browser=False`` nobody is asked: it takes what is remembered, or raises
        ``NotSignedIn``. Give a function to show the address in your own way.
        """
        if read_only and write_in_my_name:
            raise ValueError("Choose read_only or write_in_my_name: one that reads writes nothing.")
        place = place_at(_address(url), ca)
        scope, kind = "read submit", ""
        if read_only:
            scope, kind = "read", " (read only)"
        if write_in_my_name:
            scope, kind = "read submit direct", " (in my name)"
        store = KeyringStore() if remember is True else remember or None
        # Set when somebody stops waiting: then the port is closed too.
        stop = threading.Event()
        try:
            keys = await in_thread(
                sign_in,
                place,
                Shelf(store, f"{place.origin} {app}{kind}"),
                app=app,
                scope=scope,
                browser=browser,
                stop=stop,
            )
        finally:
            stop.set()
        self = cls.__new__(cls)
        self._start(place, keys, timeout=timeout, retries=retries)
        return self

    async def sign_out(self) -> None:
        """Ends the sign-in, at Flawtrail and on this computer."""
        if not isinstance(self._keys, SignedIn):
            raise FlawtrailError(
                "This uses a token, and nobody signed in. End a token in Flawtrail, under "
                "Settings, Agents and tokens."
            )
        await in_thread(self._keys.sign_out)

    async def me(self) -> Me:
        """Who the key belongs to and what it may do."""
        return read(Me, await self._api.get("/me"))

    async def upload(self, file: FileLike) -> Upload:
        """Sends a picture or PDF, of up to 25 MB, to use as proof more than once.

        Nobody sees it until it is used: ``Proof(kind=sent.kind, file_id=sent.file_id)``. For one
        finding, give the file to ``evidence`` instead.
        """
        return await self._api.upload(await in_thread(read_file, file, UPLOAD_MAX))

    async def aclose(self) -> None:
        """Closes the connections."""
        await self._api.close()

    async def __aenter__(self) -> AsyncFlawtrail:
        return self

    async def __aexit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        await self.aclose()

    def __repr__(self) -> str:
        return f"<{type(self).__name__} {self.url}>"


def _address(url: str | None) -> str:
    address = url or os.environ.get("FLAWTRAIL_URL")
    if not address:
        raise FlawtrailError(
            "Which Flawtrail? Give its address, such as https://pentest.example.com, or set "
            "FLAWTRAIL_URL."
        )
    return address


def _token_for(address: str) -> str:
    """The token of the environment, but never for another address than it is meant for."""
    token = os.environ.get("FLAWTRAIL_TOKEN")
    if not token:
        raise FlawtrailError(
            "There is no token. Set FLAWTRAIL_TOKEN or give token=, from Settings, Agents and "
            "tokens. Or sign in with the browser: Flawtrail.sign_in(address)."
        )
    meant_for = os.environ.get("FLAWTRAIL_URL")
    if meant_for and origin_of(meant_for) != origin_of(address):
        raise FlawtrailError(
            f"FLAWTRAIL_TOKEN is for {origin_of(meant_for)}, so it isn't sent to "
            f"{origin_of(address)}. Give the token for that one with token=."
        )
    return token
