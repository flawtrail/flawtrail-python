# Made from _async/_client.py by scripts/make_sync.py. Change that one, and run it again.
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
from .._run_sync import in_thread
from .._sign_in import SignedIn, sign_in
from ._api import Api
from ._engagements import Engagements
from ._findings import AllFindings
from ._inbox import Inbox
from ._tools import Requests, Tools

APP = "Flawtrail for Python"


class Flawtrail:
    """A Flawtrail, and your way in to it.

    With a token, for a script or a pipeline::

        ft = Flawtrail("https://pentest.example.com", token="sk_…")
        ft = Flawtrail()  # from FLAWTRAIL_URL and FLAWTRAIL_TOKEN

    As yourself, with the browser::

        ft = Flawtrail.sign_in("https://pentest.example.com")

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
        self._api = Api(place, keys, timeout=timeout, retries=retries)
        #: The address of this Flawtrail.
        self.url = place.origin
        #: The engagements you can reach.
        self.engagements = Engagements(self._api)
        #: Findings by their ID.
        self.findings = AllFindings(self._api)
        #: The shared inbox.
        self.inbox = Inbox(self._api)
        #: What plugins let you do.
        self.tools = Tools(self._api)
        #: What you asked people for.
        self.requests = Requests(self._api)

    @classmethod
    def sign_in(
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
    ) -> Flawtrail:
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
            keys = in_thread(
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

    def sign_out(self) -> None:
        """Ends the sign-in, at Flawtrail and on this computer."""
        if not isinstance(self._keys, SignedIn):
            raise FlawtrailError(
                "This uses a token, and nobody signed in. End a token in Flawtrail, under "
                "Settings, Agents and tokens."
            )
        in_thread(self._keys.sign_out)

    def me(self) -> Me:
        """Who the key belongs to and what it may do."""
        return read(Me, self._api.get("/me"))

    def upload(self, file: FileLike) -> Upload:
        """Sends a picture or PDF, of up to 25 MB, to use as proof more than once.

        Nobody sees it until it is used: ``Proof(kind=sent.kind, file_id=sent.file_id)``. For one
        finding, give the file to ``evidence`` instead.
        """
        return self._api.upload(in_thread(read_file, file, UPLOAD_MAX))

    def close(self) -> None:
        """Closes the connections."""
        self._api.close()

    def __enter__(self) -> Flawtrail:
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        self.close()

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
