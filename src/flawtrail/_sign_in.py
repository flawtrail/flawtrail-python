"""Signing in with the browser: OAuth 2.1 with PKCE, and an answer that comes back to a port on
this computer.

All of this waits for the network, the person or another program, and must not be cut off halfway:
a refresh token works once, so what replaces it has to be saved. The async client therefore runs
the same code in a thread.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import secrets
import socket
import socketserver
import sys
import threading
import time
import webbrowser
from collections.abc import Callable
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

import httpx

from ._address import HEADERS, Place
from ._errors import FlawtrailError, NotSignedIn, SignInFailed, UnexpectedAnswer
from ._keys import Grant, Secret, Shelf, not_signed_in
from ._wire import Failure, KeyAuth, answer_of

WAIT = 300.0
_FORM = "application/x-www-form-urlencoded"
_RESOURCE = "/.well-known/oauth-protected-resource/api/v1"
_SERVER = "/.well-known/oauth-authorization-server"


@dataclass(frozen=True)
class Addresses:
    authorize: str
    token: str
    register: str
    revoke: str
    #: It promises to say in its answer that it is the one that answers.
    says_who: bool


class SignInServer:
    """The part of Flawtrail that gives out keys."""

    def __init__(self, place: Place) -> None:
        self.place = place
        self._found: Addresses | None = None

    def _ask(
        self,
        method: str,
        url: str,
        *,
        json: Any = None,
        form: Secret | None = None,
        key: Secret | None = None,
    ) -> httpx.Response:
        """``form`` can have keys in it, so it comes wrapped."""
        try:
            # Seldom more than one request in an hour, so no connection is kept open.
            with httpx.Client(
                verify=self.place.tls,
                trust_env=self.place.proxies,
                headers=HEADERS,
                timeout=30,
                follow_redirects=False,
            ) as http:
                return http.request(
                    method,
                    url,
                    json=json,
                    content=form.reveal() if form else None,
                    headers={"Content-Type": _FORM} if form else None,
                    auth=KeyAuth(key) if key else None,
                )
        except httpx.HTTPError as e:
            failure = Failure(e, self.place)
        # Raised out here: the error of httpx knows what was sent.
        raise failure.error(repeatable=True)

    def _json(self, method: str, url: str, json: Any = None) -> dict[str, Any]:
        call = f"{method} {urlsplit(url).path}"
        said = answer_of(self._ask(method, url, json=json), call, self.place, repeatable=True)
        if not isinstance(said, dict):
            raise UnexpectedAnswer(f"{call} didn't answer the way Flawtrail does.")
        return said

    def addresses(self) -> Addresses:
        """Asks where to sign in. All of it has to be at the address that the person gave."""
        if self._found:
            return self._found
        origin = self.place.origin
        about = self._json("GET", origin + _RESOURCE)
        if about.get("resource") != self.place.api:
            itself = str(about.get("resource") or "").removesuffix("/api/v1")
            raise SignInFailed(
                f"The Flawtrail at {origin} calls itself {itself or 'something else'}. "
                "Use that address."
            )
        server = self._json("GET", origin + _SERVER)
        found = Addresses(
            authorize=str(server.get("authorization_endpoint")),
            token=str(server.get("token_endpoint")),
            register=str(server.get("registration_endpoint")),
            revoke=str(server.get("revocation_endpoint")),
            says_who=server.get("authorization_response_iss_parameter_supported") is True,
        )
        given = (found.authorize, found.token, found.register, found.revoke)
        if (
            about.get("authorization_servers") != [origin]
            or server.get("issuer") != origin
            or not all(address.startswith(f"{origin}/") for address in given)
        ):
            raise SignInFailed(
                f"{origin} sends you to another address to sign in. Flawtrail never does that, "
                "so nothing was sent. Ask whoever runs it."
            )
        if "S256" not in server.get("code_challenge_methods_supported", []):
            raise SignInFailed(f"The Flawtrail at {origin} is too old for this. Update it.")
        self._found = found
        return found

    def register(self, app: str, back_to: str) -> str:
        """Says what this program is called. Gives it a client ID, and access to nothing."""
        said = self._json(
            "POST",
            self.addresses().register,
            {
                "client_name": app,
                "redirect_uris": [back_to],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
            },
        )
        if not isinstance(said.get("client_id"), str):
            raise UnexpectedAnswer("Flawtrail gave this program no client ID. Update Flawtrail.")
        return str(said["client_id"])

    def _trade(self, client_id: str, **fields: str) -> Grant:
        form = Secret(urlencode({"client_id": client_id, "resource": self.place.api, **fields}))
        del fields
        response = self._ask("POST", self.addresses().token, form=form)
        if response.status_code != 200:
            raise _refusal(response, self.place)
        grant = _grant_in(response, client_id)
        if grant is None:
            raise UnexpectedAnswer("Flawtrail gave no key that this library knows. Update it.")
        return grant

    def redeem(self, client_id: str, code: Secret, proof: Secret, back_to: str) -> Grant:
        """Trades what came back through the browser for keys."""
        return self._trade(
            client_id,
            grant_type="authorization_code",
            code=code.reveal(),
            code_verifier=proof.reveal(),
            redirect_uri=back_to,
        )

    def refresh(self, old: Grant) -> Grant:
        """Trades the refresh token for new keys. It works once: using it again ends it all."""
        return self._trade(
            old.client_id, grant_type="refresh_token", refresh_token=old.refresh.reveal()
        )

    def revoke(self, grant: Grant) -> None:
        form = Secret(urlencode({"client_id": grant.client_id, "token": grant.refresh.reveal()}))
        response = self._ask("POST", self.addresses().revoke, form=form)
        answer_of(response, "POST /api/oauth/revoke", self.place, repeatable=True)

    def works(self, key: Secret) -> bool:
        """Whether a key opens the API."""
        response = self._ask("GET", f"{self.place.api}/me", key=key)
        if response.status_code == 401:
            return False
        answer_of(response, "GET /api/v1/me", self.place, repeatable=True)
        return True


def _grant_in(response: httpx.Response, client_id: str) -> Grant | None:
    try:
        said = response.json()
        return Grant(
            client_id=client_id,
            access=Secret(said["access_token"]),
            refresh=Secret(said["refresh_token"]),
            expires_at=time.time() + float(said["expires_in"]),
        )
    except (ValueError, KeyError, TypeError):
        return None


def _refusal(response: httpx.Response, place: Place) -> FlawtrailError:
    """Why no key was given."""
    try:
        said = response.json()
    except ValueError:
        said = {}
    if isinstance(said, dict) and said.get("error") in ("invalid_grant", "invalid_client"):
        return not_signed_in(place.origin)
    if isinstance(said, dict) and "error" in said:
        return SignInFailed(str(said.get("error_description") or said["error"]))
    try:
        answer_of(response, "POST /api/oauth/token", place, repeatable=True)
    except FlawtrailError as e:
        return e
    return SignInFailed("Flawtrail gave no key. Try again.")


class SignedIn:
    """The keys of somebody who signed in, renewed when they run out."""

    can_renew = True

    def __init__(self, server: SignInServer, shelf: Shelf, grant: Grant) -> None:
        self._server = server
        self._shelf = shelf
        self._grant = grant

    def current(self) -> Secret | None:
        return self._grant.access if self._grant.fresh() else None

    def renew(self, refused: Secret | None = None) -> Secret:
        """Another program may have renewed it a moment ago, and the old refresh token is spent
        then. So: wait for the others, read again, and only then ask for new keys."""
        with self._shelf.alone():
            kept = self._shelf.load()
            if kept is None:
                raise not_signed_in(self._server.place.origin)
            if not kept.fresh() or kept.access == refused:
                try:
                    kept = self._server.refresh(kept)
                except NotSignedIn:
                    self._shelf.drop()
                    raise
                self._shelf.save(kept)
            self._grant = kept
            return kept.access

    def sign_out(self) -> None:
        with self._shelf.alone():
            kept = self._shelf.load()
            if kept:
                self._server.revoke(kept)
                self._shelf.drop()


def sign_in(
    place: Place,
    shelf: Shelf,
    *,
    app: str,
    scope: str,
    browser: bool | Callable[[str], object],
    stop: threading.Event,
) -> SignedIn:
    """The keys that are kept, when they still work. Otherwise the browser opens."""
    server = SignInServer(place)
    with shelf.alone():
        kept = shelf.load()
    if kept:
        signed_in = SignedIn(server, shelf, kept)
        try:
            key = signed_in.current() or signed_in.renew()
            if server.works(key) or server.works(signed_in.renew(key)):
                return signed_in
        except NotSignedIn:
            pass
    if browser is False:
        raise not_signed_in(place.origin)
    show = _open_browser if browser is True else browser
    grant = _through_browser(server, app=app, scope=scope, show=show, stop=stop)
    try:
        with shelf.alone():
            shelf.save(grant)
    except FlawtrailError:
        # A key that nobody has is one too many.
        with contextlib.suppress(FlawtrailError):
            server.revoke(grant)
        raise
    return SignedIn(server, shelf, grant)


def _through_browser(
    server: SignInServer,
    *,
    app: str,
    scope: str,
    show: Callable[[str], object],
    stop: threading.Event,
) -> Grant:
    addresses = server.addresses()
    state = secrets.token_urlsafe(32)
    proof = Secret(secrets.token_urlsafe(48))
    challenge = base64.urlsafe_b64encode(hashlib.sha256(proof.reveal().encode()).digest())
    with _Listener(state) as listener:
        client_id = server.register(app, listener.address)
        query = urlencode(
            {
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": listener.address,
                "code_challenge": challenge.rstrip(b"=").decode(),
                "code_challenge_method": "S256",
                "resource": server.place.api,
                "scope": scope,
                "state": state,
            }
        )
        show(f"{addresses.authorize}?{query}")
        answer = listener.wait(stop)
    code = Secret(answer.pop("code", ""))
    said = answer.get("iss")
    if said != server.place.origin and (said is not None or addresses.says_who):
        raise SignInFailed(
            "The answer came from another server than the one you wanted to sign in to, so it "
            "wasn't used. Close other sign-in pages, and start again."
        )
    if answer.get("error") == "access_denied":
        raise SignInFailed("You didn't allow it, so nothing was connected.")
    if "error" in answer or not code.reveal():
        why = answer.get("error_description") or answer.get("error") or "There was no answer in it."
        raise SignInFailed(f"The browser came back without a key: {why} Start again.")
    try:
        return server.redeem(client_id, code, proof, listener.address)
    except NotSignedIn:
        raise SignInFailed("That took too long, or it was used already. Start again.") from None


def _open_browser(address: str) -> None:
    # On the error stream: what a script prints may be read by another program.
    print(
        f"Your browser opens to sign in to Flawtrail. If it doesn't, go to:\n{address}",
        file=sys.stderr,
        flush=True,
    )
    with contextlib.suppress(webbrowser.Error, OSError):
        webbrowser.open(address)


# The answer from the browser

_PAGE = """<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>Flawtrail</title>
<style>
  :root {{ color-scheme: light dark }}
  body {{ font: 16px/1.5 system-ui, sans-serif; margin: 20vh auto 0; max-width: 26rem;
         padding: 0 1.5rem }}
  h1 {{ font-size: 1.25rem; margin: 0 0 .5rem }}
</style>
<h1>{title}</h1><p>{text}</p>
"""


class _Listener(socketserver.ThreadingTCPServer):
    """Waits on this computer only, on a free port, for one answer."""

    allow_reuse_address = False
    daemon_threads = True
    block_on_close = False

    def __init__(self, state: str) -> None:
        self._state = state
        self._answer: dict[str, str] | None = None
        self._came = threading.Event()
        self._once = threading.Lock()
        super().__init__(("127.0.0.1", 0), _Handler)
        self.host = f"127.0.0.1:{self.server_address[1]}"
        self.address = f"http://{self.host}/callback"

    def server_bind(self) -> None:
        # Windows lets another program listen on the same port unless you say no.
        if sys.platform == "win32":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def __enter__(self) -> _Listener:
        threading.Thread(target=self.serve_forever, args=(0.1,), daemon=True).start()
        return self

    def __exit__(self, *_: object) -> None:
        self.shutdown()
        self.server_close()

    def handle_error(self, request: Any, client_address: Any) -> None:
        """A browser that hangs up is no news."""

    def take(self, query: str) -> dict[str, str] | None:
        """None: this isn't the answer to our question."""
        pairs = parse_qsl(query, keep_blank_values=True)
        answer = dict(pairs)
        given = answer.pop("state", "")
        if len(answer) + 1 != len(pairs) or not hmac.compare_digest(
            given.encode(), self._state.encode()
        ):
            return None
        with self._once:
            if self._answer is not None:
                return None
            self._answer = dict(answer)
        return answer

    def shown(self) -> None:
        """The person has read what became of it, so the program can go on, or end."""
        self._came.set()

    def wait(self, stop: threading.Event) -> dict[str, str]:
        until = time.monotonic() + WAIT
        # In small steps: on Windows Ctrl+C waits until a step is over.
        while not self._came.wait(0.2):
            if stop.is_set():
                raise SignInFailed("Signing in was stopped.")
            if time.monotonic() > until:
                raise SignInFailed(
                    "Nobody pressed Allow within five minutes. Start again when you are ready."
                )
        return self._answer or {}


class _Handler(BaseHTTPRequestHandler):
    server: _Listener
    timeout = 10

    def do_GET(self) -> None:
        path, _, query = self.path.partition("?")
        # Another name for this computer means that a website sent it here.
        if path != "/callback" or self.headers.get("Host") != self.server.host:
            self._say(404, "Nothing here", "This page only takes the answer from Flawtrail.")
            return
        answer = self.server.take(query)
        if answer is None:
            self._say(400, "That didn't work", "Start again from your program.")
            return
        try:
            if "code" in answer:
                title, text = "Back to your program", "It has the answer. "
            else:
                title, text = "Nothing was connected", ""
            self._say(200, title, f"{text}You can close this page.")
        finally:
            self.server.shown()

    def _say(self, status: int, title: str, text: str) -> None:
        page = _PAGE.format(title=title, text=text).encode()
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(page)

    def log_message(self, format: str, *args: Any) -> None:
        """Nothing: the address has the code in it."""

    def version_string(self) -> str:
        return "flawtrail"
