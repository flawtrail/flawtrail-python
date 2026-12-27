"""The address of a Flawtrail, and how to talk to it: only over https, except on this computer."""

from __future__ import annotations

import os
import ssl
from dataclasses import dataclass

import httpx

from ._errors import FlawtrailError

VERSION = "0.1.0"
HEADERS = {"User-Agent": f"flawtrail-python/{VERSION}", "Accept": "application/json"}
_THIS_COMPUTER = {"localhost", "127.0.0.1", "::1"}


@dataclass(frozen=True)
class Place:
    """A Flawtrail."""

    origin: str
    """https://pentest.example.com"""
    tls: ssl.SSLContext
    proxies: bool
    """Whether the proxy of this computer's settings may be used. Never for one on it."""

    @property
    def api(self) -> str:
        """What a key is for, in the words of OAuth."""
        return f"{self.origin}/api/v1"


def origin_of(url: str) -> str:
    """Takes any address in Flawtrail, also one copied from the browser."""
    try:
        parts = httpx.URL(url.strip())
    except httpx.InvalidURL:
        parts = httpx.URL("")
    host = parts.raw_host.decode("ascii")
    if parts.scheme not in ("http", "https") or not host:
        raise FlawtrailError(
            f"{url!r} isn't an address. Give all of it, such as https://pentest.example.com."
        )
    if parts.userinfo:
        raise FlawtrailError("Leave the name and the password out of the address of Flawtrail.")
    if parts.scheme == "http" and host not in _THIS_COMPUTER:
        raise FlawtrailError(
            f"http://{host} isn't encrypted, so your key could be read on the way. Use https://."
        )
    name = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{name}" + (f":{parts.port}" if parts.port else "")


def place_at(url: str, ca: str | os.PathLike[str] | None) -> Place:
    origin = origin_of(url)
    # What Python ships with, what this computer trusts, and what you add. It can't be turned off.
    tls = httpx.create_ssl_context()
    tls.load_default_certs()
    if ca is not None:
        problem = None
        try:
            tls.load_verify_locations(cafile=os.fspath(ca))
        except (OSError, ssl.SSLError) as e:
            problem = e
        if problem:
            raise FlawtrailError(
                f"{os.fspath(ca)} couldn't be read as a certificate authority: {problem}. "
                "Give a file in PEM, which starts with -----BEGIN CERTIFICATE-----."
            )
    return Place(origin, tls, proxies=origin.startswith("https://"))
