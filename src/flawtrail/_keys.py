"""Keys, where they are kept, and how several programs share one."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from ._errors import FlawtrailError, NotSignedIn


class Secret:
    """A key that doesn't end up in a log, an error or a crash report by accident."""

    __slots__ = ("_value",)

    def __init__(self, value: str) -> None:
        self._value = value

    def reveal(self) -> str:
        return self._value

    def __repr__(self) -> str:
        return "Secret(…)"

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Secret) and other._value == self._value

    def __hash__(self) -> int:
        return hash(self._value)


class KeySource(Protocol):
    """Where a client gets its key."""

    can_renew: bool

    def current(self) -> Secret | None:
        """The key to send. None: it has to be renewed first."""

    def renew(self, refused: Secret | None = None) -> Secret:
        """A new key. ``refused`` is the one that didn't work any more. Can take a while."""


class Token:
    """A token from Settings > Agents and tokens."""

    can_renew = False

    def __init__(self, token: str) -> None:
        self._key = Secret(token)

    def current(self) -> Secret:
        return self._key

    def renew(self, refused: Secret | None = None) -> Secret:  # noqa: ARG002 - there is no other
        return self._key


# What signing in gave


@dataclass
class Grant:
    """What Flawtrail gave when somebody pressed Allow."""

    client_id: str
    access: Secret
    refresh: Secret
    expires_at: float

    def fresh(self) -> bool:
        return self.expires_at - 60 > time.time()

    def pack(self) -> Secret:
        # Short names: the password store of Windows holds 1,280 characters.
        return Secret(
            json.dumps(
                {
                    "c": self.client_id,
                    "a": self.access.reveal(),
                    "r": self.refresh.reveal(),
                    "e": int(self.expires_at),
                },
                separators=(",", ":"),
            )
        )

    @classmethod
    def unpack(cls, packed: Secret) -> Grant | None:
        """None for something that isn't ours, or that another version wrote."""
        try:
            d = json.loads(packed.reveal())
            return cls(d["c"], Secret(d["a"]), Secret(d["r"]), float(d["e"]))
        except (ValueError, KeyError, TypeError):
            return None


# Where it is kept


class KeyStore(Protocol):
    """A place for keys. ``KeyringStore`` is the one of this computer; you can write your own."""

    def get(self, name: str) -> str | None: ...
    def set(self, name: str, value: str) -> None: ...
    def delete(self, name: str) -> None: ...


class KeyringStore:
    """The password store of this computer.

    That is Windows Credential Manager, the macOS Keychain, or Secret Service and KWallet on
    Linux. Never a plain file: when there is no such store, signing in says so.
    """

    def __init__(self, service: str = "flawtrail-python") -> None:
        self.service = service

    def __repr__(self) -> str:
        return f"KeyringStore({self.service!r})"

    def get(self, name: str) -> str | None:
        value = self._do("get_password", name)
        return value if isinstance(value, str) else None

    def set(self, name: str, value: str) -> None:
        secret = Secret(value)
        # So that a crash report about what follows doesn't have it.
        del value
        self._do("set_password", name, secret)

    def delete(self, name: str) -> None:
        if self.get(name) is not None:
            self._do("delete_password", name)

    def _do(self, what: str, name: str, *secret: Secret) -> object:
        backend = _password_store()
        problem = ""
        # The address is a part of the service, so that programs for two Flawtrails never
        # change the same entry.
        service = f"{self.service} {name}"
        try:
            return getattr(backend, what)(service, "sign-in", *(s.reveal() for s in secret))
        except Exception as e:  # noqa: BLE001 - each store has errors of its own
            problem = f"{type(e).__name__}: {e}"
        # Raised out here, because the error of the store may still hold the key.
        raise FlawtrailError(
            f"The password store of this computer didn't do its part ({problem}). Unlock it and "
            "try again, sign in with remember=False, or use a token."
        )


def _password_store() -> Any:
    try:
        import keyring  # noqa: PLC0415 - not everybody has it
    except ImportError:
        raise FlawtrailError(
            "Signing in keeps the key in the password store of this computer, and that needs one "
            'more package: pip install "flawtrail[sign-in]". Or sign in with remember=False.'
        ) from None
    chosen = keyring.get_keyring()
    for backend in getattr(chosen, "backends", None) or [chosen]:
        kind = type(backend)
        # "fail" and "null" keep nothing, and keyrings.alt can write a plain file.
        if kind.__module__ not in ("keyring.backends.fail", "keyring.backends.null") and (
            "plaintext" not in kind.__name__.lower()
        ):
            return backend
    raise FlawtrailError(
        "This computer has no password store that Python can use. Sign in with remember=False to "
        "do it again each time, or make a token under Settings, Agents and tokens."
    )


# Several programs with one key


def _lock_folder() -> Path:
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA")
    elif sys.platform == "darwin":
        base = os.path.expanduser("~/Library/Caches")
    else:
        base = os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
    return Path(base or tempfile.gettempdir()) / "flawtrail-python"


@contextmanager
def one_at_a_time(name: str, *, wait: float = 90.0) -> Iterator[None]:
    """Only one program on this computer at a time. The file it uses for that stays empty."""
    folder = _lock_folder()
    folder.mkdir(parents=True, exist_ok=True)
    file = folder / f"{hashlib.sha256(name.encode()).hexdigest()[:32]}.lock"
    handle = os.open(file, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        until = time.monotonic() + wait
        while not _locked(handle):
            if time.monotonic() > until:
                raise FlawtrailError(
                    "Another program is signing in to the same Flawtrail and doesn't finish. "
                    "Stop it, and try again."
                )
            time.sleep(0.05)
        try:
            yield
        finally:
            _unlock(handle)
    finally:
        os.close(handle)


if sys.platform == "win32":
    import msvcrt

    def _locked(handle: int) -> bool:
        try:
            msvcrt.locking(handle, msvcrt.LK_NBLCK, 1)
        except OSError:
            return False
        return True

    def _unlock(handle: int) -> None:
        msvcrt.locking(handle, msvcrt.LK_UNLCK, 1)

else:
    import fcntl

    def _locked(handle: int) -> bool:
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return False
        return True

    def _unlock(handle: int) -> None:
        fcntl.flock(handle, fcntl.LOCK_UN)


class Shelf:
    """Where one sign-in is kept. Without a store it lasts as long as this program."""

    def __init__(self, store: KeyStore | None, name: str) -> None:
        self._store = store
        self._name = name
        self._here: Grant | None = None
        self._lock = threading.RLock()

    @contextmanager
    def alone(self) -> Iterator[None]:
        with self._lock:
            if self._store is None:
                yield
                return
            with one_at_a_time(self._name):
                yield

    def load(self) -> Grant | None:
        if self._store is None:
            return self._here
        kept = self._store.get(self._name)
        return Grant.unpack(Secret(kept)) if kept else None

    def save(self, grant: Grant) -> None:
        if self._store is None:
            self._here = grant
        else:
            self._store.set(self._name, grant.pack().reveal())

    def drop(self) -> None:
        if self._store is None:
            self._here = None
        else:
            self._store.delete(self._name)


def not_signed_in(origin: str) -> NotSignedIn:
    return NotSignedIn(
        f"You aren't signed in to {origin}, or it was ended. Sign in with Flawtrail.sign_in."
    )
