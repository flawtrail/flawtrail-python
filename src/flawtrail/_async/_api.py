from __future__ import annotations

import json
from typing import Any
from urllib.parse import urlsplit

import httpx

from .._address import HEADERS, Place
from .._errors import UnexpectedAnswer
from .._inputs import Proof, filled, opened
from .._keys import KeySource, Secret, not_signed_in
from .._models import Upload, read
from .._run_async import in_thread, sleep
from .._wire import LIMITS, Failure, KeyAuth, Outcome, answer_of, wait_before

V1 = "/api/v1"


class AsyncApi:
    """Sends requests to one Flawtrail with the key, and again when that is safe."""

    def __init__(self, place: Place, keys: KeySource, *, timeout: float, retries: int) -> None:
        self.place = place
        self._keys = keys
        self._retries = retries
        self._http = httpx.AsyncClient(
            base_url=place.origin,
            verify=place.tls,
            trust_env=place.proxies,
            headers=HEADERS,
            timeout=timeout,
            limits=LIMITS,
            follow_redirects=False,
        )

    async def close(self) -> None:
        await self._http.aclose()

    async def get(self, path: str, query: dict[str, Any] | None = None) -> Any:
        return await self._call("GET", V1 + path, query=filled(query or {}), repeatable=True)

    async def post(self, path: str, body: dict[str, Any], *, repeatable: bool = False) -> Any:
        """``repeatable``: a second time does no harm, so it is sent again when no answer comes."""
        return await self._call("POST", V1 + path, body=body, repeatable=repeatable)

    async def patch(self, path: str, body: dict[str, Any]) -> Any:
        return await self._call("PATCH", V1 + path, body=body, repeatable=True)

    async def _call(
        self,
        method: str,
        path: str,
        *,
        repeatable: bool,
        query: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
    ) -> Any:
        content = None if body is None else json.dumps(body, ensure_ascii=False).encode()
        attempt = 0
        renewed = False
        while True:
            key = self._keys.current() or await in_thread(self._keys.renew)
            outcome = await self._once(method, path, key, query=query, content=content)
            if isinstance(outcome, httpx.Response) and outcome.status_code == 401:
                if self._keys.can_renew and not renewed:
                    renewed = True
                    await in_thread(self._keys.renew, key)
                    continue
                if self._keys.can_renew:
                    raise not_signed_in(self.place.origin)
            wait = wait_before(outcome, attempt, repeatable) if attempt < self._retries else None
            if wait is None:
                return answer_of(outcome, f"{method} {path}", self.place, repeatable)
            attempt += 1
            await sleep(wait)

    async def _once(
        self,
        method: str,
        path: str,
        key: Secret,
        *,
        query: dict[str, Any] | None = None,
        content: bytes | None = None,
        kind: str = "application/json",
    ) -> Outcome:
        try:
            return await self._http.request(
                method,
                path,
                params=query,
                content=content,
                headers={"Content-Type": kind} if content is not None else None,
                auth=KeyAuth(key),
            )
        except httpx.HTTPError as e:
            return Failure(e, self.place)

    async def upload(self, data: bytes) -> Upload:
        """A picture or PDF. It gets a pass first, and then the file goes as it is."""
        address, key = _pass_in(await self.post("/uploads", {}, repeatable=True))
        attempt = 0
        while True:
            outcome = await self._once(
                "PUT", address, key, content=data, kind="application/octet-stream"
            )
            wait = wait_before(outcome, attempt, True) if attempt < self._retries else None
            if wait is None:
                return read(Upload, answer_of(outcome, f"PUT {address}", self.place, True))
            attempt += 1
            await sleep(wait)

    async def send_proof(self, proofs: list[Proof]) -> list[dict[str, Any]]:
        """As the API takes it. All files are read before the first is sent."""
        ready = [await in_thread(opened, proof) for proof in proofs]
        sent: list[dict[str, Any]] = []
        for proof, data in ready:
            more = {} if data is None else {"fileId": (await self.upload(data)).file_id}
            sent.append({**proof.to_api(), **more})
        return sent


def _pass_in(answer: Any) -> tuple[str, Secret]:
    try:
        # Only the path: whatever the server calls itself, a file goes where the key goes.
        return urlsplit(answer["address"]).path, Secret(answer["header"].split()[-1])
    except (KeyError, TypeError, IndexError, AttributeError):
        pass
    raise UnexpectedAnswer("Flawtrail didn't say where to send the file. Update it.")
