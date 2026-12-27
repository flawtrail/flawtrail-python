"""A Flawtrail to test against: it runs on this computer, checks every request against the OpenAPI
file, and answers with the examples in it. Its findings and keys are made up.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import re
import secrets
import threading
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.parse import parse_qs, parse_qsl, urlencode, urlsplit
from urllib.request import urlopen

import jsonschema

OPENAPI: dict[str, Any] = json.loads(
    (Path(__file__).parent.parent / "openapi.json").read_text(encoding="utf-8")
)
TOKEN = "sk_test_0123456789abcdef0123456789"
ENGAGEMENT = "cengagement0000000000000001"
FINDING = "cfinding00000000000000000001"

# What Flawtrail answers with, but the examples in the file leave out.
NOT_IN_THE_EXAMPLES: dict[str, dict[str, Any]] = {
    "get-engagement": {
        "type": "api",
        "summary": "The API behind the web shop.",
        "vendor": None,
        "myRole": "agent",
        "rules": "Test only the in-scope targets.",
        "team": [{"name": "Aisha Rahman", "role": "lead", "kind": "human"}],
        "findings": [
            {
                "id": FINDING,
                "ref": "F-02",
                "title": "Webhook callbacks accepted without signature verification",
                "severity": "high",
                "state": "in_review",
                "source": "manual",
                "system": "PAY",
                "fingerprint": None,
                "affected": ["POST https://api.example.com/webhooks/payment"],
            }
        ],
    },
}


@dataclass
class Operation:
    id: str
    method: str
    path: str
    status: int
    example: Any
    body: dict[str, Any] | None
    query: set[str]
    pattern: re.Pattern[str]


def _operations() -> list[Operation]:
    found = []
    for path, methods in OPENAPI["paths"].items():
        for method, about in methods.items():
            status = min(int(s) for s in about["responses"] if s.startswith("2"))
            answers = about["responses"].items()
            status, example = next(
                (int(s), a["content"]["application/json"]["example"])
                for s, a in answers
                if s.startswith("2") and "content" in a
            )
            body = about.get("requestBody", {}).get("content", {}).get("application/json", {})
            found.append(
                Operation(
                    id=about["operationId"],
                    method=method.upper(),
                    path=path,
                    status=status,
                    example=_with_ids(example, about["operationId"]),
                    body=body.get("schema"),
                    query={p["name"] for p in about["parameters"] if p["in"] == "query"},
                    pattern=re.compile(re.sub(r"\{\w+\}", "([^/]+)", path)),
                )
            )
    return found


def _with_ids(example: Any, operation: str) -> Any:
    text = json.dumps(example).replace("cm\\u2026", "cm0")
    answer = json.loads(text)
    if isinstance(answer, dict):
        answer.update(NOT_IN_THE_EXAMPLES.get(operation, {}))
    first = answer[0] if isinstance(answer, list) else answer
    if operation in ("list-engagements", "get-engagement"):
        first["id"] = ENGAGEMENT
    if operation in ("list-findings", "get-finding"):
        first["id"] = FINDING
    return answer


OPERATIONS = _operations()


@dataclass
class Asked:
    """A request that came in."""

    method: str
    path: str
    query: dict[str, str]
    headers: dict[str, str]
    body: Any
    operation: str = ""


Answer = tuple[int, dict[str, str], Any]
HANG_UP = "hang up"


@dataclass
class Fake:
    """``answers`` changes what an operation answers, ``next`` what comes first, once each."""

    url: str = ""
    asked: list[Asked] = field(default_factory=list)
    answers: dict[str, Callable[[Asked], Any]] = field(default_factory=dict)
    next: list[Answer | str] = field(default_factory=list)
    files: list[bytes] = field(default_factory=list)

    # Signing in
    #: How long an access token works, in seconds.
    lives: int = 3600
    #: What the server says about itself, for a test that changes it.
    says: dict[str, Any] = field(default_factory=dict)
    connections: list[dict[str, Any]] = field(default_factory=list)
    lock: Any = field(default_factory=threading.Lock)

    def calls(self, operation: str) -> list[Asked]:
        return [a for a in self.asked if a.operation == operation]

    # The person in the browser

    def allow(self, address: str, *, direct: bool = False, **change: str) -> str:
        """Presses Allow on the page. ``change`` is what somebody changed in the answer."""
        q = dict(parse_qsl(urlsplit(address).query))
        assert q["resource"] == f"{self.url}/api/v1"
        assert q["code_challenge_method"] == "S256"
        code = "mcc_" + secrets.token_urlsafe(32)
        scopes = [s for s in q["scope"].split() if s != "direct" or direct]
        self.connections.append(
            {
                "client": q["client_id"],
                "code": code,
                "challenge": q["code_challenge"],
                "redirect": q["redirect_uri"],
                "scope": " ".join(scopes),
                "access": {},
                "refresh": {},
                "ended": False,
            }
        )
        answer = {"code": code, "state": q["state"], "iss": self.url, **change}
        return self.go(q["redirect_uri"], {k: v for k, v in answer.items() if v})

    def refuse(self, address: str) -> str:
        q = dict(parse_qsl(urlsplit(address).query))
        return self.go(
            q["redirect_uri"], {"error": "access_denied", "state": q["state"], "iss": self.url}
        )

    @staticmethod
    def go(address: str, query: dict[str, str]) -> str:
        """What the browser shows at that address."""
        try:
            with urlopen(f"{address}?{urlencode(query)}", timeout=5) as page:
                return str(page.read().decode())
        except HTTPError as e:
            with e:
                return f"{e.code} {e.read().decode()}"

    def new_keys(self, c: dict[str, Any]) -> dict[str, Any]:
        access, refresh = ("mca_" + secrets.token_urlsafe(32), "mcr_" + secrets.token_urlsafe(32))
        # An old access token works until its time is over.
        c["access"][access] = True
        c["refresh"][refresh] = True
        return {
            "access_token": access,
            "token_type": "Bearer",
            "expires_in": self.lives,
            "refresh_token": refresh,
            "scope": c["scope"],
        }

    def trade(self, form: dict[str, str]) -> Answer:
        wrong: Answer = (400, {}, {"error": "invalid_grant", "error_description": "Spent."})
        if form.get("resource") != f"{self.url}/api/v1":
            return 400, {}, {"error": "invalid_target", "error_description": "Another address."}
        with self.lock:
            for c in self.connections:
                if c["ended"] or c["client"] != form["client_id"]:
                    continue
                if form["grant_type"] == "authorization_code" and c["code"] == form["code"]:
                    c["code"] = None
                    made = hashlib.sha256(form["code_verifier"].encode()).digest()
                    good = base64.urlsafe_b64encode(made).rstrip(b"=").decode() == c["challenge"]
                    if not good or form["redirect_uri"] != c["redirect"]:
                        return wrong
                    return 200, {}, self.new_keys(c)
                if form["grant_type"] == "refresh_token" and form["refresh_token"] in c["refresh"]:
                    if not c["refresh"][form["refresh_token"]]:
                        # Somebody uses an old one: it all ends.
                        c["ended"] = True
                        return wrong
                    c["refresh"][form["refresh_token"]] = False
                    return 200, {}, self.new_keys(c)
        return wrong

    def end(self, form: dict[str, str]) -> Answer:
        for c in self.connections:
            if form["token"] in c["refresh"] or form["token"] in c["access"]:
                c["ended"] = True
        return 200, {}, {}

    def about(self, path: str) -> Answer:
        if path == "/.well-known/oauth-protected-resource/api/v1":
            answer: dict[str, Any] = {
                "resource": f"{self.url}/api/v1",
                "authorization_servers": [self.url],
            }
        elif path == "/.well-known/oauth-authorization-server":
            answer = {
                "issuer": self.url,
                "authorization_endpoint": f"{self.url}/oauth/authorize",
                "token_endpoint": f"{self.url}/api/oauth/token",
                "registration_endpoint": f"{self.url}/api/oauth/register",
                "revocation_endpoint": f"{self.url}/api/oauth/revoke",
                "code_challenge_methods_supported": ["S256"],
                "authorization_response_iss_parameter_supported": True,
            }
        else:
            return error(404, "Nothing here.")
        return 200, {}, {**answer, **{k: v for k, v in self.says.items() if k in answer}}

    def knows(self, key: str) -> bool:
        return key == TOKEN or any(
            key in c["access"] and c["access"][key] and not c["ended"] for c in self.connections
        )

    # The API

    def answer(self, asked: Asked, raw: bytes) -> Answer:
        kind = asked.headers.get("content-type", "")
        if asked.path.startswith("/.well-known/"):
            return self.about(asked.path)
        if asked.path == "/api/oauth/register":
            uris = asked.body["redirect_uris"]
            name = asked.body["client_name"]
            # Without the port, as Flawtrail does: it is another one each time.
            client = f"{name}|{re.sub(r':[0-9]+/', '/', uris[0])}"
            return 201, {}, {"client_id": client, "client_name": name, "redirect_uris": uris}
        if asked.path.startswith("/api/oauth/"):
            assert kind == "application/x-www-form-urlencoded"
            form = dict(parse_qsl(raw.decode()))
            return self.trade(form) if asked.path.endswith("/token") else self.end(form)

        key = asked.headers.get("authorization", "").removeprefix("Bearer ")
        if asked.path == "/api/uploads":
            if key != "a-pass":
                return error(401, "This address needs a pass from get_upload_address.")
            self.files.append(raw)
            kind = "file" if raw.startswith(b"%PDF") else "image"
            size = {"width": None, "height": None}
            return 200, {}, {"fileId": f"cfile{len(self.files)}", "kind": kind, **size}
        if not self.knows(key):
            return error(401, "That token is unknown, revoked or expired.")

        for o in OPERATIONS:
            if o.method == asked.method and o.pattern.fullmatch(asked.path):
                asked.operation = o.id
                return self.do(o, asked)
        return error(404, "That page doesn't exist.")

    def do(self, o: Operation, asked: Asked) -> Answer:
        assert set(asked.query) <= o.query, f"{o.id} doesn't know {set(asked.query) - o.query}"
        if o.body is not None:
            for wrong in jsonschema.Draft202012Validator(o.body).iter_errors(asked.body):
                path = ".".join(str(p) for p in wrong.path)
                issues = [{"path": list(wrong.path), "message": wrong.message}]
                return (
                    400,
                    {},
                    {**error(400, f"{path}: {wrong.message}")[2], "data": {"issues": issues}},
                )
        if o.id in self.answers:
            given = self.answers[o.id](asked)
            return given if isinstance(given, tuple) else (o.status, {}, given)
        answer = copy.deepcopy(o.example)
        if o.id == "upload-file":
            # Another name for the same server, as when it is behind a proxy.
            answer |= {"address": "https://other.example/api/uploads"}
            answer |= {"header": "Authorization: Bearer a-pass"}
        if o.id == "log-activity":
            n = len(asked.body["entries"])
            start = len(self.calls("log-activity"))
            answer = {"added": n, "known": 0, "ids": [f"centry{start}x{i}" for i in range(n)]}
        return o.status, {}, answer


def error(status: int, message: str) -> Answer:
    return status, {}, {"statusCode": status, "statusMessage": message, "message": message}


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    fake: Fake

    def _any(self) -> None:
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        url = urlsplit(self.path)
        try:
            body = json.loads(raw) if raw else None
        except ValueError:
            body = raw
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        headers = {k.lower(): v for k, v in self.headers.items()}
        asked = Asked(self.command, url.path, query, headers, body)
        self.fake.asked.append(asked)
        if self.fake.next and url.path.startswith(("/api/v1", "/api/uploads")):
            first = self.fake.next.pop(0)
            if isinstance(first, str):
                self.close_connection = True
                return
            status, more, answer = first
        else:
            status, more, answer = self.fake.answer(asked, raw)
        page = answer if isinstance(answer, bytes) else json.dumps(answer).encode()
        self.send_response(status)
        for name, value in {"Content-Type": "application/json", **more}.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)

    do_GET = do_POST = do_PATCH = do_PUT = _any

    def log_message(self, format: str, *args: Any) -> None:
        pass


class _Server(ThreadingHTTPServer):
    daemon_threads = True


def start() -> tuple[Fake, Callable[[], None]]:
    fake = Fake()
    server = _Server(("127.0.0.1", 0), type("Handler", (_Handler,), {"fake": fake}))
    fake.url = f"http://127.0.0.1:{server.server_address[1]}"
    threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()

    def stop() -> None:
        server.shutdown()
        server.server_close()

    return fake, stop
