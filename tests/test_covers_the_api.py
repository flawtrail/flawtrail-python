"""Every call, every field that can be sent, and every field that comes back, against the OpenAPI
file. When Flawtrail gets something new, put its file in the repository and these say what is
missing here.
"""

from __future__ import annotations

import asyncio
import inspect
from collections.abc import Iterator
from dataclasses import fields
from datetime import datetime, timezone
from typing import Any

import pytest

from fake import FINDING, OPERATIONS, TOKEN, Asked, Fake, Operation
from flawtrail import Activity, AsyncFlawtrail, Flawtrail, Proof
from flawtrail._models import Model, path_of

PNG = b"\x89PNG\r\n\x1a\n"
WHEN = datetime(2026, 12, 4, 13, 5, tzinfo=timezone.utc)

# Fields that aren't here on purpose, and why.
NOT_SENT = {"evidence[].imageBase64": "Pictures are sent as files."}
NOT_READ = {
    "upload-file": {
        "method": "It is always PUT.",
        "command": "That is for a person or an agent.",
        "worksForMinutes": "Each file gets a pass of its own.",
    },
    "finish-log-entry": {"id": "It is the one you finished."},
}


async def done(x: Any) -> Any:
    return await x if inspect.isawaitable(x) else x


async def all_of(entries: Any) -> list[Any]:
    return [e async for e in entries] if hasattr(entries, "__aiter__") else list(entries)


async def everything(ft: Any) -> dict[str, Any]:
    """Each operation, with all it takes. The same for both clients."""
    engagement = await done(ft.engagements.get("PT-26-014"))
    finding = await done(ft.findings.get(FINDING))
    proof = [
        Proof.http("GET / HTTP/1.1", "HTTP/1.1 200 OK", caption="An order", internal=True),
        Proof.text("open"),
        Proof.file(PNG, name="shot.png"),
    ]
    words: dict[str, Any] = {
        "severity": "high",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "cwe": 639,
        "owasp": "A01:2021",
        "system": "PAY",
        "affected": ["GET /api/orders/{id}"],
        "references": ["https://cwe.mitre.org/data/definitions/639.html"],
        "description": "What",
        "impact": "So",
        "steps": "1. Do",
        "recommendation": "Check",
        "evidence": proof,
        "fingerprint": "idor",
    }
    (await all_of(engagement.log.read(since=WHEN, until=WHEN, text="nmap", per_page=1)))
    entry = (await all_of(engagement.log.read()))[0]
    activity = Activity(
        "nmap",
        started_at=WHEN,
        ended_at=WHEN,
        command="nmap -sV 10.20.3.0/24",
        source="203.0.113.24",
        target="10.20.3.0/24",
        account="svc",
        description="Ports",
        output="open",
        outcome="Two",
        tags=["recon"],
        finding=finding,
        key="scan-17",
    )
    return {
        "me": await done(ft.me()),
        "list-engagements": await done(ft.engagements.list(include_closed=True)),
        "get-engagement": engagement,
        "list-findings": await done(engagement.findings.list(state="triage")),
        "submit-finding": await done(
            engagement.findings.create("IDOR", fields={"floor": 3}, template_id="cm0", **words)
        ),
        "get-finding": finding,
        "add-evidence": await done(finding.evidence.add(*proof, affected="shop.example")),
        "upload-file": await done(ft.upload(PNG)),
        "log-note": await done(engagement.notes.add("Tested", finding=finding)),
        "read-log": [entry],
        "log-activity": await done(engagement.log.add(activity)),
        "finish-log-entry": await done(
            entry.finish(
                outcome="Done", output="open", description="Ports", finding=finding, ended_at=WHEN
            )
        ),
        "import-scan": await done(
            engagement.import_scan(
                b"{}", name="scan.json", tool="nuclei", include_informational=True
            )
        ),
        "report-to-inbox": await done(ft.inbox.report("Open Redis", hint="On the way", **words)),
        "list-reports": await done(ft.inbox.list(state="accepted")),
        "list-tools": await done(ft.tools.list()),
        "use-tool": await done(ft.tools.use("jira_find_issue", finding="cm0")),
        "list-requests": await done(ft.requests.list(state="refused")),
    }


@pytest.fixture(params=[Flawtrail, AsyncFlawtrail])
def answers(request: pytest.FixtureRequest, fake: Fake) -> dict[str, Any]:
    fake.answers["log-activity"] = lambda _: {"added": 1, "known": 0, "ids": ["cm0"]}

    async def ask() -> dict[str, Any]:
        ft = request.param(fake.url, TOKEN)
        try:
            return await everything(ft)
        finally:
            await done(ft.aclose() if isinstance(ft, AsyncFlawtrail) else ft.close())

    return asyncio.run(ask())


def by_id(o: Operation) -> str:
    return o.id


def sent(value: Any, at: str = "") -> Iterator[str]:
    """The paths of all fields in what was sent, such as ``evidence[].caption``."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield f"{at}{k}"
            yield from sent(v, f"{at}{k}.")
    if isinstance(value, list):
        for v in value:
            yield from sent(v, f"{at.removesuffix('.')}[].")


def possible(schema: dict[str, Any], at: str = "") -> Iterator[str]:
    """The paths of all fields that can be sent."""
    for k, v in schema.get("properties", {}).items():
        yield f"{at}{k}"
        yield from possible(v, f"{at}{k}.")
    if "items" in schema:
        yield from possible(schema["items"], f"{at.removesuffix('.')}[].")


def unread(answer: Any, value: Any, at: str = "") -> Iterator[str]:
    """What is in an answer, but not in the object that was made of it."""
    if isinstance(value, list):
        for a, v in zip(answer, value, strict=False):
            yield from unread(a, v, at)
    if not isinstance(value, Model):
        return
    known = {path_of(f.name, f.metadata): f.name for f in fields(value)}
    for k, v in answer.items():
        if k in known:
            yield from unread(v, getattr(value, known[k]), f"{at}{k}.")
        elif isinstance(v, dict) and any(p.startswith(f"{k}.") for p in known):
            for deeper, w in v.items():
                name = known.get(f"{k}.{deeper}")
                if name is None:
                    yield f"{at}{k}.{deeper}"
                else:
                    yield from unread(w, getattr(value, name), f"{at}{k}.{deeper}.")
        else:
            yield f"{at}{k}"


def test_every_call_and_every_field(answers: dict[str, Any], fake: Fake) -> None:
    assert sorted(answers) == sorted(map(by_id, OPERATIONS))
    for o in OPERATIONS:
        calls: list[Asked] = fake.calls(o.id)
        assert calls, f"Nothing calls {o.id}"
        assert o.query == {name for c in calls for name in c.query} | {"after"} & o.query
        if o.body is not None and o.id != "use-tool":
            missing = set(possible(o.body)) - {path for c in calls for path in sent(c.body)}
            assert missing <= set(NOT_SENT), f"{o.id} can't send {missing}"


def test_every_field_that_comes_back(answers: dict[str, Any]) -> None:
    for o in OPERATIONS:
        example = o.example["entries"] if o.id == "read-log" else o.example
        if o.id in ("finish-log-entry", "upload-file"):
            assert set(NOT_READ[o.id]) <= set(example)
            continue
        assert list(unread(example, answers[o.id])) == [], o.id


def test_what_is_left_out_is_still_there() -> None:
    can_be_sent = {path for o in OPERATIONS if o.body for path in possible(o.body)}
    assert set(NOT_SENT) <= can_be_sent
