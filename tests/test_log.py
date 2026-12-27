from __future__ import annotations

import asyncio
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from fake import ENGAGEMENT, HANG_UP, TOKEN, Asked, Fake, error
from flawtrail import (
    Activity,
    AsyncFlawtrail,
    BadRequest,
    Conflict,
    Engagement,
    FlawtrailWarning,
    NotAllowed,
    ServerError,
)
from flawtrail._inputs import log_text

UTC = timezone.utc


def entries(fake: Fake) -> list[dict[str, Any]]:
    return [e for a in fake.calls("log-activity") for e in a.body["entries"]]


def ends(fake: Fake) -> list[dict[str, Any]]:
    return [a.body for a in fake.calls("finish-log-entry")]


def at(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def test_something_that_takes_time(engagement: Engagement, fake: Fake) -> None:
    before = datetime.now(UTC) - timedelta(milliseconds=1)
    with engagement.log("ffuf", target="app.example", tags="recon", source="203.0.113.24") as entry:
        assert entry.id == "centry1x0"
        assert ends(fake) == []
        entry.outcome = "3 hidden pages"
        entry.output = "\x1b[32m/admin\x1b[0m\r\n/backup"
    [start], [end] = entries(fake), ends(fake)
    assert {k: v for k, v in start.items() if k not in ("key", "startedAt")} == {
        "tool": "ffuf",
        "target": "app.example",
        "source": "203.0.113.24",
        "tags": ["recon"],
    }
    assert before <= at(start["startedAt"]) <= at(end["endedAt"]) <= datetime.now(UTC)
    assert {k: v for k, v in end.items() if k != "endedAt"} == {
        "outcome": "3 hidden pages",
        "output": "/admin\n/backup",
    }
    assert fake.asked[-1].path == f"/api/v1/engagements/{ENGAGEMENT}/log/centry1x0"


@pytest.mark.parametrize(
    ("problem", "outcome"),
    [
        (ValueError("password=Hunter2"), "Ended with an error: ValueError"),
        (KeyboardInterrupt(), "Stopped before it was done"),
        (SystemExit(0), "Done"),
        (SystemExit(2), "Ended with an error: SystemExit"),
    ],
)
def test_how_it_ended_when_something_goes_wrong(
    engagement: Engagement, fake: Fake, problem: BaseException, outcome: str
) -> None:
    with pytest.raises(type(problem)), engagement.log("ffuf"):
        raise problem
    assert ends(fake)[0]["outcome"] == outcome


def test_what_came_of_it_until_then_is_kept(engagement: Engagement, fake: Fake) -> None:
    with pytest.raises(OSError, match="disk"), engagement.log("ffuf") as entry:
        entry.outcome = "3 hidden pages"
        raise OSError("disk full")
    assert ends(fake)[0]["outcome"] == "3 hidden pages (Ended with an error: OSError)"


def test_nothing_starts_when_it_cant_be_logged(engagement: Engagement, fake: Fake) -> None:
    fake.answers["log-activity"] = lambda _: error(409, "This engagement is closed.")
    started = False
    with pytest.raises(Conflict), engagement.log("ffuf"):
        started = True
    assert not started


def test_an_end_that_cant_be_written(
    engagement: Engagement, fake: Fake, waits: list[float]
) -> None:
    fake.answers["finish-log-entry"] = lambda _: error(503, "Starting")
    with pytest.raises(ServerError), engagement.log("ffuf"):
        pass
    # What went wrong in the block matters more.
    with (
        pytest.warns(FlawtrailWarning, match="doesn't have all of how ffuf ended"),
        pytest.raises(ZeroDivisionError),
        engagement.log("ffuf"),
    ):
        _ = 1 / 0


def test_the_finding_it_led_to(engagement: Engagement, fake: Fake) -> None:
    with engagement.log("ffuf") as entry:
        entry.finding = finding = engagement.findings.create("Anybody can download the backups")
    assert [set(e) for e in ends(fake)] == [{"endedAt", "outcome"}, {"findingId"}]
    assert ends(fake)[1] == {"findingId": finding.id}

    # The one it started with isn't sent again, but can be another one, or none.
    for led_to, sent in ((finding.id, []), ("cother", ["cother"]), (None, [None])):
        fake.asked.clear()
        with engagement.log("ffuf", finding=finding) as entry:
            entry.finding = led_to
        assert entries(fake)[0]["findingId"] == finding.id
        assert [e["findingId"] for e in ends(fake)[1:]] == sent


def test_a_finding_that_cant_be_linked(engagement: Engagement, fake: Fake) -> None:
    def refuse(asked: Asked) -> Any:
        if "findingId" in asked.body:
            return error(400, "findingId: That finding isn't in this engagement.")
        return {"id": "centry1x0"}

    fake.answers["finish-log-entry"] = refuse
    with pytest.raises(BadRequest, match="isn't in this engagement"), engagement.log("ffuf") as e:
        e.finding = "cother"
    # The end is there all the same.
    assert ends(fake)[0]["outcome"] == "Done"


def test_as_a_decorator(engagement: Engagement, fake: Fake) -> None:
    @engagement.log("login check", target="shop.example")
    def check(user: str, *, times: int = 1) -> str:
        """Tries it."""
        if times > 1:
            raise ValueError
        return user.upper()

    assert check.__doc__ == "Tries it."
    assert check("a") == "A"
    assert check("b") == "B"
    with pytest.raises(ValueError):  # noqa: PT011
        check("c", times=2)
    assert len({e["key"] for e in entries(fake)}) == 3
    assert [e["outcome"] for e in ends(fake)] == [
        "Done",
        "Done",
        "Ended with an error: ValueError",
    ]

    with pytest.raises(TypeError, match="Use AsyncFlawtrail"):

        @engagement.log("x")
        async def later() -> None: ...


def test_passwords_are_taken_out(engagement: Engagement, fake: Fake) -> None:
    with engagement.log(
        "curl", command="curl -u admin:Hunter2 x", target="https://a:Hunter2@shop.example"
    ) as entry:
        entry.output = "Set-Cookie: sid=9f8e7d; Path=/"
        entry.outcome = "password=Hunter2"
    engagement.log.add(Activity("mysql", command="mysql -u root -pHunter2", account="a:Hunter2"))
    assert entries(fake)[0]["command"] == "curl -u admin:… x"
    assert entries(fake)[0]["target"] == "https://a:…@shop.example"
    assert ends(fake)[0]["output"] == "Set-Cookie: sid=…; Path=/"
    assert ends(fake)[0]["outcome"] == "password=…"
    assert entries(fake)[1]["command"] == "mysql -u root -p…"


def test_a_text_is_never_longer_than_an_entry_holds() -> None:
    assert log_text("tool", "a  \n b") == "a b"
    assert log_text("command", "a\n\n b ") == "a\n\n b"
    cut = log_text("command", "x" * 5000)
    assert (len(cut), cut[-2:]) == (4000, "x…")
    # An emoji counts as two, and is never cut in half.
    cut = log_text("tool", "🔥" * 60)
    assert len(cut.encode("utf-16-le")) // 2 <= 100
    assert cut == "🔥" * 49 + "…"
    # A password at the edge is taken out before the text is cut.
    assert "Hunter" not in log_text("command", "x" * 3980 + " --password=Hunter2Hunter2")


def test_what_was_done_already(engagement: Engagement, fake: Fake) -> None:
    oslo = timezone(timedelta(hours=1))
    start = datetime(2026, 12, 4, 14, 5, tzinfo=oslo)
    done = [Activity("nmap", started_at=start, key=f"scan-{i}") for i in range(201)]
    logged = engagement.log.add(*done)
    assert (logged.added, len(logged.ids)) == (201, 201)
    assert [len(a.body["entries"]) for a in fake.calls("log-activity")] == [200, 1]
    assert entries(fake)[0] == {
        "key": "scan-0",
        "startedAt": "2026-12-04T13:05:00.000Z",
        "tool": "nmap",
    }
    with pytest.raises(ValueError, match="with its time zone"):
        engagement.log.add(Activity("nmap", started_at=datetime(2026, 12, 4, 14, 5)))


def test_sending_an_entry_again_is_harmless(
    engagement: Engagement, fake: Fake, waits: list[float]
) -> None:
    fake.next = [HANG_UP]
    engagement.log.add(Activity("nmap"))
    first, second = (a.body for a in fake.asked)
    assert first == second
    assert first["entries"][0]["key"]


def test_the_log_comes_page_by_page(engagement: Engagement, fake: Fake) -> None:
    fake.asked.clear()
    example = next(iter(engagement.log.read())).raw

    def pages(asked: Asked) -> dict[str, Any]:
        n = int(asked.query.get("after", 0))
        return {"entries": [{**example, "id": f"e{n}"}], "next": str(n + 1) if n < 2 else None}

    fake.answers["read-log"] = pages
    fake.asked.clear()
    log = engagement.log.read(text="nmap")
    assert fake.asked == []
    assert next(log).id == "e0"
    assert len(fake.asked) == 1
    assert [e.id for e in log] == ["e1", "e2"]
    assert [a.query for a in fake.asked] == [
        {"q": "nmap", "limit": "100"},
        {"q": "nmap", "limit": "100", "after": "1"},
        {"q": "nmap", "limit": "100", "after": "2"},
    ]


def test_finish_an_entry(engagement: Engagement, fake: Fake) -> None:
    entry = next(iter(engagement.log.read()))
    assert entry.own
    when = datetime(2026, 12, 4, 15, tzinfo=UTC)
    entry.finish(outcome="Two web servers", ended_at=when)
    assert ends(fake) == [{"endedAt": "2026-12-04T15:00:00.000Z", "outcome": "Two web servers"}]
    assert (entry.outcome, entry.ended_at) == ("Two web servers", when)
    finding = engagement.findings.get("F-02")
    entry.finish(finding=finding, ended_at=when)
    assert ends(fake)[1] == {"endedAt": "2026-12-04T15:00:00.000Z", "findingId": finding.id}
    assert entry.finding is not None
    assert (entry.finding.id, entry.finding.title) == (finding.id, finding.title)
    entry.finish(finding="cother")
    assert ends(fake)[2]["findingId"] == entry.finding.id == "cother"
    assert (entry.finding.ref, entry.finding.title) == (None, "")
    fake.answers["finish-log-entry"] = lambda _: error(403, "You can only finish your own entries.")
    with pytest.raises(NotAllowed, match="only finish your own"):
        entry.finish()


# Programs

SAY = "import sys; print('open'); print('slow', file=sys.stderr); sys.exit(int(sys.argv[1]))"


def test_run_a_program(engagement: Engagement, fake: Fake) -> None:
    done = engagement.run(
        [sys.executable, "-c", SAY, "3"], tool="nmap", target="10.20.3.14", capture=True
    )
    assert (done.returncode, done.stdout, done.stderr) == (3, "open\n", "slow\n")
    assert entries(fake)[0]["command"].endswith("sys.exit(int(sys.argv[1]))' 3")
    assert ends(fake)[0] | {"endedAt": ""} == {"endedAt": "", "outcome": "Exit code 3"}

    engagement.run([sys.executable, "-c", SAY, "0"], log_output=True)
    assert ends(fake)[1]["output"] == "open\n\nslow"
    assert entries(fake)[1]["tool"].startswith("python")

    asked = engagement.run([sys.executable, "-c", "print(input())"], input="åpen", capture=True)
    assert asked.returncode == 0


def test_a_password_in_a_command_is_in_no_error(engagement: Engagement, fake: Fake) -> None:
    command = [sys.executable, "-c", SAY, "1", "--password", "Hunter2"]
    with pytest.raises(subprocess.CalledProcessError) as failed:
        engagement.run(command, capture=True, check=True)
    slow = [sys.executable, "-c", "import time; time.sleep(9)", "--password", "Hunter2"]
    with pytest.raises(subprocess.TimeoutExpired) as late:
        engagement.run(slow, timeout=0.5)
    for e in (failed.value, late.value):
        assert "--password …" in str(e)
        assert "Hunter2" not in str(e)
    assert ends(fake)[1]["outcome"] == "Stopped after 0.5 seconds"
    assert "Hunter2" not in str(entries(fake))


def test_a_program_that_isnt_there(engagement: Engagement, fake: Fake) -> None:
    with pytest.raises(FileNotFoundError):
        engagement.run(["no-such-program-here"])
    assert ends(fake)[0]["outcome"] == "Ended with an error: FileNotFoundError"
    with pytest.raises(TypeError, match="as a list"):
        engagement.run("nmap -sV 10.20.3.14")


# The same with await, where waiting is another thing


def test_async(fake: Fake) -> None:
    async def work() -> None:
        async with AsyncFlawtrail(fake.url, TOKEN) as ft:
            engagement = await ft.engagements.get(ENGAGEMENT)

            async with engagement.log("ffuf") as entry:
                entry.outcome = "3 hidden pages"
                entry.finding = await engagement.findings.create("Open backups")
            assert ends(fake)[-2]["outcome"] == "3 hidden pages"
            assert ends(fake)[-1] == {"findingId": entry.finding.id}

            @engagement.log("login check")
            async def check(user: str) -> str:
                await asyncio.sleep(0)
                return user.upper()

            assert list(await asyncio.gather(check("a"), check("b"))) == ["A", "B"]
            assert len({e["key"] for e in entries(fake)}) == 3

            with pytest.raises(TypeError, match="isn't an async function"):
                engagement.log("x")(lambda: None)  # type: ignore[arg-type, return-value]

            command = [sys.executable, "-c", SAY, "3"]
            done = await engagement.run(command, capture=True)
            assert (done.returncode, done.stdout, done.stderr) == (3, "open\n", "slow\n")
            echo = [sys.executable, "-c", "print(input())"]
            assert (await engagement.run(echo, input="x", capture=True)).stdout == "x\n"
            with pytest.raises(subprocess.TimeoutExpired):
                await engagement.run(
                    [sys.executable, "-c", "import time; time.sleep(30)"], timeout=0.3
                )

    asyncio.run(work())


def test_async_and_stopped_halfway(fake: Fake) -> None:
    async def work() -> None:
        async with AsyncFlawtrail(fake.url, TOKEN) as ft:
            engagement = await ft.engagements.get(ENGAGEMENT)
            slow = [sys.executable, "-c", "import time; time.sleep(30)"]
            task = asyncio.create_task(engagement.run(slow))
            await asyncio.sleep(1)
            assert entries(fake)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            assert ends(fake)[0]["outcome"] == "Stopped before it was done"

    started = datetime.now(UTC)
    asyncio.run(work())
    assert datetime.now(UTC) - started < timedelta(seconds=15)
