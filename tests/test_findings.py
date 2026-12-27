from __future__ import annotations

from pathlib import Path

import pytest

import fake as f
from fake import Fake
from flawtrail import Engagement, Flawtrail, FlawtrailError, Proof

PNG = b"\x89PNG\r\n\x1a\n and the rest"
PDF = b"%PDF-1.7 and the rest"


def test_an_engagement_by_its_code_and_by_its_id(ft: Flawtrail, fake: Fake) -> None:
    by_code = ft.engagements.get("pt-26-014")
    assert [a.operation for a in fake.asked] == ["list-engagements", "get-engagement"]
    assert by_code.in_scope[0].value == "https://api.example.com"
    assert by_code.start_date is not None
    assert by_code.start_date.year == 2026
    assert by_code.known_findings[0].ref == "F-02"
    fake.asked.clear()
    assert ft.engagements.get(f.ENGAGEMENT) == by_code
    assert [a.operation for a in fake.asked] == ["get-engagement"]
    with pytest.raises(FlawtrailError, match="no engagement 'PT-1' that you can reach"):
        ft.engagements.get("PT-1")


def test_a_finding_by_its_number(engagement: Engagement, fake: Fake) -> None:
    assert engagement.findings.get("f-02").id == f.FINDING
    assert engagement.findings.get(f.FINDING).ref == "F-02"
    with pytest.raises(FlawtrailError, match="no F-99"):
        engagement.findings.get("F-99")


def test_hand_in_a_finding_with_proof(engagement: Engagement, fake: Fake, tmp_path: Path) -> None:
    shot = tmp_path / "shot.png"
    shot.write_bytes(PNG)
    finding = engagement.findings.create(
        "Any customer can read the orders of others",
        severity="high",
        affected="GET /api/orders/{id}",
        evidence=[shot, Proof.http("GET /api/orders/7 HTTP/1.1", caption="Of somebody else")],
    )
    assert (finding.state, finding.ref, finding.merged) == ("triage", None, False)
    assert finding.message.startswith("Submitted to the triage queue")
    # The text as a list of one, and only what was given.
    assert fake.calls("submit-finding")[0].body == {
        "title": "Any customer can read the orders of others",
        "severity": "high",
        "affected": ["GET /api/orders/{id}"],
        "evidence": [
            {
                "kind": "image",
                "caption": "",
                "fileId": "cfile1",
                "fileName": "shot.png",
                "internal": False,
            },
            {
                "kind": "http",
                "caption": "Of somebody else",
                "request": "GET /api/orders/7 HTTP/1.1",
                "internal": False,
            },
        ],
    }
    assert fake.files == [PNG]

    finding.evidence.add(str(shot), caption="The order", internal=True, affected=["shop.example"])
    added = fake.calls("add-evidence")[0]
    assert added.path == f"/api/v1/findings/{finding.id}/evidence"
    assert added.body["affected"] == ["shop.example"]
    assert added.body["evidence"][0] | {"fileId": ""} == {
        "kind": "image",
        "caption": "The order",
        "fileId": "",
        "fileName": "shot.png",
        "internal": True,
    }


def test_the_proof_on_a_finding_is_a_list_you_can_add_to(ft: Flawtrail, fake: Fake) -> None:
    finding = ft.findings.get(f.FINDING)
    assert [e.caption for e in finding.evidence] == ["A forged callback is accepted"]
    assert finding.evidence[0].kind == "http"
    assert len(finding.evidence) == 1
    finding.evidence.add(Proof.note("Also in the test environment"))
    assert fake.calls("add-evidence")[0].body["evidence"][0]["body"].startswith("Also")
    with pytest.raises(ValueError, match="Give a file"):
        finding.evidence.add()


def test_what_a_file_is_follows_from_what_is_in_it(
    ft: Flawtrail, tmp_path: Path, fake: Fake
) -> None:
    def kind(name: str, data: bytes) -> dict[str, object]:
        (tmp_path / name).write_bytes(data)
        ft.findings.get(f.FINDING).evidence.add(tmp_path / name)
        body: dict[str, object] = fake.calls("add-evidence")[-1].body["evidence"][0]
        return body

    assert kind("a.txt", PDF)["kind"] == "file"
    assert kind("b.txt", b"RIFF\x00\x00\x00\x00WEBPVP8 ")["kind"] == "image"
    text = kind("nmap.txt", "22/tcp åpen".encode())
    assert text == {
        "kind": "text",
        "caption": "nmap.txt",
        "body": "22/tcp åpen",
        "internal": False,
    }
    # What > makes in Windows PowerShell.
    assert kind("ps.txt", "åpen".encode("utf-16"))["body"] == "åpen"
    with pytest.raises(FlawtrailError, match="isn't text in UTF-8"):
        kind("c.bin", b"\x00\x01\x02")
    with pytest.raises(FlawtrailError, match="isn't text in UTF-8"):
        kind("latin.txt", "åpen".encode("latin-1"))
    with pytest.raises(FlawtrailError, match="is empty"):
        kind("empty.txt", b" \n")
    with pytest.raises(FlawtrailError, match="65,536 characters"):
        kind("long.txt", b"x" * 65_537)
    with pytest.raises(FileNotFoundError):
        ft.findings.get(f.FINDING).evidence.add(tmp_path / "nowhere.png")


def test_a_file_that_is_too_large_isnt_sent(ft: Flawtrail, tmp_path: Path, fake: Fake) -> None:
    large = tmp_path / "large.png"
    with large.open("wb") as file:
        file.write(PNG)
        file.truncate(25 * 1024 * 1024 + 1)
    with pytest.raises(FlawtrailError, match=r"large\.png is larger than 25 MB"):
        ft.upload(large)
    assert fake.asked == []


def test_a_file_goes_where_the_key_goes(ft: Flawtrail, fake: Fake) -> None:
    # The server calls itself https://other.example here.
    sent = ft.upload(PNG)
    assert (sent.kind, sent.file_id) == ("image", "cfile1")
    assert fake.asked[-1].path == "/api/uploads"
    assert fake.asked[-1].headers["authorization"] == "Bearer a-pass"


def test_import_a_scan(engagement: Engagement, fake: Fake, tmp_path: Path) -> None:
    export = tmp_path / "scan.jsonl"
    export.write_text('{"info": "å"}', encoding="utf-16")
    result = engagement.import_scan(export)
    assert (result.created, result.tool) == (12, "nuclei")
    assert fake.calls("import-scan")[0].body == {
        "fileName": "scan.jsonl",
        "content": '{"info": "å"}',
        "includeInformational": False,
    }


def test_a_tool_that_asks_first(ft: Flawtrail, fake: Fake) -> None:
    assert ft.tools.use("jira_find_issue", finding="cm0").answer["issue"] == "PAY-81"
    waiting = {
        "requestId": "cm0",
        "state": "waiting",
        "replaced": False,
        "message": "Nothing has been done yet.",
    }
    fake.answers["use-tool"] = lambda _: (202, {}, waiting)
    asked = ft.tools.use("jira_comment", finding="cm0", text="Still open")
    assert (asked.answer, asked.request_id, asked.state) == (None, "cm0", "waiting")
