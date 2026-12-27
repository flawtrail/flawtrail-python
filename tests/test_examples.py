"""The examples run, against the made-up Flawtrail."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

import fake as f
from fake import Fake, error

EXAMPLES = Path(__file__).parent.parent / "examples"


def run(fake: Fake, name: str, *words: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(EXAMPLES / name), *words],
        env={
            **os.environ,
            "FLAWTRAIL_URL": fake.url,
            "FLAWTRAIL_TOKEN": f.TOKEN,
            "PYTHONIOENCODING": "utf-8",
        },
        capture_output=True,
        encoding="utf-8",
        timeout=60,
        check=False,
    )


def test_csv_to_findings(fake: Fake, tmp_path: Path) -> None:
    done = run(fake, "csv_to_findings.py", "PT-26-014", str(EXAMPLES / "findings.csv"))
    assert (done.returncode, done.stderr) == (0, "")
    assert len(done.stdout.splitlines()) == 2
    first, second = (a.body for a in fake.calls("submit-finding"))
    assert first["severity"] == "high"
    assert first["fingerprint"] == "csv:any customer can read the orders of others"
    assert second["affected"] == ["https://shop.example/login", "https://shop.example/admin"]

    own = tmp_path / "own.csv"
    own.write_text("title,severity\n,high\nIDOR,huge\n", encoding="utf-8-sig")
    done = run(fake, "csv_to_findings.py", "PT-26-014", str(own))
    assert done.returncode == 1
    assert "Line 2 has no title" in done.stderr
    assert "Line 3, IDOR: severity: 'huge' is not one of" in done.stderr


def test_add_proof(fake: Fake, tmp_path: Path) -> None:
    (tmp_path / "shot.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    (tmp_path / "nmap.txt").write_text("22/tcp open")
    files = [str(tmp_path / name) for name in ("shot.png", "nmap.txt")]
    done = run(fake, "add_proof.py", "PT-26-014", "F-02", *files)
    assert (done.returncode, done.stderr) == (0, "")
    assert "has 1 pieces of proof:\n- A forged callback is accepted (http)" in done.stdout
    sent = [a.body["evidence"][0] for a in fake.calls("add-evidence")]
    assert [(s["kind"], s["caption"]) for s in sent] == [
        ("image", "See shot.png"),
        ("text", "See nmap.txt"),
    ]


def test_in_ci(fake: Fake, tmp_path: Path) -> None:
    results = tmp_path / "found.jsonl"
    scanner = [sys.executable, "-c", "import sys; open(sys.argv[1], 'w').write('{}')"]
    words = ["PT-26-014", "shop.example", str(results), "--", *scanner, str(results)]
    done = run(fake, "in_ci.py", *words, "--token", "t-12345")
    assert (done.returncode, done.stderr) == (0, "")
    assert "12 new, 3 seen before, 1 left out." in done.stdout
    [started] = fake.calls("log-activity")
    assert started.body["entries"][0]["command"].endswith("--token …")
    assert started.body["entries"][0]["tags"] == ["ci"]
    assert fake.calls("finish-log-entry")[0].body["outcome"] == "Exit code 0"

    fails = run(fake, "in_ci.py", *words[:4], sys.executable, "-c", "raise SystemExit(4)")
    assert fails.returncode == 4
    assert len(fake.calls("import-scan")) == 1


@pytest.mark.parametrize("name", ["csv_to_findings.py", "add_proof.py", "in_ci.py"])
def test_how_to_use_them(fake: Fake, name: str) -> None:
    done = run(fake, name)
    assert done.returncode == 1
    assert done.stderr.startswith(f"Usage: python {name} <engagement>")


def test_an_error_says_what_to_do(fake: Fake) -> None:
    fake.answers["list-engagements"] = lambda _: error(401, "That token is unknown.")
    done = run(fake, "add_proof.py", "PT-26-014", "F-02", "shot.png")
    assert done.returncode == 1
    assert done.stderr.strip() == (
        "That token is unknown. (401, GET /api/v1/engagements) "
        "Make a new one in Flawtrail, under Settings, Agents and tokens."
    )
