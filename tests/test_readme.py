"""What README.md says is true."""

from __future__ import annotations

import ast
import asyncio
import inspect
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from fake import ENGAGEMENT, TOKEN, Fake
from flawtrail import Activity, Flawtrail, without_secrets

README = (Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")
BLOCKS = re.findall(r"```python\n(.*?)```", README, re.DOTALL)


@pytest.mark.parametrize("block", BLOCKS, ids=lambda b: b.split("\n", 1)[0])
def test_the_code_runs(
    block: str, fake: Fake, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    (tmp_path / "shot.png").write_bytes(b"\x89PNG\r\n\x1a\n")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("FLAWTRAIL_URL", fake.url)
    monkeypatch.setenv("FLAWTRAIL_TOKEN", TOKEN)
    monkeypatch.setattr(Flawtrail, "sign_in", lambda url, **_: Flawtrail(url, TOKEN))
    names: dict[str, Any] = {
        "Activity": Activity,
        "Flawtrail": Flawtrail,
        "command": "ffuf -u https://shop.example/FUZZ",
        "engagement": Flawtrail().engagements.get(ENGAGEMENT),
        "output": "open",
        "request": "GET / HTTP/1.1",
        "response": "HTTP/1.1 200 OK",
        "then": datetime.now(timezone.utc),
        "url": fake.url,
        "yesterday": datetime.now(timezone.utc) - timedelta(days=1),
    }
    code = block.replace("https://pentest.example.com", fake.url).replace(
        '["nmap", "-sV", "10.20.3.14"]', repr([sys.executable, "-c", "0"])
    )
    run = eval(compile(code, "README.md", "exec", ast.PyCF_ALLOW_TOP_LEVEL_AWAIT), names)
    if inspect.iscoroutine(run):
        asyncio.run(run)


def test_what_it_says_is_taken_out() -> None:
    listed = README.split("These are found")[1].split("They only find")[0]
    assert "-p" in listed
    for text in (
        "x --password Hunter2",
        "x --token=Hunter2",
        "x --secret Hunter2",
        "x --api-key Hunter2",
        "xfreerdp /u:a /p:Hunter2",
        "nxc smb x -u a -p Hunter2",
        "mysql -pHunter2",
        "evil-winrm -i x -p Hunter2",
        "curl -u name:Hunter2 x",
        "secretsdump.py corp/name:Hunter2@10.0.0.1",
        "https://name:Hunter2@host",
        "Authorization: Bearer Hunter2",
        "Cookie: sid=Hunter2",
        "Set-Cookie: sid=Hunter2; Path=/",
        "X-Api-Key: Hunter2",
        "curl -b sid=Hunter2 x",
        "https://x.example/?access_token=Hunter2",
        '{"password": "Hunter2"}',
    ):
        clean = without_secrets(text)
        assert "Hunter2" not in clean.text, text
        assert clean.found
