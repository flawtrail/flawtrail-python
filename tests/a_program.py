"""Another program that uses the same sign-in, for test_sign_in.py: python a_program.py <address>
<file with the keys> <how many requests>
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from flawtrail import Flawtrail


class InAFile:
    """Keeps made-up keys in a file. Never do this with real ones."""

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)

    def _all(self) -> dict[str, str]:
        found: dict[str, str] = {}
        if self._path.exists():
            found = json.loads(self._path.read_text())
        return found

    def get(self, name: str) -> str | None:
        return self._all().get(name)

    def set(self, name: str, value: str) -> None:
        self._path.write_text(json.dumps({**self._all(), name: value}))

    def delete(self, name: str) -> None:
        self._path.write_text(json.dumps({k: v for k, v in self._all().items() if k != name}))


if __name__ == "__main__":
    url, keys, times = sys.argv[1:]
    with Flawtrail.sign_in(url, remember=InAFile(keys), browser=False) as ft:
        for _ in range(int(times)):
            print(ft.me().name)
