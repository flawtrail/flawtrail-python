"""Makes the sync client from the async one, so that they never differ.

There is no parser and nothing to learn: these words are replaced in the files of ``_async``, and
the result goes to ``_sync``. What really differs, such as waiting, is written by hand in
``_run_async.py`` and ``_run_sync.py``.

    python scripts/make_sync.py           writes the files
    python scripts/make_sync.py --check   only says whether they are as they should be
"""

import sys
from pathlib import Path

PACKAGE = Path(__file__).parent.parent / "src" / "flawtrail"
WORDS = [
    ("async def ", "def "),
    ("async with ", "with "),
    ("async for ", "for "),
    ("await ", ""),
    ("Awaitable[R]", "R"),
    ("AsyncIterator, Awaitable, Callable, Iterable", "Callable, Iterable, Iterator"),
    ("_run_async", "_run_sync"),
    ("__aenter__", "__enter__"),
    ("__aexit__", "__exit__"),
    ("aclose", "close"),
    # AsyncFlawtrail, AsyncEngagement, httpx.AsyncClient
    ("Async", ""),
]
FIRST_LINE = (
    "# Made from _async/{name} by scripts/make_sync.py. Change that one, and run it again.\n"
)


def made_from(source: Path) -> str:
    text = source.read_text(encoding="utf-8")
    for word, instead in WORDS:
        text = text.replace(word, instead)
    return FIRST_LINE.format(name=source.name) + text


def main() -> int:
    wrong = []
    for source in sorted((PACKAGE / "_async").glob("*.py")):
        target = PACKAGE / "_sync" / source.name
        text = made_from(source)
        if target.exists() and target.read_text(encoding="utf-8") == text:
            continue
        wrong.append(source.name)
        if "--check" not in sys.argv:
            target.write_text(text, encoding="utf-8", newline="\n")
    if wrong and "--check" in sys.argv:
        print(f"Run python scripts/make_sync.py: {', '.join(wrong)} changed in _async.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
