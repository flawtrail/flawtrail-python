"""Turns a CSV file into findings. Run it again with the same file and nothing comes twice.

    python csv_to_findings.py PT-26-014 findings.csv

The first line of the file has the names of the columns. ``title`` is needed. ``severity``,
``affected`` (separated by spaces), ``cwe``, ``system`` (its key, such as PAY), ``description``,
``impact``, ``steps`` and ``recommendation`` are used when they are there.

Set FLAWTRAIL_URL and FLAWTRAIL_TOKEN first.
"""

import csv
import sys

from flawtrail import Flawtrail, FlawtrailError


def main(code: str, path: str) -> int:
    problems = 0
    # utf-8-sig: Excel puts a mark at the start of the file.
    with Flawtrail() as ft, open(path, encoding="utf-8-sig", newline="") as file:
        engagement = ft.engagements.get(code)
        for line, row in enumerate(csv.DictReader(file), start=2):
            title = (row.get("title") or "").strip()
            if not title:
                print(f"Line {line} has no title, so it was left out.", file=sys.stderr)
                problems += 1
                continue
            try:
                finding = engagement.findings.create(
                    title,
                    severity=(row.get("severity") or "").strip().lower() or None,
                    affected=(row.get("affected") or "").split(),
                    cwe=row.get("cwe") or None,
                    system=row.get("system") or None,
                    description=row.get("description") or None,
                    impact=row.get("impact") or None,
                    steps=row.get("steps") or None,
                    recommendation=row.get("recommendation") or None,
                    # What makes it the same one the next time.
                    fingerprint=f"csv:{title.lower()}"[:128],
                )
            except FlawtrailError as e:
                print(f"Line {line}, {title}: {e}", file=sys.stderr)
                problems += 1
                continue
            print(f"{title}: {finding.message}")
    return 1 if problems else 0


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("Usage: python csv_to_findings.py <engagement> <file.csv>")
    try:
        sys.exit(main(sys.argv[1], sys.argv[2]))
    except FlawtrailError as e:
        sys.exit(str(e))
