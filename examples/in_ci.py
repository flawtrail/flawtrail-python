"""For a pipeline: runs a scanner, writes that in the activity log, and hands in what it found.

    python in_ci.py PT-26-014 shop.example found.jsonl -- \\
        nuclei -u https://shop.example -jsonl -o found.jsonl

What stands after -- is run as it is, and has to write its results to the file that you name. The
pipeline fails when the scanner does, or when its results can't be handed in. Set FLAWTRAIL_URL and
FLAWTRAIL_TOKEN as secrets of the pipeline.
"""

import os
import sys

from flawtrail import Flawtrail, FlawtrailError


def main(code: str, target: str, results: str, command: list[str]) -> int:
    with Flawtrail() as ft:
        engagement = ft.engagements.get(code)
        if not engagement.accepts_submissions:
            print(f"{engagement.code} takes no work now: it is {engagement.status}.")
            return 1
        done = engagement.run(
            command,
            target=target,
            description=f"In the pipeline {os.environ.get('GITHUB_WORKFLOW', 'on this computer')}",
            tags=["ci"],
        )
        if done.returncode:
            return done.returncode
        scan = engagement.import_scan(results)
        known = scan.updated + scan.unchanged
        print(f"{scan.created} new, {known} seen before, {scan.skipped} left out.")
        for warning in scan.warnings:
            print(warning)
    return 0


if __name__ == "__main__":
    if len(sys.argv) < 6 or sys.argv[4] != "--":
        sys.exit("Usage: python in_ci.py <engagement> <target> <results file> -- <command> …")
    try:
        sys.exit(main(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[5:]))
    except FlawtrailError as e:
        sys.exit(str(e))
