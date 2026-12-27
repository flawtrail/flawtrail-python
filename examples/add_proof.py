"""Adds proof to a finding: screenshots, PDFs, and text such as the output of a tool.

    python add_proof.py PT-26-014 F-02 shot.png nmap.txt

With FLAWTRAIL_TOKEN set it uses that. Otherwise your browser opens, once, and you can let it write
in your name: then it can add proof to every finding you may edit.
"""

import os
import sys

from flawtrail import Flawtrail, FlawtrailError


def connect() -> Flawtrail:
    if "FLAWTRAIL_TOKEN" in os.environ:
        return Flawtrail()
    return Flawtrail.sign_in(app="Add proof", write_in_my_name=True)


def main(code: str, which: str, *files: str) -> None:
    with connect() as ft:
        finding = ft.engagements.get(code).findings.get(which)
        for file in files:
            finding.evidence.add(file, caption=f"See {os.path.basename(file)}")
        finding = finding.read()
        print(f"{finding.title} has {len(finding.evidence)} pieces of proof:")
        for item in finding.evidence:
            print(f"- {item.caption} ({item.kind})")


if __name__ == "__main__":
    if len(sys.argv) < 4:
        sys.exit("Usage: python add_proof.py <engagement> <finding> <file> …")
    try:
        main(*sys.argv[1:])
    except FlawtrailError as e:
        sys.exit(str(e))
