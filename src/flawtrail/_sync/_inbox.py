# Made from _async/_inbox.py by scripts/make_sync.py. Change that one, and run it again.
from __future__ import annotations

from collections.abc import Iterable
from typing import Literal

from .._inputs import ProofLike, Severity, Text, filled, proofs, texts
from .._models import Report, SentReport, read, read_all
from ._api import Api


class Inbox:
    """The shared inbox, for something you came across but can't place."""

    def __init__(self, api: Api) -> None:
        self._api = api

    def report(
        self,
        title: str,
        *,
        hint: str | None = None,
        severity: Severity | None = None,
        cvss_vector: str | None = None,
        cwe: str | int | None = None,
        owasp: str | None = None,
        system: str | None = None,
        affected: str | Iterable[str] = (),
        references: str | Iterable[str] = (),
        description: Text | None = None,
        impact: Text | None = None,
        steps: Text | None = None,
        recommendation: Text | None = None,
        evidence: ProofLike | Iterable[ProofLike] = (),
        fingerprint: str | None = None,
    ) -> SentReport:
        """Reports it. A person gives it an engagement and a system, or dismisses it.

        ``hint`` is where you came across it and who might own it, and ``system`` which system you
        think it is, by key, name or address: a guess is fine. With the same ``fingerprint`` it
        adds to your report.
        """
        body = {
            "title": title,
            "hint": hint,
            "severity": severity,
            "cvssVector": cvss_vector,
            "cwe": cwe,
            "owasp": owasp,
            "system": system,
            "affected": texts(affected),
            "references": texts(references),
            "description": description,
            "impact": impact,
            "steps": steps,
            "recommendation": recommendation,
            "evidence": self._api.send_proof(proofs(evidence)),
            "fingerprint": fingerprint,
        }
        return read(SentReport, self._api.post("/inbox", filled(body)))

    def list(
        self, state: Literal["waiting", "accepted", "dismissed"] | None = None
    ) -> list[Report]:
        """What you reported, and what came of it."""
        return read_all(Report, self._api.get("/inbox", {"state": state}))
