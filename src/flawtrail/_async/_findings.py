from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, overload

from .._errors import FlawtrailError
from .._inputs import FindingState, ProofLike, Severity, Text, filled, proofs, texts
from .._models import (
    AddedEvidence,
    EvidenceItem,
    FindingFields,
    KnownFindingFields,
    ListedFindingFields,
    SubmittedFindingFields,
    read,
    read_all,
)
from .._wire import part
from ._api import AsyncApi


class AsyncAddEvidence:
    """Where proof for a finding goes."""

    def __init__(self, api: AsyncApi, finding_id: str) -> None:
        self._api = api
        self._finding_id = finding_id

    async def add(
        self,
        *proof: ProofLike,
        caption: str = "",
        internal: bool = False,
        affected: str | Iterable[str] = (),
    ) -> AddedEvidence:
        """Adds proof to the finding: paths of files, or what ``Proof`` makes.

        ``caption`` and ``internal`` are for what you give as a path. ``affected`` adds targets to
        the finding. Up to ten pieces at a time.
        """
        if not proof:
            raise ValueError("Give a file or a piece of proof, such as add('shot.png').")
        evidence = await self._api.send_proof(proofs(proof, caption=caption, internal=internal))
        body = filled({"evidence": evidence, "affected": texts(affected)})
        path = f"/findings/{part(self._finding_id)}/evidence"
        return read(AddedEvidence, await self._api.post(path, body))


class AsyncEvidence(AsyncAddEvidence, Sequence[EvidenceItem]):
    """The proof on a finding, by name, as it was when you read the finding."""

    def __init__(self, api: AsyncApi, finding_id: str, items: list[EvidenceItem]) -> None:
        super().__init__(api, finding_id)
        self._items = items

    @overload
    def __getitem__(self, index: int) -> EvidenceItem: ...
    @overload
    def __getitem__(self, index: slice) -> list[EvidenceItem]: ...
    def __getitem__(self, index: int | slice) -> EvidenceItem | list[EvidenceItem]:
        return self._items[index]

    def __len__(self) -> int:
        return len(self._items)

    def __iter__(self) -> Iterator[EvidenceItem]:
        return iter(self._items)

    def __repr__(self) -> str:
        return repr(self._items)


@dataclass(kw_only=True)
class AsyncFinding(FindingFields):
    """One finding, with its text as Markdown."""

    _api: AsyncApi = field(repr=False, compare=False)

    @property
    def evidence(self) -> AsyncEvidence:
        """Its proof. ``evidence.add("shot.png")`` adds more."""
        return AsyncEvidence(self._api, self.id, self.evidence_items)

    async def read(self) -> AsyncFinding:
        """The finding as it is now."""
        return await AsyncAllFindings(self._api).get(self.id)


@dataclass(kw_only=True)
class AsyncListedFinding(ListedFindingFields):
    """A finding in a list. ``read()`` gives all of it."""

    _api: AsyncApi = field(repr=False, compare=False)

    @property
    def evidence(self) -> AsyncAddEvidence:
        return AsyncAddEvidence(self._api, self.id)

    async def read(self) -> AsyncFinding:
        return await AsyncAllFindings(self._api).get(self.id)


@dataclass(kw_only=True)
class AsyncKnownFinding(KnownFindingFields):
    """What an engagement says about a finding it already has. ``read()`` gives all of it."""

    _api: AsyncApi = field(repr=False, compare=False)

    @property
    def evidence(self) -> AsyncAddEvidence:
        return AsyncAddEvidence(self._api, self.id)

    async def read(self) -> AsyncFinding:
        return await AsyncAllFindings(self._api).get(self.id)


@dataclass(kw_only=True)
class AsyncSubmittedFinding(SubmittedFindingFields):
    """What became of a finding you handed in. ``read()`` gives all of it."""

    _api: AsyncApi = field(repr=False, compare=False)

    @property
    def evidence(self) -> AsyncAddEvidence:
        return AsyncAddEvidence(self._api, self.id)

    async def read(self) -> AsyncFinding:
        return await AsyncAllFindings(self._api).get(self.id)


class AsyncAllFindings:
    """Findings by their ID, in any engagement you can reach."""

    def __init__(self, api: AsyncApi) -> None:
        self._api = api

    async def get(self, id: str) -> AsyncFinding:
        return read(AsyncFinding, await self._api.get(f"/findings/{part(id)}"), _api=self._api)


class AsyncFindings:
    """The findings of an engagement."""

    def __init__(self, api: AsyncApi, engagement_id: str) -> None:
        self._api = api
        self._path = f"/engagements/{part(engagement_id)}/findings"

    async def list(self, state: FindingState | None = None) -> list[AsyncListedFinding]:
        """All of them, or those in one state, such as ``triage``."""
        rows = await self._api.get(self._path, {"state": state})
        return read_all(AsyncListedFinding, rows, _api=self._api)

    async def get(self, which: str) -> AsyncFinding:
        """One finding, by its number, such as F-02, or its ID."""
        if not which.upper().startswith("F-"):
            return await AsyncAllFindings(self._api).get(which)
        for row in await self.list():
            if row.ref and row.ref.upper() == which.upper():
                return await row.read()
        raise FlawtrailError(f"There is no {which} in this engagement. findings.list() has them.")

    async def create(
        self,
        title: str,
        *,
        severity: Severity | None = None,
        cvss_vector: str | None = None,
        cwe: str | int | None = None,
        owasp: str | None = None,
        system: str | None = None,
        affected: str | Iterable[str] = (),
        references: str | Iterable[str] = (),
        fields: Mapping[str, str | int | float | bool] | None = None,
        description: Text | None = None,
        impact: Text | None = None,
        steps: Text | None = None,
        recommendation: Text | None = None,
        evidence: ProofLike | Iterable[ProofLike] = (),
        fingerprint: str | None = None,
        template_id: str | None = None,
    ) -> AsyncSubmittedFinding:
        """Hands in a finding. It waits in triage, or is your own draft when you write in your name.

        ``fingerprint`` stays the same for the same problem: the second time, what is new is added
        to the finding there is. Without ``severity`` it follows from the CVSS vector. ``system``
        is the key or the name of one, and is needed when the engagement has several. When two have
        the same name, give the key. ``fields`` has what the engagement also wants filled in, by
        key: see ``finding_fields``. A template fills in what you leave out.
        """
        body = {
            "title": title,
            "severity": severity,
            "cvssVector": cvss_vector,
            "cwe": cwe,
            "owasp": owasp,
            "system": system,
            "affected": texts(affected),
            "references": texts(references),
            "fields": fields,
            "description": description,
            "impact": impact,
            "steps": steps,
            "recommendation": recommendation,
            "evidence": await self._api.send_proof(proofs(evidence)),
            "fingerprint": fingerprint,
            "templateId": template_id,
        }
        answer: Any = await self._api.post(self._path, filled(body))
        return read(AsyncSubmittedFinding, answer, _api=self._api)
