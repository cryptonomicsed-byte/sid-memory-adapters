"""The memory part of a SID draft, and who may change it (handoff §26 steps 4-5).

A SID certificate carries only a sealed locator and a Merkle root for memory
(spec §4.5 of sid/0.1: "a reference, a root and a glyph; never the memory
itself"). :class:`SidDraft` holds exactly those two values plus the public key
fingerprint they were made under.

Rule implemented here: once the memory reference is sealed into the draft at
birth, changing any of it (locator, root, key identity) is an authorized change
and needs the :class:`KeyBoundary` that made it. Routine memory writes do not go
through the draft at all (§26: "never requires a new SID version"), so they never
need authorization and never change the draft.

This module is a reconstruction. The file is not in the repository's history (one
commit, which imports it without including it); the rules are taken from the docstrings in
``interface.py``, ``keys.py`` and ``seal.py``. Anything beyond them is marked below.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from .interface import MemoryProvider, MemoryRoot, Namespace, SealedLocator
from .keys import KeyBoundary

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX16 = re.compile(r"^[0-9a-f]{16}$")

#: Fields of the draft whose change is an authorized change once the draft is sealed.
AUTHORIZED_FIELDS = ("locator", "namespace_root", "key_fingerprint")


class DraftError(ValueError):
    """The draft is malformed or used out of order."""


class UnauthorizedUpdate(PermissionError):
    """A sealed draft was changed without the boundary key that made it."""


def requires_authorized_update(field_name: str, *, sealed: bool = True) -> bool:
    """Does changing ``field_name`` of a draft need authorization?

    Before the draft is sealed (birth in progress) nothing does. After it is
    sealed, the locator, the namespace root and the key fingerprint do. An
    unknown field name is an error, not "no".
    """
    if field_name not in AUTHORIZED_FIELDS:
        raise DraftError(f"unknown draft field: {field_name!r}")
    return bool(sealed)


@dataclass
class SidDraft:
    """Memory reference of a SID draft: sealed locator, memory root, key identity."""

    sid_id: str
    owner_id: str
    agent_id: str
    locator: str | None = None
    namespace_root: str | None = None
    key_fingerprint: str | None = None
    sealed: bool = field(default=False)

    # ── birth ────────────────────────────────────────────────────────────────
    @classmethod
    def birth(cls, sid_id: str, provider: MemoryProvider, ns: Namespace) -> "SidDraft":
        """Steps 4-5: take the namespace's current root and sealed locator and seal
        them into a new draft. ``sid_id`` is the SID the memory belongs to; the
        provider's agent id must be the same, so a locator cannot be recorded in
        someone else's certificate."""
        if not isinstance(sid_id, str) or not sid_id:
            raise DraftError("sid_id is required")
        if ns.agent_id != sid_id:
            raise DraftError(f"namespace belongs to agent {ns.agent_id!r}, not {sid_id!r}")
        draft = cls(
            sid_id=sid_id,
            owner_id=ns.owner_id,
            agent_id=ns.agent_id,
            locator=provider.sealed_locator(ns).payload,
            namespace_root=provider.memory_root(ns).root,
            key_fingerprint=ns.fingerprint,
        )
        draft.validate()
        draft.sealed = True
        return draft

    # ── checks ───────────────────────────────────────────────────────────────
    def validate(self) -> None:
        if self.locator is not None:
            SealedLocator(self.locator)  # raises ValueError if not sidmem/v1
        if self.namespace_root is not None:
            MemoryRoot(self.namespace_root)  # raises ValueError if not 64-hex
        if self.key_fingerprint is not None and not _HEX16.match(self.key_fingerprint):
            raise DraftError("key_fingerprint must be 16 lowercase hex characters")

    def _authorize(self, boundary: KeyBoundary | None) -> None:
        if boundary is None or not isinstance(boundary, KeyBoundary):
            raise UnauthorizedUpdate("a sealed draft can only change with its key boundary")
        if boundary.fingerprint(self.owner_id, self.agent_id) != self.key_fingerprint:
            raise UnauthorizedUpdate("key boundary does not match the draft's key identity")

    # ── changes ──────────────────────────────────────────────────────────────
    def update(
        self,
        *,
        locator: str | None = None,
        namespace_root: str | None = None,
        authorization: KeyBoundary | None = None,
    ) -> "SidDraft":
        """Change the locator and/or the root of a sealed draft.

        The key fingerprint cannot be changed here: a different key identity is a
        different namespace owner, which is a new draft, not an update.
        Returns self so calls chain.
        """
        if locator is None and namespace_root is None:
            raise DraftError("nothing to update")
        if self.sealed:
            self._authorize(authorization)
        new_locator = self.locator if locator is None else locator
        new_root = self.namespace_root if namespace_root is None else namespace_root
        candidate = SidDraft(
            self.sid_id, self.owner_id, self.agent_id, new_locator, new_root, self.key_fingerprint, self.sealed
        )
        candidate.validate()  # nothing is applied if the new values are malformed
        self.locator, self.namespace_root = new_locator, new_root
        return self

    # ── output ───────────────────────────────────────────────────────────────
    def to_memory_section(self, *, include_locator: bool = True) -> dict[str, Any]:
        """The ``memory`` object for the SID document (spec §4.5).

        Null stays null: a value that was never set is ``None``, never a made-up
        default. Pass ``include_locator=False`` for public announcements; the
        spec says the locator is omitted from the birth event by default.
        """
        out: dict[str, Any] = {"namespace_root": self.namespace_root}
        if include_locator:
            out["locator"] = self.locator
        return out
