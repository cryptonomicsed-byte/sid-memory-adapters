"""MemoryProvider over a minipae-style engram store (handoff §26).

The store is anything with minipae's ``set(slug, value) -> bool``,
``get(slug) -> str | None`` and ``list(prefix) -> dict`` surface; minipae's own
``InMemoryStore`` and ``NipaeClient`` have it. This package does not import
minipae (see pyproject): the store is passed in.

Layout, for one (owner, agent) namespace with id ``<ns_id>``::

    mem/sid/<ns_id>/<anything valid>     one engram per slug

Every value is sealed with AES-256-GCM under the namespace key before it
reaches the store, with the slug as associated data, so a sealed value cannot be
moved to another slug. A tombstone is minipae's ``set(slug, None)``.

``MemoryRoot`` is the Merkle root over ``leaf(d_tag, sha256(plaintext))`` of
every live engram. It is recomputed from the store, so a provider rebuilt from the
same root secret over the same store reaches the same root (recovery).

The d-tag is HMAC-SHA256 under the namespace key, in the minipae style, with this
package's own domain label (``sidmem-dtag/v1``). It is NOT byte-compatible with
minipae's ``d_tag``; it only has to be stable and unguessable without the key.

Not yet registered in minipae: ``mem/sid/*`` is not in minipae's NAMESPACES.md
(plan task MP-3). Do not point this at a shared minipae store until it is.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from typing import Any, Mapping, Protocol

from .interface import (
    AgentRef,
    EngramPointer,
    MemoryProvider,
    MemoryRoot,
    Namespace,
    OwnerRef,
    SealedLocator,
)
from .keys import KeyBoundary
from .merkle import content_hash, leaf_hash, merkle_root
from .seal import SealError, open_seal, seal, unwrap_locator, wrap_locator
from .slug import namespace_slug, require_slug, validate_slug

SEALING_CLASS = "aesgcm-v1"
_DTAG_DOMAIN = b"sidmem-dtag/v1"


class StoreError(RuntimeError):
    """A store or namespace rule was broken (wrong namespace, bad slug, tampered
    or unreadable engram). Always fail closed; never return partial data."""


class EngramStore(Protocol):  # pragma: no cover - typing only
    def set(self, slug: str, value: str | None) -> Any: ...
    def get(self, slug: str) -> str | None: ...
    def list(self, prefix: str | None = None) -> Mapping[str, str | None]: ...


class MinipaeMemoryProvider(MemoryProvider):
    def __init__(self, boundary: KeyBoundary, store: EngramStore) -> None:
        self._boundary = boundary
        self._store = store

    def __repr__(self) -> str:
        return "MinipaeMemoryProvider(<redacted>)"

    # ── namespace ────────────────────────────────────────────────────────────
    def _namespace(self, owner_id: str, agent_id: str) -> Namespace:
        ns_id = self._boundary.ns_id(owner_id, agent_id)
        return Namespace(
            owner_id=owner_id,
            agent_id=agent_id,
            slug=namespace_slug(ns_id),
            ns_id=ns_id,
            sealing_class=SEALING_CLASS,
            fingerprint=self._boundary.fingerprint(owner_id, agent_id),
        )

    def _check(self, ns: Namespace) -> bytes:
        """Refuse a handle this boundary did not derive; return the namespace key."""
        if not isinstance(ns, Namespace) or self._namespace(ns.owner_id, ns.agent_id) != ns:
            raise StoreError("namespace handle does not belong to this key boundary")
        return self._boundary.namespace_key(ns.owner_id, ns.agent_id, ns.ns_id)

    def _own_slug(self, ns: Namespace, slug: str) -> str:
        if not validate_slug(slug):
            raise StoreError(f"invalid slug: {slug!r}")
        if not slug.startswith(ns.slug + "/"):
            raise StoreError(f"slug {slug!r} is outside the namespace {ns.slug}/")
        return slug

    @staticmethod
    def _d_tag(key: bytes, slug: str) -> str:
        return hmac.new(key, _DTAG_DOMAIN + b"\x00" + slug.encode("utf-8"), hashlib.sha256).hexdigest()

    @staticmethod
    def _aad(ns: Namespace, slug: str) -> bytes:
        return f"sidmem/engram|{ns.slug}|{slug}".encode("utf-8")

    def create_namespace(
        self,
        owner: OwnerRef,
        agent: AgentRef,
        *,
        seed: Mapping[str, str] | None = None,
    ) -> Namespace:
        ns = self._namespace(owner.owner_id, agent.agent_id)
        # validate every seed slug before writing any of them
        for slug in (seed or {}):
            self._own_slug(ns, slug)
        for slug, value in (seed or {}).items():
            self.put(ns, slug, value)
        return ns

    # ── engrams ──────────────────────────────────────────────────────────────
    def put(self, ns: Namespace, slug: str, value: str) -> EngramPointer:
        key = self._check(ns)
        self._own_slug(ns, slug)
        if not isinstance(value, str):
            raise StoreError("engram value must be a string")
        blob = seal(key, value.encode("utf-8"), self._aad(ns, slug))
        try:
            self._store.set(slug, blob)
        except Exception as exc:  # noqa: BLE001 - surface any store failure
            raise StoreError(f"store refused the write: {exc}") from exc
        return EngramPointer(slug=slug, d_tag=self._d_tag(key, slug))

    def _open(self, ns: Namespace, key: bytes, slug: str, blob: str) -> str:
        try:
            return open_seal(key, blob, self._aad(ns, slug)).decode("utf-8")
        except (SealError, UnicodeDecodeError) as exc:
            raise StoreError(f"engram {slug!r} failed authentication") from exc

    def get(self, ns: Namespace, slug: str) -> str | None:
        key = self._check(ns)
        self._own_slug(ns, slug)
        blob = self._store.get(slug)
        if blob is None:
            return None
        return self._open(ns, key, slug, blob)

    def tombstone(self, ns: Namespace, slug: str) -> EngramPointer:
        key = self._check(ns)
        self._own_slug(ns, slug)
        try:
            self._store.set(slug, None)
        except Exception as exc:  # noqa: BLE001
            raise StoreError(f"store refused the tombstone: {exc}") from exc
        return EngramPointer(slug=slug, d_tag=self._d_tag(key, slug))

    # ── commitments ──────────────────────────────────────────────────────────
    def memory_root(self, ns: Namespace) -> MemoryRoot:
        key = self._check(ns)
        leaves = []
        for slug, blob in self._store.list(ns.slug + "/").items():
            if blob is None:
                continue  # tombstoned
            plaintext = self._open(ns, key, slug, blob)
            leaves.append(leaf_hash(self._d_tag(key, slug), content_hash(plaintext.encode("utf-8"))))
        return MemoryRoot(root=merkle_root(leaves))

    def sealed_locator(self, ns: Namespace) -> SealedLocator:
        self._check(ns)
        locator_key = self._boundary.locator_key(ns.owner_id, ns.agent_id)
        body = json.dumps(
            {"slug": ns.slug, "ns_id": ns.ns_id, "sealing_class": ns.sealing_class},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        blob = seal(locator_key, body, f"sidmem/locator|{ns.owner_id}|{ns.agent_id}".encode("utf-8"))
        return SealedLocator(payload=wrap_locator(blob))

    def open_locator(self, owner: OwnerRef, agent: AgentRef, locator: SealedLocator) -> Namespace:
        """Recovery: with the boundary key, turn a sealed locator back into the
        namespace handle. Fails closed on a wrong owner/agent, a wrong key or a
        tampered locator."""
        locator_key = self._boundary.locator_key(owner.owner_id, agent.agent_id)
        try:
            body = open_seal(
                locator_key,
                unwrap_locator(locator.payload),
                f"sidmem/locator|{owner.owner_id}|{agent.agent_id}".encode("utf-8"),
            )
            claimed = json.loads(body.decode("utf-8"))
        except (SealError, ValueError) as exc:
            raise StoreError("locator failed authentication") from exc
        ns = self._namespace(owner.owner_id, agent.agent_id)
        if claimed.get("slug") != ns.slug or claimed.get("ns_id") != ns.ns_id:
            raise StoreError("locator does not match this owner and agent")
        return ns
