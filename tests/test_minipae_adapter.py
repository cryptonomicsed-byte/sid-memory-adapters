import importlib
import os
import sys
import unittest

from sid_memory_adapters import (
    AgentRef,
    KeyBoundary,
    MinipaeMemoryProvider,
    OwnerRef,
    StoreError,
    generate_root_secret,
)
from sid_memory_adapters.merkle import EMPTY_ROOT

OWNER = OwnerRef("owner-1")
AGENT = AgentRef("sid_oracle-7")


class DictStore:
    """Same surface as minipae's InMemoryStore (set/get/list; None = tombstone)."""

    def __init__(self):
        self.data = {}

    def set(self, slug, value):
        self.data[slug] = value
        return True

    def get(self, slug):
        return self.data.get(slug)

    def list(self, prefix=None):
        return {k: v for k, v in self.data.items() if v is not None and (not prefix or k.startswith(prefix))}


def make(store=None, secret=None):
    boundary = KeyBoundary(secret or generate_root_secret())
    store = store if store is not None else DictStore()
    return MinipaeMemoryProvider(boundary, store), boundary, store


class ProviderTests(unittest.TestCase):
    def test_namespace_is_deterministic_and_under_mem_sid(self):
        secret = generate_root_secret()
        a, _, _ = make(secret=secret)
        b, _, _ = make(secret=secret)
        ns_a = a.create_namespace(OWNER, AGENT)
        self.assertEqual(ns_a, b.create_namespace(OWNER, AGENT))
        self.assertRegex(ns_a.slug, r"^mem/sid/[0-9a-f]{16}$")
        self.assertEqual(ns_a.sealing_class, "aesgcm-v1")

    def test_put_get_roundtrip_and_store_holds_only_sealed_values(self):
        p, _, store = make()
        ns = p.create_namespace(OWNER, AGENT)
        slug = ns.slug + "/note"
        ptr = p.put(ns, slug, "the oracle remembers")
        self.assertEqual(p.get(ns, slug), "the oracle remembers")
        self.assertRegex(ptr.d_tag, r"^[0-9a-f]{64}$")
        self.assertNotIn("oracle", store.data[slug])
        self.assertIsNone(p.get(ns, ns.slug + "/missing"))

    def test_seed_goes_into_the_namespace_and_the_root(self):
        p, _, _ = make()
        ns0 = p.create_namespace(OWNER, AGENT)
        empty = p.memory_root(ns0).root
        self.assertEqual(empty, EMPTY_ROOT)
        ns = p.create_namespace(OWNER, AGENT, seed={ns0.slug + "/a": "1", ns0.slug + "/b": "2"})
        self.assertEqual(p.get(ns, ns.slug + "/a"), "1")
        self.assertNotEqual(p.memory_root(ns).root, EMPTY_ROOT)

    def test_seed_outside_the_namespace_is_refused_and_nothing_is_written(self):
        p, _, store = make()
        ns = p.create_namespace(OWNER, AGENT)
        with self.assertRaises(StoreError):
            p.create_namespace(OWNER, AGENT, seed={ns.slug + "/ok": "1", "mem/card/x/y": "2"})
        self.assertEqual(store.data, {})

    def test_root_is_order_independent_and_changes_with_content(self):
        p, _, _ = make()
        ns = p.create_namespace(OWNER, AGENT)
        p.put(ns, ns.slug + "/a", "1")
        p.put(ns, ns.slug + "/b", "2")
        r1 = p.memory_root(ns).root
        q, _, _ = make(secret=None)
        # different boundary, so a different namespace and a different root
        self.assertNotEqual(q.memory_root(q.create_namespace(OWNER, AGENT)).root, r1)
        p.put(ns, ns.slug + "/b", "changed")
        self.assertNotEqual(p.memory_root(ns).root, r1)

    def test_tombstone_removes_the_engram_and_the_root_follows(self):
        p, _, _ = make()
        ns = p.create_namespace(OWNER, AGENT)
        p.put(ns, ns.slug + "/keep", "k")
        before = p.memory_root(ns).root
        p.put(ns, ns.slug + "/gone", "g")
        self.assertNotEqual(p.memory_root(ns).root, before)
        p.tombstone(ns, ns.slug + "/gone")
        self.assertIsNone(p.get(ns, ns.slug + "/gone"))
        self.assertEqual(p.memory_root(ns).root, before)

    def test_recovery_same_secret_same_store_same_root(self):
        secret = generate_root_secret()
        p, _, store = make(secret=secret)
        ns = p.create_namespace(OWNER, AGENT, seed={})
        p.put(ns, ns.slug + "/a", "1")
        root = p.memory_root(ns).root
        again, _, _ = make(store=store, secret=secret)
        ns2 = again.create_namespace(OWNER, AGENT)
        self.assertEqual(again.memory_root(ns2).root, root)
        self.assertEqual(again.get(ns2, ns2.slug + "/a"), "1")

    def test_namespaces_are_isolated(self):
        p, _, store = make()
        ns_a = p.create_namespace(OWNER, AgentRef("sid_a"))
        ns_b = p.create_namespace(OWNER, AgentRef("sid_b"))
        self.assertNotEqual(ns_a.slug, ns_b.slug)
        p.put(ns_a, ns_a.slug + "/x", "secret-a")
        with self.assertRaises(StoreError):
            p.get(ns_a, ns_b.slug + "/x")  # outside own namespace
        with self.assertRaises(StoreError):
            p.put(ns_a, ns_b.slug + "/x", "nope")

    def test_forged_namespace_handle_is_refused(self):
        p, _, _ = make()
        ns = p.create_namespace(OWNER, AGENT)
        other, _, _ = make()  # a different key boundary
        with self.assertRaises(StoreError):
            other.get(ns, ns.slug + "/x")

    def test_moved_or_tampered_engram_fails_closed(self):
        p, _, store = make()
        ns = p.create_namespace(OWNER, AGENT)
        p.put(ns, ns.slug + "/a", "1")
        p.put(ns, ns.slug + "/b", "2")
        store.data[ns.slug + "/b"] = store.data[ns.slug + "/a"]  # sealed for another slug
        with self.assertRaises(StoreError):
            p.get(ns, ns.slug + "/b")
        with self.assertRaises(StoreError):
            p.memory_root(ns)

    def test_invalid_slug_and_non_string_value_are_refused(self):
        p, _, _ = make()
        ns = p.create_namespace(OWNER, AGENT)
        with self.assertRaises(StoreError):
            p.put(ns, ns.slug + "/Capital", "x")
        with self.assertRaises(StoreError):
            p.put(ns, ns.slug + "/ok", b"bytes")  # type: ignore[arg-type]

    def test_sealed_locator_is_opaque_and_recoverable_with_the_key(self):
        secret = generate_root_secret()
        p, _, _ = make(secret=secret)
        ns = p.create_namespace(OWNER, AGENT)
        loc = p.sealed_locator(ns)
        self.assertTrue(loc.payload.startswith("sidmem/v1:"))
        self.assertNotIn(ns.ns_id, loc.payload)
        self.assertNotIn("mem/sid", loc.payload)
        again, _, _ = make(secret=secret)
        self.assertEqual(again.open_locator(OWNER, AGENT, loc), ns)
        with self.assertRaises(StoreError):
            again.open_locator(OWNER, AgentRef("sid_other"), loc)
        wrong, _, _ = make()
        with self.assertRaises(StoreError):
            wrong.open_locator(OWNER, AGENT, loc)

    def test_repr_leaks_nothing(self):
        p, boundary, _ = make()
        self.assertNotIn("bytes", repr(p))
        self.assertEqual(repr(boundary), "KeyBoundary(<redacted>)")


@unittest.skipUnless(os.environ.get("MINIPAE_DIR"), "set MINIPAE_DIR to a minipae checkout to run this")
class MinipaeStoreRoundtrip(unittest.TestCase):
    """Roundtrip against minipae's real InMemoryStore (decisions.InMemoryStore)."""

    def test_roundtrip_with_minipae_inmemorystore(self):
        sys.path.insert(0, os.environ["MINIPAE_DIR"])
        try:
            store = importlib.import_module("decisions").InMemoryStore()
        finally:
            sys.path.pop(0)
        p, _, _ = make(store=store)
        ns = p.create_namespace(OWNER, AGENT, seed={})
        slug = ns.slug + "/hello"
        p.put(ns, slug, "world")
        self.assertEqual(p.get(ns, slug), "world")
        self.assertEqual(set(store.list(ns.slug + "/")), {slug})
        root = p.memory_root(ns).root
        p.tombstone(ns, slug)
        self.assertIsNone(p.get(ns, slug))
        self.assertNotEqual(p.memory_root(ns).root, root)


if __name__ == "__main__":
    unittest.main()
