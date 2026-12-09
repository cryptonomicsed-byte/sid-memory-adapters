import unittest

from sid_memory_adapters import (
    AgentRef,
    DraftError,
    KeyBoundary,
    MinipaeMemoryProvider,
    OwnerRef,
    SidDraft,
    UnauthorizedUpdate,
    generate_root_secret,
    requires_authorized_update,
)
from sid_memory_adapters.sid_draft import AUTHORIZED_FIELDS
from tests.test_minipae_adapter import DictStore

OWNER = OwnerRef("owner-1")
SID = "sid_oracle-7"


def birth():
    boundary = KeyBoundary(generate_root_secret())
    provider = MinipaeMemoryProvider(boundary, DictStore())
    ns = provider.create_namespace(OWNER, AgentRef(SID))
    provider.put(ns, ns.slug + "/a", "1")
    return boundary, provider, ns, SidDraft.birth(SID, provider, ns)


class DraftTests(unittest.TestCase):
    def test_birth_records_sealed_locator_root_and_fingerprint_only(self):
        boundary, provider, ns, d = birth()
        self.assertTrue(d.sealed)
        self.assertEqual(d.namespace_root, provider.memory_root(ns).root)
        self.assertEqual(d.key_fingerprint, ns.fingerprint)
        self.assertTrue(d.locator.startswith("sidmem/v1:"))
        section = d.to_memory_section()
        self.assertEqual(set(section), {"locator", "namespace_root"})
        self.assertNotIn("1", [section["namespace_root"]])  # contents never appear
        self.assertEqual(set(d.to_memory_section(include_locator=False)), {"namespace_root"})

    def test_birth_refuses_a_namespace_of_another_agent(self):
        boundary = KeyBoundary(generate_root_secret())
        provider = MinipaeMemoryProvider(boundary, DictStore())
        ns = provider.create_namespace(OWNER, AgentRef("sid_other"))
        with self.assertRaises(DraftError):
            SidDraft.birth(SID, provider, ns)

    def test_sealed_draft_changes_need_the_boundary_that_made_it(self):
        boundary, provider, ns, d = birth()
        new_root = "ab" * 32
        with self.assertRaises(UnauthorizedUpdate):
            d.update(namespace_root=new_root)
        with self.assertRaises(UnauthorizedUpdate):
            d.update(namespace_root=new_root, authorization=KeyBoundary(generate_root_secret()))
        self.assertNotEqual(d.namespace_root, new_root)
        d.update(namespace_root=new_root, authorization=boundary)
        self.assertEqual(d.namespace_root, new_root)

    def test_malformed_update_changes_nothing(self):
        boundary, _, _, d = birth()
        before = (d.locator, d.namespace_root)
        with self.assertRaises(ValueError):
            d.update(namespace_root="not-hex", authorization=boundary)
        with self.assertRaises(ValueError):
            d.update(locator="plain-text", authorization=boundary)
        with self.assertRaises(DraftError):
            d.update(authorization=boundary)
        self.assertEqual((d.locator, d.namespace_root), before)

    def test_unsealed_draft_can_be_filled_without_authorization(self):
        d = SidDraft(SID, "owner-1", SID)
        d.update(namespace_root="cd" * 32)
        self.assertEqual(d.to_memory_section(), {"namespace_root": "cd" * 32, "locator": None})

    def test_requires_authorized_update(self):
        for name in AUTHORIZED_FIELDS:
            self.assertTrue(requires_authorized_update(name))
            self.assertFalse(requires_authorized_update(name, sealed=False))
        with self.assertRaises(DraftError):
            requires_authorized_update("glyph_root")

    def test_routine_memory_writes_do_not_touch_the_draft(self):
        boundary, provider, ns, d = birth()
        before = d.namespace_root
        provider.put(ns, ns.slug + "/b", "2")  # routine write: no authorization, no draft change
        self.assertEqual(d.namespace_root, before)
        self.assertNotEqual(provider.memory_root(ns).root, before)


if __name__ == "__main__":
    unittest.main()
