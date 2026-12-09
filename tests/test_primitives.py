import unittest

from sid_memory_adapters import KeyBoundary, SealError, generate_root_secret
from sid_memory_adapters.interface import EngramPointer, MemoryRoot, SealedLocator
from sid_memory_adapters.merkle import EMPTY_ROOT, content_hash, leaf_hash, merkle_root
from sid_memory_adapters.seal import open_seal, seal, unwrap_locator, wrap_locator
from sid_memory_adapters.slug import namespace_slug, validate_slug

H = "ab" * 32


class SealTests(unittest.TestCase):
    def test_roundtrip_wrong_key_wrong_aad_and_tamper(self):
        key = b"k" * 32
        blob = seal(key, b"hello", b"ctx")
        self.assertEqual(open_seal(key, blob, b"ctx"), b"hello")
        with self.assertRaises(SealError):
            open_seal(b"j" * 32, blob, b"ctx")
        with self.assertRaises(SealError):
            open_seal(key, blob, b"other")
        nonce, ct = blob.split(".")
        with self.assertRaises(SealError):
            open_seal(key, nonce + "." + ("A" if ct[0] != "A" else "B") + ct[1:], b"ctx")
        with self.assertRaises(SealError):
            open_seal(b"short", blob, b"ctx")

    def test_locator_wrapping(self):
        self.assertEqual(unwrap_locator(wrap_locator("x.y")), "x.y")
        for bad in ("nope", "sidmem/v1:", 5):
            with self.assertRaises(SealError):
                unwrap_locator(bad)  # type: ignore[arg-type]


class MerkleTests(unittest.TestCase):
    def test_empty_single_order_independence(self):
        self.assertEqual(merkle_root([]), EMPTY_ROOT)
        a, b, c = (leaf_hash(H, content_hash(x)) for x in (b"1", b"2", b"3"))
        self.assertEqual(merkle_root([a, b, c]), merkle_root([c, a, b]))
        self.assertNotEqual(merkle_root([a, b]), merkle_root([a, b, c]))
        self.assertRegex(merkle_root([a]), r"^[0-9a-f]{64}$")

    def test_leaf_refuses_non_hex(self):
        with self.assertRaises(ValueError):
            leaf_hash("zz", H)


class SlugTests(unittest.TestCase):
    def test_grammar(self):
        self.assertTrue(validate_slug("mem/sid/0123456789abcdef/a-b_c"))
        for bad in ("", "mem//x", "mem/Upper", "mem/é", "mem/" + "a" * 65, None):
            self.assertFalse(validate_slug(bad), bad)
        self.assertEqual(namespace_slug("0123456789abcdef"), "mem/sid/0123456789abcdef")
        with self.assertRaises(ValueError):
            namespace_slug("short")


class KeyBoundaryTests(unittest.TestCase):
    def test_determinism_separation_and_redaction(self):
        s = generate_root_secret()
        a, b = KeyBoundary(s), KeyBoundary(s)
        self.assertEqual(a.ns_id("o", "x"), b.ns_id("o", "x"))
        self.assertNotEqual(a.ns_id("o", "x"), a.ns_id("o", "y"))
        self.assertNotEqual(a.namespace_key("o", "x", "n"), a.locator_key("o", "x"))
        self.assertEqual(len(a.namespace_key("o", "x", "n")), 32)
        self.assertRegex(a.fingerprint("o", "x"), r"^[0-9a-f]{16}$")
        self.assertNotIn(s.hex(), repr(a))
        with self.assertRaises(ValueError):
            KeyBoundary(b"short")


class TypeChecks(unittest.TestCase):
    def test_value_objects_validate(self):
        with self.assertRaises(ValueError):
            EngramPointer("mem/sid/x", "nothex")
        with self.assertRaises(ValueError):
            MemoryRoot("nothex")
        with self.assertRaises(ValueError):
            SealedLocator("plain")


if __name__ == "__main__":
    unittest.main()
