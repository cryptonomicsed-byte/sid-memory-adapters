# sid-memory-adapters

Sealed memory pointers for SID. A SID certificate never contains an agent's memory: only a
**sealed locator** (an opaque reference) and a **Merkle root** (a commitment). This package
creates the memory namespace for an agent, stores its engrams sealed, and produces those two
values for the SID draft. Part of the SID family; the standard is in
[`cryptonomicsed-byte/sid`](https://github.com/cryptonomicsed-byte/sid). MIT.

## Status

- `import sid_memory_adapters` works; **28 tests** (1 skipped unless `MINIPAE_DIR` is set).
- `minipae_adapter.py` and `sid_draft.py` were missing from the first commit (the package
  could not be imported). They were **written fresh from the docstrings in `interface.py`,
  `keys.py` and `seal.py`**, not recovered from an original. Behaviour beyond those docstrings
  is described below and is open to change.
- **`mem/sid/*` is not yet registered in minipae.** minipae's `NAMESPACES.md` has no `mem/sid/`
  row (plan task MP-3 adds it, with the rule that only sealed pointers go there). Do not point
  this package at a shared minipae store until that row is merged.
- Namespace id: this package derives `mem/sid/<16-hex ns_id>` from (owner, agent). The ecosystem
  plan writes `mem/sid/<sid_id>/*`. They differ; which one wins is a decision for the maintainer
  (the `ns_id` form keeps the SID id out of the public slug).

## How it fits together

| Piece | What it does |
|---|---|
| `KeyBoundary` | Holds the root secret (supplied at runtime, never written to disk). Derives, with HMAC-SHA256, the namespace id, the namespace sealing key, the locator key and a public fingerprint. |
| `MinipaeMemoryProvider` | A `MemoryProvider` over any store with minipae's `set/get/list` surface (minipae's `InMemoryStore` works). Seals every value with AES-256-GCM, bound to its slug. `put`, `get`, `tombstone`, `memory_root`, `sealed_locator`, `open_locator`. |
| `SidDraft` | The memory part of a SID draft: locator, namespace root, key fingerprint. Once sealed at birth, changing any of it needs the `KeyBoundary` that made it, otherwise `UnauthorizedUpdate`. `to_memory_section()` gives the object for the certificate's `memory` section (spec §4.5). |

Rules the code enforces (and tests check): an engram slug must be inside the namespace; a handle
made by another key boundary is refused; a sealed value moved to another slug fails to open;
tombstoned engrams drop out of the root; the same secret over the same store gives the same
root (recovery); routine memory writes never touch the draft.

## Minimal example

```python
from sid_memory_adapters import (AgentRef, KeyBoundary, MinipaeMemoryProvider, OwnerRef,
                                 SidDraft, generate_root_secret)

boundary = KeyBoundary(generate_root_secret())     # the gatekeeper holds this
provider = MinipaeMemoryProvider(boundary, store)  # store: anything with set/get/list
ns = provider.create_namespace(OwnerRef("owner-1"), AgentRef("sid_oracle-7"))
provider.put(ns, ns.slug + "/note", "remembered")
draft = SidDraft.birth("sid_oracle-7", provider, ns)
draft.to_memory_section()   # {"namespace_root": "<64 hex>", "locator": "sidmem/v1:..."}
```

## Develop

```sh
pip install .                      # needs `cryptography`
python -m unittest discover -s tests -t .
MINIPAE_DIR=/path/to/minipae python -m unittest tests.test_minipae_adapter   # real InMemoryStore roundtrip
```

`ci/github-actions-ci.yml` is the CI workflow (Python 3.11 and 3.12). It is **inactive**: the token that pushed it has no
`workflow` scope. Add it as `.github/workflows/ci.yml` to turn CI on. One caution: with the package installed, the tests
still need to run from the repository root (they import `tests.*`).

minipae is deliberately not a dependency (its source has no LICENSE file, open decision 5).

## Boundaries

No key material is serialisable or logged (`repr` is redacted). The root secret is never stored
by this package. Memory contents never enter a SID document.
