# Test fixtures

- `mock_state.json`, `delegated_anchor.json` — Mock backend fixtures.
- `centralized_wire.json` — Centralized write-signature v2 vectors (CS-06).
  - The sr25519 key is a **throwaway test key**; the private key is not stored.
  - Each vector contains `op`, `body`, `canonical`, `method`, `path_and_query`,
    `timestamp`, `nonce`, the full `ChainOwnerRequest-v2` `payload`, and
    `signature_hex`; `tests/centralized_wire_fixtures.rs` re-computes the canonical
    bytes and signed preimage and verifies the signature against `public_key_hex`.
  - Servers implementing the wire protocol can use these vectors for byte-for-byte
    compatibility tests.
