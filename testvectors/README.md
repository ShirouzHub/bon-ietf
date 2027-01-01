# BRP Reference Test Vectors

Deterministic, reproducible test vectors for
`draft-niknejad-brp-bilateral-root-pinning-00` (Appendix C). They bridge the
spec to an implementable protocol by pinning exact bytes for one complete
bilateral handshake between `did:bon:alice` and `did:bon:bob` under the
mandatory-to-implement profile: **EdDSA/Ed25519** (COSE `alg` -8) and
**SHA-256** (COSE hash `alg` -16).

## Files

| File | Role |
|------|------|
| `brp_cbor.py` | Dependency-free deterministic CBOR encoder/decoder (RFC 8949 §4.2 subset). |
| `brp_testvectors.py` | Scenario + COSE_Sign1 construction; regenerates `vectors.json`. |
| `emit_appendix.py` | Renders Appendix C markdown from `vectors.json` (draft cannot drift). |
| `verify_vectors.py` | Verifier / test: determinism + acceptance + tamper-rejection + draft-match. |
| `vectors.json` | Committed canonical output (all bytes as hex). |

## Run

```bash
cd testvectors
python3 brp_testvectors.py     # (re)generate vectors.json
python3 verify_vectors.py      # verify — exits non-zero on any failure
```

Only requirement beyond the Python 3 stdlib is `cryptography` (Ed25519).

## What `verify_vectors.py` proves

1. **Determinism** — regenerating in memory reproduces `vectors.json` byte-for-byte
   (Ed25519 is deterministic per RFC 8032; the CBOR encoder is canonical).
2. **Acceptance** — both COSE_Sign1 bilateral pin entries verify; the DR1
   binding holds (`counterparty_root == other party's local_root`); each
   `local_entry_hash` reproduces from the core payload; both Commit
   countersignatures verify; both Preflight messages verify.
3. **Rejection** — a tampered root, a tampered transcript (entry hash), a
   tampered signature, and a wrong countersign preimage each cause failure.
4. **Draft consistency** — every canonical hex artifact appears verbatim in
   the draft's Appendix C.

## Scope notes

- **Phase 0 (ZKP-Preflight) is OPTIONAL and deliberately omitted** (marked a
  future profile in `draft-00-completion-and-submission-plan.md`).
- `local_entry_hash` (key 3) is `SHA-256` over the deterministic CBOR of the
  payload core keys `{0,1,2,5,6,7}` — excluding the self hash (key 3) and the
  counterparty-supplied hash (key 4). This mirrors the reference
  implementation, whose entry hash covers the content fields but not the
  entry-hash field itself.
- Private keys are `SHA-256` of documented, **test-only** labels. Never reuse.
