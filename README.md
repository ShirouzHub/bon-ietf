# Bilateral Root Pinning — IETF/IRTF draft

`draft-niknejad-brp-bilateral-root-pinning-00`

The -00 text of **Bilateral Root Pinning: A Mutual-Receipt Protocol for
Append-Only Identity Chains** — an Informational Internet-Draft targeting the
IRTF Crypto Forum Research Group (CFRG) stream.

- Author: Pirouz Niknejad (individual submission)
- Status: **pre-submission (-00)** — not yet submitted to the IETF datatracker
- Date line of this text: 2026-07-11

## Files

| File | Description |
|---|---|
| `draft-niknejad-brp-bilateral-root-pinning-00.md` | the draft source (kramdown-rfc markdown) |
| `draft-niknejad-brp-bilateral-root-pinning-00.txt` | rendered text |
| `draft-niknejad-brp-bilateral-root-pinning-00.xml` | rendered XML (v3) |
| `references.bib` | bibliography with provenance markers |
| `testvectors/` | deterministic reference test vectors (Appendix C) |

## Design decisions baked into -00

1. **Wire format:** COSE_Sign1 is normative; a native DRISL profile is an
   informative mapping (the two are bijective over the signed fields).
2. **Hash agility:** SHA-256 (COSE alg -16) is mandatory-to-implement; BLAKE3-256
   is optional (no COSE code point is requested by this draft).
3. **Post-quantum:** negotiated — Ed25519 is the default; a hybrid
   Ed25519 + ML-DSA-65 composite (per `lamps-pq-composite-sigs`) is optional.
4. **The counterparty root is in the signed payload** (not the unprotected
   headers) — this is what preserves the cascade property.
5. **Appendix A** carries the Density Effect proof sketch; full proofs are
   companion work.

## Test vectors

```sh
cd testvectors
python3 verify_vectors.py
```

Requires Python 3 and `cryptography` (Ed25519).

## Status

The -00 body is complete and builds cleanly (kramdown-rfc2629 -> xml2rfc v3
XML/TXT/HTML) with `idnits` reporting 0 errors / 0 flaws. Remaining
pre-submission gates are non-drafting: the BCP 79 IPR check, an archival
permalink for the cited companion proof, and the datatracker upload.

## Related

- Reference implementation: https://github.com/ShirouzHub/bon-core
- Public notes: https://github.com/ShirouzHub/bon-notes · https://boninit.io
