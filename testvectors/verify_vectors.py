"""Verifier / test for the BRP reference test vectors.

Runs standalone (`python3 verify_vectors.py`) and exits non-zero on any
failure, so it doubles as a CI check.  It proves the three properties the
issue's acceptance criteria require:

  1. Determinism  -- regenerating the vectors in-memory reproduces the
     committed vectors.json byte-for-byte.
  2. Acceptance   -- both bilateral pin entries verify: COSE_Sign1 signatures,
     the DR1 counterparty-root binding, the local_entry_hash derivation, and
     both Commit countersignatures all check out.
  3. Rejection    -- a tampered root, a tampered transcript (entry hash), and a
     tampered signature each cause verification to FAIL.

Only depends on brp_cbor / brp_testvectors and `cryptography` (Ed25519).
"""

from __future__ import annotations

import json
import os
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from brp_cbor import CBORTag, decode, encode
from brp_testvectors import (
    CORE_KEYS,
    COSE_SIGN1_TAG,
    build_vectors,
    sha256,
    sig_structure,
)

HERE = os.path.dirname(os.path.abspath(__file__))
FAILS: list[str] = []
PASSES = 0


def check(cond: bool, label: str) -> None:
    global PASSES
    if cond:
        PASSES += 1
        print(f"  PASS  {label}")
    else:
        FAILS.append(label)
        print(f"  FAIL  {label}")


def ed_verify(pk_bytes: bytes, sig: bytes, msg: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(pk_bytes).verify(sig, msg)
        return True
    except InvalidSignature:
        return False


def parse_cose_sign1(cose_bytes: bytes):
    tagged = decode(cose_bytes)
    assert isinstance(tagged, CBORTag) and tagged.tag == COSE_SIGN1_TAG, "not a COSE_Sign1 (#6.18)"
    protected, unprotected, payload, signature = tagged.value
    return protected, payload, signature


def cose_verify(cose_bytes: bytes) -> tuple[bool, dict]:
    """Verify a COSE_Sign1 against the kid (Ed25519 public key) it carries."""
    protected, payload, signature = parse_cose_sign1(cose_bytes)
    hdr = decode(protected)
    pk = hdr[4]                       # kid == verifying key
    tbs = sig_structure(protected, payload)
    ok = ed_verify(pk, signature, tbs)
    return ok, {"protected": protected, "payload": payload, "signature": signature, "pk": pk}


def main() -> int:
    with open(os.path.join(HERE, "vectors.json")) as f:
        committed = json.load(f)

    print("[1] Determinism: regenerate and compare to committed vectors.json")
    regenerated = build_vectors()
    check(
        json.dumps(regenerated, sort_keys=True) == json.dumps(committed, sort_keys=True),
        "regenerated vectors are byte-identical to committed vectors.json",
    )

    v = committed
    pin_a = v["bilateral_pin"]["alice"]
    pin_b = v["bilateral_pin"]["bob"]
    a = v["parties"]["alice"]
    b = v["parties"]["bob"]

    print("[2] Acceptance: both bilateral pin entries verify")
    for name, pin in (("alice", pin_a), ("bob", pin_b)):
        cose = bytes.fromhex(pin["cose_sign1"])
        ok, parsed = cose_verify(cose)
        check(ok, f"{name}: COSE_Sign1 signature verifies")
        # COSE serialization matches the standalone signature/payload fields.
        check(parsed["payload"] == bytes.fromhex(pin["payload"]), f"{name}: embedded payload matches")
        check(parsed["signature"] == bytes.fromhex(pin["signature"]), f"{name}: embedded signature matches")

    # DR1: each party's counterparty_root (key 2) equals the other's local_root (key 1).
    pa = decode(bytes.fromhex(pin_a["payload"]))
    pb = decode(bytes.fromhex(pin_b["payload"]))
    check(pa[2] == bytes.fromhex(b["local_root"]), "DR1: alice.counterparty_root == bob.local_root")
    check(pb[2] == bytes.fromhex(a["local_root"]), "DR1: bob.counterparty_root == alice.local_root")
    check(pa[1] == bytes.fromhex(a["local_root"]), "alice.local_root matches party record")
    check(pb[1] == bytes.fromhex(b["local_root"]), "bob.local_root matches party record")

    # local_entry_hash (key 3) reproduces from the core keys {0,1,2,5,6,7}.
    for name, p in (("alice", pa), ("bob", pb)):
        core = {k: p[k] for k in CORE_KEYS}
        check(sha256(encode(core)) == p[3], f"{name}: local_entry_hash == H(core payload)")
    # key 4 cross-binding: each embeds the other's entry hash.
    check(pa[4] == pb[3], "alice.counterparty_entry_hash == bob.local_entry_hash")
    check(pb[4] == pa[3], "bob.counterparty_entry_hash == alice.local_entry_hash")

    # Commit countersignatures: sign H(local_root || remote_root || h_local).
    for name, me, other, pin in (
        ("alice", a, b, pa), ("bob", b, a, pb),
    ):
        c = v["commit"][name]
        digest = sha256(bytes.fromhex(me["local_root"]) + bytes.fromhex(other["local_root"]) + pin[3])
        check(digest == bytes.fromhex(c["countersign_digest"]), f"{name}: countersign digest reproduces")
        check(
            ed_verify(bytes.fromhex(me["verifying_key"]), bytes.fromhex(c["countersignature"]), digest),
            f"{name}: Commit countersignature verifies",
        )
        okc, _ = cose_verify(bytes.fromhex(c["cose_sign1"]))
        check(okc, f"{name}: Commit COSE_Sign1 verifies")

    # Preflight messages verify.
    for name in ("alice", "bob"):
        okp, _ = cose_verify(bytes.fromhex(v["preflight"][name]["cose_sign1"]))
        check(okp, f"{name}: Preflight COSE_Sign1 verifies")

    print("[3] Rejection: tampering must break verification")
    protected, payload, signature = parse_cose_sign1(bytes.fromhex(pin_a["cose_sign1"]))
    pk = decode(protected)[4]

    # (a) Tampered counterparty root (DR1 field, key 2): re-sign structure fails.
    p = decode(payload)
    p[2] = bytes([p[2][0] ^ 0x01]) + p[2][1:]          # flip one bit of the root
    tampered_payload = encode(p)
    check(
        not ed_verify(pk, signature, sig_structure(protected, tampered_payload)),
        "tampered counterparty_root -> signature REJECTED",
    )

    # (b) Tampered transcript: change entry hash so it no longer matches the core.
    p2 = decode(payload)
    p2[3] = bytes([p2[3][0] ^ 0x01]) + p2[3][1:]
    core2 = {k: p2[k] for k in CORE_KEYS}
    check(sha256(encode(core2)) != p2[3], "tampered local_entry_hash -> entry-hash check REJECTED")
    check(
        not ed_verify(pk, signature, sig_structure(protected, encode(p2))),
        "tampered local_entry_hash -> signature REJECTED",
    )

    # (c) Tampered signature byte.
    bad_sig = bytes([signature[0] ^ 0x01]) + signature[1:]
    check(
        not ed_verify(pk, bad_sig, sig_structure(protected, payload)),
        "tampered signature -> REJECTED",
    )

    # (d) Tampered countersignature preimage (wrong remote root).
    dig_bad = sha256(bytes.fromhex(a["local_root"]) + bytes.fromhex(a["local_root"]) + pa[3])
    check(
        not ed_verify(bytes.fromhex(a["verifying_key"]),
                      bytes.fromhex(v["commit"]["alice"]["countersignature"]), dig_bad),
        "wrong remote_root in countersign preimage -> REJECTED",
    )

    print("[4] Draft consistency: Appendix C hex matches vectors.json exactly")
    draft_path = os.path.join(HERE, "..", "draft-niknejad-brp-bilateral-root-pinning-00.md")
    if os.path.exists(draft_path):
        with open(draft_path) as f:
            draft = f.read()
        # Whitespace-stripped draft: every canonical hex artifact must appear verbatim.
        flat = "".join(draft.split())
        artifacts = {
            "alice pin cose_sign1": pin_a["cose_sign1"],
            "bob pin cose_sign1": pin_b["cose_sign1"],
            "alice pin payload": pin_a["payload"],
            "bob pin payload": pin_b["payload"],
            "alice pin signature": pin_a["signature"],
            "bob pin signature": pin_b["signature"],
            "alice preflight cose_sign1": v["preflight"]["alice"]["cose_sign1"],
            "bob preflight cose_sign1": v["preflight"]["bob"]["cose_sign1"],
            "alice commit cose_sign1": v["commit"]["alice"]["cose_sign1"],
            "bob commit cose_sign1": v["commit"]["bob"]["cose_sign1"],
            "alice local_root": a["local_root"],
            "bob local_root": b["local_root"],
            "session_id": v["params"]["session_id"],
        }
        for label, hexval in artifacts.items():
            check(hexval in flat, f"draft Appendix C contains exact hex for {label}")
    else:
        check(False, "draft file found for consistency check")

    print()
    total = PASSES + len(FAILS)
    if FAILS:
        print(f"RESULT: {PASSES}/{total} checks passed; FAILURES: {FAILS}")
        return 1
    print(f"RESULT: all {total} checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
