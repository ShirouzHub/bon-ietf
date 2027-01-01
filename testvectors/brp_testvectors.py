"""Deterministic reference test-vector generator for BRP (draft-niknejad-brp).

Produces the canonical bytes for one complete bilateral handshake between two
parties, "alice" and "bob", exercising the normative interoperability encoding
of the IETF draft:

  * COSE_Sign1 [RFC9052] pin entries over a deterministic-CBOR BilateralPin
    payload (draft section "The Bilateral Pin Entry");
  * the mandatory-to-implement algorithms EdDSA/Ed25519 (COSE alg -8) and
    SHA-256 (COSE hash alg -16);
  * the Preflight and Commit handshake messages (draft "The Handshake").

Phase 0 (ZKP-Preflight) is OPTIONAL in the draft and is deliberately OMITTED
from these vectors (marked "future profile" in the -00 completion plan); this
module records that omission explicitly rather than fabricating stub proofs.

Everything is a pure function of fixed, documented seeds, so re-running the
generator yields byte-identical output (Ed25519 is deterministic per RFC 8032
and the CBOR encoder is canonical).  See verify_vectors.py for the checker.
"""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization

from brp_cbor import CBORTag, encode

# --- Negotiated algorithm code points (COSE registries) -------------------
COSE_ALG_EDDSA = -8      # RFC 9053, EdDSA / Ed25519 (mandatory to implement)
COSE_HASH_SHA256 = -16   # RFC 9053, SHA-256 (mandatory to implement)
COSE_SIGN1_TAG = 18      # RFC 9052, COSE_Sign1 CBOR tag (#6.18)

BRP_VERSION = 1
ZERO32 = b"\x00" * 32


def sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def ed25519_seed(label: str) -> bytes:
    """Derive a documented, test-only 32-byte Ed25519 seed from a label.

    Using SHA-256 of a human-readable label makes the private keys fully
    reproducible and unmistakably test material (never reuse in production).
    """
    return sha256(label.encode("utf-8"))


class Party:
    def __init__(self, name: str, identity: str, seed_label: str,
                 genesis_data: bytes, hlc, node_id: int, nonce_label: str):
        self.name = name
        self.identity = identity
        self.sk = Ed25519PrivateKey.from_private_bytes(ed25519_seed(seed_label))
        self.pk_bytes = self.sk.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        self.genesis_data = genesis_data
        # Pre-interaction ledger head. root = H(prev_root || entry_data) with
        # prev_root = 0^256 for the genesis entry (draft "ledger root").
        self.local_root = sha256(ZERO32, genesis_data)
        # Entry hash of the genesis entry (becomes prev_entry_hash of the pin).
        self.genesis_entry_hash = sha256(genesis_data)
        self.hlc = list(hlc)          # [physical_ms, logical, node_id]
        self.node_id = node_id
        self.nonce = sha256(nonce_label.encode("utf-8"))[:16]

    def sign(self, msg: bytes) -> bytes:
        return self.sk.sign(msg)


# --- COSE_Sign1 -----------------------------------------------------------

def protected_header(alg: int, kid: bytes) -> bytes:
    """Serialized (bstr .cbor) COSE protected header: {1: alg, 4: kid}."""
    return encode({1: alg, 4: kid})


def sig_structure(protected: bytes, payload: bytes) -> bytes:
    """COSE Sig_structure for COSE_Sign1 (RFC 9052 Section 4.4).

    ["Signature1", body_protected, external_aad (empty), payload]
    For EdDSA the ToBeSigned value is this structure signed directly.
    """
    return encode(["Signature1", protected, b"", payload])


def cose_sign1(sk_party: Party, alg: int, payload: bytes) -> dict:
    protected = protected_header(alg, sk_party.pk_bytes)
    tbs = sig_structure(protected, payload)
    signature = sk_party.sign(tbs)
    cose = CBORTag(COSE_SIGN1_TAG, [protected, {}, payload, signature])
    return {
        "protected": protected,
        "payload": payload,
        "to_be_signed": tbs,
        "signature": signature,
        "cose_sign1": encode(cose),
    }


# --- BilateralPin payload -------------------------------------------------
# Key 3 (local_entry_hash) is the hash of THIS entry's signed content.  To
# break the self-reference, the entry hash is computed over the deterministic
# CBOR encoding of the payload with the self hash (key 3) AND the
# counterparty-supplied hash (key 4) removed -- i.e. over the stable "core"
# keys {0,1,2,5,6,7}.  This mirrors the reference implementation, whose entry
# hash covers the content fields but not the entry_hash field itself.
CORE_KEYS = (0, 1, 2, 5, 6, 7)


def pin_core(local_root, counterparty_root, hlc, sequence, prev_entry_hash) -> dict:
    return {
        0: BRP_VERSION,
        1: local_root,
        2: counterparty_root,
        5: list(hlc),
        6: sequence,
        7: prev_entry_hash,
    }


def entry_hash_of(core: dict) -> bytes:
    return sha256(encode(core))


def pin_payload(core: dict, local_entry_hash: bytes, counterparty_entry_hash: bytes) -> dict:
    payload = dict(core)
    payload[3] = local_entry_hash          # self entry hash (excluded from preimage)
    payload[4] = counterparty_entry_hash   # counterparty entry hash (Commit)
    return payload


# --- Countersignature (Commit phase) --------------------------------------

def countersign(party: Party, local_root, remote_root, local_entry_hash):
    """Commit countersignature: sign H(local_root || remote_root || h_local).

    Draft "Commit": the payload is hashed with the negotiated hash (SHA-256
    here) and signed with the negotiated signature algorithm (Ed25519).
    """
    preimage = local_root + remote_root + local_entry_hash
    digest = sha256(preimage)
    return digest, party.sign(digest)


# --- Handshake messages ---------------------------------------------------

def preflight_payload(party: Party, remote_root: bytes, remote_nonce: bytes) -> dict:
    """Phase 1 Preflight payload (draft "Preflight").

    The map binds the domain-separation tag, both roots and both nonces, the
    identity/operation/object metadata, the verifying key, and the negotiated
    params -- subsuming the tuple
    (preflight-tag || local_root || remote_root || n_local || n_remote) the
    draft requires the signature to cover.  On the first frame of a round the
    remote_root / remote_nonce are empty byte strings.
    """
    return {
        0: party.local_root,          # local_root
        1: party.nonce,               # n_local
        2: remote_root,               # remote_root (may be b"")
        3: remote_nonce,              # n_remote  (may be b"")
        4: party.identity,            # identity (DID)
        5: 0,                         # operation code (0 = bilateral pin)
        6: 0,                         # object_kind code (0 = ledger head)
        7: party.pk_bytes,            # verifying_key
        8: {"alg": COSE_ALG_EDDSA, "hash": COSE_HASH_SHA256, "ledger": "brp/1"},
        9: "BRP-Preflight/v1",        # domain-separation tag
    }


def commit_payload(local_entry_hash: bytes, countersignature: bytes) -> dict:
    """Phase 2 Commit payload (draft "Commit"): entry_hash + countersignature."""
    return {0: local_entry_hash, 1: countersignature}


# --- Scenario assembly ----------------------------------------------------

def build_vectors() -> dict:
    alice = Party(
        name="alice", identity="did:bon:alice",
        seed_label="BRP-testvector/ed25519/party-a/v1",
        genesis_data=b"did:bon:alice|genesis|v1",
        hlc=[1_718_000_000_000, 0, 1], node_id=1,
        nonce_label="BRP-testvector/nonce/party-a/v1",
    )
    bob = Party(
        name="bob", identity="did:bon:bob",
        seed_label="BRP-testvector/ed25519/party-b/v1",
        genesis_data=b"did:bon:bob|genesis|v1",
        hlc=[1_718_000_000_500, 0, 2], node_id=2,
        nonce_label="BRP-testvector/nonce/party-b/v1",
    )

    # Pin entry cores (independent of each other -> no cross-party circularity).
    core_a = pin_core(alice.local_root, bob.local_root, alice.hlc, 1, alice.genesis_entry_hash)
    core_b = pin_core(bob.local_root, alice.local_root, bob.hlc, 1, bob.genesis_entry_hash)
    eh_a = entry_hash_of(core_a)   # local_entry_hash for Alice's pin
    eh_b = entry_hash_of(core_b)   # local_entry_hash for Bob's pin

    # Full pin payloads: each embeds the counterparty's entry hash (key 4).
    payload_a = pin_payload(core_a, eh_a, eh_b)
    payload_b = pin_payload(core_b, eh_b, eh_a)

    pin_a = cose_sign1(alice, COSE_ALG_EDDSA, encode(payload_a))
    pin_b = cose_sign1(bob, COSE_ALG_EDDSA, encode(payload_b))

    # Preflight messages (round settled: each binds both roots + both nonces).
    pf_a_payload = preflight_payload(alice, bob.local_root, bob.nonce)
    pf_b_payload = preflight_payload(bob, alice.local_root, alice.nonce)
    pf_a = cose_sign1(alice, COSE_ALG_EDDSA, encode(pf_a_payload))
    pf_b = cose_sign1(bob, COSE_ALG_EDDSA, encode(pf_b_payload))

    # Commit messages (countersignature inside, COSE_Sign1 authenticates it).
    cs_a_digest, cs_a_sig = countersign(alice, alice.local_root, bob.local_root, eh_a)
    cs_b_digest, cs_b_sig = countersign(bob, bob.local_root, alice.local_root, eh_b)
    commit_a = cose_sign1(alice, COSE_ALG_EDDSA, encode(commit_payload(eh_a, cs_a_sig)))
    commit_b = cose_sign1(bob, COSE_ALG_EDDSA, encode(commit_payload(eh_b, cs_b_sig)))

    def hx(b: bytes) -> str:
        return b.hex()

    return {
        "_about": "BRP reference test vectors (draft-niknejad-brp-bilateral-root-pinning-00, Appendix C). "
                  "Deterministic: regenerate with brp_testvectors.py, check with verify_vectors.py.",
        "params": {
            "cose_alg": COSE_ALG_EDDSA,
            "cose_hash_alg": COSE_HASH_SHA256,
            "version": BRP_VERSION,
            "signature": "Ed25519 (RFC 8032, deterministic)",
            "hash": "SHA-256",
            "zkp_preflight": "OMITTED (Phase 0 OPTIONAL; future profile)",
            "session_id": hx(alice.nonce + bob.nonce),
        },
        "parties": {
            "alice": {
                "identity": alice.identity,
                "ed25519_seed": hx(ed25519_seed("BRP-testvector/ed25519/party-a/v1")),
                "verifying_key": hx(alice.pk_bytes),
                "genesis_data_utf8": alice.genesis_data.decode(),
                "local_root": hx(alice.local_root),
                "genesis_entry_hash": hx(alice.genesis_entry_hash),
                "nonce": hx(alice.nonce),
                "hlc": alice.hlc,
                "pin_entry_hash": hx(eh_a),
            },
            "bob": {
                "identity": bob.identity,
                "ed25519_seed": hx(ed25519_seed("BRP-testvector/ed25519/party-b/v1")),
                "verifying_key": hx(bob.pk_bytes),
                "genesis_data_utf8": bob.genesis_data.decode(),
                "local_root": hx(bob.local_root),
                "genesis_entry_hash": hx(bob.genesis_entry_hash),
                "nonce": hx(bob.nonce),
                "hlc": bob.hlc,
                "pin_entry_hash": hx(eh_b),
            },
        },
        "bilateral_pin": {
            "alice": {
                "payload": hx(pin_a["payload"]),
                "protected_header": hx(pin_a["protected"]),
                "to_be_signed": hx(pin_a["to_be_signed"]),
                "signature": hx(pin_a["signature"]),
                "cose_sign1": hx(pin_a["cose_sign1"]),
            },
            "bob": {
                "payload": hx(pin_b["payload"]),
                "protected_header": hx(pin_b["protected"]),
                "to_be_signed": hx(pin_b["to_be_signed"]),
                "signature": hx(pin_b["signature"]),
                "cose_sign1": hx(pin_b["cose_sign1"]),
            },
        },
        "preflight": {
            "alice": {"payload": hx(pf_a["payload"]), "cose_sign1": hx(pf_a["cose_sign1"])},
            "bob": {"payload": hx(pf_b["payload"]), "cose_sign1": hx(pf_b["cose_sign1"])},
        },
        "commit": {
            "alice": {
                "countersign_digest": hx(cs_a_digest),
                "countersignature": hx(cs_a_sig),
                "cose_sign1": hx(commit_a["cose_sign1"]),
            },
            "bob": {
                "countersign_digest": hx(cs_b_digest),
                "countersignature": hx(cs_b_sig),
                "cose_sign1": hx(commit_b["cose_sign1"]),
            },
        },
        "pin_phase_note": "Phase 3 (Pin) carries no distinct wire message; its artifact is the pair "
                          "of COSE_Sign1 bilateral pin entries above, each appended to its signer's ledger.",
    }


if __name__ == "__main__":
    import json
    import os

    vectors = build_vectors()
    out = os.path.join(os.path.dirname(__file__), "vectors.json")
    with open(out, "w") as f:
        json.dump(vectors, f, indent=2, sort_keys=True)
        f.write("\n")
    print(f"wrote {out}")
