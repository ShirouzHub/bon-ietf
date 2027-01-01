---
title: "Bilateral Root Pinning: A Mutual-Receipt Protocol for Append-Only Identity Chains"
abbrev: "Bilateral Root Pinning"
docname: draft-niknejad-brp-bilateral-root-pinning-00
category: info
ipr: trust200902
area: IRTF
workgroup: Crypto Forum Research Group
stream: IRTF

date: 2026-07-11

author:
  -
    fullname: Pirouz Niknejad
    email: pik@pirouzlab.net
    # No organizational affiliation

normative:
  RFC2119:
  RFC8174:
  RFC9052:
  RFC8949:
  RFC8610:
  RFC9162:
  RFC6962:
  FIPS204:
    title: Module-Lattice-Based Digital Signature Standard (ML-DSA)
    author:
      org: National Institute of Standards and Technology
    date: 2024-08
    seriesinfo:
      FIPS: "204"
      DOI: 10.6028/NIST.FIPS.204
  I-D.ietf-scitt-architecture:
  I-D.ietf-lamps-pq-composite-sigs:

informative:
  RFC9591:
  RFC9421:
  RFC9000:
  RFC9053:
  RFC8392:
  I-D.ietf-pquip-hybrid-signature-spectrums:
  I-D.ietf-keytrans-protocol:
  I-D.ietf-keytrans-architecture:
  I-D.ietf-cose-hash-envelope:
  NoiseFramework:
    title: The Noise Protocol Framework
    author:
      ins: T. Perrin
    date: 2018-07
    target: https://noiseprotocol.org/noise.html
    refcontent: Revision 34
  SignalX3DH:
    title: The X3DH Key Agreement Protocol
    author:
      - ins: M. Marlinspike
      - ins: T. Perrin
    date: 2016-11
    target: https://signal.org/docs/specifications/x3dh/
    refcontent: Signal Whitepaper, Revision 1
  SignalPQXDH:
    title: The PQXDH Key Agreement Protocol
    author:
      - ins: E. Kret
      - ins: R. Schmidt
    date: 2023-05
    target: https://signal.org/docs/specifications/pqxdh/
    refcontent: Signal Whitepaper, Revision 3
  HolochainWarrants:
    title: Holochain Warrants (v2)
    author:
      org: Holochain contributors
    date: 2024
    target: https://github.com/holochain/holochain/issues/5370
    refcontent: GitHub issue holochain/holochain 5370; informal prior art
  CONIKS:
    title: "CONIKS: Bringing Key Transparency to End Users"
    author:
      - ins: M. S. Melara
      - ins: A. Blankstein
      - ins: J. Bonneau
      - ins: E. W. Felten
      - ins: M. J. Freedman
    date: 2015
    refcontent: Proceedings of the 24th USENIX Security Symposium
  ATProto:
    title: AT Protocol Repository Specification
    author:
      org: Bluesky PBLLC
    date: false
    target: https://atproto.com/specs/repository
  BON-Social-Immutability:
    title: "Social Immutability: The Density Effect and a Separation Theorem for Tamper Detection"
    author:
      ins: P. Niknejad
    date: 2026
    refcontent: BON V-0-21, Proofs/Social-Immutability.md; archival permalink pending
  FIPS203:
    title: Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)
    author:
      org: National Institute of Standards and Technology
    date: 2024-08
    seriesinfo:
      FIPS: "203"
      DOI: 10.6028/NIST.FIPS.203
---

--- abstract
This document defines Bilateral Root Pinning (BRP), a cryptographic
protocol in which two parties holding append-only identity ledgers
simultaneously cross-reference each other's ledger roots, producing a
mutual, durable, signed artifact -- termed a bilateral pin --
verifiable by any third party. Unlike receipts issued by a designated
third-party transparency service (e.g., Certificate Transparency,
RFC 9162, or the SCITT architecture), a bilateral pin is
first-party: both participants sign, both embed the result in their
own ledgers, and no external authority is required. Unlike bilateral
key-establishment protocols (e.g., Signal X3DH, Noise patterns), a bilateral pin persists as a durable
cryptographic artifact beyond the session that created it. The
protocol's headline security property is the Density Effect: under
mild connectivity assumptions, the probability that a ledger
falsification escapes detection is bounded by P(undetected) <=
f^{m\*Phi(d)} + negl, where f is the corruption fraction, m is the number of
counterparties sampled, and Phi(d) is a cascade-amplification factor
that grows geometrically with verification depth d; the negligible term
accounts for hash-collision and signature-forgery advantage. This decay
rests on two structural properties, (P1) detection and (P2)
non-equivocation. A companion separation theorem (Theorem 4, §4.8) shows
(P1) AND (P2) are SUFFICIENT for exponential-in-depth detection in every
system, and NECESSARY among *severable* systems -- those in which a
participant can confine a cover to a single edge; for such a system under
(P1) alone the bound is pinned at the depth-invariant floor f^m. The bound
generalizes to k-party interactions as f^{m\*Phi(d,k)} with
Phi(d,k) = (k-1)\*Phi(d). These results are proven in a companion document ("Social
Immutability") and sketched in Appendix A.
BRP is intended as a generic primitive adoptable by any protocol
employing append-only signed chains.


--- middle

# Introduction

Transparency in digital identity and supply-chain systems currently
relies on one of three architectural patterns, each with a structural
gap.

Third-party transparency protocols -- Certificate Transparency
{{RFC9162}} {{RFC6962}}, SCITT {{I-D.ietf-scitt-architecture}}, and the
KEYTRANS key-transparency work {{I-D.ietf-keytrans-protocol}}
{{I-D.ietf-keytrans-architecture}} -- issue receipts from a designated
log or transparency service. These provide strong auditability but
require the existence and honest operation of the third-party
service. CONIKS {{CONIKS}} demonstrated per-user key transparency using
Merkle-tree commitments, but still relies on a service operator.

Bilateral key-establishment protocols -- Signal X3DH {{SignalX3DH}},
PQXDH {{SignalPQXDH}}, Noise handshake patterns {{NoiseFramework}} --
produce authenticated session keys but no durable artifact. Once the
session ends, no cryptographic evidence of the exchange persists for
third-party verification.

Append-only personal ledgers -- such as Holochain source chains
(whose warrant mechanism {{HolochainWarrants}} provides unilateral
capability grants) and AT Protocol repositories {{ATProto}} -- maintain
per-user signed histories but do not cross-reference one another's
roots.

Bilateral Root Pinning fills this gap as a first-party mutual-receipt
protocol producing a durable cryptographic artifact embedded in both
parties' append-only ledgers, enabling third-party verifiability
without a designated transparency authority. The protocol achieves
this through a four-phase handshake (the Bilateral Handshake Protocol,
BHP) that composes with existing authenticated-channel mechanisms and
encodes its output as a COSE_Sign1 {{RFC9052}} structure over CBOR
{{RFC8949}}.


# Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT",
"SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and
"OPTIONAL" in this document are to be interpreted as described in
BCP 14 {{RFC2119}} {{RFC8174}} when, and only when, they appear in all
capitals, as shown here.

The following terms are used throughout this document:

Bilateral Pin:
: A durable, mutually signed cryptographic artifact in which two
  parties each commit to the other's current ledger root. Both
  parties embed the resulting artifact in their own append-only
  ledgers. A bilateral pin is verifiable by any third party
  possessing the signers' public keys.

Counterparty:
: The other participant in a bilateral pinning exchange. Each party
  is the counterparty of the other.

Ledger:
: An append-only, hash-chained, signed data structure maintained by
  a single entity. Each entry includes a cryptographic hash of all
  preceding entries (the root). Entries are immutable once appended.

Root:
: The cryptographic hash commitment at the head of a ledger,
  representing the complete state of that ledger at a given point
  in time.

Pin Entry:
: A ledger entry of type "bilateral pin" containing the bilateral
  pin artifact. After the BHP completes, each party appends a pin
  entry to their own ledger.

Pin Verifier:
: Any party that, given a bilateral pin artifact and the two
  signers' public keys, can verify the mutual root commitments and
  signatures without participation from either original signer.

BHP (Bilateral Handshake Protocol):
: The four-phase exchange (ZKP-Preflight, Preflight, Commit, Pin)
  that produces a bilateral pin. The BHP is the normative protocol
  defined in this document.

The protocol described herein is referred to internally in the BON
project as DR1 (k=2) or DR1_n (k>=3); these names are not used in
this document.


# Protocol Overview

(Non-normative.)

The Bilateral Handshake Protocol (BHP) proceeds in four phases. In
the ZKP-Preflight phase, parties optionally exchange zero-knowledge
proofs of ledger properties (e.g., minimum length, schema
compliance) without revealing ledger contents, enabling
counterparties to enforce admission criteria before committing to a
full exchange. In the Preflight phase, parties exchange metadata
sufficient to verify counterparty identity and negotiate protocol
parameters (signature algorithms, ledger format identifiers). In the
Commit phase, each party computes and transmits a binding commitment
to its current ledger root; once both commitments are received,
neither party can alter its committed root without detection. In the
Pin phase, both parties exchange signatures over the pair of
committed roots, each constructs the bilateral pin artifact, and
each appends a pin entry to its own ledger.

The BHP is designed to compose with existing authenticated-channel
protocols. For an initial exchange between parties with no prior
relationship, composition with a Noise_XX handshake pattern
{{NoiseFramework}} provides mutual authentication with identity
hiding. For reconnection between parties that have previously
pinned, composition with a Noise_IK pattern provides efficiency
by transmitting the initiator's static key in the first message.
These compositions are informative; the BHP is transport-agnostic
and can operate over any reliable bidirectional channel, including
QUIC {{RFC9000}}.


# The Bilateral Pin Entry

A bilateral pin entry is the on-the-wire artifact two parties produce when
they cryptographically pin each other's append-only ledger state at the
moment of an interaction. Each party records, inside content that it signs,
the hash at the head of its own ledger ("local root") together with the hash
at the head of the COUNTERPARTY's ledger ("counterparty root"). Because the
counterparty root is part of the signed content, neither party can later
rewrite the history that preceded the interaction without invalidating the
other party's signature; this is the cascade property (informally "DR1")
that BRP exists to provide.

The normative interoperability encoding of a bilateral pin entry is a
COSE_Sign1 structure {{RFC9052}} whose payload is a CBOR {{RFC8949}} map, with
the payload schema expressed in CDDL {{RFC8610}}. Each party produces exactly
ONE COSE_Sign1 covering its own side of the interaction; a complete
bilateral pin is the PAIR of the two COSE_Sign1 structures, one from each
party. In addition to transmitting its COSE_Sign1 to the counterparty, each
party MUST append its own COSE_Sign1 as the next entry in its own ledger,
so that the pin becomes part of the history that future pins will, in turn,
pin.

A "ledger root" (or simply "root") is the output of a negotiated
collision-resistant hash over the head of an append-only hash chain, defined
recursively as

    root = H(prev_root || entry_data)

where `H` is the negotiated hash function, `prev_root` is the previous
root, and `entry_data` is the serialized content of the entry being
appended. A root is therefore a single opaque hash value, NOT a Merkle tree
root. The "entry hash" of a pin entry is the hash, under the same negotiated
function, of that entry's signed content.

The mandatory-to-implement signature algorithm is COSE EdDSA (algorithm
label -8 {{RFC9053}}) instantiated with Ed25519. An OPTIONAL hybrid
post-quantum mode combining Ed25519 with ML-DSA-65 as a composite signature
{{I-D.ietf-lamps-pq-composite-sigs}} MAY be negotiated; the classical Ed25519
mode is the default and the hybrid mode is opt-in. The Post-Quantum
Considerations section covers the hybrid mode in detail. The pin payload is
an application-specific CBOR map and is NOT a CBOR Web Token; CWT {{RFC8392}}
claim semantics are not used.

The mandatory-to-implement hash function is SHA-256 (COSE hash algorithm
label -16 {{RFC9053}}), which produces 32-byte roots and entry hashes. BLAKE3-256 is an
OPTIONAL hash function, used by the reference implementation, that likewise
produces 32-byte outputs. BLAKE3 does not currently have a registered COSE
algorithm code point; assigning one is identified as future IANA work and
its label is referred to here as TBD.

## Fields

The fields of a bilateral pin entry are partitioned between the COSE
protected header bucket and the signed CBOR payload. Both buckets are
covered by the signature (the COSE Sig_structure signs the protected header
and the payload), so placing a field in either location preserves the
cascade property. The counterparty root, however, MUST appear in the signed
PAYLOAD and MUST NOT be carried only in an unprotected header, because an
unprotected header is not covered by the signature and could be stripped or
altered without detection, defeating the pin.

| Field | CBOR type | Loc. | M/O | Description |
|-------|-----------|------|-----|-------------|
| signature algorithm | int | protected hdr (label 1) | M | COSE `alg`; -8 (EdDSA) MTI, composite alg if hybrid negotiated. |
| signer identity / kid | bstr | protected hdr (label 4) | M | Key identifier; the signer's Ed25519 public key (32 bytes) or a stable identifier for it. |
| payload-hash-algorithm | int | protected hdr | O | Present only in the Hash Envelope optimization (see below). |
| protocol version | uint | payload (key 0) | M | BRP pin format version; this document defines version 1. |
| local ledger root | bstr | payload (key 1) | M | Root at the head of the SIGNER's ledger immediately before this entry. |
| counterparty ledger root | bstr | payload (key 2) | M | Root at the head of the COUNTERPARTY's ledger as observed by the signer (the DR1 field). |
| local entry hash | bstr | payload (key 3) | M | Entry hash of THIS pin entry's signed content, under the negotiated hash. |
| counterparty entry hash | bstr | payload (key 4) | O | Entry hash of the counterparty's pin entry, when known at signing time. |
| timestamp | array | payload (key 5) | M | Hybrid logical clock: \[physical_ms (uint), logical (uint), node_id (uint)\]. |
| sequence | uint | payload (key 6) | M | Monotonic sequence number of this entry in the signer's ledger. |
| previous-entry hash | bstr | payload (key 7) | M | Entry hash of the signer's immediately preceding ledger entry. |
| COSE signature | bstr | COSE_Sign1 element | M | Detached/embedded signature over the COSE Sig_structure. |

The verifier checks each party's COSE signature and confirms that the signed
payload binds that party's own root (`local ledger root`), the other party's
root (`counterparty ledger root`), and that party's own entry hash
(`local entry hash`). Equivalently, each signature is verified against the
triple (their_root, other_root, their_entry_hash).

Because `local entry hash` (key 3) is the hash of this entry's own signed
content, it cannot cover itself. The entry hash is therefore computed over the
deterministic CBOR encoding of the payload restricted to the stable content
keys -- version, `local_root`, `counterparty_root`, timestamp, sequence, and
`prev_entry_hash` (keys 0, 1, 2, 5, 6, 7) -- excluding the self-referential
`local entry hash` (key 3) and the counterparty-supplied `counterparty entry
hash` (key 4, learned during Commit). Appendix C gives a worked byte-level
example.

## CDDL Schema

The following CDDL {{RFC8610}} defines the bilateral pin payload and the
surrounding COSE_Sign1. The `COSE_Sign1` and header structures follow the
conventions of {{RFC9052}}; only the BRP-specific payload is defined in full
here. The `hash` type is a byte string whose length is determined by the
negotiated hash algorithm and defaults to 32 octets (256 bits).

~~~~ cddl
; A complete bilateral pin is the pair of single-party pins.
BilateralPinPair = [
  party_a : BRP_Sign1,
  party_b : BRP_Sign1
]

; One party's signed side, as a tagged COSE_Sign1 (RFC 9052).
BRP_Sign1 = #6.18(COSE_Sign1)

COSE_Sign1 = [
  protected   : bstr .cbor BRP_ProtectedHeader,
  unprotected : BRP_UnprotectedHeader,
  payload     : bstr .cbor BilateralPin,   ; embedded payload
  signature   : bstr
]

; Protected (signed) headers. Labels per the COSE header registry.
BRP_ProtectedHeader = {
  1 => int,          ; alg: -8 (EdDSA/Ed25519) MTI; composite
                      ; identifier if the hybrid suite is negotiated
  4 => bstr,           ; kid: signer key id / Ed25519 public key
  ? payload_hash_alg => int  ; OPTIONAL Hash Envelope hash alg
}

BRP_UnprotectedHeader = {
  * label => any       ; MUST NOT carry pin-binding fields
}

; Hash type: width follows negotiated alg; 32 octets by default.
hash = bstr .size 32

; The signed pin payload: a CBOR map with integer keys.
BilateralPin = {
  0 => uint,           ; version (= 1)
  1 => hash,           ; local_root
  2 => hash,           ; counterparty_root   (DR1, MUST be signed)
  3 => hash,           ; local_entry_hash
  ? 4 => hash,         ; counterparty_entry_hash
  5 => HLC,            ; timestamp
  6 => uint,           ; sequence
  7 => hash            ; prev_entry_hash
}

; Hybrid logical clock.
HLC = [
  physical_ms : uint,  ; wall-clock milliseconds
  logical     : uint,  ; logical counter (0..65535)
  node_id     : uint   ; originating node identifier
]

; Placeholder; assigned from the COSE registry when registered.
payload_hash_alg = int
~~~~

The integer keys of the `BilateralPin` map are:

| Key | Field | Required |
|-----|-------|----------|
| 0 | version | yes |
| 1 | local_root | yes |
| 2 | counterparty_root (DR1) | yes |
| 3 | local_entry_hash | yes |
| 4 | counterparty_entry_hash | no |
| 5 | timestamp (HLC) | yes |
| 6 | sequence | yes |
| 7 | prev_entry_hash | yes |

## Canonicalization and Determinism

The CBOR encoding of the `BilateralPin` payload and of the protected header
MUST use Core Deterministic Encoding as defined in {{RFC8949}}, Section 4.2.
Concretely, an encoder producing signed content MUST observe all of the
following:

\* Map keys MUST be sorted by the byte-wise lexicographic order of their
  deterministic CBOR encodings, per {{RFC8949}}, Section 4.2.1.
\* Integers, byte-string lengths, array lengths, and map sizes MUST use the
  shortest (smallest) length encoding; preferred serialization is REQUIRED.
\* Indefinite-length items (strings, arrays, maps) MUST NOT appear in signed
  content.
\* Floating-point values MUST NOT appear in signed content; all numeric
  fields are integers.
\* Implementations SHOULD enforce configurable limits on nesting depth and
  total encoded size to bound resource use during verification.

Because the signature covers the exact encoded octets, a verifier that
re-encodes a decoded payload MUST obtain byte-identical output; any
deviation indicates a non-deterministic or tampered encoding and the entry
MUST be rejected.

## Note on a Native Deterministic Profile (Informative)

A reference implementation MAY use a native deterministic CBOR profile
internally instead of COSE. The BON reference implementation, for example,
serializes signed content with a DAG-CBOR profile ("DRISL") whose
normalization rules are a strict subset of the determinism requirements
above: no floats in signed content; content identifiers encoded with CBOR
tag 42 and a 0x00 multibase prefix; map keys sorted by UTF-8 byte order per
{{RFC8949}}, Section 4.2.1; 64-bit signed integer range; and configurable
depth and size limits. It hashes signed content with BLAKE3-256 and signs
the entry hash with raw Ed25519, rather than wrapping the result in
COSE_Sign1.

Such a native profile is permitted PROVIDED the implementation can emit the
COSE_Sign1 interoperability form defined in this section on request. The two
representations are bijective over the same set of signed fields (version,
local root, counterparty root, entry hash, counterparty entry hash,
timestamp, sequence, and previous-entry hash): the same field values, the
same negotiated hash, and the same Ed25519 key yield equivalent signatures,
so a recipient can verify either form and a gateway can transcode between
them losslessly.

## Note on the COSE Hash Envelope (Informative)

The pin-binding fields (`local_root`, `counterparty_root`,
`local_entry_hash`, and `counterparty_entry_hash`) are themselves hash
values rather than application content. As an OPTIONAL optimization, an
implementation MAY carry these hashes directly using the COSE Hash Envelope
pattern {{I-D.ietf-cose-hash-envelope}}, setting the Hash Envelope's
payload-hash-algorithm protected header to the negotiated hash algorithm
instead of re-transmitting (or re-hashing) any underlying content. This
avoids carrying content that the verifier never needs, since BRP verifies
relationships among hashes, not the data behind them. When the Hash Envelope
optimization is used, the payload-hash-algorithm header MUST match the
negotiated hash function used to compute the roots and entry hashes, and the
determinism requirements of the preceding subsection continue to apply to
the surrounding COSE structure.


# The Handshake

The Bilateral Handshake Protocol (BHP) is the procedure by which two
parties, an initiator A and a responder B, jointly create a durable
bilateral pin: a matched pair of signed ledger entries, each of which
embeds the other party's pre-interaction ledger root. BHP runs in
four phases. In Phase 0 (ZKP-Preflight, OPTIONAL) each party proves
admission properties of its ledger in zero knowledge before any
contents are exchanged. In Phase 1 (Preflight) the parties exchange
and mutually authenticate their pre-interaction roots, identities,
and negotiated parameters. In Phase 2 (Commit) each party constructs
a new ledger entry that embeds the counterparty's root and exchanges
a signed commitment over that entry. In Phase 3 (Pin) each party
verifies the counterparty's commitment and, on success, appends its
entry to its own append-only ledger, yielding the durable pin. The
phases are sequential: a party MUST NOT enter a later phase before
the completion conditions of the prior phase are satisfied.

Throughout this section, r_A and r_B denote the pre-interaction
ledger roots (32-byte hashes of the current ledger head) of A and B
respectively; h_A and h_B denote the hashes of the pin entries
constructed by A and B. From the perspective of a single party, its
own root and entry hash are r_local and h_local, and the
counterparty's are r_remote and h_remote. The countersign payload
that a party signs in the Commit phase is

      H(r_local || r_remote || h_local)

where H is the negotiated hash algorithm and "||" denotes
concatenation of the raw byte strings.

## State Machine

A BHP session is modelled as a deterministic state machine. The
states are Init, ZKP-Preflight, Preflight, Commit, Pin, Complete,
and Failed. Complete and Failed are terminal. A session in any
non-terminal state that observes an abort condition (signature
failure, timeout, malformed message, or policy rejection)
transitions to Failed; for brevity those edges are summarised by the
"any non-terminal" row of the table rather than repeated per state.

The events are the receipt of a message from the counterparty, the
local completion of a computation or append, the negotiated decision
to skip an OPTIONAL phase, and the firing of a timeout.

The following transition table is normative.

| Current state | Event / action | Next state | Condition |
|---|---|---|---|
| Init | session start, ZKP used | ZKP-Preflight | local policy requires/offers ZKP |
| Init | session start, ZKP skip | Preflight | both parties agree to skip Phase 0 |
| ZKP-Preflight | both proofs verified | Preflight | each proof satisfies local admission policy |
| ZKP-Preflight | proof invalid/rejected | Failed | verification fails or policy not met |
| Preflight | both preflights verified | Commit | both signatures valid over preflight tuple |
| Preflight | signature invalid | Failed | counterparty preflight signature bad |
| Commit | both commits verified | Pin | both countersign signatures valid |
| Commit | signature invalid | Failed | counterparty commit signature bad |
| Pin | local entry appended | Complete | append-only invariant preserved |
| Pin | verify/append failure | Failed | signature invalid or append refused |
| any non-terminal | timeout / abort | Failed | timer expiry, malformed frame, or policy |

The figure below shows the principal flow. The OPTIONAL Phase 0 is
bypassed by the dashed edge when both parties agree to skip it. Every
non-terminal state additionally has an (omitted) edge to Failed.

                       +------+
                       | Init |
                       +------+
                          |
                 ZKP?  +--+--+  skip
                       |     |
                       v     |
              +---------------+   |
              | ZKP-Preflight |   |   (Phase 0, OPTIONAL)
              +---------------+   |
                       |          |
            both proofs ok        |
                       |          |
                       v          v
                  +-----------------+
                  |    Preflight    |          (Phase 1)
                  +-----------------+
                       |
            both signed roots ok
                       |
                       v
                  +-----------------+
                  |     Commit      |          (Phase 2)
                  +-----------------+
                       |
          both countersigns ok
                       |
                       v
                  +-----------------+
                  |      Pin        |          (Phase 3)
                  +-----------------+
                       |
              local entry appended
                       |
                       v
                  +-----------------+        +--------+
                  |    Complete     |        | Failed |
                  +-----------------+        +--------+
                       (terminal)             (terminal,
                                          reachable from any
                                          non-terminal state)

## ZKP-Preflight

Phase 0 is OPTIONAL and algorithm-agile. It allows each party to
require, as an admission condition, that the counterparty prove
selected properties of its ledger -- for example that the ledger
length is at least some threshold, that the ledger conforms to a
declared schema, or that no revocation is outstanding -- WITHOUT
revealing the ledger's contents.

The proof system is negotiated between the parties and is otherwise
out of scope for this revision. The reference implementation
uses BBS+ over BLS12-381 but treats Phase 0 as stubbed; an
implementation MAY skip Phase 0 entirely. If Phase 0 is skipped, the
session transitions from Init directly to Preflight, and no proof
material is exchanged. A party that requires Phase 0 by local policy
MUST treat a counterparty's refusal to participate as an abort to
Failed.

When Phase 0 is performed, each party sends a ZKP-Preflight message,
an envelope specified here only abstractly:

      proof_suite   negotiated identifier of the proof system
      statement     the property/predicate being proven (e.g. an
                    admission predicate over ledger length, schema
                    conformance, or revocation status)
      proof         the opaque proof bytes for the named suite
      nonce         a fresh anti-replay value chosen by the verifier

The sender computes the proof over its private ledger witness for the
asserted statement under the negotiated suite, bound to the
verifier's nonce. The receiver verifies the proof against the stated
predicate under proof_suite and checks the nonce for freshness. The
phase succeeds when each party has verified the other's proof and
each proof satisfies the receiver's local admission policy; the
session then advances to Preflight. The phase aborts to Failed if any
proof fails verification, if a nonce is stale or reused, or if a
verified statement does not satisfy local admission policy. A party
MUST NOT proceed to Preflight on the strength of an unverified or
policy-rejected proof.

## Preflight

In Phase 1 the parties exchange their pre-interaction roots and the
identity and parameter metadata needed for the rest of the handshake,
and they mutually authenticate that exchange.

The Preflight message is a COSE_Sign1-signed CBOR map. The protected
header carries the signer's algorithm identifier; the payload is a
CBOR map with the following fields:

      local_root      bstr, 32 bytes -- hash of the sender's current
                      ledger head (r_A for A, r_B for B)
      nonce           bstr, 16 bytes -- a fresh random value chosen by
                      the sender for this session (n_A for A, n_B for B)
      identity        tstr -- the sender's stable identity string
                      (e.g. a DID)
      operation       int/tstr -- the operation code being pinned
      object_kind     int/tstr -- the kind of object being pinned
      verifying_key   bstr, 32 bytes -- the sender's public
                      verifying key
      params          map -- negotiated parameters: signature
                      algorithm, hash algorithm, ledger-format
                      identifier, and OPTIONAL extensions

The two per-party nonces define a session identifier

      session_id = n_A || n_B

that is unique to this handshake instance with overwhelming
probability. The COSE_Sign1 signature covers the tuple

      ( preflight-tag || local_root || remote_root || n_local || n_remote )

where preflight-tag is a fixed domain-separation label for this
message type, remote_root is the root the sender has most recently
learned from the counterparty, and n_remote is the counterparty's
nonce (remote_root and n_remote may be empty on the first message of
the round; implementations MUST bind both once known so that the two
parties' signed views of the session agree).

The sender computes its signature over that tuple using the signature
algorithm named in params. The receiver MUST verify the COSE_Sign1
signature against the verifying_key carried in the message, MUST
confirm that the negotiated params are mutually acceptable, MUST
confirm that local_root is a well-formed value of the negotiated hash
width, and MUST reject a Preflight whose nonce it has seen in a prior
session. The phase succeeds when both parties have sent and verified a
Preflight message; each party then holds the other's authenticated
pre-interaction root (A holds r_B, B holds r_A), the agreed
session_id, and the agreed parameters, and the session advances to
Commit. The phase aborts to Failed if signature verification fails, if
the verifying_key does not match the asserted identity under local
policy, if parameters cannot be reconciled, or if any field is
malformed. A party MUST NOT advance to Commit until it holds an
authenticated remote root. To prevent algorithm-downgrade attacks, the
negotiated params MUST be covered by the Preflight signature (see
Security Considerations).

## Commit

In Phase 2 each party binds itself to the counterparty's root by
constructing a pin entry and exchanging a signed commitment over it.

Each party constructs a new ledger entry whose signed content embeds
the counterparty's authenticated pre-interaction root (the cascade
requirement, DR1): A's entry embeds r_B, B's entry embeds r_A. The
entry is encoded as specified in "The Bilateral Pin Entry"; the
party computes its entry hash h_local = H(entry) under the negotiated
hash algorithm. An entry that does not embed the counterparty's root
MUST NOT be committed.

The Commit message is a COSE_Sign1-signed CBOR map whose payload
carries:

      entry_hash      bstr -- h_local, the hash of the sender's pin
                      entry
      signature       bstr -- the countersignature defined below

The countersignature is produced over the countersign payload

      H( local_root || remote_root || h_local )

computed with the negotiated hash algorithm and then signed with the
negotiated signature algorithm. (Equivalently, A signs
H(r_A || r_B || h_A) and B signs H(r_B || r_A || h_B).)

A Commit message is exchanged within the session established in
Preflight: the receiver MUST associate it with an active session by
its session_id and MUST reject a Commit that cannot be bound to one.
The receiver MUST verify the counterparty's countersignature by
recomputing the payload from its own stored view -- that is,
H( remote_root || local_root || remote_entry_hash ), which for the
receiver evaluates to the same byte string the sender signed -- using
the counterparty's verifying_key from Phase 1. Because the countersign
payload is bound to this session's pre-interaction roots (which are
the parties' actual ledger heads at handshake time) and to the
specific pin entry hash, a Commit captured from one session cannot be
replayed into another: a different session has different roots, and a
different entry has a different hash. Commit order is
independent: A's and B's Commit messages MAY arrive in either order,
and a party MAY send its own Commit before receiving the
counterparty's. The phase succeeds once both Commit messages have
been received and each party has verified the other's
countersignature; the session then advances to Pin. The phase aborts
to Failed on any signature-verification failure or malformed message.

Once a party has sent its Commit message it MUST NOT alter its
committed root or its committed entry; the values r_local and h_local
are fixed for the remainder of the session.

## Pin

In Phase 3 each party finalises the handshake by durably recording
its half of the pin.

Each party re-verifies the counterparty's Commit countersignature (or
relies on the verification already performed in Phase 2, which MUST
have succeeded). On success, the party APPENDs its pin entry -- the
entry whose hash is h_local, encoded per "The Bilateral Pin Entry" --
to its own append-only ledger, and the session transitions to
Complete. The durable bilateral pin is the resulting pair of signed
entries, one in each party's ledger, each embedding the other party's
pre-interaction root.

On signature-verification failure the session transitions to Failed
and the pin entry MUST NOT be appended. A party MUST NOT append its
pin entry before it has verified the counterparty's commitment, and
MUST NOT append an entry that would violate the append-only invariant
of its ledger.

A pin signed under a key that was valid at the time of the handshake
remains verifiable after that key is later rotated; the verifier
walks the signer's key-rotation history. This forward-security
property is specified in the Security Considerations section and is
not duplicated here.

## Liveness and Timeouts

Each interactive phase SHOULD enforce a configurable timeout on the
receipt of the expected counterparty message. The reference
implementation uses a default of 30 seconds for the interactive
phases (Preflight, Commit, and Pin). On timer expiry the session
aborts to Failed.

Any such abort MUST be safe: a party that aborts before successfully
appending its pin entry MUST NOT leave a partial pin in its ledger,
and a party that has already appended MUST treat the session as
Complete rather than retroactively unwinding the appended entry.
Because Commit order is independent, an implementation MUST NOT treat
the arrival of its own sent Commit, or the absence of the
counterparty's, as a completion condition; only mutual verification
advances the state.

Retransmission policy is implementation-defined. An implementation
MAY retransmit unacknowledged Preflight or Commit messages within the
phase timeout, provided retransmission does not cause a committed
root or entry to change.

## Error Handling

All aborts transition the session to Failed, which is terminal. On
abort an implementation SHOULD signal the abort reason to the
counterparty so that the peer can release session state promptly, but
it MUST NOT append a pin entry for a failed session under any
circumstances.

Error frames are not authenticated unless they are carried inside an
already-established secure channel (see "Channel Composition"). A
receiver therefore MUST NOT treat an unauthenticated error frame as
proof of any ledger or identity fact, and MUST NOT use it to advance
state; such a frame is at most a hint to start the local timeout-and-
abort path, which is itself safe by the rules of the preceding
subsection.

## Channel Composition

The BHP is transport-agnostic: it runs over any reliable,
bidirectional, in-order channel. The following compositions are
informative and do not constrain conformance.

For an initial exchange between parties that have not previously
communicated, BHP MAY be composed with a Noise_XX handshake, which
provides mutual authentication and identity hiding before the
Preflight identity metadata is exchanged. For reconnection between
parties that already know each other's static keys, BHP MAY be
composed with Noise_IK. In either case the BHP messages, including
error frames, travel inside the resulting encrypted channel and
thereby gain authentication beyond the per-message COSE_Sign1
signatures. BHP can also run over QUIC {{RFC9000}}, using a QUIC
stream as the reliable bidirectional channel.

BHP does not itself bind its messages to the enclosing channel. Session
binding within the protocol comes from the Preflight joint nonce, which ties
each Commit to one specific session; an attacker relaying an unmodified BHP
exchange between channels gains no forgery advantage, because it cannot alter
roots or signatures in flight. What relaying can change is only which channel
the completed exchange is observed on. Deployments that require a pin to be
evidence of a specific channel SHOULD compose BHP with a transport that
provides channel binding (e.g., the Noise patterns above) or include
channel-identifying material in the data over which the parties compute their
roots. An explicit channel-binding field is a candidate for a future revision
of this document.


# Security Considerations

This section analyzes the security of Bilateral Root Pinning (BRP). The core
guarantee is a tamper-detection bound that follows from two structural
properties of the protocol, (P1) Detection and (P2) Non-Equivocation. The
companion document {{BON-Social-Immutability}} proves a separation theorem
(Theorem 4, §4.8): within the static, independent-discovery model below, (P1)
AND (P2) together are SUFFICIENT -- for every system -- for the tamper-detection
failure probability to decay exponentially in verification depth, and are
NECESSARY among *severable* systems (those in which a participant can confine a
cover to a single edge). For a severable system under (P1) alone -- without (P2)
-- no verification strategy beats the single-level bound f^m at any depth; the
intermediate, non-severable band in which (P2) fails yet the one-edge cover is
inadmissible is left open. We state
these two properties and their definitions self-containedly here; the full
proofs appear in {{BON-Social-Immutability}} and are sketched in Appendix A.

Throughout, the following notation is used:

\* f -- the probability that any given entity is corruptible (corruption
  probability), with 0 <= f < 1.
\* m -- the number of counterparties a verifier samples at the first level of
  verification.
\* d -- the recursive verification depth.
\* kappa -- the per-level branching factor: the number of counterparties
  checked per corrupt entity at each subsequent level.
\* Phi(d) -- the cascade amplification factor, defined below.
\* N -- the population size (number of participating entities).
\* k -- the arity of an interaction (k = 2 is the bilateral case).

A BRP "pin" is the artifact defined in the protocol body: a counterparty's
signature over an entity's committed ledger root together with a timestamp and
the binding context. A "ledger" is the append-only, hash-chained sequence of
entries an entity maintains; entry t commits to all prior entries through the
chained hash, so the root after entry p, written h_a\[p\], commits to the
entire prefix.

## (P1) Detection

(P1) Detection is the property that an entity cannot alter its committed state
without losing the consent of every honest counterparty.

Formally: if an entity a changes its committed state without the
counterparty's consent, the bilateral consistency predicate fails for every
honest counterparty, with certainty. For a hash-chained ledger this is
concrete. A counterparty j that interacted with a after a's ledger
position t holds a pin containing a's root h_a\[p\] for some p > t. If a
later falsifies an entry at position t, the hash cascade propagates: the
recomputed root h'_a\[p\] differs from h_a\[p\] with overwhelming probability
under collision resistance of the hash function. The signature stored in j's
pin was computed over h_a\[p\], so it no longer verifies against the falsified
chain. Detection by an honest counterparty is therefore certain, not
probabilistic.

For a corrupt counterparty to suppress this detection, it MUST produce a fresh
signature over h'_a\[p\], which requires its private signing key; an honest
counterparty will not do this. Consequently, to evade ALL direct detection, the
adversary MUST corrupt every counterparty in the sampled set. With m such
counterparties, each independently corruptible with probability f, the
probability that all are corrupt is f^m.

This corresponds to Lemma 1 (Direct Detection) of {{BON-Social-Immutability}}.

## (P2) Non-Equivocation

(P2) Non-Equivocation is the property that a participant presents a single,
coherent committed state to ALL of its counterparties: it cannot expose one
state on one edge and a different state on another. Equivalently, covering for
another entity's falsification on one edge forces a self-modification that is
visible on EVERY edge, not just the one being covered.

Non-equivocation is the load-bearing property of the density effect, and it does
NOT follow from append-only chaining alone. A system can satisfy (P1) yet allow
a participant to equivocate per edge -- the classical PMC fault-diagnosis model
is the canonical such (P1)-without-(P2) witness, in which a unit's test outcome
on one edge is not bound to the state it shows its other testers, so a faulty
unit equivocates at no cost (see Appendix A and {{BON-Social-Immutability}},
Corollary on PMC necessity). Under (P1) alone the failure probability is pinned
at the depth-invariant floor f^m. It is (P2) that converts verification depth
into an exponent.

In BRP, non-equivocation is enforced cryptographically by the cascade
requirement DR1: the commit step requires that each party embed the
counterparty's pre-interaction root inside its OWN signed entry content, so that
the embedded counterparty root is hashed into the very ledger root the party
presents to everyone. Because that root is single-valued, a corrupt
counterparty j cannot show one chain state to the party a it is covering for and
a different one to its other counterparties. Concretely: if j re-signs a's
falsified root to help a, the embedded value h_a\[p-1\] recorded inside j's own
entry no longer matches a's falsified chain, which now exhibits h'_a\[p-1\]. To
erase the mismatch, j MUST modify its own entry to embed the falsified value
h'_a\[p-1\]. By DR1 that modification changes j's own root and, by the same hash
cascade as in (P1), all of j's subsequent roots -- the single root j now
presents to everyone. Entity j therefore faces exactly the detection problem
that a originally faced: every honest counterparty of j detects j's
self-falsification with certainty (P1). Equivocation -- presenting the falsified
root only on the covered edge while showing the honest root elsewhere -- is
precisely what DR1 forecloses, because both roots would have to be accepted by
the same chain hash, which is an H-collision. Corruption therefore does not
merely cost the price of one bribe; it propagates through the pin graph,
manufacturing a fresh, independent detection surface at each corrupt entity.

This corresponds to Lemma 2 (Cascade Propagation) of {{BON-Social-Immutability}}
-- the cryptographic realization of (P2) via DR1 -- and to the necessity half
of that document's separation theorem (Theorem 4, §4.8), which holds among
severable systems.

## Density Effect Bound

(P1) and (P2) together yield the headline result: tamper-detection failure
probability that is exponential in verification depth. The separation theorem of
{{BON-Social-Immutability}} (Theorem 4, §4.8) establishes that, among *severable*
systems, both properties are required: a severable (P1) system under (P1) alone
yields only the depth-invariant floor f^m (necessity), while (P1) AND (P2) yield
the exponential decay below in every system (sufficiency).

Let D_d denote the number of DISTINCT participants a verifier checks across all
levels of the recursive verification (defined precisely below). The general
cryptographic bound is

      P(undetected) <= f^{D_d} + D_d * ( eps_cr + eps_euf )

where eps_cr is the maximum advantage of a probabilistic polynomial-time
adversary against the collision resistance of the negotiated hash function H,
and eps_euf is the corresponding advantage against the EU-CMA security of the
signature scheme. The additive term D_d \* (eps_cr + eps_euf) arises from a union
bound over the at most D_d per-edge cryptographic checks (each (P1)/(P2)
violation reduces to an H-collision or a signature forgery); it is negligible
whenever the primitives are secure and D_d is polynomial. We carry it explicitly
rather than absorb it into negl(lambda) so that the information-theoretic core
f^{D_d} is not conflated with the cryptographic soundness on which (P1) and (P2)
rest. The i.i.d.-corruption adversary makes no use of collisions or forgeries
and so achieves f^{D_d} exactly (Tightness, below). This is Theorem 1
(Density Effect), with its reduction lemma, of {{BON-Social-Immutability}}.

Define the cascade amplification factor:

               (kappa-1)^d - 1
      Phi(d) = ---------------    for kappa > 2
                  kappa - 2

      Phi(d) = d                  for kappa = 2
      Phi(d) = 1                  for kappa = 1

A verifier that samples m counterparties and recursively verifies to depth
d with branching factor kappa checks D_d = m \* Phi(d) distinct entities in the
tree-like regime. Because each distinct honest entity is an independent,
certain detector (P1), and because covering for any one of them requires a
self-modification that, by non-equivocation (P2), is visible to ALL of that
entity's neighbours and recreates the same exposure, the probability that a
falsification escapes detection is bounded by:

      P(undetected) <= f^{ m * Phi(d) } + D_d * ( eps_cr + eps_euf )

with D_d = m \* Phi(d) in the tree-like regime. Up to the negligible
cryptographic term, this bound is EXACT: the adversary that corrupts each entity
independently and identically with probability f (the i.i.d.-corruption
adversary) achieves f^{D_d} with equality and uses no collisions or forgeries.
No adversary operating under the same corruption budget and the assumptions
below can do better. This corresponds to Theorem 1 and Proposition 1
(Tightness) of {{BON-Social-Immutability}}.

For k-party interactions the bound generalizes to:

      P(undetected) <= f^{m * Phi(d,k)} + negl,  Phi(d,k) = (k-1) * Phi(d)

recovering the bilateral case at k = 2.

Concretely, for f = 0.1, m = 3, kappa = 3, and d = 2, we have
Phi(2) = 1 + (kappa-1) = 1 + 2 = 3, so D_2 = m \* Phi(d) = 9 and
P(undetected) <= 10^-9 + negl. Nine independent corruptions must all
succeed. Appendix B walks this example through level by level. Without (P2),
the same parameters would be pinned at the floor f^m = f^3 = 10^-3 regardless
of depth -- the separation theorem made concrete.

### Preconditions

The bound above holds under three explicit assumptions. Implementers MUST treat
these as the bound's operating envelope; where an assumption fails, the bound
degrades as described.

\* (A1) Independent static corruption. Each entity is independently
  corruptible with probability f, fixed before the interaction graph forms.
  Correlated corruption (an adversary who concentrates corruption on the
  verification tree) violates (A1) and can raise P(undetected) above the
  bound.

\* (A2) Independent discovery. The verifier discovers counterparties through
  mechanisms the adversary cannot steer toward corrupt entities. (A2) is
  load-bearing; see "Discovery and Availability Assumptions" below. If the
  adversary controls the discovery path, the bound degrades to f^(m') where
  m' <= m counts only the independently discovered counterparties.

\* (A3) Tree-like regime. The verification tree to depth d encounters
  distinct entities at each level. This holds with high probability when
  d < (1 - epsilon) \* log N / log kappa for population N and any
  epsilon > 0.

Notably, the bound requires NO global honest-majority assumption. The corruption
probability f MAY exceed 1/3 (or even 1/2); the bound remains exponential
in d. This distinguishes BRP from quorum- or stake-based mechanisms, whose
guarantees collapse past a fixed adversarial fraction.

### Finite-Population Correction

In a finite population the verification tree may revisit entities, reducing the
count of distinct detectors below m \* Phi(d). A birthday-paradox argument
gives the expected number of distinct checks:

      E[D_d] >= m * Phi(d) * ( 1 - (m * Phi(d) - 1) / (2N) )

The correction is minor for N >= 50, where D_d concentrates tightly around
its expectation. For very small, tight-knit populations the effective exponent
shrinks, but the qualitative result -- exponential growth of detection with
connectivity -- is unaffected. See Appendix A and {{BON-Social-Immutability}}
(Corollary 1.1, tree-like regime) for the high-probability formulation.

## Forward Security

BRP provides forward security for pin artifacts: a pin created before time t
remains verifiable after t even if the signer's long-term signing key is later
compromised.

Verification of a pin from a prior key-rotation era walks the signer's rotation
history. Each rotation entry is itself a ledger entry signed by the predecessor
key, so the chain of authority from the original signing key to the current key
is cryptographically continuous and committed inside the signer's hash chain. To
verify an old pin, a verifier confirms the signature against the key that was
authoritative at the pin's timestamp and then confirms each subsequent rotation
back to a currently trusted anchor.

An attacker who compromises a signing key at some later time t' > t cannot use
it to forge a pin dated t. Doing so would require also forging the rotation
history so that the compromised key appears authoritative at t, which in turn
requires rewriting the signer's hash-chained ledger -- defeated by the same
chain-integrity argument that underpins (P1). Key compromise at t' therefore
grants no retroactive authority over pins predating the compromised key's era.

The reference design recovers from key loss or compromise using FROST threshold
signing {{RFC9591}}, which distributes signing authority so that no single
compromised share forges a signature. The recovery mechanism is informative and
out of scope for this document.

## Post-Quantum Considerations

BRP adopts a negotiated, hybrid-capable signature posture.

Classical Ed25519 is the default and is mandatory-to-implement. A hybrid mode
that combines Ed25519 with ML-DSA-65 {{FIPS204}} is OPTIONAL and, when used, is
negotiated during Preflight. Hybrid signatures are encoded using the composite
construction of {{I-D.ietf-lamps-pq-composite-sigs}}; the hybrid terminology in
this document follows {{I-D.ietf-pquip-hybrid-signature-spectrums}}.

The security argument for the hybrid mode is that a pin signed with the
composite remains unforgeable as long as at least one of the two constituent
schemes is unbroken. This provides protection against retroactive forgery in a
world where cryptographically relevant quantum computers (CRQCs) exist: even if
Ed25519 is later broken, the ML-DSA-65 component continues to bind the pin, and
vice versa.

It is important to scope the threat correctly. Pins protect the INTEGRITY and
AUTHENTICITY of committed state, not confidentiality. There is no plaintext to
capture, so the "harvest-now, decrypt-later" concern that motivates post-quantum
key encapsulation (e.g., ML-KEM {{FIPS203}}) does not apply to the pin itself. The
concern that the hybrid mode addresses is
retroactive forgery of old pins: an adversary with a future CRQC attempting to
fabricate signatures over historical roots. Because forging a pin also requires
defeating the hash-chain integrity that anchors the rotation history (see
Forward Security), the hybrid signature closes the remaining signature-level
exposure.

### Migration Path

Deployments are expected to evolve through three stages.

1. Classical-only. The Ed25519 baseline. Suitable for deployments with
   short-lived pins or a low assessed CRQC risk.

2. Hybrid. Ed25519 + ML-DSA-65 composite signatures, negotiated in Preflight
   as described above. Each pin carries the composite; a verifier MAY accept
   the classical component alone as a degraded mode but SHOULD verify the
   full composite where its policy permits. This stage suits long-lived pins
   whose evidentiary value must outlast the classical assumptions.

3. Post-quantum-only. ML-DSA-65 (or a successor) alone. Appropriate only
   after a classical break, or once the post-quantum scheme has accumulated
   sufficient independent confidence to stand alone. This stage is
   forward-looking and is not recommended by this document.

A deployment MAY mix stages across its installed base: pins from different
counterparties are each verified under the parameters authenticated in their
own Preflight negotiation, which are fixed at signing time. Key rotation
interacts with migration: a rotation that carries a party from a classical to
a hybrid key is co-signed by the predecessor key like any other rotation (see
Forward Security), and a verifier walking the rotation history verifies each
link under the parameters in force when that link was created.

## Threat Models

We analyze BRP against three adversary classes of increasing power.

### Passive Adversary

A passive adversary observes the communication channel and any published
attestations but does not modify traffic. Such an adversary cannot forge
signatures (under the security of the chosen signature scheme) and therefore
cannot defeat (P1) or (P2). What it can learn is metadata: which entities pinned
which, and when. A pin, by its nature, is evidence that a relationship existed
at a point in time, so even a purely passive observer who sees a pin learns that
fact.

Mitigations reduce, but do not eliminate, this leakage. The handshake MAY use a
mutual-authentication-with-identity-hiding pattern (e.g., Noise_XX) so that
identities are not exposed on the wire during the interaction.
Counterparty-side publication MAY be directed to a pseudonymous index, so that
the attestation does not directly name the participants. The residual leakage --
that some relationship existed -- is intrinsic to a verifiable bilateral pin.

### Active Adversary

An active adversary can inject, modify, replay, or drop messages. BRP resists
these as follows.

\* Replay. A Commit message is bound to the specific pre-interaction roots of
  both parties, to the derived entry hash, and to a specific session (via the
  Preflight joint nonce). Replaying a Commit into a different session or against
  different roots fails the binding check, so a captured Commit cannot be reused.

\* Substitution / forgery. Substituting a different root or entry into a pin
  requires producing a valid signature over the substituted value. Absent the
  signer's key, this is a signature forgery and is infeasible under the security
  of the signature scheme.

\* Man-in-the-middle. An attacker relaying messages between two honest parties
  without holding either party's key cannot produce a valid mutual pin: each
  party signs the other's actual post-interaction root, and an interposer who
  cannot sign on behalf of a party cannot complete the mutual binding.

\* Downgrade. Because algorithm and hash selection are negotiated, an active
  adversary might attempt to force the parties onto the weakest mutually
  supported parameters. To prevent this, parameter negotiation (signature
  algorithm and hash) MUST be authenticated: the negotiated parameters MUST be
  signed in Preflight so that any tampering with the negotiation is detected
  before commitment.

\* Denial of service. BRP does not prevent an active adversary from
  disrupting a session: any message can be dropped or corrupted, and the
  affected handshake then aborts per the error-handling rules without
  producing a mutual pin. What BRP guarantees under disruption is that no
  partial or inconsistent pin results and that a counterparty's failure to
  complete is observable to the other party. Availability is a transport and
  deployment concern.

\* Key substitution. An attacker that causes each honest party to accept an
  attacker-controlled public key during Preflight -- a full key-substitution
  man-in-the-middle -- defeats the mutual binding by becoming the actual
  counterparty in two separate handshakes. Within BRP, the signed Preflight
  makes the keys part of the authenticated negotiation, so the attack
  requires the honest parties to accept the wrong keys as genuine in the
  first place. Defeating it therefore rests on key validation -- out of band,
  via prior pins with the same counterparty, or via the identity layer above
  BRP -- or on composing BHP with a mutually authenticated transport (see
  Channel Composition).

### Adaptive Adversary

An adaptive adversary may corrupt entities during or after the protocol, using
observations of the interaction graph and the verifier's queries to choose
targets. This is strictly stronger than the static model (A1) and, in its
unrestricted form, can defeat detection: an adversary able to instantaneously
corrupt every entity in the sampled verification tree drives P(undetected)
toward 1. This is precisely the f^{D_d} event in which every checked
entity turns out corrupt; the bound does not protect against an adversary who
can manufacture that condition on demand.

The realistic case is captured by a delta-delayed adaptive model: corruption
takes operational effect only after a delay delta from the adversary's
decision. If delta exceeds the verifier's exploration time T_verify, the
verifier completes its traversal before any adaptively chosen corruption can
activate, and the static bound transfers verbatim by a direct simulation (a
delta-delayed adaptive adversary is reproduced, with identical success
probability, by a static adversary fixing its corrupt set at the instant
verification begins), so

      P(undetected) <= f^{D_d} + D_d * (eps_cr + eps_euf).

{{BON-Social-Immutability}} also gives the finer, rate-limited characterization:
if the adversary may additionally corrupt entities at rate rho during the
verification window -- at most C = floor(rho \* T_verify) of them -- then
detection failure remains exponentially small in D_d for every rate below the
honest-detector budget, P(undetected) <= exp(-eta^2 (1-f) D_d / 2) + negl
whenever C <= (1 - eta)(1 - f) D_d. This identifies a single sharp threshold:
the bound is exponentially small whenever rho \* T_verify < (1 - f) D_d, and is
information-theoretically lost above it (the adversary corrupts every checked
honest detector within the window and evades with certainty -- the
P(undetected) -> 1 case above). In practice verification to modest depth
completes in seconds to minutes, whereas social corruption (bribery, phishing,
key compromise) takes hours to months, so the in-window budget rho \* T_verify
sits far below (1 - f) D_d and the static bound applies with overwhelming
margin. We state the boundary honestly: the guarantee rests on this timing
separation, and an adversary with no corruption delay relative to verification
is outside the model. See the delta-delayed and rate-limited adaptive
propositions of {{BON-Social-Immutability}}.

### Other Considerations

Three further failure classes sit outside the three adversary models above.

\* Compromise of a single signing key. An attacker holding a party's current
  private key can forge new pins bearing that party's signature from the
  moment of compromise. Pins formed before the compromise retain their
  evidentiary value: it is anchored by the hash-chained rotation history (see
  Forward Security), which the attacker cannot rewrite retroactively.
  Deployments SHOULD rotate keys on a schedule that bounds the window in
  which a compromised key can be misused.

\* Equivocation across counterparties. A party maintaining divergent ledger
  states toward different counterparties is exactly the behavior that (P2)
  targets: the inconsistency is certain to be exposed once any two of its
  counterparties compare the roots embedded in their pin entries, and the
  Density Effect bound quantifies how quickly ordinary cascade verification
  forces that comparison. Detection is by comparison: a deployment obtains it
  either through explicit cross-checks or through the routine verification
  traffic the bound models.

\* Hash or signature breaks. A catastrophic break of the hash function
  collapses both (P1) and (P2): chained roots no longer bind history. A break
  of the signature scheme collapses authenticity. The hybrid signature mode
  (see Post-Quantum Considerations) mitigates a break of one signature
  algorithm but not of both simultaneously, and provides no protection
  against a hash break; hash agility is therefore part of the negotiated,
  authenticated parameter set.

## Discovery and Availability Assumptions

Third-party verification of a pin requires access to at least one party's ledger
or to a published attestation. Because BRP is bilateral, each party owns an
independent record of every interaction: counterparty-side publication therefore
resolves the basic availability problem, since suppressing the target's own copy
does not suppress the counterparty's.

Discovery, assumption (A2), is load-bearing for the Density Effect bound: the
verifier must be able to reach counterparties through channels the adversary
cannot steer. The reference design layers several independent discovery
channels, each with a distinct and increasing suppression cost:

\* Local broadcast (e.g., link-local discovery): suppression requires
  physical surveillance of every interaction.
\* Relays operated by independent parties: suppression requires silencing all
  independent relays simultaneously.
\* A DHT with deterministic addressing, where the lookup key is derived from
  the interaction itself so the adversary cannot choose which nodes are
  authoritative: suppression requires a large-scale eclipse attack against the
  targeted addresses.
\* Optional indexers for convenience: not required for security, and their
  absence degrades to the layers above.

The channels are independent, so an adversary must suppress all of them at once
to defeat discovery. Counterparty-side publication is the strongest single
channel because the adversary does not control the counterparty's publication
path.

We are explicit about the failure mode: if an adversary can suppress ALL
independent discovery channels for a target, then (A2) fails, the verifier can
no longer independently reach counterparties, and the Density Effect bound
degrades accordingly (toward f^(m') over only the reachable counterparties).
Discovery diversity is thus a security parameter, not an implementation detail.

## Privacy Considerations

A bilateral pin is, by construction, durable evidence that a relationship
existed between two entities at a given time. Publishing attestations therefore
leaks the social graph: an observer aggregating published pins can reconstruct
who interacted with whom and when. This is in direct tension with the very
property that makes BRP useful -- third-party verifiability -- and that tension
cannot be fully eliminated, only managed.

Several mitigations reduce the exposure:

\* ZKP-Preflight. Parties MAY gate admission to an interaction using a
  zero-knowledge proof during Preflight, proving the predicate required to
  proceed without revealing the underlying contents.
\* Pseudonymous publication. Attestations MAY be published under pseudonymous
  identifiers rather than long-term identities, so that aggregation does not
  trivially deanonymize participants.
\* Selective disclosure. Future versions MAY use selective-disclosure
  signatures (e.g., BBS+) so that a holder can prove properties of a pin without
  revealing the full attestation.

Deployers SHOULD choose a publication and identifier strategy commensurate with
the sensitivity of the relationships being recorded, recognizing the unavoidable
trade-off between verifiability and relationship privacy.


# Operational Considerations

Bilateral pins are durable artifacts embedded in both parties'
ledgers, but third-party verification requires access to at least
one party's ledger or to a published attestation. Counterparty-side
publication -- in which a party publishes lightweight pin
attestations to a queryable index -- resolves the availability
problem: a third-party verifier can confirm pin existence without
either original signer being reachable. This is permissible because
each party owns their ledger entry representing their side of the
interaction. Where attestations are served over HTTP, the responses
MAY be authenticated with HTTP Message Signatures {{RFC9421}};
publication transport is otherwise unconstrained.

The KEYTRANS key-transparency work {{I-D.ietf-keytrans-protocol}}
{{I-D.ietf-keytrans-architecture}} solves an adjacent publication
problem (making key bindings auditable via a centralized
transparency log). BRP's counterparty-side publication achieves a
similar auditability goal through a decentralized mechanism, but
the two approaches are complementary: a BRP deployment could
publish pin attestations to a KEYTRANS-style log if one is
available.

Key rotation interacts with pin verification: when a signer
rotates their long-term key, the rotation entry in their ledger
MUST be verifiable by pin verifiers so that pins signed under
prior keys remain valid. The key-rotation mechanism is out of
scope for this document but is a deployment requirement.


# IANA Considerations

This document makes the following requests of IANA. Concrete code
points are marked TBD and are to be assigned by the designated expert
during the review process.

## Media Type Registration

This document requests registration of the media type
"application/brp-pin+cose" in the "Media Types" registry, identifying
a bilateral pin entry serialized as a COSE_Sign1 structure (see
"The Bilateral Pin Entry"). The required and optional parameters,
encoding considerations (binary), and security considerations are as
described in this document.

## ALPN Protocol Identifier

If a dedicated wire layer is deployed for BRP over TLS or QUIC, this
document requests registration of the Application-Layer Protocol
Negotiation (ALPN) protocol identifier "brp/1" in the IANA "TLS
Application-Layer Protocol Negotiation (ALPN) Protocol IDs" registry.

## COSE Algorithm Code Point (BLAKE3-256)

The reference implementation uses BLAKE3-256 as its hash function.
BLAKE3 does not currently have a registered code point in the IANA
"COSE Algorithms" registry. This document does not itself request
that assignment, but notes that interoperable use of BLAKE3-256 as a
negotiated BRP hash algorithm depends on such a code point being
assigned (value TBD). Until then, SHA-256 (COSE algorithm -16) is the
mandatory-to-implement hash function and the only interoperable
default.

This document requests no new COSE header parameters: a bilateral pin
entry is an ordinary COSE_Sign1 structure whose application semantics
are carried in the signed CBOR payload defined in this document.


--- back

# Density Effect Proof Sketch

This appendix sketches the central security result of Bilateral Root
Pinning (BRP): that the probability of an undetected unilateral history
edit decays as f^{D_d} = f^{m\*Phi(d)} (up to a negligible cryptographic
term) in the number of independently sampled counterparties m, the
verification depth d, and the local branching factor kappa. It also
states the SEPARATION THEOREM that frames the result: the two structural
properties (P1) detection and (P2) non-equivocation are jointly SUFFICIENT
for this exponential-in-depth decay in every system, and NECESSARY among
*severable* systems; for a severable system under (P1) alone, no
verification depth beats the single-level bound f^m. The treatment here is
a *sketch*. It states the model, the assumptions, the two structural
lemmas, the separation result, and the inductive bound at a level of rigor
sufficient for a CFRG reviewer to evaluate the argument and check the
algebra, but it does not reproduce the full proofs. Those appear in the
companion document {{BON-Social-Immutability}}: Lemma 1 (Direct Detection),
Lemma 2 (Cascade Propagation), Theorem 1 (Density Effect) with its
explicit cryptographic error term, Proposition 1 (Tightness), the
Separation Theorem (Theorem 4, §4.8: (P1) AND (P2) sufficient in every
system, necessary among *severable* systems, with PMC as the canonical
severable (P1)-system per Corollary 4.1), and Corollary 1.1 (k-party
generalization).

Two points of scope are worth stating up front. First, the
combinatorial core f^{D_d} is information-theoretic in character: it is a
statement about the fraction of corrupt vertices in a sample of an
interaction graph, not a reduction to a single computational hardness
assumption, and it cannot be made loose or tight by a more clever
adversary against the graph structure (see Proposition 1). Second, the
*per-edge* detection and non-equivocation steps are the only place where
cryptographic assumptions enter: they rely on the collision resistance of
the hash function H (so that a falsified ledger position yields a distinct
root, and so that a party cannot present two distinct roots accepted by the
same chain hash) and on the existential unforgeability (EU-CMA) of the
signature scheme used for countersignatures (so that a corrupt party cannot
fabricate an honest party's pin). No other primitive is assumed. A union
bound over the at most D_d per-edge checks contributes the additive term
D_d \* (eps_cr + eps_euf) carried in Theorem 1 below, where eps_cr and
eps_euf are the collision-resistance and EU-CMA advantages respectively;
this term is negligible whenever the primitives are secure and D_d is
polynomial, and it is absent for the i.i.d.-corruption adversary, which
uses neither collisions nor forgeries.

## Model and Definitions

We model the deployment as an interaction graph G = (V, E). Each vertex
v in V is an entity that maintains an append-only, hash-chained ledger.
Each edge (u, v) in E is a bilateral interaction in which the two
incident entities pinned each other's ledger roots at the time of the
interaction.

Ledger and root. Entity a's ledger is a sequence of entries chained
under H:

    h_a[k] = H( h_a[k-1] || data_a[k] )

with h_a\[0\] a fixed genesis value. The "root" of a's ledger at position
k is the chaining value h_a\[k\]. H is assumed collision-resistant.

Bilateral consistency system (BCS). A BCS is a tuple
(G, Sigma, s, C) where:

  - Sigma is the per-entity state space, i.e. the set of valid ledger
    histories an entity may hold;
  - s : V -> Sigma assigns to each vertex its committed state s(v) (its
    actual, signed ledger history);
  - for each edge (u, v) in E, C_{uv} : Sigma x Sigma -> {0, 1} is the
    bilateral consistency predicate, evaluating to 1 iff the two
    incident states agree on the pinned roots recorded for that
    interaction.

Embedding requirement. The pinning is not symmetric mere co-signature;
it is *embedded*. When party b records, at its own ledger position q,
an interaction with counterparty a that occurred just before a's
position p, b's entry includes a's pre-interaction root:

    data_b[q] includes { cpty_root: h_a[p-1] }

so that h_b\[q\] = H( h_b\[q-1\] || data_b\[q\] ) is functionally dependent on
h_a\[p-1\]. This embedding -- the cascade requirement DR1 -- is the
cryptographic realization of property (P2): because the counterparty root
is hashed INTO the single chain root b presents to everyone, b cannot show
one a-root to the party it is covering for and a different one to its other
counterparties. b's presentation is forced to be single-valued; b cannot
equivocate.

We model each participant u by a *presentation map*: the state u exposes on
a given edge. An honest participant presents its committed state s(u) on
every edge. The BCS has two properties relevant to this sketch, and they are
INDEPENDENT (neither implies the other):

  (P1) Detection (per edge). For every edge (u, v) with u honest, if the
       counterparty v presents any modified state s'(v) != s(v), then
       C_{uv}(s(u), s'(v)) = 0. An honest participant's predicate rejects a
       modified counterparty presentation with certainty, not merely with
       high probability.

  (P2) Non-Equivocation (across edges). A participant exposes a SINGLE state
       to all of its neighbours: for all incident edges e, e', the
       presentations agree, pi_u(e) = pi_u(e'). Consequently, to cover for a
       neighbour's falsification on one edge -- presenting some s'(u) != s(u)
       to satisfy that edge's predicate -- a participant must present the
       same s'(u) on EVERY other edge, where (P1) then exposes it. Covering
       is globally visible, never edge-local.

(P1) constrains a participant's behaviour on a single edge; (P2) couples a
participant's presentations across its edges. A system may satisfy (P1)
while violating (P2): the classical PMC fault-diagnosis model, in which a
unit's test outcome on one edge is not bound to the state it shows its other
testers, equivocates freely and is the canonical (P1)-without-(P2) witness.
The separation theorem (A.4) shows that any such system is confined to the
linear f^m bound; non-equivocation is exactly the ingredient that turns a
covering participant's forced self-modification into a fresh detection
opportunity at each of its neighbours, converting depth into an exponent.

## Assumptions

  (A1) Independent static corruption. Each entity is independently
       corrupt with probability f in [0, 1). The adversary fixes the
       corrupt set before the interaction graph forms; corruption is
       static and does not depend on the verifier's later sampling.

  (A2) Independent discovery. The verifier discovers at least m
       counterparties of any entity under examination through
       mechanisms that are independent of the adversary's choice of
       corrupt set. The discovery property applies recursively: at each
       level of the verification, the freshly exposed counterparties are
       independently discovered.

  (A3) Tree-like regime. The breadth-first verification tree expanded to
       depth d reaches distinct entities (no vertex is revisited along
       distinct branches). For a population of size N and effective
       branching kappa, this holds with high probability when

           d < (1 - eps) * log N / log kappa

       for any fixed eps > 0. Outside this regime the distinct-count
       D_d (below) must be used in place of the closed form m*Phi(d).

## Lemmas

Lemma 1 (Direct Detection). Suppose a corrupt entity b_a falsifies its
entry e_a\[t\], i.e. replaces data_a\[t\]. By collision resistance of H,
the falsified chain produces h'_a\[k\] != h_a\[k\] for every k >= t (a
collision would otherwise yield two distinct preimages of a chaining
value). Let b_j be any honest counterparty that pinned a at a position
p > t. Then b_j holds a pin

    pin = ( h_a[p], tau, Sig_j( h_a[p] || tau ) )

where tau is the interaction timestamp and Sig_j is b_j's signature.
Since h'_a\[p\] != h_a\[p\], the root inside b_j's signed pin no longer
matches a's presented (falsified) chain, so C between a and b_j
evaluates to 0 by (P1): detection is certain. For the edit to evade
*all* m honest-or-not counterparties discovered at level 1, every one
of those m must be corrupt; under (A1) that event has probability f^m.
The only escape -- a corrupt party producing a pin that matches the
falsified chain -- requires forging b_j's countersignature, which
contradicts unforgeability of the signature scheme. Full proof:
{{BON-Social-Immutability}}, Section 4.1.

Lemma 2 (Cascade Propagation; cryptographic realization of (P2)).
Suppose a corrupt counterparty b_j tries to *help* a by re-signing a's
falsified root. Because b_j's own entry at position q embedded a's
pre-interaction root (the cascade requirement DR1, data_j\[q\] includes
{ cpty_root: h_a\[p-1\] }), and because a's falsification cascades backward
and forward through the chain so that h'_a\[p-1\] != h_a\[p-1\], the value b_j
must now attest is inconsistent with what b_j already committed. The only
edge-local escape -- presenting the falsified a-root to a while continuing
to show b_j's honest root to its other counterparties -- would require two
distinct roots to be accepted by the same chain hash, i.e. an H-collision,
and is foreclosed by collision resistance. This is exactly non-equivocation
(P2): DR1 welds b_j's coverage of a onto the single chain root b_j shows
everyone. To restore consistency b_j must therefore edit its own entry,
data'_j\[q\], yielding h'_j\[q\] != h_j\[q\] -- a change to the single state b_j
presents to ALL its neighbours. By (P1), b_j now holds its own
falsification, detectable by every honest counterparty of b_j with
certainty. Thus a single corrupt helper does not absorb the inconsistency;
it propagates the falsification one hop outward, manufacturing a fresh,
independent detection surface at each of b_j's other counterparties, who
must also be corrupt for the edit to survive. Full proof:
{{BON-Social-Immutability}}, Section 4.2 (Lemma 2 and its cryptographic
Reduction lemma).

## The Bound

Theorem 1 (Density Effect). Let a verifier sample m counterparties at
level 1 (A2) and recurse to depth d, with each corrupt entity exposing
kappa - 1 fresh counterparties at the next level (Lemma 2). The number of
distinct entities checked is

    D_d = m + m*(kappa-1) + ... + m*(kappa-1)^{d-1} = m*Phi(d)

where

    Phi(d) = ((kappa-1)^d - 1) / (kappa - 2)   for kappa > 2,
    Phi(d) = d                                 for kappa = 2,
    Phi(d) = 1                                 for kappa = 1.

Under independent static corruption (A1), in the tree-like regime (A3)
where all D_d entities are distinct,

    P(undetected) <= f^{D_d} + D_d * ( eps_cr + eps_euf )
                   = f^{m*Phi(d)} + D_d * ( eps_cr + eps_euf ).

Here eps_cr and eps_euf are the maximum advantage of a probabilistic
polynomial-time adversary against, respectively, the collision resistance
of H and the EU-CMA security of the signature scheme. The additive
D_d \* (eps_cr + eps_euf) is the union-bound cost of the at most D_d
per-edge cryptographic checks; it is negligible whenever the primitives are
secure and D_d is polynomial. The information-theoretic core is the leading
term f^{D_d}, which the i.i.d.-corruption adversary achieves exactly (it
uses neither collisions nor forgeries; see Proposition 1). Outside (A3),
the exponent m\*Phi(d) is replaced by the true distinct-count D_d.

Induction sketch (on depth d).

  Base (d = 1). The verifier samples m neighbours of the editing
  entity (A2). By Lemma 1 each honest neighbour detects via (P1), so the
  edit goes undetected only if all m sampled neighbours are corrupt;
  under (A1) this is f^m = f^{m\*Phi(1)}, since Phi(1) = 1.

  Inductive step. Assume the bound f^{m\*Phi(d-1)} at depth d - 1. By
  Lemma 2, every corrupt entity that "helped" at level i - 1 has, by
  (P2), been forced to modify its own committed state, thereby exposing
  kappa - 1 fresh counterparties. These are independently discovered
  (A2) and, by (A3), distinct from all previously examined vertices
  (the referring parent is already corrupt and is not re-counted).
  Each independently detects via (P1) unless itself corrupt. Summing the
  fresh detection opportunities across all levels accumulates

      m*Phi(d) = m + m*(kappa-1) + ... + m*(kappa-1)^{d-1}

  independent checks. By (A1) the corruption events are independent, so
  the probability that all m\*Phi(d) checked entities are corrupt -- the
  only way the edit survives to depth d -- is f^{m\*Phi(d)}. QED-sketch;
  full proof in {{BON-Social-Immutability}}, Section 4.3.

Accumulation. The exponent grows geometrically with depth:

    Level i  | Checked at level i | Cumulative D_i
    ---------+--------------------+----------------
       1     | m                  | m
       2     | m*(kappa-1)        | m*(1 + (kappa-1))
       3     | m*(kappa-1)^2      | m*(1 + (kappa-1) + (kappa-1)^2)
       ...   | ...                | ...
       d     | m*(kappa-1)^{d-1}  | m*Phi(d)

Concrete example. Extending the anchor example of the Security
Considerations section (f = 0.1, m = 3, kappa = 3, d = 2, giving
Phi(2) = 3 and P(undetected) <= 0.1^{9} = 10^{-9}): increasing the
verification depth to d = 3 and the sample to m = 4, at the same
f = 0.1 and kappa = 3, gives

    Phi(3) = 1 + (kappa-1) + (kappa-1)^2 = 1 + 2 + 4 = 7,
    m*Phi(3) = 4 * 7 = 28,
    P(undetected) <= 0.1^{28} = 10^{-28}.

Even at a corruption rate as high as f = 0.5, modest sampling drives the
bound to cryptographic scales: with m = 4, kappa = 2 (so the fresh-neighbour
factor kappa - 1 = 1 and Phi(d) = d, a path) and d = 10, m\*Phi(10) = 40 and
0.5^{40} ~= 10^{-12}. (At kappa = 1 there are no fresh neighbours beyond the
referrer, Phi(d) = 1 for all d, and no cascade forms.)

Proposition 1 (Tightness). The bound is tight, not merely an upper
bound. Consider the i.i.d.-corruption adversary that ignores graph
structure entirely and simply hopes the sampled tree is corrupt. It
achieves P(undetected) = f^{D_d} *exactly*. Since no
structure-exploiting strategy can do better against an independently and
statically chosen corrupt set (A1), f^{m\*Phi(d)} is the exact
undetection probability in the tree-like regime, not a loose envelope.
Full statement: {{BON-Social-Immutability}}, Section 4.3.

Theorem 2 (Separation) (companion Theorem 4, §4.8 of
{{BON-Social-Immutability}}). The same depth-d, branching-kappa, m-seed
recursive verifier under (A1)--(A2), applied to a system satisfying (P1):

  (a) Sufficiency. If the system ALSO satisfies (P2) (non-equivocation),
      then P(undetected) <= f^{D_d} + negl, equal to f^{m*Phi(d)} + negl in
      the tree-like regime; the exponent grows as Theta((kappa-1)^d). This is
      Theorem 1 above; (P2) enters at exactly the single inductive step that
      forces a covering entity to expose its modified state to all its
      neighbours. Sufficiency holds for EVERY system, severable or not.

  (b) Necessity. If the system is *severable* -- a participant may present a
      covering state on one incident edge while presenting its committed
      state on every other edge (Definition 5-sev of
      {{BON-Social-Immutability}}) -- there is an admissible adversary
      strategy for which P(undetected) = f^m for EVERY depth d >= 1. No
      increase in verification depth reduces the failure probability below
      the single-level value f^m. (Sketch: condition on the m level-1 testers
      all being corrupt -- probability f^m. By severability, each corrupt
      tester presents the covering root ONLY on its edge to the root and its
      honest committed root on every other edge; every level-2 participant
      then reads the honest root and observes no inconsistency, so the cascade
      is severed at level 1.) Severability is strictly stronger than merely
      violating (P2): a system may permit some equivocation yet forbid this
      one-edge cover, and such intermediate systems are left open.

Consequently, within the static, independent-discovery model (A1)--(A2),
(P1) AND (P2) is SUFFICIENT for the detection-failure probability to decay
exponentially in verification depth in every system, and NECESSARY among
*severable* systems; the intermediate band that violates (P2) but is not
severable is an open problem. The price of dropping (P2) in a severable
system is the multiplicative factor f^{m\*(Phi(d) - 1)}. The classical PMC
fault-diagnosis model is the canonical severable (P1)-system (Corollary 4.1):
a unit's per-edge test outcome is not bound to a single state visible to its
other testers, so a faulty unit equivocates at no cost, and by (b) no amount
of recursive re-testing improves its detection beyond f^m. The cascade
requirement DR1 -- embedding the counterparty root in chain data -- is
precisely what supplies (P2) here. Full statement and the PMC corollary:
{{BON-Social-Immutability}}, Theorem 4 (§4.8, Separation) and Corollary 4.1.

Finite-N correction. The closed form assumes distinctness (A3). For a
finite population N, expected distinct coverage is reduced by birthday
collisions:

    E[D_d] >= m*Phi(d) * ( 1 - (m*Phi(d) - 1) / (2N) ).

The correction is minor for N >= 50 and vanishes as N grows; for the
parameter ranges of interest it does not affect the order of magnitude
of the bound.

## k-Party Generalization

The bilateral edge generalizes to a k-party hyperedge: a single
interaction in which k entities mutually pin one another's roots.
Cascade then propagates along *Berge-paths*. A Berge-path is a sequence
v0, e1, v1, e2, v2, ... in which each hyperedge e_i contains both its
endpoints v_{i-1} and v_i; it is the hypergraph analogue of an edge
walk, and it is the structure along which Lemma 2's one-hop propagation
generalizes.

Within a single k-party hyperedge there are k - 1 co-signers besides the
editing entity, each an independent detection opportunity, so the
single-step undetection probability per hyperedge is f^{k-1} rather than
f. Carrying this through the induction multiplies the accumulated
exponent by (k - 1):

    Phi(d, k) = (k - 1) * Phi(d),

and the bound becomes

    P(undetected) <= f^{m*Phi(d,k)}.

The bilateral case is recovered at k = 2, where Phi(d, 2) = Phi(d).
Full development: {{BON-Social-Immutability}}, Corollary 1.1.

## Scope and Limitations

The bound is honest about its preconditions, and it can fail when they
are violated:

  - Suppressed discovery. The argument depends on (A2): the verifier
    must be able to discover counterparties through channels the
    adversary cannot fully control. If discovery is *completely*
    suppressed -- the adversary censors or eclipses the verifier so that
    no independent counterparty is ever reached -- then m effectively
    collapses and the f^{m*Phi(d)} guarantee is void. Partial
    suppression is treated as a discovery-rate reduction in the
    companion document.

  - Adaptive corruption. (A1) fixes the corrupt set before the graph
    forms. An adaptive adversary that can corrupt entities *after*
    observing the verifier's sampling -- in particular, one that can
    instantaneously corrupt the entire sampled verification tree on
    demand -- defeats the static-independence premise and is not covered
    by this sketch. {{BON-Social-Immutability}} models the realistic case
    via a delta-delay reduction, in which corruption takes nonzero time
    and the bound degrades gracefully with that delay rather than
    collapsing.

  - Correlated corruption. (A1) assumes corruption events are
    independent across entities. Real deployments exhibit correlation
    (shared operators, shared software, shared jurisdiction), which
    makes P(all D_d corrupt) larger than f^{D_d}. The companion document
    bounds this via a correlated-corruption reduction that replaces the
    naive f^{D_d} with a term parameterized by the correlation
    structure, recovering the independent bound as the zero-correlation
    limit.

In all three cases the qualitative density effect -- security
*increasing* with the number and depth of independently sampled
counterparties -- persists; what changes is the exact exponent. The
quantitative reductions for the suppressed-discovery, delta-delay, and
correlated-corruption regimes are deferred to {{BON-Social-Immutability}}.


# Worked Example: The Density Effect Cascade

This appendix walks the anchor example of the Security Considerations
section through level by level, making the cascade and the resulting bound
concrete. The parameters are

      f     = 0.1     (corruption probability per entity)
      m     = 3       (counterparties sampled at the first level)
      kappa = 3       (branching factor; kappa-1 = 2 fresh per entity)
      d     = 2       (recursive verification depth)

so that, in the tree-like regime (Appendix A, (A3)),

      Phi(2) = 1 + (kappa - 1) = 1 + 2 = 3,
      D_2    = m * Phi(2) = 3 * 3 = 9.

The claim to be checked is that some entity a falsified an entry e_a\[t\] in
its own ledger and is presenting the falsified chain. A verifier sets out to
detect this by recursively checking the bilateral pins that other entities
hold against a, and against each other.

## Level 0: The Direct Counterparties (f^3)

The verifier discovers m = 3 counterparties that pinned a after position t:
call them b, c, and d. Each holds a pin embedding a's pre-falsification root
h_a\[p\] for some p > t. By collision resistance, a's edit makes the recomputed
root h'_a\[p\] differ from h_a\[p\] ((P1), Lemma 1), so each honest counterparty's
stored pin no longer verifies against the falsified chain: detection is
certain.

For a to escape detection at this level, EVERY one of b, c, d must be corrupt
and willing to re-sign the falsified root. Under independent corruption (A1),

      P(b, c, d all corrupt) = f^3 = 0.1^3 = 10^-3.

A single honest counterparty here ends the attack. Note this f^3 floor is all
that (P1) alone ever buys: without (P2), a corrupt b could re-sign the
falsified root for a while still showing its honest root to everyone else,
and the cascade would stop at level 0 -- the separation theorem
(Appendix A.4, Theorem 2). The remaining levels exist ONLY because (P2)
non-equivocation, enforced by DR1, forbids that.

## Level 1: The Cascade (f^6)

Suppose b, c, and d are in fact all corrupt (the 10^-3 event). To help a,
each must re-sign a's falsified root. But by DR1 each of b, c, d embedded a's
root inside its OWN signed chain, hashed into the single root it presents to
all of ITS counterparties. To make its books consistent with a's falsified
chain, each of b, c, d must therefore edit its own ledger -- which, by the
same hash cascade, changes the single root it shows everyone (non-equivocation,
(P2), Lemma 2). It cannot show the falsified root only to a and the honest
root to its other neighbours: that would require two roots accepted by one
chain hash, an H-collision.

Each of b, c, d now holds its OWN self-falsification, and each exposes
kappa - 1 = 2 fresh counterparties who hold pins against it (the referring
party is already corrupt and is not a fresh detector). That is
m \* (kappa - 1) = 3 \* 2 = 6 further entities -- six new, independent, certain
detectors. For the attack to survive level 1, all six must ALSO be corrupt:

      P(all 6 level-1 detectors corrupt) = f^6 = 0.1^6 = 10^-6.

## The Bound

The distinct entities checked are the 3 at level 0 plus the 6 at level 1:

      D_2 = 3 + 3*2 = 9.

Because the corruption events are independent (A1) and the entities are
distinct (A3), all nine must be corrupt for the falsification to go
undetected:

      P(undetected) <= f^{D_2} + D_2 * (eps_cr + eps_euf)
                     = 0.1^9 + 9 * (eps_cr + eps_euf)
                     = 10^-9 + negl.

Nine independent corruptions must ALL succeed. The additive negligible term
9 \* (eps_cr + eps_euf) is the union-bound cost of the nine per-edge
cryptographic checks (collision resistance of H, EU-CMA of the signature
scheme) and is far below 10^-9 for any sound choice of primitives; the
i.i.d.-corruption adversary, which uses no collisions or forgeries, achieves
10^-9 exactly.

By contrast, the same f, m at ANY depth WITHOUT non-equivocation would remain
pinned at the level-0 floor f^m = f^3 = 10^-3. The six-order-of-magnitude gap
between 10^-3 and 10^-9 is the entire content of the density effect, and it
is (P2) -- enforced by DR1 -- that opens it.

The expected number of honest detectors, by the binomial distribution implied
by independent corruption, is D_2 \* (1 - f) = 9 \* 0.9 = 8.1: in the typical
case roughly eight independent witnesses flag the falsification
simultaneously. The 10^-9 figure is the probability that NONE of them does.

## The Cascade Tree

The verification expands as a tree rooted at the accused entity a. Each
level-0 counterparty that turns out corrupt branches into (kappa - 1) = 2 fresh
detectors at level 1 (excluding the already-corrupt referring party), for
D_2 = 3 + 6 = 9 distinct detectors in all.

                                +-----+
                                |  a  |   accused: falsified e_a[t]
                                +--+--+
                +------------------+------------------+
                |                  |                  |
             +--+--+            +--+--+            +--+--+
             |  b  |            |  c  |            |  d  |   level 0
             +--+--+            +--+--+            +--+--+   m = 3
                |                  |                  |  P = f^3 = 10^-3
          +----+----+            |            +----+----+
          |         | (each corrupt node branches |         |
       +--+-+     +-+--+  into kappa-1 = 2 fresh)  +--+-+   +-+--+
       | e1 |     | e2 |          ...              | e5 |   | e6 |
       +----+     +----+                           +----+   +----+
      \________ level 1: m*(kappa-1) = 6 fresh detectors ________/
                        P = f^6 = 10^-6

    Distinct detectors: D_2 = 3 (level 0) + 6 (level 1) = 9
    P(undetected) <= f^{D_2} + negl = 0.1^9 + negl = 10^-9

(Counterparties c and d each branch into two level-1 detectors exactly as b
does; the middle subtree is elided above only to fit the page. The full tree
has 3 level-0 nodes and 6 level-1 leaves, 9 distinct detectors in total.)

A byte-level walkthrough of the four-phase BHP and the resulting COSE_Sign1
bilateral pin artifact -- exercising the CDDL schema of "The Bilateral Pin
Entry" against concrete test vectors -- is given in Appendix C. Those vectors
are generated deterministically and are reproduced (and tamper-checked) by the
reference implementation's test suite.



# Reference Test Vectors

This appendix gives deterministic, reproducible test vectors for a complete bilateral handshake between two parties, `did:bon:alice` and `did:bon:bob`, under the mandatory-to-implement profile: EdDSA/Ed25519 (COSE `alg` -8) and SHA-256 (COSE hash `alg` -16). All values are hex. The vectors are generated by `paper/ietf/testvectors/brp_testvectors.py` and checked, including determinism and tamper-rejection, by `verify_vectors.py` in the same directory. Phase 0 (ZKP-Preflight) is OPTIONAL and is deliberately omitted here.

## Inputs and Derived Roots

Ed25519 private keys are the SHA-256 of a documented, TEST-ONLY label (never reuse in production). Each party has a genesis ledger entry; its pre-interaction root is `local_root = SHA-256(0^256 || genesis_data)` and its genesis entry hash `SHA-256(genesis_data)` is the pin's `prev_entry_hash` (key 7).

### alice (`did:bon:alice`)

    ed25519_seed
      ff1cc739acf006581f6c12264bf360b919ce1972b77832c73c1700405d78a268
    verifying_key/kid
      0800637fa8c5dc3d24211c1d41f22f8531a6da2b385b935f7d49ffd1e3712c4f
    genesis_data (utf8) did:bon:alice|genesis|v1
    local_root
      e403eb4270888292d4eadc145f971555fc1bec8b29fd3877675d5c9b04104b52
    genesis_entry_hash
      92665977e317df268150ec348b34a62f403d514d2ec336e9ee24fa4dab720c7c
    nonce (16 bytes)    077d1f8b21416b7fb52ac9d6ece9a048
    hlc [ms,logical,id] [1718000000000, 0, 1]
    pin_entry_hash
      bd040b7ed7fde27dd0f91ba19c03e45755dd69e82e5fe4ec25daa54ec01ffe2f

### bob (`did:bon:bob`)

    ed25519_seed
      bb4e4b196b82343a714a21b5c3747b919accf14b5e1f7a89305b63943eb9f701
    verifying_key/kid
      4e9dd55025527da90694b4ebeb351b846738930eff264a400e37ff24a57443ae
    genesis_data (utf8) did:bon:bob|genesis|v1
    local_root
      85f80189572c7c9f7c2ece66f6e38b90d2fe2fff38282e40546e3a0ef33022d9
    genesis_entry_hash
      0bd7120507a13bcc28e7dc2107660975f9ea7a3f176b3c4296828967ba0d3bd2
    nonce (16 bytes)    925cd874d9aea4d4ffd74cdda3ef94d9
    hlc [ms,logical,id] [1718000000500, 0, 2]
    pin_entry_hash
      1ce6518970cfdfef929f5e5fa1456a2a46e2993027866145ea789db73db6623a

Session id (`n_A || n_B`): `077d1f8b21416b7fb52ac9d6ece9a048925cd874d9aea4d4ffd74cdda3ef94d9`

## Bilateral Pin Entries (COSE_Sign1)

Each entry is a tagged COSE_Sign1 (`#6.18`) over the deterministic-CBOR `BilateralPin` payload. `local_entry_hash` (key 3) is `SHA-256` over the deterministic CBOR of the payload restricted to the stable core keys {0,1,2,5,6,7} (excluding the self hash key 3 and the counterparty hash key 4). The complete bilateral pin is the PAIR below.

### alice

BilateralPin payload (deterministic CBOR):

~~~~
a80001015820e403eb4270888292d4eadc145f971555fc1bec8b29fd3877675d
5c9b04104b5202582085f80189572c7c9f7c2ece66f6e38b90d2fe2fff38282e
40546e3a0ef33022d9035820bd040b7ed7fde27dd0f91ba19c03e45755dd69e8
2e5fe4ec25daa54ec01ffe2f0458201ce6518970cfdfef929f5e5fa1456a2a46
e2993027866145ea789db73db6623a05831b0000019000c79c00000106010758
2092665977e317df268150ec348b34a62f403d514d2ec336e9ee24fa4dab720c
7c
~~~~

COSE protected header ({1: -8, 4: kid}):

~~~~
a201270458200800637fa8c5dc3d24211c1d41f22f8531a6da2b385b935f7d49
ffd1e3712c4f
~~~~

Sig_structure / ToBeSigned:

~~~~
846a5369676e6174757265315826a201270458200800637fa8c5dc3d24211c1d
41f22f8531a6da2b385b935f7d49ffd1e3712c4f4058c1a80001015820e403eb
4270888292d4eadc145f971555fc1bec8b29fd3877675d5c9b04104b52025820
85f80189572c7c9f7c2ece66f6e38b90d2fe2fff38282e40546e3a0ef33022d9
035820bd040b7ed7fde27dd0f91ba19c03e45755dd69e82e5fe4ec25daa54ec0
1ffe2f0458201ce6518970cfdfef929f5e5fa1456a2a46e2993027866145ea78
9db73db6623a05831b0000019000c79c000001060107582092665977e317df26
8150ec348b34a62f403d514d2ec336e9ee24fa4dab720c7c
~~~~

Ed25519 signature:

~~~~
ad7db077ff13424e29ce4858ed094f36264db6e4546b9036d3aa4911b6975e06
00a6d5bf5e0ad29d244c891b905ee768a070517d49b7c65675763ad554255b0a
~~~~

COSE_Sign1 (tagged #6.18):

~~~~
d2845826a201270458200800637fa8c5dc3d24211c1d41f22f8531a6da2b385b
935f7d49ffd1e3712c4fa058c1a80001015820e403eb4270888292d4eadc145f
971555fc1bec8b29fd3877675d5c9b04104b5202582085f80189572c7c9f7c2e
ce66f6e38b90d2fe2fff38282e40546e3a0ef33022d9035820bd040b7ed7fde2
7dd0f91ba19c03e45755dd69e82e5fe4ec25daa54ec01ffe2f0458201ce65189
70cfdfef929f5e5fa1456a2a46e2993027866145ea789db73db6623a05831b00
00019000c79c000001060107582092665977e317df268150ec348b34a62f403d
514d2ec336e9ee24fa4dab720c7c5840ad7db077ff13424e29ce4858ed094f36
264db6e4546b9036d3aa4911b6975e0600a6d5bf5e0ad29d244c891b905ee768
a070517d49b7c65675763ad554255b0a
~~~~

### bob

BilateralPin payload (deterministic CBOR):

~~~~
a8000101582085f80189572c7c9f7c2ece66f6e38b90d2fe2fff38282e40546e
3a0ef33022d9025820e403eb4270888292d4eadc145f971555fc1bec8b29fd38
77675d5c9b04104b520358201ce6518970cfdfef929f5e5fa1456a2a46e29930
27866145ea789db73db6623a045820bd040b7ed7fde27dd0f91ba19c03e45755
dd69e82e5fe4ec25daa54ec01ffe2f05831b0000019000c79df4000206010758
200bd7120507a13bcc28e7dc2107660975f9ea7a3f176b3c4296828967ba0d3b
d2
~~~~

COSE protected header ({1: -8, 4: kid}):

~~~~
a201270458204e9dd55025527da90694b4ebeb351b846738930eff264a400e37
ff24a57443ae
~~~~

Sig_structure / ToBeSigned:

~~~~
846a5369676e6174757265315826a201270458204e9dd55025527da90694b4eb
eb351b846738930eff264a400e37ff24a57443ae4058c1a8000101582085f801
89572c7c9f7c2ece66f6e38b90d2fe2fff38282e40546e3a0ef33022d9025820
e403eb4270888292d4eadc145f971555fc1bec8b29fd3877675d5c9b04104b52
0358201ce6518970cfdfef929f5e5fa1456a2a46e2993027866145ea789db73d
b6623a045820bd040b7ed7fde27dd0f91ba19c03e45755dd69e82e5fe4ec25da
a54ec01ffe2f05831b0000019000c79df4000206010758200bd7120507a13bcc
28e7dc2107660975f9ea7a3f176b3c4296828967ba0d3bd2
~~~~

Ed25519 signature:

~~~~
8ab4e7e1df27426cc737b18de95b3de1f697ac80484de369fe73b575703fa25e
bfae73a44a5db3addd8d48c6c6a063e79abb57157717deadae0d577ec5f2a901
~~~~

COSE_Sign1 (tagged #6.18):

~~~~
d2845826a201270458204e9dd55025527da90694b4ebeb351b846738930eff26
4a400e37ff24a57443aea058c1a8000101582085f80189572c7c9f7c2ece66f6
e38b90d2fe2fff38282e40546e3a0ef33022d9025820e403eb4270888292d4ea
dc145f971555fc1bec8b29fd3877675d5c9b04104b520358201ce6518970cfdf
ef929f5e5fa1456a2a46e2993027866145ea789db73db6623a045820bd040b7e
d7fde27dd0f91ba19c03e45755dd69e82e5fe4ec25daa54ec01ffe2f05831b00
00019000c79df4000206010758200bd7120507a13bcc28e7dc2107660975f9ea
7a3f176b3c4296828967ba0d3bd258408ab4e7e1df27426cc737b18de95b3de1
f697ac80484de369fe73b575703fa25ebfae73a44a5db3addd8d48c6c6a063e7
9abb57157717deadae0d577ec5f2a901
~~~~

## Preflight Messages (Phase 1)

COSE_Sign1 over the Preflight CBOR map (settled-round view: each binds both roots and both nonces, the identity/operation/object metadata, the verifying key, the negotiated params, and the domain-separation tag).

### alice

Preflight COSE_Sign1:

~~~~
d2845826a201270458200800637fa8c5dc3d24211c1d41f22f8531a6da2b385b
935f7d49ffd1e3712c4fa058cdaa005820e403eb4270888292d4eadc145f9715
55fc1bec8b29fd3877675d5c9b04104b520150077d1f8b21416b7fb52ac9d6ec
e9a04802582085f80189572c7c9f7c2ece66f6e38b90d2fe2fff38282e40546e
3a0ef33022d90350925cd874d9aea4d4ffd74cdda3ef94d9046d6469643a626f
6e3a616c696365050006000758200800637fa8c5dc3d24211c1d41f22f8531a6
da2b385b935f7d49ffd1e3712c4f08a363616c672764686173682f666c656467
6572656272702f3109704252502d507265666c696768742f763158404d2dce42
a7665224ebf7727c05c000fb44870ff157d6f2b3c9bdfab064bbde720a7cb4c5
911b94ce2527bff6425903a479e4a70f1d1cecbe932cb532b1b9f605
~~~~

### bob

Preflight COSE_Sign1:

~~~~
d2845826a201270458204e9dd55025527da90694b4ebeb351b846738930eff26
4a400e37ff24a57443aea058cbaa00582085f80189572c7c9f7c2ece66f6e38b
90d2fe2fff38282e40546e3a0ef33022d90150925cd874d9aea4d4ffd74cdda3
ef94d9025820e403eb4270888292d4eadc145f971555fc1bec8b29fd3877675d
5c9b04104b520350077d1f8b21416b7fb52ac9d6ece9a048046b6469643a626f
6e3a626f62050006000758204e9dd55025527da90694b4ebeb351b846738930e
ff264a400e37ff24a57443ae08a363616c672764686173682f666c6564676572
656272702f3109704252502d507265666c696768742f763158408374db333d15
fed701637cf8a8c11c49a60cf63b05ab620b4bda4572c66eb910d85c0bd0e2bd
0a0ff7660529781951441794499b789d64e465692612563bde0c
~~~~

## Commit Messages (Phase 2)

The countersignature is `Ed25519` over `SHA-256(local_root || remote_root || local_entry_hash)`. The Commit message is a COSE_Sign1 over the map `{0: entry_hash, 1: countersignature}`.

### alice

    countersign_digest
      9452f717430613cd947217d666a8d841f740681eb2c19cc7b3acf4a03865ff1a

countersignature (Ed25519):

~~~~
8195020334694292afff3663535f80b33fdf8eb2e8b7f258ae97f8203f946b67
695dde7646add31108aeedfba33ecdd8dc6ad118a443cd557a7cffdd79dbc803
~~~~

Commit COSE_Sign1:

~~~~
d2845826a201270458200800637fa8c5dc3d24211c1d41f22f8531a6da2b385b
935f7d49ffd1e3712c4fa05867a2005820bd040b7ed7fde27dd0f91ba19c03e4
5755dd69e82e5fe4ec25daa54ec01ffe2f0158408195020334694292afff3663
535f80b33fdf8eb2e8b7f258ae97f8203f946b67695dde7646add31108aeedfb
a33ecdd8dc6ad118a443cd557a7cffdd79dbc803584015b3c80b7da5ec9e0f0d
f2050873f4c042c4414ed2b465fc534c6996a1c7ce4d7d003f1d23a48ed8a8f9
f81fe2fe93f7b465bb5b419a1a7bafaee39986fae10f
~~~~

### bob

    countersign_digest
      0fab3b1fba4d81a3b92509567129cf97b6fbf0ed7dcfb3d6800e3df66ffe889e

countersignature (Ed25519):

~~~~
400636e7363072f3a9fc89d87457bde1485f0280861510971a04315d45c5e8f1
ad2aab65fd7289bab63d2ba3bc60d736c250bf717121afd725c869dffb28d008
~~~~

Commit COSE_Sign1:

~~~~
d2845826a201270458204e9dd55025527da90694b4ebeb351b846738930eff26
4a400e37ff24a57443aea05867a20058201ce6518970cfdfef929f5e5fa1456a
2a46e2993027866145ea789db73db6623a015840400636e7363072f3a9fc89d8
7457bde1485f0280861510971a04315d45c5e8f1ad2aab65fd7289bab63d2ba3
bc60d736c250bf717121afd725c869dffb28d00858401e6684c110d0815d7845
c659464efa62426457d977ce481419c34adb6606be7ace7df09ece337c3f4f56
067c2487eb793ddb401b50559ed10aa921f09e13650b
~~~~

## Pin (Phase 3)

Phase 3 carries no distinct wire message; its artifact is the pair of COSE_Sign1 bilateral pin entries in C.2, each appended by its signer to its own append-only ledger. A verifier accepts the pair iff both COSE_Sign1 signatures verify, each `counterparty_root` equals the other party's `local_root` (DR1), each `local_entry_hash` reproduces from the core payload, and both Commit countersignatures verify; tampering with any root, entry hash, or signature causes rejection.

