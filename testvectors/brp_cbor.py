"""Minimal deterministic CBOR encoder for BRP reference test vectors.

Implements exactly the subset of RFC 8949 Core Deterministic Encoding
(Section 4.2) that the BRP bilateral pin entry and handshake messages need:
unsigned and negative integers, byte strings, text strings, arrays, maps
(with keys sorted by the bytewise lexicographic order of their encodings),
and tags.  There are intentionally no floats and no indefinite-length items,
matching the determinism requirements of the IETF draft's
"Canonicalization and Determinism" section.

Dependency-free on purpose: the whole point of a reference vector is that a
third party can audit every byte without trusting an external CBOR library.
A tiny decoder is included so the verifier can round-trip and re-encode.
"""

from __future__ import annotations


class CBORTag:
    """A CBOR tagged value (major type 6)."""

    __slots__ = ("tag", "value")

    def __init__(self, tag: int, value):
        self.tag = tag
        self.value = value

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"CBORTag({self.tag}, {self.value!r})"


def _head(major: int, n: int) -> bytes:
    """Encode an initial byte + argument using the shortest (preferred) form."""
    mb = major << 5
    if n < 0:
        raise ValueError("argument must be non-negative")
    if n < 24:
        return bytes([mb | n])
    if n < 0x100:
        return bytes([mb | 24, n])
    if n < 0x10000:
        return bytes([mb | 25]) + n.to_bytes(2, "big")
    if n < 0x100000000:
        return bytes([mb | 26]) + n.to_bytes(4, "big")
    if n < 0x10000000000000000:
        return bytes([mb | 27]) + n.to_bytes(8, "big")
    raise ValueError("integer too large for 64-bit CBOR")


def encode(obj) -> bytes:
    """Deterministically CBOR-encode obj (RFC 8949 Section 4.2)."""
    if isinstance(obj, bool):
        # Not used in signed BRP content, but be explicit rather than treat as int.
        raise TypeError("booleans are not permitted in BRP signed content")
    if isinstance(obj, int):
        if obj >= 0:
            return _head(0, obj)
        return _head(1, -1 - obj)
    if isinstance(obj, (bytes, bytearray)):
        return _head(2, len(obj)) + bytes(obj)
    if isinstance(obj, str):
        b = obj.encode("utf-8")
        return _head(3, len(b)) + b
    if isinstance(obj, list):
        out = _head(4, len(obj))
        for item in obj:
            out += encode(item)
        return out
    if isinstance(obj, dict):
        items = [(encode(k), encode(v)) for k, v in obj.items()]
        # RFC 8949 4.2.1: sort by the bytewise lexicographic order of the
        # deterministically-encoded keys.
        items.sort(key=lambda kv: kv[0])
        out = _head(5, len(items))
        for ek, ev in items:
            out += ek + ev
        return out
    if isinstance(obj, CBORTag):
        return _head(6, obj.tag) + encode(obj.value)
    raise TypeError(f"unsupported type for BRP CBOR: {type(obj).__name__}")


# --- Minimal decoder (verifier round-trip / re-encode determinism check) ---

def _decode(buf: bytes, i: int):
    ib = buf[i]
    major = ib >> 5
    ai = ib & 0x1F
    i += 1
    if ai < 24:
        arg = ai
    elif ai == 24:
        arg = buf[i]; i += 1
    elif ai == 25:
        arg = int.from_bytes(buf[i:i + 2], "big"); i += 2
    elif ai == 26:
        arg = int.from_bytes(buf[i:i + 4], "big"); i += 4
    elif ai == 27:
        arg = int.from_bytes(buf[i:i + 8], "big"); i += 8
    else:
        raise ValueError("indefinite-length / reserved items are not permitted")

    if major == 0:
        return arg, i
    if major == 1:
        return -1 - arg, i
    if major == 2:
        return bytes(buf[i:i + arg]), i + arg
    if major == 3:
        return buf[i:i + arg].decode("utf-8"), i + arg
    if major == 4:
        out = []
        for _ in range(arg):
            v, i = _decode(buf, i)
            out.append(v)
        return out, i
    if major == 5:
        out = {}
        for _ in range(arg):
            k, i = _decode(buf, i)
            v, i = _decode(buf, i)
            out[k] = v
        return out, i
    if major == 6:
        v, i = _decode(buf, i)
        return CBORTag(arg, v), i
    raise ValueError(f"unsupported major type {major}")


def decode(buf: bytes):
    value, i = _decode(buf, 0)
    if i != len(buf):
        raise ValueError("trailing bytes after top-level CBOR item")
    return value
