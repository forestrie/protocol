#!/usr/bin/env python3
"""Recompute every cross-language fixture under vectors/fixtures/ from its input fields.

Standard library only, so the check does not depend on any Forestrie implementation.
With --self-test it instead checks mutated copies of the delegated-spend
fixtures, and fails unless every mutation is caught. Without it:

- leaf_vectors.json: recompute expected_inner_hex (the grant's entry-digest),
  ts_leaf_data_hex and the -01 leaf expected_leaf_hex at mmr_index from the
  grant fields (ADR-0072 D1, D3).
- mmr-profile-01-known-answers.json: the working group's known answers,
  recomputed with the draft's own algorithms, written here from its text.
- checkpoint-receipt-kat39.json: the tree is the known answers' MMR(39), and
  every protected-header row has the verdict ADR-0072 D6, as ADR-0075 amends
  it, and D7 give it.
- mmr-profile-01.json: leaf values, ts-leaf-data, entry-digests and the
  strict envelope, a log and its checkpoint with peak receipts, receipts of
  inclusion and their refusals, the 62 bound, inclusion paths against
  complete sizes, and receipts at 394 (ADR-0072 D1 to D10).
- grant_vectors.json: re-encode the response-form CBOR map (keys 0-6) from the
  fields and require byte identity with expected_cbor_hex
  (spec/log-authority-and-grants.md section 2.1). Any entry carrying the
  retired fields signer_hex or kind, or any encoded map with a key outside
  0-6, fails.
- grant_vectors_negative.json: every entry must decode to a map containing at
  least one of the keys it names as obsolete, so a conforming decoder rejects it.
- delegate-key-voucher.json: for each voucher (claim 4 set, absent, and an
  explicit 0), re-encode the claims map and require byte identity with
  payload_hex and with the voucher's payload, verify the ES256 signature
  against the registrar key (and the key against its test scalar), and check
  each case: claim 4 present means expired when now >= not_after, absent
  means not_after_missing only when required.
- ks256-low-s.json: re-encode the Sig_structure and its Keccak-256 digest
  from the header and payload, recover every signature to its stated
  signer (recovery does not bound s, so a high-s twin recovers too), and
  require accept exactly when s <= (n-1)/2. Each reject case must be the
  twin (r, n-s, v^1) of an accept case, and one pair must straddle the
  bound itself (spec/checkpoints-and-receipts.md).
- erc7710-statements.json: recompute each delegation's struct hash, EIP-712
  domain and signed digest, and recover its signer; re-encode each
  statement's payload and protected header from its fields, decode it
  strictly and recover its KS256 signer; for a delegation statement check
  that key 2 is DELEGATION_TAG || the struct hash of key 5, that prefix,
  tag, hash and suffix are its data-hash input, and rebuild the -01 leaf
  from that input, the node index and the idtimestamp; for a revocation or spend
  statement require the tag absent, and for a spend paid with a payment
  nonce require the nonce over its purpose and root to be its leaf's salt;
  and run the auditor's scan and the route check on each audit case
  (spec/delegated-spend-statements.md).
- payment-nonce.json: recompute each purpose digest, canonical preimage and
  nonce from the purpose's fields and payer, require the grant purpose to be
  the payload form of its grant vector and every nonce distinct, and require
  each not_canonical preimage to be non-canonical and to hash to its salt
  (spec/payment-nonce-and-binding.md section 2).
- erc7710-leaf-salt-v1.json: decode each receipt's logs, rebuild its chains,
  find each chain's binding delegation, pair across the receipt, and require
  the expected payments, unbound transfers and request bindings, and the
  re-pay identities (spec/payment-nonce-and-binding.md section 3).
"""
import hashlib
import json
import math
import os
import re
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "vectors", "fixtures")

WIRE_KEYS = (0, 1, 2, 3, 4, 5, 6)
RETIRED_FIELDS = ("signer_hex", "kind")


def u64_be(n: int) -> bytes:
    return n.to_bytes(8, "big")


def pad_left(b: bytes, size: int) -> bytes:
    if len(b) > size:
        raise ValueError(f"field of {len(b)} bytes exceeds {size}")
    return b"\x00" * (size - len(b)) + b


def pad_grant32(flags: bytes) -> bytes:
    """Grant flags of at most 8 bytes in the low bytes of 32. It never truncates."""
    if len(flags) > 8:
        raise ValueError(f"grant flags of {len(flags)} bytes exceed 8")
    return pad_left(flags, 32)


GRANT_FIELD_WIDTHS = {1: 32, 2: 32, 3: 8}  # grant-and-leaf-format.md section 6: fixed wire lengths


def grant_fields_inner_hash(grant) -> bytes:
    """The inner hash of a payload-form grant map (keys 1-6), its fields at their fixed wire widths
    first: keys 1 and 2 exactly 32 bytes, key 3 exactly 8, keys 4 and 5 unsigned integers, key 6 bytes.
    A field one byte off its width can concatenate to the signed preimage, so a width is checked, never
    padded or truncated. Keys 1 and 2 have a zero high 16 bytes (ADR-0076): a preimage that begins with
    them cannot be a statement's data-hash input, which begins d2 84 (ADR-0072 D3)."""
    if not isinstance(grant, dict) or set(grant) != {1, 2, 3, 4, 5, 6}:
        raise Refused("grant_payload_mismatch", "the -65538 map does not hold exactly keys 1 to 6")
    for k in (1, 2, 3, 6):
        if not isinstance(grant[k], (bytes, Span)):
            raise Refused("grant_payload_mismatch", f"-65538 key {k} is not a byte string")
    for k, width in GRANT_FIELD_WIDTHS.items():
        if len(bytes(grant[k])) != width:
            raise Refused("grant_payload_mismatch", f"-65538 key {k} is {len(bytes(grant[k]))} bytes, not {width}")
    for k in (1, 2):
        if any(bytes(grant[k])[:16]):
            raise Refused("grant_payload_mismatch", f"-65538 key {k} has a non-zero byte in its high 16")
    for k in (4, 5):
        if not isinstance(grant[k], int) or isinstance(grant[k], bool) or not 0 <= grant[k] < 1 << 64:
            raise Refused("grant_payload_mismatch", f"-65538 key {k} is not a uint64")
    return hashlib.sha256(
        bytes(grant[1]) + pad_grant32(bytes(grant[3])) + u64_be(grant[4]) + u64_be(grant[5])
        + bytes(grant[2]) + bytes(grant[6])).digest()


def inner_preimage(v: dict) -> bytes:
    return (
        pad_left(bytes.fromhex(v["log_id_hex"]), 32)
        + pad_grant32(bytes.fromhex(v["grant_flags_hex"]))
        + u64_be(v["max_height"])
        + u64_be(v["min_growth"])
        + pad_left(bytes.fromhex(v["owner_log_id_hex"]), 32)
        + bytes.fromhex(v["grant_data_hex"])
    )


def cbor_uint(v: int) -> bytes:
    if v < 24:
        return bytes([v])
    if v <= 0xFF:
        return bytes([0x18, v])
    if v <= 0xFFFF:
        return b"\x19" + v.to_bytes(2, "big")
    if v <= 0xFFFFFFFF:
        return b"\x1a" + v.to_bytes(4, "big")
    return b"\x1b" + v.to_bytes(8, "big")


def cbor_bstr(s: bytes) -> bytes:
    n = len(s)
    if n < 24:
        head = bytes([0x40 | n])
    elif n <= 0xFF:
        head = bytes([0x58, n])
    elif n <= 0xFFFF:
        head = b"\x59" + n.to_bytes(2, "big")
    else:
        head = b"\x5a" + n.to_bytes(4, "big")
    return head + s


def cbor_tstr(s: str) -> bytes:
    b = s.encode("utf-8")
    return bytes([0x60 | len(b)]) + b if len(b) < 24 else bytes([0x78, len(b)]) + b


def encode_grant_response(v: dict) -> bytes:
    """The response-form grant map: keys 0-6, Core Deterministic Encoding."""
    items = [
        (0, cbor_bstr(pad_left(bytes.fromhex(v["idtimestamp_hex"]), 8))),
        (1, cbor_bstr(pad_left(bytes.fromhex(v["log_id_hex"]), 32))),
        (2, cbor_bstr(pad_left(bytes.fromhex(v["owner_log_id_hex"]), 32))),
        (3, cbor_bstr(pad_left(bytes.fromhex(v["grant_flags_hex"]), 8))),
        (4, cbor_uint(v["max_height"])),
        (5, cbor_uint(v["min_growth"])),
        (6, cbor_bstr(bytes.fromhex(v["grant_data_hex"]))),
    ]
    out = bytearray([0xA0 | len(items)])
    for k, enc in items:
        out += cbor_uint(k) + enc
    return bytes(out)


def encode_grant_payload(v: dict) -> bytes:
    """The payload form: the response form without key 0, as the grant carries at -65538."""
    response = encode_grant_response(v)
    key0 = cbor_uint(0) + cbor_bstr(pad_left(bytes.fromhex(v["idtimestamp_hex"]), 8))
    if response[1:1 + len(key0)] != key0:
        raise ValueError("the response form does not open with key 0")
    return bytes([0xA6]) + response[1 + len(key0):]


class Cbor:
    """Just enough CBOR to walk a map of (uint -> uint | bstr)."""

    def __init__(self, data: bytes):
        self.data, self.off = data, 0

    def head(self):
        b = self.data[self.off]
        self.off += 1
        major, aux = b >> 5, b & 0x1F
        if aux < 24:
            return major, aux
        width = {24: 1, 25: 2, 26: 4, 27: 8}[aux]
        val = int.from_bytes(self.data[self.off:self.off + width], "big")
        self.off += width
        return major, val

    def map_keys(self):
        major, count = self.head()
        if major != 5:
            raise ValueError(f"expected a map, got major type {major}")
        keys = []
        for _ in range(count):
            kmajor, key = self.head()
            if kmajor != 0:
                raise ValueError("map keys must be unsigned integers")
            keys.append(key)
            vmajor, val = self.head()
            if vmajor == 2:
                self.off += val
            elif vmajor != 0:
                raise ValueError(f"unsupported value major type {vmajor}")
        if self.off != len(self.data):
            raise ValueError("trailing bytes")
        return keys


_MUTATED = {}  # name -> fixture; --self-test checks mutated copies, never the files


def load(name):
    if name in _MUTATED:
        return _MUTATED[name]
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as f:
        return json.load(f)


def check_grant_vectors() -> int:
    bad = 0
    for v in load("grant_vectors.json"):
        for field in RETIRED_FIELDS:
            if field in v:
                print(f"grant_vectors.json: {v['description']!r}: retired field {field!r} present")
                bad += 1
        expected = bytes.fromhex(v["expected_cbor_hex"])
        try:
            keys = Cbor(expected).map_keys()
        except (ValueError, KeyError, IndexError) as e:
            print(f"grant_vectors.json: {v['description']!r}: expected_cbor_hex is not a grant map: {e}")
            bad += 1
            continue
        if tuple(keys) != WIRE_KEYS:
            print(f"grant_vectors.json: {v['description']!r}: map keys {keys}, want {list(WIRE_KEYS)}")
            bad += 1
        recomputed = encode_grant_response(v)
        if recomputed != expected:
            print(f"grant_vectors.json: {v['description']!r}: re-encoding differs\n  got  {recomputed.hex()}\n  want {expected.hex()}")
            bad += 1
    return bad


def check_negative_vectors() -> int:
    bad = 0
    for v in load("grant_vectors_negative.json"):
        if v.get("must_reject") is not True:
            print(f"grant_vectors_negative.json: {v['description']!r}: must_reject is not true")
            bad += 1
        obsolete = set(v.get("obsolete_keys", []))
        try:
            keys = set(Cbor(bytes.fromhex(v["cbor_hex"])).map_keys())
        except (ValueError, KeyError, IndexError) as e:
            print(f"grant_vectors_negative.json: {v['description']!r}: cbor_hex is not a map: {e}")
            bad += 1
            continue
        if not (keys & obsolete):
            print(f"grant_vectors_negative.json: {v['description']!r}: none of the obsolete keys {sorted(obsolete)} present in {sorted(keys)}")
            bad += 1
        if keys <= set(WIRE_KEYS):
            print(f"grant_vectors_negative.json: {v['description']!r}: keys {sorted(keys)} are all valid; a conforming decoder would accept it")
            bad += 1
    return bad


# NIST P-256, for the voucher's ES256 signature (stdlib only, verify only).
P256_P = 2**256 - 2**224 + 2**192 + 2**96 - 1
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_G = (
    0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
)


def p256_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % P256_P == 0:
        return None
    if a == b:
        m = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, P256_P)
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], -1, P256_P)
    x = (m * m - a[0] - b[0]) % P256_P
    return x, (m * (a[0] - x) - a[1]) % P256_P


def p256_mul(k: int, pt):
    out = None
    while k:
        if k & 1:
            out = p256_add(out, pt)
        pt = p256_add(pt, pt)
        k >>= 1
    return out


def es256_verify(pub, msg: bytes, sig: bytes) -> bool:
    if len(sig) != 64:
        return False
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if not (0 < r < P256_N and 0 < s < P256_N):
        return False
    if (pub[1] ** 2 - pub[0] ** 3 + 3 * pub[0] - P256_B) % P256_P:
        return False
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    w = pow(s, -1, P256_N)
    pt = p256_add(p256_mul(e * w % P256_N, P256_G), p256_mul(r * w % P256_N, pub))
    return pt is not None and pt[0] % P256_N == r


def cose_sign1_parts(data: bytes):
    """Split an untagged COSE_Sign1 into (protected, payload, signature)."""
    c = Cbor(data)
    major, count = c.head()
    if major != 4 or count != 4:
        raise ValueError("not a 4-element array")
    parts = []
    for i in range(4):
        major, n = c.head()
        if i == 1:
            if major != 5:
                raise ValueError("unprotected header is not a map")
            if n:
                raise ValueError("unprotected header must be empty")
            continue
        if major != 2:
            raise ValueError(f"element {i} is not a bstr")
        parts.append(c.data[c.off:c.off + n])
        c.off += n
    if c.off != len(data):
        raise ValueError("trailing bytes")
    return parts


def check_voucher_vector() -> int:
    name = "delegate-key-voucher.json"
    v = load(name)
    bad = 0
    xy = bytes.fromhex(v["registrar"]["public_key_xy_hex"])
    pub = (int.from_bytes(xy[:32], "big"), int.from_bytes(xy[32:], "big"))
    if p256_mul(int(v["registrar"]["private_key_d_hex"], 16), P256_G) != pub:
        print(f"{name}: registrar public key is not d*G")
        bad += 1
    shapes = set()
    for entry in v["vouchers"]:
        where = f"{name}: {entry['name']!r}"
        claims = entry["claims"]
        not_after = claims.get("not_after")
        shapes.add("absent" if not_after is None else "zero" if not_after == 0 else "set")
        fields = [
            cbor_uint(1) + cbor_tstr(claims["sealer_id"]),
            cbor_uint(2) + cbor_uint(claims["epoch"]),
            cbor_uint(3) + cbor_bstr(bytes.fromhex(claims["public_key_cose_hex"])),
        ]
        if not_after is not None:
            fields.append(cbor_uint(4) + cbor_uint(not_after))
        payload = bytes([0xA0 | len(fields)]) + b"".join(fields)
        if payload.hex() != entry["payload_hex"]:
            print(f"{where}: claims re-encode to {payload.hex()}, payload_hex is {entry['payload_hex']}")
            bad += 1
        try:
            protected, signed_payload, sig = cose_sign1_parts(bytes.fromhex(entry["voucher_hex"]))
        except (ValueError, IndexError) as e:
            print(f"{where}: voucher_hex is not an untagged COSE_Sign1: {e}")
            bad += 1
            continue
        if signed_payload != payload:
            print(f"{where}: the voucher does not sign payload_hex")
            bad += 1
        sig_structure = (
            bytes([0x84]) + cbor_tstr("Signature1") + cbor_bstr(protected) + cbor_bstr(b"") + cbor_bstr(signed_payload)
        )
        if not es256_verify(pub, sig_structure, sig):
            print(f"{where}: ES256 signature does not verify against the registrar key")
            bad += 1
        for case in entry["cases"]:
            # Claim 4, when present (even 0), is checked against now; its
            # absence fails only when it is required.
            if not_after is None:
                want = "not_after_missing" if case["require_not_after"] else "ok"
            else:
                want = "expired" if case["now"] >= not_after else "ok"
            if case["result"] != want:
                print(f"{where}: case {case['name']!r}: result {case['result']!r}, expected {want!r}")
                bad += 1
    if shapes != {"set", "absent", "zero"}:
        print(f"{name}: needs a voucher with claim 4 set, one without it and one with 4: 0; has {sorted(shapes)}")
        bad += 1
    return bad


# Keccak-256 and secp256k1 recovery, for the KS256 vector (stdlib only,
# verify only). Keccak-256 pads with domain byte 0x01, so hashlib.sha3_256,
# which pads with 0x06, gives different digests.
_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_KECCAK_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_M64 = (1 << 64) - 1


def _rol64(v: int, n: int) -> int:
    return ((v << n) | (v >> (64 - n))) & _M64 if n else v


def _keccak_f(a):
    for rc in _KECCAK_RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol64(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol64(a[x][y], _KECCAK_ROT[x][y])
        a = [[b[x][y] ^ (~b[(x + 1) % 5][y] & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    rate = 136
    p = bytearray(data)
    p.append(0x01)
    while len(p) % rate:
        p.append(0)
    p[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(p), rate):
        for i in range(rate // 8):
            a[i % 5][i // 5] ^= int.from_bytes(p[off + 8 * i:off + 8 * i + 8], "little")
        a = _keccak_f(a)
    return b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))


K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
K1_HALF_N = K1_N // 2  # (n-1)/2: the largest s a verifier accepts
K1_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def k1_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % K1_P == 0:
        return None
    if a == b:
        m = 3 * a[0] * a[0] * pow(2 * a[1], -1, K1_P)
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], -1, K1_P)
    x = (m * m - a[0] - b[0]) % K1_P
    return x, (m * (a[0] - x) - a[1]) % K1_P


def k1_mul(k: int, pt):
    out = None
    while k:
        if k & 1:
            out = k1_add(out, pt)
        pt = k1_add(pt, pt)
        k >>= 1
    return out


def k1_address(pub) -> bytes:
    return keccak256(pub[0].to_bytes(32, "big") + pub[1].to_bytes(32, "big"))[12:]


def k1_recover_address(digest: bytes, r: int, s: int, recid: int):
    """The address (r, s, recid) is a valid signature by, or None. s is not bounded."""
    if not (0 < r < K1_N and 0 < s < K1_N and recid in (0, 1)):
        return None
    y2 = (pow(r, 3, K1_P) + 7) % K1_P
    y = pow(y2, (K1_P + 1) // 4, K1_P)
    if y * y % K1_P != y2:
        return None
    if y & 1 != recid:
        y = K1_P - y
    z = int.from_bytes(digest, "big") % K1_N
    rinv = pow(r, -1, K1_N)
    pub = k1_add(k1_mul(s * rinv % K1_N, (r, y)), k1_mul(-z * rinv % K1_N, K1_G))
    return None if pub is None else k1_address(pub)


KS256_ALG = -65799


def check_ks256_low_s_vector() -> int:
    name = "ks256-low-s.json"
    v = load(name)
    bad = 0
    protected = bytes.fromhex(v["protected_header_hex"])
    payload = bytes.fromhex(v["payload_hex"])
    if v["alg"] != KS256_ALG or protected != bytes([0xA1, 0x01, 0x3A]) + (-1 - KS256_ALG).to_bytes(4, "big"):
        print(f"{name}: protected header must be {{1: {KS256_ALG}}}")
        bad += 1
    # A verifier that decodes the payload before the signature (arbor's
    # delegation certificate check requires a canonical integer-keyed map)
    # must still reach the s check, or its reject cases pass vacuously.
    try:
        keys = Cbor(payload).map_keys()
    except (ValueError, IndexError, KeyError) as e:
        print(f"{name}: payload is not a CBOR map with unsigned integer keys: {e}")
        bad += 1
    else:
        if not keys or keys != sorted(set(keys)):
            print(f"{name}: payload map keys must be non-empty and ascending, got {keys}")
            bad += 1
    sig_structure = (
        bytes([0x84]) + cbor_tstr("Signature1") + cbor_bstr(protected) + cbor_bstr(b"") + cbor_bstr(payload)
    )
    if sig_structure.hex() != v["sig_structure_hex"]:
        print(f"{name}: Sig_structure re-encodes to {sig_structure.hex()}, sig_structure_hex is {v['sig_structure_hex']}")
        bad += 1
    digest = keccak256(sig_structure)
    if digest.hex() != v["digest_hex"]:
        print(f"{name}: keccak256(Sig_structure) is {digest.hex()}, digest_hex is {v['digest_hex']}")
        bad += 1
    if v["conventions"]["low_s_bound"] != f"{K1_HALF_N:064x}":
        print(f"{name}: conventions.low_s_bound is not (n-1)/2")
        bad += 1
    key = v["test_key"]
    d = int(key["private_key_d_hex"], 16)
    if d != int.from_bytes(keccak256(key["label"].encode()), "big") % K1_N:
        print(f"{name}: test_key scalar is not keccak256(label) mod n")
        bad += 1
    if k1_address(k1_mul(d, K1_G)).hex() != key["address_hex"]:
        print(f"{name}: test_key address is not the address of its scalar")
        bad += 1

    cases = {c["name"]: c for c in v["cases"]}
    parsed = {}
    for c in v["cases"]:
        where = f"{name}: {c['name']!r}"
        sig = bytes.fromhex(c["signature_hex"])
        if len(sig) != 65 or sig[64] not in (0, 1):
            print(f"{where}: signature must be 65 bytes r || s || v with v 0 or 1")
            bad += 1
            continue
        r, s, recid = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big"), sig[64]
        parsed[c["name"]] = (r, s, recid)
        got = k1_recover_address(digest, r, s, recid)
        if got is None or got.hex() != c["signer_address_hex"]:
            print(f"{where}: signature recovers to {got.hex() if got else None}, not {c['signer_address_hex']}")
            bad += 1
        try:
            parts = cose_sign1_parts(bytes.fromhex(c["cose_sign1_hex"]))
        except (ValueError, IndexError) as e:
            print(f"{where}: cose_sign1_hex is not an untagged COSE_Sign1: {e}")
            bad += 1
        else:
            if parts != [protected, payload, sig]:
                print(f"{where}: cose_sign1_hex does not carry the vector's header, payload and signature")
                bad += 1
        want = {"result": "accept"} if s <= K1_HALF_N else {"result": "reject", "reason": "signature_malleable"}
        if c["expect"] != want:
            print(f"{where}: expect is {c['expect']}, s {'<=' if s <= K1_HALF_N else '>'} (n-1)/2 means {want}")
            bad += 1
    if cases.get("accept/low-s", {}).get("signer_address_hex") != key["address_hex"]:
        print(f"{name}: 'accept/low-s' must be signed by test_key")
        bad += 1
    for c in v["cases"]:
        if c["expect"].get("result") != "reject":
            continue
        twin = c.get("twin_of")
        if twin not in cases or cases[twin]["expect"].get("result") != "accept":
            print(f"{name}: {c['name']!r}: twin_of must name an accept case")
            bad += 1
            continue
        if c["name"] in parsed and twin in parsed:
            (r, s, recid), (tr, ts, trecid) = parsed[c["name"]], parsed[twin]
            if (r, s, recid) != (tr, K1_N - ts, trecid ^ 1) or c["signer_address_hex"] != cases[twin]["signer_address_hex"]:
                print(f"{name}: {c['name']!r} is not (r, n-s, v^1) of {twin!r}")
                bad += 1
    twinned = {c.get("twin_of") for c in v["cases"] if c["expect"].get("result") == "reject"}
    for c in v["cases"]:
        if c["expect"].get("result") == "accept" and c["name"] not in twinned:
            print(f"{name}: {c['name']!r} has no reject case that is its high-s twin")
            bad += 1
    s_values = {s for (_, s, _) in parsed.values()}
    if not {K1_HALF_N, K1_HALF_N + 1} <= s_values:
        print(f"{name}: needs a case with s = (n-1)/2 and its twin with s = (n+1)/2")
        bad += 1
    return bad


# ERC-7710 delegated spend (spec/delegated-spend-statements.md and
# spec/delegated-payment-binding.md). The delegation hash is the
# delegation framework's EIP-712 struct hash; the signed digest wraps it
# in the delegation manager's domain.
DELEGATION_TYPEHASH = keccak256(
    b"Delegation(address delegate,address delegator,bytes32 authority,"
    b"Caveat[] caveats,uint256 salt)Caveat(address enforcer,bytes terms)"
)
CAVEAT_TYPEHASH = keccak256(b"Caveat(address enforcer,bytes terms)")
EIP712_DOMAIN_TYPEHASH = keccak256(
    b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
)
ROOT_AUTHORITY = b"\xff" * 32
ANY_DELEGATE = bytes.fromhex("0000000000000000000000000000000000000a11")
DELEGATION_TAG_LABEL = "univocity/erc7710-delegation/v1"
DELEGATION_TAG = hashlib.sha256(DELEGATION_TAG_LABEL.encode()).digest()
CONTENT_TYPES = {
    "delegation": "application/univocity.erc7710-delegation+cbor",
    "revocation": "application/univocity.erc7710-revocation+cbor",
    "spend": "application/univocity.erc7710-spend+cbor",
}


def u256(n: int) -> bytes:
    return n.to_bytes(32, "big")


def addr_word(a: bytes) -> bytes:
    if len(a) != 20:
        raise ValueError(f"an address is 20 bytes, got {len(a)}")
    return b"\x00" * 12 + a


def delegation_struct_hash(delegate, delegator, authority, caveats, salt) -> bytes:
    """EncoderLib._getDelegationHash: the struct hash, never the signed digest."""
    packets = b"".join(keccak256(CAVEAT_TYPEHASH + addr_word(e) + keccak256(t)) for e, t in caveats)
    return keccak256(
        DELEGATION_TYPEHASH + addr_word(delegate) + addr_word(delegator) + authority + keccak256(packets) + salt
    )


def eip712_domain_separator(chain_id: int, manager: bytes) -> bytes:
    return keccak256(
        EIP712_DOMAIN_TYPEHASH + keccak256(b"DelegationManager") + keccak256(b"1") + u256(chain_id) + addr_word(manager)
    )


class Span(bytes):
    """A decoded byte string that remembers where its content starts in the decoded buffer."""


def cbor_head_bytes(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([major << 5 | n])
    for aux, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * width):
            return bytes([major << 5 | aux]) + n.to_bytes(width, "big")
    raise ValueError("integer too large for CBOR")


def cbor_sort_key(order: str):
    if order == "bytewise":
        return lambda enc: enc
    if order == "length-first":
        return lambda enc: (len(enc), enc)
    raise ValueError(f"unknown map key order {order!r}")


def cbor_encode(v, order: str = "bytewise") -> bytes:
    """Deterministic CBOR for ints, byte and text strings, arrays and maps."""
    if isinstance(v, bool):
        raise TypeError("booleans are not used")
    if isinstance(v, int):
        return cbor_head_bytes(0, v) if v >= 0 else cbor_head_bytes(1, -1 - v)
    if isinstance(v, (bytes, bytearray)):
        return cbor_head_bytes(2, len(v)) + bytes(v)
    if isinstance(v, str):
        b = v.encode("utf-8")
        return cbor_head_bytes(3, len(b)) + b
    if isinstance(v, list):
        return cbor_head_bytes(4, len(v)) + b"".join(cbor_encode(x, order) for x in v)
    if isinstance(v, dict):
        key = cbor_sort_key(order)
        items = sorted(((cbor_encode(k, order), cbor_encode(x, order)) for k, x in v.items()), key=lambda kv: key(kv[0]))
        return cbor_head_bytes(5, len(items)) + b"".join(k + x for k, x in items)
    raise TypeError(f"cannot encode {type(v).__name__}")


def cbor_decode(data: bytes, order: str = "bytewise"):
    """Decode one item, refusing what deterministic encoding forbids: a head longer
    than it needs, indefinite lengths, tags, floats and simple values, and map keys
    that repeat or are out of `order`. Byte strings come back as Span."""
    value, off = _cbor_item(data, 0, cbor_sort_key(order), order)
    if off != len(data):
        raise ValueError("trailing bytes")
    return value


def _cbor_item(data: bytes, off: int, key, order: str):
    if off >= len(data):
        raise ValueError("truncated")
    major, aux = data[off] >> 5, data[off] & 0x1F
    off += 1
    if aux < 24:
        n = aux
    elif aux in (24, 25, 26, 27):
        width = 1 << (aux - 24)
        if off + width > len(data):
            raise ValueError("truncated head")
        n = int.from_bytes(data[off:off + width], "big")
        off += width
        if n < (24 if width == 1 else 1 << (4 * width)):
            raise ValueError("head not in shortest form")
    else:
        raise ValueError("indefinite length or reserved head")
    if major == 0:
        return n, off
    if major == 1:
        return -1 - n, off
    if major in (2, 3):
        if off + n > len(data):
            raise ValueError("truncated string")
        raw = data[off:off + n]
        if major == 3:
            return raw.decode("utf-8"), off + n
        s = Span(raw)
        s.offset = off
        return s, off + n
    if major == 4:
        items = []
        for _ in range(n):
            item, off = _cbor_item(data, off, key, order)
            items.append(item)
        return items, off
    if major == 5:
        out, prev = {}, None
        for _ in range(n):
            start = off
            k, off = _cbor_item(data, off, key, order)
            if isinstance(k, (list, dict)):
                raise ValueError("map keys must be integers or strings")
            rank = key(data[start:off])
            if prev is not None and rank <= prev:
                raise ValueError(f"map keys repeat or are out of {order} order")
            prev = rank
            out[bytes(k) if isinstance(k, Span) else k], off = _cbor_item(data, off, key, order)
        return out, off
    raise ValueError(f"major type {major} is not used")


def is_bstr(v, size=None) -> bool:
    return isinstance(v, bytes) and (size is None or len(v) == size)


def is_uint(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def parse_hop(hop):
    """The published hop: [delegate, delegator, authority, [[enforcer, terms], ...], salt, signature]."""
    if not (isinstance(hop, list) and len(hop) == 6):
        raise ValueError("the hop is a 6-element array")
    delegate, delegator, authority, caveats, salt, signature = hop
    if not (is_bstr(delegate, 20) and is_bstr(delegator, 20) and is_bstr(authority, 32) and is_bstr(salt, 32)):
        raise ValueError("hop field of the wrong type or size")
    if not (isinstance(caveats, list) and all(isinstance(c, list) and len(c) == 2 and is_bstr(c[0], 20) and is_bstr(c[1]) for c in caveats)):
        raise ValueError("caveats are [enforcer bstr .size 20, terms bstr] pairs")
    if not is_bstr(signature):
        raise ValueError("the signature is a byte string")
    return {
        "delegate": bytes(delegate), "delegator": bytes(delegator), "authority": bytes(authority),
        "caveats": [(bytes(e), bytes(t)) for e, t in caveats], "salt": bytes(salt), "signature": bytes(signature),
    }


def hop_struct_hash(h) -> bytes:
    """The delegation hash; a caveat's args, where a redeemed delegation carries them, are not covered."""
    caveats = [(c[0], c[1]) for c in h["caveats"]]
    return delegation_struct_hash(h["delegate"], h["delegator"], h["authority"], caveats, h["salt"])


def parse_purpose(p, statement_type: str):
    """Purpose map: 1 kind and 2 digest together (a spend's), 3 description (a delegation's), 4 intent digest."""
    if not isinstance(p, dict) or not p or not set(p) <= {1, 2, 3, 4}:
        raise ValueError("purpose keys are 1 to 4")
    if (1 in p) != (2 in p):
        raise ValueError("purpose kind (1) and digest (2) appear together")
    if 1 in p and not (isinstance(p[1], int) and not isinstance(p[1], bool) and p[1] >= 0 and is_bstr(p[2], 32)):
        raise ValueError("purpose kind is an unsigned integer (an open registry, spec section 7) and its digest 32 bytes")
    if 3 in p and not (isinstance(p[3], str) and p[3]):
        raise ValueError("purpose description is a non-empty text string")
    if 4 in p and not is_bstr(p[4], 32):
        raise ValueError("intent digest is 32 bytes")
    if statement_type == "delegation" and (3 not in p or 1 in p):
        raise ValueError("a delegation's purpose has a description and no payment kind")
    if statement_type == "spend" and 1 not in p:
        raise ValueError("a spend's purpose has a kind and a digest")


def parse_statement_payload(statement_type: str, payload: dict) -> dict:
    """Check a payload against its type's CDDL and return it; raise ValueError if it does not conform."""
    required = {
        "delegation": {1, 2, 3, 4, 5, 6, 7, 10},
        "revocation": {1, 3, 4, 8, 11},
        "spend": {1, 3, 4, 8, 9, 10},
    }[statement_type]
    optional = {"delegation": set(), "revocation": {9}, "spend": set()}[statement_type]
    if not isinstance(payload, dict) or not required <= set(payload) <= required | optional:
        raise ValueError(f"{statement_type} payload keys {sorted(payload) if isinstance(payload, dict) else payload}")
    if payload[1] != 1 or not is_uint(payload[3]) or not is_bstr(payload[4], 20):
        raise ValueError("version, chain id or delegation manager malformed")
    if statement_type == "delegation":
        if not is_bstr(payload[2], 64) or not is_bstr(payload[6], 32) or not is_uint(payload[7]):
            raise ValueError("delegation key 2, 6 or 7 malformed")
        parse_hop(payload[5])
    else:
        if not is_bstr(payload[8], 32):
            raise ValueError("key 8 is a bare 32-byte delegation hash")
        for k in (9,):
            if k in payload and not is_bstr(payload[k], 32):
                raise ValueError("key 9 is a 32-byte transaction hash")
        if statement_type == "revocation" and not (isinstance(payload[11], str) and payload[11]):
            raise ValueError("key 11 is a non-empty reason")
    if 10 in payload:
        parse_purpose(payload[10], statement_type)
    return payload


COSE_SIGN1_TAG = 0xD2  # CBOR tag 18, one byte


def strip_tag18(data: bytes):
    """Drop a single leading tag 18 (spec/delegated-spend-statements.md section 3) and say how many
    bytes that shifted every offset: (the bytes after it, 1), or (the same bytes, 0)."""
    return (data[1:], 1) if data[:1] == bytes([COSE_SIGN1_TAG]) else (data, 0)


def parse_cose_sign1(data: bytes):
    """Split a COSE_Sign1, tagged 18 or not, and decode its protected header. `shift` is the
    length of the tag, so an offset in a decoded byte string plus `shift` is an offset in `data`."""
    data, shift = strip_tag18(data)
    item = cbor_decode(data)
    if not (isinstance(item, list) and len(item) == 4):
        raise ValueError("not a 4-element COSE_Sign1")
    protected_bytes, unprotected, payload, signature = item
    if not (is_bstr(protected_bytes) and isinstance(unprotected, dict) and is_bstr(payload) and is_bstr(signature)):
        raise ValueError("COSE_Sign1 element of the wrong type")
    return {
        "protected_bytes": protected_bytes, "protected": cbor_decode(protected_bytes),
        "unprotected": unprotected, "payload": payload, "signature": signature, "shift": shift,
    }


def _lenient_head(data: bytes, off: int):
    """(major, argument or None for indefinite, offset after the head), accepting a head longer than it needs."""
    if off >= len(data):
        raise ValueError("truncated")
    major, aux = data[off] >> 5, data[off] & 0x1F
    off += 1
    if aux < 24:
        return major, aux, off
    if aux in (24, 25, 26, 27):
        width = 1 << (aux - 24)
        if off + width > len(data):
            raise ValueError("truncated head")
        return major, int.from_bytes(data[off:off + width], "big"), off + width
    if aux == 31:
        return major, None, off
    raise ValueError("reserved head")


def _lenient_item(data: bytes, off: int):
    """Decode one well-formed item without the deterministic rules: heads longer than they need,
    indefinite lengths, tags, simple values and floats, and any map key order. A byte string
    comes back as a Span holding its content, with `ranges`, the (start, end) offsets in `data` of
    each chunk the content comes from (one for a definite string)."""
    start = off
    major, n, off = _lenient_head(data, off)
    if major in (0, 1) and n is not None:
        return (n if major == 0 else -1 - n), off
    if major in (2, 3):
        chunks = []
        if n is not None:
            chunks.append((off, off + n))
            off += n
        else:
            while data[off:off + 1] != b"\xff":
                cmajor, cn, off = _lenient_head(data, off)
                if cmajor != major or cn is None:
                    raise ValueError("a bad chunk of an indefinite string")
                chunks.append((off, off + cn))
                off += cn
            off += 1
        if off > len(data):
            raise ValueError("truncated string")
        content = b"".join(data[a:b] for a, b in chunks)
        if major == 3:
            return content.decode("utf-8"), off
        s = Span(content)
        s.ranges = chunks
        s.offset = chunks[0][0] if chunks else off
        return s, off
    if major == 6 and n is not None:
        return _lenient_item(data, off)
    if major == 7 and n is not None:
        if data[start] & 0x1F == 24 and n < 32:
            raise ValueError("a two-byte simple value below 32 is not well-formed")
        return None, off
    if major in (4, 5):
        items = []
        while True:
            if n is None and data[off:off + 1] == b"\xff":
                if major == 5 and len(items) % 2:
                    raise ValueError("an indefinite-length map with a key and no value")
                off += 1
                break
            if n is not None and len(items) == n * (2 if major == 5 else 1):
                break
            item, off = _lenient_item(data, off)
            items.append(item)
        if major == 4:
            return items, off
        return {(bytes(k) if isinstance(k, Span) else k): v for k, v in zip(items[::2], items[1::2])
                if not isinstance(k, (list, dict))}, off
    raise ValueError("not a well-formed item")


def _item_end(data: bytes, off: int) -> int:
    """The offset just after the one well-formed CBOR item (RFC 8949 section 3) at `off`. It finds the
    item's extent without decoding it: heads of any length, as written; definite or indefinite
    lengths; a chunked string's chunks, each a definite string of its major type; tags; simple values
    and floats. Text is not decoded as UTF-8, and nothing recurses: it counts the items still to read
    in each open container, so nesting depth is bounded by nothing but the bytes. It raises ValueError
    for bytes that are not well formed: a reserved head, an indefinite length on an integer, tag or
    simple value, a break outside an indefinite container, a two-byte simple value below 32, an
    indefinite map with a key and no value, or truncation."""
    open_items = [[1, False, 0]]  # per open container: items still to read (None until a break), a map, read
    while open_items:
        frame = open_items[-1]
        if frame[0] == 0:
            open_items.pop()
            continue
        if frame[0] is None and data[off:off + 1] == b"\xff":
            if frame[1] and frame[2] % 2:
                raise ValueError("an indefinite-length map with a key and no value")
            off += 1
            open_items.pop()
            continue
        if frame[0] is not None:
            frame[0] -= 1
        frame[2] += 1
        start = off
        major, n, off = _lenient_head(data, off)
        if n is None and major in (0, 1, 6, 7):
            raise ValueError("an indefinite length or a break where an item belongs")
        if major in (2, 3):
            if n is None:
                while data[off:off + 1] != b"\xff":
                    chunk_major, chunk_n, off = _lenient_head(data, off)
                    if chunk_major != major or chunk_n is None:
                        raise ValueError("a bad chunk of an indefinite string")
                    off += chunk_n
                    if off > len(data):
                        raise ValueError("truncated string")
                off += 1
            elif off + n > len(data):
                raise ValueError("truncated string")
            else:
                off += n
        elif major in (4, 5):
            open_items.append([None if n is None else n * (2 if major == 5 else 1), major == 5, 0])
        elif major == 6:
            open_items.append([1, False, 0])
        elif major == 7 and data[start] & 0x1F == 24 and n < 32:
            raise ValueError("a two-byte simple value below 32 is not well-formed")
    return off


def cose_sign1_element_spans(data: bytes) -> list:
    """Where the four COSE_Sign1 elements lie in `data`, as written, however the signer or a relayer
    encoded them: (start, end) for the protected header, the unprotected header, the payload and the
    signature. It skips any leading tags and reads the outer array's head as written, definite or
    indefinite, requiring room for four elements; each element is any well-formed item, located by
    _item_end. Nothing after the fourth element is read. It raises ValueError when the elements
    cannot be located."""
    major, n, off = _lenient_head(data, 0)
    while major == 6 and n is not None:
        major, n, off = _lenient_head(data, off)
    if major != 4 or (n is not None and n < 4):
        raise ValueError("not an array of four or more elements")
    spans = []
    for _ in range(4):
        if n is None and data[off:off + 1] == b"\xff":
            raise ValueError("fewer than four elements")
        start, off = off, _item_end(data, off)
        spans.append((start, off))
    return spans


def lenient_cose_sign1(data: bytes):
    """The lenient read of a COSE_Sign1: its four elements located as any well-formed items
    (cose_sign1_element_spans), then the protected header, payload and signature read as byte
    strings, definite or chunked. Offsets are into `data`: a byte string's `ranges` are where its
    content lies, one range for a definite string and one per chunk's content for a chunked one, never
    a head or the break. It raises if any of the three is not a byte string; the unprotected header is
    never signed, so it is not read. The protected header's content is read decode-free for the
    signer's labels (_signer_labels); a content that is not a map names no signer (ks256_statement_signer)."""
    spans = cose_sign1_element_spans(data)
    protected_bytes, payload, signature = (_lenient_bstr(data, spans[i][0]) for i in (0, 2, 3))
    return {"protected_bytes": protected_bytes, "protected": _signer_labels(protected_bytes),
            "unprotected": bytes(data[spans[1][0]:spans[1][1]]), "payload": payload, "signature": signature}


def _signer_labels(content: bytes):
    """The protected header's labels the signer and statement-type reads use, read decode-free (spec
    section 8.2): the map's entries are walked by extent (_item_end), and only the values of labels 1, 3
    and 4 (alg, content type, and kid only for a kid with code) are decoded, so text, labels or nesting anywhere else in the header, however deep, cannot stop
    the read. Returns None for content that is not a map; a value that does not decode is left out.
    It raises ValueError when alg or kid is repeated, or when an entry's extent cannot be found, so
    the statement is attributed to nobody (section 8.2)."""
    major, n, off = _lenient_head(content, 0)
    if major != 5:
        return None
    labels, seen, read = {}, set(), 0
    while (n is None and content[off:off + 1] != b"\xff") or (n is not None and read < n):
        key_at, off = off, _item_end(content, off)
        value_at, off = off, _item_end(content, off)
        read += 1
        if content[key_at] >> 5 != 0:
            continue
        label = _lenient_item(content, key_at)[0]
        if label in (1, 4) and label in seen:
            raise ValueError(f"protected header label {label} is repeated")
        seen.add(label)
        if label in (1, 3, 4):
            try:
                labels[label] = _alg_kid_item(content, value_at) if label != 3 else _lenient_item(content, value_at)[0]
            except (ValueError, IndexError, UnicodeDecodeError, RecursionError):
                pass
    return labels


def _alg_kid_item(content: bytes, off: int):
    """The value of alg or kid: an untagged item of its CDDL type (spec section 8.2), so a tagged value
    does not decode and is left out. Other labels' values may be tagged."""
    if content[off] >> 5 == 6:
        raise ValueError("a tagged alg or kid")
    return _lenient_item(content, off)[0]


def _lenient_bstr(data: bytes, off: int):
    if data[off] >> 5 != 2:
        raise ValueError("COSE_Sign1 element of the wrong type")
    return _lenient_item(data, off)[0]


def ks256_statement_signer(sign1):
    """The address a KS256 statement signature recovers to, or None (an alg other than KS256, a
    signature that is not 65 bytes, a v that is none of 0, 1, 27, 28, or no recovery). v is 27 or 28,
    as canopy and univocity accept, or the bare recovery id 0 or 1. A high s still proves the key
    signed, so it is normalised before recovery."""
    if not isinstance(sign1["protected"], dict):
        raise ValueError("protected header is not a map")
    if sign1["protected"].get(1) != KS256_ALG or len(sign1["signature"]) != 65:
        return None
    sig = sign1["signature"]
    r, s, v = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big"), sig[64]
    if v not in (0, 1, 27, 28):
        return None
    recid = v - 27 if v >= 27 else v
    if s > K1_HALF_N:
        s, recid = K1_N - s, recid ^ 1
    sig_structure = cbor_encode(["Signature1", bytes(sign1["protected_bytes"]), b"", bytes(sign1["payload"])])
    return k1_recover_address(keccak256(sig_structure), r, s, recid)


ERC1271_MAGIC = bytes.fromhex("1626ba7e")


def statement_attributed_signer(sign1, auditor):
    """Who an auditor attributes a KS256 statement to (spec section 8.2). A kid without code is the
    ecrecovered address. A kid with code is attributed, to the kid, only when an ERC-1271
    attestation binds that contract, the Sig_structure digest, the signature and the magic value
    on the auditor's chain, at the block current at the entry's registration (`registration_block`); otherwise nobody, and never the address a contract's signature recovers to."""
    recovered = ks256_statement_signer(sign1)
    if not auditor.get("kid_has_code"):
        return recovered
    kid = sign1["protected"].get(4)
    if not is_bstr(kid) or sign1["protected"].get(1) != KS256_ALG:
        return None
    digest = keccak256(cbor_encode(["Signature1", bytes(sign1["protected_bytes"]), b"", bytes(sign1["payload"])]))
    for a in auditor.get("attestations", []):
        if (a["chain_id"] == auditor.get("chain_id") and bytes.fromhex(a["address_hex"]) == bytes(kid)
                and bytes.fromhex(a["digest_hex"]) == digest
                and bytes.fromhex(a["signature_hash_hex"]) == keccak256(bytes(sign1["signature"]))
                and bytes.fromhex(a["magic_hex"]) == ERC1271_MAGIC
                and a.get("block_number") == auditor.get("registration_block")):
            return bytes(kid)
    return None


def statement_type_of(sign1):
    if not isinstance(sign1["protected"], dict):
        raise ValueError("protected header is not a map")
    cty = sign1["protected"].get(3)
    return next((t for t, c in CONTENT_TYPES.items() if c == cty), None)


def audit_data_hash_form(statement: bytes) -> tuple:
    """The data-hash form (ADR-0072 D2) of a statement's four COSE_Sign1 elements as written, as an
    auditor rebuilds it, and the form fault it keeps, if any. It locates the elements as any
    well-formed items (cose_sign1_element_spans) and copies the protected header, payload and
    signature as written, with a0 for the unprotected header: leading tags, the outer array's head or
    indefinite length, the unprotected header and whatever follows the fourth element do not survive
    into the form. It raises ValueError for bytes in which it cannot locate the four elements. A fault
    that survives into the form (an element head that is not shortest or is indefinite, as a chunked
    byte string's is, an element of the wrong type, a protected header that is not valid CBOR (ADR-0074 D1), as
    _submitted_protected defines it) is returned with D2's reason, since PublishedEnforcer proves
    presence, not form."""
    try:
        spans = cose_sign1_element_spans(statement)
    except (ValueError, IndexError) as e:
        raise ValueError(f"the four COSE_Sign1 elements cannot be located: {e}") from None
    protected, payload, signature = (bytes(statement[spans[i][0]:spans[i][1]]) for i in (0, 2, 3))
    fault = None
    try:
        for element, item in (("protected", protected), ("payload", payload), ("signature", signature)):
            major, aux, length, end = _envelope_head(item, 0)
            if element == "payload" and (major, aux) == (7, 22):
                continue
            if major != 2:
                raise Refused("envelope_malformed", f"the {element} is not a byte string")
        _submitted_protected(protected[len(protected) - _bstr_len(protected):])
    except Refused as e:
        fault = e.reason
    return b"\xd2\x84" + protected + b"\xa0" + payload + signature, fault


def audit_publications(statement: bytes, anchored: dict, auditor=None) -> dict:
    """What an auditor finds in an anchored entry, judged exactly as PublishedEnforcer judges one, which
    accepts any prefix ‖ TAG ‖ H ‖ suffix whose SHA-256, as the entry-digest, gives the anchored leaf.
    `anchored` is the entry: mmr_index, idtimestamp_hex, leaf_hex. The entry's preimage is the bytes as
    given when they give that leaf, or else the data-hash form rebuilt from their four COSE_Sign1
    elements (audit_data_hash_form) when the elements can be located and the form gives it; both match
    only when they are the same bytes. Bytes for which neither does publish nothing: not_anchored, the
    only refusal. Every TAG ‖ H in the preimage publishes H, at its offset there, so nothing outside the
    preimage, such as an unprotected header the form replaced, publishes. When the preimage is not a
    strict data-hash form (trailing bytes, a fifth element, no locatable elements, a form fault), every
    publication is flagged malformed-entry. Otherwise only TAG ‖ H at key 2 of a delegation statement
    whose hop hashes to H is well formed, and anything else is flagged. A publication is attributed to
    the signer when a lenient read of the preimage (lenient_cose_sign1) places the whole tag inside a
    range the signature covers, otherwise to nobody. `auditor` is what the auditor read from the
    chain: kid_has_code, chain_id and the ERC-1271 attestations it holds (none by default, and a kid
    without code)."""
    ts_leaf_data = forestrie_ts_leaf_data(bytes.fromhex(anchored["idtimestamp_hex"]))

    def anchors(preimage: bytes) -> bool:
        digest = hashlib.sha256(preimage).digest()
        return leaf_value(anchored["mmr_index"], ts_leaf_data, digest).hex() == anchored["leaf_hex"]

    def rebuilt(data: bytes):
        try:
            return audit_data_hash_form(data)
        except ValueError:
            return None, None

    hashed = statement if anchors(statement) else None
    if hashed is None:
        form, _ = rebuilt(statement)
        if form is not None and anchors(form):
            hashed = form
    if hashed is None:
        return {"refused": "not_anchored", "publications": []}
    form, fault = rebuilt(hashed)
    malformed = form != hashed or fault is not None
    found, i = [], hashed.find(DELEGATION_TAG)
    while i != -1:
        if i + 64 <= len(hashed):
            found.append((i, hashed[i + 32:i + 64]))
        i = hashed.find(DELEGATION_TAG, i + 1)
    anchor_offset, struct_hash, signer, signed = None, None, None, []
    try:
        # The signer and the signed ranges come from a lenient read: admission hashes the protected
        # header as submitted, in any key order, and the signature covers it and the payload, not
        # the byte-string heads, the empty unprotected map or the signature itself.
        lenient = lenient_cose_sign1(hashed)
        signed = [r for k in ("protected_bytes", "payload") for r in lenient[k].ranges]
        signer = statement_attributed_signer(lenient, auditor or {})
    except (ValueError, KeyError, IndexError, UnicodeDecodeError, RecursionError):
        pass
    try:
        sign1 = parse_cose_sign1(hashed)
        if statement_type_of(sign1) == "delegation":
            payload = parse_statement_payload("delegation", cbor_decode(sign1["payload"]))
            anchor_offset = sign1["shift"] + sign1["payload"].offset + payload[2].offset
            struct_hash = hop_struct_hash(parse_hop(payload[5]))
    except (ValueError, KeyError, IndexError, UnicodeDecodeError, RecursionError):
        pass
    out = []
    for off, h in found:
        if malformed:
            verdict = "flag:malformed-entry"
        elif off != anchor_offset:
            verdict = "flag:outside-key-2"
        elif h != struct_hash:
            verdict = "flag:hash-mismatch"
        else:
            verdict = "well-formed"
        attributed = signer if any(a <= off and off + 32 <= b for a, b in signed) else None
        out.append({"offset": off, "hash_hex": h.hex(), "verdict": verdict,
                    "signer_hex": attributed.hex() if attributed else None})
    return {"publications": out}


def route_check(statement: bytes) -> str:
    """What a registration service does with a statement of these types. It applies admission's
    strict envelope (ADR-0072 D2) and refuses what that refuses, for the envelope's reason. It then
    classifies the statement by its content type, after one leading tag 18; the unprotected header is
    not committed (D4), so nothing in it changes that. It refuses a revocation or spend statement
    whose bytes, headers included, hold the delegation tag, and accepts anything else."""
    try:
        envelope = statement_envelope(statement)
    except Refused as e:
        return f"refused:{e.reason}"
    content_type = envelope["protected_labels"].get(3)
    statement_type = next((t for t, c in CONTENT_TYPES.items() if c == content_type), None)
    if statement_type in ("revocation", "spend") and DELEGATION_TAG in statement:
        return "refused:tag-present"
    return "accepted"


def check_test_keys(name: str, v) -> int:
    bad = 0
    for k in v.get("keys", []):
        d = int(k["private_key_d_hex"], 16)
        if d != int.from_bytes(keccak256(k["label"].encode()), "big") % K1_N:
            print(f"{name}: key {k['label']!r}: scalar is not keccak256(label) mod n")
            bad += 1
        if k1_address(k1_mul(d, K1_G)).hex() != k["address_hex"]:
            print(f"{name}: key {k['label']!r}: address is not the address of its scalar")
            bad += 1
    for a in v.get("accounts", []):
        if keccak256(a["label"].encode())[12:].hex() != a["address_hex"]:
            print(f"{name}: account {a['label']!r}: address is not the low 20 bytes of keccak256(label)")
            bad += 1
    return bad


def hop_from_fields(d) -> dict:
    return {
        "delegate": bytes.fromhex(d["delegate_hex"]), "delegator": bytes.fromhex(d["delegator_hex"]),
        "authority": bytes.fromhex(d["authority_hex"]),
        "caveats": [(bytes.fromhex(c["enforcer_hex"]), bytes.fromhex(c["terms_hex"])) for c in d["caveats"]],
        "salt": bytes.fromhex(d["salt_hex"]), "signature": bytes.fromhex(d["signature_hex"]),
    }


def check_delegations(name: str, v) -> int:
    """Struct hash, domain, signed digest and signer of each delegation."""
    bad = 0
    keys = {k["label"]: bytes.fromhex(k["address_hex"]) for k in v.get("keys", [])}
    for d in v["delegations"]:
        where = f"{name}: delegation {d['name']!r}"
        h = hop_from_fields(d)
        struct_hash = hop_struct_hash(h)
        domain = eip712_domain_separator(d["chain_id"], bytes.fromhex(d["delegation_manager_hex"]))
        digest = keccak256(b"\x19\x01" + domain + struct_hash)
        for field, got in (("struct_hash_hex", struct_hash), ("domain_separator_hex", domain), ("typed_data_digest_hex", digest)):
            if d[field] != got.hex():
                print(f"{where}: {field} is {d[field]}, recomputed {got.hex()}")
                bad += 1
        sig = h["signature"]
        if len(sig) != 65 or sig[64] not in (27, 28):
            print(f"{where}: signature must be 65 bytes r || s || v with v 27 or 28")
            bad += 1
            continue
        r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:64], "big")
        signer = k1_recover_address(digest, r, s, sig[64] - 27)
        if s > K1_HALF_N or signer is None or signer != keys.get(d["signer"]):
            print(f"{where}: signature does not recover, low-s, to {d['signer']!r}")
            bad += 1
        if d["delegator_kind"] == "eoa" and signer != h["delegator"]:
            print(f"{where}: an EOA delegator's signature must recover to the delegator")
            bad += 1
    return bad


def statement_protected(statement_type: str, kid: bytes, iss: str, sub: str) -> bytes:
    return cbor_encode({1: KS256_ALG, 3: CONTENT_TYPES[statement_type], 4: kid, 15: {1: iss, 2: sub}})


def hop_array(h) -> list:
    return [h["delegate"], h["delegator"], h["authority"], [[e, t] for e, t in h["caveats"]], h["salt"], h["signature"]]


def purpose_map(p) -> dict:
    out = {}
    if "kind" in p:
        out[1], out[2] = p["kind"], bytes.fromhex(p["digest_hex"])
    if "description" in p:
        out[3] = p["description"]
    if "intent_digest_hex" in p:
        out[4] = bytes.fromhex(p["intent_digest_hex"])
    return out


def statement_payload_from_fields(st, hops) -> dict:
    f = st["fields"]
    payload = {1: 1, 3: f["chain_id"], 4: bytes.fromhex(f["delegation_manager_hex"])}
    if st["type"] == "delegation":
        h = hops[f["delegation"]]
        payload.update({2: DELEGATION_TAG + hop_struct_hash(h), 5: hop_array(h),
                        6: bytes.fromhex(f["delegate_log_id_hex"]), 7: f["depth"], 10: purpose_map(f["purpose"])})
    else:
        payload[8] = bytes.fromhex(f["delegation_hash_hex"])
        if "transaction_hash_hex" in f:
            payload[9] = bytes.fromhex(f["transaction_hash_hex"])
        if st["type"] == "revocation":
            payload[11] = f["reason"]
        else:
            payload[10] = purpose_map(f["purpose"])
    return payload


# A statement's unprotected header is empty. Where a log requires the
# session-key endorsement it rides in the protected header at kcwt (13),
# not in the unprotected header (spec/leaf-admission-and-session-endorsement.md
# section 4, adr/adr-0071-session-key-endorsement-in-kcwt.md).


def check_statement(name: str, st, hops, keys) -> int:
    where = f"{name}: statement {st['name']!r}"
    bad = 0
    data = bytes.fromhex(st["cose_sign1_hex"])
    try:
        sign1 = parse_cose_sign1(data)
        payload = parse_statement_payload(st["type"], cbor_decode(sign1["payload"]))
    except (ValueError, KeyError, IndexError, UnicodeDecodeError) as e:
        print(f"{where}: does not decode as a {st['type']} statement: {e}")
        return 1
    built = statement_payload_from_fields(st, hops)
    if cbor_encode(built) != bytes(sign1["payload"]):
        print(f"{where}: the fields re-encode to {cbor_encode(built).hex()}, the payload is {bytes(sign1['payload']).hex()}")
        bad += 1
    kid = keys[st["signer"]]
    sub = (bytes(payload[2][32:]) if st["type"] == "delegation" else bytes(payload[8])).hex()
    if statement_protected(st["type"], kid, kid.hex(), sub) != bytes(sign1["protected_bytes"]):
        print(f"{where}: protected header is not {{1: KS256, 3: its content type, 4: kid, 15: {{1: iss, 2: sub}}}}")
        bad += 1
    if sign1["unprotected"]:
        print(f"{where}: the unprotected header must be empty")
        bad += 1
    if ks256_statement_signer(sign1) != kid:
        print(f"{where}: the KS256 signature does not recover, low-s, to its kid")
        bad += 1
    if st["type"] == "delegation":
        h = hop_struct_hash(parse_hop(payload[5]))
        if bytes(payload[2]) != DELEGATION_TAG + h:
            print(f"{where}: key 2 is not TAG ‖ the struct hash of key 5")
            bad += 1
        # The publication check rebuilds the leaf from the statement in its data-hash form
        # (ADR-0072 D2, D3): tag 18, an empty unprotected map, the rest as registered.
        pub = st["publication"]
        prefix, suffix = bytes.fromhex(pub["prefix_hex"]), bytes.fromhex(pub["suffix_hex"])
        hashed = data_hash_input(statement_envelope(data))
        if prefix + DELEGATION_TAG + h + suffix != hashed or pub["delegation_hash_hex"] != h.hex():
            print(f"{where}: prefix ‖ TAG ‖ delegation hash ‖ suffix is not the statement's data-hash input")
            bad += 1
        ts_leaf_data = forestrie_ts_leaf_data(bytes.fromhex(pub["idtimestamp_hex"]))
        digest = hashlib.sha256(hashed).digest()
        leaf = leaf_value(pub["mmr_index"], ts_leaf_data, digest)
        for field, got in (("ts_leaf_data_hex", ts_leaf_data), ("entry_digest_hex", digest), ("leaf_hex", leaf)):
            if pub[field] != got.hex():
                print(f"{where}: publication {field} is {pub[field]}, recomputed {got.hex()}")
                bad += 1
        if [p["verdict"] for p in audit_publications(data, pub)["publications"]] != ["well-formed"]:
            print(f"{where}: a delegation statement must hold exactly one, well formed, publication")
            bad += 1
    elif DELEGATION_TAG in data:
        print(f"{where}: a {st['type']} statement must never encode the delegation tag")
        bad += 1
    if route_check(data) != "accepted":
        print(f"{where}: the route check refuses it")
        bad += 1
    paid = st.get("paid_by")
    if paid:
        codes = {}
        p = payload[10]
        kind = {v_: k for k, v_ in PAYMENT_KINDS.items()}.get(p[1])
        if "delegation" in paid:
            # An auditor ties a spend of a registration-service purpose back to its
            # leaf: the nonce over the purpose and the chain's root is the leaf's salt.
            leaf = hops[paid["delegation"]]
            by_hash = {hop_struct_hash(h): h for h in hops.values()}
            root_hop = leaf
            for _ in range(len(hops)):  # follow authority links to the hop that names ROOT_AUTHORITY
                if root_hop["authority"] == ROOT_AUTHORITY or root_hop["authority"] not in by_hash:
                    break
                root_hop = by_hash[root_hop["authority"]]
            if root_hop["authority"] != ROOT_AUTHORITY or root_hop["delegator"].hex() != paid["root_hex"]:
                codes["root"] = "paid_by.root_hex is not the delegator at the root of the leaf's authority chain"
            if hop_struct_hash(leaf) != bytes(payload[8]) or kind is None or hashlib.sha256(
                payment_nonce_preimage(kind, bytes(p[2]), bytes.fromhex(paid["root_hex"]))
            ).digest() != leaf["salt"]:
                codes["nonce"] = "the nonce over its purpose and root is not the salt of the leaf it names"
        if paid.get("receipt_checked"):
            refusal = receipt_refusal(payload, kind)
            if refusal:
                codes[refusal[0]] = refusal[1]
        want = {st["refused"]} if "refused" in st else set()
        if set(codes) != want:
            for message in codes.values():
                print(f"{where}: {message}")
            if not codes:
                print(f"{where}: refused for {sorted(want)}, but every spend check passes")
            bad += 1
    return bad


def receipt_refusal(payload: dict, kind):
    """Why key 8 of a kind 1 to 3 spend is no payment of the erc7710-leaf-salt/v1 receipt that
    key 9's transaction stands for, as (code, message), or None when it is one: key 8 is a payment
    of the receipt (`binding`), on the spend's delegation manager (`manager`) and chain (`chain`),
    and the nonce over the spend's kind, purpose digest and that payment's root is its salt (`purpose`)."""
    v = load("erc7710-leaf-salt-v1.json")
    case = next((c for c in v["cases"] if c["transaction_hash_hex"] == bytes(payload[9]).hex()), None)
    if case is None:
        return "binding", "key 9 names no receipt"
    got = leaf_salt_v1(v["config"], case["receipt"]["logs"])
    pay = next((p for p in got["payments"] if p["delegation_hash_hex"] == bytes(payload[8]).hex()), None)
    if pay is None:
        return "binding", "key 8 is not a payment of the receipt's binding rule"
    if pay["delegation_manager_hex"] != bytes(payload[4]).hex():
        return "manager", "the payment is under another delegation manager than the spend names"
    if v["config"]["chain_id"] != payload[3]:
        return "chain", "the payment is on another chain than the spend names"
    if kind is None or hashlib.sha256(
            payment_nonce_preimage(kind, bytes(payload[10][2]), bytes.fromhex(pay["root_hex"]))
    ).hexdigest() != pay["salt_hex"]:
        return "purpose", "the nonce over the spend's kind, purpose digest and the payment's root is not the payment's salt"
    return None


def check_map_key_order(name: str, m) -> int:
    """A map whose labels differ in encoded length: both orders' bytes, each refused under
    the other order, and bytewise order canon (RFC 8949 4.2.1, P16)."""
    where = f"{name}: map_key_order"
    value = {int(k): bytes.fromhex(x) for k, x in m["map"].items()}
    lengths = {len(cbor_encode(k)) for k in value}
    got = {order: cbor_encode(value, order) for order in ("bytewise", "length-first")}
    bad = 0
    if len(lengths) < 2 or got["bytewise"] == got["length-first"]:
        print(f"{where}: the labels must differ in encoded length and the two orders give different bytes")
        bad += 1
    for order, field in (("bytewise", "bytewise_hex"), ("length-first", "length_first_hex")):
        if m[field] != got[order].hex():
            print(f"{where}: {field} is {m[field]}, recomputed {got[order].hex()}")
            bad += 1
        other = "length-first" if order == "bytewise" else "bytewise"
        try:
            cbor_decode(got[order], other)
            print(f"{where}: {order} bytes decode under {other} order; a strict decoder refuses them")
            bad += 1
        except ValueError:
            pass
    if m.get("canonical") != "bytewise" or "status" in m:
        print(f"{where}: bytewise order is canon (P16), and the vector carries no provisional status")
        bad += 1
    return bad


def check_delegated_spend_statements() -> int:
    name = "erc7710-statements.json"
    v = load(name)
    bad = check_test_keys(name, v)
    conv = v["conventions"]
    for field, want in (
        ("delegation_tag_label", DELEGATION_TAG_LABEL), ("delegation_tag_hex", DELEGATION_TAG.hex()),
        ("delegation_typehash_hex", DELEGATION_TYPEHASH.hex()), ("caveat_typehash_hex", CAVEAT_TYPEHASH.hex()),
        ("root_authority_hex", ROOT_AUTHORITY.hex()), ("any_delegate_hex", ANY_DELEGATE.hex()),
        ("content_types", CONTENT_TYPES),
    ):
        if conv.get(field) != want:
            print(f"{name}: conventions.{field} is {conv.get(field)!r}, expected {want!r}")
            bad += 1
    bad += check_delegations(name, v)
    hops = {d["name"]: hop_from_fields(d) for d in v["delegations"]}
    keys = {k["label"]: bytes.fromhex(k["address_hex"]) for k in v["keys"]}
    for st in v["statements"] + v["refused_spends"]:
        bad += check_statement(name, st, hops, keys)
    # One statement is one entry in a log (plan decision V22): a publication that repeats an
    # entry-digest repeats the entry's node index and idtimestamp.
    entries = {}
    for st in v["statements"]:
        pub = st.get("publication")
        if pub and entries.setdefault(pub["entry_digest_hex"], pub["mmr_index"]) != pub["mmr_index"]:
            print(f"{name}: statement {st['name']!r}: entry-digest {pub['entry_digest_hex']} is already "
                  f"entry {entries[pub['entry_digest_hex']]}, not entry {pub['mmr_index']}")
            bad += 1
    for neg in v["decode_negatives"]:
        try:
            sign1 = parse_cose_sign1(bytes.fromhex(neg["cose_sign1_hex"]))
            parse_statement_payload(neg["type"], cbor_decode(sign1["payload"]))
            if sign1["unprotected"]:
                raise ValueError("a label in the unprotected header")
        except (ValueError, KeyError, IndexError, UnicodeDecodeError, RecursionError):
            continue
        print(f"{name}: decode negative {neg['name']!r}: a conforming decoder refuses it, and it decoded")
        bad += 1
    for acc in v["decode_accepts"]:
        try:
            sign1 = parse_cose_sign1(bytes.fromhex(acc["cose_sign1_hex"]))
            parse_statement_payload(acc["type"], cbor_decode(sign1["payload"]))
        except (ValueError, KeyError, IndexError, UnicodeDecodeError) as e:
            print(f"{name}: decode accept {acc['name']!r}: a conforming decoder accepts it, and refused it: {e}")
            bad += 1
    if not any(a["name"] == "purpose-kind-5" for a in v["decode_accepts"]):
        print(f"{name}: needs a spend of a kind no section 7 kind names, which a decoder accepts")
        bad += 1
    if not {"binding", "manager", "chain", "purpose", "root"} <= {st["refused"] for st in v["refused_spends"]}:
        print(f"{name}: needs a spend refused for each code: key 8 no payment of its receipt (binding), "
              "another delegation manager, another chain, a purpose the payment's salt does not match, and a root "
              "that is not the root of the leaf's authority chain")
        bad += 1
    if {st["type"] for st in v["statements"]} != set(CONTENT_TYPES):
        print(f"{name}: needs a statement of every type")
        bad += 1
    for case in v["audit_cases"]:
        data = bytes.fromhex(case["cose_sign1_hex"])
        got = audit_publications(data, case["anchored"], case.get("auditor"))
        want = {k: x for k, x in case["expect"].items() if k != "route"}
        if got != want:
            print(f"{name}: audit case {case['name']!r}: the auditor finds {got}, expected {want}")
            bad += 1
        if route_check(data) != case["expect"]["route"]:
            print(f"{name}: audit case {case['name']!r}: route {route_check(data)}, expected {case['expect']['route']}")
            bad += 1
    if not any(c["expect"]["route"] == "refused:tag-present" for c in v["audit_cases"]):
        print(f"{name}: needs a revocation or spend statement that the route check refuses")
        bad += 1
    bad += check_map_key_order(name, v["map_key_order"])
    if not {c["expect"]["publications"][0]["verdict"] for c in v["audit_cases"] if c["expect"]["publications"]} >= {
        "well-formed", "flag:outside-key-2", "flag:hash-mismatch"
    }:
        print(f"{name}: audit cases must cover a well-formed publication and both flags")
        bad += 1
    return bad


def check_auditor_tables() -> int:
    """The auditor tables in spec/delegated-spend-statements.md section 8.2 and vectors/README.md say, per
    vector, whether a signer is named; each row that names a vector with publications must agree with the
    fixture on that: "no signer" (or "nobody") exactly when the publication's signer_hex is null."""
    name = "erc7710-statements.json"
    cases = {c["name"]: c for c in load(name)["audit_cases"]}
    bad = 0
    for doc in ("spec/delegated-spend-statements.md", "vectors/README.md"):
        with open(os.path.join(ROOT, doc), encoding="utf-8") as f:
            lines = f.read().splitlines()
        for line in lines:
            row = re.match(r"^\| `([^`]+)` \|(.*)$", line)
            case = cases.get(row.group(1)) if row else None
            if not case or not case["expect"]["publications"]:
                continue
            nameless = {p["signer_hex"] is None for p in case["expect"]["publications"]}
            if len(nameless) != 1:
                continue
            says = re.search(r"no signer|nobody", row.group(2)) is not None
            if says != nameless.pop():
                print(f"{doc}: the row for {row.group(1)!r} {'says' if says else 'does not say'} no signer, "
                      f"and {name} {'names' if says else 'names no'} one")
                bad += 1
    return bad


# The payment nonce (spec/payment-nonce-and-binding.md section 2).
PAYMENT_NONCE_TAG = b"univocity/payment-nonce/v1"
PAYMENT_KINDS = {"grant": 1, "onboarding": 2, "credits": 3}
CANONICAL_INSTANCE_ID = re.compile(r"^eip155:[1-9][0-9]{0,31}:0x[0-9a-f]{40}$")


def purpose_digest(kind: str, purpose: dict) -> bytes:
    if kind == "grant":
        grant = bytes.fromhex(purpose["grant_hex"])
        if sorted(cbor_decode(grant)) != [1, 2, 3, 4, 5, 6]:
            raise ValueError("a grant purpose is the inner grant, keys 1 to 6")
        return hashlib.sha256(grant).digest()
    if kind == "onboarding":
        if not purpose["request_id"]:
            raise ValueError("an onboarding request id is not empty")
        return hashlib.sha256(purpose["request_id"].encode("utf-8")).digest()
    if kind == "credits":
        instance, credits = purpose["univocity_instance_id"], purpose["credits"]
        if not CANONICAL_INSTANCE_ID.match(instance) or not 0 < credits < 1 << 64 or not purpose["idempotency_key"]:
            raise ValueError("credits need a canonical instance id, a count from 1 and a key")
        purchase_id = hashlib.sha256(purpose["idempotency_key"].encode("utf-8")).digest()
        return hashlib.sha256(instance.encode("utf-8") + b"\x00" + u64_be(credits) + purchase_id).digest()
    raise ValueError(f"unknown purpose kind {kind!r}")


def payment_nonce_preimage(kind: str, digest: bytes, payer: bytes) -> bytes:
    if len(digest) != 32 or len(payer) != 20:
        raise ValueError("the purpose digest is 32 bytes and the payer 20")
    return PAYMENT_NONCE_TAG + bytes([PAYMENT_KINDS[kind]]) + digest + payer


def is_canonical_nonce_preimage(b: bytes) -> bool:
    """The only shape any request derives a nonce from: TAG || kind 1-3 || 32 || 20 bytes."""
    t = len(PAYMENT_NONCE_TAG)
    return len(b) == t + 1 + 32 + 20 and b[:t] == PAYMENT_NONCE_TAG and b[t] in PAYMENT_KINDS.values()


def check_payment_nonce() -> int:
    name = "payment-nonce.json"
    v = load(name)
    bad = 0
    conv = v["conventions"]
    if conv.get("tag_utf8") != PAYMENT_NONCE_TAG.decode() or conv.get("kinds") != PAYMENT_KINDS:
        print(f"{name}: conventions name a different tag or kinds")
        bad += 1
    nonces = {}
    for e in v["vectors"]:
        where = f"{name}: {e['name']!r}"
        try:
            digest = purpose_digest(e["kind"], e["purpose"])
            preimage = payment_nonce_preimage(e["kind"], digest, bytes.fromhex(e["payer_hex"]))
        except (ValueError, KeyError) as err:
            print(f"{where}: {err}")
            bad += 1
            continue
        nonce = hashlib.sha256(preimage).digest()
        for field, got in (("purpose_digest_hex", digest), ("preimage_hex", preimage), ("nonce_hex", nonce)):
            if e[field] != got.hex():
                print(f"{where}: {field} is {e[field]}, recomputed {got.hex()}")
                bad += 1
        if "purchase_id_hex" in e and e["purchase_id_hex"] != hashlib.sha256(e["purpose"]["idempotency_key"].encode()).hexdigest():
            print(f"{where}: purchase_id_hex is not SHA-256 of the Idempotency-Key")
            bad += 1
        if not is_canonical_nonce_preimage(preimage):
            print(f"{where}: the preimage is not canonical")
            bad += 1
        nonces[e["name"]] = nonce
    if len(set(nonces.values())) != len(nonces):
        print(f"{name}: two vectors share a nonce")
        bad += 1
    grant = next(e for e in v["vectors"] if e["name"] == "grant")
    golden = next(g for g in load("grant_vectors.json") if g["description"] == grant["purpose"]["from_grant_vector"])
    if encode_grant_payload(golden) != bytes.fromhex(grant["purpose"]["grant_hex"]):
        print(f"{name}: the grant purpose is not the payload form (keys 1 to 6) of its grant vector")
        bad += 1
    if [e["kind"] for e in v["vectors"]].count("grant") < 2 or not {"onboarding", "credits"} <= {e["kind"] for e in v["vectors"]}:
        print(f"{name}: needs every kind, and one purpose under two payers")
        bad += 1
    for e in v["not_canonical"]:
        b = bytes.fromhex(e["preimage_hex"])
        if is_canonical_nonce_preimage(b) or hashlib.sha256(b).hexdigest() != e["salt_hex"]:
            print(f"{name}: not_canonical {e['name']!r}: is canonical, or salt_hex is not its SHA-256")
            bad += 1
    return bad


# erc7710-leaf-salt/v1 (spec/payment-nonce-and-binding.md section 3): the binding
# of a delegated payment, read from a successful receipt's logs.
REDEEMED_DELEGATION_TOPIC = keccak256(
    b"RedeemedDelegation(address,address,(address,address,bytes32,(address,bytes,bytes)[],uint256,bytes))"
)
TRANSFER_TOPIC = keccak256(b"Transfer(address,address,uint256)")
AUTHORIZATION_USED_TOPIC = keccak256(b"AuthorizationUsed(address,bytes32)")
TRANSFER_SELECTOR = keccak256(b"transfer(address,uint256)")[:4]


def abi_bytes(b: bytes) -> bytes:
    return u256(len(b)) + b + b"\x00" * (-len(b) % 32)


def abi_encode_delegation(h) -> bytes:
    """abi.encode(Delegation), the data of a RedeemedDelegation log; caveats carry args."""
    parts = []
    for enforcer, terms, args in h["caveats"]:
        t = abi_bytes(terms)
        parts.append(addr_word(enforcer) + u256(96) + u256(96 + len(t)) + t + abi_bytes(args))
    offsets, at = [], 32 * len(parts)
    for part in parts:
        offsets.append(at)
        at += len(part)
    caveats = u256(len(parts)) + b"".join(u256(o) for o in offsets) + b"".join(parts)
    head = (addr_word(h["delegate"]) + addr_word(h["delegator"]) + h["authority"] + u256(192) + h["salt"]
            + u256(192 + len(caveats)))
    return u256(32) + head + caveats + abi_bytes(h["signature"])


def abi_decode_delegation(data: bytes) -> dict:
    """Decode a RedeemedDelegation log's data; refuse any encoding but the canonical one."""
    def word(off):
        if off < 0 or off + 32 > len(data):
            raise ValueError("ABI read out of bounds")
        return data[off:off + 32]

    def uint(off):
        return int.from_bytes(word(off), "big")

    def address(off):
        w = word(off)
        if w[:12] != b"\x00" * 12:
            raise ValueError("address word with high bytes set")
        return w[12:]

    def dyn_bytes(off):
        n = uint(off)
        if off + 32 + n > len(data):
            raise ValueError("ABI bytes out of bounds")
        return data[off + 32:off + 32 + n]

    t = uint(0)
    caveats_at = t + uint(t + 96)
    caveats = []
    for i in range(uint(caveats_at)):
        c = caveats_at + 32 + uint(caveats_at + 32 + 32 * i)
        caveats.append((address(c), dyn_bytes(c + uint(c + 32)), dyn_bytes(c + uint(c + 64))))
    h = {"delegate": address(t), "delegator": address(t + 32), "authority": word(t + 64), "caveats": caveats,
         "salt": word(t + 128), "signature": dyn_bytes(t + uint(t + 160))}
    if abi_encode_delegation(h) != data:
        raise ValueError("not the canonical ABI encoding of a Delegation")
    return h


def pinned_transfer(terms: bytes, usdc: bytes, payee: bytes):
    """The amount an ExactExecutionEnforcer pin moves to the payee, or None: the terms are
    exactly USDC || value 0 || transfer(payee, amount)."""
    if len(terms) != 20 + 32 + 4 + 64 or terms[:20] != usdc or terms[20:52] != u256(0):
        return None
    if terms[52:56] != TRANSFER_SELECTOR or terms[56:88] != addr_word(payee):
        return None
    return int.from_bytes(terms[88:120], "big")


def leaf_salt_v1(config: dict, logs: list) -> dict:
    """Bind a successful receipt's logs, as erc7710-leaf-salt/v1 defines."""
    usdc, payee = bytes.fromhex(config["usdc_hex"]), bytes.fromhex(config["payee_hex"])
    managers = {bytes.fromhex(m["delegation_manager_hex"]): m for m in config["delegation_managers"]}
    transfers, eip3009, redeemed = [], [], []
    for pos, log in enumerate(logs):
        address, topics = bytes.fromhex(log["address_hex"]), [bytes.fromhex(t) for t in log["topics_hex"]]
        data = bytes.fromhex(log["data_hex"])
        if address == usdc and len(topics) == 3 and topics[0] == TRANSFER_TOPIC and len(data) == 32:
            if topics[1][:12] != b"\x00" * 12 or topics[2][:12] != b"\x00" * 12:
                continue
            sender, to = topics[1][12:], topics[2][12:]
            if to != payee:
                continue
            prev = logs[pos - 1] if pos else None
            if (prev and bytes.fromhex(prev["address_hex"]) == usdc and len(prev["topics_hex"]) == 3
                    and bytes.fromhex(prev["topics_hex"][0]) == AUTHORIZATION_USED_TOPIC
                    and bytes.fromhex(prev["topics_hex"][1]) == addr_word(sender)):
                eip3009.append(pos)
            else:
                transfers.append({"position": pos, "from": sender, "amount": int.from_bytes(data, "big")})
        elif address in managers and len(topics) == 3 and topics[0] == REDEEMED_DELEGATION_TOPIC:
            if topics[1][:12] != b"\x00" * 12:
                continue
            try:
                h = abi_decode_delegation(data)
            except ValueError:
                continue
            redeemed.append({"position": pos, "manager": address, "root": topics[1][12:], "hop": h,
                             "hash": hop_struct_hash(h)})
    # Chains: per manager, a run of events, each delegation's authority the hash of the
    # next, ending at ROOT_AUTHORITY, every event naming the run's root delegator.
    chains, open_runs = [], {}
    for e in redeemed:
        run = open_runs.get(e["manager"])
        if run and run[-1]["hop"]["authority"] == e["hash"]:
            run.append(e)
        else:
            run = open_runs[e["manager"]] = [e]
        if e["hop"]["authority"] == ROOT_AUTHORITY:
            if all(x["root"] == e["hop"]["delegator"] for x in run):
                chains.append(run)
            open_runs[e["manager"]] = None
    bindings, out_chains = [], []
    for run in chains:
        m = managers[run[0]["manager"]]
        exact = bytes.fromhex(m["exact_execution_enforcer_hex"])
        limited = bytes.fromhex(m["limited_calls_enforcer_hex"])
        binding = None
        for e in reversed(run):  # root first
            amounts = [pinned_transfer(t, usdc, payee) for enf, t, _ in e["hop"]["caveats"] if enf == exact]
            amounts = [a for a in amounts if a is not None]
            if amounts:
                binding = {"position": e["position"], "manager": e["manager"], "hash": e["hash"],
                           "salt": e["hop"]["salt"], "root": run[-1]["hop"]["delegator"], "amount": amounts[0],
                           "call_limit": any(enf == limited and t == u256(1) for enf, t, _ in e["hop"]["caveats"])}
                bindings.append(binding)
                break
        out_chains.append({"root_hex": run[-1]["hop"]["delegator"].hex(),
                           "delegations": [e["hash"].hex() for e in run],
                           "binding": binding["hash"].hex() if binding else None})
    paired, pairs, unpaired = set(), [], []
    for b in sorted(bindings, key=lambda b: b["position"]):
        t = next((t for t in transfers if t["position"] not in paired and t["from"] == b["root"]
                  and t["amount"] == b["amount"]), None)
        if t is None:
            unpaired.append(b["hash"].hex())
            continue
        paired.add(t["position"])
        pairs.append((b, t))
    payments = [{"chain": f"eip155:{config['chain_id']}", "delegation_manager_hex": b["manager"].hex(), "delegation_hash_hex": b["hash"].hex(),
                 "salt_hex": b["salt"].hex(), "root_hex": b["root"].hex(), "amount": b["amount"],
                 "transfer_position": t["position"]} for b, t in pairs if b["call_limit"]]
    held = {p["transfer_position"] for p in payments}
    return {
        "eip3009_transfers": eip3009,
        "chains": out_chains,
        "pairs": [{"binding": b["hash"].hex(), "transfer_position": t["position"]} for b, t in pairs],
        "unpaired_bindings": unpaired,
        "payments": payments,
        "unbound_transfers": [t["position"] for t in transfers if t["position"] not in held],
    }


def request_binds(payments: list, kind: str, digest: bytes):
    """The payment a request binds: the one whose salt is the request's nonce over its root."""
    return next((p for p in payments if hashlib.sha256(
        payment_nonce_preimage(kind, digest, bytes.fromhex(p["root_hex"]))).hexdigest() == p["salt_hex"]), None)


def check_leaf_salt() -> int:
    name = "erc7710-leaf-salt-v1.json"
    v = load(name)
    bad = check_test_keys(name, v)
    nonces = {e["name"]: e for e in load("payment-nonce.json")["vectors"]}
    m = v["config"]["delegation_managers"]
    if [(x["framework"], x["delegation_manager_hex"]) for x in m] != [(LEAF_SALT_FRAMEWORK, LEAF_SALT_MANAGER)]:
        print(f"{name}: the v1 rule lists one framework version and its delegation manager")
        bad += 1
    results = {}
    if len({c["transaction_hash_hex"] for c in v["cases"]}) != len(v["cases"]):
        print(f"{name}: each case's transaction_hash_hex must be its own, for a spend's key 9 to select it")
        bad += 1
    for case in v["cases"]:
        where = f"{name}: case {case['name']!r}"
        got = leaf_salt_v1(v["config"], case["receipt"]["logs"])
        results[case["name"]] = got
        for field, want in case["expect"].items():
            if got[field] != want:
                print(f"{where}: {field} is {got[field]}, expected {want}")
                bad += 1
        for r in case["requests"]:
            n = nonces[r["purpose"]]
            p = request_binds(got["payments"], n["kind"], bytes.fromhex(n["purpose_digest_hex"]))
            if (p["delegation_hash_hex"] if p else None) != r["binds"]:
                print(f"{where}: a {r['purpose']!r} request binds {p and p['delegation_hash_hex']}, expected {r['binds']}")
                bad += 1
    rp = v["repay"]
    first, second = (results[rp[k]]["payments"] for k in ("first_case", "second_case"))
    if len(first) != 1 or len(second) != 1 or first[0]["salt_hex"] != second[0]["salt_hex"] or (
            first[0]["delegation_hash_hex"] == second[0]["delegation_hash_hex"]):
        print(f"{name}: repay: the varied leaf must bind the same nonce under another identity")
        return bad + 1
    a, b = (bytes.fromhex(x) for x in rp["same_leaf_other_args"]["event_data_hex"])
    try:
        ha, hb = hop_struct_hash(abi_decode_delegation(a)), hop_struct_hash(abi_decode_delegation(b))
    except ValueError as e:
        print(f"{name}: repay: event data does not decode: {e}")
        return bad + 1
    if a == b or ha != hb or ha.hex() != first[0]["delegation_hash_hex"]:
        print(f"{name}: repay: other args must leave the first leaf's hash, and so its identity, unchanged")
        bad += 1
    if not {"one-payment", "two-payments-one-root", "salted-hop-above-salted-leaf", "stranger-extends-leaf",
            "no-call-limit", "no-call-limit-takes-part", "two-bindings-one-transfer",
            "eip3009-transfer-beside-binding", "two-roots-pair-by-root",
            "call-limit-two", "call-limit-unlisted", "pin-unlisted-enforcer", "pin-to-another-payee",
            "transfer-from-another-contract", "authorization-used-from-another-contract",
            "authorization-used-for-another-account", "pin-other-target", "pin-approve",
            "agent-pays-itself", "pin-trailing-bytes"} <= set(results):
        print(f"{name}: a case the rule requires is missing")
        bad += 1
    return bad


LEAF_SALT_FRAMEWORK = "MetaMask Delegation Framework v1.3.0"
LEAF_SALT_MANAGER = "db9b1e94b5b69df7e401ddbede43491141047db3"


# MMR profile -01 (draft-ietf-scitt-receipts-mmr-profile-01; ADR-0072). The draft's
# algorithms are written here from its text, so the known answers are checked by
# code that shares nothing with their generator or with any Forestrie
# implementation. Refusals carry the stable reason strings the vectors use.

TS_LEAF_DATA_VERSION = 0x01
MAX_PEAK_HEIGHT = 62
VDS_MMR_SHA256 = 3
NESTING_LIMIT = 16
INT64_MIN, INT64_MAX = -(1 << 63), (1 << 63) - 1
LABEL_ALG, LABEL_CRIT, LABEL_KID, LABEL_RECEIPTS, LABEL_VDS, LABEL_VDP = 1, 2, 4, 394, 395, 396
LABEL_TREE_SIZE_2, LABEL_PEAK_RECEIPTS, LABEL_GRANT = -65933, -65931, -65538
LABEL_RETIRED_ENDORSEMENT = -65801  # ADR-0071 D5: retired; refused in the protected header
ES256_ALG, WEBAUTHN_ALG = -7, -65800


class Refused(ValueError):
    """A refusal carrying the stable reason string a vector's `expect.reason` names."""

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


# What a decoder raises on bytes it cannot read: Refused, UnicodeDecodeError and the other value errors,
# truncation read as IndexError, and nesting deeper than the reader's stack. Each verdict's decoder maps
# all of them to its refusal, so a verdict is returned, never an exception.
DECODE_ERRORS = (ValueError, IndexError, RecursionError)


class Tagged(tuple):
    """A decoded tag: (number, content)."""


class D6Map(tuple):
    """A decoded map: its (key, value) pairs in order, since a key may be any item. A type of its own,
    neither a list nor a tagged item, so an empty map never reads as an empty array."""


class Simple(int):
    """A decoded simple value (major type 7, not a float)."""


def index_height(i: int) -> int:
    pos = i + 1
    while pos & (pos + 1):  # until pos is all ones
        pos = pos - (1 << (pos.bit_length() - 1)) + 1
    return pos.bit_length() - 1


def peaks(i: int) -> list:
    peak, out, s = 0, [], i + 1
    while s != 0:
        highest_size = (1 << (s + 1).bit_length() - 1) - 1
        peak += highest_size
        out.append(peak - 1)
        s -= highest_size
    return out


def leaf_count(i: int) -> int:
    s = i + 1
    peaksize, peakmap = (1 << s.bit_length()) - 1, 0
    while peaksize > 0:
        peakmap <<= 1
        if s >= peaksize:
            s -= peaksize
            peakmap |= 1
        peaksize >>= 1
    return peakmap


def mmr_size_for_leaf_count(leaves: int) -> int:
    return 2 * leaves - bin(leaves).count("1")


def hash_pospair64(pos: int, a: bytes, b: bytes) -> bytes:
    return hashlib.sha256(pos.to_bytes(8, "big") + a + b).digest()


def leaf_value(i: int, ts_leaf_data: bytes, entry_digest: bytes) -> bytes:
    """-01 section 4.3: H(0x00 || pos || H(ts-leaf-data) || entry-digest), pos = i + 1."""
    return hashlib.sha256(b"\x00" + (i + 1).to_bytes(8, "big") + hashlib.sha256(ts_leaf_data).digest()
                          + entry_digest).digest()


def inclusion_proof_path(i: int, c: int) -> list:
    """-01 section 5.1, for a producer: paths are computed against complete sizes only (D10.6)."""
    if index_height(c + 1) != 0:
        raise Refused("incomplete_tree_size", f"MMR({c + 1}) is not complete")
    if i > c:
        raise ValueError("the node is outside the tree")
    path, g = [], index_height(i)
    while True:
        offset = 2 << g
        if index_height(i + 1) > g:
            sibling, i = i - offset + 1, i + 1
        else:
            sibling, i = i + offset - 1, i + offset
        if sibling > c:
            return path
        path.append(sibling)
        g += 1


def included_root(i: int, node: bytes, path: list) -> bytes:
    """-01 section 6.2, with the bound of section 6.1 step 2 (D10.4) checked first."""
    if index_height(i) + len(path) > MAX_PEAK_HEIGHT:
        raise Refused("path_too_long", f"index_height {index_height(i)} + path length {len(path)}")
    root, g = node, index_height(i)
    for sibling in path:
        if index_height(i + 1) > g:
            i += 1
            root = hash_pospair64(i + 1, sibling, root)
        else:
            i += 2 << g
            root = hash_pospair64(i + 1, root, sibling)
        g += 1
    return root


def consistent_roots(sizefrom: int, sizeto: int, accumulatorfrom: list, proofs: list):
    """-01 section 8.1.1: (roots, number of right peaks)."""
    if sizeto <= sizefrom:
        raise ValueError("size must increase")
    leavesto = leaf_count(sizeto - 1)
    if mmr_size_for_leaf_count(leavesto) != sizeto:
        raise ValueError("incomplete tree size")
    leavesfrom = leaf_count(sizefrom - 1) if sizefrom > 0 else 0
    n = bin(leavesfrom).count("1")
    if len(accumulatorfrom) != n or len(proofs) != n:
        raise ValueError("peak count mismatch")
    nto = bin(leavesto).count("1")
    if n == 0:
        return [], nto
    split = (leavesfrom ^ leavesto).bit_length() - 1
    roots, offset, i = [], 0, 0
    for h in range(leavesfrom.bit_length() - 1, split, -1):
        if not (leavesfrom >> h) & 1:
            continue
        if proofs[i]:
            raise ValueError("path length mismatch")
        roots.append(accumulatorfrom[i])
        offset += (1 << (h + 1)) - 1
        i += 1
    above, root = len(roots), None
    for h in range(split - 1, -1, -1):
        if not (leavesfrom >> h) & 1:
            continue
        if len(proofs[i]) != split - h:
            raise ValueError("path length mismatch")
        subtree = (1 << (h + 1)) - 1
        proven = included_root(offset + subtree - 1, accumulatorfrom[i], proofs[i])
        if i == above:
            root = proven
        elif proven != root:
            raise ValueError("root mismatch")
        offset += subtree
        i += 1
    if n > above:
        roots.append(root)
    return roots, nto - len(roots)


def mmr_nodes(leaves: list) -> list:
    """Every node of the MMR holding `leaves` in order (-01 section 9.1, add_leaf_hash)."""
    nodes = []
    for f in leaves:
        nodes.append(f)
        g, i = 0, len(nodes)
        while index_height(i) > g:
            nodes.append(hash_pospair64(i + 1, nodes[i - (2 << g)], nodes[i - 1]))
            i, g = len(nodes), g + 1
    return nodes


def forestrie_ts_leaf_data(idtimestamp: bytes) -> bytes:
    """D1: a Forestrie leaf's ts-leaf-data, 0x01 followed by the 8-byte idtimestamp."""
    if len(idtimestamp) != 8:
        raise ValueError("an idtimestamp is 8 bytes")
    return bytes([TS_LEAF_DATA_VERSION]) + idtimestamp


def read_ts_leaf_data(ts_leaf_data: bytes) -> bytes:
    """D1, as every Forestrie verifier reads it: exactly 0x01 and 8 bytes, or refused. Returns the idtimestamp."""
    if len(ts_leaf_data) != 9 or ts_leaf_data[0] != TS_LEAF_DATA_VERSION:
        raise Refused("ts_leaf_data_unsupported", ts_leaf_data.hex() or "empty")
    return ts_leaf_data[1:]


def refuse_interior_ts_leaf_data(index: int, ts_leaf_data) -> None:
    """D10.1: ts-leaf-data is present for every Forestrie leaf and absent for an interior node. Keyed
    on the index's height, not on the kind of receipt: present on an interior node (height above 0),
    whatever its shape (an empty byte string included), is receipt_malformed, before it is read. None
    is absent."""
    if index_height(index) > 0 and ts_leaf_data is not None:
        raise Refused("receipt_malformed", "ts-leaf-data on an interior-node proof (D10.1)")


# --- D6: core deterministic CBOR, as the proof structures and a header's map and labels must be --

def _d6_head(data: bytes, off: int):
    """(major, additional information, argument, offset after the head) for a definite head in shortest form."""
    if off >= len(data):
        raise Refused("truncated")
    major, aux = data[off] >> 5, data[off] & 0x1F
    off += 1
    if aux < 24:
        return major, aux, aux, off
    if aux in (24, 25, 26, 27):
        width = 1 << (aux - 24)
        if off + width > len(data):
            raise Refused("truncated")
        n = int.from_bytes(data[off:off + width], "big")
        if major != 7 and n < (24 if width == 1 else 1 << (4 * width)):
            raise Refused("shortest_form", f"argument {n} in {width} bytes")
        return major, aux, n, off + width
    if aux == 31 and major in (2, 3, 4, 5):
        raise Refused("indefinite_length")
    raise Refused("malformed", f"additional information {aux} on major type {major}")


def _d6_float(width: int, bits: int) -> float:
    """A float in the shortest form that preserves its value, and NaN only as f9 7e00."""
    v = struct.unpack({2: ">e", 4: ">f", 8: ">d"}[width], bits.to_bytes(width, "big"))[0]
    if v != v:
        if (width, bits) != (2, 0x7E00):
            raise Refused("shortest_form", "NaN other than f9 7e00")
        return v
    for fmt, w in ((">e", 2), (">f", 4)):
        if w >= width:
            break
        try:
            back = struct.unpack(fmt, struct.pack(fmt, v))[0]
        except OverflowError:
            continue
        if back == v and math.copysign(1, back) == math.copysign(1, v):
            raise Refused("shortest_form", f"{v} fits in {w} bytes")
    return v


def d6_item(data: bytes, off: int, depth: int):
    """One core deterministic item, `depth` below the item a caller starts from: (value, offset after
    it). It reads the structures Forestrie emits and requires deterministic, the receipt envelope, the
    `vdp` map and the proofs (ADR-0066 D9, ADR-0072 D10), never a protected header's values (ADR-0075
    D1). A map comes back as a D6Map of its (key, value) pairs, an array as a list."""
    if depth > NESTING_LIMIT:
        raise Refused("nesting_too_deep", f"an item at depth {depth}")
    major, aux, n, off = _d6_head(data, off)
    if major == 0:
        return n, off
    if major == 1:
        return -1 - n, off
    if major in (2, 3):
        if off + n > len(data):
            raise Refused("truncated")
        raw, off = bytes(data[off:off + n]), off + n
        if major == 2:
            return raw, off
        try:
            return raw.decode("utf-8"), off
        except UnicodeDecodeError:
            raise Refused("malformed", "text that is not valid UTF-8") from None
    if major == 4:
        items = []
        for _ in range(n):
            item, off = d6_item(data, off, depth + 1)
            items.append(item)
        return items, off
    if major == 5:
        pairs, prev = [], None
        for _ in range(n):
            start = off
            k, off = d6_item(data, off, depth + 1)
            _d6_order(prev, data[start:off])
            prev = data[start:off]
            v, off = d6_item(data, off, depth + 1)
            pairs.append((k, v))
        return D6Map(pairs), off
    if major == 6:
        content, off = d6_item(data, off, depth + 1)
        return Tagged((n, content)), off
    if aux < 24:
        return Simple(n), off
    if aux == 24:
        if n < 32:
            raise Refused("malformed", "a two-byte simple value below 32")
        return Simple(n), off
    return _d6_float(1 << (aux - 24), n), off


def _d6_order(prev, key: bytes):
    if prev is not None:
        if key == prev:
            raise Refused("duplicate_key", key.hex())
        if key < prev:
            raise Refused("key_order", f"{key.hex()} after {prev.hex()}")


# --- ADR-0075: a receipt's protected header, the values of its labels stepped over ---------------

class Text(bytes):
    """A text string read from a receipt's protected header: its bytes, never decoded or checked as
    UTF-8 (ADR-0075 D2, D3). A text label is compared by these bytes, and none equals an integer."""


STEPPED_OVER = object()  # what the header holds for a label whose value the verifier does not read
READ_LABELS = (LABEL_ALG, LABEL_CRIT, LABEL_VDS, LABEL_TREE_SIZE_2)


def _wf_head(data: bytes, off: int):
    """(major, additional information, argument, offset after the head) for any well-formed head
    (RFC 8949 section 3): an argument of any width, as written, and None for an indefinite length or
    a break. Reserved additional information (28 to 30), and 31 on an integer, a negative integer or
    a tag, are malformed."""
    if off >= len(data):
        raise Refused("truncated")
    major, aux = data[off] >> 5, data[off] & 0x1F
    off += 1
    if aux < 24:
        return major, aux, aux, off
    if aux in (24, 25, 26, 27):
        width = 1 << (aux - 24)
        if off + width > len(data):
            raise Refused("truncated")
        return major, aux, int.from_bytes(data[off:off + width], "big"), off + width
    if aux == 31 and major in (2, 3, 4, 5, 7):
        return major, aux, None, off
    raise Refused("malformed", f"additional information {aux} on major type {major}")


def _at_break(data: bytes, off: int) -> bool:
    """Whether a break code comes next. A header that ends first is truncated."""
    if off >= len(data):
        raise Refused("truncated", "the header ends before a break")
    return data[off] == 0xFF


def _string_end(data: bytes, off: int, n: int) -> int:
    if off + n > len(data):
        raise Refused("truncated")
    return off + n


def step_over(data: bytes, off: int, depth: int = 0) -> int:
    """ADR-0075 D1: step over one item `depth` below a label's value (the value is depth 0). It checks
    only that the item is well formed (RFC 8949 section 3 and Appendix F) and nests at most
    NESTING_LIMIT deep, and returns the offset after it. Lengths may be indefinite and heads longer
    than they need. A float's form, a nested map's keys (D5) and the UTF-8 of text are not looked at.
    An indefinite-length array or map counts as its definite form does, and the chunks of an
    indefinite-length string are part of it, adding no depth. A break closes only the innermost item,
    and only when that item is indefinite. A chunk's major type, and whether it is indefinite, are
    checked from its first byte before its head is read, so a chunk of the wrong type is malformed
    even when its head runs past the end of the header."""
    if depth > NESTING_LIMIT:
        raise Refused("nesting_too_deep", f"an item at depth {depth}")
    major, aux, n, off = _wf_head(data, off)
    if major == 7 and n is None:
        raise Refused("malformed", "a break code that closes no indefinite-length item")
    if major in (2, 3):
        if n is not None:
            return _string_end(data, off, n)
        while not _at_break(data, off):
            if data[off] >> 5 != major or data[off] & 0x1F == 31:
                raise Refused("malformed", "a chunk that is not a definite-length string of its string's major type")
            _, _, chunk_n, off = _wf_head(data, off)
            off = _string_end(data, off, chunk_n)
        return off + 1
    if major in (4, 5):
        if n is not None:
            for _ in range(n * (2 if major == 5 else 1)):
                off = step_over(data, off, depth + 1)
            return off
        items = 0
        while not _at_break(data, off):
            off = step_over(data, off, depth + 1)
            items += 1
        if major == 5 and items % 2:
            raise Refused("malformed", "an indefinite-length map with a key and no value at its break")
        return off + 1
    if major == 6:
        return step_over(data, off, depth + 1)
    if major == 7 and aux == 24 and n < 32:
        raise Refused("malformed", "a two-byte simple value below 32")
    return off


def read_value(data: bytes, off: int):
    """ADR-0075 D3: a value the verifier reads, read by value whatever its encoding, once step_over
    has found it well formed: (value, offset after it). An integer comes back as an int, a byte
    string as bytes, a text string as Text, an array as a list, a map as a D6Map, a tag as Tagged, a
    float as a float and any other simple value as a Simple. The type rules of the label decide the
    rest."""
    major, aux, n, off = _wf_head(data, off)
    if major == 0:
        return n, off
    if major == 1:
        return -1 - n, off
    if major in (2, 3):
        if n is None:
            chunks = []
            while data[off] != 0xFF:
                _, _, chunk_n, off = _wf_head(data, off)
                chunks.append(data[off:off + chunk_n])
                off += chunk_n
            raw, off = b"".join(chunks), off + 1
        else:
            raw, off = data[off:off + n], off + n
        return (bytes(raw) if major == 2 else Text(raw)), off
    if major in (4, 5):
        items = []
        while data[off] != 0xFF if n is None else len(items) < n * (2 if major == 5 else 1):
            item, off = read_value(data, off)
            items.append(item)
        if n is None:
            off += 1
        return (items if major == 4 else D6Map(zip(items[::2], items[1::2]))), off
    if major == 6:
        content, off = read_value(data, off)
        return Tagged((n, content)), off
    if aux <= 24:
        return Simple(n), off
    return struct.unpack({25: ">e", 26: ">f", 27: ">d"}[aux], n.to_bytes(1 << (aux - 24), "big"))[0], off


def _label(data: bytes, off: int):
    """ADR-0075 D2: one label, its head in shortest form. An integer within int64, or a text string of
    definite length, held as its bytes (indefinite_length otherwise). Any other major type is
    label_type, decided before its head is read, so whatever that head holds. (label, offset after it)."""
    if off < len(data) and data[off] >> 5 not in (0, 1, 3):
        raise Refused("label_type", f"label of major type {data[off] >> 5}")
    major, _, n, end = _d6_head(data, off)
    if major in (0, 1):
        label = n if major == 0 else -1 - n
        if not INT64_MIN <= label <= INT64_MAX:
            raise Refused("key_beyond_int64", str(label))
        return label, end
    return Text(data[end:_string_end(data, end, n)]), end + n


def d6_protected_header(data: bytes) -> dict:
    """A receipt's protected header, under ADR-0072 D6 as ADR-0075 amends it. Its major type is checked
    from its first byte before its head is read, so a header that is not a map is malformed, whatever
    its head holds. A zero-length header, h'', is the empty map (RFC 9052 section 3), as a0 is, so it
    fails as a0 does, for want of vds. The map head is definite and in shortest form, and the
    map fills the protected byte string. The labels strictly increase in bytewise order, so none
    repeats (D2). Each value is stepped over (D1). The value of a label in READ_LABELS is then read by
    value (D3); any other label holds STEPPED_OVER."""
    if not data:
        return {}
    if data[0] >> 5 != 5:
        raise Refused("malformed", f"the protected header is major type {data[0] >> 5}, not a map")
    _, _, n, off = _d6_head(data, 0)
    labels, prev = {}, None
    for _ in range(n):
        start = off
        label, off = _label(data, off)
        _d6_order(prev, data[start:off])
        prev = data[start:off]
        value_at, off = off, step_over(data, off)
        labels[label] = read_value(data, value_at)[0] if label in READ_LABELS else STEPPED_OVER
    if off != len(data):
        raise Refused("trailing_bytes")
    return labels


def is_int_label(x) -> bool:
    return isinstance(x, int) and not isinstance(x, (bool, Simple))


def check_crit(header: dict, implemented) -> None:
    """D6.4, as ADR-0075 D3 reads it. crit, when present, is a non-empty array, of definite or
    indefinite length, each of whose integer labels is present in the header (crit_invalid
    otherwise). Only then is support checked: every label it lists is implemented (crit_unsupported
    otherwise). A text string names a label no Forestrie verifier implements, so it is unsupported,
    and it is never compared with the header's labels."""
    if LABEL_CRIT not in header:
        return
    crit = header[LABEL_CRIT]
    if not (isinstance(crit, list) and crit
            and all(isinstance(x, Text) or (is_int_label(x) and x in header) for x in crit)):
        raise Refused("crit_invalid")
    if any(isinstance(x, Text) or x not in implemented for x in crit):
        raise Refused("crit_unsupported")


def check_vds(header: dict, trusted) -> None:
    """D7: vds is required. A verifier without a trusted value requires a supported one; one with a
    trusted value requires equality with it. A vds that is absent or not an unsigned integer, a
    negative integer included, is unsupported either way (spec section 1.2, item 5)."""
    vds = header.get(LABEL_VDS)
    if not (is_int_label(vds) and vds >= 0) or (trusted is None and vds != VDS_MMR_SHA256):
        raise Refused("vds_unsupported", repr(vds))
    if trusted is not None and vds != trusted:
        raise Refused("vds_mismatch", f"{vds}, trusted {trusted}")


def consistency_header_verdict(data: bytes, trusted=VDS_MMR_SHA256) -> dict:
    """What a verifier of receipts of consistency, holding the trusted vds 3 (None when it works from
    the empty tree and holds none), makes of a protected header: decode (D6 as ADR-0075 amends it),
    vds (D7), crit (D6.4) with labels 1, 395 and -65933 implemented, then read tree-size-2."""
    try:
        header = d6_protected_header(data)
        check_vds(header, trusted)
        check_crit(header, (LABEL_ALG, LABEL_VDS, LABEL_TREE_SIZE_2))
        if LABEL_TREE_SIZE_2 not in header:
            return {"result": "absent"}
        size = header[LABEL_TREE_SIZE_2]
        if not (isinstance(size, int) and not isinstance(size, Simple) and size >= 0):
            raise Refused("size_not_uint")
        return {"result": "accept", "tree_size_2": size}
    except Refused as e:
        return {"result": "reject", "reason": e.reason}


# --- D2: the strict envelope of a submitted Signed Statement, and its entry-digest -------------

def _envelope_head(data: bytes, off: int):
    try:
        return _d6_head(data, off)
    except Refused as e:
        if e.reason in ("shortest_form", "indefinite_length"):
            raise Refused("envelope_not_shortest_form", str(e)) from None
        raise Refused("envelope_malformed", str(e)) from None


def _envelope_skip(data: bytes, off: int) -> int:
    """Skip one well-formed item with definite, shortest heads; nothing else is required of it. It
    counts the items still to skip instead of recursing, so nesting depth is not bounded by the stack."""
    pending = 1
    while pending:
        pending -= 1
        major, aux, n, off = _envelope_head(data, off)
        if major in (2, 3):
            if off + n > len(data):
                raise Refused("envelope_malformed", "truncated")
            off += n
        elif major in (4, 5):
            pending += n * (2 if major == 5 else 1)
        elif major == 6:
            pending += 1
        elif major == 7 and aux == 24 and n < 32:
            raise Refused("envelope_malformed", "a two-byte simple value below 32")
    return off


def _valid_item(data: bytes, off: int, depth: int):
    """One valid CBOR item of a submitted protected header, `depth` below a label's value (a label and
    its value are depth 0, each item a container or tag holds one deeper, as D6 and KAT-39 count it):
    (the item if it is an integer or a text string, else None; the offset after it). Heads are read as
    written, definite or indefinite. It raises ValueError for an item that is not well formed, text
    that is not valid UTF-8 (each chunk of a chunked text string on its own), or an item deeper than
    NESTING_LIMIT."""
    if depth > NESTING_LIMIT:
        raise ValueError(f"an item at depth {depth}")
    start = off
    major, n, off = _lenient_head(data, off)
    if major in (0, 1):
        if n is None:
            raise ValueError("an indefinite-length integer")
        return (n if major == 0 else -1 - n), off
    if major in (2, 3):
        chunks = []
        if n is not None:
            chunks.append((off, off + n))
            off += n
        else:
            while data[off:off + 1] != b"\xff":
                chunk_major, chunk_n, off = _lenient_head(data, off)
                if chunk_major != major or chunk_n is None:
                    raise ValueError("a bad chunk of an indefinite string")
                chunks.append((off, off + chunk_n))
                off += chunk_n
            off += 1
        if off > len(data):
            raise ValueError("truncated string")
        if major == 2:
            return None, off
        return "".join(bytes(data[a:b]).decode("utf-8") for a, b in chunks), off
    if major in (4, 5):
        read = 0
        while (n is None and data[off:off + 1] != b"\xff") or (n is not None and read < n * (2 if major == 5 else 1)):
            off = _valid_item(data, off, depth + 1)[1]
            read += 1
        if n is None:
            if major == 5 and read % 2:
                raise ValueError("an indefinite-length map with a key and no value")
            off += 1
        return None, off
    if n is None:
        raise ValueError("a break where an item belongs")
    if major == 6:
        return None, _valid_item(data, off, depth + 1)[1]
    if data[start] & 0x1F == 24 and n < 32:
        raise ValueError("a two-byte simple value below 32 is not well-formed")
    return None, off


def _submitted_protected(content: bytes) -> dict:
    """D2: the protected header as submitted is valid CBOR: a map whose labels are integers or text
    strings, every text string valid UTF-8, nothing nested deeper than NESTING_LIMIT (_valid_item),
    and no label twice. A simple value, a float, a byte string or a tag is not a label. Key order and
    head lengths inside it are the signer's; they are hashed as submitted. Returns the labels."""
    try:
        major, n, off = _lenient_head(content, 0)
        if major != 5:
            raise Refused("protected_header_invalid", "not a map")
        labels, seen = {}, set()
        while (n is None and content[off:off + 1] != b"\xff") or (n is not None and len(seen) < n):
            k, value_at = _valid_item(content, off, 0)
            if not isinstance(k, (int, str)):
                raise Refused("protected_header_invalid", f"label {content[off:value_at].hex()} is not an integer "
                                                          "or a text string")
            if k in seen:
                raise Refused("protected_header_invalid", f"label {k!r} twice")
            seen.add(k)
            off = _valid_item(content, value_at, 0)[1]
            if not (k in (LABEL_ALG, LABEL_KID) and content[value_at] >> 5 == 6):  # D4: a tagged alg is left out
                labels[k] = _lenient_item(content, value_at)[0]
        if n is None:
            off += 1
        if off != len(content):
            raise Refused("protected_header_invalid", "bytes after the map")
        return labels
    except DECODE_ERRORS as e:
        if isinstance(e, Refused):
            raise
        raise Refused("protected_header_invalid", str(e)) from None


def statement_envelope(data: bytes) -> dict:
    """Admit a Signed Statement under D2's strict envelope and D4's alg rule: tag 18 or none, an
    array of exactly four elements, definite lengths and shortest heads, no trailing bytes. Then the
    retired endorsement label -65801 in the protected header is endorsement_invalid (ADR-0071 D4).
    The unprotected header is skipped, never read: kcwt, -65801 and a WebAuthn envelope there are
    neither read nor refused (ADR-0077). Returns each element's bytes exactly as submitted, head
    included."""
    major, _, n, off = _envelope_head(data, 0)
    tagged = major == 6
    if tagged:
        if n != 18:
            raise Refused("envelope_malformed", f"tag {n}")
        major, _, n, off = _envelope_head(data, off)
    if major != 4 or n != 4:
        raise Refused("envelope_malformed", "not an array of four elements")
    items = []
    for element in ("protected", "unprotected", "payload", "signature"):
        start = off
        major, aux, n, off = _envelope_head(data, off)
        if element == "unprotected":
            if major != 5:
                raise Refused("envelope_malformed", "the unprotected header is not a map")
            for _ in range(2 * n):
                off = _envelope_skip(data, off)
        elif element == "payload" and (major, aux) == (7, 22):
            pass
        elif major != 2:
            raise Refused("envelope_malformed", f"the {element} is not a byte string")
        elif off + n > len(data):
            raise Refused("envelope_malformed", "truncated")
        else:
            off += n
        items.append(bytes(data[start:off]))
    if off != len(data):
        raise Refused("envelope_malformed", "bytes after the statement")
    protected_item, unprotected_item, payload_item, signature_item = items
    protected = _submitted_protected(protected_item[len(protected_item) - _bstr_len(protected_item):])
    if protected.get(LABEL_ALG) == WEBAUTHN_ALG:
        raise Refused("webauthn_entry_unsupported")
    if LABEL_RETIRED_ENDORSEMENT in protected:
        raise Refused("endorsement_invalid", "the retired -65801 in the protected header")
    return {"tagged": tagged, "protected": protected_item, "unprotected": unprotected_item,
            "payload": payload_item, "signature": signature_item, "protected_labels": protected}


def _bstr_len(item: bytes) -> int:
    """The content length of a definite byte string item."""
    return _d6_head(item, 0)[2]


def data_hash_input(envelope: dict) -> bytes:
    """D2: 0xd2 0x84, then protected, an empty unprotected map and payload and signature as submitted."""
    return b"\xd2\x84" + envelope["protected"] + b"\xa0" + envelope["payload"] + envelope["signature"]


def statement_entry_digest(data: bytes) -> bytes:
    return hashlib.sha256(data_hash_input(statement_envelope(data))).digest()


def grant_entry_digest(grant: dict) -> bytes:
    """D3: a grant's entry-digest is its inner hash."""
    return hashlib.sha256(inner_preimage(grant)).digest()


# --- D1, D7, D9, D10: Forestrie receipts of inclusion ------------------------------------------

def _pairs_dict(pairs) -> dict:
    if not isinstance(pairs, D6Map):
        raise Refused("receipt_malformed", "not a map")
    try:
        return {k: v for k, v in pairs}
    except TypeError:
        raise Refused("receipt_malformed", "a map key that is not a hashable item") from None


def receipt_parts(data: bytes) -> dict:
    """A receipt: a tag-18 COSE_Sign1 whose protected header is read under D6 as ADR-0075 amends it.
    Its other elements are read with the strict decoder, d6_item, as every receipt here is written."""
    try:
        major, _, n, off = _d6_head(data, 0)
        if major != 6 or n != 18:
            raise Refused("receipt_malformed", "not tag 18")
        item, off = d6_item(data, off, 0)
        if off != len(data):
            raise Refused("receipt_malformed", "bytes after the receipt")
    except DECODE_ERRORS as e:
        raise Refused("receipt_malformed", str(e)) from None
    if not (isinstance(item, list) and len(item) == 4 and isinstance(item[0], bytes)
            and isinstance(item[3], bytes) and (isinstance(item[2], bytes) or (isinstance(item[2], Simple) and item[2] == 22))):
        raise Refused("receipt_malformed", "not a COSE_Sign1")
    return {"protected_bytes": item[0], "protected": d6_protected_header(item[0]),
            "unprotected": _pairs_dict(item[1]), "payload": item[2] if isinstance(item[2], bytes) else None,
            "signature": item[3]}


def sig_structure(protected: bytes, payload: bytes) -> bytes:
    return cbor_encode(["Signature1", protected, b"", payload])


def inclusion_proof(parts: dict):
    """D10.1, D10.3: exactly one inclusion proof, bstr .cbor [index, inclusion-path, ? ts-leaf-data],
    every path element 32 bytes, and no empty ts-leaf-data: a transparency service omits it when it is
    empty, so a proof has one encoding (-01 §5), and h'' is malformed at any index, before the D1 read.
    Returns (index, path, ts-leaf-data), the last None when absent."""
    vdp = parts["unprotected"].get(LABEL_VDP)
    proofs = _pairs_dict(vdp).get(-1) if isinstance(vdp, D6Map) else None
    if not isinstance(proofs, list) or len(proofs) != 1:
        raise Refused("receipt_malformed", "a Forestrie receipt carries exactly one inclusion proof at 396 -> -1")
    if not isinstance(proofs[0], bytes):
        raise Refused("receipt_malformed", "the inclusion proof is not a byte string (the -00 map form)")
    try:
        content, off = d6_item(proofs[0], 0, 0)
        if off != len(proofs[0]):
            raise Refused("receipt_malformed", "bytes after the inclusion proof")
    except DECODE_ERRORS as e:
        raise Refused("receipt_malformed", str(e)) from None
    if not (isinstance(content, list) and len(content) in (2, 3) and is_uint(content[0])
            and not isinstance(content[0], Simple) and isinstance(content[1], list)
            and (len(content) == 2 or isinstance(content[2], bytes))):
        raise Refused("receipt_malformed", "not [index, inclusion-path, ? ts-leaf-data]")
    if not all(isinstance(x, bytes) and len(x) == 32 for x in content[1]):
        raise Refused("receipt_malformed", "a path element that is not 32 bytes")
    if content[0] + 1 >= 1 << 64:
        raise Refused("receipt_malformed", "an index whose position does not fit 8 bytes")
    if len(content) == 3 and not content[2]:
        raise Refused("receipt_malformed", "an empty ts-leaf-data, which is omitted, never encoded")
    return content[0], content[1], content[2] if len(content) == 3 else None


def refuse_high_s(sig: bytes) -> None:
    """A verifier refuses the high-s twin of a signature (checkpoint-receipt-format.md: s <= n/2)."""
    if len(sig) == 64 and int.from_bytes(sig[32:], "big") > P256_N // 2:
        raise Refused("signature_malleable", "a high-s ES256 signature")


def verify_inclusion(receipt: bytes, entry_digest: bytes, sealer) -> dict:
    """Verify a Forestrie receipt of inclusion for an entry, as every Forestrie verifier does:
    parse, vds, crit, a detached payload, one proof, ts-leaf-data, the 62 bound, then the leaf, the
    peak and the signature. Returns the index, the idtimestamp and the peak."""
    parts = receipt_parts(receipt)
    check_vds(parts["protected"], None)
    check_crit(parts["protected"], (LABEL_ALG, LABEL_KID, LABEL_VDS))
    if parts["payload"] is not None:
        raise Refused("receipt_malformed", "an attached payload (D10.2)")
    index, path, ts_leaf_data = inclusion_proof(parts)
    refuse_interior_ts_leaf_data(index, ts_leaf_data)
    # An entry is a leaf, so its check reads ts-leaf-data whatever the index: absent at an interior
    # index is ts_leaf_data_unsupported. No separate leaf-index check is needed.
    ts_leaf_data = b"" if ts_leaf_data is None else ts_leaf_data
    idtimestamp = read_ts_leaf_data(ts_leaf_data)
    peak = included_root(index, leaf_value(index, ts_leaf_data, entry_digest), path)
    refuse_high_s(parts["signature"])
    # alg is an integer (ADR-0075 D3): a float equal to -7, such as f9 c700, is not ES256.
    alg = parts["protected"].get(LABEL_ALG)
    if not is_int_label(alg) or alg != ES256_ALG or not es256_verify(
            sealer, sig_structure(parts["protected_bytes"], peak), parts["signature"]):
        raise Refused("signature_invalid")
    return {"index": index, "idtimestamp": idtimestamp, "peak": peak}


def verify_peak_receipt(receipt: bytes, peak: bytes, sealer, leaf_entry_digest: bytes = None) -> int:
    """D9: a peak receipt is a complete receipt of inclusion with an empty path, verified with the
    generic primitive: the node value is the peak. A leaf peak carries the leaf's ts-leaf-data, which
    must rebuild the peak from the leaf's entry-digest when that is given. Returns its index."""
    parts = receipt_parts(receipt)
    check_vds(parts["protected"], None)
    if parts["payload"] is not None:
        raise Refused("receipt_malformed", "an attached payload")
    index, path, ts_leaf_data = inclusion_proof(parts)
    if path:
        raise Refused("receipt_malformed", "a peak receipt has an empty path")
    refuse_interior_ts_leaf_data(index, ts_leaf_data)
    ts_leaf_data = b"" if ts_leaf_data is None else ts_leaf_data
    if index_height(index) == 0:
        read_ts_leaf_data(ts_leaf_data)  # a leaf peak is held to the leaf rule (D1)
    if leaf_entry_digest is not None and ts_leaf_data and leaf_value(index, ts_leaf_data, leaf_entry_digest) != peak:
        raise Refused("signature_invalid", "the ts-leaf-data does not rebuild the peak from the leaf's entry-digest")
    refuse_high_s(parts["signature"])
    if not es256_verify(sealer, sig_structure(parts["protected_bytes"], peak), parts["signature"]):
        raise Refused("signature_invalid")
    return index


def statement_signature_verifies(data: bytes, key) -> bool:
    """The signer's ES256 signature over a statement's protected header and attached payload, as
    submitted. A nil payload is signed over content the statement does not carry, so it is not checked."""
    envelope = statement_envelope(data)
    body = {k: envelope[k][len(envelope[k]) - _bstr_len(envelope[k]):] for k in ("protected", "signature")}
    if envelope["payload"] == b"\xf6":
        return True
    payload = envelope["payload"][len(envelope["payload"]) - _bstr_len(envelope["payload"]):]
    return es256_verify(key, sig_structure(body["protected"], payload), body["signature"])


def entry_digest_of(entry: dict) -> bytes:
    if entry["kind"] == "grant":
        return grant_entry_digest(entry["grant"])
    return statement_entry_digest(bytes.fromhex(entry["statement_hex"]))


def transparent_statement_verdict(row: dict, keys: dict) -> dict:
    """D5: receipts ride at 394 as an array, attributed as ADR-0073 (amending D5) rules. A
    Forestrie-Grant, and any artifact a Forestrie registration service mints, carries exactly one.
    Any other transparent statement may carry several: the verifier verifies each under the trust
    root it holds, and exactly one must verify. Receipts that do not verify are ignored, and a
    receipt's kid decides nothing. The entry-digest comes from the artifact: D2's data-hash, which
    replaces the unprotected header, for a statement; the inner hash of the grant at -65538 for a
    grant (D3), which must equal the payload the grant owner signed."""
    sealer = es256_key(keys["sealer"])
    try:
        data = bytes.fromhex(row["transparent_statement_hex"])
        envelope = statement_envelope(data)
        try:
            unprotected = _lenient_item(envelope["unprotected"], 0)[0]
        except DECODE_ERRORS as e:
            raise Refused("envelope_malformed", f"the unprotected header cannot be read: {e!r}") from None
        receipts = unprotected.get(LABEL_RECEIPTS)
        if not isinstance(receipts, list) or not receipts or not all(isinstance(r, bytes) for r in receipts):
            raise Refused("receipt_count", "no receipts at 394")
        if row["kind"] == "grant" or row.get("minted"):
            if len(receipts) != 1:
                raise Refused("receipt_count", f"{len(receipts)} receipts on a Forestrie-minted artifact")
        if row["kind"] == "grant":
            container = unprotected.get(LABEL_GRANT)
            if not isinstance(container, bytes):
                raise Refused("grant_payload_mismatch", "-65538 is absent or not a byte string")
            try:
                fields = cbor_decode(bytes(container))
            except DECODE_ERRORS as e:
                raise Refused("grant_payload_mismatch", f"-65538 is not deterministic CBOR: {e!r}") from None
            entry_digest = grant_fields_inner_hash(fields)
            # The fields sit in the unsigned header: they must hash to the payload the owner signed.
            payload = envelope["payload"][len(envelope["payload"]) - _bstr_len(envelope["payload"]):]
            if payload != entry_digest:
                raise Refused("grant_payload_mismatch", "the -65538 fields do not hash to the signed payload")
            protected = envelope["protected"][len(envelope["protected"]) - _bstr_len(envelope["protected"]):]
            signature = envelope["signature"][len(envelope["signature"]) - _bstr_len(envelope["signature"]):]
            # No low-s rule here: the leaf binds the fields, not this signature, so its high-s twin changes
            # neither the leaf nor any receipt count. The receipts' low-s rule stays (ADR-0045).
            if not es256_verify(es256_key(keys["grant_owner"]), sig_structure(protected, payload), signature):
                raise Refused("signature_invalid", "the owner's signature does not verify over the payload")
            chosen = 0
        elif row.get("minted"):
            entry_digest = hashlib.sha256(data_hash_input(envelope)).digest()
            chosen = 0
        else:
            entry_digest = hashlib.sha256(data_hash_input(envelope)).digest()
            verified = [i for i, r in enumerate(receipts) if _verifies(bytes(r), entry_digest, sealer)]
            if len(verified) != 1:
                raise Refused("receipt_count", f"{len(verified)} of {len(receipts)} receipts verify under the trust root")
            chosen = verified[0]
        verify_inclusion(bytes(receipts[chosen]), entry_digest, sealer)
        return {"result": "accept", "receipt_index": chosen, "entry_digest_hex": entry_digest.hex()}
    except Refused as e:
        return {"result": "reject", "reason": e.reason}


def _verifies(receipt: bytes, entry_digest: bytes, sealer) -> bool:
    try:
        verify_inclusion(receipt, entry_digest, sealer)
        return True
    except Refused:
        return False


def es256_key(k: dict):
    return int(k["public_x_hex"], 16), int(k["public_y_hex"], 16)


def _verdict(fn):
    try:
        out = fn()
        return dict({"result": "accept"}, **(out or {}))
    except Refused as e:
        return {"result": "reject", "reason": e.reason}


# --- the checks ---------------------------------------------------------------------------------

def check_known_answers() -> int:
    """The draft's own known answers (tools/known-answers.json at the -01 tag), recomputed from the
    draft's algorithms: MMR(39) with leaf n = leaf_value(i, b"", SHA-256(be8(n))), inclusion
    proofs, consistency proofs, and the confusable sizes the fold accepts."""
    name = "mmr-profile-01-known-answers.json"
    ka, bad = load(name), 0
    leaf_indexes = [i for i in range(39) if index_height(i) == 0]
    nodes = mmr_nodes([leaf_value(i, b"", hashlib.sha256(u64_be(n)).digest()) for n, i in enumerate(leaf_indexes)])
    hexes = [x.hex() for x in nodes]

    def problem(what):
        nonlocal bad
        print(f"{name}: {what}")
        bad += 1

    if ka["mmr39"]["nodes"] != hexes or ka["mmr39"]["heights"] != [index_height(i) for i in range(39)]:
        problem("mmr39 nodes or heights differ from the tree the draft's algorithms build")
    if ka["mmr39"]["leaves"] != len(leaf_indexes):
        problem("mmr39 leaf count")
    for row in ka["inclusion"]:
        path = inclusion_proof_path(row["index"], row["size"] - 1)
        root = included_root(row["index"], nodes[row["index"]], [nodes[k] for k in path])
        if (row["path_indices"] != path or row["path"] != [hexes[k] for k in path] or row["node"] != hexes[row["index"]]
                or row["root"] != root.hex() or root not in [nodes[p] for p in peaks(row["size"] - 1)]):
            problem(f"inclusion of {row['index']} at size {row['size']}")
    for row in ka["consistency"] + ka["confusable_sizes"]:
        s1 = row["sizefrom"]
        s2 = row.get("sizeto", row.get("honest_sizeto"))
        origin = peaks(s1 - 1) if s1 else []
        acc = [nodes[p] for p in origin]
        proofs = [[nodes[k] for k in inclusion_proof_path(p, s2 - 1)] for p in origin]
        declared = row.get("declared_sizeto", s2)
        try:
            roots, nright = consistent_roots(s1, declared, acc, proofs)
        except ValueError as e:
            problem(f"consistency {s1} -> {declared}: the fold refuses it: {e}")
            continue
        if [r.hex() for r in roots] != row["roots"] or nright != row["right_peaks_required"]:
            problem(f"consistency {s1} -> {declared}: roots or right-peak count")
        if "accumulatorto" in row:
            target = [hexes[p] for p in peaks(s2 - 1)]
            if (row["accumulatorfrom"] != [a.hex() for a in acc] or row["proofs"] != [[x.hex() for x in p] for p in proofs]
                    or row["accumulatorto"] != target or [r.hex() for r in roots] != target[:len(roots)]):
                problem(f"consistency {s1} -> {s2}: accumulators or proofs")
        elif row.get("fold_accepts") is not True:
            problem(f"confusable {s1} -> {declared}: the fold accepts it")
    return bad


def check_kat39() -> int:
    """KAT-39 is the working group's tree (its nodes are the known answers' MMR(39)), every
    protected-header row carries the verdict D6 (as ADR-0075 amends it) and D7 give it, and every
    signed receipt's protected header is accepted, except a receipt negative whose expected reason
    is the header's own."""
    name = "checkpoint-receipt-kat39.json"
    kat, ka, bad = load(name), load("mmr-profile-01-known-answers.json"), 0
    tree = kat["tree"]
    if tree["nodes_hex"] != ka["mmr39"]["nodes"]:
        print(f"{name}: tree.nodes_hex is not the known answers' MMR(39)")
        bad += 1
    for size, a in tree["accumulators"].items():
        if a["peak_indices"] != peaks(int(size) - 1) or a["peaks_hex"] != [tree["nodes_hex"][p] for p in a["peak_indices"]]:
            print(f"{name}: tree.accumulators[{size}]")
            bad += 1
    for row in kat["protected_headers"]:
        got = consistency_header_verdict(bytes.fromhex(row["hex"]))
        if got != row["expect"]:
            print(f"{name}: protected_headers {row['name']!r}: expect {row['expect']}, D6 and D7 give {got}")
            bad += 1
    for section in ("receipts", "receipt_negatives", "receipt_chains"):
        for row in kat[section]:
            # From the empty tree a verifier holds no trusted vds: the header's must be supported (D7).
            origin = row.get("tree_size_1", row.get("trusted_tree_size_1"))
            got = consistency_header_verdict(bytes.fromhex(row["protected_header_hex"]),
                                             None if origin == 0 else VDS_MMR_SHA256)
            if got["result"] == "reject" and not (section == "receipt_negatives" and got == row["expect"]):
                print(f"{name}: {section} {row['name']!r}: its protected header gives {got}")
                bad += 1
            # A negative whose expected reason is the header's own must still be refused for it.
            reason = row["expect"].get("reason", "") if section == "receipt_negatives" else ""
            if (reason.startswith(("vds_", "crit_")) or reason in ("label_type", "nesting_too_deep", "size_not_uint")) \
                    and got != row["expect"]:
                print(f"{name}: {section} {row['name']!r}: expect {row['expect']}, its protected header gives {got}")
                bad += 1
    return bad


def check_leaf_vectors() -> int:
    bad = 0
    for v in load("leaf_vectors.json"):
        inner = hashlib.sha256(inner_preimage(v)).digest()
        ts_leaf_data = forestrie_ts_leaf_data(pad_left(bytes.fromhex(v["idtimestamp_hex"]), 8))
        leaf = leaf_value(v["mmr_index"], ts_leaf_data, inner)
        for field, got in (("expected_inner_hex", inner.hex()), ("ts_leaf_data_hex", ts_leaf_data.hex()),
                           ("expected_leaf_hex", leaf.hex())):
            if v[field] != got:
                print(f"leaf_vectors.json: {v['description']!r}: {field} is {v[field]}, recomputed {got}")
                bad += 1
    return bad


def check_mmr_profile_01() -> int:
    """mmr-profile-01.json: every section recomputed from its bytes and fields."""
    name = "mmr-profile-01.json"
    v, bad = load(name), 0

    def problem(section, row, what):
        nonlocal bad
        print(f"{name}: {section} {row.get('name', '')!r}: {what}")
        bad += 1

    keys = v["keys"]
    for k in keys.values():
        d = int(k["private_hex"], 16)
        if p256_mul(d, P256_G) != es256_key(k):
            problem("keys", k, "the public key is not the private scalar's")
    sealer = es256_key(keys["sealer"])

    for row in v["leaf_values"]:
        got = leaf_value(row["mmr_index"], bytes.fromhex(row["ts_leaf_data_hex"]), bytes.fromhex(row["entry_digest_hex"]))
        if got.hex() != row["leaf_hex"]:
            problem("leaf_values", row, f"leaf is {row['leaf_hex']}, recomputed {got.hex()}")
        if "entry_bytes_utf8" in row and hashlib.sha256(row["entry_bytes_utf8"].encode()).hexdigest() != row["entry_digest_hex"]:
            problem("leaf_values", row, "entry_digest_hex is not SHA-256 of entry_bytes_utf8")

    for row in v["ts_leaf_data"]:
        got = _verdict(lambda: {"idtimestamp_hex": read_ts_leaf_data(bytes.fromhex(row["ts_leaf_data_hex"])).hex()})
        if got != row["expect"]:
            problem("ts_leaf_data", row, f"expect {row['expect']}, got {got}")

    signer = es256_key(keys["statement_signer"])
    for row in v["statements"]:
        got = _verdict(lambda: {"entry_digest_hex": statement_entry_digest(bytes.fromhex(row["statement_hex"])).hex()})
        if got != row["expect"]:
            problem("statements", row, f"expect {row['expect']}, got {got}")
        if got["result"] == "accept" and not statement_signature_verifies(bytes.fromhex(row["statement_hex"]), signer):
            problem("statements", row, "the statement signer's signature does not verify")

    log = v["log"]
    leaves = []
    for e in log["entries"]:
        ts_leaf_data = forestrie_ts_leaf_data(bytes.fromhex(e["idtimestamp_hex"]))
        digest = entry_digest_of(e)
        leaf = leaf_value(e["mmr_index"], ts_leaf_data, digest)
        if (e["ts_leaf_data_hex"], e["entry_digest_hex"], e["leaf_hex"]) != (ts_leaf_data.hex(), digest.hex(), leaf.hex()):
            problem("log.entries", e, "ts-leaf-data, entry-digest or leaf does not recompute")
        if e["kind"] != "grant" and not statement_signature_verifies(bytes.fromhex(e["statement_hex"]), signer):
            problem("log.entries", e, "the statement signer's signature does not verify")
        if e["mmr_index"] != len(mmr_nodes(leaves)):
            problem("log.entries", e, "mmr_index is not where the leaf lands")
        leaves.append(leaf)
    nodes = mmr_nodes(leaves)
    accumulator = [nodes[p] for p in peaks(len(nodes) - 1)]
    if (log["nodes_hex"] != [x.hex() for x in nodes] or log["size"] != len(nodes)
            or log["accumulator"] != {"peak_indices": peaks(len(nodes) - 1), "peaks_hex": [x.hex() for x in accumulator]}):
        problem("log", {}, "nodes, size or accumulator do not recompute from the entries")

    cp = v["checkpoint"]
    try:
        parts = receipt_parts(bytes.fromhex(cp["receipt_hex"]))
        if consistency_header_verdict(parts["protected_bytes"]) != {"result": "accept", "tree_size_2": log["size"]}:
            raise Refused("checkpoint", "protected header")
        proofs = _pairs_dict(parts["unprotected"][LABEL_VDP])[-2]
        size1, size2, paths, right = cbor_decode(bytes(proofs[0]))
        roots, nright = consistent_roots(size1, size2, [], paths)
        if len(proofs) != 1 or size1 != 0 or size2 != log["size"] or nright != len(right) or roots + right != accumulator:
            raise Refused("checkpoint", "the consistency proof does not reach the accumulator from the empty tree")
        if not es256_verify(sealer, sig_structure(parts["protected_bytes"], b"".join(accumulator)), parts["signature"]):
            raise Refused("checkpoint", "signature")
        carried = parts["unprotected"][LABEL_PEAK_RECEIPTS]
        if [bytes(r).hex() for r in carried] != [p["receipt_hex"] for p in v["peak_receipts"]]:
            raise Refused("checkpoint", "-65931 does not carry the peak receipts, in accumulator order")
    except (Refused, ValueError, KeyError, TypeError) as e:
        problem("checkpoint", cp, str(e))
    for row, peak_index, peak in zip(v["peak_receipts"], peaks(len(nodes) - 1), accumulator):
        leaf = next((e for e in log["entries"] if e["mmr_index"] == peak_index), None)
        got = _verdict(lambda: {"index": verify_peak_receipt(bytes.fromhex(row["receipt_hex"]), peak, sealer,
                                                             leaf and entry_digest_of(leaf))})
        if got != {"result": "accept", "index": peak_index} or row["peak_index"] != peak_index or row["peak_hex"] != peak.hex():
            problem("peak_receipts", row, f"does not verify as the receipt of peak {peak_index}: {got}")
    if len(v["peak_receipts"]) != len(accumulator):
        problem("peak_receipts", {}, "one per accumulator peak")
    row = _named(v["inclusion_receipts"], "accept/statement-at-10-peak-receipt")
    if row["receipt_hex"] != next(p["receipt_hex"] for p in v["peak_receipts"] if p["peak_index"] == 10):
        problem("inclusion_receipts", row, "is not the peak receipt of peak 10")

    for row in v["inclusion_receipts"]:
        got = _verdict(lambda: {"peak_hex": verify_inclusion(bytes.fromhex(row["receipt_hex"]), entry_digest_of(row["entry"]), sealer)["peak"].hex()})
        if got != row["expect"]:
            problem("inclusion_receipts", row, f"expect {row['expect']}, got {got}")
        if "peak_index" in row:
            # A peak receipt is a complete receipt of inclusion (D9): as the receipt of its peak, it gets the
            # same verdict. A leaf peak's entry rebuilds the peak from its ts-leaf-data.
            p = row["peak_index"]
            leaf_digest = entry_digest_of(row["entry"]) if index_height(p) == 0 else None
            got = _verdict(lambda: {"peak_hex": nodes[verify_peak_receipt(bytes.fromhex(row["receipt_hex"]), nodes[p],
                                                                          sealer, leaf_digest)].hex()})
            if got != row["expect"]:
                problem("inclusion_receipts", row, f"as the receipt of peak {p}: expect {row['expect']}, got {got}")

    for row in v["inclusion_paths"]:
        got = _verdict(lambda: {"path_indices": inclusion_proof_path(row["index"], row["tree_size"] - 1)})
        if got != row["expect"]:
            problem("inclusion_paths", row, f"expect {row['expect']}, got {got}")

    for row in v["path_bounds"]:
        got = _verdict(lambda: {"root_hex": included_root(row["index"], bytes.fromhex(row["node_hex"]),
                                                          [bytes.fromhex(x) for x in row["path_hex"]]).hex()})
        if got != row["expect"] or index_height(row["index"]) + len(row["path_hex"]) != row["height_plus_path"]:
            problem("path_bounds", row, f"expect {row['expect']}, got {got}")

    for row in v["transparent_statements"]:
        got = transparent_statement_verdict(row, keys)
        if got != row["expect"]:
            problem("transparent_statements", row, f"expect {row['expect']}, got {got}")
        if row["kind"] == "statement" and not statement_signature_verifies(bytes.fromhex(row["transparent_statement_hex"]), signer):
            problem("transparent_statements", row, "the statement signer's signature does not verify")
    return bad


def _flip(hex_string: str, at: int = -2) -> str:
    """Change one byte of a hex string."""
    i = len(hex_string) + at if at < 0 else at
    return hex_string[:i] + f"{int(hex_string[i:i + 2], 16) ^ 1:02x}" + hex_string[i + 2:]


def _named(items, name):
    return next(x for x in items if x["name"] == name)


def _set(item, **fields):
    item.update(fields)


ACCEPT_SIZE_8 = {"result": "accept", "tree_size_2": 8}


def _header_verdict(name: str, expect: dict):
    """Give a KAT-39 protected_headers row the verdict a verifier without one of ADR-0075's checks gives."""
    return lambda v: _set(_named(v["protected_headers"], name), expect=expect)


def _interior_peak_with_ts_leaf_data(v):
    """Give the receipt of interior peak 6 a ts-leaf-data (a leaf's idtimestamp record) in its proof,
    in the peak receipts and in the checkpoint that carries them. The signature is over the peak, so
    nothing else changes."""
    row = _named(v["peak_receipts"], "peak/6")
    old = row["receipt_hex"]
    new = old.replace("43820680", "4d83068049" + "01" + "00" * 8)
    assert new != old and len(old) // 2 < 256 and len(new) // 2 < 256
    row["receipt_hex"] = new
    cp = v["checkpoint"]
    cp["receipt_hex"] = cp["receipt_hex"].replace(f"58{len(old) // 2:02x}{old}", f"58{len(new) // 2:02x}{new}")


def _leaf_peak_with_another_idtimestamp(v):
    """Give the receipt of leaf peak 10 the idtimestamp of leaf 8, in the peak receipts, the checkpoint
    that carries them and the inclusion row that reuses it. The signature is over the peak, so nothing
    else changes."""
    row = _named(v["peak_receipts"], "peak/10")
    old = row["receipt_hex"]
    new = old.replace("01019ad40000000006", "01019ad40000000005")
    assert new != old
    row["receipt_hex"] = new
    cp = v["checkpoint"]
    cp["receipt_hex"] = cp["receipt_hex"].replace(old, new)
    _named(v["inclusion_receipts"], "accept/statement-at-10-peak-receipt")["receipt_hex"] = new


def _resigned_statement(v):
    """Flip a byte of a statement's signature, and give the row the entry-digest of the changed bytes, so
    only the signature is wrong."""
    row = _named(v["statements"], "accept/untagged")
    row["statement_hex"] = _flip(row["statement_hex"])
    row["expect"]["entry_digest_hex"] = statement_entry_digest(bytes.fromhex(row["statement_hex"])).hex()


def _scanned_as_registered(v, name, signer_hex=None):
    """Give an audit case the publication found by scanning its statement as registered, without the
    data-hash form."""
    case = _named(v["audit_cases"], name)
    raw = bytes.fromhex(case["cose_sign1_hex"])
    off = raw.find(DELEGATION_TAG)
    case["expect"] = {"publications": [{"offset": off, "hash_hex": raw[off + 32:off + 64].hex(),
                                        "verdict": "flag:outside-key-2", "signer_hex": signer_hex}],
                      "route": case["expect"]["route"]}


# Each mutation breaks one rule of a fixture; --self-test requires
# the checker to report at least one problem for every one of them.
SELF_TEST_MUTATIONS = [
    ("mmr-profile-01.json", "a peak receipt of an interior node carrying ts-leaf-data", _interior_peak_with_ts_leaf_data),
    ("mmr-profile-01.json", "a leaf peak receipt carrying another idtimestamp", _leaf_peak_with_another_idtimestamp),
    ("mmr-profile-01.json", "a minted artifact with two receipts admitted",
     lambda v: _set(_named(v["transparent_statements"], "reject/statement-minted-two-receipts"), minted=False)),
    ("mmr-profile-01.json", "a statement signature that does not verify, its digest recomputed", _resigned_statement),
    ("mmr-profile-01.json", "a leaf's entry-digest",
     lambda v: _set(v["log"]["entries"][1], entry_digest_hex=_flip(v["log"]["entries"][1]["entry_digest_hex"]))),
    ("mmr-profile-01.json", "an alg of -7.0 as a half float accepted as ES256",
     lambda v: _set(_named(v["inclusion_receipts"], "reject/alg-half-float"),
                    expect=_named(v["inclusion_receipts"], "accept/statement-at-3")["expect"])),
    ("mmr-profile-01.json", "an alg of -7 with a 1-byte argument refused, as if alg were matched by its bytes",
     lambda v: _set(_named(v["inclusion_receipts"], "accept/alg-1-byte-arg"),
                    expect={"result": "reject", "reason": "signature_invalid"})),
    ("mmr-profile-01.json", "a receipt refusal's reason",
     lambda v: _set(_named(v["inclusion_receipts"], "reject/attached-payload"), expect={"result": "reject", "reason": "signature_invalid"})),
    ("checkpoint-receipt-kat39.json", "a vds negative whose header lost its defect",
     lambda v: _set(_named(v["receipt_negatives"], "reject/vds-2"),
                    protected_header_hex=v["receipts"][0]["protected_header_hex"])),
    ("checkpoint-receipt-kat39.json", "a break code with nothing open accepted",
     _header_verdict("reject/break-under-unread-label", ACCEPT_SIZE_8)),
    ("checkpoint-receipt-kat39.json", "a break inside a definite-length array accepted",
     _header_verdict("reject/break-in-definite-array", ACCEPT_SIZE_8)),
    ("checkpoint-receipt-kat39.json", "a break that is a tag's content closing the indefinite-length array around the tag",
     _header_verdict("reject/break-in-tag-in-indefinite-array", ACCEPT_SIZE_8)),
    ("checkpoint-receipt-kat39.json", "an indefinite-length map with a key and no value at its break accepted",
     _header_verdict("reject/indefinite-map-odd-at-break", ACCEPT_SIZE_8)),
    ("checkpoint-receipt-kat39.json", "a text chunk in an indefinite-length byte string accepted",
     _header_verdict("reject/indefinite-bstr-text-chunk", ACCEPT_SIZE_8)),
    ("checkpoint-receipt-kat39.json", "an indefinite-length chunk accepted",
     _header_verdict("reject/indefinite-bstr-indefinite-chunk", ACCEPT_SIZE_8)),
    ("checkpoint-receipt-kat39.json", "a chunk's head read before its type, so a wrong-type chunk cut off is truncated",
     _header_verdict("reject/indefinite-bstr-truncated-uint-chunk", {"result": "reject", "reason": "truncated"})),
    ("checkpoint-receipt-kat39.json", "additional information 31 on an integer accepted",
     _header_verdict("reject/uint-additional-info-31", ACCEPT_SIZE_8)),
    ("checkpoint-receipt-kat39.json", "additional information 31 on a tag accepted",
     _header_verdict("reject/tag-additional-info-31", ACCEPT_SIZE_8)),
    ("checkpoint-receipt-kat39.json", "additional information 31 on a negative integer accepted",
     _header_verdict("reject/nint-additional-info-31", ACCEPT_SIZE_8)),
    ("checkpoint-receipt-kat39.json", "reserved additional information under an unread label accepted",
     _header_verdict("reject/uint-additional-info-28", ACCEPT_SIZE_8)),
    *[("checkpoint-receipt-kat39.json", f"reserved additional information on a {kind} head accepted",
       _header_verdict(f"reject/{kind}-additional-info-28", ACCEPT_SIZE_8))
      for kind in ("nint", "bstr", "tstr", "array", "map", "tag")],
    ("checkpoint-receipt-kat39.json", "a byte-string chunk in an indefinite-length text string accepted",
     _header_verdict("reject/indefinite-tstr-bstr-chunk", ACCEPT_SIZE_8)),
    ("checkpoint-receipt-kat39.json", "a header that ends before a break accepted",
     _header_verdict("reject/truncated-before-break", ACCEPT_SIZE_8)),
    ("checkpoint-receipt-kat39.json", "seventeen indefinite-length arrays accepted",
     _header_verdict("reject/depth-17-indefinite-arrays", ACCEPT_SIZE_8)),
    ("checkpoint-receipt-kat39.json", "seventeen indefinite-length maps accepted, their items counted at the map's depth",
     _header_verdict("reject/depth-17-indefinite-maps", ACCEPT_SIZE_8)),
    ("checkpoint-receipt-kat39.json", "sixteen indefinite-length maps refused, their items counted two deeper than the map",
     _header_verdict("skip/depth-16-indefinite-maps", {"result": "reject", "reason": "nesting_too_deep"})),
    ("checkpoint-receipt-kat39.json", "an empty indefinite-length array at depth 16 refused, as if it held an item at depth 17",
     _header_verdict("skip/depth-16-empty-indefinite-array", {"result": "reject", "reason": "nesting_too_deep"})),
    ("checkpoint-receipt-kat39.json", "an empty indefinite-length map at depth 16 refused, as if it held an item at depth 17",
     _header_verdict("skip/depth-16-empty-indefinite-map", {"result": "reject", "reason": "nesting_too_deep"})),
    ("checkpoint-receipt-kat39.json", "crit read under its type rules before its value is stepped over, so its depth is never checked",
     _header_verdict("reject/crit-depth-17-arrays", {"result": "reject", "reason": "crit_invalid"})),
    ("checkpoint-receipt-kat39.json", "an indefinite-length text label accepted",
     _header_verdict("reject/indefinite-text-label", ACCEPT_SIZE_8)),
    ("checkpoint-receipt-kat39.json", "a text label whose length is not in shortest form accepted, so one text label can repeat",
     _header_verdict("reject/text-label-length-not-shortest", ACCEPT_SIZE_8)),
    ("checkpoint-receipt-kat39.json", "a negative label read by value, so tree-size-2's label can repeat",
     _header_verdict("reject/negative-label-not-shortest", ACCEPT_SIZE_8)),
    ("checkpoint-receipt-kat39.json", "an indefinite-length array label refused for its head, not its type",
     _header_verdict("reject/indefinite-array-label", {"result": "reject", "reason": "indefinite_length"})),
    ("checkpoint-receipt-kat39.json", "a break where a label goes refused for its head, not its type",
     _header_verdict("reject/break-as-label", {"result": "reject", "reason": "malformed"})),
    ("checkpoint-receipt-kat39.json", "a header that is an indefinite-length array refused for its head, not its type",
     _header_verdict("reject/header-indefinite-array", {"result": "reject", "reason": "indefinite_length"})),
    ("checkpoint-receipt-kat39.json", "a header that is an array with a non-shortest head refused for its head, not its type",
     _header_verdict("reject/header-array-head-not-shortest", {"result": "reject", "reason": "shortest_form"})),
    ("checkpoint-receipt-kat39.json", "a text string in crit compared with the header's labels",
     _header_verdict("reject/crit-lists-text-label", {"result": "reject", "reason": "crit_invalid"})),
    ("checkpoint-receipt-kat39.json", "a byte string in crit taken for a text string, so unsupported",
     _header_verdict("reject/crit-lists-byte-string", {"result": "reject", "reason": "crit_unsupported"})),
    ("checkpoint-receipt-kat39.json", "crit's support checked before the presence of its labels",
     _header_verdict("reject/crit-lists-absent-unimplemented-label", {"result": "reject", "reason": "crit_unsupported"})),
    ("checkpoint-receipt-kat39.json", "crit refused as unsupported at its first text string, before an absent label",
     _header_verdict("reject/crit-lists-text-and-absent-label", {"result": "reject", "reason": "crit_unsupported"})),
    ("checkpoint-receipt-kat39.json", "crit checked label by label, so an unimplemented label refused before a later absent one",
     _header_verdict("reject/crit-lists-unimplemented-then-absent-label", {"result": "reject", "reason": "crit_unsupported"})),
    ("checkpoint-receipt-kat39.json", "a non-shortest integer in crit matched with the header's labels by its bytes",
     _header_verdict("crit/non-shortest-label", {"result": "reject", "reason": "crit_invalid"})),
    ("checkpoint-receipt-kat39.json", "an empty indefinite-length crit accepted, its emptiness judged from its head",
     _header_verdict("reject/crit-empty-indefinite", ACCEPT_SIZE_8)),
    ("checkpoint-receipt-kat39.json", "a crit whose array head is not in shortest form refused",
     _header_verdict("crit/non-shortest-array-head", {"result": "reject", "reason": "shortest_form"})),
    ("checkpoint-receipt-kat39.json", "a zero-length protected header refused as truncated, not read as the empty map",
     _header_verdict("reject/header-empty-bstr", {"result": "reject", "reason": "truncated"})),
    ("checkpoint-receipt-kat39.json", "a negative vds compared with the trusted value, as if it were an unsigned integer",
     _header_verdict("reject/vds-negative", {"result": "reject", "reason": "vds_mismatch"})),
    ("checkpoint-receipt-kat39.json", "a non-shortest alg refused",
     _header_verdict("read/alg-1-byte-arg", {"result": "reject", "reason": "shortest_form"})),
    ("erc7710-statements.json", "a delegation signature byte",
     lambda v: _set(_named(v["delegations"], "D_AB"), signature_hex=_flip(_named(v["delegations"], "D_AB")["signature_hex"], 10))),
    ("erc7710-statements.json", "a caveat's terms",
     lambda v: _set(_named(v["delegations"], "D_HA")["caveats"][1],
                    terms_hex=_flip(_named(v["delegations"], "D_HA")["caveats"][1]["terms_hex"]))),
    ("erc7710-statements.json", "the signed digest recorded as the struct hash",
     lambda v: _set(_named(v["delegations"], "D_AB"), struct_hash_hex=_named(v["delegations"], "D_AB")["typed_data_digest_hex"])),
    ("erc7710-statements.json", "a statement byte",
     lambda v: _set(_named(v["statements"], "delegation/D_AB"),
                    cose_sign1_hex=_flip(_named(v["statements"], "delegation/D_AB")["cose_sign1_hex"], 200))),
    ("erc7710-statements.json", "a statement's signer",
     lambda v: _set(_named(v["statements"], "revocation/D_AB"), signer=_named(v["statements"], "spend/credits")["signer"])),
    ("erc7710-statements.json", "a publication's idtimestamp",
     lambda v: _set(_named(v["statements"], "delegation/D_HA")["publication"], idtimestamp_hex="019a8f6e2c000002")),
    ("erc7710-statements.json", "an audit verdict",
     lambda v: _set(_named(v["audit_cases"], "flag/hash-mismatch")["expect"]["publications"][0], verdict="well-formed")),
    ("erc7710-statements.json", "a tag only in the unprotected header published",
     lambda v: _scanned_as_registered(v, "refuse/spend-with-tag")),
    ("erc7710-statements.json", "an outer head the data-hash form normalises refused, as admission refuses it",
     lambda v: _set(_named(v["audit_cases"], "flag/tag-in-another-statement-type-reencoded")["expect"],
                    refused="envelope_not_shortest_form", publications=[])),
    ("erc7710-statements.json", "a refusal reason swapped",
     lambda v: _set(_named(v["audit_cases"], "flag/tag-in-unanchored-statement")["expect"],
                    refused="envelope_malformed")),
    ("erc7710-statements.json", "an entry anchored as given judged only by its rebuilt data-hash form",
     lambda v: _set(_named(v["audit_cases"], "flag/tag-in-entry-with-trailing-bytes")["expect"],
                    refused="not_anchored", publications=[])),
    ("erc7710-statements.json", "a tag in bytes with no COSE_Sign1 elements attributed",
     lambda v: _set(_named(v["audit_cases"], "flag/tag-in-non-cose-entry")["expect"]["publications"][0],
                    signer_hex=_named(v["audit_cases"], "flag/tag-in-another-statement-type")["expect"]
                    ["publications"][0]["signer_hex"])),
    ("erc7710-statements.json", "an anchored entry with a form fault refused, as admission refuses it",
     lambda v: _set(_named(v["audit_cases"], "flag/tag-in-statement-with-protected-not-a-map")["expect"],
                    refused="protected_header_invalid", publications=[])),
    ("erc7710-statements.json", "a chunked payload's publication not flagged malformed-entry",
     lambda v: _set(_named(v["audit_cases"], "flag/tag-in-another-statement-type-chunked-payload")["expect"]["publications"][0],
                    verdict="flag:outside-key-2")),
    ("erc7710-statements.json", "an entry judged against another entry's leaf",
     lambda v: _set(_named(v["audit_cases"], "flag/tag-in-another-statement-type")["anchored"],
                    leaf_hex=_named(v["audit_cases"], "well-formed/D_AB")["anchored"]["leaf_hex"])),
    ("erc7710-statements.json", "a publication's offset in the registered bytes, not the data-hash form",
     lambda v: _set(_named(v["audit_cases"], "well-formed/D_AB")["expect"]["publications"][0],
                    offset=_named(v["audit_cases"], "well-formed/D_AB")["expect"]["publications"][0]["offset"] - 1)),
    ("erc7710-statements.json", "a simple value in the unprotected header: the tag left unattributed",
     lambda v: _set(_named(v["audit_cases"], "flag/tag-in-another-statement-type-unprotected-simple")["expect"]["publications"][0],
                    signer_hex=None)),
    ("erc7710-statements.json", "a high-s signature: the tag left unattributed",
     lambda v: _set(_named(v["audit_cases"], "flag/tag-in-another-statement-type-high-s")["expect"]["publications"][0],
                    signer_hex=None)),
    ("erc7710-statements.json", "a tag ending in the protected header and running into the unprotected: left unattributed",
     lambda v: _set(_named(v["audit_cases"], "flag/tag-in-protected-header-running-into-unprotected")["expect"]["publications"][0],
                    signer_hex=None)),
    ("erc7710-leaf-salt-v1.json", "a pin with a trailing byte treated as a pin",
     lambda v: _set(_named(v["cases"], "pin-trailing-bytes")["expect"]["chains"][0],
                    binding=_named(v["cases"], "pin-trailing-bytes")["expect"]["chains"][0]["delegations"][0])),
    ("erc7710-statements.json", "no spend refused for another chain",
     lambda v: v["refused_spends"].remove(_named(v["refused_spends"], "spend/credits-on-another-chain"))),
    ("erc7710-statements.json", "no spend refused for another delegation manager",
     lambda v: v["refused_spends"].remove(_named(v["refused_spends"], "spend/credits-under-another-manager"))),
    ("erc7710-statements.json", "no spend refused for a misstated purpose",
     lambda v: v.update(refused_spends=[st for st in v["refused_spends"] if st["refused"] != "purpose"])),
    ("erc7710-statements.json", "a misstated purpose refused as a binding failure",
     lambda v: _set(_named(v["refused_spends"], "spend/credits-another-purchase"), refused="binding")),
    ("erc7710-statements.json", "a hidden publication left out",
     lambda v: _named(v["audit_cases"], "flag/tag-in-hop-signature")["expect"]["publications"].pop()),
    ("erc7710-statements.json", "a refused revocation's route",
     lambda v: _set(_named(v["audit_cases"], "refuse/revocation-with-tag")["expect"], route="accepted")),
    ("erc7710-statements.json", "a refused statement's route",
     lambda v: _set(_named(v["audit_cases"], "refuse/spend-with-tag")["expect"], route="accepted")),
    ("erc7710-statements.json", "a tag-18 spend statement's route",
     lambda v: _set(_named(v["audit_cases"], "refuse/spend-with-tag-tag18")["expect"], route="accepted")),
    ("erc7710-statements.json", "a statement the envelope refuses, routed as holding the tag",
     lambda v: _set(_named(v["audit_cases"], "refuse/spend-with-tag-reencoded")["expect"], route="refused:tag-present")),
    ("erc7710-statements.json", "an unprotected header changing the route",
     lambda v: _set(_named(v["audit_cases"], "flag/tag-in-another-statement-type-unprotected-simple")["expect"],
                    route="refused:tag-present")),
    ("erc7710-statements.json", "a spend naming a receipt without its leaf accepted",
     lambda v: _set(_named(v["refused_spends"], "spend/credits-wrong-receipt"), refused="chain")),
    ("erc7710-statements.json", "the receipt check dropped from a refused spend",
     lambda v: _named(v["refused_spends"], "spend/credits-under-salted-hop")["paid_by"].pop("receipt_checked")),
    ("erc7710-leaf-salt-v1.json", "two receipts under one transaction hash",
     lambda v: _set(v["cases"][1], transaction_hash_hex=v["cases"][0]["transaction_hash_hex"])),
    ("erc7710-leaf-salt-v1.json", "a leaf binding on its own pin, not the verifier's payee",
     lambda v: _set(_named(v["cases"], "agent-pays-itself")["expect"]["chains"][0],
                    binding=_named(v["cases"], "agent-pays-itself")["expect"]["chains"][0]["delegations"][0])),
    ("erc7710-statements.json", "a refused decode swapped for a conforming statement",
     lambda v: _set(_named(v["decode_negatives"], "purpose-kind-text"),
                    cose_sign1_hex=_named(v["statements"], "spend/credits")["cose_sign1_hex"])),
    ("erc7710-statements.json", "an open-registry kind swapped for a refused decode",
     lambda v: _set(_named(v["decode_accepts"], "purpose-kind-5"),
                    cose_sign1_hex=_named(v["decode_negatives"], "purpose-kind-text")["cose_sign1_hex"])),
    ("erc7710-statements.json", "the spend leaf's salt",
     lambda v: _set(_named(v["delegations"], "leaf/credits"), salt_hex="00" * 32)),
    ("erc7710-statements.json", "length-first order made canon",
     lambda v: _set(v["map_key_order"], canonical="length-first")),
    ("erc7710-statements.json", "the vector made provisional again",
     lambda v: _set(v["map_key_order"], status="provisional")),
    ("erc7710-statements.json", "a v byte that is neither a recovery id nor 27 or 28",
     lambda v: _set(_named(v["audit_cases"], "flag/tag-in-another-statement-type-v27"),
                    cose_sign1_hex=_named(v["audit_cases"], "flag/tag-in-another-statement-type-v27")["cose_sign1_hex"][:-2] + "1d")),
    ("erc7710-statements.json", "an attestation of another digest",
     lambda v: _set(_named(v["audit_cases"], "flag/tag-in-contract-signed-statement-attested")["auditor"]["attestations"][0],
                    digest_hex=_flip(_named(v["audit_cases"], "flag/tag-in-contract-signed-statement-attested")["auditor"]["attestations"][0]["digest_hex"]))),
    ("erc7710-statements.json", "an attestation from a block after the entry's registration",
     lambda v: _set(_named(v["audit_cases"], "flag/tag-in-contract-signed-statement-attested")["auditor"]["attestations"][0],
                    block_number=_named(v["audit_cases"], "flag/tag-in-contract-signed-statement-attested")["auditor"]["registration_block"] + 1)),
    ("erc7710-statements.json", "a contract kid attributed to the owner its signature recovers to",
     lambda v: _set(_named(v["audit_cases"], "flag/tag-in-contract-signed-statement-unattested")["auditor"], kid_has_code=False)),
    ("erc7710-statements.json", "the map key orders swapped",
     lambda v: _set(v["map_key_order"], bytewise_hex=v["map_key_order"]["length_first_hex"])),
    ("payment-nonce.json", "a nonce byte",
     lambda v: _set(_named(v["vectors"], "onboarding"), nonce_hex=_flip(_named(v["vectors"], "onboarding")["nonce_hex"]))),
    ("payment-nonce.json", "a purpose field",
     lambda v: _set(_named(v["vectors"], "credits")["purpose"], credits=101)),
    ("payment-nonce.json", "the payer",
     lambda v: _set(_named(v["vectors"], "grant"), payer_hex=_named(v["vectors"], "grant/another-payer")["payer_hex"])),
    ("payment-nonce.json", "a canonical preimage among the non-canonical",
     lambda v: _set(v["not_canonical"][0], preimage_hex=_named(v["vectors"], "grant")["preimage_hex"],
                    salt_hex=_named(v["vectors"], "grant")["nonce_hex"])),
    ("erc7710-leaf-salt-v1.json", "a payment's Transfer position",
     lambda v: _set(_named(v["cases"], "one-payment")["expect"]["payments"][0], transfer_position=0)),
    ("erc7710-leaf-salt-v1.json", "the leaf binding beneath a salted hop",
     lambda v: _set(_named(v["cases"], "salted-hop-above-salted-leaf")["requests"][1],
                    binds=_named(v["delegations"], "leaf/under-salted-hop")["struct_hash_hex"])),
    ("erc7710-leaf-salt-v1.json", "both bindings paid by one Transfer",
     lambda v: _set(_named(v["cases"], "two-bindings-one-transfer")["expect"], unpaired_bindings=[])),
    ("erc7710-leaf-salt-v1.json", "an EIP-3009 Transfer counted as unbound",
     lambda v: _set(_named(v["cases"], "eip3009-transfer-beside-binding")["expect"], unbound_transfers=[1])),
    ("erc7710-leaf-salt-v1.json", "a Transfer from another contract paired",
     lambda v: _set(_named(v["cases"], "transfer-from-another-contract")["expect"], unpaired_bindings=[])),
    ("erc7710-leaf-salt-v1.json", "an AuthorizationUsed from another contract making the Transfer EIP-3009",
     lambda v: _set(_named(v["cases"], "authorization-used-from-another-contract")["expect"],
                    eip3009_transfers=[2], pairs=[], payments=[])),
    ("erc7710-leaf-salt-v1.json", "an AuthorizationUsed for another account making the Transfer EIP-3009",
     lambda v: _set(_named(v["cases"], "authorization-used-for-another-account")["expect"],
                    eip3009_transfers=[2], pairs=[], payments=[])),
    ("erc7710-leaf-salt-v1.json", "a pin on another contract binding",
     lambda v: _set(_named(v["cases"], "pin-other-target")["expect"]["chains"][0],
                    binding=_named(v["delegations"], "leaf/pin-other-target")["struct_hash_hex"])),
    ("erc7710-leaf-salt-v1.json", "a pin on approve binding",
     lambda v: _set(_named(v["cases"], "pin-approve")["expect"]["chains"][0],
                    binding=_named(v["delegations"], "leaf/pin-approve")["struct_hash_hex"])),
    ("erc7710-leaf-salt-v1.json", "a payment's chain",
     lambda v: _set(_named(v["cases"], "one-payment")["expect"]["payments"][0], chain="eip155:1")),
    ("erc7710-leaf-salt-v1.json", "a RedeemedDelegation byte",
     lambda v: _set(_named(v["cases"], "one-payment")["receipt"]["logs"][-1],
                    data_hex=_flip(_named(v["cases"], "one-payment")["receipt"]["logs"][-1]["data_hex"], 100))),
    ("erc7710-leaf-salt-v1.json", "the re-pay leaf given the first leaf's identity",
     lambda v: _set(v["repay"], second_case=v["repay"]["first_case"])),
    ("erc7710-leaf-salt-v1.json", "another delegation manager listed",
     lambda v: _set(v["config"]["delegation_managers"][0], delegation_manager_hex="00" * 20)),
]


def self_test() -> int:
    """Run the checks on mutated copies of the fixtures; each must fail. Each check must first pass its
    fixture unmutated, so a check that is removed, or that reports a problem whatever it is given,
    fails the self-test rather than being counted as catching every mutation."""
    import contextlib
    import copy
    import io

    checks = {"erc7710-statements.json": check_delegated_spend_statements, "payment-nonce.json": check_payment_nonce,
              "erc7710-leaf-salt-v1.json": check_leaf_salt, "mmr-profile-01.json": check_mmr_profile_01,
              "checkpoint-receipt-kat39.json": check_kat39}
    broken = 0
    for name, check in checks.items():
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                baseline = check()
        except (ValueError, KeyError, IndexError, TypeError, StopIteration):
            baseline = 1
        if baseline:
            print(f"self-test: {name}: the unmutated fixture fails its check, so no mutation can be told apart")
            broken += 1
    missed = 0
    for name, what, mutate in SELF_TEST_MUTATIONS:
        fixture = copy.deepcopy(load(name))
        mutate(fixture)
        _MUTATED[name] = fixture
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                found = checks[name]()
        except (ValueError, KeyError, IndexError, TypeError, StopIteration):
            found = 1
        finally:
            del _MUTATED[name]
        if not found:
            print(f"self-test: {name}: {what}: the checker reported nothing")
            missed += 1
    print(f"{'FAIL' if missed or broken else 'OK'}: self-test, {len(checks) - broken} of {len(checks)} fixtures "
          f"pass unmutated, {len(SELF_TEST_MUTATIONS) - missed} of {len(SELF_TEST_MUTATIONS)} mutations caught")
    return 1 if missed or broken else 0


def main() -> int:
    if sys.argv[1:] == ["--self-test"]:
        return self_test()
    bad = check_leaf_vectors() + check_grant_vectors() + check_voucher_vector() + check_ks256_low_s_vector()
    bad += check_delegated_spend_statements() + check_auditor_tables() + check_payment_nonce() + check_leaf_salt()
    bad += check_known_answers() + check_kat39() + check_mmr_profile_01()
    if os.path.exists(os.path.join(FIXTURES, "grant_vectors_negative.json")):
        bad += check_negative_vectors()
    else:
        print("grant_vectors_negative.json: missing")
        bad += 1
    print(f"{'FAIL' if bad else 'OK'}: {bad} problem(s) in vectors/fixtures")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
