#!/usr/bin/env python3
"""Generate the MMR profile -01 fixtures under vectors/fixtures/.

    gen-mmr-profile-01-vectors.py          write the fixtures
    gen-mmr-profile-01-vectors.py --check  exit 1 if a fixture would change

Standard library only, and deterministic: every key is SHA-256 of a label
reduced mod n, and every ES256 signature is RFC 6979 with SHA-256, so
rerunning reproduces the bytes. The MMR and encoding primitives come from
scripts/check-vectors.py, which checks them against the working group's
known answers. The expected results below are written out by hand from
ADR-0072, and check-vectors.py recomputes each one from the bytes.

- mmr-profile-01.json: ADR-0072 D1 to D10, under
  draft-ietf-scitt-receipts-mmr-profile-01
- leaf_vectors.json: the grant leaf vectors, refrozen to the -01 leaf (D1, D3)
"""
import base64
import hashlib
import hmac
import importlib.util
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIXTURES = os.path.join(ROOT, "vectors", "fixtures")

sys.dont_write_bytecode = True  # importing check-vectors.py must leave no __pycache__ behind
_spec = importlib.util.spec_from_file_location("check_vectors", os.path.join(ROOT, "scripts", "check-vectors.py"))
cv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cv)

LABEL_PREFIX = "protocol vectors mmr-profile-01: "
enc = cv.cbor_encode
NIL = b"\xf6"
TAG18 = b"\xd2"


def rfc6979_sign(d: int, msg: bytes) -> bytes:
    """Deterministic ES256 (RFC 6979, HMAC-SHA256) over SHA-256(msg), normalised to low s; r || s."""
    n = cv.P256_N
    e = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    x, h = d.to_bytes(32, "big"), (e % n).to_bytes(32, "big")
    v, k_ = b"\x01" * 32, b"\x00" * 32
    k_ = hmac.new(k_, v + b"\x00" + x + h, hashlib.sha256).digest()
    v = hmac.new(k_, v, hashlib.sha256).digest()
    k_ = hmac.new(k_, v + b"\x01" + x + h, hashlib.sha256).digest()
    v = hmac.new(k_, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k_, v, hashlib.sha256).digest()
        k = int.from_bytes(v, "big")
        if 1 <= k < n:
            r = cv.p256_mul(k, cv.P256_G)[0] % n
            s = pow(k, -1, n) * (e + r * d) % n
            if r and s:
                if s > n // 2:
                    s = n - s
                return r.to_bytes(32, "big") + s.to_bytes(32, "big")
        k_ = hmac.new(k_, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k_, v, hashlib.sha256).digest()


class Key:
    def __init__(self, role: str):
        self.label = LABEL_PREFIX + role
        self.d = int.from_bytes(hashlib.sha256(self.label.encode()).digest(), "big") % cv.P256_N
        self.pub = cv.p256_mul(self.d, cv.P256_G)
        self.kid = hashlib.sha256((self.label + " kid").encode()).digest()[:16]

    def sign(self, msg: bytes) -> bytes:
        sig = rfc6979_sign(self.d, msg)
        assert cv.es256_verify(self.pub, msg, sig)
        return sig

    def json(self):
        return {"label": self.label, "private_hex": f"{self.d:064x}", "public_x_hex": f"{self.pub[0]:064x}",
                "public_y_hex": f"{self.pub[1]:064x}", "kid_hex": self.kid.hex()}


SEALER = Key("sealer")
SIGNER = Key("statement signer")
OWNER = Key("grant owner")
FOREIGN = Key("another transparency service")
ENDORSEMENT_ROOT = Key("passkey root")

GRANT = {
    "log_id_hex": "000102030405060708090a0b0c0d0e0f",
    "grant_flags_hex": "0000000000000001",
    "max_height": 1000,
    "min_growth": 1,
    "owner_log_id_hex": "101112131415161718191a1b1c1d1e1f",
    "grant_data_hex": "abcd",
}
IDTIMESTAMP_BASE = 0x019AD40000000000
# inclusion_receipts rows whose receipt is a peak receipt (D9), with the peak's node index: each is also
# verified as the receipt of that peak, and gets the same verdict.
PEAK_RECEIPT_ROWS = {"accept/statement-at-10-peak-receipt": 10, "reject/interior-peak-receipt-with-ts-leaf-data": 6,
                     "reject/interior-peak-receipt-with-empty-ts-leaf-data": 6,
                     "reject/leaf-peak-receipt-without-ts-leaf-data": 10,
                     "reject/leaf-peak-receipt-with-empty-ts-leaf-data": 10,
                     "reject/leaf-peak-receipt-with-tampered-ts-leaf-data": 10}
CONTENT_1 = b"content-1"


def sign1(protected: bytes, payload, key: Key, unprotected=None, detached: bytes = None, tagged=False) -> bytes:
    """A COSE_Sign1 over `protected` (encoded map bytes). `payload` None is nil, signed over `detached`."""
    signed = payload if payload is not None else detached
    sig = key.sign(cv.sig_structure(protected, signed))
    body = b"\x84" + enc(protected) + enc(unprotected or {}) + (enc(payload) if payload is not None else NIL) + enc(sig)
    return (TAG18 if tagged else b"") + body


def statement(text: str, unprotected=None, tagged=False) -> bytes:
    return sign1(enc({1: cv.ES256_ALG, 4: SIGNER.kid}), text.encode(), SIGNER, unprotected, tagged=tagged)


def ts_for(n: int) -> bytes:
    return cv.forestrie_ts_leaf_data((IDTIMESTAMP_BASE + n).to_bytes(8, "big"))


def accept(**fields):
    return dict({"result": "accept"}, **fields)


def reject(reason: str):
    return {"result": "reject", "reason": reason}


def leaf_values():
    content = hashlib.sha256(CONTENT_1).digest()
    rows = []
    for ts in (b"", bytes.fromhex("010102030405060708")):
        for i in (0, 7):
            rows.append({"name": f"appendix-a/{'empty' if not ts else '0x01-0102030405060708'}/at-{i}",
                         "source": "draft -01 Appendix A", "mmr_index": i, "ts_leaf_data_hex": ts.hex(),
                         "entry_bytes_utf8": CONTENT_1.decode(), "entry_digest_hex": content.hex(),
                         "leaf_hex": cv.leaf_value(i, ts, content).hex()})
    ts = ts_for(1)
    for i in (0, 1, 7, 38, 4294967295):
        rows.append({"name": f"forestrie/at-{i}", "source": "ADR-0072 D1", "mmr_index": i,
                     "ts_leaf_data_hex": ts.hex(), "entry_bytes_utf8": CONTENT_1.decode(),
                     "entry_digest_hex": content.hex(), "leaf_hex": cv.leaf_value(i, ts, content).hex()})
    return rows


def ts_leaf_data_rows():
    idts = bytes.fromhex("0102030405060708")
    return [
        {"name": "accept/version-1", "ts_leaf_data_hex": (b"\x01" + idts).hex(),
         "expect": accept(idtimestamp_hex=idts.hex()), "note": "0x01 then the 8-byte idtimestamp, big-endian"},
        {"name": "reject/empty", "ts_leaf_data_hex": "", "expect": reject("ts_leaf_data_unsupported"),
         "note": "a proof without ts-leaf-data; a generic -01 verifier reads it as empty"},
        {"name": "reject/version-2", "ts_leaf_data_hex": (b"\x02" + idts).hex(),
         "expect": reject("ts_leaf_data_unsupported"), "note": "a later version byte is a new massif format"},
        {"name": "reject/8-bytes", "ts_leaf_data_hex": (b"\x01" + idts[:7]).hex(),
         "expect": reject("ts_leaf_data_unsupported"), "note": "one byte short"},
        {"name": "reject/10-bytes", "ts_leaf_data_hex": (b"\x01" + idts + b"\x00").hex(),
         "expect": reject("ts_leaf_data_unsupported"), "note": "one byte long; nothing else belongs in version 1"},
    ]


def endorsement_token() -> list:
    """A version 3 session-key endorsement (leaf-admission §3), as the untagged COSE_Sign1 array kcwt
    carries: ENDORSEMENT_ROOT confirms statement_signer's key for seven days, through a WebAuthn assertion
    whose challenge is base64url(SHA-256(Sig_structure)) and whose signature verifies under the root."""
    root_x, root_y = (c.to_bytes(32, "big") for c in ENDORSEMENT_ROOT.pub)
    protected = enc({1: cv.WEBAUTHN_ALG, 4: root_x,
                     16: "application/vnd.forestrie.session-key-endorsement.v3+cwt"})
    nbf = 1764460800  # 2025-11-30T00:00:00Z
    x, y = (c.to_bytes(32, "big") for c in SIGNER.pub)
    payload = enc({4: nbf + 7 * 86400, 5: nbf, 8: {1: {1: 2, -1: 1, -2: x, -3: y}}})
    challenge = base64.urlsafe_b64encode(hashlib.sha256(cv.sig_structure(protected, payload)).digest())
    client_data = b'{"type":"webauthn.get","challenge":"' + challenge.rstrip(b"=") + b'","origin":"https://example.com"}'
    authenticator_data = hashlib.sha256(b"example.com").digest() + b"\x05" + bytes(4)  # UP and UV, count 0
    signature = ENDORSEMENT_ROOT.sign(authenticator_data + hashlib.sha256(client_data).digest())
    assert cv.es256_verify((int.from_bytes(root_x, "big"), int.from_bytes(root_y, "big")),
                           authenticator_data + hashlib.sha256(client_data).digest(), signature)
    return [protected, {cv.WEBAUTHN_ALG: [authenticator_data, client_data]}, payload, signature]


def statements():
    s = statement("log entry 1")
    protected_item = enc(enc({1: cv.ES256_ALG, 4: SIGNER.kid}))
    payload_item = enc(b"log entry 1")
    sig_item = s[len(s) - 66:]
    assert s == b"\x84" + protected_item + b"\xa0" + payload_item + sig_item
    digest = hashlib.sha256(TAG18 + s).hexdigest()
    prot_content = enc({1: cv.ES256_ALG, 4: SIGNER.kid})

    def bstr_raw(content: bytes) -> bytes:
        return enc(content)

    unordered = b"\xa2\x04" + enc(SIGNER.kid) + b"\x01\x26"
    s_unordered = sign1(unordered, b"log entry 1", SIGNER)
    s_nil = sign1(prot_content, None, SIGNER, detached=b"log entry 1")
    s_empty = sign1(prot_content, b"", SIGNER)
    webauthn = sign1(enc({1: cv.WEBAUTHN_ALG, 4: SIGNER.kid}), b"log entry 1", SIGNER)
    nested = b"\x81" * 2000 + b"\x00"

    def with_label(label: bytes, value: bytes) -> bytes:
        """The protected header {1: -7, 4: kid} with one more label, written as given."""
        return b"\xa3" + prot_content[1:] + label + value

    def mixed(levels: int) -> bytes:
        """`levels` containers or tags nested in one another, in turn an array, a one-pair map {0: ...} and
        tag 1, the integer 0 innermost: the same depth as that many arrays, as KAT-39's mixed rows count it."""
        return b"".join((b"\x81", b"\xa1\x00", b"\xc1")[i % 3] for i in range(levels)) + b"\x00"

    s_depth16_mixed = sign1(with_label(b"\x3a\x00\x01\x11\x6f", mixed(16)), b"log entry 1", SIGNER)
    s_depth16 = sign1(with_label(b"\x3a\x00\x01\x11\x6f", b"\x81" * 16 + b"\x00"), b"log entry 1", SIGNER)
    s_text_label = sign1(with_label(b"\x61\x78", b"\x01"), b"log entry 1", SIGNER)
    s_chunked_label = sign1(with_label(b"\x7f\x62\xc3\xa9\x61\x61\xff", b"\x01"), b"log entry 1", SIGNER)
    token = endorsement_token()
    envelope = token[1][cv.WEBAUTHN_ALG]
    rows = [
        ("accept/untagged", s, accept(entry_digest_hex=digest), "the statement as most clients submit it"),
        ("accept/tagged", TAG18 + s, accept(entry_digest_hex=digest),
         "the same statement with tag 18: one statement, one entry-digest"),
        ("accept/unprotected-label", sign1(prot_content, b"log entry 1", SIGNER, {-70000: b"\x01"}),
         accept(entry_digest_hex=digest), "the same statement with a label in its unprotected header, which is not committed (D4)"),
        ("accept/unprotected-label-deeply-nested", b"\x84" + protected_item + b"\xa1" + enc(-70000) + nested + payload_item + sig_item,
         accept(entry_digest_hex=digest),
         "a label in the unprotected header whose value is 2000 arrays nested in one another: the header is not "
         "committed (D4), so however it is nested it changes nothing, and a verifier must not fail on it"),
        ("accept/nil-payload", s_nil, accept(entry_digest_hex=hashlib.sha256(TAG18 + s_nil).hexdigest()),
         "a detached payload: the data-hash input carries f6"),
        ("accept/empty-payload", s_empty, accept(entry_digest_hex=hashlib.sha256(TAG18 + s_empty).hexdigest()),
         "an empty attached payload: the input carries 40, so its digest differs from the nil payload's"),
        ("accept/protected-header-not-deterministic", s_unordered,
         accept(entry_digest_hex=hashlib.sha256(TAG18 + s_unordered).hexdigest()),
         "{4: kid, 1: -7}: admission does not require key order inside a submitted protected header; it is hashed as submitted"),
        ("reject/array-head-not-shortest", b"\x98\x04" + s[1:], reject("envelope_not_shortest_form"),
         "the outer array head as 98 04"),
        ("reject/tag-head-not-shortest", b"\xd8\x12" + s, reject("envelope_not_shortest_form"), "tag 18 as d8 12"),
        ("reject/protected-head-not-shortest", b"\x84\x58" + bytes([len(prot_content)]) + prot_content + s[1 + len(protected_item):],
         reject("envelope_not_shortest_form"), "the protected byte string's length as a 1-byte argument"),
        ("reject/indefinite-array", b"\x9f" + s[1:] + b"\xff", reject("envelope_not_shortest_form"),
         "the outer array indefinite-length"),
        ("reject/indefinite-payload", b"\x84" + protected_item + b"\xa0" + b"\x5f\x45log e\x46ntry 1\xff" + sig_item,
         reject("envelope_not_shortest_form"), "the payload an indefinite-length byte string of two chunks"),
        ("reject/three-elements", b"\x83" + protected_item + b"\xa0" + payload_item, reject("envelope_malformed"),
         "no signature"),
        ("reject/five-elements", b"\x85" + s[1:] + b"\x40", reject("envelope_malformed"), "a fifth element"),
        ("reject/protected-not-a-byte-string", b"\x84" + prot_content + b"\xa0" + payload_item + sig_item,
         reject("envelope_malformed"), "the protected header as a bare map"),
        ("reject/unprotected-not-a-map", b"\x84" + protected_item + b"\x80" + payload_item + sig_item,
         reject("envelope_malformed"), "the unprotected header as an array"),
        ("reject/payload-not-a-byte-string", b"\x84" + protected_item + b"\xa0" + b"\x00" + sig_item,
         reject("envelope_malformed"), "the payload as an integer"),
        ("reject/tag-98", b"\xd8\x62" + s, reject("envelope_malformed"), "a COSE_Sign tag, not tag 18"),
        ("reject/trailing-byte", s + b"\x00", reject("envelope_malformed"), "one byte after the statement"),
        ("reject/truncated", s[:-1], reject("envelope_malformed"), "the last byte of the signature missing"),
        ("reject/protected-not-well-formed", b"\x84" + bstr_raw(b"\xa2\x01\x26\x04") + b"\xa0" + payload_item + sig_item,
         reject("protected_header_invalid"), "a map of two pairs whose second value is missing"),
        ("reject/protected-nested-odd-indefinite-map",
         b"\x84" + bstr_raw(b"\xa3" + prot_content[1:] + b"\x3a\x00\x01\x11\x6f" + b"\xbf\x01\xff") + b"\xa0"
         + payload_item + sig_item, reject("protected_header_invalid"),
         "a value of an unread label that is an indefinite-length map holding a key and no value: not well-formed"),
        ("reject/protected-nested-simple-below-32",
         b"\x84" + bstr_raw(b"\xa3" + prot_content[1:] + b"\x3a\x00\x01\x11\x6f" + b"\xf8\x10") + b"\xa0"
         + payload_item + sig_item, reject("protected_header_invalid"),
         "a value of an unread label that is the two-byte simple value 16: not well-formed (RFC 8949 section 3.3)"),
        ("reject/protected-not-a-map", b"\x84" + bstr_raw(b"\x81\x01") + b"\xa0" + payload_item + sig_item,
         reject("protected_header_invalid"), "the protected header is an array"),
        ("reject/protected-duplicate-label", b"\x84" + bstr_raw(prot_content[:1].replace(b"\xa2", b"\xa3") + prot_content[1:] + b"\x01\x26")
         + b"\xa0" + payload_item + sig_item, reject("protected_header_invalid"), "label 1 twice"),
        ("reject/protected-duplicate-label-long-head",
         b"\x84" + bstr_raw(with_label(b"\x18\x01", enc(cv.WEBAUTHN_ALG))) + b"\xa0" + payload_item + sig_item,
         reject("protected_header_invalid"),
         "{01: -7, 04: kid, 18 01: -65800}: label 1 twice, the second time with a one-byte argument. Labels "
         "compare by value, and head lengths are the signer's, so this is a duplicate; a check that compares "
         "raw key bytes misses it and leaves alg ambiguous between -7 and -65800"),
        ("reject/protected-trailing-bytes", b"\x84" + bstr_raw(prot_content + b"\x00") + b"\xa0" + payload_item + sig_item,
         reject("protected_header_invalid"), "a byte after the protected map, inside its byte string"),
        ("reject/protected-invalid-utf8", b"\x84" + bstr_raw(with_label(b"\x3a\x00\x01\x11\x6f", b"\x62\xff\xfe")) + b"\xa0"
         + payload_item + sig_item, reject("protected_header_invalid"),
         "a value of an unread label that is a text string not valid UTF-8: a protected header is valid CBOR"),
        ("accept/protected-nesting-16", s_depth16,
         accept(entry_digest_hex=hashlib.sha256(TAG18 + s_depth16).hexdigest()),
         "a value of an unread label that is 16 arrays nested in one another, the integer 0 innermost: the label's "
         "value is depth 0, so the 0 is at depth 16, the limit, as KAT-39's skip/depth-16-arrays counts it"),
        ("reject/protected-nesting-17", b"\x84" + bstr_raw(with_label(b"\x3a\x00\x01\x11\x6f", b"\x81" * 17 + b"\x00"))
         + b"\xa0" + payload_item + sig_item, reject("protected_header_invalid"),
         "the same with 17 arrays, the 0 at depth 17, one past the limit"),
        ("accept/protected-nesting-16-mixed", s_depth16_mixed,
         accept(entry_digest_hex=hashlib.sha256(TAG18 + s_depth16_mixed).hexdigest()),
         "a value of an unread label that is 16 arrays, maps and tags in turn, nested in one another, the 0 at "
         "depth 16: a map or a tag counts as a level as an array does"),
        ("reject/protected-nesting-17-mixed", b"\x84" + bstr_raw(with_label(b"\x3a\x00\x01\x11\x6f", mixed(17)))
         + b"\xa0" + payload_item + sig_item, reject("protected_header_invalid"),
         "the same with 17 levels, the 0 at depth 17"),
        ("accept/protected-text-label", s_text_label,
         accept(entry_digest_hex=hashlib.sha256(TAG18 + s_text_label).hexdigest()),
         "a label that is the text string \"x\", with the integer 1 as its value: labels are integers or text "
         "strings, so a valid text label is admitted"),
        ("accept/protected-chunked-text-label", s_chunked_label,
         accept(entry_digest_hex=hashlib.sha256(TAG18 + s_chunked_label).hexdigest()),
         "a label that is an indefinite-length text string of two chunks, c3 a9 and a, each valid UTF-8 on its "
         "own: admitted, so refusing every text label or every chunked string fails here"),
        ("reject/protected-text-label-invalid-utf8", b"\x84" + bstr_raw(with_label(b"\x62\xff\xfe", b"\x01")) + b"\xa0"
         + payload_item + sig_item, reject("protected_header_invalid"),
         "a label that is a text string not valid UTF-8: the check holds for a label, not only for a value"),
        ("reject/protected-simple-label", b"\x84" + bstr_raw(with_label(b"\xf5", b"\x01")) + b"\xa0" + payload_item + sig_item,
         reject("protected_header_invalid"),
         "the label true (f5): labels are integers or text strings, so a simple value is refused as a label, "
         "not as a duplicate of another simple value"),
        ("reject/protected-float-label", b"\x84" + bstr_raw(with_label(b"\xf9\x3e\x00", b"\x01")) + b"\xa0" + payload_item
         + sig_item, reject("protected_header_invalid"), "the label 1.5 (f9 3e00): a float is not a label"),
        ("reject/protected-bstr-label", b"\x84" + bstr_raw(with_label(b"\x41\x00", b"\x01")) + b"\xa0" + payload_item
         + sig_item, reject("protected_header_invalid"),
         "the label h'00', a byte string: labels are integers or text strings, so a byte string is not a label"),
        ("reject/protected-tag-label", b"\x84" + bstr_raw(with_label(b"\xc1\x05", b"\x01")) + b"\xa0" + payload_item
         + sig_item, reject("protected_header_invalid"),
         "the label 1(5), the integer 5 under tag 1: a tagged item is not a label, and the tag is not stripped"),
        ("reject/protected-chunked-text-split-code-point",
         b"\x84" + bstr_raw(with_label(b"\x7f\x61\xc3\x61\xa9\xff", b"\x01")) + b"\xa0" + payload_item + sig_item,
         reject("protected_header_invalid"),
         "a label that is an indefinite-length text string of two chunks, c3 and a9, which join to a valid "
         "code point (U+00E9) that neither chunk holds: each chunk is a text string and is checked on its own"),
        ("reject/webauthn-alg", webauthn, reject("webauthn_entry_unsupported"),
         "an entry whose own alg is -65800: its signer could not be verified from committed bytes (D4)"),
        ("accept/unprotected-webauthn-envelope", sign1(prot_content, b"log entry 1", SIGNER, {cv.WEBAUTHN_ALG: envelope}),
         accept(entry_digest_hex=digest),
         "the ES256 statement of accept/untagged with a WebAuthn envelope at -65800 in its unprotected header: "
         "the [authenticatorData, clientDataJSON] of the endorsement token's own assertion, which verifies "
         "under endorsement_root. In a log entry whose own alg is not -65800 the label is neither read nor "
         "refused (ADR-0077), so the entry is admitted with the entry-digest of accept/untagged"),
        ("accept/unprotected-kcwt", sign1(prot_content, b"log entry 1", SIGNER, {13: token}),
         accept(entry_digest_hex=digest),
         "the same statement with kcwt (13) in its unprotected header, holding a version 3 session-key "
         "endorsement that confirms statement_signer's key under endorsement_root: an endorsement counts only "
         "at protected kcwt, and an unprotected kcwt is neither read nor refused (ADR-0077), so the entry is "
         "admitted as a plain ES256 entry with the entry-digest of accept/untagged"),
        ("accept/unprotected-label-65801", sign1(prot_content, b"log entry 1", SIGNER, {-65801: enc(token)}),
         accept(entry_digest_hex=digest),
         "the same statement with the retired endorsement label -65801 in its unprotected header, holding the "
         "same endorsement token's bytes as -00 carried it: neither read nor refused (ADR-0077), so the entry "
         "is admitted with the entry-digest of accept/untagged"),
        ("reject/protected-label-65801",
         sign1(enc({1: cv.ES256_ALG, 4: SIGNER.kid, -65801: enc(token)}), b"log entry 1", SIGNER),
         reject("endorsement_invalid"),
         "the retired endorsement label -65801 in the protected header, holding the endorsement token's bytes, "
         "signed by statement_signer: the protected header is committed, and an endorsement there counts only "
         "at kcwt, so it is refused (ADR-0071 D4, kept by ADR-0077), after the strict envelope and the alg "
         "check (leaf-admission §5.0)"),
        ("reject/protected-label-65801-long-head",
         b"\x84" + bstr_raw(with_label(b"\x3b\x00\x00\x00\x00\x00\x01\x01\x08", enc(enc(token)))) + b"\xa0"
         + payload_item + sig_item, reject("endorsement_invalid"),
         "the retired -65801 written as 3b 00 00 00 00 00 01 01 08, an 8-byte argument: labels compare by "
         "value, so it is the label of reject/protected-label-65801, and a check that matches the label's "
         "bytes misses it"),
        ("reject/protected-label-65801-array",
         b"\x84" + bstr_raw(with_label(b"\x3a\x00\x01\x01\x08", enc(token))) + b"\xa0" + payload_item + sig_item,
         reject("endorsement_invalid"),
         "the retired -65801 in the protected header holding the endorsement token as an untagged array, not "
         "a byte string: the refusal is of the label, whatever its value, so a check that refuses only the "
         "byte string -00 carried misses it"),
        ("reject/webauthn-alg-and-protected-label-65801",
         sign1(enc({1: cv.WEBAUTHN_ALG, 4: SIGNER.kid, -65801: enc(token)}), b"log entry 1", SIGNER),
         reject("webauthn_entry_unsupported"),
         "alg -65800 and the retired -65801 together in the protected header: the alg rule comes first "
         "(leaf-admission §5.0), so the entry is refused for its alg, not as endorsement_invalid"),
        ("reject/protected-duplicate-label-and-label-65801",
         b"\x84" + bstr_raw(b"\xa4" + prot_content[1:] + b"\x3a\x00\x01\x01\x08" + enc(enc(token)) + b"\x01\x26")
         + b"\xa0" + payload_item + sig_item, reject("protected_header_invalid"),
         "-65801 followed by label 1 a second time: the protected header is read whole and must be valid "
         "before -65801 is refused, so the entry is refused as protected_header_invalid, not as "
         "endorsement_invalid, and a verifier that stops at the -65801 label fails"),
    ]
    return [{"name": n, "statement_hex": b.hex(), "expect": e, "note": note} for n, b, e, note in rows]


def log():
    entries, leaves = [], []
    texts = {1: "log entry 1", 2: "log entry 2", 3: "log entry 3", 4: "log entry 4", 5: "log entry 5", 6: "log entry 6"}
    for n in range(7):
        i = len(cv.mmr_nodes(leaves))
        ts = ts_for(n)
        if n == 0:
            e = {"leaf_ordinal": n, "mmr_index": i, "kind": "grant", "grant": GRANT}
            digest = cv.grant_entry_digest(GRANT)
        else:
            s = statement(texts[n])
            e = {"leaf_ordinal": n, "mmr_index": i, "kind": "statement", "statement_hex": s.hex()}
            digest = cv.statement_entry_digest(s)
        leaf = cv.leaf_value(i, ts, digest)
        e.update({"idtimestamp_hex": ts[1:].hex(), "ts_leaf_data_hex": ts.hex(), "entry_digest_hex": digest.hex(),
                  "leaf_hex": leaf.hex()})
        entries.append(e)
        leaves.append(leaf)
    nodes = cv.mmr_nodes(leaves)
    pk = cv.peaks(len(nodes) - 1)
    return entries, nodes, pk


def peak_receipt_protected(vds=3, kid=True) -> bytes:
    h = {1: cv.ES256_ALG}
    if kid:
        h[4] = SEALER.kid
    if vds is not None:
        h[395] = vds
    return enc(h)


def receipt(protected: bytes, proofs, signature: bytes, payload: bytes = None, raw_payload: bytes = None) -> bytes:
    """A receipt of inclusion: `proofs` is the value at 396 -> -1 (a list of encoded proofs, as written)."""
    return TAG18 + b"\x84" + enc(protected) + enc({396: {-1: proofs}}) + (enc(payload) if payload is not None else raw_payload or NIL) + enc(signature)


def proof(index: int, path, ts: bytes = None) -> bytes:
    return enc([index, list(path)] + ([ts] if ts is not None else []))


def entry_ref(e: dict, statement_hex: str = None) -> dict:
    if e["kind"] == "grant":
        return {"kind": "grant", "grant": e["grant"], "entry_digest_hex": e["entry_digest_hex"]}
    return {"kind": "statement", "statement_hex": statement_hex or e["statement_hex"],
            "entry_digest_hex": e["entry_digest_hex"]}


def fixture():
    entries, nodes, pk = log()
    by_index = {e["mmr_index"]: e for e in entries}
    accumulator = [nodes[p] for p in pk]
    size = len(nodes)

    # D9: one peak receipt per accumulator peak, each a complete receipt of inclusion with an empty path.
    ph = peak_receipt_protected()
    peak_sigs = {p: SEALER.sign(cv.sig_structure(ph, nodes[p])) for p in pk}
    peak_receipts = []
    for p in pk:
        ts = bytes.fromhex(by_index[p]["ts_leaf_data_hex"]) if p in by_index else None
        peak_receipts.append({"name": f"peak/{p}", "peak_index": p, "peak_hex": nodes[p].hex(),
                              "receipt_hex": receipt(ph, [proof(p, [], ts)], peak_sigs[p]).hex()})

    # The checkpoint that carries them: a receipt of consistency from the empty tree.
    cp_protected = enc({1: cv.ES256_ALG, 395: 3, -65933: size})
    cp_proof = enc([0, size, [], accumulator])
    cp_sig = SEALER.sign(cv.sig_structure(cp_protected, b"".join(accumulator)))
    cp_unprotected = {396: {-2: [cp_proof]}, -65931: [bytes.fromhex(r["receipt_hex"]) for r in peak_receipts]}
    checkpoint = TAG18 + b"\x84" + enc(cp_protected) + enc(cp_unprotected) + NIL + enc(cp_sig)

    def peak_of(i):
        return next(p for p in pk if p >= i)

    def mint(i, ts=..., path=None, proofs=None, **kw):
        """A receipt minted from the peak receipt over i's peak by replacing its inclusion proof."""
        e = by_index.get(i)
        if ts is ...:
            ts = bytes.fromhex(e["ts_leaf_data_hex"]) if e else None
        path = [nodes[k] for k in cv.inclusion_proof_path(i, size - 1)] if path is None else path
        p = peak_of(i)
        return receipt(kw.get("protected", ph), proofs or [proof(i, path, ts)], kw.get("sig", peak_sigs[p]),
                       kw.get("payload")).hex()

    s3 = by_index[3]
    s3_bytes = bytes.fromhex(s3["statement_hex"])
    s3_ts = bytes.fromhex(s3["ts_leaf_data_hex"])
    path3 = [nodes[k] for k in cv.inclusion_proof_path(3, size - 1)]
    vds2 = peak_receipt_protected(vds=2)
    novds = peak_receipt_protected(vds=None)
    assert ph[:3] == b"\xa3\x01\x26"
    alg_half = ph[:1] + b"\x01\xf9\xc7\x00" + ph[3:]  # alg -7.0 as a half float, the rest as the peak receipts'
    alg_1_byte = ph[:1] + b"\x01\x38\x06" + ph[3:]  # alg -7 with a 1-byte argument, the rest as the peak receipts'
    tampered_ts = cv.forestrie_ts_leaf_data((int.from_bytes(s3_ts[1:], "big") + 1).to_bytes(8, "big"))

    # The 62 bound (D10.4): the grant's leaf at index 0 under 62 or 63 siblings, its peak signed.
    siblings = [hashlib.sha256((LABEL_PREFIX + f"sibling {k}").encode()).digest() for k in range(63)]
    grant_leaf = bytes.fromhex(by_index[0]["leaf_hex"])
    peak62 = cv.included_root(0, grant_leaf, siblings[:62])
    sig62 = SEALER.sign(cv.sig_structure(ph, peak62))
    grant_ts = bytes.fromhex(by_index[0]["ts_leaf_data_hex"])

    def high_s(sig: bytes) -> bytes:
        """The malleable twin of a low-s signature: the same r, and n - s."""
        return sig[:32] + (cv.P256_N - int.from_bytes(sig[32:], "big")).to_bytes(32, "big")

    inclusion = [
        ("accept/grant-at-0", entry_ref(by_index[0]), mint(0), accept(peak_hex=nodes[peak_of(0)].hex()),
         "a grant's leaf (D3) under peak 6"),
        ("accept/statement-at-3", entry_ref(s3), mint(3), accept(peak_hex=nodes[6].hex()), "path [4, 2] to peak 6"),
        ("accept/statement-at-3-entry-tagged", entry_ref(s3, (TAG18 + s3_bytes).hex()), mint(3),
         accept(peak_hex=nodes[6].hex()), "the entry supplied with tag 18: the same entry-digest (D2)"),
        ("accept/statement-at-3-entry-with-unprotected-label", entry_ref(
            s3, sign1(enc({1: cv.ES256_ALG, 4: SIGNER.kid}), b"log entry 2", SIGNER, {-70000: b"\x01"}).hex()),
         mint(3), accept(peak_hex=nodes[6].hex()), "the entry supplied with an unprotected label: not committed (D4)"),
        ("accept/statement-at-7", entry_ref(by_index[7]), mint(7), accept(peak_hex=nodes[9].hex()), "path [8] to peak 9"),
        ("accept/statement-at-10-peak-receipt", entry_ref(by_index[10]), peak_receipts[2]["receipt_hex"],
         accept(peak_hex=nodes[10].hex()), "a leaf that is a peak: its peak receipt verifies as it is (D9)"),
        ("accept/path-bound-62", entry_ref(by_index[0]), receipt(ph, [proof(0, siblings[:62], grant_ts)], sig62).hex(),
         accept(peak_hex=peak62.hex()), "index_height(0) + 62 = 62, the bound; the peak at height 62 is signed"),
        ("reject/path-bound-63", entry_ref(by_index[0]), receipt(ph, [proof(0, siblings, grant_ts)], sig62).hex(),
         reject("path_too_long"), "index_height(0) + 63 = 63"),
        ("reject/ts-leaf-data-absent", entry_ref(s3), mint(3, ts=None), reject("ts_leaf_data_unsupported"),
         "the proof [3, path] without ts-leaf-data"),
        ("reject/entry-at-leaf-index-with-empty-ts-leaf-data", entry_ref(s3), mint(3, ts=b""),
         reject("receipt_malformed"),
         "the proof [3, path, h''] for the entry at leaf index 3: a transparency service omits an empty "
         "ts-leaf-data so that a proof has one encoding (-01 §5), so h'' is malformed at any index, refused when "
         "the proof is decoded, before the D1 read"),
        ("reject/ts-leaf-data-version-2", entry_ref(s3), mint(3, ts=b"\x02" + s3_ts[1:]), reject("ts_leaf_data_unsupported"),
         "version byte 0x02"),
        ("reject/ts-leaf-data-8-bytes", entry_ref(s3), mint(3, ts=s3_ts[:8]), reject("ts_leaf_data_unsupported"),
         "one byte short"),
        ("reject/ts-leaf-data-10-bytes", entry_ref(s3), mint(3, ts=s3_ts + b"\x00"), reject("ts_leaf_data_unsupported"),
         "one byte long"),
        ("reject/ts-leaf-data-tampered", entry_ref(s3), mint(3, ts=tampered_ts), reject("signature_invalid"),
         "a well-formed ts-leaf-data with another idtimestamp: the leaf, and so the peak, differ"),
        ("reject/another-entry", entry_ref(by_index[4]), mint(3), reject("signature_invalid"),
         "the receipt for index 3 with the entry at index 4"),
        ("reject/attached-payload", entry_ref(s3), mint(3, payload=nodes[6]), reject("receipt_malformed"),
         "the peak attached as the payload; the payload is always detached (D10.2)"),
        ("reject/payload-uint-22", entry_ref(s3),
         receipt(ph, [proof(3, path3, s3_ts)], peak_sigs[6], raw_payload=b"\x16").hex(), reject("receipt_malformed"),
         "the unsigned integer 22 (0x16) as the payload, where nil is simple value 22 (0xf6): the payload is "
         "always nil (D10.2), and an integer is not nil"),
        ("reject/two-inclusion-proofs", entry_ref(s3),
         mint(3, proofs=[proof(3, path3, s3_ts), proof(4, [nodes[k] for k in cv.inclusion_proof_path(4, size - 1)],
                                                         bytes.fromhex(by_index[4]["ts_leaf_data_hex"]))]),
         reject("receipt_malformed"), "proofs for indexes 3 and 4 under one peak; a Forestrie receipt carries one (D10.3)"),
        ("reject/no-inclusion-proofs", entry_ref(s3), receipt(ph, [], peak_sigs[6]).hex(), reject("receipt_malformed"),
         "396 -> {-1: []}: a decoder may carry zero or several inclusion proofs, but a Forestrie verifier requires "
         "exactly one (D10.3), so none is malformed"),
        ("reject/no-verifiable-data-proofs", entry_ref(s3),
         (TAG18 + b"\x84" + enc(ph) + enc({}) + NIL + enc(peak_sigs[6])).hex(), reject("receipt_malformed"),
         "no 396 label in the unprotected header, so no inclusion proof: a Forestrie verifier requires exactly "
         "one (D10.3)"),
        ("reject/map-form-proof", entry_ref(s3), receipt(ph, [{1: 3, 2: path3}], peak_sigs[6]).hex(),
         reject("receipt_malformed"), "the -00 inclusion proof, a {1: index, 2: path} map"),
        ("reject/unprotected-array-of-tag-396", entry_ref(s3),
         (TAG18 + b"\x84" + enc(ph) + b"\x81\xd9\x01\x8c" + enc({-1: [proof(3, path3, s3_ts)]}) + NIL
          + enc(peak_sigs[6])).hex(),
         reject("receipt_malformed"),
         "the unprotected header an array holding tag 396 over the proofs map, not the map {396: ...}: a "
         "tagged item is not a key and a value (D10.1)"),
        ("reject/path-empty-map", entry_ref(by_index[10]),
         receipt(ph, [enc([10, {}, bytes.fromhex(by_index[10]["ts_leaf_data_hex"])])], peak_sigs[10]).hex(),
         reject("receipt_malformed"),
         "the peak receipt of the leaf at index 10 with its empty path written as the empty map (0xa0), not the "
         "empty array (0x80): the path is an array (D10.3), and a decoder that reads both as an empty list "
         "accepts it"),
        ("reject/interior-peak-receipt-with-ts-leaf-data", entry_ref(s3),
         receipt(ph, [proof(6, [], s3_ts)], peak_sigs[6]).hex(), reject("receipt_malformed"),
         "the peak receipt of interior peak 6 with the ts-leaf-data of the leaf at index 3 copied into its proof: "
         "ts-leaf-data is present for every Forestrie leaf and absent for an interior node (D10.1), so it is "
         "malformed whichever way it is verified"),
        ("reject/interior-peak-receipt-with-empty-ts-leaf-data", entry_ref(s3),
         receipt(ph, [proof(6, [], b"")], peak_sigs[6]).hex(), reject("receipt_malformed"),
         "the peak receipt of interior peak 6 with a present but zero-length ts-leaf-data (h''): present, "
         "whatever its shape, is malformed on an interior node (D10.1); an empty value is not absent"),
        ("reject/leaf-peak-receipt-without-ts-leaf-data", entry_ref(by_index[10]),
         receipt(ph, [proof(10, [])], peak_sigs[10]).hex(), reject("ts_leaf_data_unsupported"),
         "the peak receipt of leaf peak 10 with its ts-leaf-data left out: a peak receipt of a leaf peak is held "
         "to the leaf rule, so the absent ts-leaf-data is unsupported (D1), as for any leaf"),
        ("reject/leaf-peak-receipt-with-empty-ts-leaf-data", entry_ref(by_index[10]),
         receipt(ph, [proof(10, [], b"")], peak_sigs[10]).hex(), reject("receipt_malformed"),
         "the peak receipt of leaf peak 10 with a present but zero-length ts-leaf-data (h''): an empty "
         "ts-leaf-data is never encoded (-01 §5), so it is malformed at any index, before the D1 read"),
        ("reject/leaf-peak-receipt-with-tampered-ts-leaf-data", entry_ref(by_index[10]),
         receipt(ph, [proof(10, [], bytes.fromhex(by_index[10]["ts_leaf_data_hex"])[:-1] + b"\xff")],
                 peak_sigs[10]).hex(),
         reject("signature_invalid"),
         "the peak receipt of leaf peak 10 with the last byte of its ts-leaf-data changed to a well-formed but "
         "different idtimestamp: the unsigned ts-leaf-data no longer rebuilds the signed peak from the entry's "
         "entry-digest, so a verifier that reads it without binding it to the peak accepts"),
        ("reject/entry-at-interior-index-with-ts-leaf-data", entry_ref(s3), mint(5, ts=s3_ts),
         reject("receipt_malformed"),
         "the entry at index 3 checked against a proof at interior index 5, its parent, carrying the entry's own "
         "ts-leaf-data: ts-leaf-data on an interior-node proof is malformed (D10.1), whatever its shape, before "
         "it is read"),
        ("reject/entry-at-interior-index-with-version-2-ts-leaf-data", entry_ref(s3),
         mint(5, ts=b"\x02" + s3_ts[1:]), reject("receipt_malformed"),
         "the entry at index 3 checked against a proof at interior index 5 carrying a version 0x02 ts-leaf-data, "
         "which the leaf rule would refuse as unsupported (D1): the interior-node refusal comes first (D10.1), "
         "before the value is read, so a verifier that reads first or refuses only a Forestrie-shaped value fails"),
        ("reject/entry-at-interior-index-with-empty-ts-leaf-data", entry_ref(s3), mint(5, ts=b""),
         reject("receipt_malformed"),
         "the entry at index 3 checked against a proof at interior index 5 carrying a present but zero-length "
         "ts-leaf-data (h''): present is malformed on an interior-node proof (D10.1), empty or not"),
        ("reject/entry-at-interior-index-without-ts-leaf-data", entry_ref(s3), mint(5),
         reject("ts_leaf_data_unsupported"),
         "the entry at index 3 checked against a proof at interior index 5 with no ts-leaf-data: an entry is a "
         "leaf, so its check reads ts-leaf-data and the absent value is unsupported (D1); no separate leaf-index "
         "check is needed"),
        ("reject/short-path-element", entry_ref(s3), mint(3, path=[path3[0], path3[1][:31]]), reject("receipt_malformed"),
         "a 31-byte path element"),
        ("reject/long-path-element", entry_ref(s3), mint(3, path=[path3[0], path3[1] + b"\x00"]),
         reject("receipt_malformed"),
         "a 33-byte path element: a node is hashed with its sibling unframed, BE8(pos) ‖ left ‖ right, so a "
         "33-byte sibling beside a 31-byte value could re-split an honest parent's preimage; a path element is "
         "exactly 32 bytes, so a verifier that refuses only short elements is not enough"),
        ("reject/empty-path-element", entry_ref(s3), mint(3, path=[path3[0], b""]), reject("receipt_malformed"),
         "a 0-byte path element"),
        ("reject/high-s", entry_ref(s3), mint(3, sig=high_s(peak_sigs[6])), reject("signature_malleable"),
         "the receipt for index 3 with its signature's high-s twin (r, n - s): it verifies as ECDSA, and a "
         "verifier must refuse it (checkpoint-receipt-format.md: s <= n/2)"),
        ("reject/vds-2", entry_ref(s3), mint(3, protected=vds2, sig=SEALER.sign(cv.sig_structure(vds2, nodes[6]))),
         reject("vds_unsupported"), "signed with vds 2"),
        ("reject/vds-absent", entry_ref(s3), mint(3, protected=novds, sig=SEALER.sign(cv.sig_structure(novds, nodes[6]))),
         reject("vds_unsupported"), "signed without vds (D7)"),
        ("accept/alg-1-byte-arg", entry_ref(s3),
         mint(3, protected=alg_1_byte, sig=SEALER.sign(cv.sig_structure(alg_1_byte, nodes[6]))),
         accept(peak_hex=nodes[6].hex()),
         "signed with alg -7 written with a 1-byte argument (38 06): alg is read by value (ADR-0075 D3), so it is "
         "ES256, and a verifier that picks the algorithm by matching alg's bytes against 26 refuses it"),
        ("reject/alg-half-float", entry_ref(s3),
         mint(3, protected=alg_half, sig=SEALER.sign(cv.sig_structure(alg_half, nodes[6]))), reject("signature_invalid"),
         "signed with alg -7.0 as a half float (f9 c700): alg is an integer (ADR-0075 D3), so a float equal to -7 is "
         "not ES256, and the receipt is refused as one of any other alg is"),
    ]

    inclusion_paths = [
        {"name": f"index-{i}-size-{n}", "index": i, "tree_size": n, "expect": exp}
        for i, n, exp in (
            (0, 11, accept(path_indices=[1, 5])), (3, 11, accept(path_indices=[4, 2])), (7, 11, accept(path_indices=[8])),
            (10, 11, accept(path_indices=[])), (7, 9, reject("incomplete_tree_size")), (3, 6, reject("incomplete_tree_size")),
        )
    ]

    path_bounds = []
    for i, k, exp in ((0, 62, accept(root_hex=peak62.hex())), (0, 63, reject("path_too_long")),
                      (2, 61, accept(root_hex=cv.included_root(2, nodes[2], siblings[:61]).hex())),
                      (2, 62, reject("path_too_long"))):
        path_bounds.append({"name": f"index-{i}-path-{k}", "index": i, "height_plus_path": cv.index_height(i) + k,
                            "node_hex": nodes[i].hex(), "path_hex": [x.hex() for x in siblings[:k]], "expect": exp})

    # D5: receipts at 394, attributed by verification (ADR-0073, amending D5).
    s3_receipt = bytes.fromhex(mint(3))
    foreign_protected = enc({1: cv.ES256_ALG, 4: FOREIGN.kid, 395: 2})
    foreign_peak = hashlib.sha256((LABEL_PREFIX + "another service's root").encode()).digest()
    foreign = TAG18 + b"\x84" + enc(foreign_protected) + enc({396: {-1: [enc([0, []])]}}) + NIL + enc(
        FOREIGN.sign(cv.sig_structure(foreign_protected, foreign_peak)))
    # Another service's receipt naming the Forestrie sealer's kid: s3's protected header, proof and peak,
    # signed by another key, so only its signature tells it apart.
    sealer_kid_foreign = receipt(ph, [proof(3, path3, s3_ts)], FOREIGN.sign(cv.sig_structure(ph, nodes[6])))
    # Receipts a relayer can append to the unsigned 394 array that no verifier can decode or check: a map
    # key that is an array, and an index that does not fit the 8 bytes of a leaf's position.
    malformed_foreign = TAG18 + b"\x84" + enc(foreign_protected) + b"\xa1\x81\x01\x00" + NIL + enc(
        FOREIGN.sign(cv.sig_structure(foreign_protected, foreign_peak)))
    overflow_index = receipt(ph, [proof(2**64 - 1, [], s3_ts)], SEALER.sign(cv.sig_structure(ph, nodes[6])))
    # A second receipt of s3 from the trusted sealer, its protected header without a kid.
    nokid = peak_receipt_protected(kid=False)
    s3_receipt_nokid = receipt(nokid, [proof(3, path3, s3_ts)], SEALER.sign(cv.sig_structure(nokid, nodes[6])))
    s3_signed = cv.statement_envelope(s3_bytes)

    def transparent(receipts):
        return (TAG18 + b"\x84" + s3_signed["protected"] + enc({394: receipts}) + s3_signed["payload"]
                + s3_signed["signature"])

    grant_inner = hashlib.sha256(cv.inner_preimage(GRANT)).digest()
    grant_protected = enc({1: cv.ES256_ALG, 4: OWNER.kid})
    grant_sig = OWNER.sign(cv.sig_structure(grant_protected, grant_inner))
    grant_receipt = bytes.fromhex(mint(0))

    def grant_artifact(receipts, grant=GRANT, payload=grant_inner, owner_sig=None, fields=None, at_65538=...):
        """`fields` overrides the -65538 map's values, written as given, with no padding. `at_65538`
        replaces the value at -65538 itself, as given; None leaves the label out."""
        grant_map = cv.encode_grant_payload(dict(grant, idtimestamp_hex=by_index[0]["idtimestamp_hex"]))
        if fields:
            grant_map = enc({**cv.cbor_decode(grant_map), **fields})
        unprotected = {-65538: grant_map if at_65538 is ... else at_65538, 394: receipts}
        if at_65538 is None:
            del unprotected[-65538]
        return (TAG18 + b"\x84" + enc(grant_protected) + enc(unprotected) + enc(payload)
                + enc(owner_sig or grant_sig))

    # The grant fields sit in the unprotected header, which nothing signs: they must hash to the signed payload.
    substituted = dict(GRANT, max_height=1001)
    # Fields one byte off their fixed width (keys 1 and 2: 32 bytes, key 3: 8; grant-and-leaf-format.md
    # section 6) that still concatenate to the inner preimage, so the inner hash is unchanged.
    owner32 = cv.pad_left(bytes.fromhex(GRANT["owner_log_id_hex"]), 32)
    flags8 = bytes.fromhex(GRANT["grant_flags_hex"])
    owner_shifted = {2: owner32[:-1], 6: owner32[-1:] + bytes.fromhex(GRANT["grant_data_hex"])}
    # The -65538 value must be a byte string holding the grant map in deterministic form.
    grant_map_bytes = cv.encode_grant_payload(dict(GRANT, idtimestamp_hex=by_index[0]["idtimestamp_hex"]))
    grant_map_decoded = cv.cbor_decode(grant_map_bytes)
    grant_map_unordered = b"\xa6" + b"".join(enc(k) + enc(grant_map_decoded[k]) for k in (6, 5, 4, 3, 2, 1))
    wrong_payload = hashlib.sha256(b"not the inner hash of the grant fields").digest()

    # ADR-0076: a grant's log ids (keys 1 and 2) have a zero high half. Each grant below is otherwise
    # valid: its fields hash to the payload the owner signed, and its receipt verifies, so only that rule
    # refuses it.
    def grant_fields(changes: dict) -> dict:
        """The grant's payload-form fields, keys 1 to 6, with `changes` (key: value) applied."""
        f = {k: v if isinstance(v, int) else bytes(v) for k, v in grant_map_decoded.items()}
        return {**f, **changes}

    def inner_hash(f: dict) -> bytes:
        return hashlib.sha256(f[1] + cv.pad_grant32(f[3]) + cv.u64_be(f[4]) + cv.u64_be(f[5]) + f[2] + f[6]).digest()

    def appended_receipts(digests) -> list:
        """Receipts for entries appended after the log's seven, in order, each with the next idtimestamp:
        each leaf at its node index, proved to its peak in the longer log, the sealer's signature over it."""
        more, at = [bytes.fromhex(e["leaf_hex"]) for e in entries], []
        for n, d in enumerate(digests, len(entries)):
            i = len(cv.mmr_nodes(more))
            more.append(cv.leaf_value(i, ts_for(n), d))
            at.append((i, ts_for(n)))
        more_nodes = cv.mmr_nodes(more)
        out = []
        for i, ts in at:
            path = [more_nodes[k] for k in cv.inclusion_proof_path(i, len(more_nodes) - 1)]
            peak = cv.included_root(i, more_nodes[i], path)
            out.append(receipt(ph, [proof(i, path, ts)], SEALER.sign(cv.sig_structure(ph, peak))))
        return out

    def owner_signed(f: dict, receipt_bytes: bytes) -> bytes:
        """A Forestrie-Grant over fields `f`: the payload their inner hash, signed by the owner."""
        payload = inner_hash(f)
        return grant_artifact([receipt_bytes], payload=payload, fields=f,
                              owner_sig=OWNER.sign(cv.sig_structure(grant_protected, payload)))

    log_id32 = cv.pad_left(bytes.fromhex(GRANT["log_id_hex"]), 32)
    high_log_id = grant_fields({1: b"\x01" + log_id32[1:]})
    high_owner_log_id = grant_fields({2: b"\x01" + owner32[1:]})
    # The last high byte: a check of bytes 0 to 14, or of byte 0 alone, accepts these.
    last_high_log_id = grant_fields({1: log_id32[:15] + b"\x01" + log_id32[16:]})
    last_high_owner_log_id = grant_fields({2: owner32[:15] + b"\x01" + owner32[16:]})
    # The strict side: a UUID whose first byte, byte 16 of key 1, is non-zero (every real v4 or v7 UUID's
    # is, almost always). A check that refuses byte 16 as well, such as `>> 120 == 0` or bytes 0 to 16, fails it.
    uuid_ff_log_id = grant_fields({1: log_id32[:16] + b"\xff" + log_id32[17:]})

    # A statement whose data-hash input (D2) is a grant's inner preimage (D3): its payload puts the zero
    # high 24 bytes of the widened flags at preimage bytes 32 to 55, then the grant's flags, bounds and
    # ownerLogId (high half zero), so the grant read from that input differs from a valid one in key 1,
    # which begins d2 84, and in key 6, which is the statement's signature item. The two share an entry-digest, so one leaf and one receipt.
    colliding_protected = enc({1: cv.ES256_ALG, 4: SIGNER.kid})
    at = len(TAG18 + b"\x84" + enc(colliding_protected) + b"\xa0") + 2  # the payload's head is 2 bytes
    colliding_payload = (b"\x00" * (32 - at) + b"\x00" * 24 + flags8 + cv.u64_be(GRANT["max_height"])
                         + cv.u64_be(GRANT["min_growth"]) + owner32)
    assert 24 <= len(colliding_payload) < 256
    colliding = sign1(colliding_protected, colliding_payload, SIGNER, tagged=True)
    preimage = cv.data_hash_input(cv.statement_envelope(colliding))
    colliding_grant = grant_fields({1: preimage[:32], 3: preimage[56:64], 4: int.from_bytes(preimage[64:72], "big"),
                                    5: int.from_bytes(preimage[72:80], "big"), 2: preimage[80:112], 6: preimage[112:]})
    colliding_digest = cv.statement_entry_digest(colliding)
    assert preimage[:2] == b"\xd2\x84" and not any(preimage[32:56]) and not any(colliding_grant[2][:16])
    assert inner_hash(colliding_grant) == colliding_digest

    (high_log_id_receipt, high_owner_log_id_receipt, colliding_receipt, last_high_log_id_receipt,
     last_high_owner_log_id_receipt, uuid_ff_log_id_receipt) = appended_receipts(
        [inner_hash(high_log_id), inner_hash(high_owner_log_id), colliding_digest,
         inner_hash(last_high_log_id), inner_hash(last_high_owner_log_id), inner_hash(uuid_ff_log_id)])
    colliding_signed = cv.statement_envelope(colliding)

    transparent_statements = [
        ("accept/statement-one-receipt", "statement", transparent([s3_receipt]),
         accept(receipt_index=0, entry_digest_hex=s3["entry_digest_hex"]),
         "the statement at index 3, tagged, with its receipt at 394; the entry-digest is the data-hash, which "
         "replaces the unprotected header (D2)"),
        ("accept/statement-foreign-receipt-first", "statement", transparent([foreign, s3_receipt]),
         accept(receipt_index=1, entry_digest_hex=s3["entry_digest_hex"]),
         "another service's receipt (vds 2, its own key id) first, the Forestrie receipt second: a statement "
         "that is neither a Forestrie-Grant nor minted by a Forestrie registration service may carry several "
         "receipts; the verifier verifies each under the trust root it holds, exactly one must verify, and "
         "receipts that do not verify are ignored (ADR-0073, amending ADR-0072 D5)"),
        ("accept/statement-foreign-receipt-with-sealer-kid", "statement",
         transparent([sealer_kid_foreign, s3_receipt]),
         accept(receipt_index=1, entry_digest_hex=s3["entry_digest_hex"]),
         "another service's receipt carrying the Forestrie sealer's kid, with the protected header, proof and "
         "peak of the Forestrie receipt but signed by its own key, first; the Forestrie receipt second: the kid "
         "decides nothing, the first does not verify under the trust root and is ignored (ADR-0073)"),
        ("accept/statement-malformed-foreign-receipt-first", "statement",
         transparent([malformed_foreign, s3_receipt]),
         accept(receipt_index=1, entry_digest_hex=s3["entry_digest_hex"]),
         "a receipt that cannot be decoded (a map key that is an array in its unprotected header) first, the "
         "Forestrie receipt second: it does not verify, so it is ignored, and a verifier that fails closed on "
         "it can be griefed by whoever appends one to the unsigned array (ADR-0073)"),
        ("accept/statement-overflow-index-receipt-first", "statement",
         transparent([overflow_index, s3_receipt]),
         accept(receipt_index=1, entry_digest_hex=s3["entry_digest_hex"]),
         "a receipt with the Forestrie header whose inclusion proof names index 2^64-1, which does not fit "
         "the 8 bytes of a leaf's position, first; the Forestrie receipt second: it does not verify and is "
         "ignored (ADR-0073)"),
        ("accept/statement-receipt-and-its-high-s-twin", "statement",
         transparent([s3_receipt, bytes.fromhex(mint(3, sig=high_s(peak_sigs[6])))]),
         accept(receipt_index=0, entry_digest_hex=s3["entry_digest_hex"]),
         "the Forestrie receipt and, second, the same receipt with its signature's high-s twin, which anyone "
         "can compute and append to the unsigned array: the twin is refused as signature_malleable and so "
         "ignored, exactly one receipt verifies, and a verifier that checks only 0 < s < n counts two"),
        ("reject/statement-foreign-receipt-only", "statement", transparent([foreign]), reject("receipt_count"),
         "another service's receipt alone: no receipt verifies under the trust root (ADR-0073)"),
        ("reject/statement-two-receipts-verify", "statement", transparent([s3_receipt, s3_receipt_nokid]),
         reject("receipt_count"),
         "two receipts of the statement at index 3, both signed by the trusted sealer, the second without a kid: "
         "both verify under the trust root, and exactly one must (ADR-0073)"),
        ("reject/statement-minted-two-receipts", "statement", transparent([s3_receipt, foreign]),
         reject("receipt_count"),
         "the statement at index 3 as an artifact a Forestrie registration service minted, carrying the "
         "Forestrie receipt and another service's: a minted artifact carries exactly one receipt, so it is "
         "refused although exactly one receipt verifies, which would accept it were it a third-party "
         "statement (ADR-0073 points 1 and 2)"),
        ("accept/grant-one-receipt", "grant", grant_artifact([grant_receipt]),
         accept(receipt_index=0, entry_digest_hex=by_index[0]["entry_digest_hex"]),
         "a Forestrie-Grant: the grant's payload form at -65538, its one receipt at 394, no -65537; the "
         "entry-digest is the inner hash (D3)"),
        ("reject/grant-two-receipts", "grant", grant_artifact([grant_receipt, foreign]), reject("receipt_count"),
         "a Forestrie-Grant carrying a second receipt: a Forestrie-Grant carries exactly one (D5, ADR-0073)"),
        ("reject/grant-receipt-high-s", "grant",
         grant_artifact([bytes.fromhex(mint(0, sig=high_s(peak_sigs[peak_of(0)])))]),
         reject("signature_malleable"),
         "a Forestrie-Grant whose one receipt carries its signature's high-s twin: the count is one, so it "
         "passes, and the receipt's own reason is reported. Unlike the owner's signature, a receipt's is held "
         "to low-s (ADR-0045, amendment of 2026-11-10)"),
        ("reject/grant-fields-substituted", "grant", grant_artifact([grant_receipt], grant=substituted),
         reject("grant_payload_mismatch"),
         "the -65538 fields changed (max_height 1001), the payload, owner signature and receipt as they were: the "
         "fields do not hash to the signed payload, so a verifier that takes the entry-digest from the payload "
         "would accept grant fields the owner never signed"),
        ("reject/grant-owner-log-id-31-bytes", "grant", grant_artifact([grant_receipt], fields=owner_shifted),
         reject("grant_payload_mismatch"),
         "ownerLogId (key 2) of 31 bytes, its last byte moved to the front of grantData (key 6): the fields "
         "concatenate to the same inner preimage, so the inner hash, the payload and the owner's signature are "
         "unchanged; key 2 must be exactly 32 bytes, or a verifier accepts grant fields the owner never signed"),
        ("reject/grant-flags-9-bytes", "grant", grant_artifact([grant_receipt], fields={3: b"\xff" + flags8}),
         reject("grant_payload_mismatch"),
         "grant flags (key 3) of 9 bytes, 0xff before the 8 signed: a verifier that keeps the last 8 when it pads "
         "to 32 reproduces the inner hash; key 3 must be exactly 8 bytes, and padding never truncates"),
        ("reject/grant-flags-7-bytes", "grant", grant_artifact([grant_receipt], fields={3: flags8[1:]}),
         reject("grant_payload_mismatch"),
         "grant flags (key 3) of 7 bytes, the leading zero dropped: left-padding to 32 reproduces the inner "
         "hash, but key 3 must be exactly 8 bytes"),
        ("reject/grant-65538-absent", "grant", grant_artifact([grant_receipt], at_65538=None),
         reject("grant_payload_mismatch"),
         "no -65538 at all: the fields the entry-digest is recomputed from are missing, so there is no "
         "verdict to compute from them; refused, not an error"),
        ("reject/grant-65538-not-a-byte-string", "grant",
         grant_artifact([grant_receipt], at_65538=cv.cbor_decode(grant_map_bytes)),
         reject("grant_payload_mismatch"),
         "-65538 holds the grant map itself, not a byte string wrapping it: the container must be a byte "
         "string"),
        ("reject/grant-65538-array-of-integers", "grant",
         grant_artifact([grant_receipt], at_65538=list(grant_map_bytes)), reject("grant_payload_mismatch"),
         "-65538 written as an array of the map bytes' values, which bytes() turns back into the same "
         "bytes: a verifier that converts the value instead of requiring a byte string accepts it"),
        ("reject/grant-65538-keys-out-of-order", "grant",
         grant_artifact([grant_receipt], at_65538=grant_map_unordered), reject("grant_payload_mismatch"),
         "-65538 a byte string whose map holds the right fields with keys 6 to 1, not in deterministic "
         "order: it does not decode as the strict form the grant payload is written in"),
        ("reject/grant-65538-deeply-nested", "grant",
         grant_artifact([grant_receipt], at_65538=b"\x81" * 2000 + b"\x00"), reject("grant_payload_mismatch"),
         "-65538 a byte string holding 2000 arrays nested in one another, which admission accepts as it never "
         "reads inside it: it does not decode as the grant payload, and the verdict refuses it rather than "
         "failing on it"),
        ("reject/statement-unprotected-label-invalid-utf8", "statement",
         TAG18 + b"\x84" + s3_signed["protected"] + b"\xa2" + enc(394) + enc([s3_receipt]) + enc(-70000)
         + b"\x62\xff\xfe" + s3_signed["payload"] + s3_signed["signature"],
         reject("envelope_malformed"),
         "the statement at index 3 with its receipt at 394 and, beside it, a text string that is not UTF-8 "
         "under -70000: admission accepts the header, as it never decodes its text; a verifier reading the "
         "header for 394 refuses what it cannot read rather than failing on it"),
        ("reject/grant-payload-not-inner-hash", "grant",
         grant_artifact([grant_receipt], payload=wrong_payload,
                        owner_sig=OWNER.sign(cv.sig_structure(grant_protected, wrong_payload))),
         reject("grant_payload_mismatch"),
         "a payload that is not the inner hash of the -65538 fields, validly signed by the owner: a verifier "
         "that recomputes the digest from the fields and never compares the payload would accept it"),
        ("accept/grant-owner-signature-high-s", "grant",
         grant_artifact([grant_receipt], owner_sig=high_s(grant_sig)),
         accept(receipt_index=0, entry_digest_hex=by_index[0]["entry_digest_hex"]),
         "the owner's signature replaced by its high-s twin (r, n - s), which verifies as ECDSA: accepted, as a "
         "grant's leaf binds its fields (the inner hash), not the owner's signature, so the twin changes neither "
         "the leaf nor any receipt count; the low-s rule is the receipts' (ADR-0045, amendment of "
         "2026-11-10; checkpoints-and-receipts.md section 4)"),
        ("reject/grant-owner-signature", "grant",
         grant_artifact([grant_receipt], owner_sig=OWNER.sign(cv.sig_structure(grant_protected, wrong_payload))),
         reject("signature_invalid"),
         "the fields hash to the payload, but the owner's signature is over another payload"),
        ("reject/grant-log-id-high-byte-01", "grant", owner_signed(high_log_id, high_log_id_receipt),
         reject("grant_payload_mismatch"),
         "logId (key 1) with 01 as its first byte, the UUID in its low 16 bytes as before; the payload is the "
         "inner hash of these fields, signed by the owner, and the receipt verifies (the leaf appended after "
         "the log's seven): a grant log id's high 16 bytes are zero (ADR-0076), so a verifier that checks only "
         "the width accepts it, and decodes it to the UUID of accept/grant-one-receipt"),
        ("reject/grant-owner-log-id-high-byte-01", "grant", owner_signed(high_owner_log_id, high_owner_log_id_receipt),
         reject("grant_payload_mismatch"),
         "ownerLogId (key 2) with 01 as its first byte, otherwise as reject/grant-log-id-high-byte-01: key 2 "
         "sits mid-preimage, so it cannot make a collision, but the rule covers it so that each log id has one "
         "wire form, and two signed grants never decode to the same fields (ADR-0076)"),
        ("reject/grant-log-id-last-high-byte-01", "grant", owner_signed(last_high_log_id, last_high_log_id_receipt),
         reject("grant_payload_mismatch"),
         "logId (key 1) with 01 as byte 15, the last of its high 16, and zero elsewhere in the high half: a "
         "verifier that checks only byte 0, or only bytes 0 to 14, accepts it, and decodes it to the UUID of "
         "accept/grant-one-receipt (ADR-0076)"),
        ("reject/grant-owner-log-id-last-high-byte-01", "grant",
         owner_signed(last_high_owner_log_id, last_high_owner_log_id_receipt),
         reject("grant_payload_mismatch"),
         "ownerLogId (key 2) with 01 as byte 15, otherwise as reject/grant-log-id-last-high-byte-01: the same "
         "over-lenient check on key 2 accepts it (ADR-0076)"),
        ("accept/grant-log-id-uuid-first-byte-ff", "grant", owner_signed(uuid_ff_log_id, uuid_ff_log_id_receipt),
         accept(receipt_index=0, entry_digest_hex=inner_hash(uuid_ff_log_id).hex()),
         "logId (key 1) whose high 16 bytes are zero and whose UUID begins ff, so byte 16 is ff: the payload is "
         "the inner hash of these fields, signed by the owner, and the receipt verifies (the leaf appended "
         "after the log's seven). The rule refuses only the high 16 bytes (ADR-0076), so a check that also "
         "refuses byte 16, such as logId >> 120 == 0 or bytes 0 to 16, refuses this grant and nearly every "
         "real one"),
        ("accept/statement-colliding-with-a-grant", "statement",
         TAG18 + b"\x84" + colliding_signed["protected"] + enc({394: [colliding_receipt]}) + colliding_signed["payload"]
         + colliding_signed["signature"],
         accept(receipt_index=0, entry_digest_hex=colliding_digest.hex()),
         "a statement signed by statement_signer, appended after the log's seven, with its receipt at 394: "
         "its payload is crafted so that its data-hash input is also a grant's inner preimage "
         "(reject/grant-colliding-with-a-statement). As a statement it is valid and accepted"),
        ("reject/grant-colliding-with-a-statement", "grant", owner_signed(colliding_grant, colliding_receipt),
         reject("grant_payload_mismatch"),
         "a grant whose inner preimage is byte for byte the data-hash input of "
         "accept/statement-colliding-with-a-grant, so its entry-digest is that statement's and the statement's "
         "receipt is its receipt: logId (key 1) begins d2 84, and ownerLogId, the flags and the bounds are the "
         "grant's; grantData is the statement's signature item. The owner's signature over the payload is valid, so only the zero high half rule (ADR-0076, "
         "amending ADR-0072 D3) refuses it; without that rule, a statement's receipt proves a grant"),
    ]

    return {
        "version": 1,
        "description": "Forestrie's known answers for draft-ietf-scitt-receipts-mmr-profile-01 (ADR-0072): leaf "
                       "values, ts-leaf-data, entry-digests under the strict envelope, a log with its checkpoint "
                       "and peak receipts, receipts of inclusion and their refusals, the 62 bound, inclusion paths "
                       "against complete sizes, and receipts at 394.",
        "generator": "scripts/gen-mmr-profile-01-vectors.py",
        "conventions": {
            "hex": "unprefixed lowercase",
            "leaf": "sha256(0x00 || BE8(mmr_index + 1) || sha256(ts-leaf-data) || entry-digest) (draft -01 section 4.3)",
            "ts_leaf_data": "0x01 || idtimestamp (8 bytes, big-endian) for every Forestrie leaf (D1)",
            "entry_digest": "a statement's: sha256(0xd2 0x84 || protected || 0xa0 || payload || signature), each "
                            "element as submitted, head included (D2); a grant's: its inner hash (D3)",
            "receipt": "tag 18 [bstr(protected), {396: {-1: [bstr .cbor [index, path, ? ts-leaf-data]]}}, nil, "
                       "bstr(signature)], protected {1: -7, 4: kid, 395: 3}, signed over the peak as the detached "
                       "payload (D9, D10)",
            "es256": "ECDSA P-256 over sha256(Sig_structure), r || s, low s, RFC 6979 so the bytes reproduce",
            "verdict": "accept, or reject with a stable reason string that each language maps to its own error",
        },
        "keys": {"sealer": SEALER.json(), "statement_signer": SIGNER.json(), "grant_owner": OWNER.json(),
                 "another_service": FOREIGN.json(), "endorsement_root": ENDORSEMENT_ROOT.json()},
        "leaf_values": leaf_values(),
        "ts_leaf_data": ts_leaf_data_rows(),
        "statements": statements(),
        "log": {
            "note": "seven leaves: a grant, then six statements signed by statement_signer; MMR(11), peaks 6, 9 "
                    "and 10, the last a leaf",
            "entries": entries,
            "size": size,
            "nodes_hex": [x.hex() for x in nodes],
            "accumulator": {"peak_indices": pk, "peaks_hex": [x.hex() for x in accumulator]},
        },
        "checkpoint": {
            "note": "the receipt of consistency from the empty tree to size 11, carrying the peak receipts at -65931 "
                    "in accumulator order",
            "receipt_hex": checkpoint.hex(),
        },
        "peak_receipts": peak_receipts,
        "inclusion_receipts": [{"name": n, "entry": e, "receipt_hex": r, "expect": x, "note": note,
                                **({"peak_index": PEAK_RECEIPT_ROWS[n]} if n in PEAK_RECEIPT_ROWS else {})}
                               for n, e, r, x, note in inclusion],
        "inclusion_paths": inclusion_paths,
        "path_bounds": path_bounds,
        "transparent_statements": [dict({"name": n, "kind": k},
                                        **({"minted": n in MINTED_STATEMENTS} if k == "statement" else {}),
                                        transparent_statement_hex=b.hex(), expect=x, note=note)
                                   for n, k, b, x, note in transparent_statements],
    }


# Statement rows that model an artifact a Forestrie registration service minted (ADR-0073 point 1): it
# carries exactly one receipt. Every other statement row models a third-party statement (point 2).
MINTED_STATEMENTS = {"reject/statement-minted-two-receipts"}


def leaf_vectors():
    """The grant leaf vectors: inputs and inner hash as frozen, each given a node index, its ts-leaf-data
    and the -01 leaf (D1, D3)."""
    path = os.path.join(FIXTURES, "leaf_vectors.json")
    with open(path, encoding="utf-8") as f:
        rows = json.load(f)
    out = []
    for v, i in zip(rows, (0, 7, 4294967295)):
        inner = hashlib.sha256(cv.inner_preimage(v)).digest()
        ts = cv.forestrie_ts_leaf_data(cv.pad_left(bytes.fromhex(v["idtimestamp_hex"]), 8))
        keep = {k: v[k] for k in ("description", "idtimestamp_hex", "log_id_hex", "grant_flags_hex", "max_height",
                                  "min_growth", "owner_log_id_hex", "grant_data_hex")}
        out.append(dict(keep, expected_inner_hex=inner.hex(), mmr_index=i, ts_leaf_data_hex=ts.hex(),
                        expected_leaf_hex=cv.leaf_value(i, ts, inner).hex()))
    return out


FIXTURE_BUILDERS = {
    "mmr-profile-01.json": fixture,
    "leaf_vectors.json": leaf_vectors,
}


def main() -> int:
    check = "--check" in sys.argv[1:]
    changed = 0
    for name, build in FIXTURE_BUILDERS.items():
        text = json.dumps(build(), indent=2, ensure_ascii=False) + "\n"
        path = os.path.join(FIXTURES, name)
        old = open(path, encoding="utf-8").read() if os.path.exists(path) else None
        if old != text:
            changed += 1
            if check:
                print(f"{name}: would change")
            else:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
                print(f"{name}: written")
    if check:
        print(f"{'FAIL' if changed else 'OK'}: {changed} fixture(s) differ from what the generator writes")
        return 1 if changed else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
