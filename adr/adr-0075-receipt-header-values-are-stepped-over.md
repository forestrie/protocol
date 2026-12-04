---
id: adr-0075-receipt-header-values-are-stepped-over
title: Receipt header values are stepped over, not checked
status: accepted
created: 2026-12-02
updated: 2026-12-02
categories: [WIRE-FORMAT, VERIFICATION, UNIVOCITY, PROTOCOL]
amends: [adr-0072-mmr-profile-01-adoption]
refs:
  - "https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-mmr-profile-01#section-8"
  - "https://github.com/ietf-wg-scitt/draft-ietf-scitt-receipts-mmr-profile"
  - "https://www.rfc-editor.org/rfc/rfc9052.html#section-9"
  - "https://www.rfc-editor.org/rfc/rfc9942.html"
  - "https://www.rfc-editor.org/rfc/rfc9943.html#section-6"
  - "https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-ccf-profile-06#section-3.1"
  - "https://www.rfc-editor.org/rfc/rfc8949.html#section-4.1"
---

# ADR-0075: Receipt header values are stepped over, not checked

A Forestrie verifier keeps -01's strict rule for a receipt's protected
header map and its labels. It stops checking how the values of labels it
does not read are encoded. This amends decision D6 of
[ADR-0072](./adr-0072-mmr-profile-01-adoption.md). It took effect with the
matching change to COSE Receipts for MMRs (see
[When it takes effect](#when-it-takes-effect)).

## Context

ADR-0072 D6 adopts -01 §8: a receipt's protected header is core
deterministic CBOR (RFC 8949 §4.2.1). A verifier checks the value of every
label it does not read, at every depth, for:

- shortest-form heads and definite lengths;
- map keys in bytewise order;
- floats in their shortest form;
- valid UTF-8, which is Forestrie's own addition;
- a nesting depth of at most 16.

-01's rule has two parts, and they cost a verifier differently.

- **The label rule pays for itself.** Labels sit in shortest form and in
  bytewise order, under a definite, shortest-form map head. A verifier
  then meets the duplicate-label prohibition of RFC 9052 §9 by checking
  that each label's encoding is greater than the last. That takes one
  pass, constant memory and a raw byte comparison. Without the rule, it
  would decode each label to a value and compare it with every earlier
  one, or keep a set.
- **The value rule only costs.** It makes a verifier validate values it
  never reads.
  - COSE applies deterministic encoding only to `Sig_structure`,
    `Enc_structure` and `MAC_structure` (RFC 9052 §9).
  - COSE Receipts (RFC 9942), SCITT (RFC 9943) and the CCF profile
    (draft-ietf-scitt-receipts-ccf-profile-06, §3.1) add no encoding
    rule for header values.
  - All four ask a verifier only to step over a value it does not read.

The univocity contract pays that cost. It verifies a receipt's header on
every checkpoint publish, and it is built to need no general-purpose CBOR
decoder. D6 is the one accepted decision that grows its CBOR logic.

RFC 9943 §6 requires CWT Claims (label 15) in every receipt's protected
header: a map holding `iss` and `sub` text strings. Once Forestrie's
receipts carry it, D6 has the contract validate that whole map on every
publish, including a per-byte UTF-8 check of each string.

The change the working group took for draft -02 of COSE Receipts for MMRs
keeps the label rule. The map head and its labels have definite lengths
and arguments of the minimum length, as RFC 9052 §9 requires of the
structures it covers, and the labels are in bytewise order. It drops every
rule on the values:

- a value need only be well-formed CBOR;
- a verifier reads the value of a label it recognises by value, whatever
  its encoding;
- it steps over the value of a label it does not recognise, neither
  checking nor relying on anything in it.

## Decision

### D1 — The value of an unread label is stepped over (amends ADR-0072 D6.3)

A verifier steps over the value of a protected header label it does not
read. It checks only two things:

- **Well-formed.** The value is well-formed CBOR (RFC 8949 §3 and
  Appendix F). Each of these is `malformed`:
  - reserved additional information (28 to 30);
  - additional information 31 on an integer, a negative integer or a
    tag;
  - a break code that does not close an open indefinite-length string,
    array or map;
  - an indefinite-length map with an odd number of items at its break;
  - a chunk of an indefinite-length string that is not a definite-length
    string of the same major type;
  - a two-byte simple value below 32.

  An item or a missing break that runs past the end of the header is
  `truncated`. A chunk's major type, and whether it is indefinite, are
  checked from its first byte, before its head is read, as D2 checks the
  header's and each label's. So a chunk of the wrong type is `malformed`
  even when its head runs past the end of the header.
- **Bounded depth.** Nothing nests deeper than 16, counting as ADR-0072
  D6 counts it: the label's value is depth 0 (`nesting_too_deep`). An
  indefinite-length array or map counts as its definite form does. The
  chunks of an indefinite-length string are part of the string and add no
  depth.

It does not check:

- whether lengths are definite;
- that heads are in shortest form;
- the form of a float or of a NaN;
- the order of a nested map's keys, or whether one repeats;
- that text is valid UTF-8.

A tag's content is stepped over as an item, as anything else is.

### D2 — The map and its labels stay strict (amends ADR-0072 D6.2)

- **The map.** The header's major type is checked from its first byte,
  before its head is read. A header that is not a map is `malformed`,
  whatever its head holds. The map's head is definite and in shortest
  form, and the map fills the protected byte string. A zero-length
  header, `h''`, is the empty map (RFC 9052 §3), so it fails as `a0`
  does, with `vds_unsupported`.
- **Its labels.**
  - A label's major type is checked from its first byte, before its head
    is read. A label that is neither an integer nor a text string is
    `label_type`, whatever its head holds.
  - Each is in shortest form, and is either an integer within int64 or a
    text string. A text label has a definite length
    (`indefinite_length`).
  - They strictly increase in bytewise order, so none repeats.
  - A text label is compared by its bytes and is not checked as UTF-8.
    It cannot match a label a verifier reads.
- **`crit`** is read as D3 says.

Type comes before the head so that every verifier gives one header one
reason. A reader that took the head first would call a header of `9f ff`
`indefinite_length`, and a label of `ff` `malformed`.

### D3 — A value the verifier reads is read by value (amends ADR-0072 D6.4)

The type rules for `alg`, `vds`, `tree-size-2` and `crit` stand. For
example, `vds` and `tree-size-2` are unsigned integers, and a float or a
tag in their place is refused as today. `alg` is an integer, so -7.0 as
a half float (`f9c700`) is not ES256. A read value's head need not be in
shortest form: `tree-size-2` written `1a00000008` is 8.

A verifier steps over every label's value as D1 says, a value it reads
included, before it reads any value under its type rules. So a `crit` or
`vds` nested 17 deep is `nesting_too_deep`, and a malformed one is
`malformed`, whatever its type rule would say.

`crit` may be an indefinite-length array, and each integer label in it is
read by value. A text string in `crit` names a label no Forestrie verifier
implements, so the receipt is refused (`crit_unsupported`) without the
string being compared with the header's labels.

### D4 — What Forestrie emits does not change

D6.1's encode side stands: every format Forestrie defines or emits is core
deterministic CBOR.

- **Headers keep their bytes.** ES256 at size 8 is still
  `a3012619018b033a0001018c08`.
- **Proof structures stay deterministic.** The `vdp` map and the
  inclusion and consistency proofs consume exactly their bytes, as
  ADR-0066 D9 and ADR-0072 D10 define them.
- **Statements are unaffected.** A Signed Statement's protected header
  stays under ADR-0074 D1, which is enforced off-chain.

### D5 — Duplicate keys inside an unread value are not looked for

RFC 9052 §9 forbids an application to parse and process a message that
uses a label twice as a key in a single map. A value the verifier steps
over is neither parsed nor processed. Looking for duplicates in it would
need memory for every key, which is the cost the label rule exists to
avoid.

### D6 — Every Forestrie verifier applies the same rule

These verifiers step over values identically, against one set of vectors:

- the reference;
- the Go verifier;
- the TypeScript verifier;
- the univocity contract.

Rule P16's reason stands: verifiers that disagree let the contract anchor
a checkpoint that a replica cannot re-verify. Fewer checks make agreement
easier.

### D7 — Rule P16 is redefined

P16 keeps its encode side and its scope. Its verifier clause becomes: a
verifier skips a protected header label it does not read, whatever its
type, checking only that the value is well-formed and nests at most 16
deep, and it honours `crit`. This redefines a rule,
so `rules/platform.md` becomes version 3.0.0.

### When it takes effect

The working group's copy of COSE Receipts for MMRs
([source](https://github.com/ietf-wg-scitt/draft-ietf-scitt-receipts-mmr-profile))
took the matching change on 2026-12-02, and this ADR took effect with it.
Draft -01, as published, keeps the stricter rule. Every header Forestrie
emits meets both (D4).

## Consequences

Positive:

- **The contract shrinks, and so does its per-publish work.**
  - The header parser's skip checks structure only.
  - Its shortest-form checks on values, its float-form checks and its
    UTF-8 validator go. Today they serve only the skip of unread values.
    Break handling, which is smaller, comes in (see the negatives).
  - The skip of nested values is still one iterative pass with a fixed
    16-entry stack, no allocation and no value decoding.
  - A header with no unread label costs what it costs today.
  - CWT Claims costs one step per item, not one check per byte.
- **Closer to the standards.** Forestrie's verifiers come closer to COSE,
  COSE Receipts, SCITT and the CCF profile. They accept receipts whose
  unread values come from any COSE or CWT encoder.
- **Nothing breaks.** The change only relaxes: every receipt a Forestrie
  verifier accepts today is still accepted, and no byte Forestrie emits
  changes.
- **Less to agree on.** Four implementations share fewer rules.

Negative and accepted:

- **The contract handles indefinite lengths.** Its skip learns the
  break code and the rules of D1. A Foundry sketch under univocity's
  compiler settings measured about 28 more lines, 367 more bytes of
  bytecode and 1,400 to 1,900 more gas to step over a typical CWT Claims
  map. A header with no unread label, such as every header Forestrie
  emits today, costs nothing more.
- **Twenty-eight KAT-39 verdicts change from reject to accept:**
  - **Floats:** `reject/mt7-single-float-1.0`, `reject/mt7-double-float-1.0`,
    `reject/mt7-double-100000`, `reject/mt7-double-nan`,
    `reject/mt7-half-nan-payload`, `reject/mt7-half-nan-negative`,
    `reject/nested-half-signalling-nan`, `reject/mt7-single-subnormal-half`,
    `reject/mt7-single-inf`, `reject/mt7-double-inf`,
    `reject/nested-single-float-1.0`.
  - **Heads inside values:** `reject/nested-non-shortest-int`,
    `reject/array-count-not-shortest`, `reject/map-count-not-shortest`,
    `reject/bstr-length-not-shortest`, `reject/tstr-length-not-shortest`,
    `reject/negative-int-not-shortest`, `reject/tag-head-not-shortest`.
  - **Indefinite lengths inside values:** `reject/indefinite-bstr`,
    `reject/indefinite-tstr`, `reject/nested-indefinite-array`.
  - **Read values (D3):** `reject/non-shortest-value-4-byte`,
    `reject/non-shortest-value-1-byte`.
  - **Nested maps (D5):** `reject/nested-map-key-order`,
    `reject/nested-duplicate-key`.
  - **UTF-8:** `reject/nested-invalid-utf8`,
    `reject/invalid-utf8-under-unread-label`,
    `reject/text-label-invalid-utf8`.

  Every other KAT-39 row keeps its verdict, among them the rows on:
  - the map head, `reject/indefinite-map` included;
  - label order, form and type;
  - depth 17;
  - well-formedness.

  Each is renamed for its verdict: `reject/` becomes `skip/`, or `read/`
  for the two rows on `tree-size-2`. `invalid_utf8` is no longer a receipt
  reason.
- **A MAJOR rules version.** Every repository re-pins `rules-v3.0.0`.
- **Every verifier built under D6 relaxes.** That covers the reference,
  the Go and TypeScript protected header decoders, and the contract's
  parser.
- **The depth limit stays Forestrie's own.** Forestrie's limit of 16 stays
  a restriction beyond the draft, as it is under D6.

## Alternatives Considered

- **Keep D6, bounded and measured.** Rejected: it validates what no
  verifier reads, and its cost grows with every value a receipt carries,
  CWT Claims first.
- **Keep definite lengths inside values.** This would spare every
  verifier the break code and its edge cases, each of which needs a
  vector. Rejected:
  - It is a rule about values no verifier reads, which COSE, COSE
    Receipts, SCITT and the CCF profile do not have. RFC 8949 §4.1 prefers
    definite lengths but does not require them, and RFC 9052 §9 requires
    them only of the structures it covers.
  - A verifier would still inspect every head of every unread value for
    its length form, which is the kind of check this ADR removes.
  - The break handling it saves is small, and only a receipt that carries
    an unread value pays for it.
- **Drop the label rule too, as COSE alone allows.** Rejected: duplicate
  detection would need labels decoded to values and compared with every
  earlier one, or a set in memory, and code for non-shortest labels.
- **Relax only the contract.** Rejected by P16: a contract laxer than its
  replicas anchors checkpoints they refuse.
- **Keep UTF-8 for text labels.** Rejected: a label no verifier reads
  cannot match one it does, and the check costs a pass over the label's
  bytes.

## Implementation

1. **Spec.** Rewrite `spec/checkpoints-and-receipts.md` in two places:
   - §1.3's paragraph on unread labels;
   - the reason table, where `shortest_form`, `key_order`,
     `duplicate_key` and `indefinite_length` now apply to the map and its
     labels, and `invalid_utf8` goes.
2. **Vectors.**
   - Flip the twenty-eight KAT-39 rows.
   - Add accepted rows for:
     - a CWT Claims map under label 15 whose keys are out of order;
     - a non-shortest `vds`;
     - an indefinite-length map, and an indefinite-length string of no
       chunks, under an unread label;
     - indefinite-length arrays sixteen deep;
     - `crit` as an indefinite-length array.
   - Add refused rows for:
     - indefinite-length arrays seventeen deep (`nesting_too_deep`);
     - under an unread label, each `malformed` case of D1 that no row
       covers yet: a break with nothing open, an odd map at its break, a
       chunk of the wrong type, an indefinite chunk, and additional
       information 31 on an integer and on a tag;
     - a header that ends before a break (`truncated`);
     - an indefinite-length text label (`indefinite_length`);
     - a text string in `crit` (`crit_unsupported`).
3. **Reference.** `scripts/check-vectors.py` gains a skip separate from
   `d6_item`, which still checks the proof structures. The skip handles
   indefinite lengths; `d6_item` still refuses them.
4. **Rules.** Redefine `rules/platform.md` P16 and tag `rules-v3.0.0`.
5. **Verifiers.** Relax the Go and TypeScript protected header decoders
   and the univocity header parser to D1 to D3.

## References

- [ADR-0072](./adr-0072-mmr-profile-01-adoption.md) D6, D10 · [ADR-0066](./adr-0066-sec-signed-checkpoint-size.md) D9 · [ADR-0074](./adr-0074-strict-statement-protected-headers-and-the-scope-of-low-s.md) D1
- [rules/platform.md](../rules/platform.md) P16 · [spec/checkpoints-and-receipts.md](../spec/checkpoints-and-receipts.md) §1.3
- [COSE Receipts for MMRs, draft -01, §8](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-mmr-profile-01#section-8)
- [RFC 9052 §9](https://www.rfc-editor.org/rfc/rfc9052.html#section-9) · [RFC 9942](https://www.rfc-editor.org/rfc/rfc9942.html) · [RFC 9943 §6](https://www.rfc-editor.org/rfc/rfc9943.html#section-6) · [RFC 8949 §4.1](https://www.rfc-editor.org/rfc/rfc8949.html#section-4.1)
- [CCF profile, draft -06, §3.1](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-ccf-profile-06#section-3.1)
