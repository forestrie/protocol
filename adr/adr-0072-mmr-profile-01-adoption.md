---
id: adr-0072-mmr-profile-01-adoption
title: "Forestrie adopts COSE Receipts for MMRs, draft -01"
status: accepted
created: 2026-11-29
updated: 2026-12-01
categories: [WIRE-FORMAT, VERIFICATION, CHECKPOINTS, ADMISSION, UNIVOCITY, ARBOR, CANOPY, PROTOCOL]
amends: [adr-0045-receipt-verify-offline-contract, adr-0065-endorsed-session-key-admission, adr-0066-sec-signed-checkpoint-size]
supersedes: [adr-0068-checkpoint-envelope-canonicalisation-exception]
refs:
  - "protocol:ARC-0019"
  - "https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-mmr-profile-01"
  - "https://github.com/ietf-wg-scitt/draft-ietf-scitt-receipts-mmr-profile/blob/draft-ietf-scitt-receipts-mmr-profile-01/tools/known-answers.json"
  - "https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-ccf-profile-06"
  - "https://www.rfc-editor.org/rfc/rfc9942.html"
  - "https://www.rfc-editor.org/rfc/rfc9943.html"
---

# ADR-0072: Forestrie adopts COSE Receipts for MMRs, draft -01

One of the accepted decisions the specification under [`spec/`](../spec/)
rests on. The owner ruled on the choices on 2026-11-29, and a review of the
same day against the earlier decisions, the platform rules, the glossary and
the code confirmed each detail recorded below.

**Related:**
[draft-ietf-scitt-receipts-mmr-profile-01](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-mmr-profile-01)
(the profile, "-01" below),
[ADR-0045](./adr-0045-receipt-verify-offline-contract.md) (the offline
verify contract, amended),
[ADR-0065](./adr-0065-endorsed-session-key-admission.md) (endorsed
session-key admission, amended),
[ADR-0066](./adr-0066-sec-signed-checkpoint-size.md) (signed checkpoint
size, D9 amended),
[ADR-0068](./retired/adr-0068-checkpoint-envelope-canonicalisation-exception.md)
(superseded),
[ARC-0019](../arc/arc-0019-grant-verification-model.md) §5 (the grant leaf
it described),
[rules/platform.md](../rules/platform.md) P2, P3, P14 and P16.

## Context

Forestrie implements draft-ietf-scitt-receipts-mmr-profile-00. It encodes
inclusion proofs as a `{1, 2}` map (the exception the draft's implementation
status lists), lets a receipt carry its peak as an attached payload, and
commits the leaf `SHA-256(idtimestamp ‖ content hash)`. Draft -01 changes
what every log commits and how receipts carry proofs:

- **Every leaf binds its position and the transparency service's data.**
  The leaf is `H(0x00 ‖ pos ‖ H(ts-leaf-data) ‖ entry-digest)`, where `pos`
  is the one-based node position. `ts-leaf-data` is a byte string the
  transparency service fixes at append, and the inclusion proof carries it
  (-01 §4, §5).
- **A statement's entry-digest is the CCF data-hash.** It is computed over
  the COSE_Sign1 with tag 18 retained and the unprotected header replaced by
  an empty map (-01 §4.1, RFC 9943 §6.3). Forestrie hashes the raw submitted
  bytes, unprotected header included, and refuses tagged statements.
- **Inclusion proofs are byte-string-wrapped arrays.** The form is
  `bstr .cbor [index, inclusion-path, ? ts-leaf-data]`, the payload is
  always detached, and a verifier bounds `index_height(index)` plus the path
  length at 62 (-01 §5, §6, §6.1).
- **Peak receipts become normative.** A transparency service signs
  receipts of inclusion only for peaks of an accumulator it has signed in a
  receipt of consistency, and -01 describes Forestrie's pre-signed peak
  receipts as the way to do so (-01 §6).
- **The protected header is core deterministic CBOR.** That means bytewise
  key order, and a verifier ignores an unrecognised label whatever the type
  of its value, unless `crit` lists it (-01 §8).
- **`vds` is required.** A consistency verifier compares the protected
  value with its trusted one.

Several choices inside -01 are Forestrie's to make, and every implementation
depends on them. The code on 2026-11-29 adds facts that shape them:

- canopy admission never stores a statement; it enqueues only the digest
  (P1). arbor's ranger computes each leaf just before it appends it, with
  the node index known. univocity rebuilds the grant leaf from calldata
  (`_leafCommitment`) with the node index in scope. `PublishedEnforcer` is a
  second on-chain leaf builder, for delegated-spend statements.
- No verifier — Go, TypeScript or the contract — reads `vds`.
- For every header Forestrie emits today, bytewise order and the
  length-first order of ADR-0068 produce identical bytes: `{1, 395, -65933}`,
  `{1, 4, 395}` and `{396, 1000, -65931, -66535}` sort the same either way.
  The exception changes what verifiers accept from others, not what
  Forestrie emits.
- No verifier checks the 62 bound, and only some check that an inclusion
  path ends at a peak of a complete size.
- The univocity contract (`ImutableUnivocity`) compiles the grant leaf
  formula, so a new formula needs new instances.

## Decision

### D1 — ts-leaf-data is `0x01 ‖ idtimestamp`, and Forestrie reads it strictly

Every Forestrie leaf commits

```
ts-leaf-data = 0x01 ‖ idtimestamp      ; 9 bytes, idtimestamp 8 bytes big-endian
leaf = SHA-256( 0x00 ‖ be8(mmrIndex + 1) ‖ SHA-256(ts-leaf-data) ‖ entry-digest )
```

where `mmrIndex` is the node index at which the leaf is stored, never its
leaf ordinal. This is the second example in -01 Appendix A.

- **Producers always write it.** Ranger, the univocity contract and
  `PublishedEnforcer` write exactly these 9 bytes for every leaf, statement
  or grant. A Forestrie leaf never has empty ts-leaf-data.
- **Verifiers are strict everywhere.** -01 leaves the meaning of
  ts-leaf-data to the transparency service; "a verifier hashes it without
  interpreting it" describes a generic verifier. Every Forestrie verifier
  of a Forestrie receipt — `@forestrie/receipt-verify`, go-merklelog
  `massifs`, the contract, forestrie-cli, thinker and the MCP servers —
  requires ts-leaf-data to be exactly `0x01` followed by 8 bytes. Anything
  else fails closed with the stable reason `ts_leaf_data_unsupported`,
  before the leaf is computed.
- **The bare MMR primitives stay generic.** go-merklelog `mmr` and
  `@canopy/merklelog` hash ts-leaf-data as -01 writes it, with no
  interpretation. They are the algorithms the draft's known answers check
  (which include empty ts-leaf-data), and other -01 logs are verified with
  them.
- **The idtimestamp comes from the proof.** A verifier reads it from
  bytes 1–8 of the proof's ts-leaf-data; the caller no longer supplies it.
  The endorsement window
  ([ADR-0065](./adr-0065-endorsed-session-key-admission.md) §3) is checked
  against this value.
- **Nothing else belongs in it.** The idtimestamp is not confidential
  (-01 §11): entry ids already expose it. A future field is a new version
  byte (`0x02`) under a new massif format, never an extension of version
  `0x01`.

### D2 — A statement's entry-digest is the data-hash, under a strict envelope

For a Signed Statement, the entry-digest is the data-hash of -01 §4.1:

```
entry-digest = SHA-256( 0xd2 ‖ 0x84 ‖ protected ‖ 0xa0 ‖ payload ‖ signature )
```

where `protected`, `payload` and `signature` are the CBOR items exactly as
submitted, each with its own head. `payload` is a byte string, or `f6` when
it is nil.

- **Both forms are accepted.** A statement may arrive tagged (`d2 84 …`)
  or untagged (`84 …`). An untagged statement is hashed with the tag
  prepended, so both forms of one statement give one digest.
- **The envelope is strict.** Admission requires the outer COSE_Sign1 in
  shortest form: definite lengths, shortest-form heads, exactly four
  elements and no trailing bytes. A non-shortest array head (`98 04`) is
  refused. The protected header must be valid CBOR, a map with no duplicate
  labels ([Amendment A1](#amendments-to-this-adr) says what valid means).
- **The contents are hashed as submitted.** Admission does not require
  key order inside a submitted protected header or payload, because the
  digest covers them as the byte strings submitted. A Forestrie format
  carried inside a statement (a Forestrie-Grant, a `kcwt` endorsement, a
  delegated-spend statement) stays core deterministic, as its own
  specification requires.
- **Both content types hash the statement.** For `application/cose` the
  statement is the request body. For the `application/cbor` wrapper it is
  the inner `signedStatement` byte string.

The data-hash equals the CCF profile's `CCF_LEDGER_SHA256` data-hash for the
same statement, so a statement registered with a CCF ledger and a Forestrie
log has one digest in both.

### D3 — A grant is an "other application" entry; its entry-digest is the inner hash

A grant entry's bytes are the packed grant fields of
[vectors/grant-and-leaf-format.md](../vectors/grant-and-leaf-format.md) §1
(`logId ‖ flags ‖ maxHeight ‖ minGrowth ‖ ownerLogId ‖ grantData`). Its
entry-digest is SHA-256 of those bytes, today's inner hash, as -01 §4.1 (last
paragraph) allows for applications other than SCITT statements. The grant
leaf is D1's formula over that digest.

- **The contract already has what it needs.** It rebuilds the leaf from
  calldata, as it does today. `InclusionProof.index` is the node index and
  is in scope where `_leafCommitment` runs, so `pos = index + 1` costs
  nothing to obtain. The extra hash of ts-leaf-data and the longer outer
  pre-image add roughly 300–400 gas, once per `publishCheckpoint`.
- **`PublishedEnforcer` changes in the same way.** It computes the same
  leaf, with `pos` from the proven node index and ts-leaf-data from its
  idtimestamp. Its caller supplies the statement bytes in the data-hash
  form of D2: tag 18, unprotected `a0`.
- **The two entry kinds cannot collide.** A grant pre-image begins with a
  left-padded log id (`0x00…`). A statement's data-hash input begins
  `d2 84`.

### D4 — Nothing in an entry's unprotected header is committed

Under the data-hash, an entry's unprotected header is not committed.
Everything a verifier needs to check an entry's signer therefore lies in its
protected header or payload (P3: attribution is answered from the leaf's
own bytes).

- **The session-key endorsement rides in the protected header.** It is
  carried in `kcwt` (label 13), as protocol ADR-0071 decides, and `-65801`
  is retired.
- **An entry signed with the WebAuthn algorithm is refused.** Admission
  refuses an entry whose own `alg` is `-65800`, with the stable reason
  `webauthn_entry_unsupported`. Its envelope can only ride in the
  unprotected header, because the assertion signs over the protected one,
  so its signer could not be verified from committed bytes. The WebAuthn
  algorithm remains for endorsements (inside `kcwt`) and for delegations.
- **Other unprotected labels are ignored.** Any other unprotected label on
  a submitted statement is not read and not committed, as RFC 9943 §6.3
  expects.

### D5 — `-65537` is retired; receipts ride at 394

- **The idtimestamp header is retired.** `-65537`, the idtimestamp header
  on a sealed Forestrie-Grant, carried a value the receipt now carries
  committed (D1). Its row in the
  [label registry](../spec/label-registry.md) is marked retired, and the
  number is not reassigned.
- **Receipts move to label 394.** Every Forestrie transparent statement,
  grant artifacts included, carries its receipts at 394 as an array, as RFC
  9942 and RFC 9943 define. Label 396 (`vdp`) appears only inside a
  receipt. A Forestrie artifact carries exactly one receipt, and a verifier
  of a Forestrie-Grant requires exactly one.

### D6 — Core deterministic CBOR everywhere; unread labels of any type are skipped

1. **No exception.** Every format Forestrie defines or emits uses RFC 8949
   §4.2.1 core deterministic encoding, map keys in bytewise lexicographic
   order of their encodings, on encode and on decode. The checkpoint
   envelope has no exception, and
   [ADR-0068](./retired/adr-0068-checkpoint-envelope-canonicalisation-exception.md)
   is superseded. A submitted Signed Statement is held to D2.
2. **What a receipt's protected header must be.** In every receipt of
   inclusion or consistency it is deterministic, occupies the whole
   protected byte string, and has no duplicate labels. A label is an
   integer or a text string (RFC 9052 §3); an integer label outside int64
   is rejected.
3. **An unread label is skipped whatever its type.** The verifier checks
   its value at every depth against the same rules as the rest of the
   header:
   - shortest-form heads and definite lengths;
   - map keys strictly increasing in bytewise order, so no duplicates;
   - text strings that are valid UTF-8;
   - floats in the shortest form that preserves the value, and NaN only as
     `f9 7e00`;
   - any tag number, shortest form, with its content checked as an item;
   - any well-formed simple value, `undefined` included.

   Tags are not interpreted: the content of a bignum tag is checked as a
   byte string only. Arrays, maps and tags may nest at most 16 deep below
   the label's value (the value is depth 0). A deeper item is rejected by
   every verifier alike, and shared vectors sit at depth 16 and 17.
4. **`crit` is read.** If label 2 is present, it must be a non-empty array
   of labels, each present in the protected header. A receipt whose `crit`
   names a label the verifier does not implement is rejected. `tree-size-2`
   need not be listed in `crit`.
5. **ADR-0066 D9 is amended accordingly.** Its key order becomes bytewise;
   its allowlist of value types under unread labels is withdrawn in favour
   of item 3; and its rule that protected-header keys be integers is relaxed
   to item 2. Keys in the `vdp` map stay integers. The rest of D9 stands: the five structures it names
   are deterministic and consume exactly their bytes, `null` is not an
   empty array, and the value under `vdp` key `-2` carries no tag.
6. **Rule P16 is redefined.** It drops its exception and narrows its scope
   to formats Forestrie defines or emits, with submitted statements under
   D2. That is a MAJOR change: `rules/platform.md` becomes version 2.0.0.

The headers Forestrie emits keep their bytes. ES256 at size 8 is still
`a3012619018b033a0001018c08`. Only a fixture that mixes a multi-byte
positive key with a short negative one, such as the KAT-39 ordering case,
changes its expected verdict.

### D7 — `vds` is required, compared, and requested as 3

- **Every receipt carries it.** Every Forestrie receipt, of inclusion or
  consistency, carries `vds` (395) = 3 in its protected header. Peak
  receipts, and so every receipt minted from one, already do.
- **Every verifier checks it.**
  - A consistency verifier requires the protected value to equal its
    trusted value. Verifying from the empty tree, it takes the value from
    the header, and that value is thereafter part of its trusted state.
  - An inclusion verifier requires a supported value, and requires
    equality with the trusted accumulator's value when it checks against
    one.
  - The contract compares with a compiled constant.
  - A missing, unsupported or mismatched value fails with
    `vds_unsupported` or `vds_mismatch`.
- **The draft asks IANA for 3.** Its IANA section requests `TBD_1` with
  "requested assignment 3", as the CCF profile requests 2 (1 is
  `RFC9162_SHA256`). If IANA assigns 3, nothing changes. If it assigns
  another value, the switch is a hard cutover like D8: new contract
  instances and new logs. There is no alias, because -01 requires the
  protected value to equal the trusted value, and a log uses one value for
  its lifetime.

### D8 — Hard cutover

- **No dual format.** Lane A and Lane B are content-reset. Each gets new
  `ImutableUnivocity` instances (ES256 and KS256) and new genesis
  documents: a new forest per instance (P14).
- **Massif format version 3 holds -01 leaves.** New massifs are stamped
  3, and an append refuses a head massif of any other version, so no log
  mixes leaf formulas and a replica can tell which formula a massif uses.
  The version checks that today stand for "has the version 2 layout" are
  reworked to compare layouts, not equality with the current version.
- **Order follows ADR-0066 D6.**
  1. The specification, vectors and this ADR land.
  2. The Go, TypeScript and Solidity libraries land in parallel against
     shared vectors, as new major versions.
  3. Each lane moves in turn, Lane A first and Lane B once Lane A's system
     tests pass. In each lane: deploy the contract instances and genesis,
     reset storage, then release arbor (ranger, sealer, publisher), then
     canopy, then the clients.
- **P2 holds per format version.** The last releases that verify -00
  receipts (`@forestrie/receipt-verify` 3.3.x, and the forestrie-cli and
  MCP server releases that pin it) stay published, and keep verifying -00
  receipts offline, forever. The -01 releases are new majors with no -00
  path. The specification states which verifier version reads which
  receipt format, and release notes and the lane announcement tell
  holders.
- **Further content resets are acceptable if needed** (owner).

### D9 — Peak receipts stay at `-65931`, each a complete receipt of inclusion

The sealer signs one receipt per peak with each receipt of consistency, over
that receipt's accumulator, which meets -01 §6's peak-only rule. The carrier
stays the private unprotected label `-65931` for this cutover. Whether to
propose it to the working group is a later decision.

Each pre-signed peak receipt becomes a complete -01 receipt of inclusion:

```
peak-receipt = COSE_Sign1<
  protected:   { 1: alg, 4: kid, 395: 3 },
  unprotected: { 396: { -1: [ bstr .cbor [ peakIndex, [], ? ts-leaf-data ] ] } },
  payload:     nil                       ; detached: the peak
>
```

- **The proof is the one a minter would write.** It is the empty-path
  proof for the peak, carrying the leaf's ts-leaf-data when the peak is a
  leaf.
- **Order and use.** The array at `-65931` is in accumulator order. A
  holder verifies a peak receipt as it is, and mints a receipt for any node
  under the peak by replacing its inclusion proof, as -01 §6 describes.

### D10 — What every receipt of inclusion, producer and verifier does

These follow from -01 without a choice, and are stated once:

1. **Proof encoding.** `396 → { -1: [ bstr .cbor [index, inclusion-path,
   ts-leaf-data] ] }`, with ts-leaf-data present for every Forestrie leaf
   and absent for an interior node. The `{1, 2}` map form ends.
2. **Detached payload.** The payload is always detached (nil). A receipt
   with an attached payload is rejected.
3. **Exactly one proof.** A Forestrie receipt carries one inclusion
   proof, and a Forestrie verifier requires exactly one. The generic
   primitives accept several, in increasing order of position.
4. **The 62 bound.** Every verifier requires
   `index_height(index) + len(inclusion-path) ≤ 62`: go-merklelog,
   `@canopy/merklelog` and the contract (which today caps the path alone at
   64). It fails with `path_too_long`.
5. **Where the leaf comes from.** A verifier computes the leaf from the
   entry: the entry-digest from the statement bytes or grant fields the
   caller supplies, never from the receipt. ts-leaf-data comes from the
   proof (D1).
6. **Complete sizes only.** Producers compute inclusion paths only
   against a complete size: the checkpointed `tree-size-2` whose peak
   receipt is used.
7. **Only the sealer signs.** It signs receipts of inclusion only as peak
   receipts, with a receipt of consistency (D9). No other component signs
   one.
8. **The leaf binds its final position.** Ranger computes the leaf for
   the node index at which it is finally stored, and recomputes it when an
   append is retried or lands in a new massif after a rollover (-01 §9.1).
9. **Consistency is unchanged.** Receipts of consistency stay as ADR-0066
   D1–D8 specify, which -01 adopted, with D7's `vds` comparison added.

## Amendments to earlier decisions

- **ADR-0045.** Layer C (§2) becomes D1's leaf, over D2's or D3's
  entry-digest.
  - §4.3 and §4.4 drop `idtimestampBe8`: the idtimestamp is read from the
    proof (D1).
  - §4.4's `contentHash = SHA-256(statementSign1)` is replaced by D2's
    data-hash, and its open question is closed.
  - §4.2's `parseReceipt` reads D10's array form.
  - §4.5 step 3 loses its embedded-peak fallback (D10.2).
  - §5's "wrong idtimestamp" control becomes "tampered ts-leaf-data" (stage
    `signature`, since the payload is detached).
  - §5 gains controls for `ts_leaf_data_unsupported`, `path_too_long`,
    `vds_unsupported` and `vds_mismatch`, an attached payload and more than
    one inclusion proof (all stage `parse`).
  - The verifier packages take a new major version.
- **ADR-0065.** §2 and §5 rest on canopy hashing the entire statement
  bytes; D2 replaces that, and protocol ADR-0071 moves the endorsement into
  the protected header so that it stays committed. §4 gains D4's refusal of
  `-65800` entries.
- **ADR-0066.** D9 is amended as D6.5 states, and D4's protected header
  gains D7's required comparison. D4's example bytes are unchanged.
- **ADR-0068** is superseded by D6.
- **ARC-0019** §5.1 (the idtimestamp at `-65537`), §5.2 (the map-form
  proof and an attached payload) and §5.3 (the leaf) are superseded by D1,
  D3, D5 and D10.

## Amendments to this ADR

- **A1, 2026-12-01 (D2: a strict statement's protected header is valid
  CBOR).** Robin ruled it on the protocol#35 review (decision V33). D2
  admitted any well-formed protected header that is a map with no duplicate
  labels. A header is now admitted only when it is valid CBOR: a map whose
  labels are integers or text strings (a simple value such as `true`, a
  float, a byte string or a tag is not a label), whose text strings are all
  valid UTF-8, with nothing nested deeper than 16 (a label's value is
  depth 0, and each item a container or tag holds is one deeper, as D6
  counts it), and with no label twice. Anything else is refused with
  `protected_header_invalid`. Head lengths and key order inside the header
  stay the signer's, and the unprotected header is still not decoded. Valid
  means this list and no more, not every condition of RFC 8949 section 5: a
  nested map may repeat a key, a tag's content is not checked against its
  number, and a label may lie beyond int64. The
  rule is stated in
  [leaf-admission-and-session-endorsement.md](../spec/leaf-admission-and-session-endorsement.md)
  §5.5 and pinned by the `reject/protected-*` rows of
  `mmr-profile-01.json` (`protected-simple-label`, `-float-label`,
  `-nesting-17`, `-invalid-utf8`).

## Terms

The glossary is revised with the specification:

- **Entry-digest**: the digest of an entry that a leaf commits: D2's
  data-hash for a statement, the inner hash for a grant.
- **ts-leaf-data**: the bytes the sequencer fixes at append and the leaf
  commits, always `0x01 ‖ idtimestamp` in a Forestrie log.
- **idtimestamp**: a receipt now carries it, in its inclusion proof's
  ts-leaf-data, and the leaf commits it.
- **Entry (leaf)**: an entry is committed as its entry-digest at its
  position, no longer as the exact registered bytes.
- **Peak inclusion receipt**: a complete receipt of inclusion with an empty
  path (D9).
- **MMR**: the profile is draft-ietf-scitt-receipts-mmr-profile.

## Consequences

Positive:

- Forestrie receipts verify with any -01 verifier that supports `vds` 3,
  and Forestrie verifies other -01 logs with its generic primitives.
- Every leaf binds its position, so a receipt of inclusion proves the node
  at its index whatever its path length, and a misplaced append can no
  longer pass as valid.
- A statement registered with Forestrie and with a CCF ledger has one
  digest.
- The idtimestamp a verifier checks an endorsement window against is
  committed in the leaf, not supplied beside the receipt.
- One CBOR rule, with no exception, in every implementation.

Negative and accepted:

- A wire-format change in every repository that builds or verifies a
  leaf: go-merklelog, go-univocity, arbor, the contract and
  `PublishedEnforcer`, the canopy packages and API, forestrie-cli, thinker
  and the MCP servers. Every vector is refrozen.
- A content reset of both lanes and new contract instances. -00 receipts
  verify only with the pinned -00 releases.
- The contract parser gains a deep, bounded skip of unread labels and a
  `crit` check, at some gas cost on every publish.
- Forestrie verifiers refuse -01 receipts from other logs whose
  ts-leaf-data is not Forestrie's. Those are verified with the generic
  primitives instead.
- A second hard cutover if IANA assigns a `vds` value other than 3.

## Implementation

The work runs in waves, in D8's order:

1. Specification and vectors: the spec rewrite, the glossary, the label
   registry, and -01 known answers in three languages.
2. Libraries: go-merklelog, go-univocity, and canopy's `@canopy/merklelog`
   and `@forestrie/receipt-verify`.
3. Services and contracts: ranger, the sealer and publisher, canopy-api,
   and univocity with `PublishedEnforcer`.
4. Clients.
5. The cutover of each lane, and goldens refrozen from Lane B.
6. Standards and interop: the draft's IANA request, its implementation
   status, and cross-verification with other -01 implementations.

The ranger rollover race, in which a batch lands on another writer's
massif after a rollover, is a defect in today's code and is fixed first.

## Alternatives Considered

- **D1.**
  - Empty ts-leaf-data, with the idtimestamp kept in a header: rejected. A
    header is asserted at signing, not fixed at append (-01 §4.2), and it is
    what -65537 was.
  - Opaque ts-leaf-data, with the idtimestamp still supplied by the caller
    and compared: rejected. It duplicates what the receipt carries.
  - Strict only where the idtimestamp is read, opaque elsewhere: rejected
    in favour of strict everywhere. The transparency service defines the
    format, and a Forestrie verifier has no reason to accept another.
- **D2.**
  - Keep hashing the raw submitted bytes: rejected. It is not -01, and
    holders cannot recompute the digest from a Transparent Statement.
  - Require deterministic encoding of the whole submitted statement:
    rejected. RFC 9052 and RFC 9943 do not require it, and it refuses
    generic SCITT clients.
  - Hash exactly as received, including a non-shortest array head:
    rejected, because every verifier would then need a precise rule for
    rebuilding the outer head.
- **D3.** Hash the grant's COSE object as a SCITT statement: rejected. The
  contract rebuilds the leaf from calldata fields and never parses COSE, and
  the inner hash keeps that cost flat.
- **D4.** Keep admitting `-65800` entries with the envelope uncommitted:
  rejected. Such an entry's signer could not be verified from committed
  bytes (P3).
- **D5.** Keep 396 for transparent statements: rejected. It is not the
  RFC 9942 receipts label, and the cutover re-mints every artifact anyway.
- **D6.**
  - Keep ADR-0068's exception: no reason remains, since the emitted bytes
    are the same.
  - Keep ADR-0066 D9's allowlist: rejected. -01 requires ignoring unread
    labels whatever their type.
  - Skip containers by length without checking inside them: rejected.
    Verifiers that check deeper would disagree, which is the split D9
    exists to prevent.
- **D7.**
  - Accept both 3 and the assigned value forever: rejected. Logs on 3
    would never verify with third-party verifiers.
  - Alias 3 to the assigned value: contradicts -01.
- **D8.**
  - Verifiers that read both formats: rejected under the hard-cutover
    rule.
  - Re-sequence the -00 logs offline: yields new logs and new anchors all
    the same.
- **D9.**
  - Keep bare peak signatures, with the minter adding 396: rejected, since
    a peak receipt could not then be verified on its own.
  - Propose the label to the working group now: deferred, to keep working
    group process off the cutover's critical path.

## References

- [draft-ietf-scitt-receipts-mmr-profile-01](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-mmr-profile-01)
  and its
  [source and known answers](https://github.com/ietf-wg-scitt/draft-ietf-scitt-receipts-mmr-profile/tree/draft-ietf-scitt-receipts-mmr-profile-01).
- [draft-ietf-scitt-receipts-ccf-profile](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-ccf-profile-06)
  §2.2, the data-hash.
- RFC 9942 (COSE Receipts), RFC 9943 (SCITT architecture) §6.1 and §6.3,
  RFC 9052 §3, §3.1 and §9, RFC 8949 §4.2.1, RFC 9528 §3.5.3.1 (`kcwt`).
- Protocol ADR-0071, the session-key endorsement as a `kcwt` CWT.
- [ADR-0066](./adr-0066-sec-signed-checkpoint-size.md) D6, the cutover
  precedent.
