# Implementation status

**Audience:** implementers checking whether a specified behaviour is built,
and reviewers checking that the specification and the code agree.
**Related:** every document under `spec/`, each of which links here rather
than describing implementation state inline.

## What this document is

The specification describes the protocol. Where an implementation does not
yet do what the specification says, or does something the specification says
it should not, that fact is recorded **here and nowhere else**. An entry
names the component, what it does, what the specification says, and where
the work is tracked when a public tracker exists. An entry is removed when
the code and the specification agree.

Nothing in this document changes what a receipt, a grant or a trust root
means. It records distance from the specification, not decisions about it.

## The move to the -01 profile

The specification describes the receipt and proof profile of
[draft-ietf-scitt-receipts-mmr-profile-01](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-mmr-profile-01)
("-01"), adopted by [ADR-0072](../adr/adr-0072-mmr-profile-01-adoption.md). Every implementation below still builds or verifies
the earlier -00 shapes until its cutover, and each row says what that is. The
-00 shapes, kept here as history so a reader can tell what a -00 receipt
holds:

- the leaf `SHA-256(idtimestamp ‖ SHA-256(statement bytes))`, over the exact
  registered bytes, with the idtimestamp supplied beside the receipt or
  carried in the header `-65537`;
- the inclusion proof as a `{1: mmrIndex, 2: path}` map, with the peak
  optionally attached as the payload;
- receipts at label `396` of a transparent statement;
- map keys in length-first order in the checkpoint envelope, under the
  exception of the superseded ADR-0068;
- the session-key endorsement in the unprotected header at `-65801`.

A -00 receipt verifies only with the pinned -00 releases (`@forestrie/receipt-verify`
3.3.x, and the forestrie-cli and MCP server releases that pin it), and keeps
verifying offline with them.

| Component | What it does | What the specification says | Tracked |
|---|---|---|---|
| The Go log library (go-merklelog `mmr`, `massifs`) and go-univocity | Build the -00 leaf, read and write the `{1, 2}` map proof, order the checkpoint header length-first, and stamp massif format version 2 | [checkpoints-and-receipts.md](./checkpoints-and-receipts.md) §1.3, §1.4, §4 and §7: the -01 leaf with position and ts-leaf-data, the array proof, bytewise order, massif version 3 | No public tracker |
| The ranger and the sealer (arbor) | The ranger computes the -00 leaf, and does not recompute it for a retried append or after a rollover. The sealer signs peak receipts that carry `395` and no inclusion proof | [checkpoints-and-receipts.md](./checkpoints-and-receipts.md) §1.4, §7: complete peak receipts, the leaf bound to its final position | No public tracker |
| The TypeScript verifier and encoding libraries (canopy) and the admission edge | Hash the exact submitted bytes, read the `{1, 2}` map proof and the receipt at `396`, take the idtimestamp as an input, do not read `vds` or `crit`, do not check the 62 bound, accept an entry whose own algorithm is `-65800`, and accept a non-shortest outer envelope | [checkpoints-and-receipts.md](./checkpoints-and-receipts.md) §1.3, §4; [leaf-admission-and-session-endorsement.md](./leaf-admission-and-session-endorsement.md) §2.1, §5.5 | No public tracker |
| The contract (`ImutableUnivocity`) and `PublishedEnforcer` | Rebuild the -00 grant leaf and the -00 statement leaf from calldata, cap the path alone at 64, and skip unread header labels by the narrower -00 rules | [log-authority-and-grants.md](./log-authority-and-grants.md) §4, [delegated-spend-statements.md](./delegated-spend-statements.md) §8 and [checkpoints-and-receipts.md](./checkpoints-and-receipts.md) §1.3: the -01 leaf, the bound of 62, the deep skip and `crit`. A new formula needs new instances | No public tracker |
| The command-line client, thinker and the MCP servers | Verify with the -00 verifier library | The -01 receipt shapes of [checkpoints-and-receipts.md](./checkpoints-and-receipts.md) §4 | No public tracker |
| Every consumer of the `vds` value | The value `3` is requested from IANA and not assigned | [label-registry.md](./label-registry.md) §2.1: a different assignment is a hard cutover | Waits on IANA |

## Verifiers

| Component | What it does | What the specification says | Tracked |
|---|---|---|---|
| Every verifier — the off-chain grant-chain walk | Reaches the authority anchor on-chain, or off-chain only as far as a delegation certificate reaches. No verifier walks from grant records and their inclusion proofs to the forest genesis document | [receipt-trust-model.md](./receipt-trust-model.md) question 3 describes the walk as one of the three routes to an authority answer; under the signature roots a deeper child log's authority needs it | No public tracker |
| The command-line client and the MCP verification server — attribution | Neither runs the endorsed-leaf check. The TypeScript library exposes it as `verifyEndorsedLeaf` | [receipt-trust-model.md](./receipt-trust-model.md) question 4: attribution is answerable from the entry bytes and the log's root key under every root | No public tracker |
| The command-line client — the `--genesis` help text | Says the genesis root "derives" the key-to-log binding "from the grant chain", which is the walk above | The same | [forestrie-cli #57](https://github.com/forestrie/forestrie-cli/pull/57) |
| The Go log library — the idtimestamp byte splitter | Guards `len(b) < 8` and then reads `b[1:]`, so an exactly 8-byte input panics instead of being rejected | [checkpoints-and-receipts.md](./checkpoints-and-receipts.md) §5: the identifier is 8 bytes | [go-merklelog #10](https://github.com/forestrie/go-merklelog/pull/10) |
| The Go and TypeScript receipt protected-header decoders (go-merklelog `massifs/protectedheader.go`; canopy's `decode-protected-header.ts` over `decode-cbor-deterministic.ts`) and the contract's header parser (univocity `cosecbor.sol`) — header values | The Go and TypeScript decoders check the value of every label, read or not, under ADR-0072 D6: shortest-form heads, definite lengths, nested map keys in bytewise order, valid UTF-8 and the shortest float form. So they refuse receipts whose values the specification accepts, the 28 KAT-39 classes ADR-0075 turned from refused to accepted among them. The contract skips an unread value by the -00 rules (above), which also check shortest form, UTF-8 and float form | [checkpoints-and-receipts.md](./checkpoints-and-receipts.md) §1.3 and [ADR-0075](../adr/adr-0075-receipt-header-values-are-stepped-over.md) D1 to D3: a verifier steps over the value of a label it does not read, checking only that it is well-formed and nests at most 16 deep, and reads a value it reads by value. Step 5 of ADR-0075's Implementation relaxes all three | No public tracker |
| canopy's admission code (`endorsed-signer.ts`), `@forestrie/receipt-verify`'s endorsed-leaf verifier and the shared encoding verifier (`verifyCoseSign1WithParsedKey`, used by `scripts/verify-golden`) — a log entry's unprotected `kcwt`, `-65801` and `-65800` | The admission code and the endorsed-leaf verifier refuse `kcwt` in the unprotected header, and `-65801` in either header, as `endorsement_invalid`. The encoding verifier refuses `-65800` in the unprotected header under any other algorithm (`unexpected_webauthn_envelope`). A verifier that does so fails `accept/unprotected-kcwt`, `accept/unprotected-label-65801` or `accept/unprotected-webauthn-envelope` | [leaf-admission-and-session-endorsement.md](./leaf-admission-and-session-endorsement.md) §4, §5.3, §5.5 and §6 and [ADR-0077](../adr/adr-0077-an-entrys-unprotected-kcwt-65800-and-65801-are-ignored.md): in a log entry's unprotected header the three labels are neither read nor refused; `-65801` in the protected header stays `endorsement_invalid`. The rule covers log entries only: the encoding check also serves delegation certificates and checkpoints, which keep the refusal; a grant's envelope is read as a log entry is, as delegation proofs keep the contract's `algData` revert ([delegation-and-webauthn-envelopes.md](./delegation-and-webauthn-envelopes.md) §7 rules 3 and 5), so the row clears only for the log-entry path. No vector pins that an unprotected `kcwt` is never read as the endorsement, since that needs the grant's root, which `statements` does not carry; each verifier's own tests must | No public tracker |
| Every grant verifier and codec — the high half of grant log ids (the Go grant codec in go-univocity, the TypeScript encoding and verifier packages, the admission edge, the contract and arbor) | None refuses a grant whose key 1 or key 2 has a non-zero byte in its high 16; the decoders keep the low 16 bytes | [log-authority-and-grants.md](./log-authority-and-grants.md) §2.1 and §2.3 and [ADR-0076](../adr/adr-0076-sec-grant-log-ids-have-a-zero-high-half.md): the high 16 bytes are zero, and a verifier refuses otherwise with `grant_payload_mismatch` | No public tracker |
| The TypeScript verifier library — endorsement verification cache | No cache of verified endorsements exists | [leaf-admission-and-session-endorsement.md](./leaf-admission-and-session-endorsement.md) §5.4 constrains one if it is ever added | Not planned |

## The contract

| Component | What it does | What the specification says | Tracked |
|---|---|---|---|
| Origin pinning | The delegation verifier implements the `rpIdHash` comparison in full; both production call sites pass a zero pin, which disables it. No policy channel can enable it per log | [delegation-and-webauthn-envelopes.md](./delegation-and-webauthn-envelopes.md) §6: the design intent is per-log policy over the same grant-flag channel as user verification; the contract's own comment notes a 32-byte hash does not fit a grant flag, so the channel is undecided | Tracked in the operator's private tracker |
| The leaf-encoding library's padding comment | Says the log id is right-padded to 32 bytes; every producer left-pads and the hashes agree, so only the comment is wrong | [log-authority-and-grants.md](./log-authority-and-grants.md) §4 | [univocity #41](https://github.com/forestrie/univocity/issues/41) |
| The exclusion trie root | Not anchored on-chain, so no succinct absence proof exists | [trust-boundaries-and-operator-powers.md](./trust-boundaries-and-operator-powers.md) §6: absence is provable against a replicated log; the succinct form needs an authenticated secondary index. How to anchor the root is open | No public tracker |

## Operator services and libraries

| Component | What it does | What the specification says | Tracked |
|---|---|---|---|
| The admission edge and the client pre-flight — user verification policy | The edge derives the requirement from the grant flag; the client pre-flight derives it from deployment configuration. They can disagree, and then a turn the user has already paid for is refused after the fact | [leaf-admission-and-session-endorsement.md](./leaf-admission-and-session-endorsement.md) §5.2: the grant flag is the one declaration | Tracked in the operator's private tracker |
| The Go log library, the certificate builders and the shared TypeScript encoding package — CBOR map key order | The checkpoint protected header is encoded and enforced in length-first key order, and the TypeScript package sorts every map's keys length-first, refusing bytewise order where the two differ | [rules/platform.md](../rules/platform.md) P16, rules 3.0.0: bytewise order on encode and on decode for every format Forestrie defines or emits. Its one exception, the values in a receipt's protected header, which a verifier steps over or reads by value (ADR-0075), leaves the header's own labels and every map Forestrie emits in bytewise order. The two orders give the same bytes for every map the sealer emits today (`{1, 395, -65933}`, `{1, 4, 395}`, `{396, 1000, -65931, -66535}`) and for the labels of the [delegated-spend statements](./delegated-spend-statements.md) | No public tracker |
| The admission edge and the browser client — timing constants | The endorsement not-before skew is declared in both, independently; the browser's not-before backdate is sized against that skew with no code linkage | [leaf-admission-and-session-endorsement.md](./leaf-admission-and-session-endorsement.md) §7 lists the values that must agree | No public tracker |
| The encoding and verification packages, the admission edge, the browser client and the MCP verification server — session-key endorsement placement | Build, attach, admit and verify the v2 endorsement (text-keyed payload, milliseconds) in the unprotected header at `-65801`. Nothing reads `kcwt` | [leaf-admission-and-session-endorsement.md](./leaf-admission-and-session-endorsement.md) §3–§6 and [ADR-0071](../adr/adr-0071-session-key-endorsement-in-kcwt.md): the v3 CWT, in the protected header at `kcwt`; `-65801` refused in the protected header, and `kcwt` or `-65801` in the unprotected header ignored ([ADR-0077](../adr/adr-0077-an-entrys-unprotected-kcwt-65800-and-65801-are-ignored.md)). A hard cutover, with the leaf change that adopts the MMR profile's statement digest | No public tracker |
| Every TypeScript consumer — codepoint constants | Most sites re-declare the numbers instead of importing them from the encoding package | [label-registry.md](./label-registry.md): the "Declared in" column names the module to import from | No public tracker |
| The encoding package — the `-65800` header label | Declared as a literal alias of the algorithm constant | [label-registry.md](./label-registry.md) §4: `TBD1` is the envelope label and needs its own assignment | No public tracker |
| The command-line client and the MCP verification server — display names | The MCP server's label table omits the `-65800` header entry, `-65933` and `-66535`; both tools' notes for `395` and `396` predate the RFC; the client's `-65800` algorithm string omits session-key endorsements | [label-registry.md](./label-registry.md): one display name per codepoint, adopted in the order registry, client, server | Client: [forestrie-cli #57](https://github.com/forestrie/forestrie-cli/pull/57); the server follows |

## Designed, not built

These are accepted direction with no implementation. The specification does
not describe them as shipped behaviour, and nothing should be reviewed
against them as if it were.

- **Multi-key endorsement for recovery.** The intended answer to root loss
  under a software root is for the authority to endorse more than one key per
  log ([key-custody-and-choice.md](./key-custody-and-choice.md) §5).
- **A succinct-absence secondary index.** Depends on anchoring the exclusion
  trie root, above.
- **Bonded, tracked and slashed reputation.** Assessor standing as on-chain
  history plus bond plus delegated stake, so that recognition and Sybil cost
  are one property set by hierarchy position. Nothing in `spec/` describes it.
