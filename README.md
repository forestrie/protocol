# Forestrie protocol

The normative description of what a Forestrie receipt means, how a log's
authority is established and delegated, how leaves are admitted, and the
conformance vectors every implementation must pass. It is written for an
outside reader: someone who wants to verify a receipt without trusting the
operator that issued it, and who therefore needs every input to that check to
be public.

## Audience and ownership rule

This repository is the **specification**. Implementations cite it by URL and
do not restate it; where an implementation and this text disagree, the text is
wrong or the implementation is, and either way the fix lands here first.
Operator services, agent tooling, infrastructure and product strategy live
elsewhere and are not needed to read or apply anything here.

The text is durable and low-churn. Changes go through a pull request, and a
change that alters the meaning of a receipt, a grant or a trust root is a
decision recorded under `adr/` before it appears under `spec/`.

## Layout

| Directory | What it holds |
|---|---|
| `spec/` | The protocol documents: [receipt trust model](spec/receipt-trust-model.md), [checkpoints and receipts](spec/checkpoints-and-receipts.md), [log authority and grants](spec/log-authority-and-grants.md), [leaf admission and session endorsement](spec/leaf-admission-and-session-endorsement.md), [delegation and WebAuthn envelopes](spec/delegation-and-webauthn-envelopes.md), [key custody and choice](spec/key-custody-and-choice.md), [trust boundaries and operator powers](spec/trust-boundaries-and-operator-powers.md), [the operator token](spec/operator-token.md), [delegated-spend statements](spec/delegated-spend-statements.md), [the payment nonce and the ERC-7710 payment binding](spec/payment-nonce-and-binding.md), the [COSE label registry](spec/label-registry.md), and [implementation status](spec/implementation-status.md), the one place that records where an implementation and the specification differ |
| `adr/` | The decisions the specification rests on, one per file, with status in frontmatter; [index](adr/README.md). Where a decision and `spec/` differ in wording, `spec/` is the current statement. Numbers are stable identifiers; implementations may cite them as `protocol:ADR-NNNN` |
| `arc/` | Designs: [ARC-0019](arc/arc-0019-grant-verification-model.md), the grant verification model; [index](arc/README.md) |
| `rules/` | [`platform.md`](rules/platform.md): the platform invariants P1–P18, each linking to the document that carries its reasoning |
| `vectors/` | The protocol's formats and hashes as bytes: the [grant and leaf fixtures](vectors/grant-and-leaf-format.md), the [checkpoint receipt KAT-39](vectors/checkpoint-receipt-format.md), and the golden receipt sets. Every implementation tests against them; see [Conformance vectors](#conformance-vectors) |
| `glossary.md` | [Terms](glossary.md) used across the documents, defined once |

Start with [`spec/receipt-trust-model.md`](spec/receipt-trust-model.md). It names
the four questions a verifier answers — split-view, sealing, authority and
attribution — and the four trust roots a caller can hold: two signature roots
(the forest genesis document, or a known log key) and two accumulator roots (a
known accumulator, or a retained checkpoint chain). They are alternatives, not a
progression; which one applies depends on what the caller already holds, and a
result says which questions the root it used did not answer.

A **forest** is the set of logs anchored by one deployed contract instance.
Its genesis document is written once per forest, at deployment, and records
the bootstrap key the contract binds; there is no per-log genesis.

Then read, in any order:

- [checkpoints and receipts](spec/checkpoints-and-receipts.md) for the wire
  formats and why anyone holding public data can mint a receipt;
- [log authority and grants](spec/log-authority-and-grants.md) for where a
  log's authority comes from;
- [delegation and WebAuthn envelopes](spec/delegation-and-webauthn-envelopes.md)
  for how a root key delegates sealing, and how a passkey signs at all;
- [leaf admission](spec/leaf-admission-and-session-endorsement.md) for who
  may sign an entry;
- [key custody and choice](spec/key-custody-and-choice.md) for where a root
  key can live and how to leave;
- [trust boundaries](spec/trust-boundaries-and-operator-powers.md) for what
  the operator can and cannot do;
- the [label registry](spec/label-registry.md) for every codepoint.

`vectors/` holds the conformance vectors: the cross-language grant and leaf
fixtures, a golden grant receipt that verifies from a forest genesis document,
and a burial bundle of retained checkpoints; [`vectors/README.md`](vectors/README.md)
says what each proves. Terms are defined in [glossary.md](glossary.md), and
[`spec/implementation-status.md`](spec/implementation-status.md) is the one
place that says where an implementation differs from the text.

### By audience

- **Implementing a verifier:** the trust model; checkpoints and receipts; the
  label registry; log authority and grants §2 and §4; delegation §5 and §7;
  leaf admission §3 and §6; then `vectors/`.
- **Implementing a client that writes entries:** log authority and grants;
  leaf admission; delegation; key custody; the label registry.
- **Reviewing the security model:** trust boundaries; key custody; the trust
  model; `rules/platform.md`; then implementation status for the distance
  between the text and the code.

## Conformance vectors

The documents under `spec/` say what the formats and hashes are in prose and
CDDL. The files under `vectors/` say it in bytes. Where a reading of the prose
and the bytes could differ, the bytes are the protocol, and they belong to no
implementation.

| Set | What it holds | What it settles |
|---|---|---|
| `vectors/fixtures/leaf_vectors.json`, `grant_vectors.json` | grant fields with the exact CBOR and the digests they must produce | the grant wire map and the leaf commitment, in every language |
| `vectors/fixtures/grant_vectors_negative.json` | grant maps a decoder must refuse | that the retired keys stay retired |
| -01 leaf values: `vectors/fixtures/mmr-profile-01.json` (`leaf_values`, `log`) and `mmr-profile-01-known-answers.json` | the leaf at several node indexes, each with its node index, 9-byte ts-leaf-data and entry-digest; a grant's inner hash; the profile draft's known answers | the leaf `SHA-256(0x00 ‖ be8(index + 1) ‖ SHA-256(ts-leaf-data) ‖ entry-digest)`, in every language |
| -01 admission envelopes: `vectors/fixtures/mmr-profile-01.json` (`statements`) | statements the strict envelope accepts, each with its entry-digest (tagged and untagged forms of one statement, and statements differing only in their unprotected header, each giving one entry-digest; a nil payload against an empty one), and statements it refuses, each with its stable reason | the data-hash, and `envelope_not_shortest_form`, `envelope_malformed`, `protected_header_invalid` and `webauthn_entry_unsupported` of [leaf admission](spec/leaf-admission-and-session-endorsement.md) §5.5 |
| -01 inclusion proofs: `vectors/fixtures/mmr-profile-01.json` (`ts_leaf_data`, `peak_receipts`, `inclusion_receipts`, `inclusion_paths`, `path_bounds`) | ts-leaf-data read strictly, the array form, ts-leaf-data refusals, the bound of 62 at 62 and 63, an attached payload, two proofs, the map form, an incomplete size, a short path element; complete peak receipts | the receipt of inclusion of [checkpoints and receipts](spec/checkpoints-and-receipts.md) §4, and `ts_leaf_data_unsupported` and `path_too_long` |
| -01 transparent statements: `vectors/fixtures/mmr-profile-01.json` (`transparent_statements`) | receipts at label 394 on a Forestrie-Grant and on other statements, including a foreign receipt first, and the grant fields at their fixed widths | the count and selection rule of [ADR-0073](adr/adr-0073-receipts-at-394-count-and-selection.md), and `receipt_count` and `grant_payload_mismatch` of [checkpoints and receipts](spec/checkpoints-and-receipts.md) §4.3 |
| -01 protected headers: `vectors/fixtures/checkpoint-receipt-kat39.json` (`protected_headers`), which receipts of inclusion also follow | bytewise key order with text-string labels, the deep skip of an unread label at nesting depth 16 and 17, `crit`, and `vds` | the header rules of [checkpoints and receipts](spec/checkpoints-and-receipts.md) §1.3, and `vds_unsupported` and `vds_mismatch` |
| `vectors/fixtures/checkpoint-receipt-kat39.json` | a 39-node tree, every consistency pair, rejected proof shapes, protected-header classes, signed receipts of consistency | the consistency fold and the checkpoint signature rules of [checkpoints and receipts](spec/checkpoints-and-receipts.md) §1.3 |
| `vectors/fixtures/erc7710-leaf-salt-v1.json` | receipts of delegated payments and what each binds | which delegation binds a payment under `erc7710-leaf-salt/v1`, the `Transfer` it pairs with, and the request it pays |
| `vectors/fixtures/payment-nonce.json` | purposes, payers and the nonces they give | the one nonce every payer and registration service derive for a grant, an onboarding or a credit purchase |
| `vectors/fixtures/erc7710-statements.json` | ERC-7710 delegations, delegated-spend statements and audit cases | the delegation hash a statement carries, the statement bytes, the leaf the on-chain publication check rebuilds, and what an auditor accepts |
| `vectors/golden/` | a forest genesis document with a sealed grant's receipt; a retained checkpoint chain with a receipt whose peak the log has since buried | that a receipt verifies from a trust root using nothing but these files |

**How they are used.** An implementation copies the files it needs into its
own test suite and asserts against them; the Go, TypeScript and Solidity
implementations listed below do this. Someone implementing a verifier from
`spec/` checks their work against the same bytes. [`vectors/README.md`](vectors/README.md)
names, for each set, the verifier entry point, the trust root, and the result
to expect for the clean case and for each tampered case.

**What keeps them trustworthy.** The bytes are frozen and pinned in
`vectors/SHA256SUMS`; a change to a vector is a protocol change and lands
with the decision that made it. CI checks that every data file under
`vectors/` is pinned and matches its digest, that the field-derived fixtures
recompute from their fields, and that the golden sets verify with the
published verifier at a pinned version, so a vector cannot contradict the
specification or the shipped code without the build saying so. To check the
pins yourself:

```
sha256sum -c vectors/SHA256SUMS
```

## Implementations

- `@forestrie/receipt-verify`, `@forestrie/merklelog`, `@forestrie/encoding`:
  the TypeScript verifier libraries, published to npm with provenance from
  [forestrie/canopy](https://github.com/forestrie/canopy).
- [forestrie/forestrie-cli](https://github.com/forestrie/forestrie-cli): the
  command-line client (`verify`, `verify-grant`, `decode-receipt`).
- [forestrie/mcp-verify](https://github.com/forestrie/mcp-verify): the
  verify-only MCP server, `@forestrie/mcp-verify` on npm.
- [forestrie/go-univocity](https://github.com/forestrie/go-univocity) and
  [forestrie/go-merklelog](https://github.com/forestrie/go-merklelog): the Go
  codec and MMR implementation.
- [forestrie/univocity](https://github.com/forestrie/univocity): the on-chain
  contract that anchors checkpoints.

The receipt and proof profile is specified in
[draft-ietf-scitt-receipts-mmr-profile-01](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-mmr-profile-01),
adopted by [ADR-0072](adr/adr-0072-mmr-profile-01-adoption.md).

## Licence

MIT. See [LICENSE](LICENSE).
