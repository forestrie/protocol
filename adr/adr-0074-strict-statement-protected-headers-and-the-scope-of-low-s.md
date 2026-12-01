---
id: adr-0074-strict-statement-protected-headers-and-the-scope-of-low-s
title: Strict statement protected headers and the scope of low-s
status: accepted
created: 2026-12-01
updated: 2026-12-01
categories: [ADMISSION, VERIFICATION, WIRE-FORMAT]
amends: [adr-0072-mmr-profile-01-adoption, adr-0045-receipt-verify-offline-contract]
---

# ADR-0074: Strict statement protected headers and the scope of low-s

Records two rulings on the strict-envelope and low-s rules. D1 amends
decision D2 of [ADR-0072](./adr-0072-mmr-profile-01-adoption.md). D2
amends the low-s amendment of 2026-11-10 in
[ADR-0045](./adr-0045-receipt-verify-offline-contract.md).

## Context

ADR-0072 D2 admits a statement whose protected header is well-formed CBOR,
a map with no duplicate labels. That leaves a label that is a simple
value or a float, text that is not UTF-8, and nesting of any depth, so two
implementations could disagree about which statements are admitted.

ADR-0045's amendment of 2026-11-10 made low-s the rule for KS256
signatures checked by recovery. The spec read it as a rule for every
ES256 signature too, which would hold a grant owner's signature to it.
A grant's leaf binds the owner's fields (the inner hash), not the
signature bytes, and the Custodian's KMS signing path does not
normalise s.

## Decision

**D1. A strict statement's protected header is valid CBOR** (amends
ADR-0072 D2). It is a map whose labels are integers or text strings (a
simple value such as `true`, a float, a byte string or a tag is not a
label), whose text strings are all valid UTF-8, with nothing nested
deeper than 16 (a label's value is depth 0, and each item a container or
tag holds is one deeper, as ADR-0072 D6 counts it), and with no label
twice. Anything else is refused with `protected_header_invalid`. Valid
means this list and no more, not every condition of RFC 8949 section 5:
a nested map may repeat a key, a tag's content is not checked against its
number, and a label may lie beyond int64. Head lengths and key order
inside the header stay the signer's, and the unprotected header is still
not decoded.

The rule applies at admission (ADR-0072 D2) and in the off-chain
auditor's strict data-hash form, where a preimage whose protected header
fails it is malformed. The rule costs nothing on-chain: the univocity
contract never parses a statement's protected header. `PublishedEnforcer`
proves presence, not form, and this decision does not change how any
verifier parses a receipt's header (ADR-0072 D6).

**D2. Low-s applies to the signatures a receipt verifier checks** (amends
the ADR-0045 amendment of 2026-11-10). Those are the receipt's own
signature and, under a KS256 root, its label-1000 certificate's. A grant
owner's signature, ES256 or KS256, is not held to it. The grant leaf binds
the owner's fields, not the signature bytes, so a high-s owner signature
that verifies is accepted and changes neither the leaf nor any receipt
count. The Custodian's KMS signing path does not normalise s.

## Consequences

- Every implementation admits the same set of statement protected headers.
- Admission and the auditor decode a statement's protected header with
  checks no deeper than the list above, and no verifier gains a
  general-purpose CBOR decoder.
- A grant owner's signature is checked for validity only.
- A relayer still cannot append a high-s twin beside a receipt to change
  how many receipts verify.

## Alternatives Considered

- **Full RFC 8949 validity.** Rejected: it adds deep checks (nested
  duplicate keys, tag content) at admission with no attribution benefit.
- **Keeping low-s on the owner's signature.** Rejected: the leaf does not
  bind the signature bytes, so a twin changes nothing the log commits, and
  the Custodian's KMS path does not produce low-s signatures.

## References

- [ADR-0072](./adr-0072-mmr-profile-01-adoption.md), D2 and D6.
- [ADR-0045](./adr-0045-receipt-verify-offline-contract.md), amendment of
  2026-11-10.
- [ADR-0073](./adr-0073-receipts-at-394-count-and-selection.md).
- [Leaf admission](../spec/leaf-admission-and-session-endorsement.md) §5.5.
