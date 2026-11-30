---
id: adr-0073-receipts-at-394-count-and-selection
title: Receipts at 394 count and selection
status: accepted
created: 2026-11-30
updated: 2026-11-30
categories: [VERIFICATION, WIRE-FORMAT]
amends: [adr-0072-mmr-profile-01-adoption]
---

# ADR-0073: Receipts at 394 count and selection

Rules how many receipts label `394` may hold and how a verifier chooses
among them. Robin ruled it on 2026-11-30. It amends decision D5 of
[ADR-0072](./adr-0072-mmr-profile-01-adoption.md), which said receipts
ride at `394` and a Forestrie artifact carries exactly one.

## Context

RFC 9942 lets label `394` hold receipts from several transparency
services. A Forestrie receipt's protected header is
`{1: alg, 4: kid, 395: 3}`. Nothing in it names the log. Verifiable data
structure `3` is shared by every -01 MMR log. Under a delegated sealer the
`kid` resolves only through the certificate at label `1000`, which sits
in the unprotected header. So a verifier cannot pick the Forestrie
receipt out of an array by reading protected data: the header does not
say whose receipt it is.

## Decision

1. A Forestrie-Grant, and any artifact a Forestrie registration service
   mints, carries exactly one receipt at `394`. A verifier refuses any
   other count with `receipt_count`. Whether a statement was minted is not
   in its bytes: it is an input the caller gives the verifier.
2. Any other transparent statement may carry several receipts at `394`.
   The verifier attributes by verification. It verifies each receipt
   under the trust root the caller holds (the first trust question of
   platform rule P3), and exactly one must verify. None, or more than
   one, is refused with `receipt_count`. A receipt's `kid` may order the
   attempts but decides nothing. A receipt that does not verify is
   ignored.

## Consequences

- A verifier needs no log name in the receipt, and no unprotected data
  to choose a receipt.
- A statement registered with several services verifies under whichever
  trust root the caller holds, provided only one of its receipts
  verifies under it.
- Two receipts that both verify under one root are ambiguous and
  refused, not resolved by order.
- The cost is up to one signature check per receipt.

## Alternatives Considered

- **Select by `kid`, then verify.** Rejected: a `kid` is not
  attribution, two services may share one, and under a delegated sealer
  it resolves only through unprotected data.
- **Exactly one receipt everywhere.** Rejected: Forestrie tools could
  not verify statements that other services also registered.

## References

- [ADR-0072](./adr-0072-mmr-profile-01-adoption.md), D5.
- [Checkpoints and receipts](../spec/checkpoints-and-receipts.md) §4.
- [Platform rules](../rules/platform.md), P3.
- [RFC 9942](https://www.rfc-editor.org/rfc/rfc9942).
