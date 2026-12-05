---
id: adr-0077-an-es256-entrys-unprotected-65800-label-is-ignored
title: An ES256 entry's unprotected -65800 label is ignored
status: accepted
created: 2026-12-05
updated: 2026-12-05
categories: [WIRE-FORMAT, VERIFICATION, ADMISSION]
amends: [adr-0067-webauthn-envelope-label-shares-the-algorithm-number, adr-0065-endorsed-session-key-admission, adr-0072-mmr-profile-01-adoption]
---

# ADR-0077: An ES256 entry's unprotected -65800 label is ignored

States which reading of an entry's unprotected `-65800` label is in force
under -01. [Leaf admission](../spec/leaf-admission-and-session-endorsement.md)
§4 and [label registry](../spec/label-registry.md) §4 now say the label is
ignored, and the vector `accept/unprotected-label-65800` admits such an
entry. Two accepted decisions said it is refused. This one amends them, so
that the ADRs and the specification agree.

## Context

[ADR-0072](./adr-0072-mmr-profile-01-adoption.md) D4 commits only the
entry's protected header, the payload and the signature, and ignores every
unprotected label. It refuses an entry whose own `alg` is `-65800`
(`webauthn_entry_unsupported`), because that entry's signer cannot be
verified from committed bytes.

Two earlier decisions predate D4 and say more about the label:

- [ADR-0067](./adr-0067-webauthn-envelope-label-shares-the-algorithm-number.md)
  D3: an envelope under `-65800` in an unprotected header is legal only when
  the protected algorithm is `ALG_ES256_WEBAUTHN`; under any other algorithm
  it "is refused before signature work, per the fail-closed rules".
- [ADR-0065](./adr-0065-endorsed-session-key-admission.md) §2: a `-65800`
  entry on a plain-ES256 leaf "is a fail-closed rejection ...
  (`unexpected_webauthn_envelope`), never an endorsement".

A verifier that follows those lines refuses a statement the -01 vectors
admit.

## Decision

1. **The label is ignored.** In the unprotected header of an entry whose own
   `alg` is not `-65800`, a `-65800` label is not read, not committed and
   not refused. It is never an endorsement there. The entry is admitted as
   it would be without the label, with the same entry-digest.
2. **An entry whose own `alg` is `-65800` is still refused**, with
   `webauthn_entry_unsupported` (ADR-0072 D4).
3. **Amendments.** ADR-0067 D3 is amended to this reading, for a log
   entry's unprotected header only: its refusal of the label under another
   algorithm is replaced by D1 above. Delegation certificates and
   delegation proofs keep the refusal, as
   [delegation and WebAuthn envelopes](../spec/delegation-and-webauthn-envelopes.md)
   §7 rule 3 and §8 require. The sentence
   of ADR-0065 §2 that calls a `-65800` entry on a plain-ES256 leaf a
   fail-closed rejection is amended likewise. The endorsement inside the
   `kcwt` token (`-65801`, verified under the root) is unchanged.

## Consequences

- A verifier that ignores the label passes `accept/unprotected-label-65800`,
  whose label holds a well-formed envelope; one that refuses an envelope
  under plain ES256 fails that row.
- Nothing the label carries can change what the log commits, so ignoring it
  adds no attack surface that D4's other ignored labels lack.
- The `unexpected_webauthn_envelope` rejection of ADR-0065 §2 is not part of
  -01 admission for a log entry. Delegation spec §7 rule 3 says so for
  entries and keeps the refusal elsewhere.

## Alternatives Considered

- **Keep the refusal.** Rejected on D4 alone: under -01 the envelope is
  never an endorsement and commits nothing. Admission does refuse an
  unprotected `kcwt` and `-65801`, but only because they are endorsement
  labels in the wrong place (ADR-0071); `-65800` is not one, so a refusal
  would add a rule and a code for bytes D4 says are not committed.

## References

- [ADR-0072](./adr-0072-mmr-profile-01-adoption.md) D4.
- [ADR-0067](./adr-0067-webauthn-envelope-label-shares-the-algorithm-number.md)
  D3.
- [ADR-0065](./adr-0065-endorsed-session-key-admission.md) §2.
- [Leaf admission](../spec/leaf-admission-and-session-endorsement.md) §4 and
  §5.5.
- [Label registry](../spec/label-registry.md) §4.
- [Delegation and WebAuthn envelopes](../spec/delegation-and-webauthn-envelopes.md)
  §7 rule 3.
- [Conformance vectors](../vectors/README.md),
  `accept/unprotected-label-65800`.
