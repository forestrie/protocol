---
id: adr-0077-an-entrys-unprotected-kcwt-65800-and-65801-are-ignored
title: "An entry's unprotected kcwt, -65800 and -65801 are ignored"
status: accepted
created: 2026-12-05
updated: 2026-12-05
categories: [WIRE-FORMAT, VERIFICATION, ADMISSION, WEBAUTHN]
amends: [adr-0065-endorsed-session-key-admission, adr-0067-webauthn-envelope-label-shares-the-algorithm-number, adr-0071-session-key-endorsement-in-kcwt]
decisions: [adr-0072-mmr-profile-01-adoption]
refs:
  - "devdocs:ADR-0063"
  - "https://www.rfc-editor.org/rfc/rfc9943.html#section-3"
  - "https://www.rfc-editor.org/rfc/rfc9943.html#section-6.3"
  - "https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11#section-2.3"
---

# ADR-0077: An entry's unprotected kcwt, -65800 and -65801 are ignored

Says what a verifier does with an endorsement or a WebAuthn envelope in a
log entry's unprotected header under -01: nothing. It amends three
decisions that refused them. Robin ruled it on 2026-12-05.

## Context

[ADR-0072](./adr-0072-mmr-profile-01-adoption.md) D4 adopts the -01
data-hash, which puts the empty map `a0` in place of an entry's
unprotected header, so nothing there is committed. D4 refuses an entry
whose own `alg` is `-65800`, and ignores other unprotected labels.

Three earlier decisions refuse three labels in that header. They were
written for -00, which committed the statement's whole bytes and carried
the endorsement and the envelope unprotected:

- [ADR-0067](./adr-0067-webauthn-envelope-label-shares-the-algorithm-number.md)
  D3: an envelope under `-65800` in an unprotected header is legal only
  under `ALG_ES256_WEBAUTHN`, and is refused under any other algorithm.
- [ADR-0065](./adr-0065-endorsed-session-key-admission.md) §2: a `-65800`
  entry on a plain-ES256 leaf is a fail-closed rejection
  (`unexpected_webauthn_envelope`).
- [ADR-0071](./adr-0071-session-key-endorsement-in-kcwt.md) D4: `kcwt` in
  the unprotected header, or `-65801` in either header, is
  `endorsement_invalid`.

A verifier that follows D4 and one that follows those three disagree on
the same entry. The standards leave the choice to the service:

- [RFC 9943 §6.3](https://www.rfc-editor.org/rfc/rfc9943.html#section-6.3):
  a transparency service "MAY accept a Signed Statement with content in its
  unprotected header", and that header "MUST be set to an empty map before
  the Signed Statement can be included in a Statement Sequence". The -01
  data-hash does so by construction.
- [SCRAPI §2.3](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11#section-2.3)
  leaves acceptance to the registration policy.

## Decision

1. **Ignored on a log entry.** In the unprotected header of a log entry
   whose own `alg` is not `-65800`, the labels `-65800` (the WebAuthn
   envelope), `kcwt` (13) and `-65801` are neither read nor refused, at
   admission or by an offline verifier of the entry. None of them is an
   endorsement there. The entry is admitted and verified as it would be
   without them, with the same entry-digest. A grant's envelope is read
   the same way: its leaf commits the packed grant fields (ADR-0072 D3),
   never the envelope's unprotected header.
2. **Kept.**
   - An entry whose own `alg` is `-65800` is refused, with
     `webauthn_entry_unsupported` (ADR-0072 D4).
   - `-65801` in the protected header is refused, as `endorsement_invalid`
     (ADR-0071 D4). The protected header is committed, and an endorsement
     there counts only at `kcwt`.
   - Delegation certificates and delegation proofs keep their envelope
     refusal (devdocs:ADR-0063 §5, ADR-0067 D3;
     [delegation and WebAuthn envelopes](../spec/delegation-and-webauthn-envelopes.md)
     §7 rules 3 and 5), because their envelope is read: it holds the
     assertion they are verified by.
3. **Amendments, for log entries only.** D1 replaces ADR-0067 D3's refusal
   of an envelope under another algorithm, ADR-0065 §2's rejection of a
   `-65800` entry on a plain-ES256 leaf, and ADR-0071 D4's refusal of `kcwt`
   in the unprotected header and of `-65801` there, and so ADR-0071 D6's
   refusal of a version 2 endorsement at `-65801`. ADR-0071 D4's refusal of
   `-65801` in the protected header stands. ADR-0071 D1's "An endorsed
   entry's unprotected header is empty" describes what Forestrie writes,
   not a rule admission enforces: an endorsed entry with an unprotected
   header that is not empty is admitted.

## Consequences

- Authority is read only from committed bytes: the protected `alg`, and an
  endorsement at protected `kcwt`. A label in the unprotected header confers
  nothing, so ignoring these three adds no attack surface that D4's other
  ignored labels lack.
- The refusals guarded the -00 formats, in which the endorsement and the
  envelope rode unprotected and were committed. In -01 nothing in the
  unprotected header is committed, so a token there endorses nothing and
  the refusals guard nothing. Components that still write the -00
  placement are being cut over, and until then a session-key-signed -00
  entry is refused as `signer_mismatch`, not `endorsement_invalid`;
  [implementation status](../spec/implementation-status.md) records which.
- `unexpected_webauthn_envelope` is no longer a log-entry reason. It stays
  for delegation certificates.
- The -01 vectors pin that the labels are not refused. `statements` accepts an ES256 entry with a
  WebAuthn envelope at unprotected `-65800`, one with an endorsement at
  unprotected `kcwt`, and one with it at unprotected `-65801`, each with the
  entry-digest of the bare statement. It refuses `-65801` in the protected
  header with `endorsement_invalid`. Each value is well formed, a real
  assertion and a version 3 endorsement token, so a verifier that refuses
  only a well-formed one fails too.
- The vectors do not pin the other half of D1, that an unprotected `kcwt`
  is never the endorsement. Showing it needs the grant's root to resolve a
  signer (leaf admission §5.1), and `statements` carries no grant. A
  verifier that took that `kcwt` as the endorsement would admit an entry
  whose committed bytes carry none, which offline verification (§6) then
  refuses. Implementations pin it in their own tests: a root-signed entry
  with an unprotected `kcwt` verifies under the grant's root, and one
  signed by the session key that token names is `signer_mismatch`.
- Verifiers that refuse these labels in a log entry diverge until they
  change; [implementation status](../spec/implementation-status.md) records
  which.

## Alternatives Considered

- **Keep the refusals.** Rejected: they read bytes that commit nothing to
  refuse entries whose committed bytes are sound.
- **Ignore only the envelope.** Rejected: `kcwt` and `-65801` in the
  unprotected header are no more committed than the envelope, and refusing
  them keeps admission reading a header it otherwise ignores.
- **Refuse any populated unprotected header at the edge.** Rejected:
  [RFC 9943 §3](https://www.rfc-editor.org/rfc/rfc9943.html#section-3) lets
  a Transparent Statement be registered again in a different transparency
  service, with the first service's receipts in its unprotected header. An
  edge refusal would turn those away.

## References

- [ADR-0072](./adr-0072-mmr-profile-01-adoption.md) D2 and D4.
- [ADR-0071](./adr-0071-session-key-endorsement-in-kcwt.md) D4 and D5.
- [ADR-0067](./adr-0067-webauthn-envelope-label-shares-the-algorithm-number.md)
  D3.
- [ADR-0065](./adr-0065-endorsed-session-key-admission.md) §2.
- devdocs:ADR-0063 §5, the delegation certificate's fail-closed rules.
- [Leaf admission](../spec/leaf-admission-and-session-endorsement.md) §4,
  §5.3, §5.5 and §6.
- [Label registry](../spec/label-registry.md) §2 and §4.
- [Delegation and WebAuthn envelopes](../spec/delegation-and-webauthn-envelopes.md)
  §7 rules 3 and 5.
- [Conformance vectors](../vectors/README.md), `statements`.
- [RFC 9943](https://www.rfc-editor.org/rfc/rfc9943.html) §3 and §6.3;
  [SCRAPI](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-scrapi-11)
  §2.3.
