---
id: adr-0076-sec-grant-log-ids-have-a-zero-high-half
title: Grant log ids have a zero high half
status: accepted
created: 2026-12-05
updated: 2026-12-05
categories: [SECURITY, AUTHORITY, VERIFICATION, WIRE-FORMAT]
amends: [adr-0072-mmr-profile-01-adoption]
decisions: [arc-0019-grant-verification-model]
refs:
  - "https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-mmr-profile-01#section-4.1"
---

# ADR-0076: Grant log ids have a zero high half

Makes the padding of a grant's log ids a rule that every verifier enforces.
It amends decision D3 of
[ADR-0072](./adr-0072-mmr-profile-01-adoption.md), whose claim that a grant
and a statement cannot share an entry-digest rested on that padding. Robin
ruled it on 2026-12-05.

## Context

ADR-0072 D3 makes a grant an "other application" entry (-01 §4.1). Its
entry-digest is SHA-256 of the packed grant fields
([log-authority-and-grants.md](../spec/log-authority-and-grants.md) §4):

```
logId(32) ‖ grant(32) ‖ maxHeight(8) ‖ minGrowth(8) ‖ ownerLogId(32) ‖ grantData
```

D3 says the two entry kinds cannot collide: a grant's pre-image begins with
a left-padded log id (`0x00…`), and a statement's data-hash input begins
`d2 84`. Nothing required the padding. The specification put the 16-byte
UUID in the low 16 bytes of keys 1 and 2 and checked only their 32-byte
width, and decoders keep only those low 16 bytes. Nor is every issued log id
padded. The live -00 univocity instance on Base Sepolia
(`0x7A4E8ad88D6Df29FEBEc0d546d148Ed4bea8Cb94`) has `rootLogId()` =
`keccak256("authority-log")` =
`0x6d6c21779ef147a886fbd629b0fa9fe6bf4de826e8cdc2bfe67c134ddfc725c1`, and
univocity's root-bootstrap scripts hard-code that value as the root grant's
`logId`. A review found what the missing rule leaves open:

- **A statement's receipt proves a grant.** Key 1 may begin `d2 84`, so a
  grant's pre-image can be byte for byte the data-hash input of a statement.
  The two then share an entry-digest, so one leaf and one receipt. Whoever
  registers the crafted statement in the owner's log holds a receipt that
  proves a grant the owner's log never registered.
- **Two signed grants decode to one.** Grants that differ only in the high
  16 bytes of key 1 or key 2 have different entry-digests and decode to the
  same fields, so anything keyed by the decoded fields, such as one payment
  for one grant, treats two entries as one.

## Decision

1. **The padding is part of the format.** In a grant's `-65538` fields, key 1
   (`logId`) and key 2 (`ownerLogId`) are 32-byte byte strings whose high 16
   bytes are zero. The UUID is the low 16 bytes. An issuer writes nothing
   else, the root log id included.
2. **Every verifier refuses otherwise.** A grant whose key 1 or key 2 has a
   non-zero byte in its high 16 is refused with `grant_payload_mismatch`, as
   a field off its fixed width is. That covers offline verification,
   admission, the univocity contract (on the `logId` and `ownerLogId` it
   rebuilds the leaf from) and arbor through its grant codec.
3. **From the -01 cutover.** The -01 contract instances that ADR-0072 D8
   deploys take a root log id with a zero high half. The -00 instance keeps
   its own root log id; its grants are verified only by the pinned -00
   releases, which do not apply this rule.
4. **Scope.** The rule covers only D3's "other application" grant entry,
   whose pre-image begins with a field the grant chooses. If grants become
   SCITT statements, carried in a statement whose leaf commits that
   statement's data-hash, every entry-digest is a data-hash, and this rule
   lapses with D3. That direction is an open design question, "Grants as
   SCITT statements", outside -01.

Key 2 sits at bytes 80 to 111 of the pre-image, so it cannot make a
collision. The rule covers it so that each log id has one wire form.

## Consequences

- D3's claim holds by rule: a grant's pre-image begins with 16 zero bytes,
  and a statement's data-hash input with `d2 84`.
- A log id has one wire form, so decoding it to its UUID loses nothing, and a
  grant's decoded fields identify its entry.
- Not every grant issued so far meets the rule: the -00 instance's root
  grants carry `keccak256("authority-log")` as their log id, and a -01
  verifier would refuse them. Nothing -01 verifies is affected, because the
  cutover deploys new instances with new genesis (ADR-0072 D8), but
  univocity's root-bootstrap scripts must change their hard-coded root log
  id before they bootstrap a -01 instance.
- Each verifier gains a check of 32 bytes; on chain, two comparisons in the
  grant-leaf path.
- The -01 vectors refuse key 1 and key 2 with a high byte `01`, and a grant
  whose pre-image is a statement's data-hash input, so that the two share an
  entry-digest and one receipt.

## Alternatives Considered

- **Admission only.** Rejected: the forgery needs only public bytes, a
  crafted statement's receipt, so it stays open wherever a grant is checked
  without admission: offline, on chain and in arbor. A rule only one
  component enforces is not a property of the grant.
- **Key 1 only.** Rejected: it closes the collision, since key 2 sits
  mid-pre-image, but grants that differ only in key 2's high bytes would
  still decode to one, and a log id would keep two wire forms.
- **A domain-separation prefix in the grant pre-image.** Rejected: it
  changes the leaf formula the contract compiles, and every grant's
  entry-digest, for what a check of bytes already present gives.

## References

- [ADR-0072](./adr-0072-mmr-profile-01-adoption.md) D2 and D3.
- [Log authority and grants](../spec/log-authority-and-grants.md) §2.1,
  §2.3 and §4.
- [Checkpoints and receipts](../spec/checkpoints-and-receipts.md) §4, the
  entry-digest.
- [ARC-0019](../arc/arc-0019-grant-verification-model.md), the grant
  verification model.
- [Conformance vectors](../vectors/README.md), `grant_payload_mismatch`.
- [-01 §4.1](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-mmr-profile-01#section-4.1).
