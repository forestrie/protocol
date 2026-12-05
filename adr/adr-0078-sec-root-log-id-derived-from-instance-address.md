---
id: adr-0078-sec-root-log-id-derived-from-instance-address
title: An instance's root log id is derived from its address
status: accepted
created: 2026-12-05
updated: 2026-12-05
categories: [SECURITY, AUTHORITY, UNIVOCITY]
amends: [adr-0072-mmr-profile-01-adoption]
supersedes: ["devdocs:ADR-0042"]
decisions: [adr-0076-sec-grant-log-ids-have-a-zero-high-half]
---

# ADR-0078: An instance's root log id is derived from its address

Binds a contract instance's root authority log to that instance, so a root
approval bootstraps exactly one instance. It amends decision D8 of
[ADR-0072](./adr-0072-mmr-profile-01-adoption.md): the -01 instances D8
deploys refuse a root log id not derived from their own address. It
supersedes decisions 1 and 2 of devdocs ADR-0042, so both contract
variants run from address to log id. Robin ruled it on 2026-12-05.

## Context

The first checkpoint published to an instance creates its root authority
log ([log-authority-and-grants.md](../spec/log-authority-and-grants.md)
§1). The contract takes the root's log id from the root grant's `logId`,
and checks the checkpoint and the grant only against the bootstrap key it
bound at construction. Nothing ties that log id to the instance: the
checkpoint signature names no instance, chain or log
([P14](../rules/platform.md)).

So a root approved for one instance bootstraps any other instance that
shares its bootstrap key. Submission is permissionless
([P6](../rules/platform.md)), and an approval lasts: an ES256 signature is
public once used, and a Safe's ERC-1271 approval stays valid. Once one
instance is bootstrapped, anyone can send its root checkpoint to another
instance with the same key before that instance is bootstrapped, and fix
its set-once root at the first instance's log id.

Binding the root at the first publish is the intended design. A deployer
who loses that race deploys a new instance and never registers the
captured one, so a capture costs a redeploy. But with one signer shared
across instances, a persistent party can send an earlier instance's
approved root to each new instance as soon as it exists, and capture every
redeploy.

The upgradeable variant runs the other way today. devdocs ADR-0042 puts its
counterfactual proxy at a CREATE3 address whose salt takes the root log id,
so the address follows from the log id. Checked against the contract's own
address, which behind the proxy is the proxy's, such a forest's root log id
matches only at a fixed point: a 128-bit search.

## Decision

1. **The derivation.** An instance's root authority log id is the first
   16 bytes of the instance's address, left-padded to 32 bytes:
   `bytes32(uint256(uint160(instance)) >> 32)`. The instance address is the
   one the forest's genesis document records (`-68011`). The derivation
   applies to both contract variants; for the upgradeable variant the
   instance is the proxy. For the address
   `0x00112233445566778899aabbccddeeff01234567` the root log id is 16 zero
   bytes followed by `00112233445566778899aabbccddeeff`:
   `0x0000000000000000000000000000000000112233445566778899aabbccddeeff`.
   Its high half is zero, as
   [ADR-0076](./adr-0076-sec-grant-log-ids-have-a-zero-high-half.md)
   requires of every grant log id.
2. **The contract refuses any other.** At an instance's first checkpoint,
   the one that sets its root, the contract refuses a root grant whose
   `logId` is not the derived id. The root is still set once, by the
   first checkpoint, and anyone may submit it (P6).
3. **The genesis document agrees.** A forest genesis document's root log
   id (`-68010`), when present, equals the derived id.
4. **From the -01 cutover.** The -01 instances that ADR-0072 D8 deploys
   enforce it. The -00 instance keeps its root log id.
5. **One direction for both variants.** The upgradeable variant's
   counterfactual CREATE3 salt does not take the root log id. Its root log
   id is derived from the predicted proxy address, which depends only on
   the deployer and the salt, so the id is still known before deploy. This
   supersedes decisions 1 and 2 of devdocs ADR-0042.

## Consequences

- A root approval bootstraps exactly one instance: sent to any other
  instance, its `logId` is refused. A bootstrap key may be shared across
  instances, and deploy and bootstrap stay separate steps.
- The root log id is known once the instance address is, so the root
  grant and the genesis document can be written from a predicted address
  before the instance is deployed. Anyone who deploys the same instance
  first gains nothing: only the root derived from its address bootstraps
  it.
- The same deployer and salt (or EOA and nonce) on two chains give two
  instances the same root log id. That is harmless, since a genesis
  document binds each forest to one chain id and contract. Root log ids
  need not be unique across instances, and the contract does not depend on
  it. Registration still enforces P14's rule that a log id belongs to
  exactly one forest, so where the two forests share a registry only one
  can be registered. A deployer avoids reusing a deployer and salt across
  chains that share a registry.
- Another instance with the same root log id needs an address sharing the
  first 16 bytes of a chosen one: a 128-bit search.
- Tooling that took the root log id as an input derives it from the
  instance address instead.
- A counterfactual upgradeable forest built with devdocs ADR-0042's v1
  salt, which takes the log id, cannot bootstrap on the -01 contracts
  (univocity v0.7.0 on): its log id is not the one derived from its proxy.
  The deploy tooling moves to a CREATE3 salt that does not take the log id.
- The contract gains one comparison, on the first checkpoint only.
- [P14](../rules/platform.md) states how the root's first checkpoint is
  bound to its instance, from rules version 4.0.0, and
  [log-authority-and-grants.md](../spec/log-authority-and-grants.md) §1
  and §1.1 carry the derivation.

## Alternatives Considered

- **A chain id in the derivation.** Rejected: it guards only against the
  cross-chain collision above, which the genesis document already makes
  harmless, and the id would no longer be readable from the address alone.
- **A digest of an attestation from the root key.** Rejected: the id is
  then unknown until the key signs, and the contract must check a further
  signature to get a binding the address already gives it.
- **One Safe transaction that deploys, approves and bootstraps.** Rejected:
  it needs the Safe to be the CREATE2 deployer, serves only Safe roots, and
  leaves the contract accepting a replayed root on any instance deployed
  another way.
- **Accepting the race.** Rejected: with a shared signer, a persistent
  party captures every redeploy, so each instance would need its own
  bootstrap key.
- **The upgradeable variant binds its root at `initialize`.** Rejected: a
  second root-binding rule beside D2, and a contract and ABI change.
- **Exempting the upgradeable variant.** Rejected: it reopens cross-instance
  replay for upgradeable forests that share a bootstrap key.

## References

- [ADR-0072](./adr-0072-mmr-profile-01-adoption.md) D8, the hard cutover.
- [ADR-0076](./adr-0076-sec-grant-log-ids-have-a-zero-high-half.md), grant
  log ids have a zero high half.
- [Log authority and grants](../spec/log-authority-and-grants.md) §1 and
  §1.1.
- [Label registry](../spec/label-registry.md) §2.3, `-68010` and `-68011`.
- [Platform rules](../rules/platform.md) P6 and P14.
- devdocs ADR-0042, the counterfactual upgradeable address; decisions 1
  and 2 superseded.
