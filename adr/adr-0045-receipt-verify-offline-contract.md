---
id: adr-0045-receipt-verify-offline-contract
title: "Offline receipt verify contract (`@forestrie/receipt-verify`)"
status: accepted
created: 2026-07-04
updated: 2026-09-12
---

# ADR-0045: Offline receipt verify contract (`@forestrie/receipt-verify`)

One of the accepted decisions the specification under
[`spec/`](../spec/) rests on.
Accepted 2026-09-12; the contract had been treated as normative by every
implementation since it was written.

**Related:** [ARC-0019](../arc/arc-0019-grant-verification-model.md),
[spec/checkpoints-and-receipts.md](../spec/checkpoints-and-receipts.md) (§4, the
layers as specified today),
[canopy grant verification implementation](https://github.com/forestrie/canopy/blob/main/docs/arc/canopy-grant-verification-implementation.md)

## Context

Deployment gates today prove that SCRAPI **returns** SCITT receipts on live
lanes. They do not prove that a relying party can **verify** those receipts
offline against the forest genesis trust anchor, which is the claim the system
is built on.

Server-side grant receipt verification already exists in
[receipt-verify.ts](https://github.com/forestrie/canopy/blob/main/packages/apps/canopy-api/src/grant/receipt-verify.ts).
This ADR defines the **public contract** for a shared
`@forestrie/receipt-verify` package (canopy monorepo workspace) consumed by
`@canopy/api`, `@forestrie/canopy-e2e-kit`, CLI tooling, and the integration
test suites.

## Decision

### 1. Package and scope

- **Package name:** `@forestrie/receipt-verify` (canopy workspace package;
  publish policy TBD — a kit re-export may suffice for the integration test
  suite).
- **In scope:** verify layers **A–C** (see below) over captured bytes only.
- **Out of scope (layer D):** on-chain accumulator / burial / tip
  canonicality — separate “on-chain loop” initiative; not mixed into offline
  verify.

### 2. Verify layers A–C

| Layer | Name | What is checked | Trust source |
|-------|------|-----------------|--------------|
| **A** | Receipt signature | COSE Sign1 over MMR peak (detached or embedded 32-byte peak) | ES256 key from **genesis COSE trust root only** (offline path) |
| **B** | MMR inclusion | Header **396** inclusion proof against signed peak | Pure crypto over receipt bytes |
| **C** | Leaf binding | Leaf hash matches receipt subject (grant commitment or statement content hash + idtimestamp) | Caller-supplied grant / statement context |

Layer **D** (on-chain canonicality) is **explicitly deferred**. Offline verify
may succeed while the tip is not yet buried on-chain; A–C and D are separate
claims and must be presented as such.

### 3. Offline boundary

Verify functions are **pure over bytes**. During verify they **must not**:

- call SCRAPI or any HTTP client;
- call the delegation coordinator;
- call univocity HTTP or `TrustRootClient` network paths;
- read Workers bindings, Doppler, or live lane secrets.

**Allowed before verify (trust bootstrap, not part of verify):**

- one-time `GET /api/forest/{R}/genesis` (or genesis from provision / test
  fixture);
- loading `genesis.cbor` from disk in the CLI, or from a captured test artefact.

Trust keys for layer A come from **genesis COSE trust root only**, mirroring
[decode-trust-root-cbor.ts](https://github.com/forestrie/canopy/blob/main/packages/apps/canopy-api/src/env/decode-trust-root-cbor.ts)
(`decodeTrustRootFromGenesis(genesisCbor)` export). KS256 genesis roots are used
for delegation-cert paths (BYOK extension); ES256 roots verify receipt Sign1.

**Distinction:** server **register-grant** receipt verify resolves live trust
roots and delegation chains; **offline verify** uses genesis-only keys and
caller-supplied delegation material when BYOK extensions land.

### 4. Public API

#### 4.1 Shared types

```typescript
/** Failure stage for falsifiable tests and CLI exit messaging. */
type ReceiptVerifyStage = "parse" | "signature" | "inclusion" | "binding";

type ReceiptVerifyResult = {
  ok: boolean;
  stage: ReceiptVerifyStage;
  /** Present when ok === false; stable snake_case token for tests. */
  reason?: string;
};

type ParsedReceipt = {
  explicitPeak: Uint8Array | null;
  proof: Proof; // @canopy/merklelog Proof { path, mmrIndex, leafIndex? }
  receiptCbor: Uint8Array;
};
```

#### 4.2 Core exports

| Function | Purpose |
|----------|---------|
| `parseReceipt(receiptCbor)` | Parse COSE Sign1 (+ optional CBOR tag 18); extract header **396** MMRIVER proof; throw or return `stage: "parse"` on failure |
| `decodeTrustRootFromGenesis(genesisCbor)` | Decode forest genesis document to ES256 / KS256 verify keys (genesis-only) |
| `verifyGrantReceiptOffline(input)` | Layers A–C for grant receipts |
| `verifyStatementReceiptOffline(input)` | Layers A–C for statement entry receipts (**phase 3** — contract defined here; implementation follows grant package) |

#### 4.3 Grant verify input

```typescript
type VerifyGrantReceiptOfflineInput = {
  /** Forest genesis document CBOR (forests/…/genesis.cbor shape). */
  genesisCbor: Uint8Array;
  /** Full receipt COSE Sign1 CBOR bytes. */
  receiptCbor: Uint8Array;
  /** Parsed Forestrie-Grant (register-grant body). */
  grant: Grant;
  /** 8-byte big-endian Snowflake idtimestamp for the grant leaf. */
  idtimestampBe8: Uint8Array;
  /** Optional BYOK: delegation cert COSE in receipt unprotected header 1000. */
  delegationCertCbor?: Uint8Array;
};
```

**Leaf binding (layer C):**

```text
inner = grantCommitmentHash(grant)
leaf  = SHA-256(idtimestampBe8 || inner)
```

Matches [leaf-commitment.ts](https://github.com/forestrie/canopy/blob/main/packages/apps/canopy-api/src/grant/leaf-commitment.ts)
and the leaf commitment in
[vectors/grant-and-leaf-format.md](../vectors/grant-and-leaf-format.md) §1.

#### 4.4 Statement verify input (phase 3)

```typescript
type VerifyStatementReceiptOfflineInput = {
  genesisCbor: Uint8Array;
  receiptCbor: Uint8Array;
  /** Raw register-entry COSE Sign1 bytes (statement). */
  statementSign1: Uint8Array;
  /** 8-byte big-endian idtimestamp assigned at sequencing. */
  idtimestampBe8: Uint8Array;
  /** Optional: SCRAPI entry id hex (content hash) for cross-check only. */
  entryIdHex?: string;
};
```

**Leaf binding (layer C) — intended rule:**

```text
contentHash = SHA-256(statementSign1)
leaf        = SHA-256(idtimestampBe8 || contentHash)
```

Enqueue path in
[register-signed-statement.ts](https://github.com/forestrie/canopy/blob/main/packages/apps/canopy-api/src/scrapi/register-signed-statement.ts)
uses `contentHash = SHA-256(statementData)` where `statementData` is the COSE
Sign1 bytes. **Open question (flag before phase 3 coding):** confirm the
sequencer and sealer path uses the same `contentHash` and idtimestamp assignment
as canopy enqueue.

#### 4.5 Verify algorithm (grant)

Order of stages (stop at first failure):

1. **parse** — `parseReceipt(receiptCbor)`; valid COSE Sign1, header 396, path
   elements 32 bytes.
2. **binding** — compute grant leaf hash; derive peak from proof when payload
   detached (nil COSE payload).
3. **signature** — verify COSE Sign1 with `detachedPayload = peak` first; if
   receipt carries explicit 32-byte payload, fall back to embedded peak verify.
   Keys: ES256 from `decodeTrustRootFromGenesis` (+ delegated ES256 from cert
   when BYOK extension supplies header 1000).
4. **inclusion** — `@canopy/merklelog` `verifyInclusion(leaf, proof, peak)`.

**Detached-peak regression (required behaviour):** when COSE payload is nil and
signature fails, verify **must not** report tautological inclusion-ok (peak was
derived from leaf + proof). Preserve
[receipt-verify.ts L304–318](https://github.com/forestrie/canopy/blob/main/packages/apps/canopy-api/src/grant/receipt-verify.ts)
semantics: return `stage: "signature"`, not `"inclusion"` with `ok: true`.

On success: `{ ok: true, stage: "binding" }` (final stage reached).

### 5. Negative-control requirements

Each control **must** fail with an identifiable `stage` and stable `reason`:

| Control | Expected stage | Example `reason` | Test name |
|---------|------------------|------------------|------------------------|
| Tampered receipt byte | `parse` or `signature` | `receipt_malformed` / `signature_invalid` | `rejects_tampered_receipt` |
| Wrong genesis trust key | `signature` | `signature_invalid` | `rejects_wrong_genesis_key` |
| Wrong idtimestamp | `inclusion` or `binding` | `inclusion_failed` | `rejects_wrong_idtimestamp` |
| Truncated / missing header 396 | `parse` | `missing_inclusion_proof` | `rejects_truncated_proof_396` |
| Wrong grant commitment | `binding` or `inclusion` | `inclusion_failed` | `rejects_wrong_grant_commitment` |
| Detached peak + bad signature | `signature` (not inclusion-ok) | `signature_invalid` | `detached_peak_sig_failure_not_inclusion_ok` |

### 6. Consumer semver: `@forestrie/canopy-e2e-kit` 0.4.0

**0.4.0** is the **offline verify slice**:

- depends on workspace `@forestrie/receipt-verify`;
- re-exports `verifyGrantReceiptOffline` (and later `verifyStatementReceiptOffline`);
- integration-suite lane manifests pin **exact** `canopy-e2e-kit-v0.4.0` (or
  later) when the offline grant specs are enabled.

Prior kit versions do not guarantee offline verify exports.

### 7. CLI contract (tracer)

`canopy/scripts/verify-grant-receipt`:

```text
verify-grant-receipt --genesis PATH --receipt PATH \
  (--grant-b64 B64 | --grant PATH) --idtimestamp-be8 PATH
```

Exit **0** on `{ ok: true }`, **1** otherwise; stderr prints `stage` and
`reason`. No network.

## Consequences

- One implementation per artifact: extract from api → package → kit + CLI.
- Lane promotion requires at least one offline grant receipt spec.
- Statement and BYOK surfaces implement against this contract without changing
  layer A–C definitions.

## Amendment — 2026-10-18: KS256 roots in layer A

§2's layer A trust source and §3's "KS256 genesis roots are used for
delegation-cert paths" left KS256-rooted logs unverifiable offline:
`receipt-verify` dropped KS256 trust roots, and forestrie-cli answered
`no_es256_trust_key`. Receipts are still signed only by ES256 keys (arbor's
sealers hold P-256 delegated keys); what changes is how the delegation
certificate is checked against a KS256 root.

1. **Layer A trust source** becomes: an ES256 root key (genesis, or a known log
   key), or a KS256 root through its delegation certificate. The certificate's
   protected `alg` must be KS256 (−65799); its digest is
   `keccak256(Sig_structure)`, as arbor's sealer and univocity compute it.
2. **KS256 EOA roots verify fully offline,** by ecrecover against the root
   address. The guarantee is the same as for an ES256 root.
3. **KS256 contract roots** (a Safe) verify only with a caller-supplied
   **ERC-1271 attestation** (glossary): chain id, root address, digest,
   `keccak256` of the signature, block and magic value. The verifier accepts it
   only if it binds the exact root address, digest and certificate signature, and
   its chain id equals the forest's genesis chain; the attestation and the
   receipt then specify exactly the call an auditor re-runs at that block. The guarantee is
   narrower and stated as such: valid under the contract's signers **at the
   attested block**. Without an attestation, a root ecrecover doesn't match
   returns `ks256_root_not_recovered`, since an EOA and a contract can't be told
   apart offline.
4. **§3's offline boundary is unchanged.** The attestation is fetched by a
   separate helper (a forestrie-cli subcommand, the twin of `fetch-accumulator`,
   and an mcp-resolve tool), as on-chain state already is for
   `verifyReceiptOfflineAgainstKnownAccumulator`. No verify function calls the
   chain or accepts a callback that would.
5. **A known log key may be a 20-byte KS256 address.** As for ES256, it asserts,
   and does not prove, the key-to-log binding.
6. **Low-s is not enforced on KS256,** matching arbor and univocity
   (reversed by the [amendment of 2026-11-10](#amendment--2026-11-10-low-s-on-ks256)). A high-s
   twin re-encodes an authorisation the root already gave and cannot forge one;
   tightening it must happen in every verifier at once, so verdicts don't split.

*Rejected:* an injected `isValidSignature` callback in the verifier, which
would run network code inside verify; and an explicit chain mode inside the
verifiers, where a separate helper keeps every verifier network-free.
[spec/checkpoints-and-receipts.md](../spec/checkpoints-and-receipts.md) §4
is updated when the implementation lands.

## Amendment — 2026-11-10: low-s on KS256

Item 6 of the 2026-10-18 amendment is reversed. A KS256 signature checked by
recovering its signer must be low-s (s ≤ n/2), as an ES256 signature must,
and a verifier rejects the high-s twin of a valid signature. The tightening
reaches every verifier together, as item 6 required: canopy, arbor and the
contract's `verifyKS256Raw`, each tested against one shared conformance
vector under [`vectors/`](../vectors/README.md), so their verdicts do not
split. A contract root's signature still goes to its
ERC-1271 check unchanged, because its format belongs to the contract.
[spec/checkpoints-and-receipts.md](../spec/checkpoints-and-receipts.md) §4
states the rule.

The rule applies to the signatures a receipt verifier checks: the receipt's
own and, under a KS256 root, its label-1000 certificate's. A grant owner's
KS256 or ES256 signature is not held to it: the grant leaf binds the owner's
fields, not the signature bytes, so a high-s owner signature that recovers
is accepted.

## References

- [COSE receipts MMR profile](https://datatracker.ietf.org/doc/draft-bryce-cose-receipts-mmr-profile/)
  — the receipt and proof profile these layers verify.
- [spec/checkpoints-and-receipts.md](../spec/checkpoints-and-receipts.md) §4 —
  the layers, and the offline boundary, as the specification states them now.
- [spec/receipt-trust-model.md](../spec/receipt-trust-model.md) — which trust
  root answers which question.
