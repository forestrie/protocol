# Codepoint and flag registry

**Audience:** anyone implementing or reviewing a Forestrie encoder or
verifier. This is the lookup table; the reasoning lives in the documents it
links to.
**Related:**
[delegation-and-webauthn-envelopes.md](./delegation-and-webauthn-envelopes.md),
[leaf-admission-and-session-endorsement.md](./leaf-admission-and-session-endorsement.md),
[log-authority-and-grants.md](./log-authority-and-grants.md),
[checkpoints-and-receipts.md](./checkpoints-and-receipts.md),
[glossary.md](../glossary.md).

## Summary

Every codepoint Forestrie uses, what defines it, where it is declared, and
the one **display name** a tool prints for it. Values in the COSE private-use
space — IANA reserves labels **less than −65536** for private use; `−65535`
and `−65536` themselves are Specification Required — are unregistered by
definition; they are conventions this system agrees on, and the agreement is
only as good as the table below.

The **Display name** column is normative for rendered output: a decoder that
prints a name for a codepoint prints this string, so that two tools describing
the same bytes agree. Changing a display name changes what tools print, so the
order of adoption is: settle the wording here, land it in the command-line
client, then adopt it in the MCP verification server.

"Declared in" names one public module per codepoint where the value is
written as a named constant. It is where a copy should be imported from, and
where a reviewer checks the value.

## 1. COSE algorithms

| Value | Name | Display name | Registry status | Used for | Declared in |
|---|---|---|---|---|---|
| `-7` | `ES256` | `ES256 (ECDSA P-256 + SHA-256)` | RFC 9053 | Checkpoint signing, leaf signing, certificates | RFC 9053 |
| `-65799` | `KS256` | `KS256 (secp256k1 + Keccak-256, forestrie private-use)` | Private use | secp256k1 + Keccak + Ethereum address; checkpoints and certificates | univocity `src/cosecbor/constants.sol`; canopy `packages/shared/encoding/src/verify-cose-sign1.ts` |
| `-65800` | `ALG_ES256_WEBAUTHN` | `ES256-WebAuthn (forestrie private-use; delegation proofs, certificates and session-key endorsements, never checkpoint-signing)` | Private use | An ES256 key whose signature is a WebAuthn assertion: **delegation proofs, delegation certificates and session-key endorsements** — never a checkpoint-signing algorithm, and never an entry's own algorithm: an entry whose `alg` is `-65800` is refused (`webauthn_entry_unsupported`) | univocity `src/cosecbor/constants.sol`; canopy `packages/shared/encoding/src/verify-cose-sign1.ts`; arbor `services/pkgs/delegationcert/build_certificate.go` (`CoseAlgES256WebAuthn`) |

## 2. COSE header parameters

### 2.1 Registered

| Label | Name | Display name | Header | Meaning | Registry |
|---|---|---|---|---|---|
| `1` | `alg` | `alg` | Protected | Algorithm | RFC 9052 |
| `3` | `cty` | `content type` | Protected | Content type | RFC 9052 |
| `4` | `kid` | `kid` | Protected | Key id | RFC 9052 |
| `13` | `kcwt` | `kcwt` | Protected | A CWT whose `cnf` claim holds a COSE_Key, carried as a COSE message. On every endorsed entry it carries the session-key endorsement ([leaf-admission-and-session-endorsement.md](./leaf-admission-and-session-endorsement.md) §3, §4; [ADR-0071](../adr/adr-0071-session-key-endorsement-in-kcwt.md)). Read only from the protected header: in a log entry's unprotected header it is neither read nor refused ([ADR-0077](../adr/adr-0077-an-entrys-unprotected-kcwt-65800-and-65801-are-ignored.md)) | RFC 9528 |
| `15` | CWT claims | `CWT claims` | Protected | CWT claims set, on a signed statement | RFC 9597 |
| `16` | `typ` | `type` | Protected | Type of the complete COSE object. On the session-key endorsement it is `application/vnd.forestrie.session-key-endorsement.v3+cwt` | RFC 9596 |
| `394` | `receipts` | `receipts` | Unprotected | The receipts of a transparent statement: an array, each element a receipt (RFC 9942, RFC 9943 §6.1). Every Forestrie transparent statement carries its receipts here, grant artifacts included. On a Forestrie-Grant and on any statement the caller declares minted by a Forestrie registration service it holds **exactly one** receipt, and a verifier refuses any other count with `receipt_count`. On any other transparent statement it may hold receipts from several services: the verifier verifies each under the trust root the caller holds, exactly one must verify, and none or several is refused with `receipt_count`; a `kid` decides nothing ([ADR-0073](../adr/adr-0073-receipts-at-394-count-and-selection.md); [checkpoints-and-receipts.md](./checkpoints-and-receipts.md) §4) | RFC 9942 |
| `395` | `vds` | `verifiable data structure` | Protected | Verifiable data structure. Value `3` denotes the MMR profile: **requested by [-01 §10](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-mmr-profile-01#section-10) (its `TBD_1`, requested assignment 3), not registered** — IANA's registry holds only `1` (`RFC9162_SHA256`). **Required** in every Forestrie receipt, of inclusion or consistency, and compared by every verifier with its trusted value (`vds_unsupported`, `vds_mismatch`). A verifier must not present it as registry fact. If IANA assigns another value, the change is a hard cutover with no alias | RFC 9942, -01 |
| `396` | `vdp` | `verifiable proofs` | Unprotected | Verifiable proofs map. Key `-1` holds the array of inclusion proofs a receipt carries: each a byte string wrapping `[index, inclusion-path, ? ts-leaf-data]` (-01 §5), exactly one in a Forestrie receipt. Key `-2` holds the consistency proof a checkpoint carries, as a byte string wrapping `[tree-size-1, tree-size-2, paths, right-peaks]` | RFC 9942 |

Display names for the value of `395`: `1` → `RFC9162_SHA256 (Certificate
Transparency)`, `2` → `CCF_LEDGER_SHA256`, `3` → `MMR profile (draft-ietf-scitt-receipts-mmr-profile-01,
codepoint requested)`.

### 2.2 Private use — receipts, grants and checkpoints

| Label | Name in these docs | Display name | Arithmetic | Header | Meaning | Declared in |
|---|---|---|---|---|---|---|
| `-65535` | `COSEPrivateStart` | — | — | — | **A Forestrie arithmetic base, not the IANA boundary.** Derived labels are allocated by subtracting a registered label from it (`−65535 − 396 = −65931`, `−65535 − 1000 = −66535`). The private-use space itself begins below `−65536` | go-merklelog `massifs/checkpointreceipt.go` |
| `-65537` | ~~idtimestamp~~ | `idtimestamp (retired)` | — | — | **Retired by [ADR-0072](../adr/adr-0072-mmr-profile-01-adoption.md) D5.** It carried the assigned idtimestamp on a sealed grant. A receipt now carries it, committed in its inclusion proof's ts-leaf-data. The number is not reassigned | canopy `packages/libs/receipt-verify/src/forest-genesis-labels.ts` (`HEADER_IDTIMESTAMP`), until the cutover |
| `-65538` | embedded grant | `forestrie grant v0` | — | Unprotected | The full inner grant bytes (keys 1–6), on a sealed grant's transparent statement | canopy `packages/libs/receipt-verify/src/forest-genesis-labels.ts` (`HEADER_FORESTRIE_GRANT_V0`); arbor `services/univocity/src/grant.go` |
| `-65800` | **`TBD1`** — WebAuthn assertion envelope | `WebAuthn assertion envelope` | — | Unprotected | `[authenticatorData, clientDataJSON]`. **Reuses the algorithm's number — see §4** | canopy `packages/shared/encoding/src/verify-cose-sign1.ts` (`WEBAUTHN_ENVELOPE_LABEL`); arbor `services/pkgs/delegationcert/build_certificate.go` (`CoseHeaderWebAuthnEnvelope`) |
| `-65801` | ~~`TBD2`~~ — session-key endorsement | `session key endorsement (retired)` | — | — | **Retired by [ADR-0071](../adr/adr-0071-session-key-endorsement-in-kcwt.md).** It carried the v2 endorsement in the unprotected header, where the statement digest a leaf commits does not reach. The endorsement now rides at `kcwt` (13) in the protected header. An entry carrying `-65801` in its protected header is refused; in its unprotected header the label is neither read nor refused ([ADR-0077](../adr/adr-0077-an-entrys-unprotected-kcwt-65800-and-65801-are-ignored.md)). Not to be reassigned | canopy `packages/shared/encoding/src/verify-cose-sign1.ts` (`COSE_LABEL_SESSION_KEY_ENDORSEMENT`), until the cutover |
| `-65931` | `SealPeakReceiptsLabel` | `pre-signed peak receipts` | `-65535 - 396` | Unprotected | Pre-signed per-peak receipts on a checkpoint: an array of byte strings in accumulator order, one tagged COSE Sign1 per peak, each a complete receipt of inclusion with an empty path ([checkpoints-and-receipts.md](./checkpoints-and-receipts.md) §1.4). A private carrier, not proposed to the working group | go-merklelog `massifs/checkpointreceipt.go`; canopy `packages/shared/encoding/src/cose-labels.ts` (`COSE_LABEL_PEAK_RECEIPTS`) |
| `-65932` | ~~`tree-size-1`~~ | — | `-65535 - 397` | — | **Withdrawn before any deployment used it.** `tree-size-1` is unsigned prover context in the consistency proof ([ADR-0066](../adr/adr-0066-sec-signed-checkpoint-size.md), amendment 1). Not to be reassigned | — |
| `-65933` | `tree-size-2` (the MMR profile draft's `TBD_2`) | `tree-size-2` | `-65535 - 398` | **Protected** | The signed size a checkpoint's consistency is proven **to**: the size whose accumulator is the detached payload and the size the contract anchors. CBOR unsigned integer (major type 0). MUST be present on a checkpoint, and MUST equal the last consistency proof's `tree-size-2` ([checkpoints-and-receipts.md](./checkpoints-and-receipts.md) §1.3). Interim private-use value pending IANA assignment through the profile draft — [ADR-0066](../adr/adr-0066-sec-signed-checkpoint-size.md) | univocity `src/cosecbor/constants.sol` (`LABEL_TREE_SIZE_2`); go-merklelog `massifs/checkpointreceipt.go` (`CheckpointLabelTreeSize2`); canopy `packages/shared/encoding/src/cose-labels.ts` (`COSE_LABEL_TREE_SIZE_2`) |
| `-66535` | `SealDelegationProofLabel` | `on-chain delegation proof` | `-65535 - 1000` | Unprotected | The on-chain delegation proof carried in a checkpoint | go-merklelog `massifs/checkpointreceipt.go`; canopy `packages/shared/encoding/src/cose-labels.ts` (`COSE_LABEL_DELEGATION_PROOF`) |
| `1000` | `delegationCertUnprotectedLabel` | `delegation certificate` | — | Unprotected | The delegation certificate, as a **byte string wrapping its COSE Sign1**. Predates the private-use convention and is **not** in that space | arbor `services/sealer/src/sealer.go`; canopy `packages/apps/canopy-api/src/grant/delegation-verify.ts` |

Note `1000` and `-66535` coexist in the same checkpoint and mean different
things — the certificate bytes and the on-chain proof respectively. The offset
in `SealDelegationProofLabel` mirrors the older label's number; it does not
replace it.

**Derivation convention.** A derived label is `COSEPrivateStart − <related
registered label>`. When no registered label is related, the derivation uses
the *next conceptual slot* in the registered sequence: `tree-size-2` takes
398, the slot after `vds` (395), `vdp` (396) and the withdrawn `tree-size-1`
(397), because it is the next protected-header parameter the MMR profile
adds. The `-658xx` band is not extended, since an algorithm and a header
parameter already share `-65800` there (§4).

`tree-size-2` is the **only protected-header label in the private-use
space**. The profile draft names it `TBD_2` (its `TBD_1` is `vds`); those
names are the draft's, and are unrelated to this registry's `TBD1` (the
unprotected WebAuthn envelope) and the retired `TBD2`. Forestrie writes the protected header
it sits in as deterministic CBOR. A label a verifier does not read may carry
a value of any type, which the verifier steps over;
[checkpoints-and-receipts.md](./checkpoints-and-receipts.md) §1.3 states the
encoding and the verification rules.

### 2.3 Private use — the forest genesis document

The forest genesis document is a CBOR map with these integer labels. Its
wire format is specified in [log-authority-and-grants.md](./log-authority-and-grants.md)
§1; this table is the lookup.

| Label | Name | Display name | Type | Meaning | Declared in |
|---|---|---|---|---|---|
| `-68009` | genesis version | `forest genesis version` | uint | Schema version; `2` is the only version written | canopy `packages/libs/receipt-verify/src/forest-genesis-labels.ts`; arbor `services/univocity/src/genesis_labels.go` |
| `-68010` | bootstrap log id | `bootstrap log id` | bstr, 32 bytes | The forest's root log id, in the padded 32-byte wire form; for a -01 instance of either variant it is also the contract's root log id, the id [log-authority-and-grants.md](./log-authority-and-grants.md) §1 derives from `-68011` | same |
| `-68011` | univocity address | `univocity address` | bstr, 20 bytes | The anchoring contract's address | same |
| `-68012` | legacy chain ids | `legacy chain ids` | array of uint | **Retired.** A version-2 document must not carry it; a decoder rejects it | canopy `packages/apps/canopy-api/src/forest/forest-genesis-labels.ts`; arbor `services/univocity/src/genesis_labels.go` |
| `-68013` | chain id | `chain id` | tstr | The EIP-155 chain id as a **decimal text string** | canopy `packages/libs/receipt-verify/src/forest-genesis-labels.ts`; arbor `services/univocity/src/genesis_labels.go` |
| `-68014` | bootstrap key algorithm | `forest genesis alg` | int | The COSE algorithm of the bootstrap key: `-7` or `-65799` | same |
| `-68015` | bootstrap public key | `bootstrap key` | bstr | The bootstrap key: **64-byte `x‖y`** under ES256, **20-byte address** under KS256 | same |
| `-68016` | univocity variant | `univocity variant` | tstr | The contract variant when it is not the immutable one; the only value written is `uups-counterfactual` | canopy `packages/apps/canopy-api/src/forest/forest-genesis-labels.ts` |
| `-68017` | univocity deployer | `univocity deployer` | bstr, 20 bytes | The deterministic-deployment factory address; required exactly when the variant is `uups-counterfactual` | same |

## 3. Payload and map keys

Each payload's map keys are specified once, in the document that owns the
artifact; this section only says where.

### 3.1 Inner grant CBOR

Keys `0`–`6`: [log-authority-and-grants.md](./log-authority-and-grants.md)
§2.1. Keys `7` (legacy `signer`) and `8` (legacy `kind`) are **rejected on
sight**, in both the response and payload decoders; `grantData` is the sole
statement-signer binding, and
[`vectors/fixtures/grant_vectors_negative.json`](../vectors/fixtures/grant_vectors_negative.json)
carries maps with those keys that every decoder must refuse.

### 3.2 Delegation certificate payload

Labels `1` and `3`–`10`:
[delegation-and-webauthn-envelopes.md](./delegation-and-webauthn-envelopes.md)
§5.1, including which labels an encoder may omit. **Label `2` is unassigned**
and must not be used without a decision.

### 3.3 Session-key endorsement payload

A CWT claims set with exactly three registered claims — `exp` (`4`) and
`nbf` (`5`) from RFC 8392, and `cnf` (`8`) from RFC 8747 — whose `cnf` holds
a COSE_Key (`1`) with labels `1`, `-1`, `-2` and `-3` only:
[leaf-admission-and-session-endorsement.md](./leaf-admission-and-session-endorsement.md)
§3. The v2 payload's three text-string keys are retired with `-65801`.

### 3.4 Delegated-spend statement payloads

The delegation, revocation and spend statements share one payload key space,
keys `1`–`11`, and one purpose map, keys `1`–`4`:
[delegated-spend-statements.md](./delegated-spend-statements.md) §3 and §7.
Their content types are `application/univocity.erc7710-delegation+cbor`,
`application/univocity.erc7710-revocation+cbor` and
`application/univocity.erc7710-spend+cbor`; the `forestrie.` prefix is
not used for them, and `application/forestrie.delegation+cbor` remains the
delegation certificate's.

## 4. The `-65800` collision

**`-65800` means two things**: a COSE *algorithm* and a COSE *header
parameter*. These live in different IANA registries and never occupy the same
parse position — the algorithm appears as a value under protected label `1`,
the envelope as a key in the unprotected map — so it is not a wire ambiguity.

It is still a bug, and this registry is where the cost shows:

- The header-parameter constant is defined as a literal **alias** of the
  algorithm constant, so the two cannot diverge even when they should.
- The envelope's legality is conditional on the algorithm, which makes the
  "is this label allowed here?" question answerable only with context. In a
  log entry's unprotected header the question does not arise: the label is
  neither read nor refused there, and only an entry whose own algorithm is
  `-65800` is refused
  ([leaf admission](./leaf-admission-and-session-endorsement.md) §4 and §5.5;
  [ADR-0077](../adr/adr-0077-an-entrys-unprotected-kcwt-65800-and-65801-are-ignored.md)).
  Delegation certificates still refuse it under another algorithm
  ([delegation](./delegation-and-webauthn-envelopes.md) §7 rule 3).

**`TBD1` is the envelope**; the algorithm keeps `-65800`. Until `TBD1` is
assigned, code shipping against Forestrie must use `-65800` for both. The
endorsement no longer has a private label beside it: `TBD2` (`-65801`) is
retired, and the endorsement rides at the registered `kcwt` (§2.1), with the
envelope inside it.

## 5. Grant flag bands

The `grant` field is a `uint256` on-chain and an 8-byte big-endian array on the
canopy wire. Bit *n* on-chain maps to the wire array as byte `7 - (n div 8)`,
mask `1 << (n mod 8)` — so bit 40 is **wire byte 2, mask `0x01`**.

| Bits | Band | Enforced by | Notes |
|---|---|---|---|
| 0–1 | Log kind — `GF_AUTH_LOG` (0), `GF_DATA_LOG` (1) | Chain | |
| 32–34 | `GF_CREATE` (32), `GF_EXTEND` (33), `GF_DERIVED` (34) | Chain | |
| 35 | `GF_CHILD_PAYMENT_REQUIRED` | The operator's registration API | Assigned off-chain: wire byte 3, mask `0x08`. Set on a parent grant, it makes the operator require payment before registering a child grant. Committed in the parent's leaf, so provable from its receipt; invisible to the contract and never an input to verification |
| 36–39 | Operator-assignable band | **Nothing on-chain** | Reserved by convention only — see below |
| 40–47 | `GF_ALG_MASK` — algorithm policy | Chain, fail-closed | Bit 40 is `GF_REQUIRES_USER_VERIFICATION`; bits 41–47 are unallocated and **always revert** |
| 224–255 | `GF_GC_MASK` — request codes `GC_*` | Not committed | Excluded from the leaf commitment |

**Bits 35–39 have no on-chain constant.** The contract's promise not to read
them holds only because no code does — there is no mask, and no test asserts
that `GF_ALG_MASK` stays clear of the band. A future widening of the algorithm
band downward would break the promise silently. Bit 35's meaning is defined by
the operator's registration API, not by this registry or the contract.

**The algorithm-policy band is fail-closed.** If a grant sets a band bit the
supplied delegation algorithm does not consume, the publish reverts. Only
`ALG_ES256_WEBAUTHN` consumes bit 40. A stated policy can therefore never be
silently dropped — which is the property that makes it safe to put policy in
the grant.

## 6. Where the consumers diverge

Two tools render these codepoints. Against the display names above:

- the command-line client's table names every codepoint in §§1–2 that a
  receipt or checkpoint carries, including `-65933`; its algorithm string
  for `-65800` omits session-key endorsements, and its notes for `395`/`396`
  still say "draft", and the receipts label `394` is absent from both;
- the MCP verification server's table omits the `-65800` header entry,
  `-65933` and `-66535`, and carries the same "draft" notes.

Those are implementation differences to be closed in the order stated in the
summary, not registry facts.

## Open questions

- **`TBD1` needs a real assignment** distinct from the algorithm's number, and
  the aliased constants need to be separated (§4).
- **Bits 35–39 are reserved by comment only** (§5) — no mask, no test.
- **Should the timing constants become part of the wire contract?** The
  endorsement not-before skew and the browser's not-before backdate are
  deployment-local numbers that must agree across two repositories for the
  system to behave correctly; see
  [leaf-admission-and-session-endorsement.md](./leaf-admission-and-session-endorsement.md)
  §7.

## References

- [delegation-and-webauthn-envelopes.md](./delegation-and-webauthn-envelopes.md)
  — what `ALG_ES256_WEBAUTHN` and `TBD1` are for, and the fail-closed rules.
- [leaf-admission-and-session-endorsement.md](./leaf-admission-and-session-endorsement.md)
  — the endorsement token and its placement at `kcwt`.
- [ADR-0071](../adr/adr-0071-session-key-endorsement-in-kcwt.md) — why the
  endorsement moved from `-65801` to `kcwt`.
- [log-authority-and-grants.md](./log-authority-and-grants.md) — the grant
  wire format and what the flags mean.
- [checkpoints-and-receipts.md](./checkpoints-and-receipts.md) — the checkpoint
  labels, and what the checkpoint signature covers.
- [ADR-0066](../adr/adr-0066-sec-signed-checkpoint-size.md) — why the
  target tree size is signed, and the verification MUSTs.
- [vectors/](../vectors/) — the conformance vectors these codepoints appear in.
