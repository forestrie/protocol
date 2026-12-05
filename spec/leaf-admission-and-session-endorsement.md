# Leaf admission and the session-key endorsement

**Audience:** implementers of a Forestrie client or verifier, and anyone
checking that an entry in a self-custodied log was signed by a key its owner
authorised.
**Related:** [receipt-trust-model.md](./receipt-trust-model.md)
(question 4, attribution),
[delegation-and-webauthn-envelopes.md](./delegation-and-webauthn-envelopes.md)
(the assertion envelope this artifact reuses),
[label-registry.md](./label-registry.md),
[ADR-0064](../adr/adr-0064-passkey-session-key-endorsement.md),
[ADR-0065](../adr/adr-0065-endorsed-session-key-admission.md),
[ADR-0071](../adr/adr-0071-session-key-endorsement-in-kcwt.md),
[glossary.md](../glossary.md).

## Summary

A passkey cannot sign silently — every WebAuthn assertion costs a deliberate
user gesture. A conversational log writes an entry per turn. Those two facts
cannot both be satisfied by having the root key sign entries, so the root
**endorses** a session key that signs them, and the endorsement is the single
artifact linking the log's on-chain root to every entry's signer.

This document specifies that artifact, where it travels, and the exact rules
under which an entry is admitted or refused.

## 1. The custody split

| Key | Held by | Signs | Gesture cost |
|---|---|---|---|
| **Root** (passkey) | The platform authenticator | Ceremony artifacts only — the delegation certificate and the on-chain proof, plus the endorsement itself | One per signature |
| **Session key** (non-extractable WebCrypto P-256) | The browser, unexportable by script | Every per-turn entry, in the unchanged plain-ES256 profile | None |

The session key is *demoted*, not introduced: it was the log root before
passkey custody existed, and where no authenticator is available it still is —
in that configuration no endorsement exists and nothing in this document
applies.

The split is deliberate about what it does and does not protect. The passkey
gates **authorisation** — the ability to seal, to delegate, to move the log's
authority. It does not gate per-turn **content**: script running in the page
can ask the session key to sign, because that is the whole point of a key that
signs without a gesture. What an attacker cannot do is steal either key,
re-root the log, or extend its authority.

## 2. Where the endorsement travels, and why it matters

**The endorsement rides inside each entry, in the COSE protected header at
`kcwt` (label 13).**

This is the design's load-bearing decision, and it is an **auditability**
choice rather than a cryptographic one. The artifact was already cryptographically sound when it
lived in operator storage and a `/receipts` export, and still unusable by an
independent verifier: the one link from the log's on-chain root to every entry's
signer had to be requested from the operator.

Carried in the entry's protected header, three things follow:

- **It is committed.** The entry's signature covers the protected header, and
  so does the entry-digest a leaf commits (§2.1), which hashes the statement
  with its unprotected header emptied, as RFC 9943 §6.3 requires. No extra
  artifact to register, order, or hold turns behind.
- **It cannot go missing.** The artifact the user signs and retains *is* the
  registered artifact. Nothing on the proof path depends on fetching bytes back
  from a service.
- **Tampering is closed both ways.** Editing the endorsement breaks the entry's
  signature and changes the statement digest, so inclusion fails. Substituting
  a different valid endorsement changes the session key, so the entry's
  signature fails.

The unprotected header would not do. It is emptied before a statement enters
the log, so an endorsement carried there is authenticated by its own signature
but committed by nothing. That is why
[ADR-0071](../adr/adr-0071-session-key-endorsement-in-kcwt.md) moved it from
the unprotected label `-65801`, where
[ADR-0065](../adr/adr-0065-endorsed-session-key-admission.md) first put it.

The cost is about 445 bytes per entry. The Merkle structure is unaffected —
it holds hashes.

### 2.1 The entry-digest of a statement

A leaf commits a statement through its **entry-digest**, the CCF data-hash of
[-01 §4.1](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-mmr-profile-01#section-4.1)
(RFC 9943 §6.3, and the CCF profile's `CCF_LEDGER_SHA256`):

```
entry-digest = SHA-256( 0xd2 ‖ 0x84 ‖ protected ‖ 0xa0 ‖ payload ‖ signature )
```

`protected`, `payload` and `signature` are the CBOR items **exactly as
submitted**, each with its own head. `payload` is a byte string, or `f6` when
it is nil. The tag (`d2`, CBOR tag 18) is retained and the unprotected header
is replaced by the empty map (`a0`), so nothing in the unprotected header is
committed.

- **Both forms are accepted.** A statement may arrive tagged (`d2 84 …`) or
  untagged (`84 …`). An untagged statement is hashed with the tag prepended,
  so both forms of one statement give one digest, and statements that differ
  only in their unprotected header give the same digest.
- **The contents are hashed as submitted.** Admission does not require key
  order inside a submitted protected header or payload, because the digest
  covers them as the byte strings submitted. A Forestrie format carried
  inside a statement (a Forestrie-Grant, a `kcwt` endorsement, a
  delegated-spend statement) stays core deterministic, as its own
  specification requires.
- **Both content types hash the statement.** For `application/cose` the
  statement is the request body. For the `application/cbor` wrapper it is the
  inner `signedStatement` byte string.

The same statement registered with a CCF ledger and with a Forestrie log has
one digest in both. The leaf built from the digest, and the receipt that
proves it, are in [checkpoints-and-receipts.md](./checkpoints-and-receipts.md)
§4.

## 3. The endorsement artifact

A CBOR Web Token (RFC 8392): an untagged COSE Sign1 whose payload is a CWT
claims set, carried as a COSE message — not a byte string — at `kcwt`
(RFC 9528 §3.5.3.1). This is version 3.

```cddl
endorsement = COSE_Sign1<
  protected: {
    1: -65800,                ; ALG_ES256_WEBAUTHN
    4: bstr .size 32,         ; kid = the passkey root's x coordinate
    16: tstr                  ; typ, the v3 identifier (below)
  },
  unprotected: {
    -65800: [authenticatorData: bstr, clientDataJSON: bstr]
                              ; TBD1, the WebAuthn assertion envelope; the
                              ; number is the algorithm's, reused (see the
                              ; label registry, section 4)
  },
  payload: bstr .cbor {
    4: uint,                  ; exp: NumericDate seconds, exclusive
    5: uint,                  ; nbf: NumericDate seconds, inclusive
    8: {                      ; cnf (RFC 8747)
      1: {                    ; COSE_Key: the session public key
        1: 2,                 ; kty: EC2
        -1: 1,                ; crv: P-256
        -2: bstr .size 32,    ; x
        -3: bstr .size 32     ; y
      }
    }
  }
>
```

- **The type is in the *protected* header**, so it is signed. It is `typ`
  (label 16, RFC 9596), which names the type of the complete COSE object:
  `application/vnd.forestrie.session-key-endorsement.v3+cwt`. `+cwt` is the
  registered structured suffix for CWTs.
- **Earlier versions are rejected, not grandfathered.** A v2 token
  (content type `…session-key-endorsement.v2+cbor`, text-keyed payload in
  milliseconds) and a v1 token (`…session-key-endorsement+cbor`, no window)
  fail verification outright.
- **The claims are exactly `exp`, `nbf` and `cnf`**, and the COSE_Key holds
  exactly the four labels shown, in deterministic CBOR. Any other claim or
  key label is a decode failure — the shape is checked, not merely read.
- **There is no `iss`.** The issuer is the key named by `kid`; the trust
  anchor is the grant's `grantData`, not a name.
- `signature` is the raw 64-byte P1363 `r ‖ s`, low-s normalised.
- The envelope, challenge binding and `webauthn.get` check are exactly as in
  [the delegation document](./delegation-and-webauthn-envelopes.md) §1; this
  artifact reuses that machinery unchanged. The envelope stays in the token's
  own unprotected header, because the passkey signs over the token's
  protected header; the entry's protected header commits it with the rest of
  the token.

### 3.1 Why the token is typed rather than bare

A bare key confirmation under a generic WebAuthn envelope would be confusable
with any future artifact that confirms a key. The explicit `typ` in the
protected header is the domain separation.

### 3.2 The validity window

`nbf` and `exp` are CWT NumericDates: **whole seconds** since the Unix epoch,
as unsigned integers. A floating-point or tagged date is a decode failure.
`nbf` is **inclusive** and `exp` **exclusive**, as CWT defines them. The
check is made in the idtimestamp's time domain, milliseconds, which every
entry has and which the leaf hash binds — so the window is checkable offline
from public artifacts, with no clock and no service call.

An entry is inside the window iff
`nbf × 1000 <= leafIdtimestampMs < exp × 1000`.

Malformed windows are rejected: `exp <= nbf`, or an `nbf` further in the
future than the verifier's skew tolerance. Whole seconds lose nothing: windows
are days long, and the skew and backdate tolerances are minutes.

**Window length is the client's choice**, defaulting to seven days. This is
safe to leave to the client because it bounds only the client's own session
key: a longer window lengthens the user's own exposure and grants no capability
the grant does not already scope. A service-side maximum would be optional
hardening, not a requirement.

The window is what retires the otherwise-unbounded life of a superseded
session key. Once it lapses the endorsement stops being admissible regardless
of who holds it — no revocation list, no per-log state anywhere.

## 4. The endorsed entry

```cddl
endorsed-leaf = COSE_Sign1<
  protected: {
    1: -7,                    ; ES256 — the unchanged per-turn profile
    3: tstr,                  ; content type, unchanged
    4: bstr .size 32,         ; kid = the SESSION key's x coordinate
    13: endorsement,          ; kcwt: the section 3 token, as a COSE message
    * label => any            ; what the entry's type defines, e.g. 15
  },
  unprotected: {},            ; written empty; not read (ADR-0077)
  payload: bstr               ; unchanged
>
```

The **entry's signature profile is untouched** — it is the same plain-ES256
entry it always was. Only its protected header grew.

The endorsement is covered by the entry's signature and by every statement
digest over the protected header. It is also self-authenticating under the
passkey root, so a verifier checks it under the root first (§5.2).

**The endorsement counts only at protected `kcwt`.** The retired label
`-65801` in the protected header is a refusal (§5.3). In the unprotected
header, `kcwt` and `-65801` are neither read nor refused
([ADR-0077](../adr/adr-0077-an-entrys-unprotected-kcwt-65800-and-65801-are-ignored.md)):
that header is not committed (§2.1), so a token there endorses nothing, and
the entry is admitted as if it were absent. Forestrie writes an endorsed
entry's unprotected header empty.

**The browser attaches the endorsement before signing**, and the Durable Object
forwards the client's bytes untouched — it performs no decoration. This matters
for the audit story: there is exactly one byte sequence, produced by the user,
and it is the one that gets committed.

`TBD1` belongs only inside the endorsement token at `kcwt`. A WebAuthn
envelope (`TBD1`, `-65800` until it is assigned) in the unprotected header of
an entry whose own algorithm is not `-65800` is never an endorsement, and it
is neither read nor refused
([ADR-0077](../adr/adr-0077-an-entrys-unprotected-kcwt-65800-and-65801-are-ignored.md)).
An entry whose own algorithm is `-65800` is refused (§5.5).

## 5. Admission — the normative rules

Admission at the SCRAPI edge is **the only enforcement point in the platform
for who may sign an entry**, for every custody shape. Nothing downstream
inspects an entry's signer: the sequencer computes the entry-digest, the sealer verifies
leases, the publisher lifts proofs, the contract verifies the root and the
delegation. A pre-flight elsewhere — including the client's own — is a
courtesy, never a substitute.

### 5.0 Admission order

The checks run in this order, and the first failure refuses the entry.
The order is a choice of this specification, not of ADR-0072; it decides
only which stable reason an entry with several faults receives, and the
conformance vectors pin it:

1. the strict envelope (§5.5);
2. the entry's own algorithm (§5.5);
2a. the retired `-65801` in the protected header, refused as
   `endorsement_invalid` (§5.3), after the whole protected header has been
   read as valid and before the signer is resolved;
3. the signer source and the endorsement (§5.1 to §5.3).

### 5.1 Exactly one signer source

The pair *(kid binding, signature verification key)* is derived from **exactly
one** source:

| Condition | Binding | Verification key |
|---|---|---|
| No endorsement at protected `kcwt` | The binding derived from `grantData` by root algorithm ([log-authority-and-grants.md](./log-authority-and-grants.md) §2.2) | The key imported from `grantData` |
| Endorsement at protected `kcwt` | The x coordinate of the endorsement's `cnf` key | The `cnf` key, `x‖y` |

When an endorsement is present the **custodian 16-byte branch is not
consulted**.

### 5.2 Verification order

1. The endorsement must verify as a §3 artifact **under the `grantData`
   root** — the trust anchor is the coordinate pair from the grant, so
   `kid == root x` is pinned.
2. User verification is required **iff** the grant carries
   `GF_REQUIRES_USER_VERIFICATION`. User presence is always required.
3. The window is checked against the service clock, with a small
   forward-tolerance for skew.
4. The binding becomes the `cnf` key's x; the entry's signature is verified
   under the `cnf` key.

### 5.3 Fail-closed, with distinct reasons

**A present-but-invalid endorsement is a refusal, and admission never falls
back to the `grantData` binding.** Falling back would let anyone strip a valid
endorsement and be admitted under the `grantData` binding instead.

| Reason | Fires when |
|---|---|
| `signer_mismatch` | `kid` does not equal the resolved binding. Reserved for exactly that |
| `endorsement_invalid` | Malformed, wrong algorithm, wrong `typ`, v2 or v1; or the retired `-65801` in the protected header. An endorsement in the unprotected header, at `kcwt` or `-65801`, is not read, so it is not refused (§4; [ADR-0077](../adr/adr-0077-an-entrys-unprotected-kcwt-65800-and-65801-are-ignored.md)) |
| `endorsement_root_mismatch` | Verifies as an artifact, but not under this grant's `grantData` |
| `endorsement_uv_required` | The grant requires user verification; the assertion lacks the flag |
| `endorsement_expired` | Outside the window, in either direction, or a malformed window |

The strict-envelope reasons (`envelope_not_shortest_form`,
`envelope_malformed`, `protected_header_invalid`) and
`webauthn_entry_unsupported` are in §5.5. They are checked before this
table's reasons (§5.0).

> **Why a bad signature is a root mismatch.** The trust anchor is a raw
> coordinate pair taken from the grant, so "this signature does not verify"
> and "this endorsement was issued under a different root" are the *same
> observation* — there is no second anchor to test against that would separate
> them. Reporting them as distinct reasons would promise a distinction the
> verifier cannot make. `endorsement_invalid` therefore covers only failures
> decidable *before* signature verification: shape, algorithm, type, version,
> placement. (ADR-0065 §4 originally listed bad signatures under
> `endorsement_invalid`; it was amended on 2026-08-30 to match.)

> **Implementation note — one reason is unreachable at admission.** A separate
> `endorsement_not_yet_valid` distinction exists in the verification library
> but collapses into `endorsement_expired` at the admission edge, because the
> service's skew tolerance already absorbs the not-yet-valid case. Offline
> verifiers can and do distinguish the two.

### 5.4 The window check cannot be cached

The window check runs on every request, **structurally outside any cache**. A
cache of verified endorsements is an optimisation only: it may store "this
endorsement verified against this root" and nothing else, so it can never admit
more than an uncached verify would.

The constraint is recorded because it governs a cache if one is ever added;
whether one exists is in [implementation-status.md](./implementation-status.md).

### 5.5 The strict envelope, and the entries refused

**The outer COSE_Sign1 is held to shortest form.** Admission requires
definite lengths, shortest-form heads, exactly four elements and no trailing
bytes, so every verifier rebuilds the same outer head and the entry-digest
(§2.1) is unambiguous. A submitted statement that fails is refused with one
of these stable reasons:

| Reason | Fires when |
|---|---|
| `envelope_not_shortest_form` | The outer COSE_Sign1 uses any indefinite length or non-shortest head, for example the array head `98 04` in place of `84` |
| `envelope_malformed` | Anything else is wrong with the outer structure: not exactly four elements, wrong element types, a tag other than 18, or trailing bytes |
| `protected_header_invalid` | The protected header is not valid CBOR ([ADR-0074](../adr/adr-0074-strict-statement-protected-headers-and-the-scope-of-low-s.md) D1): it is not a map, has a label that is not an integer or a text string (a simple value such as `true`, a float, a byte string or a tag is not a label), holds text that is not valid UTF-8, nests an item deeper than 16 (a label's value is depth 0, and each item a container or tag holds is one deeper, as [ADR-0072](../adr/adr-0072-mmr-profile-01-adoption.md) D6 counts it), or has a label twice. Head lengths and key order inside it stay the signer's, and the unprotected header is not decoded at all. "Valid" means this list and no more, not every condition of RFC 8949 section 5: a map nested under an unread label may repeat a key, a tag's content is not checked against its number, and a label may be any integer its head holds, beyond int64 included (a receipt's protected header is held to ADR-0072 D6 as [ADR-0075](../adr/adr-0075-receipt-header-values-are-stepped-over.md) amends it: stricter on the form and range of its labels, which are in shortest form and bytewise order and stay within int64, though a text label is not checked as UTF-8; inside values it is checked only for well-formedness and depth, not for UTF-8 or head form) |
| `webauthn_entry_unsupported` | The entry's own `alg` is `-65800` (§5.5, below) |

**No entry is signed with the WebAuthn algorithm.** Admission refuses an
entry whose own `alg` is `-65800`. The value of `alg` is read only as an
untagged integer, so an `alg` written under a tag (`c1 <-65800>`, `c3 <-65800>`)
is not `-65800` and is not refused here. The assertion signs over the protected
header, so its envelope can only ride in the unprotected header, which is
committed by nothing (§2.1), and the entry's signer could not be verified
from committed bytes. The WebAuthn algorithm stays for endorsements (inside
`kcwt`) and for delegations. Nothing else in a submitted statement's
unprotected header is read, refused or committed: not a WebAuthn envelope at
`-65800` under another algorithm, not an endorsement at `kcwt` or `-65801`
(§4;
[ADR-0077](../adr/adr-0077-an-entrys-unprotected-kcwt-65800-and-65801-are-ignored.md)),
and not any other label.

## 6. Offline verification

There is exactly **one** route, and no fallback. An entry without an
endorsement is not verified under the root here — that is the plain path for
root-signed logs. The earlier export-fed route, which resolved the endorsement
from a `/receipts` payload, was **removed rather than retained as a fallback**:
the endorsement an auditor needs is inside the committed entry.

Four stages, in order:

| Stage | Checks |
|---|---|
| `endorsement` | The §3 token, read from the entry's protected `kcwt`, verifies under the root; user verification per policy. As at admission, an endorsement or envelope in the entry's unprotected header is not read (§4) |
| `leaf` | `kid` equals the `cnf` key's x; the entry's signature verifies under the `cnf` key |
| `window` | The receipted idtimestamp, in milliseconds, falls within `[nbf × 1000, exp × 1000)` — **no skew tolerance** |
| `receipt` | The entry's entry-digest (§2.1) and the proof's ts-leaf-data give the leaf the path starts from, at the receipted index; inclusion verifies |

Inputs are the log root key as raw `x‖y` (the `grantData`, which the contract
binds as the log's root), the registered entry bytes (tagged or untagged), and
the receipt. The idtimestamp comes from the receipt's ts-leaf-data. Where the
verifier is also given a transparent statement with several receipts at `394`,
the caller says whether a Forestrie registration service minted it
([checkpoints-and-receipts.md](./checkpoints-and-receipts.md) §4). Nothing
else, and no network.

A receipt that fails before the leaf is computed fails with a stable reason:
`ts_leaf_data_unsupported` (ts-leaf-data is not `0x01` followed by 8 bytes),
`vds_unsupported`, `vds_mismatch` (the verifiable data structure value is
absent, unsupported, or differs from the trusted one), or `path_too_long`
(`index_height(index) + len(path)` exceeds 62).

**Online and offline check the same window against different clocks**, and the
difference is intentional. Admission uses wall-clock time with a small skew
tolerance, because at admission the entry has no idtimestamp yet — the
sequencer has not assigned one. Offline uses the entry's idtimestamp, which is
monotonic and time-ordered, carried in the receipt's ts-leaf-data and bound by
the leaf hash the receipt proves. **The offline check is the
authoritative one**; the online check is a fast refusal that keeps
unverifiable entries out of the log in the first place.

## 7. Constants that must agree

Four timing constants are declared independently and must remain consistent.
How that agreement is enforced is recorded in
[implementation-status.md](./implementation-status.md).

| Constant | Value | Declared in | Purpose |
|---|---|---|---|
| Not-before skew | 5 minutes | The admission edge **and** the client Durable Object, separately | Forward tolerance for clock skew |
| Not-before backdate | 60 seconds | The browser | Endorsements are backdated so a just-issued one is never rejected as future-dated |
| Renewal window | 24 hours | The browser | Re-endorsement is scheduled this far before the window lapses |
| Default window | 7 days | The verification library | Client-overridable |

The backdate is sized against the skew, in a different repository, with no code
linkage.

## 8. Rotation, recovery and what an attacker gets

**Rotation** is one gesture: post the same root with a new session key and a
fresh endorsement over it. There is no support flow and no per-log state to
update.

**Custody cannot be downgraded.** Once a passkey root is pinned, a
bare 4a-shape post — a raw key with no endorsement — is refused. Script in the
page must never be able to move the user off passkey custody silently.

**The root is trust-on-first-use and cannot be changed.** A later post naming a
different root is refused. This is why upgrading an existing software-rooted
log to a passkey means starting a new log: a log's root cannot be swapped, and
that immovability is precisely what stops anyone else swapping it either.

**Replay gains nothing.** The endorsement is public and appears in every
export. Presenting it confers no capability — writing an entry still needs the
session *private* key, which is non-extractable.

**Scope.** The payload carries no log id, so one passkey root owning several
logs may reuse one endorsement across them. That is the same person and the
same non-extractable browser key, scope comes from the grant, and since the
endorsement now rides inside each committed entry its effective scope is the
entry it is attached to. Recorded as accepted.

## Open questions

- **Index scoping was deferred, and a use case has since appeared.** A payload
  carrying an MMR index range was assessed and set aside: a range cannot be
  enforced at admission, because the sequencer assigns the index afterwards.
  The observation that made it tractable — a browser does know its own indices
  — is what produced the idtimestamp window instead, as the contained form of
  the same idea. It buys tighter scoping than a time window; it is not needed
  for auditability, which the current design already delivers.

  What has changed is the *motivation*. Grant-funded work — one party buying
  bounded provability that a second party draws down — needs an allowance
  scoped to a **signer**, and the publish grant cannot express one: its ceiling
  bounds the log, not an issuer (see
  [log-authority-and-grants.md](./log-authority-and-grants.md) §7). Giving each
  task its own log sidesteps that; carrying an explicit "this signer may add
  *n* entries from index *i*" permission expresses it directly. The second is
  enforceable **only here, at admission** — the contract sees checkpoints, never
  per-entry signers — and a *starting* index makes the check a bounded forward
  count rather than a scan, which is what the rejected *range* form could not
  offer. The open part is not the check but the carrier: the grant map is
  closed, so such a permission needs a derived-policy home. Worth a recorded
  decision under `adr/` before anything depends on it.
- **Registering the endorsement as the log's first entry** was also deferred.
  It is admissible with no change and would give a receipted succession
  record. Not needed once every entry carries its own endorsement, and it adds
  a second artifact type to register and order.

Whether the admission edge and the client pre-flight agree on the
user-verification policy is recorded in
[implementation-status.md](./implementation-status.md).

## References

- [receipt-trust-model.md](./receipt-trust-model.md) — where this fits among
  the four trust questions.
- [delegation-and-webauthn-envelopes.md](./delegation-and-webauthn-envelopes.md)
  — the assertion envelope and challenge binding this artifact reuses.
- [key-custody-and-choice.md](./key-custody-and-choice.md) — the custody
  options and how to leave.
- [ADR-0064](../adr/adr-0064-passkey-session-key-endorsement.md) — the custody
  split and the original artifact.
- [ADR-0065](../adr/adr-0065-endorsed-session-key-admission.md) — payload v2,
  the window, and the admission rules.
- [ADR-0071](../adr/adr-0071-session-key-endorsement-in-kcwt.md) — the
  protected-header placement at `kcwt`, and the v3 token.
- [ADR-0072](../adr/adr-0072-mmr-profile-01-adoption.md) — the entry-digest
  (D2), nothing unprotected committed (D4), and the strict envelope.
