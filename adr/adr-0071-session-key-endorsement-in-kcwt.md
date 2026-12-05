---
id: adr-0071-session-key-endorsement-in-kcwt
title: "The session-key endorsement rides in the protected header, as a kcwt CWT"
status: ready
created: 2026-11-28
updated: 2026-11-28
categories: [WEBAUTHN, CUSTODY, VERIFICATION, ADMISSION, WIRE-FORMAT]
amends: [adr-0064-passkey-session-key-endorsement, adr-0065-endorsed-session-key-admission]
decisions: [adr-0067-webauthn-envelope-label-shares-the-algorithm-number]
refs:
  - "https://www.rfc-editor.org/rfc/rfc9528.html#section-3.5.3.1"
  - "https://www.rfc-editor.org/rfc/rfc9943.html#section-6.3"
  - "https://github.com/ietf-wg-scitt/draft-ietf-scitt-receipts-mmr-profile/pull/70"
---

# ADR-0071: The session-key endorsement rides in the protected header, as a kcwt CWT

## Context

A passkey-rooted log signs its entries with a session key. The session-key
endorsement, a COSE Sign1 by the passkey root over the session key and a
validity window, is the one artifact that links the log's root to each
entry's signer ([ADR-0064](./adr-0064-passkey-session-key-endorsement.md),
[ADR-0065](./adr-0065-endorsed-session-key-admission.md)).
ADR-0065 §2 carries it in each entry's **unprotected** header, at the
private-use label `-65801`. It is committed there only because admission
hashes the entire statement bytes as submitted.

That premise does not survive the standards Forestrie's receipts follow:

- [RFC 9943 §6.3](https://www.rfc-editor.org/rfc/rfc9943.html#section-6.3)
  requires that "the unprotected header of a Signed Statement MUST be set to
  an empty map before the Signed Statement can be included in a Statement
  Sequence".
- The MMR receipts profile, now a SCITT working-group draft, defines the
  statement digest a leaf commits the same way: the statement as a tag-18
  COSE Sign1 with an empty unprotected header
  ([draft PR 70](https://github.com/ietf-wg-scitt/draft-ietf-scitt-receipts-mmr-profile/pull/70)).

Under either, the endorsement drops out of the commitment. Its own
signature still authenticates it wherever it travels. What is lost is the
audit property ADR-0065 was written for: an auditor holding the receipt can
no longer show which session key the root endorsed, and an endorsement can
be swapped or dropped without breaking inclusion.

Moving the endorsement into the protected header restores the property: the
entry's signature then covers it, and every statement digest includes the
protected header. COSE already registers a header for this job.
[`kcwt`](https://www.rfc-editor.org/rfc/rfc9528.html#section-3.5.3.1)
(label 13) carries a CBOR Web Token whose `cnf` claim holds a COSE_Key, and
"CWTs sent in 'kcwt' are protected using a MAC or a signature and are
similar to a certificate". A session-key endorsement is such a certificate:
the root vouches for a key, for a period.

## Decision

### 1. The endorsement rides in the entry's protected header, at `kcwt`

```cddl
endorsed-entry = COSE_Sign1<
  protected: {
    1: -7,                    ; ES256, the session key; unchanged
    3: tstr,                  ; content type; unchanged
    4: bstr .size 32,         ; kid = the session key's x; unchanged
    13: endorsement,          ; kcwt: the section 2 token, as a COSE message
    * label => any            ; what the entry's type defines, e.g. 15
  },
  unprotected: {},
  payload: bstr / nil
>
```

- The value at label 13 is the endorsement itself, an untagged COSE Sign1
  array, not a byte string wrapping one. The registry's value type for
  `kcwt` is `COSE_Messages`.
- The entry's signature covers the endorsement, and any statement digest
  over the protected header commits it, including the MMR profile's.
- An endorsed entry's unprotected header is empty, as Forestrie writes it;
  admission does not require it ([ADR-0077](./adr-0077-an-entrys-unprotected-kcwt-65800-and-65801-are-ignored.md) D3).
- The entry's signature profile is otherwise unchanged. Entry types that
  carry CWT Claims (label 15), such as the delegated-spend statements, keep
  them.

### 2. The endorsement is a CWT (version 3)

```cddl
endorsement = COSE_Sign1<
  protected: {
    1: -65800,                ; ALG_ES256_WEBAUTHN
    4: bstr .size 32,         ; kid = the passkey root's x
    16: "application/vnd.forestrie.session-key-endorsement.v3+cwt"  ; typ
  },
  unprotected: {
    -65800: [authenticatorData: bstr, clientDataJSON: bstr]
                              ; the WebAuthn envelope (ADR-0067)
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

- The algorithm, the envelope, the challenge binding, the `webauthn.get`
  check and the low-s P1363 signature are unchanged from
  [the envelope specification](../spec/delegation-and-webauthn-envelopes.md).
- The envelope stays in the token's own unprotected header. The passkey
  signs over the token's protected header, so the envelope can never sit
  in it. It is committed all the same, because the whole token sits in the
  entry's protected header.
- Domain separation moves from the content type (label 3) to `typ`
  (label 16, RFC 9596), which names the type of the complete COSE object.
  `+cwt` is the registered structured suffix for CWTs (RFC 8392).
- The claims are exactly `exp`, `nbf` and `cnf`, and the COSE_Key holds
  exactly the four labels shown, all in deterministic CBOR. Anything else
  is a decode failure.
- There is no `iss`. The issuer is the key named by `kid`, and the trust
  anchor is the grant's `grantData`, not a name.
- Version 2 (`…session-key-endorsement.v2+cbor`) and version 1 are
  refused, not grandfathered.

### 3. The validity window in CWT time

- `nbf` and `exp` are NumericDates (RFC 8392), written as unsigned
  integers: whole seconds since the Unix epoch. A floating-point or tagged
  date is a decode failure.
- An entry is inside the window iff
  `nbf × 1000 ≤ leafIdtimestampMs < exp × 1000`. `nbf` is inclusive and
  `exp` exclusive, as CWT defines them.
- The rest of ADR-0065 §3 stands. The window is checked against the
  entry's idtimestamp offline and against the wall clock, with skew
  tolerance, at admission. `exp ≤ nbf` is a malformed window. The length
  is the client's choice, seven days by default.
- Whole seconds lose nothing. Windows are days long, and the skew and
  backdate tolerances are minutes.

### 4. Admission and offline verification

ADR-0065 §4 and §5 stand. Only where the endorsement is read from changes:

- **Exactly one signer source.** An endorsement at protected label 13
  makes the binding the `cnf` key's x, and the entry's signature verifies
  under the `cnf` key. With no endorsement, the `grantData` binding applies
  as before.
- **An endorsement anywhere else is refused.** Label 13 in the unprotected
  header, or `-65801` in either bucket, is `endorsement_invalid`. Admission
  never falls back to the `grantData` binding.

  > **Amended 2026-12-05 by [ADR-0077](./adr-0077-an-entrys-unprotected-kcwt-65800-and-65801-are-ignored.md).**
  > Only `-65801` in the protected header is still refused. An unprotected
  > `kcwt`, or `-65801` in the unprotected header, is neither read nor
  > refused: it is not committed, so it is no endorsement, and an entry
  > with one falls to the `grantData` binding as an entry without it does.
- **The checks are unchanged.** The endorsement verifies under the
  `grantData` root (`kid` equals the root's x). User verification is
  required iff the grant sets `GF_REQUIRES_USER_VERIFICATION`. The window
  check runs on every request, outside any cache.
- **The reasons are unchanged.** `endorsement_invalid` now also covers a
  wrong `typ`, a version 2 token and a misplaced endorsement.

  > **Amended 2026-12-05 by [ADR-0077](./adr-0077-an-entrys-unprotected-kcwt-65800-and-65801-are-ignored.md).**
  > A version 2 endorsement at unprotected `-65801` is no longer read,
  > so it is not refused as `endorsement_invalid`. A session-key-signed
  > -00 entry carrying one falls to the `grantData` binding and is
  > refused as `signer_mismatch`.
- **Offline verification** keeps its four stages and reads the endorsement
  from protected label 13 of the exact registered bytes.

### 5. `-65801` is retired

Its row in the [label registry](../spec/label-registry.md) is marked
retired, and the number is not reassigned. The registry's name `TBD2`
retires with it. This decision needs no IANA registration: `kcwt`, `typ`
and the CWT claims are registered already. The envelope label `TBD1` is
unaffected, and ADR-0067 still governs it.

### 6. A hard cutover

There is no dual path. Once admission implements this decision it refuses a
version 2 endorsement at `-65801`. The change lands with the leaf change
that adopts the MMR profile's statement digest, which already resets the
logs it touches. Existing passkey-rooted logs re-onboard with a version 3
endorsement. Entries sequenced before the cutover are not re-verified under
this decision.

> **Amended 2026-12-05 by [ADR-0077](./adr-0077-an-entrys-unprotected-kcwt-65800-and-65801-are-ignored.md).**
> Admission no longer refuses a version 2 endorsement at unprotected
> `-65801`: the label is not read. A session-key-signed -00 entry that
> carries one is refused as `signer_mismatch`, and a root-signed entry
> with a stale version 2 token is admitted. Authority is unchanged.

## Consequences

- The chain from root to signer is auditable from committed bytes alone
  under RFC 9943 and the MMR profile, as it was under the whole-bytes hash
  ([rules/platform.md](../rules/platform.md) P2).
- An endorsed entry's own headers are all IANA-registered. The only
  private codepoints left sit inside the token: the algorithm and the
  envelope (P16). A generic COSE and CWT reader can parse the token and
  see the key it confirms; only checking the token's signature needs the
  Forestrie algorithm.
- Each endorsed entry carries about 445 bytes at label 13. A version 2
  endorsement measures about 470 bytes, with a real authenticator's
  134-byte `clientDataJSON`; ADR-0065's "~350 bytes" was low. The bytes
  are now inside the entry's `Sig_structure` and its statement digest, so
  anything that rebuilds the digest from the entry pays for them.
- This decision does not give endorsed entries CWT Claims.
  [RFC 9943 §6](https://www.rfc-editor.org/rfc/rfc9943.html#section-6)
  requires every Signed Statement's protected header to carry CWT Claims
  (label 15) with `iss` and `sub`. The delegated-spend statements do; a
  passkey-rooted log's per-turn entries do not. Adding them is a separate
  decision, which could ride the same cutover.
- The specification, the label registry, the delegated-spend statements,
  the glossary, the implementation status and the vector checker change
  with this decision.

## Implementation

- **canopy.** The encoding package gains the `kcwt` label and refuses
  `-65801`. The verification library builds and verifies the version 3
  token, reads it from protected label 13 and checks the window in seconds.
  Admission resolves the signer source from protected label 13. System
  specifications cover each refusal.
- **thinker.** The browser builds the version 3 token at onboarding and at
  rotation, and puts it in each entry's protected header before signing.
  The client pre-flight mirrors admission. Goldens are recaptured from a
  real authenticator.
- **The MCP verification server and the command-line client** read the
  endorsement from protected label 13, and display `kcwt` by its registry
  name.
- **Vectors.** An endorsed-entry vector, built from a real authenticator's
  assertion, once an implementation produces one.
- **arbor and univocity.** No change. Nothing downstream of admission
  inspects an entry's signer.

## Alternatives Considered

**Move `-65801` to the protected header, unchanged.** The smallest change:
the browser already attaches the endorsement before signing, and verifiers
keep the version 2 decoder. Rejected because it keeps a private label and a
private payload for a job COSE has a registered header for, while the move
to the protected header already touches every signer and verifier.

**A digest in each entry, the endorsement registered once.** Each entry
would carry a 32-byte digest of the endorsement in its protected header,
the pattern RFC 9360 gives for `x5t` with `x5chain`, and the endorsement
would be registered once per rotation. That saves about 400 bytes per
entry. Deferred: admission would need per-log state to refuse a digest that
names no registered endorsement, which ADR-0064 set out to avoid; COSE has
no registered header for a CWT's thumbprint; and the second artifact
reopens what ADR-0065 deferred about registering the endorsement as an
entry of its own. Worth revisiting if per-entry bytes come to dominate a
cost.

**Keep hashing the whole submitted statement.** Nothing changes, but the
leaf breaks RFC 9943 §6.3 and departs from the profile Forestrie's receipts
follow.

**Commit the endorsement's digest in the leaf's service-defined data.** The
MMR profile lets a transparency service add its own data to each leaf.
Rejected: the service would commit the Issuer's authority evidence on the
Issuer's behalf, outside the Issuer's signature; generic verifiers treat
that data as opaque; and the endorsement's bytes would come from the
operator's stored copy, the dependency ADR-0065 removed.

**Bind the endorsement through `external_aad`.** RFC 9360 allows binding a
certificate this way. Rejected: `external_aad` never travels with the
message, RFC 9943 says nothing about it, so a verifier that does not know
the rule supplies an empty one and the signature fails; and the log still
would not hold the endorsement's bytes.

**Make the session key the log's root through a grant.** ADR-0065's
rejection stands: the session key must never be the on-chain root, and the
authority must not mint leaf signers.

**Sign the endorsement as an ordinary ESP256 COSE Sign1.** This would
remove the private algorithm and the envelope. A passkey cannot do it: an
assertion signs `authenticatorData ‖ SHA-256(clientDataJSON)`, never the
`Sig_structure`. The WebAuthn signing extensions that could are in early
access on security keys only, sign with a derived key rather than the
passkey's own, and return a signature that carries no user-verification
flag to check. Not available.

## References

- [RFC 9528 §3.5.3.1](https://www.rfc-editor.org/rfc/rfc9528.html#section-3.5.3.1)
  — `kcwt` and `kccs`.
- [RFC 8392](https://www.rfc-editor.org/rfc/rfc8392.html) — CWT, NumericDate
  and the `+cwt` suffix; [RFC 8747](https://www.rfc-editor.org/rfc/rfc8747.html)
  — `cnf`; [RFC 9596](https://www.rfc-editor.org/rfc/rfc9596.html) — `typ`.
- [RFC 9943 §6.3](https://www.rfc-editor.org/rfc/rfc9943.html#section-6.3) —
  the empty unprotected header.
- [The MMR receipts profile, PR 70](https://github.com/ietf-wg-scitt/draft-ietf-scitt-receipts-mmr-profile/pull/70)
  — the statement digest a leaf commits.
- [ADR-0064](./adr-0064-passkey-session-key-endorsement.md) — the custody
  split and the endorsement artifact.
- [ADR-0065](./adr-0065-endorsed-session-key-admission.md) — payload
  version 2, the window and the admission rules this decision amends.
- [ADR-0067](./adr-0067-webauthn-envelope-label-shares-the-algorithm-number.md)
  — the envelope label.
- [spec/leaf-admission-and-session-endorsement.md](../spec/leaf-admission-and-session-endorsement.md)
  — the wire-level rules, as amended by this decision.
