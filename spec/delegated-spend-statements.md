# Delegated-spend statements

**Audience:** implementers of agent tooling that publishes ERC-7710
delegations, of the on-chain publication check, and of auditors that walk a
payment back to the authority that allowed it.
**Related:** [checkpoints-and-receipts.md](./checkpoints-and-receipts.md)
§4 (the entry leaf),
[leaf-admission-and-session-endorsement.md](./leaf-admission-and-session-endorsement.md)
(who may sign an entry), [label-registry.md](./label-registry.md),
[glossary.md](../glossary.md), and the vectors in
[`vectors/fixtures/erc7710-statements.json`](../vectors/fixtures/erc7710-statements.json).

## Summary

An agent spends its owner's money through a chain of
[ERC-7710](https://eips.ethereum.org/EIPS/eip-7710) delegations, held and
enforced on chain by a delegation manager. Forestrie supplies none of the
money. It supplies transparency: each reusable hop of the chain is published
as a statement in a Forestrie log, and a caveat on the hop makes it
unusable on chain until that statement is anchored.

This document specifies three statements:

- the **delegation statement**, which publishes one hop;
- the **revocation statement**, which records that a delegator disabled a
  hop on chain;
- the **spend statement**, which records a payment that a payment leaf made.

Every statement carries hashes, accounts and terms, never a payload of its
own ([P1](../rules/platform.md#p1--pipe-not-store)). A spend statement
references its settlement and does not contain it: amount, asset and payee
are read from the transaction.

"Delegation" in this document always means an ERC-7710 delegation. The
sealing delegation of a log's root key is a different artifact
([delegation-and-webauthn-envelopes.md](./delegation-and-webauthn-envelopes.md)).

## 1. The delegation framework

The formats below fix one framework: the MetaMask Delegation Framework at
version 1.3.0, whose delegation manager implements ERC-7710. A delegation is
the framework's struct:

```text
Delegation { address delegate; address delegator; bytes32 authority;
             Caveat[] caveats; uint256 salt; bytes signature; }
Caveat     { address enforcer; bytes terms; bytes args; }
```

- `authority` is the delegation hash of the parent hop, or
  `ROOT_AUTHORITY` (32 bytes of `0xff`) for the hop the funds account signs.
- `delegate` may be `ANY_DELEGATE` (`0x0000…0a11`), which lets anyone
  redeem or extend the delegation.
- A caveat's `terms` are signed. Its `args` are supplied by whoever redeems,
  are not signed, and change with each redemption.

A **hop** is a reusable delegation that confers standing authority: caps,
an expiry, and optionally a list of payees. A **payment leaf** is a
single-use delegation that pins one transfer; it is never published. Which
delegation binds a payment, and to which request, is the binding rule's
([payment-nonce-and-binding.md](./payment-nonce-and-binding.md) §3).

## 2. The delegation hash

The **delegation hash** of a delegation is its EIP-712 struct hash, the
value the framework's `EncoderLib._getDelegationHash` returns:

```text
DELEGATION_TYPEHASH = keccak256("Delegation(address delegate,address delegator,"
                        "bytes32 authority,Caveat[] caveats,uint256 salt)"
                        "Caveat(address enforcer,bytes terms)")
CAVEAT_TYPEHASH     = keccak256("Caveat(address enforcer,bytes terms)")

caveatHash(c)   = keccak256(abi.encode(CAVEAT_TYPEHASH, c.enforcer, keccak256(c.terms)))
delegationHash  = keccak256(abi.encode(DELEGATION_TYPEHASH, delegate, delegator,
                    authority, keccak256(caveatHash(c0) ‖ caveatHash(c1) ‖ …), salt))
```

It covers the delegate, the delegator, the authority, each caveat's enforcer
and terms in order, and the salt. It does not cover the caveats' `args` or
the signature.

The delegator signs a different value, the typed-data digest
`keccak256(0x19 ‖ 0x01 ‖ domainSeparator ‖ delegationHash)`, where the
domain is `EIP712Domain(name "DelegationManager", version "1", chainId,
verifyingContract = the delegation manager)`. **A statement carries the
struct hash, never the digest.** The delegation manager hands each caveat
enforcer the struct hash, so a statement that carries the digest publishes
a value nothing on chain ever checks, and leaves its hop unpublished. That is
the easiest mistake for tooling to make, and the vectors test it (§8.2).

## 3. The common envelope

Each statement is a COSE_Sign1 with an attached payload, registered in a log
like any other statement and admitted under the log's usual signer rules
([leaf-admission-and-session-endorsement.md](./leaf-admission-and-session-endorsement.md)
§5). It is signed by the log's **statement-signing key**, which is never the
key that signs delegations: the agent tooling refuses to use one key for
both.

A statement is registered either as the bare COSE_Sign1 array or as a
**tag-18** COSE_Sign1: CBOR tag 18, the byte `0xd2`, then the array. The
entry commits the **data-hash form** of the statement (tag 18 always
present, unprotected header `a0`; §8), so the bytes an entry commits
always start `d2 84`, and so does the `prefix` the publication check
rebuilds (§8). The signature and the protected header do not cover the
tag. Tag 18 is the only tag a statement may hold, once, outermost;
everything this document says of a statement's bytes applies to the
data-hash form, and everything it says of its structure applies to the
array inside the tag.

```cddl
spend-statement-protected = {
  1 => int,              ; alg: -7 (ES256) or -65799 (KS256)
  3 => tstr,             ; content type, one per statement type (below)
  4 => bstr,             ; kid of the statement-signing key
  ? 13 => any,           ; kcwt: the session-key endorsement, where the
                         ; log's signer rules require it
  15 => {                ; CWT claims (RFC 9597)
    1 => tstr,           ; iss: the signer, as the registration service names it
    2 => tstr,           ; sub: lowercase hex of the delegation hash the statement is about
  },
}
```

| Statement | Content type | Logged by |
|---|---|---|
| Delegation | `application/univocity.erc7710-delegation+cbor` | The hop's delegator, in the log its publication caveat names |
| Revocation | `application/univocity.erc7710-revocation+cbor` | The hop's delegator, in the log that published the hop |
| Spend | `application/univocity.erc7710-spend+cbor` | The spender, the delegator of the payment leaf, in its own log |

`sub` names the hop for a delegation or revocation statement and the
payment leaf for a spend statement. The unprotected header is empty. A
log whose signer rules require the session endorsement
([leaf-admission-and-session-endorsement.md](./leaf-admission-and-session-endorsement.md)
§4, §5.1) carries it in the protected header at `kcwt` (`13`), as the
CDDL above shows. The §8.1 tag scan covers the endorsement's bytes like
any other.

The payload of every statement type is a map in one key space: a key means
the same thing in every type that uses it.

| Key | Name | Type | In |
|---|---|---|---|
| `1` | `v` | uint, `1` | every type |
| `2` | publication anchor | bstr, 64 bytes: `DELEGATION_TAG ‖ delegation hash` | delegation only |
| `3` | chain id | uint, the EIP-155 chain id of the funds chain | every type |
| `4` | delegation manager | bstr, 20 bytes | every type |
| `5` | hop | the delegation as signed (§4) | delegation |
| `6` | delegate log | bstr, 32 bytes: the delegate's log id in the padded wire form | delegation |
| `7` | depth | uint (§4) | delegation |
| `8` | delegation hash | bstr, 32 bytes, bare | revocation, spend |
| `9` | transaction hash | bstr, 32 bytes | spend; revocation, optional |
| `10` | purpose | map (§7) | delegation, spend |
| `11` | reason | tstr, not empty | revocation |

Keys `2` and `8` both carry a delegation hash. Only key 2, in a delegation
statement, carries it after `DELEGATION_TAG`; key 8 carries it bare, so a
revocation or spend statement never publishes the hop it is about (§8.1).

## 4. The delegation statement

```cddl
delegation-payload = {
  1 => 1,                     ; v
  2 => bstr .size 64,         ; DELEGATION_TAG ‖ delegation hash
  3 => uint,                  ; chain id of the funds chain
  4 => bstr .size 20,         ; delegation manager
  5 => hop,
  6 => bstr .size 32,         ; the delegate's log id
  7 => uint,                  ; depth
  10 => purpose,
}

hop = [
  delegate:  bstr .size 20,
  delegator: bstr .size 20,
  authority: bstr .size 32,   ; the parent's delegation hash, or ROOT_AUTHORITY
  caveats:   [* [enforcer: bstr .size 20, terms: bstr]],
  salt:      bstr .size 32,   ; the uint256 salt, big-endian
  signature: bstr,
]

purpose = {
  ? 1 => uint,                ; payment kind, a spend's only (§7)
  ? 2 => bstr .size 32,       ; purpose digest, with key 1
  ? 3 => tstr,                ; description, in words, not empty
  ? 4 => bstr .size 32,       ; intent digest
}
```

```text
DELEGATION_TAG = SHA-256( UTF-8 "univocity/erc7710-delegation/v1" )
               = b09bc7d90e4fa6b305d213aa3f89a5df627c8bace691cabe3ccbe1bd85251649
```

- **Key 2 is the anchor the chain checks.** It is the 32-byte tag followed
  by the hop's delegation hash, contiguous, so the publication check can
  rebuild the statement bytes around the hash it is given without parsing
  CBOR (§8).
- **Key 5 is the hop as signed**, without the caveats' `args`, which are not
  signed and change with each redemption. Publishing the signature lets
  anyone check the delegator offline. It gives nobody else the power to
  redeem: a hop names its delegate, and the delegation manager lets only
  that delegate redeem it or sign beneath it. The issuing tools never sign
  a hop for `ANY_DELEGATE`; only a payment leaf is open.
- **Caps, period, expiry and payees are the caveats' terms**, and the
  statement does not restate them. A restated cap could disagree with the
  one the chain enforces; the terms are the ones that bind.
- **Key 6 names the delegate's log**, where the delegate publishes its own
  hops and records its spending, so an auditor can walk forward from a hop.
- **Key 7, depth,** is the most delegations a chain may hold beneath this
  hop, the payment leaf included. No caveat enforces depth on chain. The
  issuing tools refuse to sign a hop that declares more depth than its
  parent allows beneath it, and an auditor flags a redeemed chain that holds
  more delegations beneath a hop than the hop declares.
- **Key 10, the purpose,** says what the hop is for: a description, and
  optionally an intent digest (§7). It carries no payment kind.

## 5. Revocation

```cddl
revocation-payload = {
  1 => 1,                     ; v
  3 => uint,                  ; chain id of the funds chain
  4 => bstr .size 20,         ; delegation manager
  8 => bstr .size 32,         ; the revoked hop's delegation hash
  ? 9 => bstr .size 32,       ; the disableDelegation transaction's hash
  11 => tstr,                 ; reason, not empty
}
```

A revocation statement mirrors the framework's `disableDelegation`, which a
delegator calls on the delegation manager to stop a hop being redeemed. The
statement does not revoke anything: the chain does. It records that the
delegator meant to, why, and, once the call has been mined, in which
transaction (key 9), so an auditor reading the log sees the hop's end beside
its start. The delegator signs it in the log that published the hop, with
the same statement-signing key.

## 6. Spend

```cddl
spend-payload = {
  1 => 1,                     ; v
  3 => uint,                  ; chain id of the funds chain
  4 => bstr .size 20,         ; delegation manager
  8 => bstr .size 32,         ; the payment leaf's delegation hash
  9 => bstr .size 32,         ; the redeeming transaction's hash
  10 => purpose,              ; with keys 1 and 2 (§7)
}
```

The spender records each payment in its own log, the delegate log its
parent hop names. Key 8 is the delegation hash of the payment leaf that
made the payment, and key 9 the transaction that redeemed it. The leaf is
never published, but the delegation manager logs every delegation it
redeems, so an auditor finds the leaf in the transaction by its hash, then
walks its authority links up to the published hops. Amount, asset and payee
are read from the transaction, never restated: a restated amount could
disagree with the transfer the chain made.

## 7. The purpose

| Key | Name | Delegation | Spend |
|---|---|---|---|
| `1` | payment kind | absent | required |
| `2` | purpose digest | absent | required |
| `3` | description | required | optional |
| `4` | intent digest | optional | optional |

A spend's kind says whom it paid and for what. The kinds are an open
registry: a decoder accepts any unsigned kind, and a later kind is added
without a new statement version. An auditor reports a kind other than 1 to 3
as an unverified claim, as it does for kind 4, because it has no payment
nonce to check the purpose digest against.

| Kind | Paid for | Purpose digest |
|---|---|---|
| `1` | a grant, to a registration service | the grant's, as the payment nonce defines it |
| `2` | an onboarding, to a registration service | the onboarding request's, likewise |
| `3` | credits, to a registration service | the credit purchase's, likewise |
| `4` | anything else, to a seller | the seller's reference for what was bought |

For kinds 1 to 3 the purpose digest is the one the payment nonce is built
from ([payment-nonce-and-binding.md](./payment-nonce-and-binding.md) §2), so
an auditor checks a spend against its leaf: the nonce over the kind, the
purpose digest and the chain's root delegator is the leaf's salt. That is
not enough on its own: key 8 of a kind 1 to 3 spend must be a **payment** of
key 9's transaction, so the receipt the auditor uses is the one key 9
names, and no other. The auditor runs the binding rule
([payment-nonce-and-binding.md](./payment-nonce-and-binding.md) §3.2) on
that transaction's receipt and requires key 8, under the spend's chain and
delegation manager, to be among its payments, with the nonce over the kind,
the purpose digest and that payment's root equal to the payment's salt. The
auditor runs the rule with the USDC contract and the registration payee from
its own configuration for the spend's chain and manager
([payment-nonce-and-binding.md](./payment-nonce-and-binding.md) §3.1),
never the payee a leaf's pin names; a leaf pinned elsewhere binds nothing,
and the spend is refused. A
leaf salted beneath a salted hop pays nothing, because the hop nearest the
root binds; a spend that names such a leaf is refused, although its leaf's
salt matches. A seller's
payment (kind 4) carries no payment nonce, and its digest is whatever
reference the seller gave.

The intent digest (key 4) is the SHA-256 of an off-log document stating the
owner's intent, for example an AP2 IntentMandate. The document stays with
its owner; the statement holds only its digest.

## 8. Publication

**An anchored entry in log `L` whose statement bytes contain
`DELEGATION_TAG ‖ H` publishes `H` in `L`.** For a statement registered
through admission, the statement bytes are the data-hash form of the
statement (§8.2 states what else the chain honours): tag 18, the protected header, the empty
unprotected map `a0`, the payload and the signature
([leaf-admission-and-session-endorsement.md](./leaf-admission-and-session-endorsement.md)
§2.1). The entry's leaf is the usual one
([checkpoints-and-receipts.md](./checkpoints-and-receipts.md) §4):

```text
entry-digest = SHA-256( statement bytes )
ts-leaf-data = 0x01 ‖ idtimestamp                 ; 9 bytes
leaf         = SHA-256( 0x00 ‖ be8(index + 1) ‖ SHA-256(ts-leaf-data)
                        ‖ entry-digest )
```

The on-chain publication check (`PublishedEnforcer`) receives `H` from the
delegation manager and, from whoever redeems, the statement bytes before the
anchor (`prefix`), the bytes after it (`suffix`), the idtimestamp and an
inclusion path with its node index. It rebuilds

```text
statement bytes = prefix ‖ DELEGATION_TAG ‖ H ‖ suffix
```

and the leaf, with `index` the proven node index, and checks the leaf's
inclusion against the log's anchored state. It builds the same leaf as the
grant commitment ([log-authority-and-grants.md](./log-authority-and-grants.md)
§4). The redeemer's inputs are unsigned and untrusted: they can only
reproduce a leaf that is already in the log. Each statement vector gives
`prefix`, `suffix`, the idtimestamp, the node index and the leaf.

The check proves **presence, not form**. It is as strong as the log's write
path: anyone with a grant to the log can register a statement that holds
the tag, so a delegator names a log whose grants it controls.

### 8.1 The tag stays out of the other types

A revocation or spend statement carries its delegation hash bare, at key 8,
and never encodes `DELEGATION_TAG`, anywhere in its bytes. A registration
service that accepts these two types first applies the admission envelope
(ADR-0072 D2; reasons in
[leaf-admission-and-session-endorsement.md](./leaf-admission-and-session-endorsement.md)
§5.5) and then its own rules below. It strips a single leading tag 18 (§3),
classifies the statement by its content type, and refuses, on its route, a
statement of either type whose bytes hold the tag, headers included. That keeps a
revocation from publishing the very hop it revokes, and a spend from
publishing anything, by accident or on purpose.

### 8.2 What an auditor accepts

Nothing stops someone with a grant to a log, or its checkpoint authority,
from putting the tag in some other statement. The auditor judges an anchored
**entry**, exactly as the on-chain check (`PublishedEnforcer`) does:

1. **Find the committed preimage.** Given the statement's bytes and the
   anchored entry (its node index, idtimestamp and leaf), the auditor tries
   two preimages, in this order:
   1. the bytes as given, if their SHA-256, as the entry-digest, reproduces
      the anchored leaf;
   2. otherwise the data-hash form (§8) rebuilt from the bytes' four
      COSE_Sign1 elements, if it reproduces the leaf, tried only where the
      elements can be located (the lenient read, below). Leading tags, the
      outer array's head or indefinite length, the unprotected header,
      elements after the fourth and bytes after the array do not survive
      into the form.

   Both match only when they are the same bytes.
2. **Check the leaf.** Build the leaf from the entry's node index, its
   idtimestamp (the ts-leaf-data) and the entry-digest of the preimage, and
   check it is the leaf at that position. The node index names the only place
   in the log the entry can sit, and the log's leaves are public, so the
   auditor compares against the published leaf there, or verifies the
   inclusion path against the anchored state. Bytes that reproduce no anchored
   leaf publish nothing, and the auditor records `not_anchored`: its only
   refusal.
3. **Search** whichever preimage matched for every `DELEGATION_TAG ‖ H`,
   just as `PublishedEnforcer` accepts any `prefix ‖ DELEGATION_TAG ‖ H ‖
   suffix` it is given.

A **strict data-hash form** is a preimage that the data-hash form rebuilt
from it equals byte for byte, with no form fault: the leading tag 18 and the
outer head exactly `d2 84`, every element head shortest and definite, the
protected header, payload and signature byte strings (the payload possibly
`null`), the protected header's content valid CBOR (a map whose labels are
integers or text strings, text that is valid UTF-8, nesting at most 16 as
[ADR-0072](../adr/adr-0072-mmr-profile-01-adoption.md) D6 counts it, and no
duplicate labels; anything else is `protected_header_invalid` at
admission), and the unprotected header exactly `a0`. The unprotected header
and the lenient read stay decode-free: they find extents and decode no text. A strict data-hash
form is classified below. Any other preimage is *malformed*, including one
with a missing or different leading tag, an outer head other than `d2 84`, or
an unprotected header other than `a0`, so bytes anchored as given with those
cannot read as well formed. A preimage is also malformed with any of:

- trailing bytes, or a fifth element;
- elements that cannot be located, or bytes that are no COSE_Sign1;
- a form fault: a chunked or non-shortest element head, an element of the
  wrong type (which the elements being locatable does not prevent), or a
  protected header that is not valid CBOR in the sense above.

Every tag in such a preimage is still a publication, flagged
`malformed-entry`. A checkpoint authority can append a leaf that canopy's
strict admission
([leaf-admission-and-session-endorsement.md](./leaf-admission-and-session-endorsement.md)
§5.5) would refuse, and `PublishedEnforcer` proves presence, not form, so the
chain honours the tag in it, and the auditor exists to report what the chain
honours.

There is no false positive: the bytes must be a SHA-256 preimage of the leaf
anchored at that index, so nobody can have the auditor report a publication
the log does not hold. This closes the gap: every publication the chain honours
is one the auditor reports when given the redeemer's bytes.

The search is a byte search within one statement, never a walk of the log. One
leaf always gets one verdict, the one the chain gives. Then:

- every `DELEGATION_TAG ‖ H` in an anchored entry's data-hash form is a
  publication of `H`, which is what the chain accepts;
- the auditor accepts one as **well formed** only when the preimage is a
  strict data-hash form (as the data-hash form of a statement the strict
  envelope admits is, whether submitted tagged or bare, §3) holding a delegation statement, the tag
  and `H` are its payload's key 2, and `H` is the delegation hash recomputed
  from key 5;
- it flags anything else, attributed to the statement's signer where the tag
  lies inside the protected header or the payload, which the signature covers:
  the tag outside key 2 of a delegation statement (`outside-key-2`), or a key 2
  hash that is not the hash of the hop at key 5 (`hash-mismatch`), which would
  let a log owner publish one hash while showing different terms.
- in a malformed preimage it reports every `DELEGATION_TAG ‖ H` in the
  entry's bytes, each flagged `malformed-entry`, attributed to the signer where
  a lenient read of the elements locates the whole tag inside a signed range
  (the protected header or the payload), otherwise to nobody.

Attribution follows the tag's own 32 bytes: the tag is the signer's when
those 32 bytes lie in one signed range, even if the 32 bytes of `H` after
it run on into the unsigned header. Only the signer can have written the
tag's bytes, so no relayer can frame it by what it adds after them.

Publication offsets are counted in the preimage that matched. For a statement
registered through admission that is the data-hash form (`d2 84`, the
protected header, `a0`, the payload, the signature), so an untagged
statement's offsets are those of its tag-18 form, and a statement and its
tag-18 form publish at one offset. The data-hash form holds no unprotected
header, so a tag there is never in it and publishes nothing.

**The lenient read.** The four elements are located by a lenient read of the
preimage, which restates the Vectors README. It skips leading tags and reads
the outer array's head as written (any head length, definite or indefinite),
and requires room for four elements. Each element is any well-formed CBOR item
of any type, and the read finds its extent without decoding it: every head is
read as written, whatever its length; a length may be definite or indefinite;
a chunked string's chunks must each be a definite string of its own major
type; text is not decoded as UTF-8; and nesting has no depth limit, as the
read counts the items still to read instead of recursing. Nothing after the
fourth element is read. The elements cannot be located only when the bytes
before the end of the fourth element are not well formed (a reserved head, an
indefinite length on an integer, tag or simple value, a break outside an
indefinite container, a two-byte simple value below 32, an indefinite map with
a key and no value, or truncation). So a nil payload (`f6`) is located, and an
unprotected header holding text that is not UTF-8, or deep nesting, gives the
same verdict as one without it. The rebuilt data-hash form copies the
protected header, payload and signature as written, with `a0` for the
unprotected header, so an element of the wrong type is a form fault, flagged
`malformed-entry`, not a failure to locate.

Signed ranges come only from byte strings. The signature covers the content of
the protected header and of the payload: a definite byte string's signed range
is its content bytes, and a chunked (indefinite-length) byte string's signed
ranges are each chunk's content bytes, never a chunk head or the break. The
signer is read only when the protected header, payload and signature are all
byte strings and the protected header's content is a map naming the KS256
algorithm: the address the signature recovers to over that header and payload
(or, for a `kid` with code, as below). The read of the protected header is as
decode-free as the lenient read: it walks the map's entries by extent and
decodes only the values of `alg`, `kid` (only for a `kid` with code) and the
content type, never a label or a value elsewhere in the header. A content
type that does not decode is left out and does not unattribute the signer.
So text that is not UTF-8, a simple-value or float label, or nesting deeper than 16 or than any
interpreter's stack, anywhere else in the header, leaves the signer named: a
header that is not valid CBOR for those reasons is refused at admission, not
unattributed here. `alg` and `kid` are the keys of major type 0 whose
argument, at any head length, is 1 or 4 (`18 01` is `alg`), and a tagged key
(`c1 01`) is neither. The value of `alg` or `kid` decodes only as an untagged
item of its type (an integer, a byte string), so a tagged value (`alg` written
`c1 <KS256>`, a `kid` written `c1 54 <address>`) is left out like a value that
does not decode: nobody for `alg`, and nobody for a `kid` with code. A repeated `alg` or `kid`, or an entry whose extent cannot
be found (even after `alg` and `kid`), leaves the statement unattributed: the
read neither picks one of the two nor stops once it has both. A publication is attributed to that
signer when the whole 32-byte `DELEGATION_TAG` lies inside one signed range,
and to nobody otherwise: when the tag sits outside every signed range, when
the elements cannot be located, when the payload is nil (the signature then
covers detached content the entry does not hold), or when the protected header
is not a byte string whose content is a map (an integer or an array,
say), or one of the values it needs does not decode. A `kid` with no code is
not needed: one that does not decode leaves the recovered address named.

Attribution follows the statement's `alg` (protected key 1) and, for KS256,
its `kid` (protected key 4, the signer's 20-byte address):

- **KS256, a `kid` with no code.** The auditor recovers the signer over the
  protected header and the payload as found, and attributes to the
  recovered address (`ecrecover`). The signature's last byte is `v`: 27 or
  28, which canopy and univocity accept, or the bare recovery id 0 or 1; the
  auditor normalises it before it recovers, and a `v` that is none of
  these four recovers nobody. A high s still recovers the key that signed.
- **KS256, a `kid` with code** (a Safe or other smart account, signing
  through ERC-1271). A recovered address is not the signer, so the auditor
  never attributes to it. It attributes to the `kid` only when an
  **ERC-1271 attestation** (see the
  [glossary](../glossary.md#erc-1271-attestation)) shows
  `isValidSignature(digest, signature)` returning the magic value
  `0x1626ba7e` at the block current at the entry's registration (its
  `idTimestamp`), where `digest` is the Keccak-256 of the Sig_structure and
  `signature` is the statement's. The attestation binds the chain, the
  contract address, the digest, the hash of the signature and the magic
  value, and the block it was read at, which must be the registration
  block; it is supplied to the checker as data (with that block, as the
  auditor's `registration_block`); it is the same read-only
  call canopy's route makes, so there is no transaction to find, and an
  auditor needs an archive node for older blocks. A contract-signed
  statement with no such attestation is reported **unattributed**.
- **Any other `alg`.** A statement whose `alg` is not KS256 has no KS256
  recovery, so it is not attributed that way. An ES256 statement yields no
  address: the auditor resolves its `kid` to a key and, only when the
  signature verifies under that key, attributes to it, otherwise to nobody:
  a `kid` alone names whoever the header claims, not whoever signed.

The reference checker and the vectors attribute KS256 statements only;
ES256 attribution by `kid` is outside them. Whether a `kid` has code, the registration block and
the attestations are the auditor's input to the checker, not read from the
statement.

An auditor never trusts key 2 alone; it recomputes the hash from the
published hop, and it scans every byte of a delegation statement, not only
key 2: a well-formed statement can hide a second publication, for example in
the bytes of key 5's signature, which the delegation hash does not cover.

| Vector | Publication | Verdict |
|---|---|---|
| `well-formed/D_AB-tag18` | `H(D_AB)` in a tag-18 delegation statement, at the offset of `well-formed/D_AB` | well formed |
| `well-formed/D_AB` | `H(D_AB)` | well formed |
| `flag/tag-in-hop-signature` | `H(D_AB)` at key 2, and `H(D_HA)` inside key 5's signature bytes | well formed; `outside-key-2` |
| `flag/hash-mismatch` | `H(D_HA)`, while key 5 shows `D_AB` | `hash-mismatch` |
| `flag/signed-digest-not-struct-hash` | the typed-data digest of `D_AB`, so `D_AB` stays unpublished | `hash-mismatch` |
| `flag/tag-in-another-statement-type` | `H(D_AB)`, from a statement of another type signed by someone else | `outside-key-2`, the stranger |
| `refuse/spend-with-tag` | `H(D_AB)`, in a spend statement's unprotected header | nothing published; the route refuses it |
| `refuse/revocation-with-tag` | `H(D_AB)`, in a revocation statement's unprotected header | nothing published; the route refuses it |
| `refuse/spend-with-tag-tag18` | `H(D_AB)`, in a tag-18 spend statement's unprotected header | nothing published; the route refuses it |
| `refuse/spend-with-tag-reencoded` | `H(D_AB)`, in a spend statement's unprotected header, its outer array head longer than it needs | nothing published; the route refuses it: `envelope_not_shortest_form` |
| `flag/tag-in-another-statement-type-reencoded` | `H(D_AB)`, in the payload of the stranger's statement whose outer array head is longer than it needs | `outside-key-2`, the stranger; the route refuses it: `envelope_not_shortest_form` |
| `flag/tag-in-another-statement-type-tag18-long` | `H(D_AB)`, in the payload of the stranger's statement led by tag 18 written `0xd8 0x12` | `outside-key-2`, the stranger; the route refuses it: `envelope_not_shortest_form` |
| `flag/tag-in-another-statement-type-indefinite-array` | `H(D_AB)`, in the payload of the stranger's statement whose outer array is indefinite-length | `outside-key-2`, the stranger; the route refuses it: `envelope_not_shortest_form` |
| `flag/tag-in-another-statement-type-unprotected-simple` | `H(D_AB)`, in the payload of the stranger's statement with `{-70000: true}` in its unprotected header, which the envelope admits | `outside-key-2`, the stranger |
| `flag/tag-in-another-statement-type-chunked-payload` | `H(D_AB)`, in the stranger's statement whose payload is an indefinite-length byte string of two chunks | `malformed-entry`, the stranger; the route refuses it: `envelope_not_shortest_form` |
| `flag/tag-in-another-statement-type-high-s` | `H(D_AB)`, in the payload of the stranger's statement whose KS256 signature has a high s | `outside-key-2`, the stranger |
| `flag/tag-in-another-statement-type-v27` | `H(D_AB)`, in the payload of the stranger's statement whose signature ends in `v` 27, and in another ending in 28 (`-v28`) | `outside-key-2`, the stranger |
| `flag/tag-in-contract-signed-statement-attested` | `H(D_AB)`, in a statement whose `kid` is a contract, signed with an owner's key, with an ERC-1271 attestation | `outside-key-2`, the contract |
| `flag/tag-in-contract-signed-statement-unattested` | the same statement, with no attestation | `outside-key-2`, no signer |
| `flag/tag-in-contract-signed-statement-attested-at-another-block` | the same statement, with an attestation read at a block after its registration | `outside-key-2`, no signer |
| `flag/tag-in-another-statement-type-unprotected-not-a-map` | `H(D_AB)`, in the stranger's statement whose unprotected header is the integer `0` | `outside-key-2`, the stranger; the route refuses it: `envelope_malformed` |
| `flag/tag-in-another-statement-type-24-element-array` | `H(D_AB)`, in the stranger's statement in an outer array of 24 elements | `outside-key-2`, the stranger; the route refuses it: `envelope_malformed` |
| `flag/tag-in-protected-header-running-into-unprotected` | `TAG ‖ H[:31]` ending the protected header, with the empty unprotected header's `a0` as the last byte of `H` | `outside-key-2`, the stranger |
| `flag/tag-in-statement-with-protected-not-a-map` | `H(D_AB)`, in the payload of a statement whose protected header is the integer `5` | `malformed-entry`, no signer; the route refuses it: `protected_header_invalid` |
| `flag/tag-in-unanchored-statement` | `H(D_AB)`, in a stranger's statement that no log registered, judged against the stranger's anchored entry | nothing published: `not_anchored` |
| `flag/tag-in-statement-with-protected-invalid-utf8` | `H(D_AB)`, in the stranger's payload, its protected header holding text that is not UTF-8 | `malformed-entry`, the stranger; the route refuses it: `protected_header_invalid` |
| `flag/tag-in-statement-with-protected-kid-invalid-utf8` | `H(D_AB)`, in the stranger's payload, its protected `kid` a text string that is not UTF-8, with no code | `malformed-entry`, the stranger; the route refuses it: `protected_header_invalid` |
| `flag/tag-in-statement-with-protected-simple-label` | `H(D_AB)`, in the stranger's payload, its protected header holding the label `true` | `malformed-entry`, the stranger; the route refuses it: `protected_header_invalid` |
| `flag/tag-in-statement-with-protected-nesting-17` | `H(D_AB)`, in the stranger's payload, its protected header nesting an item at depth 17 | `malformed-entry`, the stranger; the route refuses it: `protected_header_invalid` |
| `flag/tag-in-statement-with-protected-deeply-nested` | `H(D_AB)`, in the stranger's payload, its protected header nesting 2000 arrays deep | `malformed-entry`, the stranger; the route refuses it: `protected_header_invalid` |
| `flag/tag-in-statement-with-protected-duplicate-alg` | `H(D_AB)`, in the stranger's payload, its protected header holding `alg` twice, `-7` then KS256 | `malformed-entry`, no signer; the route refuses it: `protected_header_invalid` |
| `flag/tag-in-statement-with-protected-duplicate-alg-ks256-first` | `H(D_AB)`, in the stranger's payload, its protected header holding `alg` twice, KS256 then `-7` | `malformed-entry`, no signer; the route refuses it: `protected_header_invalid` |
| `flag/tag-in-statement-with-protected-duplicate-alg-same` | `H(D_AB)`, in the stranger's payload, its protected header holding `alg` twice, KS256 both times | `malformed-entry`, no signer; the route refuses it: `protected_header_invalid` |
| `flag/tag-in-statement-with-protected-duplicate-kid` | `H(D_AB)`, in the stranger's payload, its protected header holding `kid` twice, the stranger's address both times | `malformed-entry`, no signer; the route refuses it: `protected_header_invalid` |
| `flag/tag-in-statement-with-protected-tagged-alg-value` | `H(D_AB)`, in the stranger's payload, its protected `alg` written `c1 <KS256>` | `outside-key-2`, no signer; the route accepts it |
| `flag/tag-in-contract-signed-statement-tagged-kid` | the same, its protected `kid` written `c1 54 <address>`, with an attestation that binds that contract | `outside-key-2`, no signer; the route accepts it |
| `flag/tag-in-statement-with-protected-alg-webauthn-under-tag-1` | `H(D_AB)`, in the stranger's payload, its protected `alg` written `c1 <-65800>` | `outside-key-2`, no signer; the route accepts it |
| `flag/tag-in-statement-with-protected-alg-webauthn-under-tag-3` | the same under tag 3 (`c3 <-65800>`) | `outside-key-2`, no signer; the route accepts it |
| `flag/tag-in-statement-with-protected-tagged-alg-key` | `H(D_AB)`, in the stranger's payload, its protected header holding `alg` KS256, then a second `alg` `-7` under the tagged key `c1 01` | `malformed-entry`, the stranger; the route refuses it: `protected_header_invalid` |
| `flag/tag-in-statement-with-protected-duplicate-alg-long-head` | `H(D_AB)`, in the stranger's payload, its protected header holding `alg` KS256 twice, the second under the key written `18 01` | `malformed-entry`, no signer; the route refuses it: `protected_header_invalid` |
| `flag/tag-in-statement-with-protected-content-type-invalid-utf8` | `H(D_AB)`, in the stranger's payload, its protected content type a text string that is not UTF-8 | `malformed-entry`, the stranger; the route refuses it: `protected_header_invalid` |
| `flag/tag-in-statement-with-protected-entry-cut-short` | `H(D_AB)`, in the stranger's payload, its protected header ending in a label with no value, after `alg` and `kid` | `malformed-entry`, no signer; the route refuses it: `protected_header_invalid` |
| `flag/delegation-anchored-as-given-untagged` | `H(D_AB)` at key 2 of `delegation/D_AB`'s bare bytes, without tag 18, anchored as given | `malformed-entry`, agent A: the bytes are no strict data-hash form |
| `flag/delegation-anchored-as-given-tag18-long` | `H(D_AB)` at key 2 of `delegation/D_AB`'s bytes led by tag 18 written `0xd8 0x12`, anchored as given | `malformed-entry`, agent A; the route refuses it: `envelope_not_shortest_form` |
| `flag/tag-in-protected-header-nil-payload` | `H(D_AB)`, in the protected header of a stranger's statement with a nil payload (`f6`), given untagged | `outside-key-2`, no signer |
| `flag/tag-in-another-statement-type-unprotected-invalid-utf8` | `H(D_AB)`, in the payload of the stranger's statement with a text string that is not UTF-8 in its unprotected header | `outside-key-2`, the stranger |
| `flag/tag-in-another-statement-type-unprotected-deeply-nested` | `H(D_AB)`, in the payload of the stranger's statement with 2000 nested arrays in its unprotected header | `outside-key-2`, the stranger |
| `flag/tag-in-another-statement-type-payload-as-text` | `H(D_AB)`, in the stranger's statement whose payload is a text string that is not UTF-8 | `malformed-entry`, no signer; the route refuses it: `envelope_malformed` |
| `flag/tag-after-the-signature` | `H(D_AB)` in the payload and `H(D_HA)` after the signature of the stranger's statement in its data-hash form, anchored as given | `malformed-entry`, the stranger (the payload tag); `malformed-entry`, no signer (the tag after the signature); the route refuses it: `envelope_malformed` |
| `flag/tag-in-unprotected-header-anchored-as-given` | `H(D_AB)`, in a spend statement's unprotected header, anchored as given rather than through its data-hash form | `malformed-entry`, no signer; the route refuses it |
| `flag/tag-in-entry-with-trailing-bytes` | `H(D_AB)`, in the stranger's statement in its data-hash form with `0x00` after the signature, anchored as given | `malformed-entry`, the stranger; the route refuses it: `envelope_malformed` |
| `flag/tag-in-entry-with-a-fifth-element` | `H(D_AB)`, in the stranger's statement in its data-hash form with a fifth element, in an array of five, anchored as given | `malformed-entry`, the stranger; the route refuses it: `envelope_malformed` |
| `flag/tag-in-non-cose-entry` | `TAG ‖ H(D_AB)` after a text string head: bytes that are no COSE_Sign1, anchored as given | `malformed-entry`, no signer; the route refuses it: `envelope_malformed` |
| `flag/tag-in-unanchored-non-cose-bytes` | the same bytes, judged against the stranger's anchored entry | nothing published: `not_anchored`; the route refuses it: `envelope_malformed` |

### 8.3 The statement vectors

| Vector | Statement | Shows |
|---|---|---|
| `delegation/D_HA` | the root hop, published by the human owner's statement key | a purpose with a description and an intent digest |
| `delegation/D_AB` | a hop beneath it, published by agent A's statement key | a purpose with a description only |
| `delegation/D_AB-tag18` | `delegation/D_AB` registered as a tag-18 COSE_Sign1 | the publication `prefix` starts with `0xd2` |
| `revocation/D_AB` | agent A disables `D_AB` | a bare hash, a reason and the disabling transaction |
| `spend/credits` | agent B buys credits through a payment leaf | the credits purpose digest, whose nonce is the leaf's salt |
| `spend/seller` | agent B pays a seller | kind 4, with the seller's reference as digest |
| `spend/credits-under-salted-hop` (`refused_spends`) | a credits spend naming a leaf that sits beneath a salted hop | refused, `binding`: key 8 is not a payment of the receipt |
| `spend/credits-salted-over-own-delegator` (`refused_spends`) | a credits spend whose leaf is salted with the nonce over the leaf's own delegator | refused, `root`: the chain's root is the human's account, not that delegator |
| `spend/credits-pays-the-agent` (`refused_spends`) | a credits spend whose leaf pins the transfer to agent B's own account | refused, `binding`: the rule, run with the registration payee, binds no payment |
| `spend/credits-wrong-receipt` (`refused_spends`) | a credits spend whose key 9 names a receipt that holds no payment of its leaf | refused, `binding` |
| `spend/credits-another-purchase` (`refused_spends`) | a credits spend whose purpose digest is not the one the payment's salt commits to | refused, `purpose` |
| `spend/credits-claimed-as-grant` (`refused_spends`) | the same payment claimed as kind 1, a grant | refused, `purpose` |
| `spend/credits-on-another-chain` (`refused_spends`) | the payment named under another chain | refused, `chain` |
| `spend/credits-under-another-manager` (`refused_spends`) | the payment named under another delegation manager | refused, `manager` |

## 9. Encoding

Every map in these statements, the protected header and the CWT claims
included, uses Core Deterministic Encoding
([P16](../rules/platform.md#p16--conformant-cosecbor-everywhere)),
on encode and on decode. A decoder refuses a head longer than it needs, an
indefinite length, a tag other than the one leading tag 18 of §3, a repeated
or out-of-order key, and a payload key that the statement's type and version
do not define.

The vectors include a statement for a long head, an undefined payload key,
a purpose kind that is not an unsigned integer, a delegation purpose without
a description (§4, §7) and a label in the unprotected header (§3)
(`decode_negatives`); none may decode. A decoder accepts any unsigned
purpose kind, because the kinds are an open registry (§7); the vectors
include a spend of kind 5 (`decode_accepts`), which must decode.

Bytewise order of the encoded keys (RFC 8949 section 4.2.1) is canon for
these statements and for every Forestrie format, with no exception
([P16](../rules/platform.md#p16--conformant-cosecbor-everywhere)). The
vectors include one map whose labels differ in encoded length,
`map_key_order`, with its bytes in both orders and bytewise marked canon. A
decoder refuses any other order.

## Open questions

- **The publication caveat's terms** (which univocity instance and log a hop
  names, and how the check finds the instance's verifier) belong to the
  contract that implements the check. This document fixes only the bytes the
  check rebuilds.

## References

- [checkpoints-and-receipts.md](./checkpoints-and-receipts.md) §4 — the
  entry leaf the publication check rebuilds.
- [leaf-admission-and-session-endorsement.md](./leaf-admission-and-session-endorsement.md)
  — who may sign a statement in a log.
- [rules/platform.md](../rules/platform.md) — P1 (hashes, not payloads),
  P16 (encoding) and P17 (authority used only once anchored).
- [ERC-7710](https://eips.ethereum.org/EIPS/eip-7710) and
  [EIP-712](https://eips.ethereum.org/EIPS/eip-712).
- [MetaMask Delegation Framework v1.3.0](https://github.com/MetaMask/delegation-framework/tree/v1.3.0)
  — `src/libraries/EncoderLib.sol` (the struct hash),
  `src/DelegationManager.sol` (`ROOT_AUTHORITY`, `ANY_DELEGATE`, the domain).
- [`vectors/fixtures/erc7710-statements.json`](../vectors/fixtures/erc7710-statements.json)
  — every value above, as bytes.
