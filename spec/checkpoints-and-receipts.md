# Checkpoints and receipts

**Audience:** implementers of a Forestrie verifier, and anyone assessing what
can be checked without contacting the operator.
**Profile:** [draft-ietf-scitt-receipts-mmr-profile-01](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-mmr-profile-01)
("-01"), with [RFC 9942](https://www.rfc-editor.org/rfc/rfc9942.html) (COSE
receipts) and [RFC 9943](https://www.rfc-editor.org/rfc/rfc9943.html) (SCITT
architecture). Decision:
[ADR-0072](../adr/adr-0072-mmr-profile-01-adoption.md).
**Related:** [receipt-trust-model.md](./receipt-trust-model.md)
(questions 1 and 2),
[label-registry.md](./label-registry.md),
[log-authority-and-grants.md](./log-authority-and-grants.md),
[glossary.md](../glossary.md).

## Summary

A **checkpoint** is the log's signed commitment to its own state. A **receipt**
is a proof that one entry sits inside a checkpointed state. In Forestrie these
are the same kind of object: the sealed checkpoint *is* a consistency receipt
in the shape of the COSE receipts MMR profile (draft -01), publishable
directly as contract calldata, with no bespoke sibling format. §4.2 lists the
departures that remain.

The property that matters most here is not the format — it is that a
checkpoint carries enough pre-signed material for **anyone holding public data
to mint a valid inclusion receipt without the signing key**. The operator's
receipt endpoint is a convenience, not an authority.

## 1. The checkpoint

A COSE Sign1 with a **detached payload**, carrying one consistency proof from
the massif's entry boundary to this seal. The sealer emits it tagged (CBOR tag
18); verifiers accept the untagged form as well, and the retained checkpoints
under `vectors/golden/burial/` are untagged.

| Part | Contents |
|---|---|
| Protected header | `1` algorithm, `395` verifiable data structure (value `3` = the MMR consistency profile), `-65933` `tree-size-2` — the signed size, required. Deterministic CBOR, bytewise key order (§1.3) |
| Unprotected header | `396` proofs map, plus the private-use labels below |
| Payload | **Detached** — the raw concatenation of the accumulator peaks for `tree-size-2`, in descending height order |
| Signature | By the delegated sealing key, or by the root key when the owner seals directly |

The unprotected header carries the proofs map at `396` and, as the sealer
attaches them, the peak receipts at `-65931`, the on-chain delegation proof
at `-66535` and the delegation certificate at `1000`. The values and their
meanings are in [label-registry.md](./label-registry.md) §2; their encodings
are in §1.4 below. Labels `1000` and `-66535` coexist and mean different
things — the certificate and the on-chain proof respectively. Both are
carried opaquely by the sealer, which does not branch on their contents.

### 1.1 The detached payload

The payload is the accumulator peaks concatenated raw, 32 bytes each, in
descending height order — no CBOR framing, no length prefixes. Verifiers
reconstruct it independently and supply it to the signature check, which is
what makes the checkpoint publishable as calldata: the contract can rebuild
the exact signed bytes from the pre-decoded parts it already receives, without
parsing COSE on-chain.

### 1.2 One seal, one proof, from the massif boundary

Each checkpoint carries exactly one consistency proof. Its base is **the
massif's entry boundary** — the log size at which the massif being sealed
begins — never the previous checkpoint. A massif is sealed repeatedly as it
grows, and each re-seal **replaces** the checkpoint object with one whose proof
still runs from the same boundary to the new size; the head checkpoint decides
only where sealing resumes. A completed massif's final checkpoint is therefore
a boundary-to-boundary link, and a retained chain of those verifies boundary
to boundary, each link's base equal to the previous link's sealed size.

Catching up over several sealed massifs at publish means **chaining** those
proofs in one contract call rather than producing a single wide proof; §1.3
states what the contract requires of a chain.

### 1.3 What the signature covers

The checkpoint signature asserts **the accumulator and the tree size it is
the accumulator of**: the protected header's `tree-size-2` and the detached
payload. Nothing else is signed. The consistency proof in the `396` map is
prover context; it is how a verifier reconstructs the payload, and its
`tree-size-2` MUST equal the signed one. Its `tree-size-1` is not signed:
a verifier already holds the size and accumulator it verifies from, and the
proof need only be consistent with them.

The size is signed because the proof alone does not pin it. When no
origin peak is folded — every first checkpoint, and any extension whose
origin peaks all sit above the split — the same accumulator and signature
verify at several declared sizes, and whoever submits the receipt chooses
which one is stored. Values are never forged; the height they are read at
is. Reasoning and the finding: [ADR-0066](../adr/adr-0066-sec-signed-checkpoint-size.md).

When a chain of proofs is published together (§1.2), the signed
`tree-size-2` MUST equal the last proof's `tree-size-2`, and each proof's
base MUST equal the previous proof's target, the first the verifier's
trusted size. The publisher may relay several sealed steps, and re-base a
step, under the head checkpoint's signature, because no signed value names
the base. Every verifier of a consistency proof, on-chain or off, MUST:

1. take `tree-size-1` from state it already trusts — its own accumulator, or
   on-chain the anchored size — never from the proof;
2. require the signed `tree-size-2` to equal the declared one, carried as a
   CBOR unsigned integer (`size_not_uint` when it is another type);
3. require `tree-size-2` to be a complete MMR size
   (`incomplete_tree_size`);
4. require each origin peak's path to have exactly the length the two sizes
   imply, and every origin peak below the split to prove the same root; the
   number of proven roots and of right peaks is then fixed by the sizes;
5. require `vds` (395) to be present and to equal the value it trusts. A
   verifier that starts from the empty tree takes the value from the header,
   and that value is thereafter part of its trusted state, so a receipt of
   consistency from the empty tree must carry a supported `vds`, else
   `vds_unsupported`. With a trusted value (consistency from a non-empty
   base, or inclusion against a trusted accumulator), a `vds` that is
   absent or not an unsigned integer fails with `vds_unsupported`, and any
   other value not equal to the trusted one fails with `vds_mismatch`, even
   when that value is also unsupported. With no trusted value, anything
   other than a supported value fails with `vds_unsupported`. The contract
   compares with a compiled constant.

The reference fold is univocity's `consistentRootsForSizes`; the Go and
TypeScript verifiers port it line for line against one set of vectors.

Forestrie writes the protected header of every receipt, of inclusion or
consistency, in core deterministic CBOR (RFC 8949 §4.2.1). A verifier holds
the map and its labels to that rule
([ADR-0075](../adr/adr-0075-receipt-header-values-are-stepped-over.md) D2):

- the header's major type is checked from its first byte, before its head
  is read: a header that is not a map is `malformed`, whatever its head
  holds;
- the map head has a definite length and an argument of the minimum length,
  and the map occupies the whole protected byte string;
- a zero-length protected header, `h''`, is the empty map (RFC 9052 §3),
  so it fails as `a0` does, with `vds_unsupported`, whether or not the
  verifier holds a trusted `vds`;
- each label's major type is likewise checked from its first byte, before
  its head is read: a label that is neither an integer nor a text string is
  `label_type`, whatever its head holds;
- each label is in shortest form. An integer label outside int64 is
  rejected, and a text label has a definite length;
- the labels strictly increase in bytewise lexicographic order of their
  encodings, so none repeats. A text label is compared by its bytes and is
  not checked as UTF-8. It cannot match a label a verifier reads.

The sealer emits `{1: alg, 395: 3, -65933: tree-size-2}`, and univocity
rejects anything else it cannot read as such a header.

**The value of an unread label is stepped over.** A verifier steps over the
value of a label it does not read, whatever its type (ADR-0075 D1). It
checks only two things:

- **Well-formed.** The value is well-formed CBOR (RFC 8949 §3 and
  Appendix F), else `malformed`. That rules out reserved additional
  information (28 to 30), additional information 31 on an unsigned or
  negative integer or a tag, a break code that does not close an open
  indefinite-length string, array or map, an indefinite-length map with an
  odd number of items at its break, a chunk of an indefinite-length string
  that is not a definite-length string of the same major type, and a
  two-byte simple value below 32. An item or a missing break that runs past
  the end of the header is `truncated`. A chunk's major type, and whether
  it is indefinite, are checked from its first byte, before its head is
  read, so a chunk of the wrong type is `malformed` even when its head runs
  past the end of the header.
- **Bounded depth.** Nesting depth counts items, and the label's value is at
  depth 0. An indefinite-length array or map counts as its definite form
  does, and the chunks of an indefinite-length string are part of it,
  adding no depth. The deepest item accepted sits at depth 16, so an empty
  array at depth 16 is accepted (it holds nothing deeper), and any item at
  depth 17 is refused with `nesting_too_deep`, by every verifier alike.

It does not check whether lengths are definite, that heads are in shortest
form, the form of a float or of a NaN, the order of a nested map's keys or
whether one repeats, or that text is valid UTF-8. A tag is not interpreted,
and its content is stepped over as an item, as anything else is.

**A value the verifier reads is read by value**, whatever its encoding
(ADR-0075 D3). The type rules for `alg`, `vds`, `tree-size-2` and `crit`
stand, so a float or a tag in place of an integer is refused as before.
`alg` is an integer, so -7.0 as a half float (`f9c700`) is not ES256, and
a receipt of inclusion that carries it fails with `signature_invalid`. A
head need not be in shortest form: `tree-size-2` written
`1a00000008` is 8. Such a value is first stepped over as any other is, so
its form and depth are checked before its type rules: a `crit` or `vds`
nested 17 deep is `nesting_too_deep`, whatever its type rule would say.

**`crit` is read.** If label 2 is present it must be a non-empty array of
labels, of definite or indefinite length, each integer label in it present
in the protected header; otherwise the receipt is refused with
`crit_invalid`. Only then is support checked: a receipt whose `crit` names a
label the verifier does not implement is refused with `crit_unsupported`.
Presence comes before support, so a `crit` that lists an absent integer
label gives `crit_invalid` even when that label is also one the verifier
does not implement. A text string in `crit` names a label no Forestrie
verifier implements, so it gives `crit_unsupported` without being compared
with the header's labels. `tree-size-2` need not be listed in `crit`. Keys
inside the `396` map stay integers, and the value under `396` key `-2`
carries no tag.

### 1.4 The encodings

**The consistency proof.** Key `-2` of the `396` map holds a **byte string**
wrapping a CBOR array `[tree-size-1, tree-size-2, paths, right-peaks]`:
`tree-size-1` is the base, `tree-size-2` the sealed size, `paths` one
inclusion path per base peak proven at the sealed size, and `right-peaks` the
new peaks the proven roots do not cover.

**The peak receipts.** Label `-65931` holds an **array of byte strings**, one
per accumulator peak in the same descending-height order (accumulator order).
Each is a tagged COSE Sign1 (tag 18) and a complete receipt of inclusion with
an empty path (§4):

```
protected:   { 1: alg, 4: kid, 395: 3 }          ; kid when the signer has one
unprotected: { 396: { -1: [ bstr .cbor [ peakIndex, [], ? ts-leaf-data ] ] } }
payload:     nil                                  ; detached: the 32-byte peak
```

The proof is the one a minter would write for the peak: the empty path, and
the leaf's ts-leaf-data when the peak is itself a leaf. The carrier stays the
private unprotected label `-65931`. A holder verifies a peak receipt as it is.
Complete peak receipts are what let a receipt of inclusion be signed only for
a peak of an accumulator the sealer has signed in a receipt of consistency
(§2).

**The delegation material.** Label `1000` holds the delegation certificate as
a byte string wrapping its COSE Sign1; label `-66535` holds the on-chain
delegation proof. Both are carried opaquely by the sealer.

## 2. Why anyone can mint a receipt

At seal time the sealer signs **one complete receipt of inclusion per
accumulator peak** (§1.4), over the accumulator of the receipt of consistency
it is sealing, and attaches them at `-65931`. The sealer is the only
component that signs a receipt of inclusion, and it signs one only as a peak
receipt, together with a receipt of consistency. This is -01 §6's rule that a
receipt of inclusion is signed only for a peak of an accumulator signed in a
receipt of consistency.

That is the mechanism. A peak receipt says "this peak was sealed" — signed
once, by the key that had authority at that moment. Anyone who later holds the
checkpoint and the replicated log data can:

1. compute an entry's inclusion path up to whichever peak covers it, against
   the complete size the checkpoint signs (its `tree-size-2`), and never
   against an incomplete size,
2. replace the inclusion proof in the peak's pre-signed receipt with the
   entry's own (§4), and copy the checkpoint's label-`1000` certificate
   alongside it when the checkpoint carries one,
3. emit a receipt of inclusion in the MMR profile shape (§4).

No signing key is involved, so no permission is involved. The emitted receipt
is privacy-preserving too: it reveals the path to a peak, not the rest of the
log.

This is what makes the operator structurally optional for receipt production.
It is also why a **replica** of the log is a complete verification substrate
rather than a cache — and why absence is provable against a replicated log.
The *succinct* form is a different matter, stated in
[trust-boundaries-and-operator-powers.md](./trust-boundaries-and-operator-powers.md)
§6.

## 3. What the contract receives

The contract verifies checkpoints but never parses COSE. It takes
**pre-decoded** structures:

| Structure | Purpose |
|---|---|
| `ConsistencyReceipt` | Protected header, signature, the chained consistency proofs, and the delegation proof |
| `ConsistencyProof` | One previous-to-current step |
| `InclusionProof` | Pre-decoded path and node index. The grant's idtimestamp travels beside it as `grantIDTimestampBe`, and the contract builds ts-leaf-data (`0x01 ‖ idtimestamp`) itself and rebuilds the grant leaf (§4, layer C), requiring `index_height(index) + len(path) ≤ 62` |

The publisher's job is to decode the sealer's COSE into these and assemble the
chain. The contract then rebuilds the signed bytes, checks the signature under
the log's root key or a valid delegation of it, and re-checks the presented
grant's inclusion in its parent — the authority walk it performs on every
publish. It parses `tree-size-2` from the protected header in the same walk
as `alg`, requires it to equal the size it is about to store, and rejects a
receipt that omits it or whose header breaks the rules of §1.3.

Checkpoint signing accepts **ES256 and KS256 only**. The WebAuthn algorithm is
never a checkpoint-signing algorithm; a passkey authorises a sealer, it never
seals. A KS256 checkpoint additionally rejects delegation outright.

## 4. The inclusion receipt

A receipt of inclusion is a COSE Sign1 whose protected header carries `1`
algorithm, `4` key id and `395` verifiable data structure (`3`), and whose
unprotected header carries the proofs map ([-01 §5](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-mmr-profile-01#section-5)).
Key `-1` holds an **array** of inclusion proofs, each a byte string wrapping a
CBOR array:

```
396 → { -1: [ bstr .cbor [ index, inclusion-path, ? ts-leaf-data ] ] }
```

`index` is the node index of the entry's leaf (or of an interior node),
`inclusion-path` an array of 32-byte hashes, and `ts-leaf-data` (§4, layer C)
is present for every leaf and absent for an interior node.

- **The payload is always detached** (nil): the verifier supplies the peak. A
  receipt with an attached payload is refused with `receipt_malformed`.
- **A Forestrie receipt carries exactly one inclusion proof**, and a Forestrie
  verifier requires exactly one (`receipt_malformed` for none or more than one). The generic MMR primitives accept several, in
  increasing order of position.
- **Every verifier requires**
  `index_height(index) + len(inclusion-path) ≤ 62` (-01 §6.1), refusing with
  `path_too_long`: go-merklelog, `@canopy/merklelog` and the contract alike.
- **Every verifier requires `vds`** (395) to be present and supported, and
  equal to the trusted accumulator's value when it checks against one
  (`vds_unsupported`, `vds_mismatch`).
- **Producers compute paths only against a complete size**, and refuse any
  other with `incomplete_tree_size`: the checkpointed
  `tree-size-2` whose peak receipt is used.

When the checkpoint the receipt was minted from carries a delegation
certificate at label `1000`, the receipt carries a copy at the same label.

**At label 394.** A Forestrie transparent statement carries its receipts at
label `394`, an array of receipts, as RFC 9942 and RFC 9943 define. Label `396`
appears only inside a receipt. For a Forestrie-Grant and for any artifact the
operator mints, label `394` holds **exactly one** receipt, and a verifier
refuses any other count with `receipt_count`. Whether a statement was minted
by a Forestrie registration service is not in its bytes: it is an input the
caller gives the verifier (`minted`). For any other transparent
statement, RFC 9942 allows label `394` to carry receipts from several
transparency services, and the verifier attributes by verification
([ADR-0073](../adr/adr-0073-receipts-at-394-count-and-selection.md)). The
protected header cannot attribute a receipt: it is `{1, 4, 395}`, nothing in
it names the log, vds `3` is shared by every -01 MMR log, and under a
delegated sealer the `kid` resolves only through the unprotected label-`1000`
certificate. So the verifier verifies each receipt under the trust root the
caller holds (layer A below, the first trust question of
[rules/platform.md](../rules/platform.md) P3), and exactly one must verify.
If none verifies, or more than one does, it refuses with `receipt_count`. A
receipt's `kid` may order the attempts but decides nothing, and a receipt
that does not verify is ignored.

A verifier of a statement that is neither a Forestrie-Grant nor declared
minted by the caller tries every receipt, because two
verifying is a refusal, so any order a `kid` suggests never changes a verdict.
If none verifies, it refuses with `receipt_count` only, never with a failing
receipt's own reason. For a Forestrie-Grant, and for a statement the caller declares minted,
the count is checked first, and then its one receipt's own failure reason
is reported.

Verification decomposes into three layers, which should be named separately
because they fail for different reasons and carry different trust:

| Layer | Checks | Trust source |
|---|---|---|
| **A** | Receipt signature over the peak. Under a signature root the key is resolved from the root: directly, or through the label-`1000` certificate when the receipt carries one (root → certificate → delegated sealing key) | The trust root the caller holds |
| **B** | Inclusion, via the `396` proof, against the signed peak | Pure computation over the receipt bytes |
| **C** | Leaf binding — the leaf recomputed from the entry's digest, the position and the proof's ts-leaf-data equals the leaf the path starts from | Caller-supplied entry or grant context; the proof's ts-leaf-data |

A receipt's ES256 signature must be low-s: `s ≤ n/2`, with `n` the P-256
group order. A verifier refuses the high-s twin of a valid receipt signature
with `signature_malleable`, because a relayer can make the twin from any
signature and so append a receipt that changes how many receipts verify
(the rule is [ADR-0045](../adr/adr-0045-receipt-verify-offline-contract.md#amendment--2026-11-10-low-s-on-ks256) (amendment of 2026-11-10); [ADR-0073](../adr/adr-0073-receipts-at-394-count-and-selection.md) sets the count it would change).

Receipts are signed only by ES256 keys. A root, though, may be ES256 (64-byte
`x‖y`) or KS256 (a 20-byte EVM address). Under a KS256 root, layer A goes
through the label-`1000` certificate, whose protected `alg` must be KS256
(−65799) and whose digest is `keccak256(Sig_structure)`
([ADR-0045](../adr/adr-0045-receipt-verify-offline-contract.md),
amendment of 2026-10-18):

- **An EOA root** verifies fully offline. The verifier ecrecovers the
  certificate signature over the digest and requires the root address. The
  guarantee is the same as for an ES256 root.
- **A contract root** (a Safe, signing through ERC-1271) verifies only with an
  **ERC-1271 attestation** the caller supplies. It is a canonical CBOR map:

  ```
  { 1: version, 2: chainId, 3: address(20), 4: digest(32),
    5: blockNumber, 6: blockHash(32), 7: magic(4), 8: signatureHash(32) }
  ```

  where `signatureHash = keccak256(certificate signature)`. The verifier
  accepts it only when it binds the root address, the certificate's digest and
  signature, the ERC-1271 magic value `0x1626ba7e`, and a `chainId` equal to
  the forest's genesis chain. The same Safe address on another chain can have
  other owners. The guarantee is narrower and stated as such: the certificate
  was valid under the contract's signers **at the attested block**, not at
  signing time. The verifier does not check `blockNumber` or `blockHash`.
  They make the attestation auditable: the attestation and the receipt
  together specify exactly the `isValidSignature` call to re-run at that
  block. The attestation is **unsigned**: a verifier can't tell a fetched one
  from a forged one, so it is only as trustworthy as the party that fetched it
  and the RPC endpoint that answered. Accept one only from a party you would
  trust to read the chain for you, or fetch it yourself. For more confidence,
  fetch it from several independent endpoints at the same block and require
  the block hashes to agree. A verifier may take several attestations and
  match each to the certificate whose digest and signature hash it binds, as a
  checkpoint chain spanning a delegation rotation needs.
- **Without an attestation,** a certificate whose recovered address is not the
  root fails with `ks256_root_not_recovered`. Offline, an EOA can't be told
  apart from a contract.

A known log key may be a 20-byte KS256 address. As for an ES256 known key, it
asserts, and does not prove, that the key belongs to the log. KS256 roots come
only from genesis, a known log key, or an attestation, and never from a
coordinator's public root. A receipt's KS256 signature, checked by recovering
the signer, must be low-s (s ≤ n/2), as a receipt's ES256 signature must; a
grant owner's signature, of either algorithm, is not held to it
([log-authority-and-grants.md](./log-authority-and-grants.md) §2). A verifier
rejects the high-s twin of a valid receipt signature with
`signature_malleable`, so a relayer cannot append a receipt's twin to change
how many receipts verify ([ADR-0045](../adr/adr-0045-receipt-verify-offline-contract.md#amendment--2026-11-10-low-s-on-ks256) (amendment of 2026-11-10); [ADR-0074](../adr/adr-0074-strict-statement-protected-headers-and-the-scope-of-low-s.md) D2 scopes it to the signatures a receipt verifier checks). A contract root's signature goes to its
ERC-1271 check unchanged, because the format of that signature belongs to the
contract.

**Layer D — on-chain canonicality** — is deliberately separate and not part of
offline verification. Offline verification may legitimately succeed before a
tip is anchored on-chain; treating that as a failure would conflate "this is
proven included" with "this is proven final".

Layer C is the -01 leaf ([-01 §4](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-mmr-profile-01#section-4)):

```
ts-leaf-data = 0x01 ‖ idtimestamp           ; 9 bytes, idtimestamp 8 bytes big-endian
leaf         = SHA-256( 0x00 ‖ be8(index + 1) ‖ SHA-256(ts-leaf-data) ‖ entry-digest )
```

`index` is the **node index** at which the leaf is stored, never the leaf
ordinal, so `index + 1` is the one-based node position. Every leaf binds its
position and the sequencer's data.

**The entry-digest** is what the entry contributes:

- For a Signed Statement it is the CCF data-hash of -01 §4.1:
  `SHA-256( 0xd2 ‖ 0x84 ‖ protected ‖ 0xa0 ‖ payload ‖ signature )`, with the
  protected header, payload and signature as the CBOR items submitted, and
  the unprotected header replaced by the empty map `a0`. A nil payload is
  `f6`. The same statement registered with a CCF ledger has the same digest
  ([leaf-admission-and-session-endorsement.md](./leaf-admission-and-session-endorsement.md)
  §2).
- For a grant it is the grant commitment's inner hash, SHA-256 of the packed
  grant fields ([log-authority-and-grants.md](./log-authority-and-grants.md)
  §4), an entry of an "other application" in the words of -01 §4.1.

The two kinds cannot collide: a grant's pre-image begins with a left-padded
log id (`0x00…`), a statement's data-hash input with `d2 84`. Every verifier
refuses a grant log id whose high 16 bytes are not zero
([ADR-0076](../adr/adr-0076-sec-grant-log-ids-have-a-zero-high-half.md)), so
the padding holds.

**ts-leaf-data.** The sequencer fixes it at append and the proof carries it.
In a Forestrie log it is exactly `0x01` followed by the 8-byte idtimestamp
where the proof is at a leaf index, `index_height(index) == 0`, and it is
absent where the index is an interior node (a peak receipt, §1.4). An empty
ts-leaf-data (`h''`) is never encoded: a transparency service omits it when it
is empty, so that a proof has one encoding
([-01 §5](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-mmr-profile-01#section-5)),
and a Forestrie verifier refuses `h''` with `receipt_malformed` at any index,
when it decodes the proof. A
Forestrie verifier of a proof at a leaf index, a peak receipt of a leaf peak
included, requires that shape and fails closed with `ts_leaf_data_unsupported`
before computing the leaf. It refuses ts-leaf-data on an interior-node proof,
whatever its shape, with `receipt_malformed` (ADR-0072 D10.1). A verifier that
checks an entry needs no separate check that the index is a leaf: at an
interior index the entry check refuses with `receipt_malformed` when
ts-leaf-data is present, and with `ts_leaf_data_unsupported` when it is
absent. The bare MMR
primitives hash it without reading it, so other -01 logs verify with them. A
verifier reads the idtimestamp from bytes 1 to 8 of the proof's ts-leaf-data;
the caller does not supply it, and the endorsement window
([leaf-admission-and-session-endorsement.md](./leaf-admission-and-session-endorsement.md)
§3.2) is checked against that value. A future field is a new version byte
(`0x02`) under a new massif format, never an extension of version `0x01`.

**The verifier computes the leaf from the entry**, never from the receipt:
the entry-digest comes from the statement bytes or grant fields the caller
supplies, and only ts-leaf-data comes from the proof.

### 4.1 The offline boundary is explicit

Verification is **pure over bytes**. During verify there is no call to the
registration API, the coordinator, an RPC endpoint, a wallet, or any secret
store. A single trust bootstrap is allowed *before* verification — fetching or
loading the genesis document — and is not part of the verify step. On-chain
evidence works the same way. A known accumulator, or an ERC-1271 attestation
for a KS256 contract root, is fetched by a separate helper (forestrie-cli's
`fetch-accumulator` and `fetch-ks256-attestation`, and their mcp-resolve
tools) and handed to the verifier as bytes. No verify function calls the chain
or accepts a callback that would.

This boundary is what "verifiable offline" means mechanically. A hidden fetch
inside verify would falsify it silently, which is why it is stated as a
prohibition rather than a preference.

### 4.2 Where the shape departs from RFC 9942

RFC 9942 (COSE receipts) defines headers `394`, `395` and `396`, and -01
profiles them for an MMR. Forestrie's receipts and checkpoints follow -01. Three
departures remain, which a verifier must tolerate:

1. the verifiable data structure value `3` is requested by -01 from IANA and
   not yet registered. Every Forestrie receipt carries it (§1.3, §4), and a
   verifier must not treat its presence as registry fact. If IANA assigns
   another value, the change is a hard cutover with new instances and new
   logs, with no alias;
2. peak receipts travel at the private unprotected label `-65931` of a
   checkpoint, not in a registered header (§1.4);
3. Forestrie verifiers read ts-leaf-data strictly (§4, layer C). Only the
   generic primitives treat it as opaque, so a Forestrie verifier refuses a
   -01 receipt from another log whose ts-leaf-data is not Forestrie's.

### 4.3 Refusal reasons

Each reason below is a stable string that every verifier or producer maps to
its own error type. The reasons for leaf admission are in
[leaf-admission-and-session-endorsement.md](./leaf-admission-and-session-endorsement.md)
§5.3 and §5.5; the signature, `vds` and ts-leaf-data reasons are named where
the rule is stated (§1.3 and §4 above).

| Reason | Rule it enforces |
|---|---|
| `receipt_malformed` | A receipt of inclusion has an attached payload, no inclusion proof or more than one, the -00 `{1, 2}` map form, a path element that is not 32 bytes, ts-leaf-data on an interior-node proof (D10.1), or an empty ts-leaf-data (`h''`) at any index (§4; ADR-0072 D10.1 to D10.3) |
| `receipt_count` | Label `394` does not hold exactly one receipt on a Forestrie-Grant or on a statement the caller declares minted by a Forestrie registration service; or, on any other transparent statement, not exactly one receipt verifies under the caller's trust root (§4; [ADR-0073](../adr/adr-0073-receipts-at-394-count-and-selection.md)) |
| `incomplete_tree_size` | A size is not a complete MMR size: a producer asked for a path against one, or a signed `tree-size-2` that is not complete (§1.2, §4; ADR-0072 D10.6) |
| `size_not_uint` | `tree-size-2` is not a CBOR unsigned integer (§1.2) |
| `label_type` | A protected-header label is neither an integer nor a text string, whatever its head holds (§1.3) |
| `nesting_too_deep` | An item under a label sits at depth 17 or deeper, an indefinite-length array or map counting as its definite form does (§1.3) |
| `crit_invalid` | `crit` is not a non-empty array of labels whose integer labels are all present in the protected header. Checked before support (§1.3) |
| `crit_unsupported` | `crit` lists a label, present in the header, that the verifier does not implement, or a text string, which is never compared with the header's labels (§1.3) |
| `signature_invalid` | The signature does not verify over the peak the proof and the entry imply (tampered ts-leaf-data, or another entry), a receipt of inclusion whose protected `alg` is not the integer -7 of ES256 (§1.3), or a Forestrie-Grant's owner signature does not verify over its payload (§4, layer A) |
| `signature_malleable` | A receipt carries the high-s twin (`s` above n/2) of an ES256 signature, or of a KS256 signature checked by recovery. It verifies as ECDSA and is refused, so a relayer cannot append a receipt's twin to change how many receipts verify (§4, layer A; ADR-0045, amendment of 2026-11-10). A grant owner's signature is not held to it |
| `signed_size_missing`, `signed_size_mismatch` | The protected header has no `tree-size-2`, or its `tree-size-2` is not the size the proofs reach; for a relayed chain, not the last step's (§1.2, §1.3) |
| `chain_not_contiguous` | A relayed step's `tree-size-1` is not the previous step's `tree-size-2`, or the first step's is not the verifier's trusted base (§1.2) |
| `shortest_form`, `key_order`, `duplicate_key`, `indefinite_length`, `key_beyond_int64`, `trailing_bytes` | The protected header's map or its labels break the rules of §1.3: a head not in shortest form, labels not in bytewise order, a label twice, an indefinite-length map or text label, an integer label outside int64, or bytes after the map. None applies inside a label's value |
| `malformed`, `truncated` | The protected header is not a map, whatever its head holds, or it or a value in it is not well-formed CBOR (`malformed`); or an item, or a missing break, runs past the end of the header (`truncated`) (§1.3) |
| `grant_payload_mismatch` | A Forestrie-Grant's `-65538` fields do not hash to its signed payload, or are absent, not a byte string, not deterministic CBOR, or off the fixed widths of the grant and leaf format (keys 1 and 2 exactly 32 bytes, key 3 exactly 8, keys 4 and 5 unsigned 64-bit integers), or key 1 or key 2 has a non-zero byte in its high 16 ([ADR-0076](../adr/adr-0076-sec-grant-log-ids-have-a-zero-high-half.md)). The fields sit in the unprotected header and carry log authority, so a grant verifier checks their widths and recomputes the inner hash from them ([log-authority-and-grants.md](./log-authority-and-grants.md); ADR-0072 D3) |

Receipts of consistency keep the form [ADR-0066](../adr/adr-0066-sec-signed-checkpoint-size.md)
D1 to D8 specify, unchanged, with the `vds` comparison of ADR-0072 D7 added
(ADR-0072 D10.9).

## 5. Identifiers and time

Entries carry a monotone `idtimestamp` assigned by the sequencer. A receipt
carries it, committed in the leaf as the proof's ts-leaf-data (§4). Its time
component is what the endorsement window is checked against, so it is load-
bearing beyond ordering:

```
TimeShift        = 24
epochBaseMs(e)   = e × (2^40 − 1)
unixMs           = (idtimestamp >> TimeShift) + epochBaseMs(epoch)
```

The time component occupies the top 40 bits, so an epoch spans about 34 years;
the reference time is unix time and the current epoch is 1. The identifier
packs that time component, a sequence number and a device or shard id into
8 bytes, big-endian.

Two properties are stated here because they are commonly assumed in the wrong
direction:

- **A signature never establishes ordering.** Only the sequencer's monotone
  idtimestamp does, and only checkpoint anchoring bounds it. Anything deriving
  order from a signature time is deriving it from a claim, not a fact.
- **The exclusion trie is keyed on the idtimestamp**, not on content. No
  content-derived key can be a trie key, which is precisely why succinct
  absence needs a new authenticated index rather than a query against the
  existing one.

## 6. Caching

Published artifacts declare their own cache policy, and completeness decides
immutability:

| Artifact | Policy |
|---|---|
| Forest genesis document | `immutable` |
| Complete massif | `immutable` |
| Head massif | `no-store` |
| **All checkpoints** | `no-store` |
| Receipts | `no-store` |
| Negative (404) responses | `no-store` |

Checkpoints are never cached because a re-seal overwrites one, and receipts
are not cached even for a complete massif because they are minted from the
checkpoint. A cached checkpoint is a stale proof; a cached 404 can block a
later legitimate write. Heuristic caching of mutable objects fails silently,
which is the failure mode this policy exists to prevent.

## 7. Storage

**Massif format version 3 holds -01 leaves.** New massifs are stamped 3, and
an append refuses a head massif of any other version, so no log mixes leaf
formulas and a replica can tell which formula a massif uses. A check that a
massif has the version 3 layout compares layouts, not equality with a
constant.

**The leaf binds its final position.** The ranger computes a leaf for the
node index at which it is finally stored. When an append is retried, or lands
in a new massif after a rollover, it recomputes the leaf for the position it
now has (-01 §9.1). A leaf computed for another position never enters a
massif.

**Format versions.** A -01 log starts new, in new contract instances, with
its own genesis document: a new forest per instance. The last releases that
verify -00 receipts (`@forestrie/receipt-verify` 3.3.x, and the
forestrie-cli and MCP server releases that pin it) stay published and keep
verifying -00 receipts offline. The -01 releases are new majors with no -00
path, so a holder takes the verifier whose major version matches the receipt's
format.

## Wire encoding conformance

Every CBOR format Forestrie defines or emits — signed structures (COSE Sign1
envelopes, checkpoints, receipts, protected headers) and unsigned request
bodies alike — MUST be encoded per RFC 8949 §4.2.1 core deterministic
encoding: shortest-form arguments, definite lengths only, map keys in
bytewise lexicographic order of their encodings, no duplicate keys. This is
the wire's baseline, not a property scoped to the checkpoint's protected
header alone (§1.3), and the checkpoint envelope has no exception.

A Signed Statement submitted for admission is held to the strict envelope of
[leaf-admission-and-session-endorsement.md](./leaf-admission-and-session-endorsement.md)
§2 instead. Its contents are hashed as submitted, but a Forestrie format
carried inside it stays core deterministic.

Verifiers and decoders reject non-canonical encodings on receipt. This is an
enforced boundary, not an implementation preference a client is free to
relax. The one exception is a value in a receipt's protected header: a
verifier steps over it, checking only that it is well-formed and nests at
most 16 deep, or reads it by value, and does not check that it is
canonical (§1.3).

An encoder that does not guarantee deterministic, canonical output is
unsupported, even where its output is valid CBOR by some other reading.
`cbor-x` is the standing example: it is a JSON-as-CBOR encoder and does not
produce COSE/CTAP2-compatible canonical CBOR, so its output is rejected on
the same terms as any other non-canonical encoding.

The requirements for a receipt's protected header, including how a verifier
steps over values carried under labels it does not read, are in §1.3,
decided in [ADR-0072](../adr/adr-0072-mmr-profile-01-adoption.md) D6, which
amends
[ADR-0066 D9](../adr/adr-0066-sec-signed-checkpoint-size.md#d9--receipt-encoding-conformance),
as [ADR-0075](../adr/adr-0075-receipt-header-values-are-stepped-over.md)
amends it in turn.

## Open questions

- **Layer D has no offline story by design.** Anchoring is checked by reading
  the chain. That is correct, but it means "verified offline" and "final" are
  genuinely different claims that a UI must not merge.

Where an implementation differs from this document, the difference is
recorded in [implementation-status.md](./implementation-status.md).

## References

- [receipt-trust-model.md](./receipt-trust-model.md) — what a receipt proves,
  and the trust roots that answer each question.
- [ADR-0045](../adr/adr-0045-receipt-verify-offline-contract.md) — the
  accepted contract for layers A–C and the offline boundary.
- [ADR-0066](../adr/adr-0066-sec-signed-checkpoint-size.md) — the
  signed tree sizes and the verification MUSTs of §1.3.
- [ADR-0072](../adr/adr-0072-mmr-profile-01-adoption.md) — adoption of
  the -01 leaf, receipts, peak receipts and encoding rules.
- [ADR-0075](../adr/adr-0075-receipt-header-values-are-stepped-over.md) —
  the values of a receipt's protected header are stepped over, not checked.
- [log-authority-and-grants.md](./log-authority-and-grants.md) — the grant
  commitment that layer C checks for a grant receipt.
- [delegation-and-webauthn-envelopes.md](./delegation-and-webauthn-envelopes.md)
  — the delegation material a checkpoint carries.
- [label-registry.md](./label-registry.md) — every label above, with values.
