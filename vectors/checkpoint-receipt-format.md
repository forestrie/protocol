# Checkpoint receipt vectors (KAT-39)

**File:** [`fixtures/checkpoint-receipt-kat39.json`](./fixtures/checkpoint-receipt-kat39.json),
pinned in [`SHA256SUMS`](./SHA256SUMS).
**Generator:** `scripts/gen_checkpoint_receipt_kat39.py` in the Python
reference, [robinbryce/merkle-mountain-range-proofs](https://github.com/robinbryce/merkle-mountain-range-proofs)
(the reference is the arbiter; the generator asserts its tree equals the
working group's known answers,
[`mmr-profile-01-known-answers.json`](./fixtures/mmr-profile-01-known-answers.json),
before emitting).
**Decision:** [ADR-0072](../adr/adr-0072-mmr-profile-01-adoption.md)
(draft -01 leaves, D6 core deterministic headers, D7 `vds`);
[ADR-0075](../adr/adr-0075-receipt-header-values-are-stepped-over.md)
(the values of a header's labels stepped over, amending D6);
[ADR-0066](../adr/adr-0066-sec-signed-checkpoint-size.md) (signed
`tree-size-2`, verification MUSTs D5, D9 as ADR-0072 D6 amends it);
[checkpoints-and-receipts.md](../spec/checkpoints-and-receipts.md) §1.3.

Every implementation of checkpoint verification (Go, Solidity, TypeScript)
consumes this file unchanged and must agree with every row. A row an
implementation cannot pass is a defect in that implementation or a defect in
the rule, never a reason to edit the row locally.

## The tree

The canonical 39-node MMR of
[draft-ietf-scitt-receipts-mmr-profile-01](https://datatracker.ietf.org/doc/html/draft-ietf-scitt-receipts-mmr-profile-01),
the tree of the working group's known answers: 21 leaves at MMR indices
`0,1,3,4,7,8,10,11,15,16,18,19,22,23,25,26,31,32,34,35,38`. Leaf *n* is the
draft's `leaf_value` at its index *i*,
`sha256(0x00 || BE8(i + 1) || sha256(ts-leaf-data) || entry-digest)`, with
empty ts-leaf-data and `sha256(BE8(n))` as its entry-digest. An interior
value is `sha256(BE8(pos) || left || right)` with `pos = mmr_index + 1`.
Consistency does not read ts-leaf-data, so the generic tree serves every
verifier; Forestrie leaves, with ts-leaf-data `0x01 || idtimestamp`, are in
[`mmr-profile-01.json`](./fixtures/mmr-profile-01.json).

`tree.nodes_hex` lists all 39 nodes in index order; `tree.accumulators`
gives the peak indices and values of each of the 21 complete sizes, keyed
by **size** (node count). Sizes, not last indices, are the primary key
throughout the file; `complete_mmr_indices` gives the mapping once.

## Sections

| Section | Rows | What a consumer does |
|---|---|---|
| `consistency_pairs` | 231: every ordered pair of complete sizes (210) plus the 21 pairs from the empty origin | run the size-driven fold on `(tree_size_1, tree_size_2, accumulator_from, paths)`; expect `roots_hex`, `right_peak_count`; `roots + right_peaks` must equal `accumulator_to_hex` and the tree's accumulator for `tree_size_2` |
| `consistency_negatives` | 8 | the fold, or the check around it, must reject; `expect.class` names the reason (below). `base_mismatch` carries `trusted_tree_size_1`, the verifier's own origin, which the proof's `tree_size_1` does not match |
| `protected_headers` | 161 | decode the protected-header map bytes under ADR-0072 D6 as ADR-0075 amends it, compare `vds` with the trusted value 3 (D7), read `crit` with labels 1, 395 and -65933 implemented (`crit` must be a non-empty array, definite or indefinite, of labels (integers or text strings; anything else is `crit_invalid`), then every integer label it lists present, then every listed label implemented; a text string is unsupported and never compared), then read `tree-size-2`: `accept` with the given size, `absent` (well-formed, label missing), or `reject` with `expect.reason` (below). Each reject row has one defect |
| `keys` | 2 | fixed test keys: ES256 private scalar `c1f1…f1`, KS256 private key = Anvil account 0 (`0xf39F…2266`) |
| `receipts` | 11 | five pairs under both algorithms, and `es256/7-to-8-bare-proof`, the 7→8 ES256 receipt with the bare proof form: rebuild the detached payload from the tree, the `Sig_structure`, the digest; verify `signature_hex` under the key; decode `receipt_cbor_hex` and verify it end to end from the trusted origin `(tree_size_1, accumulator)` |
| `receipt_negatives` | 8 | must reject: signed size ≠ declared, the signed-size replay (genuine 7→8 receipt with the proof re-declared 7→10; the fold accepts either target, only the signed size distinguishes them), signed size absent, `vds` 2 over 7→8, `vds` 2 from the empty tree, `vds` absent, payload hashed instead of raw, ES256 high-s |
| `receipt_chains` | 3 | receipts that relay several sealed steps under one signature (ADR-0066 D2): fold `consistency_proofs_hex` in order from `trusted_tree_size_1`; `expect.result: accept` gives the `tree_size_2` the fold and the signed header must both reach, `reject` gives `expect.reason` (below) |

Reason and class enums are strings so every language can map them to its
own error type:

- `consistency_negatives.expect.class`: `size_must_increase`,
  `incomplete_tree_size`, `peak_count_mismatch`, `path_length_mismatch`,
  `root_mismatch`, `right_peak_count_mismatch`, `base_mismatch`.
- `protected_headers.expect.reason`: `shortest_form`, `key_order`,
  `duplicate_key`, `trailing_bytes`, `truncated`, `key_beyond_int64`,
  `label_type` (a label neither an integer nor a text string, whatever
  its head: `reject/indefinite-array-label`, `reject/break-as-label`),
  `size_not_uint`, `indefinite_length` (the header's map or a text label of
  indefinite length), `malformed` (anything that is not well-formed CBOR,
  and a header that is not a map, whatever its head:
  `reject/header-indefinite-array`, `reject/header-array-head-not-shortest`),
  `nesting_too_deep`, `crit_invalid` (`crit` not a non-empty array of
  labels whose integer labels are present in the header),
  `crit_unsupported` (`crit` lists a label the verifier does not
  implement, or a text string), `vds_unsupported` (`vds` absent or not
  an unsigned integer, a negative integer included:
  `reject/vds-negative`; or not 3 where the verifier holds no trusted
  value), `vds_mismatch` (an unsigned integer `vds` other than the
  trusted 3).
- `receipt_negatives.expect.reason`: `signed_size_mismatch`,
  `signed_size_missing`, `vds_mismatch`, `vds_unsupported`,
  `signature_invalid`, `signature_malleable`.
- `receipt_chains.expect.reason`: `chain_not_contiguous` (a step's declared
  `tree_size_1` does not equal the previous step's `tree_size_2`, or the
  first step's does not equal `trusted_tree_size_1`), `signed_size_mismatch`
  (the protected header's `tree-size-2` is not the *last* step's; the row
  under this name folds correctly to size 7 but signs the intermediate size
  4).

A row of `receipts` or `receipt_negatives` whose `tree_size_1` is 0
starts from the empty tree, where the verifier holds no trusted `vds`: the
header's own must be a supported value (D7). So `reject/vds-2-from-empty`
gives `vds_unsupported`, where `reject/vds-2`, from size 7 with 3 trusted,
gives `vds_mismatch`. Every other row assumes the verifier trusts 3.

## `receipt_chains` fields

Each row relays several sealed steps under one signature (ADR-0066 D2): a
receipt whose `vdp` (396) map carries more than one `consistency-proof`
under key `-2`, folded in order from a trusted origin to the size the
protected header signs.

| Field | Meaning |
|---|---|
| `steps` | the chain, in fold order: each entry is `{tree_size_1, tree_size_2}` for one sealed step; consecutive entries share a boundary size |
| `trusted_tree_size_1` | the origin size a verifier is assumed to already trust; MUST equal `steps[0].tree_size_1` for the row to fold |
| `consistency_proofs_hex` | one `consistency_proof` bstr per step, same order as `steps`, exactly as carried under `vdp` key `-2` |
| `protected_header_hex`, `receipt_cbor_hex` | as in `receipts`, but the receipt's `-2` value is the `consistency-proofs` array (below), not a bare bstr |
| `expect` | `{result: "accept", tree_size_2}` — fold every step from `trusted_tree_size_1` and check the result against the tree's accumulator for `tree_size_2`, which the signature also covers — or `{result: "reject", reason}` (above) |

## Byte conventions (all pinned by the `receipts` and `receipt_chains` rows)

| Item | Bytes |
|---|---|
| Protected header | deterministic CBOR map `{1: alg, 395: 3, -65933: tree_size_2}`; keys in the bytewise order of their encodings (RFC 8949 §4.2.1): `01`, `19 018b`, `3a 0001018c`. ES256 at size 8: `a3012619018b033a0001018c08`; KS256: `a3013a0001010619018b033a0001018c08`, the same bytes as before ADR-0072 |
| Detached payload | the accumulator peaks of `tree_size_2`, descending height, concatenated raw; no CBOR, no length prefixes, not hashed |
| `Sig_structure` | CBOR `["Signature1", bstr(protected), bstr(h''), bstr(payload)]` = `84 6a "Signature1" 58xx… 40 58xx…` |
| ES256 | P-256 ECDSA over `sha256(Sig_structure)`; signature `r ‖ s`, 64 bytes, `s ≤ n/2` (high-s rejected) |
| KS256 | secp256k1 ECDSA over `keccak256(Sig_structure)`; signature `r ‖ s ‖ v`, 65 bytes, `v ∈ {27, 28}`; the verifier recovers the address and compares (`signer_kind: eoa`; a contract signer goes through ERC-1271 instead) |
| Consistency proof | `bstr(CBOR [tree_size_1, tree_size_2, [[bstr node…]…], [bstr right peak…]])`; an origin peak's empty path is the empty array `80`, never CBOR `null` (`f6`) — ADR-0066 D9 |
| `vdp` (396) value under key `-2` | `consistency-proofs = [ + consistency-proof ]`: an array of one or more proof bstrs, one per relayed step, in fold order, the signed `tree-size-2` (label `-65933`) being the last proof's. A producer always writes this array, even for a single step, and every `receipts` and `receipt_negatives` row carries the array of one, except `es256/7-to-8-bare-proof`. That row pins the bare `bstr(consistency_proof)` form (no array wrapper), which ADR-0066 D9 allows and ADR-0072 D6.5 keeps: every verifier accepts it as the one-step case |
| Receipt | CBOR tag 18 `[bstr(protected), {396: {-2: consistency_proofs}}, null, bstr(signature)]`, where `consistency_proofs` is either wire form above |

## Header-class notes

Rows are named `class/detail` and the names are stable across languages.
The class names the verdict: `canonical/`, `skip/`, `read/` and `crit/`
rows are accepted, `absent/` rows lack `tree-size-2`, and `reject/` rows
are refused. They follow ADR-0072 D6 as ADR-0075 amends it. D6
superseded the length-first exception of
[ADR-0068](../adr/retired/adr-0068-checkpoint-envelope-canonicalisation-exception.md).

- **Order is bytewise.** `skip/two-unread-labels-bytewise-order` sorts
  `1, 24, 395, -1, -65933` (`01`, `1818`, `19018b`, `20`, `3a…`): `-1`
  follows `395` although its encoding is shorter. The two
  `reject/two-unread-labels-*` rows, one of them the length-first order,
  fail `key_order`. `skip/text-string-label` places `"a"` (`6161`) after
  every integer label; the same label in its length-first place fails.
  Text labels sort bytewise among themselves too
  (`skip/two-text-labels-in-order`), and fail out of order, twice or of
  indefinite length (`reject/text-labels-out-of-order`,
  `reject/duplicate-text-label`, `reject/indefinite-text-label`). A text
  label is compared by its bytes, never checked as UTF-8
  (`skip/text-label-invalid-utf8`).
- **The map and its labels stay strict.** The type of the header and of
  each label is checked from its first byte, before its head is read. A
  header that is not a map is `malformed`, and a label that is neither an
  integer nor a text string is `label_type`, whatever the head holds
  (`reject/header-indefinite-array`, `reject/header-array-head-not-shortest`,
  `reject/indefinite-array-label`, `reject/break-as-label`). A
  zero-length header, `h''`, is the empty map, so it fails as `a0` does,
  with `vds_unsupported` (`reject/header-empty-bstr`,
  `reject/header-empty-map`). The header's own map head is definite and
  shortest (`reject/indefinite-map`,
  `reject/header-map-count-not-shortest`), and so is every label, an
  unsigned integer (`reject/non-shortest-key`), a negative integer
  (`reject/negative-label-not-shortest`), though `alg`'s negative value
  is read by value, or a text string's length
  (`reject/text-label-length-not-shortest`). Without that, one label
  could appear twice, its encodings in increasing bytewise order: text
  `6161` and `780161`, or `tree-size-2`'s `3a0001018c` and
  `3b000000000001018c`.
- **An unread label's value is stepped over.** The `skip/*` rows hold
  integers, strings, every simple value, floats, arrays, maps and tags,
  including a bignum whose content is stepped over as a byte string.
  Nothing inside the value is checked but well-formedness and depth: not
  the length of a head (`skip/*-not-shortest`,
  `skip/nested-non-shortest-int`), not definite lengths
  (`skip/indefinite-*`, `skip/nested-indefinite-array`), not a float's form
  or a NaN's (`skip/mt7-single-float-1.0`, `skip/mt7-double-nan` and the
  other float rows), not a nested map's
  key order or a repeated key (`skip/nested-map-key-order`,
  `skip/nested-duplicate-key`, `skip/cwt-claims-keys-out-of-order`), and
  not UTF-8 (`skip/nested-invalid-utf8`,
  `skip/invalid-utf8-under-unread-label`).
- **A value is well formed.** Under an unread label, a break code that
  closes nothing (`reject/break-under-unread-label`;
  `reject/break-in-definite-array`, inside a definite-length array within
  an indefinite one; and `reject/break-in-tag-in-indefinite-array`, a
  tag's content within an indefinite-length array), an indefinite-length
  map with a key and no value at its break, a chunk of the wrong type (in
  a byte string or a text string) or of indefinite length, judged from
  its first byte before its head is read, so even when that head runs past
  the end of the header (`reject/indefinite-bstr-truncated-uint-chunk`), additional
  information 31 on an unsigned or negative integer or a tag, reserved
  additional information on any major type (`reject/*-additional-info-28`
  for major types 0 to 6, `reject/mt7-additional-info-28` under
  `tree-size-2`), and a two-byte simple value below 32 are `malformed`. A header that ends before a break is `truncated`
  (`reject/truncated-before-break`).
- **Label rules bind labels only.** D6.2's int64 bound and its
  integer-or-text-string type apply to the header's own labels. Below an
  unread label an integer beyond int64, or a map key of any type, is
  skipped (`skip/uint-beyond-int64-under-unread-label`,
  `skip/nested-map-*-key`). A label at either int64 bound is accepted
  (`skip/uint-label-int64-max`, `skip/negative-label-int64-min`).
- **Nesting stops at 16.** The label's value is depth 0. The `depth-16`
  rows put the deepest item at depth 16 and pass; `skip/depth-16-empty-array`
  ends in an empty array at depth 16, which holds nothing deeper. The
  `depth-17` rows fail `nesting_too_deep`. Indefinite-length arrays and
  maps count as definite ones do (`skip/depth-16-indefinite-arrays`,
  `reject/depth-17-indefinite-arrays`, `skip/depth-16-indefinite-maps`,
  `reject/depth-17-indefinite-maps`), and the chunks of an
  indefinite-length string add no depth (`skip/depth-16-indefinite-bstr`).
  So an empty indefinite-length array or map at depth 16 passes, as an
  empty definite one does, though its head comes before the break that
  shows it empty (`skip/depth-16-empty-indefinite-array`,
  `skip/depth-16-empty-indefinite-map`). A value the verifier reads is
  stepped over first too, so its depth is checked before its type rules:
  `reject/crit-depth-17-arrays` is `nesting_too_deep`, not
  `crit_invalid`.
- **`crit`, `vds` and `tree-size-2` are read by value.** `crit/lists-vds`
  passes; the `reject/crit-*` and `reject/vds-*` rows fail with the reasons
  above. A value read there is an integer, never a float or a tag equal to
  one (`reject/vds-half-float-3`, `reject/vds-tagged`,
  `reject/crit-lists-float-label`), but its head need not be in shortest
  form (`read/*`, `alg` among them). That holds for a label inside `crit`
  too: it matches the header's label by value, not by its bytes
  (`crit/non-shortest-label`), and for `crit`'s own array head
  (`crit/non-shortest-array-head`, `98 01`). `crit` may be an
  indefinite-length array (`crit/indefinite-array-lists-vds`), and is
  then still refused when empty, though its head carries no count
  (`reject/crit-empty-indefinite`, `9f ff`). A text string in `crit` is
  `crit_unsupported` without being compared with the header's labels, so
  its absence from the header does not make `crit` invalid
  (`reject/crit-lists-text-label`). A byte string is not a label, so in
  `crit` it is `crit_invalid` (`reject/crit-lists-byte-string`). Presence
  comes before support: an
  absent integer label makes `crit` invalid even when it is also not
  implemented (`reject/crit-lists-absent-unimplemented-label`), when a
  text string precedes it (`reject/crit-lists-text-and-absent-label`), or
  when a present but unimplemented label precedes it, since presence is
  checked over the whole of `crit`, not label by label
  (`reject/crit-lists-unimplemented-then-absent-label`).

## Regenerating

```
python3 scripts/gen_checkpoint_receipt_kat39.py \
  --known-answers ../protocol/vectors/fixtures/mmr-profile-01-known-answers.json \
  > ../protocol/vectors/fixtures/checkpoint-receipt-kat39.json
```

Run it from the merkle-mountain-range-proofs checkout. ES256 signatures
are randomised, so a rerun gives different, equally valid ES256 rows in
`receipts`, `receipt_negatives` and `receipt_chains`; everything else
reproduces. Then update `SHA256SUMS` and every vendored copy, as
[README.md](README.md#vendored-copies) lists.
`scripts/check-vectors.py` checks the tree against the known answers,
every `protected_headers` verdict against its own decoder of D6 as
ADR-0075 amends it, and that
every signed receipt's protected header is accepted, except a
`receipt_negatives` row whose expected reason is the header's own.
