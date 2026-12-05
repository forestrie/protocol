# Grant and leaf format

A worked guide to the **leaf commitment** and the **grant** wire format, with
code in Go, TypeScript and Python that reproduces the fixtures under
[`fixtures/`](README.md). The normative definitions are
[ADR-0072](../adr/adr-0072-mmr-profile-01-adoption.md) D1 and D3 for the
leaf, and [log authority and grants](../spec/log-authority-and-grants.md)
§2.1 for the wire map. Where this guide and those documents differ, they
are right.

**Implementations**: univocity `LibLogState.sol` (`_leafCommitment`), `LibLeafEncoding.sol` (`innerPreimage`, `leafCommitment`), `src/interfaces/types.sol` (`PublishGrant`); canopy [grant codec](https://github.com/forestrie/canopy/blob/main/packages/shared/encoding/src/grant-codec.ts); go-univocity [`grant/cborcodec.go`](https://github.com/forestrie/go-univocity/blob/main/grant/cborcodec.go).

---

## 1. The grant leaf

A grant is an "other application" entry of draft-ietf-scitt-receipts-mmr-profile-01
(§4.1): its entry-digest is the SHA-256 of its packed fields, the **inner
hash** (ADR-0072 D3). The leaf binds that digest to the node index at which
it is stored and to the ts-leaf-data the sequencer fixes, `0x01 ‖
idtimestamp` (D1):

```
inner        = logId(32) || grant(32) || maxHeight_be(8) || minGrowth_be(8) || ownerLogId(32) || grantData
entry-digest = sha256( inner )
ts-leaf-data = 0x01 || idtimestamp_be(8)
leaf         = sha256( 0x00 || be8(mmrIndex + 1) || sha256( ts-leaf-data ) || entry-digest )
```

`mmrIndex` is the node index of the leaf, never its leaf ordinal. Fixed-length
fields match Solidity `PublishGrant` and `abi.encodePacked`: **logId** and
**ownerLogId** are 32 bytes (bytes32); **grant** is 32 bytes (uint256). Off-chain
we typically have 16-byte log IDs and 8-byte grant flags; they are **padded**
for the inner preimage:

- **idtimestamp**: 8 bytes, big-endian uint64, in ts-leaf-data after the version byte `0x01`.
- **logId**: 32 bytes in inner preimage. 16-byte UUID is **left-padded** to 32 (leading zeros; value in least-significant bytes). The high 16 bytes are zero; a verifier refuses otherwise ([ADR-0076](../adr/adr-0076-sec-grant-log-ids-have-a-zero-high-half.md)).
- **grant**: 32 bytes in inner preimage. 8-byte grant flags go in the **low 8 bytes** (big-endian); high 24 bytes zero.
- **maxHeight**: 8 bytes, big-endian uint64 (0 = no limit).
- **minGrowth**: 8 bytes, big-endian uint64.
- **ownerLogId**: 32 bytes in inner preimage. 16-byte UUID is **left-padded** to 32. The high 16 bytes are zero; a verifier refuses otherwise ([ADR-0076](../adr/adr-0076-sec-grant-log-ids-have-a-zero-high-half.md)).
- **grantData**: variable length (opaque; e.g. signer key for first checkpoint).

Concatenation is **without length prefixes** (Solidity `abi.encodePacked` style). Left-padding is used so that the original bytes occupy the least-significant (right) positions, consistent with big-endian layout for fixed-size fields. The **request** (GC_AUTH_LOG / GC_DATA_LOG) is **not** in the leaf; it is supplied at `publishCheckpoint` time.

**Grant sequencing.** When enqueueing a grant for sequencing, the value fed to the sequencer is the **inner hash**, the grant's entry-digest. The idtimestamp is **not** in it: the sequencer assigns the idtimestamp and the node index, and computes the leaf above. So implementations must expose or compute the 32-byte inner hash for the grant-sequencing path.

---

## 2. Grant fields

Stored grant fields (canopy and arbor use 16-byte log IDs and 8-byte grant flags). For the **leaf inner preimage**, they are encoded with fixed sizes to match Solidity (see §1):

| Field          | Stored / API  | In the leaf                          | Notes                          |
|----------------|---------------|--------------------------------------|---------------------------------|
| idtimestamp    | 8 bytes, BE   | ts-leaf-data, after `0x01`           | Unique grant timestamp         |
| logId          | 16 bytes      | inner: 32 bytes (left-pad)           | Target log                      |
| grantFlags     | 8 bytes       | inner: 32 bytes (low 8)              | GF_* bitmap                     |
| maxHeight      | 8 bytes, BE   | inner: 8 bytes, BE                   | Optional bound (0 = none)       |
| minGrowth      | 8 bytes, BE   | inner: 8 bytes, BE                   | Min growth per checkpoint       |
| ownerLogId     | 16 bytes      | inner: 32 bytes (left-pad)           | Owner (authority) log           |
| grantData      | variable      | inner: variable                      | Opaque (e.g. signer key)        |

These seven fields are the whole grant. `grantData` is the sole statement-signer binding; there is no separate signer or kind field on the wire or in the commitment.

---

## 3. Computing the leaf

Each example computes vector 1 of `fixtures/leaf_vectors.json` with the
standard library alone.

### 3.1 Go

```go
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
)

func padLeft(b []byte, n int) []byte { return append(make([]byte, n-len(b)), b...) }

func main() {
	logID, _ := hex.DecodeString("000102030405060708090a0b0c0d0e0f")
	flags, _ := hex.DecodeString("0000000000000001")
	ownerLogID, _ := hex.DecodeString("101112131415161718191a1b1c1d1e1f")
	grantData, _ := hex.DecodeString("abcd")
	idts, _ := hex.DecodeString("0000000000000001")
	var mmrIndex uint64 = 0

	inner := padLeft(logID, 32)
	inner = append(inner, padLeft(flags, 32)...)
	inner = binary.BigEndian.AppendUint64(inner, 1000) // maxHeight
	inner = binary.BigEndian.AppendUint64(inner, 1)    // minGrowth
	inner = append(inner, padLeft(ownerLogID, 32)...)
	inner = append(inner, grantData...)
	entryDigest := sha256.Sum256(inner)

	tsLeafData := sha256.Sum256(append([]byte{0x01}, idts...))
	pre := binary.BigEndian.AppendUint64([]byte{0x00}, mmrIndex+1)
	pre = append(append(pre, tsLeafData[:]...), entryDigest[:]...)
	leaf := sha256.Sum256(pre)
	fmt.Println(hex.EncodeToString(leaf[:]))
	// 41da44be6933d3b56eb424d1700fb202781522e65f0171656b1e2c1fbf72d6ac
}
```

### 3.2 TypeScript

```typescript
import { createHash } from "crypto";

const sha256 = (b: Buffer) => createHash("sha256").update(b).digest();

function u64Be(n: bigint): Buffer {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(n);
  return b;
}

function padLeft(b: Buffer, size: number): Buffer {
  return Buffer.concat([Buffer.alloc(size - b.length), b]);
}

function grantLeaf(
  mmrIndex: bigint,
  idtimestampBe: Buffer,
  logId: Buffer,
  grantFlags: Buffer,
  maxHeight: bigint,
  minGrowth: bigint,
  ownerLogId: Buffer,
  grantData: Buffer
): Buffer {
  const entryDigest = sha256(
    Buffer.concat([
      padLeft(logId, 32),
      padLeft(grantFlags, 32),
      u64Be(maxHeight),
      u64Be(minGrowth),
      padLeft(ownerLogId, 32),
      grantData,
    ])
  );
  const tsLeafData = Buffer.concat([Buffer.from([0x01]), idtimestampBe]);
  return sha256(
    Buffer.concat([Buffer.from([0x00]), u64Be(mmrIndex + 1n), sha256(tsLeafData), entryDigest])
  );
}

const hex = (h: string) => Buffer.from(h, "hex");
const leaf = grantLeaf(
  0n,
  hex("0000000000000001"),
  hex("000102030405060708090a0b0c0d0e0f"),
  hex("0000000000000001"),
  1000n,
  1n,
  hex("101112131415161718191a1b1c1d1e1f"),
  hex("abcd")
);
console.log(leaf.toString("hex"));
// 41da44be6933d3b56eb424d1700fb202781522e65f0171656b1e2c1fbf72d6ac
```

### 3.3 Python

```python
import hashlib

def pad_left(b: bytes, size: int) -> bytes:
    return b"\x00" * (size - len(b)) + b

def grant_leaf(mmr_index, idtimestamp_be, log_id, grant_flags, max_height, min_growth, owner_log_id, grant_data):
    inner = (
        pad_left(log_id, 32)
        + pad_left(grant_flags, 32)
        + max_height.to_bytes(8, "big")
        + min_growth.to_bytes(8, "big")
        + pad_left(owner_log_id, 32)
        + grant_data
    )
    entry_digest = hashlib.sha256(inner).digest()
    ts_leaf_data = b"\x01" + idtimestamp_be
    return hashlib.sha256(
        b"\x00" + (mmr_index + 1).to_bytes(8, "big") + hashlib.sha256(ts_leaf_data).digest() + entry_digest
    ).digest()

leaf = grant_leaf(
    0,
    bytes.fromhex("0000000000000001"),
    bytes.fromhex("000102030405060708090a0b0c0d0e0f"),
    bytes.fromhex("0000000000000001"),
    1000,
    1,
    bytes.fromhex("101112131415161718191a1b1c1d1e1f"),
    bytes.fromhex("abcd"),
)
print(leaf.hex())
# 41da44be6933d3b56eb424d1700fb202781522e65f0171656b1e2c1fbf72d6ac
```

The examples pad 8-byte flags to 32 bytes from the left, which puts them in
the low 8 bytes. Padding never truncates: flags longer than 8 bytes are
refused, not cut to their last 8. A grant read from the wire has its fields
at the fixed widths of section 6 before it is hashed; a field one byte off
its width can concatenate to the same preimage.

---

## 4. Test vectors

The fixtures live in [`fixtures/`](fixtures/) and are described in [README.md](README.md). Each entry of `leaf_vectors.json` has hex-encoded inputs, **expected_inner_hex** (the inner hash, the grant's entry-digest), **mmr_index**, **ts_leaf_data_hex** and **expected_leaf_hex**. All three languages must match these vectors; `scripts/check-vectors.py` recomputes them.

Example (vector 1):

- idtimestamp_hex: `0000000000000001`
- log_id_hex: `000102030405060708090a0b0c0d0e0f`
- grant_flags_hex: `0000000000000001`
- max_height: 1000, min_growth: 1
- owner_log_id_hex: `101112131415161718191a1b1c1d1e1f`
- grant_data_hex: `abcd`
- expected_inner_hex: `37ba4d6d92cfac9b673379005bc24f5fd2acf08e8920782ed37c782d69aea553` (the entry-digest)
- mmr_index: `0`, ts_leaf_data_hex: `010000000000000001`
- expected_leaf_hex: `41da44be6933d3b56eb424d1700fb202781522e65f0171656b1e2c1fbf72d6ac`

---

## 5. Alignment (canopy vs univocity)

| Canopy              | Univocity (Solidity) | In the leaf             |
|--------------------|----------------------|-------------------------|
| idtimestamp (8)    | grantIDTimestampBe   | ts-leaf-data, after `0x01` |
| node index         | `InclusionProof.index` | `pos = index + 1`     |
| logId (16)         | logId bytes32       | Left-pad to 32          |
| grantFlags (8)     | grant uint256       | Low 8 bytes of 32       |
| maxHeight, minGrowth | maxHeight, minGrowth (uint64) | 8-byte BE each |
| ownerLogId (16)    | ownerLogId bytes32  | Left-pad to 32          |
| grantData          | grantData bytes     | Variable, no prefix     |

The Solidity `request` code (GC_AUTH_LOG / GC_DATA_LOG) is supplied at `publishCheckpoint` time and is neither on the wire nor in the leaf.

---

## 6. CBOR wire format

Grants are serialized for storage and wire as a single CBOR (RFC 8949) map with **integer keys 0–6**, in Core Deterministic Encoding (keys ascending; preferred serialization for lengths and integers), so the same grant always produces the same bytes. The key table is [log authority and grants §2.1](../spec/log-authority-and-grants.md#21-the-inner-grant) and is not repeated here; the fixed wire lengths are 32 bytes for keys 1 and 2 and 8 bytes for keys 0 and 3, left-padded on encode.

Two forms share these keys. The **payload form** (keys 1–6) is what the owner signs and what the commitment covers. The **response form** (keys 0–6) is the payload form with the assigned idtimestamp at key 0, returned once the grant is sealed; `fixtures/grant_vectors.json` carries this form.

**Keys 7 and 8 are rejected.** They once carried a `signer` and a `kind`; `grantData` is the sole signer binding, and a decoder that accepted the removed keys would reintroduce the ambiguity their removal eliminated. `fixtures/grant_vectors_negative.json` carries maps with those keys that every decoder must refuse.

Fixed lengths (32, 32, 8) guarantee that decode→LeafCommitment pad paths are no-ops and size checks always pass for wire-decoded grants.

**Go**: hand-written encoder/decoder in go-univocity `grant/cborcodec.go`, `MarshalGrant` / `UnmarshalGrant`. **TypeScript**: `encodeGrantPayload` / `decodeGrantPayload` and `encodeGrantForResponse` / `decodeGrantResponse` in `@forestrie/encoding`. Other languages should use the same key assignments and Core Deterministic Encoding so that encoded bytes are interchangeable.
