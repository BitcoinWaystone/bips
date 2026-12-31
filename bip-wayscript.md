```
  BIP: ?
  Layer: Consensus (soft fork)
  Title: Wayscript
  Authors: Greg Sanders <gsanders87@gmail.com>
           Pieter Wuille <bitcoin-dev@wuille.net>
           Antoine Poinsot <mail@antoinep.com>
           Jonas Nick <jonas@n-ck.net>
           Matt Corallo <bips@bluematt.me>
  Status: Draft
  Type: Specification
  Assigned: ?
  License: CC0-1.0
  Discussion: <yyyy-mm-dd: URL>
  Requires: 340, 341, 342, 363, [BIP-Waystone], [BIP-Schnorr-secp521r1]
```

## Abstract

This document specifies Wayscript,
the leaf version for [BIP-Waystone] script trees.
Wayscript extends [BIP342] Tapscript with secp521r1 Schnorr signatures, SHRINCS signatures, and hybrids of these with each other and with secp256k1,
and allows witness elements of up to 6,000 bytes to fit SHRINCS signatures.

## Motivation

[BIP-Waystone] defines P2MR outputs and motivates the need for signature schemes that do not rely solely on secp256k1.
Wayscript makes two such schemes available in P2MR leaves: [BIP363] and [BIP-Schnorr-secp521r1].

BIP363 is post-quantum and relies only on SHA-256, which Bitcoin already depends on.
It is preferred to the standardized SLH-DSA because it is tuned to Bitcoin's constraints, which makes its signatures smaller.

Much of how Bitcoin is used today relies on properties of elliptic curve keys that BIP363 keys lack.
Wallets commonly derive addresses without access to private keys ([BIP32]-style unhardened derivation),
custodians split keys between parties who sign together without any of them holding the whole key (multi-party signing),
and reusable payment codes give a fresh address for each payment through a Diffie-Hellman exchange ([BIP47], [BIP352]).

BIP-Schnorr-secp521r1 keys retain these properties,
though the security proofs of multi-party signing protocols such as MuSig2 and FROST need to be revisited for them.
It is not post-quantum, but it has a much larger margin against classical attacks than secp256k1,[^curve-choice]
and its signatures are smaller than those of BIP363.

## Design

Wayscript has the following design goals:

- **Alternatives to secp256k1.**
  P2MR leaves can use signature schemes that do not rely solely on secp256k1 (see the Motivation of [BIP-Waystone]).
- **Hybrid security.**
  Users who prefer not to rely on the security of a single scheme can combine several,
  so that a signature can be forged only if every one of the schemes can be forged.
- **Continuity with Tapscript.**
  Script constructions for [BIP342] Tapscript, including those of Miniscript, keep their structure,
  and the cryptographic libraries used for [BIP340] signing and verification can be used as is.[^secp256k1]
- **Extensibility.**
  Later soft forks can define new signature schemes, and combinations of schemes, without adding opcodes.
- **Batch verification.**
  As in BIP342, a node can verify the signatures of a block together.
- **Bounded validation cost.**
  The validity rules bound the work of checking signatures and of handling large stack elements by the witness bytes that pay for it,
  without optimizations beyond those that BIP341 and BIP342 implementations already need, such as caching parts of the signature message.
- **Non-malleability.**
  Third parties cannot change a valid signature, including a hybrid one, into another valid one,
  which would change the wtxid.
  Neither can they change the parts of a witness that no script can read:
  the Merkle path and annex of a signed input,
  and, if a signature in the transaction does not use `SIGHASH_ANYONECANPAY`, the annex of every input that spends a P2MR output.
- **Domain separation.**
  Third parties cannot reuse a signature, or a component of a hybrid signature, under a different key or for a different purpose.

Wayscript is a new leaf version based on Tapscript
that adds [BIP-Schnorr-secp521r1] and [BIP363] signatures to BIP340 signatures,
as *alternatives to secp256k1*.

As previously proposed in [CHECKSIGMUX], each public key starts with a key type byte that selects its signature scheme.
The signature opcodes of Tapscript can thus check every scheme, for *continuity with Tapscript*,
and later soft forks can define new key types, for *extensibility*.

For *hybrid security*,
Wayscript supports hybrid keys, which combine two or three of the schemes and require a valid signature from each.[^hybrid-keys]
Hybrid keys are for a single signer.[^hybrid-single-signer]
Each component of a hybrid signature signs a message that commits to the components before it,
so a hybrid signature is strongly unforgeable (SUF-CMA) if its last component is,[^sequential-combining]
as *non-malleability* requires.

For *batch verification*,
a non-empty signature that fails verification fails the script.
Batching matters more for secp521r1, whose checks take longer per signature byte than BIP340 checks,
and can bring worst-case signature checking back to today's level without a consensus change.
Without it, Wayscript still keeps most of the headroom nodes have today against slow worst-case blocks.

For *bounded validation cost*,
signature checks are paid for from a budget set by the size of the witness, as in BIP342.

Wayscript also raises the size limit for elements of the initial stack from 520 to 6,000 bytes to fit BIP363 signatures.
Because the work some opcodes do grows with the size of their operands,
an element larger than 520 bytes can only be moved, dropped, measured by `OP_SIZE`, or consumed by a signature opcode,
again for *bounded validation cost*.

Signatures use the BIP342 signature message, which extends that of [BIP341], with these main changes:

- it commits to the Merkle path of the leaf as well as the leaf, for *non-malleability*;
- it commits to the whole public key instead of the key version of BIP342, for *domain separation*;
- unless the signature uses `SIGHASH_ANYONECANPAY`, it commits to the annex of every input that spends a P2MR output, again for *non-malleability*.

The rationale for the design decisions is given in footnotes.

## Specification

Byte array concatenation (`||`) and tagged SHA-256 hashes (hash<sub>*tag*</sub>(*x*)) follow [BIP340].

### Scope

These rules apply only to script path spends of P2MR outputs whose leaf version is `0xc2`.[^leaf-version]

### Key types

A public key is *t* || *key_data*,
where the first byte *t* is its key type and *key_data* is the remaining bytes.[^key-type-byte]
Each component scheme has a bit in *t*,[^key-type-bits] a key size, a signature size, and a cost subtracted from the [BIP342] signature operation budget:

| Scheme | Bit mask | Key size (bytes) | Signature size (bytes) | Cost |
|---|---|---|---|---|
| secp256k1 ([BIP340])[^secp256k1] | `0x01` | 32 | 64 | 50[^secp256k1-cost] |
| secp521r1 ([BIP-Schnorr-secp521r1])[^secp521r1-cost] | `0x02` | 66 | 131 | 131 |
| SHRINCS ([BIP363]) | `0x40` | 48 | variable | size of its signature in bytes (see [Script execution](#script-execution))[^shrincs-cost] |

*t* is a *defined key type* if it is not `0x00` and every bit set in it is one of these three.
Its components are the schemes whose bits are set,
and its *component order* is from the lowest bit to the highest: secp256k1, secp521r1, SHRINCS.[^component-order][^shrincs-bit]
For example, `0x01` is secp256k1 alone, and `0x43` combines all three schemes.
For a defined key type,
*key_data* is the concatenation of its component keys in component order,
its expected size is the sum of its components' key sizes,
and the key type's cost is the sum of its components' costs.[^hybrid-cost]
Every other value of *t*, including any with a bit set other than these three, denotes an unknown key type,[^unknown-key-types]
whose cost is 0.[^unknown-cost]

**Omitting the key type byte can let anyone satisfy a signature check.**
For example, a standalone BIP340 public key in a script leaf takes 33 bytes, including the `0x01` prefix.
Without the prefix, the first byte of the 32-byte key becomes *t*.
If *t* is unknown, any non-empty signature passes the check.

### Script execution

At the script execution step of [BIP-Waystone], apply [BIP342] starting at opcode decoding,
with the changes below,
in which "fail" means that script execution fails and terminates immediately.

1. **Signature opcodes.**
   `OP_CHECKSIG`, `OP_CHECKSIGVERIFY`, and `OP_CHECKSIGADD` pop *pubkey* and *sig*
   (and, for `OP_CHECKSIGADD`, the counter *count*, subject to BIP342's stack-size and 4-byte checks)
   as in BIP342,
   then perform the following steps in order:
   1. If *pubkey* is empty, fail.
   2. Let *t* be the first byte of *pubkey*,
      and let *key_data* be the remaining bytes of *pubkey*.
      If *sig* is not empty:
      - Subtract the cost of *t* from the signature operation budget,
        which starts at the size in bytes of the input's serialized witness:[^budget-start]
        the CompactSize number of its elements,
        followed by each element as its CompactSize length and its bytes,
        for every element including the script, the control block, and any annex.
        An unknown key type costs 0.
        A defined key type costs the sum of its components' costs (see [Key types](#key-types)).
        A SHRINCS component costs the size of its component signature,[^shrincs-cost-bound]
        which is what remains of *sig* after the hash type byte and the other components' signatures.
      - If the budget is now below zero, fail.
   3. If *t* is a defined key type and *sig* is not empty:
      - If the byte length of *key_data* does not equal the expected *key_data* size for *t*, fail.[^key-data-length]
      - Let *hash_type* be the last byte of *sig*,
        and let *sig_body* be the preceding bytes of *sig*.[^explicit-hash-type]
        If *hash_type* is not one of `0x01`, `0x02`, `0x03`, `0x81`, `0x82`, `0x83`,[^sighash-default]
        or if *hash_type* & 3 is `SIGHASH_SINGLE` and the transaction has no output with the same index as the input,
        fail.
      - Let *m* be the [signature message](#signature-message) for *pubkey* and *hash_type*.
      - Let *n* be the number of components of *t*.
        If *sig_body* is shorter than the sum of the fixed-size components' signature sizes,
        or longer than that sum when *t* has no SHRINCS component,
        fail.
        Split *key_data* into component keys *pk<sub>1</sub>* ... *pk<sub>n</sub>* in component order,[^key-split]
        and split *sig_body* into component signatures *sig<sub>1</sub>* ... *sig<sub>n</sub>* in the same order,
        taking each fixed-size component's signature size and assigning the remainder of *sig_body* to the SHRINCS component if present.
      - Let *m<sub>1</sub>* = *m*,
        and for each *i* from 1 to *n* − 1,
        let *m<sub>i+1</sub>* = hash<sub>TapCombine</sub>(*m<sub>i</sub>* || *sig<sub>i</sub>*).[^sequential-combining]
      - For each *i* from 1 to *n*,
        verify *sig<sub>i</sub>* on *m<sub>i</sub>* under *pk<sub>i</sub>* with component *i*'s scheme:
        *Verify*(*pk<sub>i</sub>*, *m<sub>i</sub>*, *sig<sub>i</sub>*) of [BIP340] for secp256k1,
        *Verify*(*pk<sub>i</sub>*, *m<sub>i</sub>*, *sig<sub>i</sub>*) of [BIP-Schnorr-secp521r1] for secp521r1,
        and `shrincs_verify`(*m<sub>i</sub>*, *sig<sub>i</sub>*, *ctx*, *pk<sub>i</sub>*) of [BIP363] with *ctx* the 8 ASCII bytes `bitcoin0` for SHRINCS.[^shrincs-ctx]
        If any verification fails, fail.
   4. If *t* is an unknown key type and *sig* is not empty,
      signature verification is skipped and treated as successful.[^unknown-key-types]
   5. Finish the opcode as in [BIP342]:
      an empty *sig* is a failed check
      (failing `OP_CHECKSIGVERIFY`, pushing an empty vector for `OP_CHECKSIG`, or pushing a CScriptNum with the value of *count* for `OP_CHECKSIGADD`),
      and a non-empty *sig* that reaches this step is a successful check
      (continuing without pushing for `OP_CHECKSIGVERIFY`, pushing `0x01` for `OP_CHECKSIG`, or pushing a CScriptNum with the value of *count* + 1 for `OP_CHECKSIGADD`).

2. **Large elements.**
   An element larger than 520 bytes is a *large element*.
   - An element of the initial stack larger than 6,000 bytes fails the script,
     in place of the 520-byte limit of BIP342.[^size-cap][^size-cap-value][^chunking]
     The 520-byte limit on pushes in the script is unchanged,
     so large elements only come from the witness.
   - An executed opcode other than `OP_SIZE`,[^op-size] `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` and `OP_CHECKSIGADD` fails if it reads or copies a large element.[^large-elements][^large-element-caching][^large-element-use]
     An opcode *reads* an element if replacing the element with a different one, of any length,
     would change what the opcode does other than putting the replacement where the original would have been:
     for example, a value it pushes, whether it pushes an element, the branch it takes, or whether it fails.
     An opcode *copies* an element if, afterwards, that one element is in more than one position on the stack and alternate stack.
     Moving or removing a large element is allowed.[^large-element-moves]
     Among the other opcodes of BIP342, this means:

     | Opcode | Fails if any of these is a large element |
     |---|---|
     | `OP_DROP`, `OP_2DROP`, `OP_NIP`, `OP_SWAP`, `OP_2SWAP`, `OP_ROT`, `OP_2ROT`, `OP_TOALTSTACK`, `OP_FROMALTSTACK`, `OP_DEPTH` | none |
     | `OP_TUCK` | the top element |
     | `OP_OVER` | the second element |
     | `OP_2OVER` | the third and fourth elements |
     | `OP_PICK` | the top element (*n*) and the element it copies |
     | `OP_ROLL` | the top element (*n*) |
     | any other | any operand |

### Signature message

A signature opcode verifies a signature for *pubkey* on the message
*m* = hash<sub>TapSighash</sub>(0x01 || *msg*),[^epoch]
where *msg* is the concatenation of the fields below, in order, with the size of each in bytes in parentheses.
Integers are encoded in little-endian byte order.
Compared with the [BIP342] signature message, which is SigMsg(*hash_type*, 1) of [BIP341] followed by an extension, there are five differences:

- **Epoch:** the epoch byte is `0x01`, not `0x00`.
- **Added:** *sha_annexes*, which commits to the annexes of all inputs that spend P2MR outputs, follows *sha_sequences* when *hash_type* does not include `SIGHASH_ANYONECANPAY`.[^other-annexes]
- **Removed:** *sha_annex* when *hash_type* does not include `SIGHASH_ANYONECANPAY`, because *sha_annexes* then commits to the input's annex.
- **Replaced:** *leaf_path_hash* takes the place of *tapleaf_hash*.[^merkle-path]
- **Replaced:** the whole *pubkey* takes the place of the 1-byte *key_version*.[^pubkey-commitment]

An input has an *annex*, as defined by [BIP-Waystone], if it spends a P2MR output
and its witness has at least two elements, the last of which starts with `0x50`.
The annex is that last element, including this first byte.

- Control:
  - *hash_type* (1): one of the values allowed in [Script execution](#script-execution).
- Transaction data:
  - *nVersion* (4): the version of the transaction.
  - *nLockTime* (4): the lock time of the transaction.
  - If *hash_type* & 0x80 does not equal `SIGHASH_ANYONECANPAY`:
    - *sha_prevouts* (32): the SHA256 of the serialization of all input outpoints.
    - *sha_amounts* (32): the SHA256 of the serialization of all input amounts.
    - *sha_scriptpubkeys* (32): the SHA256 of all spent outputs' scriptPubKeys, serialized as script inside `CTxOut`.
    - *sha_sequences* (32): the SHA256 of the serialization of all input nSequence values.
    - *sha_annexes* (32):[^sha-annexes-position]
      the SHA256 of the concatenation of compact_size(size of *a*) || *a* over every input of the transaction in order,
      where *a* is the input's annex,
      or the empty byte string if it has none, so that such an input contributes the single byte `0x00`.
      Inputs that spend P2MR outputs with any leaf version, including leaf versions other than `0xc2`, contribute their annexes,[^annex-leaf-versions]
      and inputs that spend other output types contribute `0x00`.[^annex-outputs]
  - If *hash_type* & 3 does not equal `SIGHASH_NONE` or `SIGHASH_SINGLE`:
    - *sha_outputs* (32): the SHA256 of the serialization of all outputs in `CTxOut` format.
- Data about this input:
  - *spend_type* (1): 2 + *annex_present*, where *annex_present* is 1 if the input has an annex and 0 otherwise.
  - If *hash_type* & 0x80 equals `SIGHASH_ANYONECANPAY`:
    - *outpoint* (36): the `COutPoint` of this input (32-byte hash and 4-byte index).
    - *amount* (8): the value of the output spent by this input.
    - *scriptPubKey* (35): the scriptPubKey of the output spent by this input, serialized as script inside `CTxOut`.
    - *nSequence* (4): the nSequence of this input.
    - If *annex_present* is 1:
      - *sha_annex* (32): the SHA256 of compact_size(size of the annex) || the annex.
  - If *hash_type* & 0x80 does not equal `SIGHASH_ANYONECANPAY`:
    - *input_index* (4): the index of this input in the transaction, starting at 0.
- Data about this output:
  - If *hash_type* & 3 equals `SIGHASH_SINGLE`:
    - *sha_single_output* (32): the SHA256 of the output with the same index as this input, in `CTxOut` format.
- Extension:
  - *leaf_path_hash* (32):
    hash<sub>TapLeafPath</sub>(*tapleaf_hash* || *merkle_path*),
    where *tapleaf_hash* is the leaf hash *k*<sub>0</sub> of BIP-Waystone and *merkle_path* is the control block after its first byte.
  - *pubkey* (variable):
    the whole public key, including its key type byte, without a length prefix.[^pubkey-length-prefix]
  - *codesep_pos* (4): the opcode position of the last executed `OP_CODESEPARATOR` before the current signature opcode,
    or `0xffffffff` if none was executed, as defined by BIP342.

## Security

A hybrid signature can be forged only if every one of its component schemes can be forged,
provided hash<sub>TapCombine</sub> is collision resistant.[^sequential-combining]

When signing with a hybrid key, a signer must never reuse a SHRINCS state counter,
even to sign the same transaction again.[^shrincs-state]

## Backward Compatibility

This specification is a soft fork activated together with [BIP-Waystone].
It does not affect any currently defined output type or leaf version.

## Reference Implementation

TK

## Test Vectors

TK.
Test vectors must include:

- spends with undefined key types such as `0x00`, `0x04`, and `0x05` (the secp256k1 bit with an undefined bit), which succeed at consensus as unknown key types;
- spends with key type `0x01` whose signature has no hash type byte or was made for the [BIP342] message with `key_version` `0x00`, which fail;
- spends where one input checks two hybrid keys of the same type that share their first component key, and a signature made for one key fails for the other;
- spends with hybrid key types whose component keys or signatures are in another order, which fail;
- spends of a leaf that appears at two depths of the tree, where a signature made with one Merkle path fails with the other;
- transactions where an annex is added to, removed from, or changed on another P2MR input, which invalidates signatures without `SIGHASH_ANYONECANPAY` but not signatures with it;
- a P2MR input whose annex is the single byte `0x50`, whose message differs from that of the same input without an annex;
- inputs spending P2TR, P2A, and other outputs whose last witness element starts with `0x50`, which do not change the message.

## Acknowledgements

This document builds on the [CHECKSIGMUX] draft by conduition, Ethan Heilman, Mikhail Kudinov, and notmike,
which uses a scheme flag on each public key,
and on the discussion of large stack elements in [Handling PQ signatures on the stack][delving-pq-stack] on Delving Bitcoin.

Thanks to Russell O'Connor for discussions on costing and script design.

## Copyright

This document is made available under [CC0 1.0 Universal](https://creativecommons.org/publicdomain/zero/1.0/).

## Rationale

[^curve-choice]: **Why secp521r1 rather than another curve, such as Ed448, decaf448 or a new one?**\
    secp521r1 is standardized, widely implemented, and has had decades of public analysis.
    A new curve could be designed, but would need its own analysis and implementations first,
    and one built like secp256k1, with an efficient endomorphism, would keep structure that secp521r1 does not have.
    Ed448 has a cofactor of 4, which protocols must account for.
    decaf448 removes the cofactor with a different point encoding,
    but is specified only in an informational RFC, [RFC9496], and is less widely implemented.
    secp521r1 has prime order, as secp256k1 does,
    and is the largest curve standardized by NIST,
    which gives it the largest margin against attacks that improve on generic ones.

[^secp521r1-cost]: **Why does a secp521r1 check cost 131?**\
    The cost matches the byte size of a secp521r1 signature.
    Because a block's weight is at most 4,000,000 weight units,
    a block can hold at most about 4,000,000 / 131 ≈ 30,500 secp521r1 checks however the signatures are obtained,
    which is 0.38 times the 80,000 [BIP340] checks a block can hold today.
    If a secp521r1 verification takes *k* times as long as a BIP340 verification,
    signature checking in the worst-case block takes 0.38*k* times as long as today's.
    The two are equal at *k* ≈ 2.6.
    Without batch verification, measured implementations have a larger *k*,
    so the worst case takes longer than today's.
    This document accepts that increase so that each secp521r1 signature pays for its own check.

    No taproot script path spend up to block 979,810,
    with its keys and signatures at secp521r1 sizes,
    would exceed the budget at this cost,
    because none uses a signature in more than one check.

[^leaf-version]: **Why is the leaf version `0xc2`?**\
    [BIP341] recommends leaf versions that cannot be the first byte of a P2WPKH public key or of a valid P2WSH script,
    so that script path spends can be identified from their witness alone.
    In P2MR the leaf version is the whole control byte, so unlike in taproot it can be odd.
    `0xc2` is the lowest value after `0xc0`, the leaf version of [BIP342] Tapscript, that meets this recommendation
    and differs from the control byte of a taproot Tapscript spend, which is `0xc0` or `0xc1`.
    A value such as `0x01` would not meet the recommendation, because `OP_PUSHBYTES_1` can start a P2WSH script.

[^key-type-byte]: **Why does each public key start with a key type byte?**\
    Encoding the key type in the first byte of each public key lets the existing signature opcodes check every scheme,
    so that Tapscript constructions such as multisig with `OP_CHECKSIGADD` keep their structure,
    and lets future soft forks add new schemes and combinations without adding new opcodes.
    Unlike [BIP342], which tells key types apart by their length,
    the key type byte keeps key types distinct even if they are the same length,
    such as a later SHRINCS parameter set with 48-byte keys.

[^key-type-bits]: **Why does each scheme have its own bit in the key type?**\
    Giving each scheme a bit defines every combination of the three schemes,
    and lets the value of *t* show its components.
    A later soft fork that assigns a bit to a new scheme can define only the combinations of the new scheme it needs,
    because the others remain unknown key types.
    A soft fork can also give any unknown key type a meaning outside this convention,
    such as a different combiner or component order.

[^secp256k1]: **Why does the secp256k1 component use [BIP340] unchanged?**\
    With BIP340 keys and the BIP340 signing and verification algorithms unchanged,
    existing implementations of them can be used as is.
    What differs from [BIP342] is outside [BIP340]:
    the key type byte before the key,
    the required hash type byte after the signature,
    and the message signed, which commits to the whole public key, the Merkle path and, without `SIGHASH_ANYONECANPAY`, every P2MR input's annex.

[^secp256k1-cost]: **Why does a secp256k1 component cost 50?**\
    A secp256k1 check verifies a [BIP340] signature, as a [BIP342] signature check does, and costs the same 50.

[^shrincs-cost]: **Why does a SHRINCS component cost the size of its signature?**\
    Charging the size rather than a fixed cost keeps the bytes of a large signature from paying for other signature checks.
    The check also never costs more than the budget its signature bytes add,
    so no spend needs padding for it:
    a valid SHRINCS signature is at least 548 bytes,
    so every valid signature with a SHRINCS component is a large element and can be used by at most one check.[^large-elements]
    SHRINCS verification does at most about 0.5 SHA-256 compressions per signature byte [BIP363],
    far less work per unit of budget than a secp521r1 check.

[^component-order]: **Why is the component order secp256k1, secp521r1, SHRINCS?**\
    A hybrid signature is strongly unforgeable if its last component is.[^sequential-combining]
    This order places SHRINCS last and secp521r1 before it (last when SHRINCS is absent),
    so if SHRINCS and secp521r1 signatures are strongly unforgeable,
    a party who breaks the elliptic curves cannot change a SHRINCS hybrid signature,
    and a party who breaks secp256k1 cannot change a secp521r1 hybrid signature.
    Placing the fixed-size components first also allows *sig_body* to be split by fixed offsets without parsing the variable-length SHRINCS signature.

[^shrincs-bit]: **Why does SHRINCS have bit `0x40`, and what is bit `0x80` for?**\
    With bit `0x40`, SHRINCS stays last in component order when a later soft fork assigns a bit between `0x02` and `0x40` to a new scheme.[^component-order]
    Bit `0x80` is left unassigned for a later extension of the key type encoding,
    for example to add bits in a second byte if many more schemes are added.

[^hybrid-cost]: **Why does a hybrid check cost the sum of its components' costs?**\
    A hybrid check takes as long as its components' checks together,
    so with this cost no combination is more expensive per unit of budget than its most expensive component.

[^unknown-key-types]: **Why are signatures for unknown key types treated as valid?**\
    As in [BIP342],
    treating unknown key types as valid at consensus leaves room to define new key types by soft fork.
    This includes `0x00`, which sets no component bit: making it fail would gain little and close it to later soft forks.

[^unknown-cost]: **Why does an unknown key type cost 0?**\
    Nodes that do not know an unknown key type do no work to check its signatures,
    and a soft fork that defines it can then give it any cost.

[^budget-start]: **Why does the budget start at the size of the witness, without the 50 that [BIP342] adds?**\
    Every defined key type's check costs at most the size of its signature,
    so a check needs budget from elsewhere only if a signature is used by more than one check.

[^shrincs-cost-bound]: **Why does the cost of a SHRINCS component need no lower bound?**\
    A signature whose SHRINCS part is shorter than any valid SHRINCS signature fails in step 3 of the signature opcodes (see [Script execution](#script-execution)),
    even where the cost of that part is zero or negative.

[^key-data-length]: **Why does *key_data* of the wrong length fail?**\
    The key type byte alone determines whether a key type is defined.
    When verified against a non-empty signature,
    a defined key type followed by *key_data* of the wrong length therefore fails,
    just as a 32-byte [BIP342] key that is not a valid x-coordinate fails.

[^key-split]: **Why does splitting *key_data* need no length prefixes?**\
    Every defined scheme has a fixed key size,
    so each component key starts at a fixed offset in *key_data*.
    A scheme with variable-size keys would need its key types to define how *key_data* is split, for example with length prefixes.

[^explicit-hash-type]: **Why does every signature for a defined key type end in an explicit hash type byte?**\
    With an explicit byte,
    the interpreter never has to decode a SHRINCS signature to find where it ends,
    and one rule for every key type is simpler for wallets.
    This costs one byte per signature.

[^sighash-default]: **Why is the hash type `0x00` (`SIGHASH_DEFAULT`) not allowed?**\
    [BIP341] and [BIP342] do not allow it as an explicit hash type byte either.
    Without it, and with the hash type byte always present,[^explicit-hash-type] a signature over the whole transaction has one encoding, `0x01` (`SIGHASH_ALL`),
    and a wallet cannot be identified by choosing `0x00` over `0x01`.

[^hybrid-keys]: **Why are hybrids key types rather than separate keys checked by the script?**\
    A script can already require signatures under two schemes by checking two keys.
    A hybrid key differs in two ways.
    It is one key, so script templates that count keys, such as thresholds with `OP_CHECKSIGADD`, work unchanged;
    with separate keys, each signer's checks must be combined before they are counted.
    Its component signatures are also combined sequentially,[^sequential-combining]
    so a hybrid signature is strongly unforgeable if its last component is.
    With separate checks, anyone who breaks one of the schemes can replace the signature made with it,
    which changes the wtxid.

[^sequential-combining]: **Why does each component of a hybrid signature commit to the components before it?**\
    Each component after the first signs a message that commits to the preceding message and signature via hash<sub>TapCombine</sub>.
    If hash<sub>TapCombine</sub> is collision resistant,
    a hybrid signature cannot be forged unless every component scheme can be forged:
    a forger must produce a valid signature for the unbroken component on a message it has not signed.
    A hybrid signature is also strongly unforgeable if its last component is strongly unforgeable,
    because changing any earlier component signature changes the last component's message.
    This is the strong nesting combiner of [BHMS17],
    which [Bird-of-Prey] calls the sequential combiner in its study of signature combiners that preserve strong unforgeability.

[^hybrid-single-signer]: **Why are hybrid keys only for a single signer?**\
    Because each component signs after the components before it,
    different parties cannot make the parts of a hybrid signature independently.
    Scripts with several signers should give each signer its own key.

[^shrincs-ctx]: **Why does the SHRINCS component use the context `bitcoin0`?**\
    [BIP363] recommends a fixed context for each use of a key,
    so that a signature made for one use is invalid for any other.
    A SHRINCS signature made with the same key under another context,
    including the empty one, is then not valid in a Wayscript check, even over the same message.
    The value itself is arbitrary.

[^shrincs-state]: **Why must a signer never reuse a SHRINCS state counter, even to sign the same transaction again?**\
    [BIP363] requires this of every signer, and hybrid keys give a further reason.
    For a SHRINCS key alone, repeating a signing call returns the identical signature.
    In a hybrid signature, an earlier component's signature may differ the second time,
    for example because its nonce is randomized,
    and the SHRINCS component would then sign a different message with the same one-time key.

[^size-cap]: **Why is there a cap on the size of elements?**\
    Because each large element is read only by a signature opcode or the final check,
    the large-element rule bounds the work done on large elements without a cap.[^large-elements]
    The cap limits the damage if the large-element rule, or an implementation of it, has a mistake.
    A cap could not be added later without risking funds in scripts that need larger elements.
    Verifiers for each scheme should reject a signature of a length the scheme cannot produce before doing any other work.

    The cap does not replace forbidding reads and copies of large elements,
    nor shifting elements without copying their contents,
    which is already needed for 520-byte elements:
    an implementation that copied the contents of the elements `OP_ROLL` shifts would copy up to the whole stack on every execution.

[^size-cap-value]: **Why is the cap 6,000 bytes?**\
    The largest signature of a defined key type,
    5,973 bytes for key type `0x43` with a stateless SHRINCS signature,
    fits under this cap.
    A new key type cannot raise it,
    because raising a cap loosens consensus rules,
    so a scheme with larger signatures needs an opcode defined from an `OP_SUCCESSx`,
    which [BIP342] allows to raise the limit,
    or a new leaf version.

[^chunking]: **Why are large signatures not split across multiple stack elements?**\
    Splitting a large signature across multiple stack elements of at most 520 bytes would force every wallet and verifier to reassemble signatures.
    Because SHRINCS signatures vary in length,
    chunking would also let witness data choose how many stack elements a signature opcode pops.
    See [CHECKSIGMUX] for a longer discussion.

[^op-size]: **Why can `OP_SIZE` be used on large elements?**\
    `OP_SIZE` remains available so that a script can distinguish stateful from stateless SHRINCS signatures by length [BIP363],
    and so that Miniscript's `j:` wrapper, which uses `OP_SIZE` to skip a check whose signature is empty, works with SHRINCS signatures.

[^large-elements]: **Why can other opcodes not read or copy large elements?**\
    The work some opcodes do grows with the size of their operands.
    This document raises the size limit for elements of the initial stack from 520 to 6,000 bytes, more than elevenfold, to fit SHRINCS signatures.
    To keep the work done on large elements bounded by the witness bytes that pay for them,
    a large element can only be moved, dropped, measured by `OP_SIZE`, or consumed by a signature opcode.
    Two invariants follow for every executed opcode:

    1. Each large element is read only
       by the signature opcode that consumes it,
       or by [BIP342]'s final check if it is the script's result.
    2. Large elements come only from the witness:
       no opcode creates one, including by copying.

    Invariant 1 bounds the work done on large elements:
    the signature opcodes charge their checks against the budget that the witness pays for,
    and the final check reads one element.
    Invariant 2 bounds the number of large elements, and the memory they use, by the witness bytes.
    For the opcodes of BIP342, invariant 2 follows from the 520-byte push limit and the large-element rule,
    because apart from copies none of them produces an element larger than 520 bytes.
    A later opcode that produced larger elements would break invariant 2 but not invariant 1:
    the elements it produced could still only be moved, dropped, measured, or consumed by a signature opcode,
    whose checks are charged against the budget,
    but the memory they use would no longer be bounded by the witness bytes.

    Both invariants follow from the validity rules alone,
    independent of how an implementation stores elements.
    Allowing large elements to be read or copied would instead require arguing the worst-case cost of each opcode separately:
    for example, repeated `OP_IFDUP` on a large false element
    reads the entire element on every execution without growing the stack.

[^large-element-caching]: **Why not rely on implementations to avoid repeated reads of large elements?**\
    Implementations can avoid most repeated reads,
    for example by sharing copies and computing each hash or truth value once per element,
    but the bound on the work would then hold only in implementations that do so,
    and only while no opcode can cheaply make a new large element from an existing one,
    for example by appending a byte to it or, if arithmetic supported large numbers, by adding 1 to it:
    each result is a new element that must be processed in full.
    Every later extension of script would then have to avoid producing large elements,
    or revisit the worst-case cost of every opcode that reads them, including those defined today.
    Other ways to handle large signatures in script were discussed in [Handling PQ signatures on the stack][delving-pq-stack].

[^large-element-use]: **Why do scripts not need to read or copy large elements?**\
    The limit is raised only to fit signatures with a SHRINCS component,
    and a signature needs no opcode other than `OP_SIZE` and the signature opcode that consumes it:
    no known spending policy needs to copy a signature, for example to check it against more than one key.
    Among the defined key types,
    the large-element rule affects only signatures with a SHRINCS component:
    every defined key (at most 147 bytes) and every other signature (at most 196 bytes) is 520 bytes or less.

    Few scripts read or copy signatures with opcodes other than `OP_SIZE` and the signature opcodes.
    Of the 122.8 million spends through block 979,810 that check a signature,
    11 would fail the large-element rule if their signatures were large elements.
    All 11 spend one script, which copies a signature with `OP_PICK`
    and can be written without copying it.
    Some inputs of one further transaction,
    at block 959,737,
    which tests nearly every opcode in its 110 inputs,
    would also fail.

[^large-element-moves]: **Why can large elements be moved?**\
    The large-element rule serves two invariants.[^large-elements]
    An opcode other than a signature opcode that reads a large element would break invariant 1,
    and a copy of a large element is a new large element, which would break invariant 2.
    Moving an element breaks neither,
    so forbidding moves would not strengthen either invariant,
    and it would break Miniscript's `s:` wrapper, which moves a signature above the preceding result.

    Moving an element without copying its contents costs the same for any size.

[^epoch]: **Why does the message start with the epoch `0x01`?**\
    The inserted field *sha_annexes* changes the layout of SigMsg,
    so the message starts with the epoch `0x01`,
    which [BIP341] reserves for "future signature algorithms that make invasive changes to how hashing is performed".
    It therefore cannot collide with a BIP341 or [BIP342] message.

[^other-annexes]: **Why does the message commit to the annexes of other inputs?**\
    The rest of another P2MR input's witness is limited by its spent output, which the message commits to, and by its script,
    but no script can read an annex.
    Without this commitment, the spender of another P2MR input could re-sign it with a different annex,
    and anyone could add, remove, or change the annex of a P2MR input that checks no signature,
    changing the wtxid and the weight of the transaction, and with it the feerate.
    With `SIGHASH_ANYONECANPAY`, the message commits only to the input's own annex, as in [BIP341],
    because the signer does not know the other inputs.

[^sha-annexes-position]: **Why does *sha_annexes* follow *sha_sequences*?**\
    There, it comes after the other hashes over all inputs and is under the same condition,
    so an implementation that caches the transaction part of the message across inputs caches it too.

[^annex-leaf-versions]: **Why do P2MR inputs of every leaf version contribute their annex?**\
    P2MR inputs are identified by their spent scriptPubKeys, which SigMsg already commits to.
    [BIP-Waystone] separates the annex before it reads the leaf version,
    so the rule needs only an input's spent scriptPubKey and the shape of its witness,
    and it covers P2MR inputs of every leaf version, including leaf versions defined later.

[^annex-outputs]: **Why do inputs that spend other output types contribute no annex?**\
    Consensus does not constrain the witness of a P2A output or of a witness program without defined rules,
    so committing to an element that looks like an annex would not fix its weight,
    and a later soft fork could give that element another meaning.
    P2TR inputs are not included either:
    a rule that lists output types cannot cover output types defined later,
    so adding P2TR would add a second scriptPubKey template without making the rule complete.

[^merkle-path]: **Why does the message commit to the Merkle path?**\
    With the Merkle path, a signature commits to every part of its own input's witness except the initial stack:
    the script and leaf version through *tapleaf_hash*,
    the Merkle path through *leaf_path_hash*,
    and the annex through *sha_annexes*, or through *sha_annex* with `SIGHASH_ANYONECANPAY`.
    A [BIP342] signature commits to the leaf but not to its position in the tree,
    so if a tree contains the same leaf more than once,
    anyone who knows paths to it at different depths can substitute the deeper proof for the shallower one,
    which changes the wtxid and adds 32 bytes per additional level plus any increase in the control block's CompactSize length prefix.
    *leaf_path_hash* takes the place of *tapleaf_hash* in the extension
    and is computed once per input.

[^pubkey-length-prefix]: **Why is there no length prefix before *pubkey*?**\
    No length prefix is needed because *t* determines the length of *pubkey*,
    and *m* is computed only for defined key types.

[^pubkey-commitment]: **Why does the message commit to the whole public key?**\
    [BIP342] commits to `key_version` in its extension "for future extensions that define unknown public key types, making sure signatures can't be moved from one key type to another".
    This document puts the whole public key in its place, key type byte included,
    to prevent a third party from reusing a signature or a component of a hybrid signature under a different key.
    Suppose instead that `key_version` were replaced by the key type byte alone.
    If an input checks two hybrid keys of the same type that share their first component key,
    under the same hash type and `codesep_pos`,
    both checks sign the same message *m*.
    The first component signature made for one key is then also valid for the other,
    and a signature for the other key can be forged by forging only its remaining components.

[BIP32]: https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki
[BIP47]: https://github.com/bitcoin/bips/blob/master/bip-0047.mediawiki
[BIP352]: https://github.com/bitcoin/bips/blob/master/bip-0352.mediawiki
[RFC9496]: https://www.rfc-editor.org/rfc/rfc9496
[BIP340]: https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki
[BIP341]: https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki
[BIP342]: https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki
[BIP363]: https://github.com/bitcoin/bips/blob/19e39029f73ff8a1b096ec67798d8d9675955406/bip-0363.md
[BIP-Waystone]: https://github.com/BitcoinWaystone/bips/blob/2026-12-bip-waystone/bip-waystone.md
[BIP-Schnorr-secp521r1]: https://github.com/BitcoinWaystone/bips/blob/bips-secp521r1/bip-schnorr-secp521r1.md
[BHMS17]: https://eprint.iacr.org/2017/460
[Bird-of-Prey]: https://eprint.iacr.org/2025/1844
[CHECKSIGMUX]: https://github.com/pqc-workgroup/CHECKSIGMUX/blob/ae38afd094107eb123dd9c947f541d47a7c3be413029e9520d0975c62ff2df18/leaf-version-0xc2.mediawiki
[delving-pq-stack]: https://delvingbitcoin.org/t/handling-pq-signatures-on-the-stack/3128
