```
  BIP: ?
  Layer: Consensus (soft fork)
  Title: Hybrid Schnorr + ML-DSA Leaves for P2MR
  Author: TBD
  Status: Draft (not submitted)
  Type: Specification
  Requires: 340, 341, 342, 360
  License: BSD-2-Clause
```

## Abstract

This document specifies a new script leaf version, `0xc4` ("hybrid tapscript"), valid only inside
Pay-to-Merkle-Root (P2MR, BIP 360) outputs. Hybrid tapscript is BIP 342 tapscript with two changes:
stack elements may be up to 4,700 bytes, under a fence that stops large elements from being copied
or read by ordinary opcodes; and two `OP_SUCCESSx` codepoints become `OP_CHECKSIG_MLDSA` (`0xbf`)
and `OP_CHECKSIGADD_MLDSA` (`0xc0`), which verify FIPS 204 ML-DSA-44 and ML-DSA-87 signatures.
It also defines standard templates that need a Schnorr signature and an ML-DSA signature to spend.

## Motivation

A large quantum computer would break Bitcoin's elliptic-curve signatures. BIP 360 adds P2MR, a
witness version 2 output that works like Taproot but has no key path. It leaves the choice of a
post-quantum signature scheme to a follow-on proposal. This document is that follow-on, aimed at
custodians and exchanges.

ML-DSA was chosen for these reasons:

- It is standardised by NIST in FIPS 204.
- Hardware security modules support it through PKCS#11 v3.2 without custom firmware. "Pure"
  ML-DSA over a 32-byte message is the mode HSMs expose.
- ML-DSA-87 is the parameter set required by NSA CNSA 2.0, which many regulated custodians must
  follow. ML-DSA-44 is the smaller default.

The standard templates are **hybrid**: they need a valid Schnorr signature AND a valid ML-DSA
signature. ML-DSA protects against a quantum attacker. Schnorr protects against a classical break
of ML-DSA, for example new lattice cryptanalysis or an implementation bug in a young library. An
attacker must break both schemes.

Raising the 520-byte element limit inside the existing tapscript leaf (`0xc0`) would be a hard
fork. ML-DSA public keys (1,312 / 2,592 bytes) and signatures (2,420 / 4,627 bytes) exceed that
limit. A new leaf version is the soft-fork path, because unknown leaf versions are anyone-can-spend
today. The new leaf is confined to P2MR, so nobody gains "quantum-safe" opcodes under P2TR, whose
key path stays quantum-vulnerable.

## Specification

The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

### Constants

| Name | Value |
|---|---|
| `LEAF_VERSION_HYBRID` | `0xc4` |
| `OP_CHECKSIG_MLDSA` | `0xbf` (was `OP_SUCCESS191`) |
| `OP_CHECKSIGADD_MLDSA` | `0xc0` (was `OP_SUCCESS192`) |
| `MLDSA_KEY_VERSION` (BIP 342 `key_version`) | `0x02` |
| `MAX_HYBRID_ELEMENT_SIZE` | 4,700 bytes |
| Large element | any element larger than 520 bytes (`MAX_SCRIPT_ELEMENT_SIZE`) |
| ML-DSA-44 public key / signature | 1,312 / 2,420 bytes |
| ML-DSA-87 public key / signature | 2,592 / 4,627 bytes |
| Validation weight per ML-DSA-44 check | 1,000 |
| Validation weight per ML-DSA-87 check | 2,000 |
| Validation weight per check with an unknown or empty ML-DSA public key | 50 |
| ML-DSA context string | `BTC/P2MR/MLDSA/v1` (17 ASCII bytes) |

### Script validation

These rules apply when all of the following hold: the deployment is active, a P2MR output (BIP
360) is spent, the control block has depth `m >= 1`, and the control byte's leaf version
(`control[0] & 0xfe`) is `0xc4`. In that case the leaf is executed as BIP 342 tapscript with the
changes below.

Leaf version `0xc4` is **not** executed in these cases:

- In a P2TR output, or before activation, it stays an unknown leaf version and the spend succeeds
  unconditionally, as in BIP 341.
- At depth 0, BIP 360 (v0.12.0 and later) makes the spend succeed without executing the leaf, for
  every leaf version.

The tapleaf hash and the control block are as in BIP 360. The tapleaf hash is
`TaggedHash("TapLeaf", 0xc4 || compact_size(len(script)) || script)`. The control byte is
`0xc4 | 1 = 0xc5`.

The steps run in this order:

1. **OP_SUCCESSx scan.** As in BIP 342, the whole script is parsed first.
   - If it does not parse, the spend fails.
   - If it contains an `OP_SUCCESSx` opcode, the spend succeeds unconditionally. `0xbf` and `0xc0`
     are not `OP_SUCCESSx` in leaf `0xc4`; every other `OP_SUCCESSx` keeps its BIP 342 meaning.
   - This scan runs before the element-size checks, as in BIP 342.
2. **Initial stack.** The initial stack is the witness without the script, control block and annex.
   - It may hold at most 1,000 elements (`MAX_STACK_SIZE`).
   - Each element may be at most `MAX_HYBRID_ELEMENT_SIZE` (4,700) bytes. In BIP 342 the limit is 520.
3. **Push limit.** Any push opcode may push up to 4,700 bytes. In BIP 342 the limit is 520.
4. **Large-element fence.** Before each executed non-push opcode (`opcode > OP_16`, in an executing
   branch), the opcode MUST NOT read or copy a large element. Otherwise the script fails. The rules:
   - Allowed on any stack:
     - `OP_CHECKSIG_MLDSA` and `OP_CHECKSIGADD_MLDSA`;
     - moves that do not copy: `OP_DROP`, `OP_2DROP`, `OP_NIP`, `OP_SWAP`, `OP_2SWAP`, `OP_ROT`,
       `OP_2ROT`, `OP_ROLL`, `OP_TOALTSTACK`, `OP_FROMALTSTACK`;
     - `OP_SIZE`.
   - Opcodes that read nothing from the stack, or always fail in tapscript, are not fenced:
     - `OP_NOP` and `OP_NOP1`, `OP_NOP4` to `OP_NOP10`;
     - `OP_ELSE`, `OP_ENDIF`, `OP_RETURN`, `OP_DEPTH`, `OP_CODESEPARATOR`;
     - `OP_VERIF`, `OP_VERNOTIF`;
     - `OP_CHECKMULTISIG`, `OP_CHECKMULTISIGVERIFY`.
   - These fail if the top element is large:
     - `OP_IF`, `OP_NOTIF`, `OP_VERIFY`, `OP_DUP`, `OP_IFDUP`, `OP_TUCK`;
     - `OP_CHECKLOCKTIMEVERIFY`, `OP_CHECKSEQUENCEVERIFY`;
     - the unary arithmetic opcodes;
     - `OP_RIPEMD160`, `OP_SHA1`, `OP_SHA256`, `OP_HASH160`, `OP_HASH256`.
   - These fail if either of the top two elements is large:
     - `OP_2DUP`, `OP_EQUAL`, `OP_EQUALVERIFY`;
     - the binary arithmetic and comparison opcodes;
     - `OP_CHECKSIG`, `OP_CHECKSIGVERIFY`.
   - These fail if any of the top three elements is large: `OP_3DUP`, `OP_WITHIN`, `OP_CHECKSIGADD`.
   - Copying opcodes:
     - `OP_OVER` fails if the second element is large.
     - `OP_2OVER` fails if the third or fourth element is large.
     - `OP_PICK` fails if its index element is large or the element it would copy is large. The
       index is decoded without the minimal-encoding requirement.
   - Any other opcode fails if **any** element on the main stack is large.
   - If the stack is too short for the opcode, the fence does not fire. The opcode then fails with
     its own error.
5. **`OP_CHECKSIG_MLDSA`** pops `pubkey` (top), then `sig`. The rules are applied in this order:
   1. If `sig` is not empty, deduct the validation weight (see "Validation weight budget"). If the
      budget drops below zero, fail.
   2. If `pubkey` is empty, fail. This happens even when `sig` is empty.
   3. If `pubkey` is 1,312 bytes (ML-DSA-44) or 2,592 bytes (ML-DSA-87) and `sig` is not empty, check
      the signature:
      - `sig` MUST be exactly the parameter set's signature size `S` (hash type `SIGHASH_DEFAULT`),
        or `S + 1` bytes, where the last byte is the hash type. The hash type byte MUST NOT be
        `0x00`, and it MUST be a valid BIP 341 hash type.
      - The signature MUST be valid under FIPS 204 **pure** `ML-DSA.Verify(pk, M, ctx)`, with `M`
        the 32-byte signature hash below and `ctx = "BTC/P2MR/MLDSA/v1"`.
      - If any of these checks fails, the script fails. There is no silent false result.
   4. For any other `pubkey` length, the public key type is unknown. The check counts as successful
      when `sig` is not empty. This is the BIP 342 upgrade hook, kept for future ML-DSA parameter
      sets.
   5. Push 1 if `sig` was not empty, otherwise push an empty vector (false).
6. **`OP_CHECKSIGADD_MLDSA`** pops `pubkey` (top), `n` and `sig`. `n` is decoded exactly as in BIP 342
   `OP_CHECKSIGADD`. It applies the same steps as `OP_CHECKSIG_MLDSA` and pushes `n + 1` if `sig`
   was not empty, otherwise `n`.
7. Everything else is as in BIP 342:
   - `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` and `OP_CHECKSIGADD` (Schnorr) are unchanged;
   - `MINIMALIF`, the stack size limit and the success condition are unchanged;
   - `OP_CHECKMULTISIG` and `OP_CHECKMULTISIGVERIFY` are disabled.

In other leaf versions, `0xbf` and `0xc0` stay `OP_SUCCESSx`.

### Signature hash

Both signature types use the BIP 342 signature message, which P2MR adopts unchanged (BIP 360,
"Common Signature Message Construction"). That is BIP 341 `SigMsg(hash_type, ext_flag = 1)`
followed by the BIP 342 extension `tapleaf_hash || key_version || codesep_pos`, hashed with
`TaggedHash("TapSighash", 0x00 || ...)`.

- Schnorr signatures (32-byte public keys) use `key_version = 0x00`, as in BIP 342.
- ML-DSA signatures use `key_version = 0x02`.

Because the key versions differ, a Schnorr signature and an ML-DSA signature always sign different
messages, even for the same transaction, leaf and hash type. Hash-type validity rules are those of
BIP 341.

### Validation weight budget

The budget is the BIP 342 budget: `50 + serialized witness size` for the input. Each executed check
with a non-empty signature deducts its cost **before** any other rule:

- 1,000 for an ML-DSA-44 public key;
- 2,000 for an ML-DSA-87 public key;
- 50 (`VALIDATION_WEIGHT_PER_SIGOP_PASSED`) for an empty or unknown-length ML-DSA public key, as for
  unknown key types in BIP 342.

Schnorr checks cost 50, as before. If the budget drops below zero, the script fails.

An ML-DSA check can only pass with its own signature on the stack, at least 2,420 bytes, and the
fence stops a signature from being duplicated. So a lone check always pays for itself and the budget
never binds for ML-DSA with known keys. It still bounds scripts that mix many Schnorr checks with
large ML-DSA data.

### Standard templates

The opcodes are general. The hybrid "both schemes" property comes from these templates, which
wallets, descriptors and PSBT tooling MUST produce. The templates are not consensus rules (see
Rationale).

- **T1, single hybrid:**
  `<ec_xonly> OP_CHECKSIGVERIFY <mldsa_pk> OP_CHECKSIG_MLDSA`
  The witness is `<mldsa_sig> <schnorr_sig> <script> <control>`.
- **T2, k-of-n hybrid:**
  `<ec_1> OP_CHECKSIG <ec_2> OP_CHECKSIGADD ... <ec_n> OP_CHECKSIGADD <k> OP_NUMEQUALVERIFY <pq_1> OP_CHECKSIG_MLDSA <pq_2> OP_CHECKSIGADD_MLDSA ... <pq_n> OP_CHECKSIGADD_MLDSA <k> OP_NUMEQUAL`
  A spend needs k Schnorr and k ML-DSA signatures. The two quorums are counted separately, so the
  Schnorr signer set and the ML-DSA signer set need not be the same people. The Schnorr side MAY
  instead be one MuSig2 or FROST aggregate key (`<agg> OP_CHECKSIGVERIFY`).
- **T3, hybrid with recovery:** a two-leaf tree.
  - Leaf A is T1 or T2 over the primary keys.
  - Leaf B is `<delay> OP_CHECKSEQUENCEVERIFY OP_DROP` followed by T1 or T2 over the recovery keys.
  - Both leaves use leaf version `0xc4`.

**Never a single-leaf tree.** BIP 360 v0.12.0 ("Make depth-zero script trees anyone-can-spend")
makes a depth-0 P2MR spend succeed **without executing the leaf**. Anyone who learns the script can
then spend the coins. Therefore:

- T1 and T2 MUST be placed at depth 1, next to the fixed, provably unspendable sibling leaf: leaf
  version `0xc0`, script `OP_RETURN` (`6a`). Its leaf hash is
  `TaggedHash("TapLeaf", c0 01 6a)` = `46c7eccffefd2d573ec014130e508f0c9963ccebd7830409f7b1b1301725e9fa`
  (byte order as hashed).
- The sibling MUST NOT use an unknown leaf version, because those succeed.
- This costs 32 extra witness bytes (8 vB) per spend.
- T3 already has two leaves.
- Wallets MUST NOT create single-leaf hybrid trees.
- Depth-0 P2MR spends are non-standard.

Witness sizes, measured on the test vectors:

| Spend | Witness bytes | vsize of a 1-in/1-out tx |
|---|---:|---:|
| T1, ML-DSA-44 | 3,876 | 1,052 |
| T1, ML-DSA-87 | 7,363 | 1,924 |
| T2 2-of-3, ML-DSA-44 | 9,070 | 2,350 |

### Policy (relay) recommendations

These rules are not consensus. They are what the reference implementation relays. For P2MR inputs
that spend a `0xc4` leaf at depth >= 1:

- **Witness items.** A witness item over 80 bytes is standard only if its length is an ML-DSA
  signature length: 2,420, 2,421, 4,627 or 4,628. This replaces the 80-byte tapscript rule
  (`MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE`).
- **Script pushes.** A script push over 80 bytes is standard only if it is 1,312 or 2,592 bytes (an
  ML-DSA public key).
- **Opcodes.** `OP_SUCCESSx` other than `0xbf`/`0xc0` is non-standard, as is a script that does not
  parse.
- **Unknown public key types.** These are non-standard (`DISCOURAGE_UPGRADABLE_PUBKEYTYPE`).
- **Hash types.** Every non-empty Schnorr and ML-DSA signature in a `0xc4` leaf MUST use
  `SIGHASH_DEFAULT` (no hash type byte) or `SIGHASH_ALL` (`0x01`). This is the
  `SCRIPT_VERIFY_HYBRID_STANDARD_SIGHASH` flag.
- **Annex.** No annex.
- **Depth 0.** Depth-0 P2MR spends are non-standard (`DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM`).
- **Before activation.** The mempool enforces P2MR and hybrid rules only while the deployments are
  active for the next block.

**Data-stuffing note.** Policy limits the *size* of witness items in `0xc4` leaves, but not their
*number*. A script can take any number of signature-sized items (2,420 to 4,628 bytes) and
`OP_DROP` them. This carries arbitrary data at the witness discount, up to the 1,000-element stack
limit and the standard transaction weight. This is comparable to what Taproot script-path spends
allow today, and is not a new class of capability.

## Rationale

**Why a new leaf version.** It is the only soft-fork way past the 520-byte limit. Leaf `0xc0` and
all existing outputs keep their meaning.

**Why 4,700 bytes.** This fits the largest object, an ML-DSA-87 signature plus a hash type byte
(4,628 bytes), with a little headroom. A larger limit would only make worse what an attacker can
put through the fence.

**Why the fence.** BIP 342's cost model assumes elements of at most 520 bytes. Without the fence, a
4,700-byte element could be hashed or duplicated many times for the cost of one witness item. With
the fence, each large element can be consumed by an ML-DSA opcode, moved, measured or dropped, but
never copied or hashed.

The fence closes BIP 342's unknown-pubkey-type upgrade path for `OP_CHECKSIG` with large data. In
leaf `0xc4`, `OP_CHECKSIG`, `OP_CHECKSIGVERIFY` and `OP_CHECKSIGADD` are fenced, so a public key or
signature over 520 bytes fails the script before the upgrade hook is reached. Future large-key
schemes therefore need new opcodes or a new leaf version, not new key types under `OP_CHECKSIG`.
The upgrade hook inside `OP_CHECKSIG_MLDSA` (unknown public key lengths) stays available, for
example for ML-DSA-65.

**Why the hybrid property is a template rule, not consensus.** Consensus sees a general script
system. A consensus rule of "every 0xc4 spend must pass at least one Schnorr and one ML-DSA check"
would have these problems:

- It would not bind the *right* keys, because the script author chooses the keys.
- It would forbid legitimate leaves, such as hashlocks or timelock-only paths.
- It would leave dead weight once one scheme is fully broken or retired.
- It would make later additions, such as new PQ schemes or dropping EC, harder.

Templates give every user who adopts them the same guarantee. Users who write other scripts take on
their own risk, as with any script.

**Why both signatures must use DEFAULT/ALL.** A hybrid spend is only as strong as the weaker
signature's coverage. Suppose the ML-DSA signature used `SIGHASH_NONE`. A quantum attacker who can
forge Schnorr signatures could keep that ML-DSA signature, change the outputs, and forge a new
Schnorr signature. The "hybrid" spend would then fall to a quantum attacker alone. The opposite case
fails the same way against an attacker who has broken ML-DSA. Consensus stays general, like BIP 342.
Policy and wallets restrict both signatures to `SIGHASH_DEFAULT` or `SIGHASH_ALL`.

**Why pure ML-DSA over the 32-byte sighash, with a context string.** Pure mode over a short message
is what PKCS#11 v3.2 HSMs implement, so no custom firmware is needed. The context string separates
Bitcoin signatures from any other use of the same key. Hedged and deterministic signing both give
valid signatures.

**Why `key_version = 0x02`.** It binds each signature to its scheme. `0x01` is used by BIP 118
(ANYPREVOUT).

**Why the budget costs.** The worst-case validation benchmarks below compare full, roughly 4 MWU
blocks. They used Apple silicon, portable C ML-DSA (mldsa-native, no SIMD), a single thread and no
signature cache:

| Worst-case block | Checks | ms/block |
|---|---:|---:|
| ML-DSA-44 (`<pk> OP_CHECKSIGADD_MLDSA` per check) | 1,068 | 33.1 |
| ML-DSA-87 | 552 | 44.3 |
| Schnorr (BIP 342 budget-limited, `OP_2DUP OP_CHECKSIGVERIFY`) | 79,912 | 1,620.7 |

ML-DSA blocks validate 37 to 49 times faster than the existing worst case. The reason is that each
ML-DSA check carries about 3.7 kWU (44) or 7.2 kWU (87) of its own data. The costs of 1,000 and
2,000 were kept. Single verifications took 30.0 µs for ML-DSA-44, 79.4 µs for ML-DSA-87 and 20.1 µs
for Schnorr.

**Codepoint selection.** The numbers were checked against the bitcoin/bips repository (BIP 360
text v0.12.1) and the live opcode proposals. Draft values that collided were moved:

| Item | Draft value | Collision | Final value |
|---|---|---|---|
| Leaf version | `0xc2` | BIP 441 (Tapleaf `0xc2`) | `0xc4` |
| ML-DSA `key_version` | `0x01` | BIP 118 (`key_version = 0x01`) | `0x02` |
| `OP_CHECKSIG_MLDSA` | `0xbb` | BIP 443 OP_CHECKCONTRACTVERIFY; BIP 345 OP_VAULT | `0xbf` |
| `OP_CHECKSIGADD_MLDSA` | `0xbc` | BIP 345 OP_VAULT_RECOVER | `0xc0` |

The final values had no collisions. These proposals were also checked:

- OP_CAT `0x7e` (BIP 347)
- OP_CHECKTEMPLATEVERIFY `0xb3` (BIP 119)
- OP_CHECKSIGFROMSTACK `0xcc` (BIP 348)
- OP_INTERNALKEY `0xcb` (BIP 349)
- OP_PAIRCOMMIT `0xcd` (BIP 442)
- OP_TEMPLATEHASH `0xce` (BIP 446)
- OP_TXHASH `0xbd` (BIP 346)
- OP_TWEAKADD `0xbe` (BIP 449)

BIP 460 also claims witness version 2, which conflicts with BIP 360 upstream. That conflict is for
BIP 360 to resolve; this proposal follows BIP 360.

## Backwards compatibility

This is a soft fork. Before activation, and for nodes that do not know this proposal:

- leaf version `0xc4` in P2MR is an unknown leaf version;
- every spend of it succeeds.

The test vectors check every case with and without the hybrid rules. The proposal does not change:

- any existing output type;
- leaf version `0xc0`;
- leaf `0xc4` under P2TR, where it remains an unknown leaf version.

Wallets MUST NOT use leaf `0xc4` in P2TR outputs. Wallets MUST NOT fund P2MR hybrid outputs before
both deployments are active.

## Deployment

This draft does not define a mainnet activation mechanism. The reference implementation uses
**buried deployments** for both P2MR and `MLDSA_HYBRID`, with the hybrid height at least the P2MR
height.

| Network | Activation heights |
|---|---|
| regtest | 1 by default; set with `-testactivationheight=p2mr@N -testactivationheight=mldsa_hybrid@M` |
| custom signets (with `-signetchallenge`) | 1 |
| mainnet, testnet3, testnet4, default signet | never (`INT_MAX`) |

A real activation mechanism is left to a later proposal aimed at mainnet. It is out of scope here.

## Reference implementation

The reference implementation is a fork of Bitcoin Core v32.1 (branch `p2mr-hybrid-mldsa`). The main
files are:

- `src/script/interpreter.{h,cpp}`: leaf `0xc4`, the fence, the ML-DSA opcodes, the budget, and the
  sighash `key_version`.
- `src/crypto/mldsa.{h,cpp}`: an ML-DSA wrapper over vendored mldsa-native v2.1.0 (portable C; its AArch64/AVX2 assembly backends are opt-in via `WITH_MLDSA_NATIVE_BACKEND`, default OFF).
- `src/policy/policy.{h,cpp}`: the relay rules.
- `src/kernel/chainparams.cpp`: the deployment heights.
- `test/functional/test_framework/{mldsa,hybrid,hybrid_spend}.py`: the Python reference, covering
  FIPS 204 ML-DSA, the templates and the sighash.

## Test vectors

The test vectors are in `src/test/data/hybrid_mldsa_vectors.json`.

- **Generator:** `contrib/hybrid-vectors/generate.py`. It uses fixed seeds and deterministic Schnorr
  and ML-DSA signing, so the output is byte-identical on every run.
- **Checker:** the unit test `script_hybrid_tests/hybrid_vectors` replays every vector through the
  C++ interpreter.

The file contains:

- **Constants**, including the unspendable sibling leaf hash.
- **18 signature hashes** for leaf `0xc4`, each with `key_version` `0x00` and `0x02`. They cover
  hash types `0x00`, `0x01`, `0x02`, `0x03`, `0x81`, `0x82`, `0x83` for a T1-44 spend and `0x00`,
  `0x01` for a T1-87 spend.
- **4 templates**, each a depth-1 tree with leaf hashes, control blocks, Merkle root,
  `scriptPubKey` and `bcrt1z...` address:
  - T1 ML-DSA-44;
  - T1 ML-DSA-87;
  - T2 2-of-3;
  - T3 with a 144-block recovery leaf.
- **28 spends.** Each spend is checked under three flag sets: consensus, pre-activation (where every
  spend must succeed) and consensus plus policy. The 4,700-byte boundary case, which is not a
  standard size, is checked under the first two only. Expected errors are written by hand in the
  generator.
  - 7 valid.
  - 3 valid by consensus but non-standard: `SIGHASH_NONE` on either signature, and an unknown ML-DSA
    public key type.
  - 1 depth-0 bare leaf, flagged as valid by consensus with no signatures but non-standard.
  - 17 invalid: one per failure class. The classes are bad ML-DSA or Schnorr signature, wrong
    signature size (truncated, and an ML-DSA-44-size signature with an ML-DSA-87 key), explicit
    `0x00` hash type, undefined hash type, missing ML-DSA or Schnorr signature, T2 short one ML-DSA
    signature, wrong `key_version` for either scheme, T3 recovery before its delay, empty ML-DSA
    public key, fence violation, a witness item or push over 4,700 bytes, and budget exhaustion.

## Security considerations

**Depth-0 trees are anyone-can-spend.** See "Never a single-leaf tree". The test vector
`depth0_bare_leaf` spends a T1 leaf at depth 0 with no signatures, and the spend is valid by
consensus.

**Unknown ML-DSA key lengths succeed.** A non-empty signature against a public key of unknown length
passes by consensus, as BIP 342 does for unknown key types. Tooling MUST only emit 1,312- or
2,592-byte keys. Policy rejects other lengths.

**Sighash downgrade.** Use only `SIGHASH_DEFAULT` or `SIGHASH_ALL` for both signatures (see Rationale).

**The hybrid property only holds for template users.** A custom `0xc4` script that checks only one
scheme gets only that scheme's security.

**Key exposure.** Public keys are revealed only when a leaf is spent. After a spend, the Schnorr key
should be treated as known to a quantum attacker. Hybrid outputs that reuse that key stay protected
by their ML-DSA key alone.

**Validation cost.** The fence and the budget keep worst-case block validation well below the
existing Schnorr worst case (see Rationale). Signature-cache entries for ML-DSA are keyed separately
from Schnorr entries.

**Implementation maturity.** ML-DSA libraries are young. The hybrid AND templates exist so that an
ML-DSA bug or break alone does not lose funds.
