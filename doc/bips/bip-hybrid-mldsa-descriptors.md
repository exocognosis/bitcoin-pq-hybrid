```
  BIP: ?
  Layer: Applications
  Title: Output Script Descriptors for Hybrid ML-DSA P2MR
  Author: TBD
  Status: Draft (not submitted)
  Type: Specification
  Requires: 380, 386, 360, hybrid-mldsa (consensus draft), hybrid-mldsa-derivation
  License: BSD-2-Clause
```

## Abstract

This document defines the descriptor function `mr()` for Pay-to-Merkle-Root outputs whose leaves
are hybrid Schnorr + ML-DSA leaves (leaf version `0xc4`), and the leaf fragments `hybrid()`,
`hybrid_multi()` with `hk()`, `delayed()`, `mldsa44()` and `mldsa87()`.

## Motivation

Wallets need a text form to import, export and back up hybrid outputs, to derive addresses on watch-only
systems, and to describe multisig and recovery policies. BIP 386 `tr()` cannot express them.

## Specification

### Grammar

```
mr(LEAF)                          one leaf (the tree gets an OP_RETURN sibling, see below)
mr({LEAF,LEAF})                   tree syntax as in tr(), up to the BIP 360 depth limit
LEAF   := hybrid(EC,PQ) | hybrid_multi(k,hk(EC,PQ),...,hk(EC,PQ)) | delayed(N,LEAF')
LEAF'  := hybrid(...) | hybrid_multi(...)        (delayed() cannot be nested)
PQ     := mldsa44(K) | mldsa87(K)
K      := [fp/9360h/...]hexpubkey | [fp/...]xprv/9360h/...   (hardened steps only, no wildcard)
EC     := a BIP 380 key expression (x-only in a leaf), may be ranged
```

`mr()` is valid at top level only; the fragments are valid only inside `mr()`.

### Leaf semantics

- `hybrid(EC,PQ)`: template T1. The leaf needs one Schnorr signature by `EC` and one ML-DSA
  signature by `PQ` (`OP_CHECKSIG_MLDSA` `0xbf`).
- `hybrid_multi(k,hk(EC1,PQ1),...)`: template T2. `k` pairs out of `n` must sign, both
  signatures of each pair (`OP_CHECKSIGADD_MLDSA` `0xc0`). `n` is at most 20; `1 <= k <= n`.
  A pair may mix parameter sets (ML-DSA-44 and ML-DSA-87).
- `delayed(N,LEAF)`: the leaf is preceded by `N OP_CHECKSEQUENCEVERIFY OP_DROP`: a recovery leaf.
  A policy "primary or recovery after N" is `mr({hybrid(...),delayed(N,hybrid(...))})`.
- The script bytes come only from the template builder (`BuildHybridLeaf`) shared by wallet and tests;
  descriptors never accept raw hybrid scripts. All leaves carry leaf version `0xc4`.

### Key expressions

In the examples below, the EC account key (`tprv` at `86h/1h/0h` from master A) and the ML-DSA master key (`tprv` of master B, the `9360h` root) are two different keys: a dedicated ML-DSA master seed, the recommended default.

- **ML-DSA keys** are either a hex public key with optional origin (`[fp/9360h/0h/0h]hex`; HSM-native
  mode, no secret) or a BIP 32 extended private key with an all-hardened path whose full origin starts
  with `9360h`. They are never ranged and never come from an xpub: `mldsa keys cannot be ranged`,
  `mldsa keys require a hardened private derivation path`,
  `mldsa key derivation path must start with 9360h`, `mldsa key has wrong size for mldsa44`.
  The ML-DSA key derivation is in the derivation draft.
- **EC keys** in `mr()` MUST be account-level and MUST NOT use the `9360h` branch or the ML-DSA
  root key. Errors: `ec keys must not use the 9360h mldsa branch`,
  `ec keys must not use the mldsa root key; use an account-level key`,
  `ec and mldsa keys must not share a derivation path`. A public descriptor therefore never
  contains an ancestor xpub of an ML-DSA key (Rule A).
- `musig()` and other key functions that produce no single key are not accepted for EC.

### Tree rules

- A single leaf is never a depth-0 tree (BIP 360 v0.12.0 makes a depth-0 spend anyone-can-spend). `mr()`
  places a single leaf at depth 1 next to the provably unspendable sibling `OP_RETURN` (leaf
  version `0xc0`). Wallets and tools never emit a single-leaf hybrid tree.
- Other errors, each quoted exactly:
  - `mr() leaves must be hybrid(), hybrid_multi() or delayed()`
  - `mr() requires at least one hybrid leaf`
  - `hybrid_multi supports at most 20 key pairs`
  - `hybrid_multi key pairs must have k between 1 and n`
  - `hybrid_multi keys must be unique` (duplicate EC or PQ keys)
  - `delayed() cannot be nested`
- Safe CSV delays only: `N` is `1..65535` blocks, or the BIP 68 time flag (bit 22) plus `1..65535`
  units of 512 seconds. Bit 31 (disable flag) and the ignored bits are rejected: `unsafe csv delay`.
  No leading zeros.

### Rendering and import

`getdescriptorinfo` and `listdescriptors` render the public form: the ML-DSA key as `[fp/path]hex`.
`listdescriptors true` re-renders the imported `xprv/path` form from the stored root data; if root
data is missing it refuses with "use backupwallet". HSM-native hex keys export as hex.

### Addresses

There is no new address type: P2MR is witness v2 with the BIP 360 address encoding. Create addresses
by importing a non-active descriptor (ranged EC key, fixed PQ key) and calling `deriveaddresses`
(or `listdescriptors`). Deposit scheme for exchanges: one ML-DSA key per account plus a fresh EC key
per address. Every address has a distinct leaf, so addresses stay unique. Trade-off: spends from
one account are linkable once spent, because they reveal the same ML-DSA key.

### Wallet rules (informative)

- **Rule B:** a hybrid descriptor is accepted only in a wallet that never exposed the ML-DSA root:
  `this wallet exposes the ML-DSA root key; use a blank wallet`. `createwalletdescriptor` and
  `addhdkey` refuse a protected root. Independently, any descriptor with an extended key placed in
  the reserved `9360'` branch (in any key position: multipath, script tree or `musig()` participant)
  is refused in every wallet: `descriptor uses the reserved 9360' ML-DSA branch`.
- **Activation gate (R12):** before the MLDSA_HYBRID deployment is active, P2MR outputs are
  anyone-can-spend. The wallet refuses to import hybrid descriptors, to select P2MR coins or to
  sign: `P2MR hybrid descriptors require the MLDSA_HYBRID deployment to be active`. The node RPCs
  `descriptorprocesspsbt` and `signrawtransactionwithkey` refuse any P2MR input until the deployment
  is active for the next block: `P2MR inputs cannot be signed before the MLDSA_HYBRID deployment is active`.
  Mainnet never activates in this fork.
- **Fees:** a hybrid input is sized to the largest leaf the wallet can sign, so a fee may be
  overpaid (never underpaid). One size path treats `mr()` as non-segwit, a small overestimate.

## Rationale

**Fixed leaf set.** Only the standard templates are expressible, so the script is determined by
the descriptor and a signer can verify what it signs. Raw scripts would need the full fence and budget
analysis at every importer.

**Fixed PQ key plus ranged EC key.** ML-DSA keys cannot be derived from public data (derivation
draft). The leaf still differs per address through the EC key.

**Account-level EC keys.** If an EC key were the root of the ML-DSA derivation, publishing the
descriptor would publish its xpub and give a quantum attacker the ML-DSA seed (Rule A below).

## Security considerations

**WARNING (R13): one-seed backup is quantum-safe only if the master xpub (or any ancestor xpub of
the `9360h` branch) never appears in plaintext** in wallet files, descriptor exports, watch-only
setups or auditor handoffs. An encrypted wallet file still contains public data and remains
sensitive. The wallet enforces Rule A (parser) and Rule B (blank wallet). Ranked: HSM-native mode
(keys generated inside a PKCS#11 HSM, only public keys in the wallet) is strongest; a dedicated
ML-DSA master seed (separate from the EC master) is the default for institutions; one-seed mode is
allowed but not recommended.

A single-leaf hybrid tree would be a depth-0 anyone-can-spend output; `mr()` prevents it.
Unsafe CSV values would make a recovery leaf spendable at once or never. Duplicate keys
would silently reduce a quorum.

## Test vectors

`src/test/data/hybrid_descriptor_vectors.json` (generator
`contrib/hybrid-vectors/hybrid_descriptor_vectors.py`; each entry has descriptor, derived scriptPubKey, address) and
`hybrid_template_vectors.json`. Examples from `test/functional/wallet_p2mr_hybrid.py` (regtest):

```
# T1, dedicated seed: EC account key from master A, ML-DSA-44 key from master B (path 9360h/0h/0h)
mr(hybrid([fpA/86h/1h/0h]tprvA.../0/0, mldsa44(tprvB.../9360h/0h/0h)))
# one-seed form (allowed, not recommended): both from one master
mr(hybrid([fp/86h/1h/0h]tprv.../0/0, mldsa44(tprv.../9360h/0h/0h)))
# deposit scheme: ranged EC, fixed PQ
importdescriptors '[{"desc":"mr(hybrid([fpA/86h/1h/0h]tprvA.../0/*,mldsa44(tprvB.../9360h/0h/0h)))#chk","timestamp":"now","range":[0,4]}]'
deriveaddresses "<public descriptor from listdescriptors>" "[0,4]"
# T2 2-of-3
mr(hybrid_multi(2,hk(EC1,mldsa44(K1)),hk(EC2,mldsa44(K2)),hk(EC3,mldsa87(K3))))
# T3 recovery
mr({hybrid(EC1,mldsa44(K1)),delayed(10,hybrid(EC2,mldsa87(K2)))})
# HSM-native (watch-only wallet): hex ML-DSA key
mr(hybrid([fp/86h/1h/0h]tpub.../0/0,mldsa44([deadbeef/9360h/0h/0h]<2624 hex chars>)))
```

## Reference implementation

`src/script/descriptor.cpp` (`ParseMR`, `ParseHybridLeaf`, `ParseMLDSAKey`, `CheckMRKeyPaths`),
`src/script/hybrid_template.{h,cpp}`, `src/wallet/`.
