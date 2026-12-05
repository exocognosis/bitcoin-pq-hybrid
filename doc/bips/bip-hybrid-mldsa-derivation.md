```
  BIP: ?
  Layer: Applications
  Title: ML-DSA Key Derivation from a BIP 32 Seed
  Author: TBD
  Status: Draft (not submitted)
  Type: Specification
  Requires: 32, 340, hybrid-mldsa (consensus draft)
  License: BSD-2-Clause
```

## Abstract

This document specifies how a wallet derives FIPS 204 ML-DSA-44 and ML-DSA-87 keys from a BIP 32
seed. A hardened BIP 32 child private key is expanded into the 32-byte ML-DSA seed `ξ` with a
BIP 340 tagged hash, and `ξ` is fed to `ML-DSA.KeyGen_internal`. ML-DSA keys live under the
provisional purpose `9360'`, every path step is hardened, and ML-DSA keys are never ranged and
never derivable from an extended public key.

See the security considerations (R13): the recommended deployment is a dedicated ML-DSA master seed, separate from the EC master; a one-seed backup is quantum-safe only if the master xpub never appears in plaintext.

## Motivation

The hybrid P2MR leaves of the consensus draft (leaf version `0xc4`) need an ML-DSA public key next
to each Schnorr key. ML-DSA has no BIP 32 analogue: its keys are not scalars, so there is no
additive child derivation. Wallets want a seed-based backup: a dedicated ML-DSA master (recommended) or, if the operator accepts the R13 condition, the same seed as the EC keys. This draft fixes one deterministic
derivation so that software wallets, MPC/multisig custodians and test tools produce the same key
from the same seed.

## Specification

### Constants

| Name | Value |
|---|---|
| `MLDSA_BIP32_PURPOSE` | `9360` (PROVISIONAL, not registered in SLIP-44 or any BIP) |
| tagged hash tag | `MLDSA/seed` (ASCII, 10 bytes) |
| `param_byte` ML-DSA-44 | `0x2c` (44) |
| `param_byte` ML-DSA-87 | `0x57` (87) |

### Derivation

1. Choose a path `P` that starts with `9360'` and in which every step is hardened.
   Recommended layout: `m/9360'/<param_index>'/<account>'`, with `param_index` `0` for ML-DSA-44
   and `1` for ML-DSA-87. The wallet and the descriptor parser only require the `9360'` first step
   and all-hardened steps.
2. Let `k = privkey(P)`, the 32-byte secret scalar of the BIP 32 child at `P`.
3. `ξ = TaggedHash("MLDSA/seed", k ‖ param_byte)`, where `TaggedHash` is the BIP 340 construction
   `SHA256(SHA256(tag) ‖ SHA256(tag) ‖ msg)`.
4. `(pk, sk) = ML-DSA.KeyGen_internal(ξ)` of FIPS 204 for the chosen parameter set.

The two parameter bytes domain-separate the parameter sets: the same `k` yields unrelated ML-DSA-44
and ML-DSA-87 keys.

### Rules

- **Hardened only.** Every step of `P` MUST be hardened. A non-hardened step would let anyone who
  holds the parent xpub and one child key recover the parent key.
- **Never ranged.** ML-DSA keys MUST NOT carry a wildcard or multipath. One key is used for many
  addresses (see the descriptor draft's deposit scheme). ML-DSA is stateless, so reuse is safe.
- **No xpub derivation.** A watch-only system cannot derive ML-DSA public keys. It receives each
  public key once, out of band, as `[fingerprint/path]hexpubkey`.
- **EC key separation.** EC keys in the same descriptor MUST be account-level keys
  (for example `[fp/86'/1'/0']xpub/0/*`). They MUST NOT use the `9360'` branch and MUST NOT be the
  ML-DSA root key itself. Wallets enforce this when parsing descriptors.
- **Signing.** Production signatures are hedged: 32 fresh random bytes as FIPS 204 `rnd`.
  Deterministic signing is for tests only. The context string is `BTC/P2MR/MLDSA/v1` and the
  message is the 32-byte signature hash (see the consensus draft).

### Wallet persistence (informative)

The reference wallet stores `ξ` together with the root data it needs to re-render the key in an
encrypted seed record (`walletdescriptormldsaseed`, encrypted form `walletdescriptorcmldsaseed`).
`listdescriptors true` renders the imported `xprv/path` form again. If the root data is missing,
for example for a key imported as raw `ξ`, it refuses with "use backupwallet". Keys imported as
hex public keys (HSM-native mode) export as hex and hold no secret.

## Rationale

**Why a tagged hash over the child key.** BIP 32 child private keys are 256-bit uniformly random
values, which is exactly the entropy ML-DSA needs. Hashing with a tag and the parameter byte gives
independent keys per parameter set and avoids using a secp256k1 scalar directly as a lattice seed.

**Why hardened only.** The ML-DSA public key is not related to the child's EC public key, but a
leaked non-hardened chain code plus a child secret would expose `privkey(P)`.

**Why no xpub path.** ML-DSA keys cannot be derived from public data. Making that explicit avoids
wallets that silently reuse one key for every address while claiming a ranged descriptor.

**Why 9360'.** It is a placeholder (`0x2490`). It MUST be replaced when a purpose is registered;
implementations SHOULD keep it in one constant.

## Security considerations

**WARNING: the one-seed backup is quantum-safe only if the master xpub never appears in plaintext.**
`ξ` is derived from a hardened child secret. An attacker with a quantum computer who learns the
master extended public key (or any ancestor xpub of the `9360'` branch) can recover the master
private key from it by breaking secp256k1, and with it every `ML-DSA` key. The master xpub
MUST NOT appear in plaintext anywhere: wallet files, descriptor exports, watch-only setups,
auditor handoffs, block explorers. An encrypted wallet file still contains public data and remains
sensitive.

The reference wallet enforces this:

- Rule A (descriptors): an EC key in `mr()` cannot be the ML-DSA root or sit in the `9360'`
  branch, so a stored public descriptor never contains an ancestor xpub of an ML-DSA key.
- Rule B (wallets): a hybrid descriptor is only accepted in a wallet that never exposed the root;
  use a blank wallet. `createwalletdescriptor` and `addhdkey` refuse a protected root.

Recommended deployment, ranked: (1) HSM-native mode (ML-DSA keys generated inside a PKCS#11 HSM,
only public keys in the wallet), strongest; (2) a dedicated ML-DSA master seed, a BIP 32 master used
only for ML-DSA and separate from the EC master, the default for institutions (cost: two backups;
losing the ML-DSA master backup makes hybrid outputs unspendable); (3) one-seed mode, allowed but not
recommended, safe only if the master xpub and every ancestor xpub of the `9360'` branch never appear
in plaintext.

Other notes: `ξ` and `k` MUST be zeroed after use. The purpose value is provisional, so a future
renumbering changes every derived key.

## Test vectors

`src/test/data/mldsa_seed_vectors.json` (generator `contrib/hybrid-vectors/mldsa_seed_vectors.py`,
checked by `key_mldsa_tests/seed_vectors`) lists three vectors per parameter set. First vector of each:

| set | `k` (privkey) | `ξ` |
|---|---|---|
| ML-DSA-44 | `03004d7c103ff810338b5f8fc054a0a1f9418df3947370b8c2c36f52e1a03143` | `22602195fff649188371c83f1ba677423c11d848b78c78d419f559e03297eb55` |
| ML-DSA-87 | `49074a205d070666b5b5c11bf6a1be4b85c0430e05f42d27e29f46647bdc6b34` | `7935878a40db0b289e510fe6fefe362f3525b66fc0391bb983dc2168d07f81d8` |

`test/functional/wallet_p2mr_hybrid.py` reproduces a wallet key from the child secret with the
Python reference (`test_framework.hybrid.derive_mldsa_seed`).

## Reference implementation

`src/key_mldsa.{h,cpp}` (`CMLDSAKey::FromBIP32`), `src/script/descriptor.cpp` (`ParseMLDSAKey`,
`CheckMRKeyPaths`), `src/wallet/` (seed records, protected roots).
