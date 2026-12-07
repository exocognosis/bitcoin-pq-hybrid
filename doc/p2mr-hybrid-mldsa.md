# Hybrid ML-DSA P2MR: wallet guide

Specs: `doc/bips/bip-hybrid-mldsa.md` (consensus), `bip-hybrid-mldsa-derivation.md`,
`bip-hybrid-mldsa-psbt.md`, `bip-hybrid-mldsa-descriptors.md` (all Draft). The working notes of the
implementation follow this guide.

> **WARNING: the one-seed backup is quantum-safe only if the master xpub (or any ancestor xpub of the
> `9360'` branch) never appears in plaintext anywhere: wallet files, descriptor exports,
> watch-only setups, auditors.** A quantum attacker who sees that xpub recovers the master private
> key, and with it every ML-DSA key. **Default for institutions: a dedicated master seed used only
> for ML-DSA** (a BIP 32 master separate from the one holding the EC keys), so no EC xpub is an
> ancestor of an ML-DSA key. Strongest: **HSM-native mode** (keys generated inside a PKCS#11 HSM, only
> public keys in the wallet). One-seed mode is allowed but not recommended. The wallet enforces Rule A
> (descriptors: EC keys in `mr()` are account-level and never use the `9360'` branch or the ML-DSA
> root key) and Rule B (hybrid descriptors only in a wallet that never exposed the root:
> **use a blank wallet**; `createwalletdescriptor` and `addhdkey` refuse protected roots). Exactly what the
> wallet refuses to store: a protected ML-DSA root xpub, a master xpub whose fingerprint matches the
> origin of a stored ML-DSA key (when the origin is given), and any xpub whose key origin (or, for a
> master xpub, its derivation path) starts at `9360'`, including the `9360'` node itself. An xpub
> given without origin below that node cannot be placed and is not refused: that, any other
> ancestor-xpub exposure, and anything outside the wallet (exports, other wallets, auditors) is the
> operator's responsibility. An encrypted wallet file still contains public data and remains sensitive.

## Before you start

- **Activation gate (R12).** Until MLDSA_HYBRID is active, P2MR outputs are anyone-can-spend. The
  wallet refuses to import hybrid descriptors, select P2MR coins or sign before activation
  (`P2MR hybrid descriptors require the MLDSA_HYBRID deployment to be active`), and the node RPCs
  `descriptorprocesspsbt` and `signrawtransactionwithkey` refuse P2MR inputs
  (`P2MR inputs cannot be signed before the MLDSA_HYBRID deployment is active`). Mainnet never
  activates in this fork; use regtest or a test network.
- **No new address type.** Create addresses with `importdescriptors` (non-active, ranged EC key plus
  fixed ML-DSA key), then `deriveaddresses` or `listdescriptors`.
- In the examples the EC account `tprv` (at `86h/1h/0h`, master A) and the ML-DSA master `tprv` (master B, root of `9360h/...`) are two different keys.
- The wallet examples below use literal regtest values (see "Test-only regtest vectors"). Elsewhere `tprv...`
  and `tpub...` stand for keys you generate and `fp` is the 8-hex-digit master fingerprint.

## Custody modes (ranked)

1. **HSM-native: strongest.** ML-DSA keys are generated inside a PKCS#11 HSM; the wallet holds only
   public keys (see "HSM-native flow"). Backup is the HSM's own mechanism.
2. **Dedicated ML-DSA master seed: DEFAULT for institutions.** A BIP 32 master used only for ML-DSA
   keys (`mldsa44`/`mldsa87`, path `9360h/...`), separate from the master that holds the EC (Schnorr)
   keys. No EC xpub is an ancestor of an ML-DSA key, so exporting EC xpubs (watch-only, auditors) does
   not endanger the ML-DSA keys. Rules A and B still apply. **Cost: two backups** (EC master and
   ML-DSA master). **Losing the ML-DSA master backup makes hybrid outputs unspendable.** Keep the
   ML-DSA master offline, and never export its xpub or any ancestor xpub of `9360'`.
3. **One seed: allowed, not recommended.** EC and ML-DSA keys come from the same master. Quantum-safe
   only under the R13 condition: the master xpub and every ancestor xpub of the `9360'` branch never
   appear in plaintext (see the warning at the top).

ML-DSA derivation (modes 2 and 3): `ξ = TaggedHash("MLDSA/seed", privkey32 ‖ param_byte)`
(`0x2c` ML-DSA-44, `0x57` ML-DSA-87) at path `9360'/<0'|1'>/<account>'`, every step hardened, never
ranged, never from an xpub. EC keys must be account-level (`86h/1h/0h`).

Worked example, dedicated seed: the EC account `tprv` comes from master A at `86h/1h/0h`; the ML-DSA
key comes from master B at `9360h/1h/0h` (ML-DSA-44 would use `9360h/0h/0h`). `fp` is master A's
fingerprint; the ML-DSA key's origin carries master B's fingerprint.

Test-only regtest vectors (two throwaway masters published here, with BIP32 seed = SHA256(`p2mr-hybrid-doc-master-A (test only)`) and SHA256(`...-B`); **never reuse them anywhere else**). Run on a fresh `bitcoind -regtest` (MLDSA_HYBRID is active from height 1 on regtest); the
descriptor checksums validate with `getdescriptorinfo`:

```
bitcoin-cli -named createwallet wallet_name=t1_44 blank=true   # truly blank wallet: Rule B
bitcoin-cli -rpcwallet=t1_44 importdescriptors '[{"desc":
  "mr(hybrid([1e319cd8/86h/1h/0h]tprv8fhHdCPL49QKSMbkJXFUSwN9KH6wbgRpa37Cimaw75ZenTv5MqBWXrXsagUpQiCjaGYwQqUhrJtTsHEXTmrYPiPDpV7ijPKSZonpBUVSatn/0/0,mldsa87(tprv8ZgxMBicQKsPdYSTkmj6wmyM9bJqSrwK3qZVU5irRBiBZ79BdmKoX1rsQEpwqWPLjPkiVV9kCztEWRaHtLAyvZJduQ7jejF3E3sv7Z3U7G3/9360h/1h/0h)))#mxeu09un",
  "timestamp":"now"}]'
# -> [{"success": true}]
PUB=$(bitcoin-cli -rpcwallet=t1_44 listdescriptors | jq -r '.descriptors[0].desc')   # public form: mldsa87([d7a2c9a2/9360h/1h/0h]<2592-byte hex>)
bitcoin-cli deriveaddresses "$PUB"
# -> ["bcrt1z8sxj0csczulf8f3zqs3sdxj6twqes2p2x04ne47ugxvqfx26c8jsx3s5ya"]
```

One-seed form (mode 3, not recommended): both keys under the same master, e.g.
`mr(hybrid([1e319cd8/86h/1h/0h]tprv8fhHdCPL49QKSMbkJXFUSwN9KH6wbgRpa37Cimaw75ZenTv5MqBWXrXsagUpQiCjaGYwQqUhrJtTsHEXTmrYPiPDpV7ijPKSZonpBUVSatn/0/0,mldsa44(tprv8ZgxMBicQKsPdp9oGEh14x3h3VzSpw2jg45c5ABAXDrmAkAyhRWyNrDesoGYyyknQuBWX8yYr7sJrYJrUjrqzMuC4rYFabXTUdet5yQda3A/9360h/0h/0h)))#8wm9vhe8`
(address `bcrt1zqyy7srtyyw8plkxw3zqrk4a745z2enuekprs43s0d3uptkqnhlxs39nqdr`); here the `tprv` of the ML-DSA key is the master itself, so the R13
condition applies to that master.

Rules: a single leaf is never a depth-0 tree: `mr()` adds the `OP_RETURN` sibling itself. Recovery
delays are safe values only: 1..65535 blocks or 512-second units (bit 31 and ignored bits are
rejected). `hybrid_multi` allows at most 20 key pairs and rejects duplicate keys.

Backup (dedicated seed mode: back up both masters): the wallet stores `ξ` and the root data in an encrypted seed record.
`listdescriptors true` re-renders the `xprv/path` form; if the root data is missing it refuses with
"use backupwallet". Use `backupwallet` for the wallet file and treat it as sensitive.

## Deposit scheme (exchanges)

One ML-DSA key per account, a fresh EC key per address:

```
bitcoin-cli -named createwallet wallet_name=deposit blank=true
bitcoin-cli -rpcwallet=deposit importdescriptors '[{"desc":"mr(hybrid([1e319cd8/86h/1h/0h]tprv8fhHdCPL49QKSMbkJXFUSwN9KH6wbgRpa37Cimaw75ZenTv5MqBWXrXsagUpQiCjaGYwQqUhrJtTsHEXTmrYPiPDpV7ijPKSZonpBUVSatn/0/*,mldsa44(tprv8ZgxMBicQKsPdYSTkmj6wmyM9bJqSrwK3qZVU5irRBiBZ79BdmKoX1rsQEpwqWPLjPkiVV9kCztEWRaHtLAyvZJduQ7jejF3E3sv7Z3U7G3/9360h/0h/0h)))#65yl50mh",
  "timestamp":"now","range":[0,4]}]'
PUB=$(bitcoin-cli -rpcwallet=deposit listdescriptors | jq -r '.descriptors[0].desc')
bitcoin-cli deriveaddresses "$PUB" "[0,4]"
# -> ["bcrt1zmsddjed0wher2pj2gmlym09nfzumvssywd2u2ks9agylwhuaxgpqdfdhhy", "bcrt1zupkxh2d9n3ch8hnn04avd2f7gmjz6pj0vpqujcytnjmkzm5ku6fq22h3jh", "bcrt1zmel2ndhs9tryzharnwerkzgt3hfd2yh2zm3lzs4qysv3qgpe9ptq342f0f", "bcrt1zv4vz66r0kf3tqeut3n975rejg0cd0uyt75cemtxgvk0lmulfsshqj0jpda", "bcrt1z5ysxf6zc4fmfdxrm8ec5a7pvulj95le553yvru6lwk9xn5w5qhcqjhf7h5"]
```

Each address has a distinct leaf, so addresses stay unique. Privacy trade-off: spends of the same
account reveal the same ML-DSA key and are linkable. A watch-only system receives the ML-DSA public
key once (`[fp/9360h/0h/0h]hex`) and never an xpub that is an ancestor of it (see warning).

## Multisig PSBT flow (T2 and T3)

Each cosigner imports the same descriptor with only its own keys private:

```
mr(hybrid_multi(2,hk(EC1,mldsa44(K1)),hk(EC2,mldsa44(K2)),hk(EC3,mldsa87(K3))))
```

```
psbt=$(bitcoin-cli -rpcwallet=a walletcreatefundedpsbt '[{"txid":"..","vout":0}]' '[{"addr":0.5}]' 0 '{"add_inputs":false,"fee_rate":7}' | jq -r .psbt)
bitcoin-cli -rpcwallet=a walletprocesspsbt $psbt      # complete:false, one ML-DSA sig
bitcoin-cli -rpcwallet=b walletprocesspsbt <psbt>     # complete:true (2 of 3)
bitcoin-cli finalizepsbt <psbt>; bitcoin-cli sendrawtransaction <hex>
```

Cosigners may also sign in parallel and merge with `combinepsbt`. Recovery (T3) is
`mr({hybrid(EC1,mldsa44(K1)),delayed(10,hybrid(EC2,mldsa87(K2)))})`. The recovery wallet signs the
delayed leaf only if the input's nSequence satisfies the delay, so set `"sequence": N` on the input
(block delays: N >= the delay, here 10; 512-second delays also need the BIP 68 time-type flag, bit 22):

```
bitcoin-cli -rpcwallet=r walletcreatefundedpsbt '[{"txid":"..","vout":0,"sequence":10}]' '[{"addr":0.5}]' 0 '{"add_inputs":false}'
bitcoin-cli -rpcwallet=r walletprocesspsbt <psbt>    # signs the recovery leaf; without the sequence it stays incomplete
```

The recovery spend is rejected `non-BIP68-final` until the delay has passed. P2MR inputs sign with SIGHASH_DEFAULT only
("P2MR inputs require SIGHASH_DEFAULT").

PSBT fields (proprietary identifier `p2mr`, `0xFC`; this fork owns the identifier): `0x00` ML-DSA
signature, `0x01` ML-DSA key origin, `0x02` input leaf script, `0x03` output leaf script. Leaf scripts
that do not commit to the known UTXO are pruned.

## HSM-native flow

Generate the ML-DSA key inside the HSM and export only the public key. Use a watch-only wallet and
a software wallet that holds the EC key:

```
mr(hybrid([fp/86h/1h/0h]tpub.../0/0,mldsa44([deadbeef/9360h/0h/0h]<1312-byte pubkey hex>)))
```

1. `walletcreatefundedpsbt` on the watch-only wallet.
2. The software wallet adds the Schnorr signature with `walletprocesspsbt`.
3. The HSM signs the 32-byte sighash (ML-DSA, context `BTC/P2MR/MLDSA/v1`, `key_version 0x02`) and
   the signature goes into the `p2mr` subtype `0x00` record (key: leaf hash ‖ SHA256(pubkey)).
4. `finalizepsbt`, `sendrawtransaction`. Either signer may go first.

HSM keys are backed up with the HSM's own mechanism, not with the seed. Hex keys export as hex and
hold no secret.

## BIP-322 proofs

```
bitcoin-cli -rpcwallet=t1_44 signmessagebip322 "<address>" "message"
bitcoin-cli verifymessagebip322 "<address>" "<signature>" "message"
```

Verification needs no wallet. Hybrid proofs are emitted in the BIP-322 v2.1 simple format with the `smp`
prefix (the witness alone suffices, since scriptSig is empty); `verifymessagebip322` accepts `smp`/`ful`
prefixed proofs and legacy unprefixed ones (`pof` proofs of funds are INCONCLUSIVE offline). Signing for an
address the wallet does not own fails with "Address not found in wallet". Known limitations: a proof with only one of the two
signatures (Schnorr or ML-DSA) is INVALID. `signmessagebip322` signs with nSequence 0, so it never
satisfies a delayed leaf: a wallet holding only recovery keys cannot produce BIP-322 proofs. Legacy `signmessage` is unchanged and rejects P2MR addresses.

## Fees

The wallet sizes a hybrid input to the largest leaf it can sign: a fee may be overpaid, never
underpaid. `mr()` inputs are sized as witness inputs, so a transaction mixing P2MR and legacy inputs
counts the segwit marker and flag and every input's witness stack count.

---

# Hybrid ML-DSA P2MR fork: working notes

Base: Bitcoin Core v32.1 (f0de87f04). Baseline: 374/374 ctest passing (script_assets_tests skipped).


## Codepoint collision check (Task 1, 2026-12-05)

Source: bitcoin/bips master (BIP-360 text at commit 5fd96e9, v0.12.1), all opcode/leaf/witness BIPs
fetched and grepped, plus `gh search code` over the whole bips repo for each codepoint.

| Our value | Collides with | Status of other BIP | Scope of overlap | Verdict |
|---|---|---|---|---|
| leaf version `0xc2` | BIP-441 "Restoration of disabled script (Tapleaf 0xC2)" | Draft | Same leaf-version namespace; BIP-360 shares tapscript leaf versions with P2TR | **Collision** |
| `0xbb` (OP_SUCCESS187) | BIP-443 OP_CHECKCONTRACTVERIFY; BIP-345 OP_VAULT | 443 Draft; 345 Closed | Both defined in leaf `0xc0`; ours only in our own leaf | Name overlap, not consensus-conflicting while leaf differs |
| `0xbc` (OP_SUCCESS188) | BIP-345 OP_VAULT_RECOVER | Closed | leaf `0xc0` only | No live collision |
| `key_version 0x01` | BIP-118 SIGHASH_ANYPREVOUT (`key_version = 0x01`) | Draft | Same BIP-342 sighash-extension field | **Collision** |
| witness version 2 (BIP-360) | BIP-460 "CISA for Taproot Key Path Spends in SegWit v2" | Draft | Same witness version; BIP-460 says v2 "subject to coordination" | Upstream BIP conflict, not ours to change |

Not colliding: OP_CAT `0x7e` (BIP-347), CTV `0xb3` (BIP-119), CSFS `0xcc` (BIP-348),
INTERNALKEY `0xcb` (BIP-349), PAIRCOMMIT `0xcd` (BIP-442), TEMPLATEHASH `0xce` (BIP-446),
TXHASH `0xbd` (BIP-346), TWEAKADD `0xbe` (BIP-449).

Free candidates if values must change: leaf version `0xc4` (no BIP use found);
opcodes `0xbf`/`0xc0` (OP_SUCCESS191/192; no BIP use found — `0xbe`=OP_SUCCESS190 is taken by BIP-449); key_version `0x02` (no BIP use).

Ruling (coordinator, commit 347866317) — final values:
- `LEAF_VERSION_HYBRID = 0xc4` (was 0xc2; avoids BIP-441)
- `MLDSA_KEY_VERSION = 0x02` (was 0x01; avoids BIP-118)
- `OP_CHECKSIG_MLDSA = 0xbf`, `OP_CHECKSIGADD_MLDSA = 0xc0` (were 0xbb/0xbc; avoids BIP-443/345)
- P2MR stays witness v2 per BIP-360 verbatim (BIP-460 overlap is upstream).

## ML-DSA verification library (Task 2)

- Vendored `mldsa-native` v2.1.0 at `src/mldsa`; ML-DSA-44 and ML-DSA-87 are built as two multi-level objects
  (`mldsa44_*`, `mldsa87_*`), configured by `src/crypto/mldsa_config.h`, with Bitcoin Core's hardening and sanitizer
  flags (`core_interface` compile options, `sanitize_interface`; not `warn_interface`).
- CMake option `WITH_MLDSA_NATIVE_BACKEND` selects mldsa-native's assembly backends: AArch64 NEON (arith + Keccak) and
  x86-64 AVX2 (arith + Keccak-x4, dispatched at run time by CPUID/XGETBV; no `-mavx2`). It is **opt-in, default OFF on
  every platform** (portable C). ML-DSA verification is consensus-critical: enabling the native backend risks
  consensus divergence until there is (a) a differential fuzz target comparing native and portable accept/reject
  results (native built under a separate namespace prefix) and (b) CI on x86-64 with and without AVX2 and on Linux
  AArch64. Use `-DWITH_MLDSA_NATIVE_BACKEND=ON` for benchmarking only. Forcing it ON is also not recommended on
  non-Apple AArch64 (the asm has no BTI landing pads), Windows or with MemorySanitizer.
- Wrapper: `src/crypto/mldsa.{h,cpp}`; context string `BTC/P2MR/MLDSA/v1`, message = 32-byte sighash.
- KATs: `src/test/data/mldsa_kat.json`, 15 vectors per set from NIST ACVP-Server `ML-DSA-sigVer-FIPS204`
  (external interface, pure, with context; 3 valid + 12 invalid each).

### Benchmarks (`bench_bitcoin -filter='MLDSA.*|SchnorrVerify'`, Apple silicon, portable C)

| ns/sigverify | sigverify/s | benchmark |
| ---: | ---: | :--- |
| 29,986.91 | 33,347.88 | `MLDSA44Verify` |
| 79,387.77 | 12,596.40 | `MLDSA87Verify` |
| 20,053.69 | 49,866.13 | `SchnorrVerify` |

### Opt-in native backend vs portable C (issue #8)

`bench_bitcoin -filter='MLDSA(44|87)Verify|HybridWorstBlockMLDSA(44|87)' -min-time=2000`, Apple silicon (arm64),
RelWithDebInfo, single thread. "Before" is the previous build (portable C, vendored C without Bitcoin Core's hardening
flags); "portable" is the default build (`WITH_MLDSA_NATIVE_BACKEND=OFF`) with hardening; "native" is the opt-in
`-DWITH_MLDSA_NATIVE_BACKEND=ON` arm64 build (NEON + SHA3 Keccak assembly) with hardening. Not for production use
until the differential fuzzing and CI described above exist.

| benchmark | before | portable (hardened) | native (hardened) | speedup vs portable |
| :--- | ---: | ---: | ---: | ---: |
| `MLDSA44Verify` (us) | 29.6 | 30.1 | 11.8 | 2.5x |
| `MLDSA87Verify` (us) | 78.2 | 78.7 | 32.3 | 2.4x |
| `HybridWorstBlockMLDSA44` (ms/block) | 32.9 | 33.3 | 13.9 | 2.4x |
| `HybridWorstBlockMLDSA87` (ms/block) | 43.9 | 44.4 | 18.7 | 2.4x |

The hardening flags cost about 1-2%. The consensus budget analysis below keeps the portable C numbers, since nodes
use the portable path by default. x86-64 AVX2 numbers have
not been measured on real x86-64 hardware.

## Worst-case block validation and budget tuning (Task 9)

Benchmarks: `bench_bitcoin -filter='HybridWorstBlock.*|TaprootWorstBlock.*'` (`src/bench/hybrid_block.cpp`), Apple
silicon, release build (RelWithDebInfo), portable C ML-DSA (no AVX2/NEON), single thread, no signature cache.
Each iteration validates a whole ~4 MWU block (inputs through `VerifyScript`, plus `PrecomputedTransactionData::Init`).
Set `HYBRID_BLOCK_INFO=1` to print the block composition.

| benchmark | checks in block | block weight | ms/block | vs Schnorr |
| :--- | ---: | ---: | ---: | ---: |
| `HybridWorstBlockMLDSA44` | 1,068 (2 inputs) | 3,993,746 | 33.1 | 49x faster |
| `HybridWorstBlockMLDSA87` | 552 (1 input) | 3,989,041 | 44.3 | 37x faster |
| `TaprootWorstBlockSchnorr` | 79,912 (1 input) | 3,995,840 | 1,620.7 | 1x |

Block construction:
- ML-DSA: a hybrid P2MR leaf stacking `<pk> OP_CHECKSIGADD_MLDSA` against `k <= 990` signatures from the initial
  stack. The large-element fence forbids copying or reading a large element (no `OP_DUP`/`OP_PICK`/`OP_2DUP`/...), so
  every check carries its own signature (2,423 / 4,630 witness bytes) and public key (1,315 / 2,595 script bytes):
  about 3,739 (44) and 7,226 (87) WU per check. Distinct inputs have distinct sighashes, so each is signed separately.
- Schnorr: a single P2TR script-path input whose tapscript is `<pk> (OP_2DUP OP_CHECKSIGVERIFY)*N OP_NIP`, padded with
  520-byte push/drop pairs so that `50 + witness size` is exactly consumed (`N = 79,912`; one more check fails with
  `TAPSCRIPT_VALIDATION_WEIGHT`). Small elements may be duplicated, so the BIP 342 budget (50 WU per check) is the only
  limit: 50 WU per check, versus 3,739 / 7,226 WU for ML-DSA.

Tuning decision: both ML-DSA blocks are far faster than the worst Schnorr block (per WU, ML-DSA-44 costs ~0.009 us,
ML-DSA-87 ~0.011 us, Schnorr ~0.41 us), so `VALIDATION_WEIGHT_PER_MLDSA44_SIGOP = 1000` and
`VALIDATION_WEIGHT_PER_MLDSA87_SIGOP = 2000` are unchanged. The budget never binds for ML-DSA with known keys (ruling
R9); a leaf mixing Schnorr checks with ML-DSA bytes is bounded by the Schnorr budget (50 WU/check) and so by the
Schnorr block above. The spec §5.2 and plan Global Constraints text stay as is.

### Fuzz targets (`src/test/fuzz/mldsa.cpp`)

- `mldsa_verify`: arbitrary pk/sig/msg (boundary-biased sizes) never crash; any pk or sig size mismatch makes `Verify` and
  `VerifyWithContext` return false; for a `SignForTest` signature, `Verify` is true and any single-bit corruption of
  sig/pk/msg, truncation, extension or wrong parameter set is false.
- `hybrid_script_eval`: random 0xc4 scripts (large pushes, fence-relevant opcodes, ML-DSA opcodes) and witness items
  through `EvalScript(HYBRID_TAPSCRIPT)` and through `VerifyScript` on a P2MR output. Asserts: deterministic result; the
  fence error requires a large element to exist; the element-size error requires an element > 4700; no large value
  occurs more often on the final stack than in the witness plus script pushes (no copy through the fence); hybrid-only
  errors never appear for other leaf versions or without `SCRIPT_VERIFY_MLDSA_HYBRID`; an oversized witness element
  only succeeds when the script contains an `OP_SUCCESSx`.
- Without libFuzzer the targets are driven over generated corpora: `contrib/hybrid-vectors/gen_fuzz_corpus.py OUTDIR
  [COUNT] [SEED]`, then `FUZZ=<target> build_fuzz/bin/fuzz OUTDIR`. The fuzz binary refuses to run in a non-Debug build
  unless `BUILD_FOR_FUZZING` is set, which weakens consensus checks, so `build_fuzz` is configured with
  `-DCMAKE_BUILD_TYPE=Debug`.
