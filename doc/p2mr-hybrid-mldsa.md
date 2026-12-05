# Hybrid ML-DSA P2MR fork — working notes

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

- Vendored `mldsa-native` v2.1.0 at `src/mldsa` (portable C, no asm/AVX2/NEON backends); ML-DSA-44 and ML-DSA-87
  are built as two multi-level objects (`mldsa44_*`, `mldsa87_*`), configured by `src/crypto/mldsa_config.h`.
- Wrapper: `src/crypto/mldsa.{h,cpp}`; context string `BTC/P2MR/MLDSA/v1`, message = 32-byte sighash.
- KATs: `src/test/data/mldsa_kat.json`, 15 vectors per set from NIST ACVP-Server `ML-DSA-sigVer-FIPS204`
  (external interface, pure, with context; 3 valid + 12 invalid each).

### Benchmarks (`bench_bitcoin -filter='MLDSA.*|SchnorrVerify'`, Apple silicon, portable C)

| ns/sigverify | sigverify/s | benchmark |
| ---: | ---: | :--- |
| 29,986.91 | 33,347.88 | `MLDSA44Verify` |
| 79,387.77 | 12,596.40 | `MLDSA87Verify` |
| 20,053.69 | 49,866.13 | `SchnorrVerify` |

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
