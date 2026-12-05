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
