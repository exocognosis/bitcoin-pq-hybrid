# bitcoin-pq-hybrid

> Experimental reference implementation of hybrid Schnorr + ML-DSA signatures for BIP-360 P2MR, a draft post-quantum soft fork for Bitcoin. Regtest/signet only, not for real funds.

![status](https://img.shields.io/badge/status-experimental-orange)
![network](https://img.shields.io/badge/network-regtest%20%7C%20signet-blue)
![license](https://img.shields.io/badge/license-MIT-green)
![based on](https://img.shields.io/badge/based%20on-Bitcoin%20Core%20v32.1-f7931a)
![PRs](https://img.shields.io/badge/PRs-welcome-brightgreen)

> [!WARNING]
> **Not for real funds.** This is a research prototype and an unofficial software fork. It is **not Bitcoin Core**, and it is not affiliated with or endorsed by the Bitcoin Core project. The code is unreviewed and unaudited. **Mainnet never activates in this fork**: the new rules run only on regtest and test networks. It is not a coin, a chain or a product.

## What is this?

A sufficiently large quantum computer could forge the elliptic-curve signatures (ECDSA and Schnorr) that protect Bitcoin coins today. Coins whose public keys are already visible on-chain would be the most exposed. Moving to post-quantum signatures takes years of design, review and deployment, so prototypes are worth building early.

This repository is an **experimental reference implementation of a draft soft-fork proposal** (short: a research prototype). It builds on [BIP-360](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki) (Pay-to-Merkle-Root, "P2MR"), a witness-v2 output type that works like Taproot but has no key path, and it adds the follow-on piece BIP-360 leaves open: a post-quantum signature scheme.

**The hybrid AND idea.** A hybrid leaf requires *two* signatures, a classical Schnorr signature *and* an ML-DSA signature (FIPS 204, ML-DSA-44 or ML-DSA-87). Spending needs both. An attacker must break both the elliptic curve and the lattice scheme, so the output is at least as strong as the stronger of the two. ML-DSA is a NIST-standardized scheme with a conservative security story and fast verification, which suits institutions that want a standardized primitive, HSM support and predictable validation cost.

**Relationship to BIP-360.** BIP-360 provides the output type. This work specifies a new script leaf version (`0xc4`) valid only inside P2MR, plus two opcodes and standard templates. The draft specs are in [`doc/bips/`](doc/bips/) and are not submitted anywhere. Codepoints and numbers are placeholders until aligned with upstream (see the roadmap).

```mermaid
flowchart LR
    O["P2MR output<br/>(witness v2, commits to a Merkle root)"] --> R{"Merkle root"}
    R --> L["Hybrid leaf (version 0xc4)<br/>pk_schnorr CHECKSIGVERIFY<br/>pk_mldsa CHECKSIG_MLDSA"]
    R --> S["Sibling leaf<br/>OP_RETURN"]
    L --> W["Spend witness:<br/>Schnorr signature<br/>AND ML-DSA signature"]
    W --> V["Valid only if BOTH verify"]
```

Why the `OP_RETURN` sibling? BIP-360 defines a depth-0 tree as anyone-can-spend. The wallet's `mr()` descriptor therefore always builds a depth-1 tree with an unspendable `OP_RETURN` sibling.

## Features

| Feature | Status |
| :--- | :--- |
| Leaf version `0xc4`, `OP_CHECKSIG_MLDSA` (`0xbf`), `OP_CHECKSIGADD_MLDSA` (`0xc0`) | ✅ implemented, tested |
| ML-DSA-44 and ML-DSA-87 verification (vendored [mldsa-native](https://github.com/pq-code-package/mldsa-native)) | ✅ implemented, tested |
| Large-element fence (stack elements up to 4,700 bytes) | ✅ implemented, fuzzed |
| Templates: T1 single hybrid, T2 k-of-n (up to 20), T3 timelocked recovery | ✅ implemented |
| `mr()` descriptors, signing, PSBT fields (`p2mr` proprietary type), `bumpfee` | ✅ implemented |
| Seed-derived ML-DSA keys (path `9360'/...`), encrypted seed storage, activation gate, master-key exposure protection | ✅ implemented |
| BIP-322 message proofs (`signmessagebip322`) | 🧪 works, no `smp`/`ful`/`pof` prefix yet |
| Fuzz targets `mldsa_verify`, `hybrid_script_eval` | 🧪 driven over generated corpora, no real libFuzzer run yet |
| HSM-native flow (external ML-DSA signer, public keys only in wallet) | 🧪 tested with a Python signer |
| Real address type, GUI, miniscript, hardware-wallet support | ⏳ planned |
| Activation mechanism for any real network | ⏳ not designed |

## Quickstart

Build (standard Bitcoin Core CMake flow; see [`doc/build-unix.md`](doc/build-unix.md) and siblings for dependencies):

```bash
git clone https://github.com/exocognosis/bitcoin-pq-hybrid.git
cd bitcoin-pq-hybrid
cmake -B build
cmake --build build -j"$(nproc)"      # macOS: -j"$(sysctl -n hw.ncpu)"
```

Run the unit and functional tests:

```bash
ctest --test-dir build -R "mldsa|hybrid|p2mr" --output-on-failure
build/test/functional/feature_p2mr_hybrid.py     # consensus, policy, mempool, blocks
build/test/functional/wallet_p2mr_hybrid.py      # descriptors, PSBT, BIP-322, backup, custody rules
```

### Regtest walk-through

The `mr()` descriptor has no address type yet, so you import a descriptor and derive the address. Keys below are placeholders: `tprvA` is the EC account key from master A at `86h/1h/0h`, `tprvB` is a separate ML-DSA master B (root of `9360h/...`), and `fpA`/`fpB` are their fingerprints. The ML-DSA rules are strict: use a **blank** wallet. The exact working commands, with literal values, are in [`test/functional/wallet_p2mr_hybrid.py`](test/functional/wallet_p2mr_hybrid.py) and the [wallet guide](doc/p2mr-hybrid-mldsa.md).

```bash
# On regtest, P2MR and the hybrid rules are active from block 1 by default.
# (Before activation the wallet refuses to import or sign hybrid descriptors.)
build/bin/bitcoind -regtest -daemon
alias bitcoin-cli=build/bin/bitcoin-cli

bitcoin-cli -regtest -named createwallet wallet_name=t1 blank=true
bitcoin-cli -regtest -rpcwallet=t1 importdescriptors '[{"desc":
  "mr(hybrid([fpA/86h/1h/0h]tprvA.../0/0,mldsa87(tprvB.../9360h/1h/0h)))#checksum",
  "timestamp":"now"}]'
bitcoin-cli -regtest -rpcwallet=t1 listdescriptors        # public form; take its descriptor
bitcoin-cli -regtest deriveaddresses "<public descriptor>"
# fund the address, then spend: signing adds BOTH the Schnorr and the ML-DSA signature
bitcoin-cli -regtest -rpcwallet=t1 send '{"<regtest address>": 0.1}'
bitcoin-cli -regtest -rpcwallet=t1 signmessagebip322 "<address>" "hello"
```

Multisig (T2) and timelocked recovery (T3) use `walletcreatefundedpsbt`, `walletprocesspsbt`, `combinepsbt`, `finalizepsbt` and `sendrawtransaction`; see the guide.

## Custody modes

| Rank | Mode | Notes |
| :--- | :--- | :--- |
| 1 | **HSM-native** | ML-DSA keys are generated inside a PKCS#11 HSM; the wallet holds only public keys. Strongest. |
| 2 | **Dedicated ML-DSA master seed (default)** | A BIP 32 master used only for ML-DSA, separate from the EC master. Two backups. Losing the ML-DSA backup makes hybrid outputs unspendable. |
| 3 | **One seed** | Allowed, **not recommended**. Quantum-safe only if the master xpub and every ancestor xpub of the `9360'` branch never appear in plaintext. |

## Performance

Worst-case block validation (about 4 MWU block, Apple silicon, portable C, single thread, no signature cache):

| Block | Time |
| :--- | ---: |
| Worst-case ML-DSA-44 | ~33 ms |
| Worst-case ML-DSA-87 | ~44 ms |
| Worst-case Schnorr (Taproot) | ~1,621 ms |

Size: about **950 vB per ML-DSA-44 input**. Big signatures are the cost, not CPU. Method and raw numbers: [wallet guide and notes](doc/p2mr-hybrid-mldsa.md); benchmark: `bench_bitcoin -filter='HybridWorstBlock.*|TaprootWorstBlock.*'`.

## Project map

| Path | Role |
| :--- | :--- |
| `src/mldsa/`, `src/crypto/mldsa.cpp` | Vendored mldsa-native and the C++ ML-DSA wrapper |
| `src/key_mldsa.cpp` | ML-DSA key type, seed derivation (`9360'` branch) |
| `src/script/interpreter.cpp`, `src/script/script.h` | Leaf `0xc4`, new opcodes, large-element fence |
| `src/policy/policy.cpp` | Standardness rules for hybrid spends |
| `src/deploymentinfo.cpp`, `src/consensus/params.h` | `MLDSA_HYBRID` deployment and activation |
| `src/script/descriptor.cpp`, `src/script/sign.cpp` | `mr()`, `hybrid`, `hybrid_multi`, `delayed` descriptors and signing |
| `src/psbt.cpp` | `p2mr` proprietary PSBT fields |
| `src/wallet/scriptpubkeyman.cpp`, `src/wallet/rpc/signmessage.cpp` | Wallet key custody rules, BIP-322 RPCs |
| `src/test/fuzz/mldsa.cpp`, `src/bench/hybrid_block.cpp` | Fuzz targets and worst-case block benchmark |
| `contrib/hybrid-vectors/` | Test-vector and fuzz-corpus generators |
| `test/functional/feature_p2mr_hybrid.py`, `wallet_p2mr_hybrid.py` | End-to-end tests |

## Documentation

- [Design spec](docs/superpowers/specs/2026-12-05-p2mr-hybrid-mldsa-design.md)
- Draft BIPs: [consensus](doc/bips/bip-hybrid-mldsa.md), [derivation](doc/bips/bip-hybrid-mldsa-derivation.md), [PSBT](doc/bips/bip-hybrid-mldsa-psbt.md), [descriptors](doc/bips/bip-hybrid-mldsa-descriptors.md)
- [Wallet guide, custody, benchmarks, working notes](doc/p2mr-hybrid-mldsa.md)
- Implementation plans and deferred items: [`docs/superpowers/plans/`](docs/superpowers/plans/)
- Upstream Bitcoin Core originals (README, CONTRIBUTING, SECURITY, templates): [`doc/upstream/`](doc/upstream/)

## Roadmap

Contributions to any item are welcome; see the open issues by tier label.

**Tier 1: before a public signet**
- [ ] Real libFuzzer + ASan/UBSan runs; new fuzz targets
- [ ] mldsa-native zeroization and constant-time check; AVX2/NEON backends
- [ ] Hardening flags for the C objects; cross-platform CI and Guix builds
- [ ] Deferred review items: BIP-322 prefixes, activation gate on non-wallet signing RPCs, parse-based `9360'` check
- [ ] Dedicated-seed generation command and mnemonic backup

**Tier 2: before upstream review**
- [ ] BIP-360 alignment (depth-0 rule, codepoints), BIP-460 witness v2 conflict, PSBT field numbers
- [ ] Measurements: low-end hardware, IBD, sigcache, mempool, compact blocks, RBF, TRUC, package relay
- [ ] Second implementation (rust-bitcoin) with shared vectors
- [ ] ML-DSA-65 and SLH-DSA options; miniscript
- [ ] Real address type and GUI; sweep and consolidation tooling
- [ ] HWI and PSBTv2; PKCS#11 reference signer tested with SoftHSM

**Tier 3: before any activation talk**
- [ ] Activation mechanism
- [ ] Ecosystem: indexers, explorers, libraries, hardware wallets, Lightning
- [ ] Exposed-coin policy (BIP-361 territory)
- [ ] Independent audits; long-running public signet

## How to contribute

Read [CONTRIBUTING.md](CONTRIBUTING.md). Look for issues labeled [`good first issue`](https://github.com/exocognosis/bitcoin-pq-hybrid/labels/good%20first%20issue) or `help wanted`, or start a conversation in [Discussions](https://github.com/exocognosis/bitcoin-pq-hybrid/discussions). Reviews, test vectors, benchmarks on other hardware and critiques of the design are as valuable as code. Security issues: see [SECURITY.md](SECURITY.md). All participants follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## FAQ

**Is this a new coin?** No. It is a research prototype of a proposed soft-fork rule set for Bitcoin. There is no token, no chain and no network.

**Can I use it on mainnet?** No. Mainnet never activates in this fork, and the wallet refuses hybrid operations before activation. Use regtest or a test network, with worthless coins.

**Why not SLH-DSA?** SLH-DSA (hash-based) has the most conservative assumptions but much larger signatures and slower signing. ML-DSA was chosen first for size and speed. SLH-DSA and ML-DSA-65 are roadmap options.

**Does it protect existing coins?** No. Only outputs sent to new P2MR hybrid scripts, after a real activation that does not exist, would benefit. Existing coins would need to be moved, and what to do about exposed coins is an open policy question.

## Acknowledgements

Thanks to the Bitcoin Core contributors, whose code this fork builds on; the BIP-360 authors; and the PQ Code Package for [mldsa-native](https://github.com/pq-code-package/mldsa-native). This is an unofficial fork and is not endorsed by any of them.

## License

MIT, inherited from Bitcoin Core. See [COPYING](COPYING).
