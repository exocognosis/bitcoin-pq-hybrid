# Hybrid ML-DSA Signatures for P2MR — Design

Date: 2026-12-05 · Status: draft for approval

## 1. Intent and why

Bitcoin's EC signatures (ECDSA, Schnorr) break under a large quantum computer. BIP-360 (merged Feb 2026, not activated) adds P2MR — a SegWit v2, Taproot-like output with **no key path** — but deliberately leaves the post-quantum signature scheme to a follow-on proposal.

This project is that follow-on, aimed at **institutional custodians and exchanges**:

- Add ML-DSA (NIST FIPS 204) signature checking to scripts inside P2MR.
- Ship standard **hybrid** templates: a spend needs a valid Schnorr signature **AND** a valid ML-DSA signature. This protects against quantum attacks (via ML-DSA) and against ML-DSA itself being broken or buggy (via Schnorr).
- Make it deployable by institutions: multisig, HSM-compatible signing, one-seed backup, PSBT/descriptor tooling, proof-of-reserves.

Differentiators vs. existing work: mandatory-hybrid templates; ML-DSA chosen for HSM/compliance fit (FIPS 204, CNSA 2.0, NIST IR 8547); custodian-first fixed templates.

Delivered as a fork of Bitcoin Core, running on regtest and a custom signet only, plus BIP-style specs.

## 2. Goals, non-goals, anti-goals

**Goals**
1. Consensus: new P2MR leaf version with `OP_CHECKSIG_MLDSA` and `OP_CHECKSIGADD_MLDSA`.
2. ML-DSA-44 (default) and ML-DSA-87 (CNSA 2.0) parameter sets.
3. Standard templates: single hybrid, k-of-n hybrid, hybrid + timelocked recovery.
4. One BIP32 seed backs up both EC and ML-DSA keys.
5. Wallet: descriptors, PSBT fields, signing, BIP-322 message signing for hybrid leaves.
6. Test vectors, Python reference implementation (in the functional test framework), fuzz targets.
7. BIP-style spec documents for each piece.

**Non-goals (this project)**
- Mainnet or public-testnet activation.
- SLH-DSA, Falcon, ML-DSA-65.
- Threshold/MPC ML-DSA.
- Witness discount changes for PQ data.
- Disabling or sunsetting EC-only spends (BIP-361 territory).
- Hardware-wallet firmware; HSM vendor integration; outreach to exchanges (separate adoption-kit project).

**Anti-goals (failure even if it works)**
- Any change that could activate on mainnet from this fork's default config.
- Any change to the meaning of existing outputs (P2PKH…P2TR) or existing P2MR leaf version `0xc0`.
- A standard template that can be spent with only one signature scheme.
- A design that only works with custom HSM firmware.

## 3. Constraints

- **Soft-fork only.** New rules attach to a previously-unknown P2MR leaf version (unknown leaf versions are anyone-can-spend today), so old nodes stay in consensus.
- **The 520-byte element limit.** Tapscript caps stack elements and pushes at 520 bytes. ML-DSA-44 pubkey = 1312 B, sig = 2420 B; ML-DSA-87 pubkey = 2592 B, sig = 4627 B. Relaxing this in leaf `0xc0` would be a hard fork, so the new leaf version is required (§5.1).
- **Depends on P2MR.** BIP-360 is merged but not activated; the fork must include a P2MR implementation.
- **Size.** A single-hybrid spend adds ~3.8 KB witness (~950 vB); ML-DSA-87 ~7.3 KB. Fees are a known adoption cost; no discount is requested.
- **No public-key derivation for ML-DSA.** There is no ML-DSA equivalent of BIP32 xpub derivation (§5.5).

## 4. Approaches considered

| | Approach | Trade-off | Outcome |
|---|---|---|---|
| A | New witness version with one fixed hybrid template | Simplest for custodians, but competes with P2MR for an output type and has no multisig/recovery | Rejected after review of BIP-360 |
| B | ML-DSA opcode in today's P2TR tapscript | Small change, but P2TR's EC key path stays quantum-breakable | Rejected: not quantum-safe |
| **C** | **ML-DSA opcodes in a new P2MR leaf version + standard hybrid templates** | Complements BIP-360, supports multisig/timelocks; depends on P2MR activating | **Chosen by the user** |

## 5. Design

### 5.1 New leaf version: "hybrid tapscript" `0xc4`

Valid only inside P2MR outputs. Semantics = BIP-342 tapscript, with these changes:
- **Large elements, tightly fenced.** Pushes and initial witness stack items may be up to **4,700 bytes** (fits ML-DSA-87 sig + sighash byte). An element larger than 520 bytes ("large element") may only be:
  - consumed by `OP_CHECKSIG_MLDSA` / `OP_CHECKSIGADD_MLDSA`,
  - moved without copying (`OP_DROP`, `OP_2DROP`, `OP_NIP`, `OP_SWAP`, `OP_2SWAP`, `OP_ROT`, `OP_2ROT`, `OP_ROLL`, `OP_TOALTSTACK`, `OP_FROMALTSTACK`), or
  - measured with `OP_SIZE`.
  Any other opcode that reads or copies a large element (`OP_DUP`, `OP_PICK`, `OP_SHA256`, `OP_EQUAL`, …) fails the script. This stops cheap hashing and stack-blowup attacks: a large element can be hashed or duplicated zero times.
- Two `OP_SUCCESSx` codepoints become:
  - `0xbf` → `OP_CHECKSIG_MLDSA`
  - `0xc0` → `OP_CHECKSIGADD_MLDSA`
- All other tapscript rules (including `OP_CHECKSIG`/`OP_CHECKSIGADD` for Schnorr, remaining `OP_SUCCESSx`) unchanged.

*Call (mine):* new leaf version rather than raising limits in `0xc0` — the only soft-fork-safe way past the 520-byte cap, and it confines the change to P2MR so nobody uses ML-DSA under P2TR believing it is quantum-safe.

### 5.2 Opcode semantics

Mirror BIP-342 `OP_CHECKSIG` / `OP_CHECKSIGADD`:

`OP_CHECKSIG_MLDSA`: pop `pubkey`, then `sig`.
- `pubkey` length 0 → fail.
- 1312 B → ML-DSA-44; 2592 B → ML-DSA-87.
- Any other length → unknown key type: signature check treated as success if `sig` non-empty (upgrade hook, as in BIP-342). Policy rejects.
- `sig` empty → push 0.
- `sig` non-empty → must be exactly the parameter set's signature length, optionally +1 sighash byte; must verify, else script fails (no silent false). Push 1.

`OP_CHECKSIGADD_MLDSA`: pop `pubkey`, `n`, `sig`; same checks; push `n+1` on valid non-empty sig, `n` on empty sig.

**Message signed:** BIP-342 tapscript signature message (BIP-341 `SigMsg` with `ext_flag = 1`, tapleaf hash, codesep position) as adapted for P2MR by BIP-360, with `key_version = 0x02` (binds the signature to the ML-DSA scheme; Schnorr keeps `0x00`). Sighash type byte rules identical to BIP-342.

**ML-DSA call:** FIPS 204 **pure** ML-DSA.Verify(pk, M = 32-byte sighash, ctx = `"BTC/P2MR/MLDSA/v1"`). Both hedged and deterministic signing produce valid signatures. Pure mode over a 32-byte message works with PKCS#11 v3.2 HSMs without custom firmware.

**Validation-weight budget:** reuse BIP-342's budget (50 + witness size). Each executed ML-DSA check with non-empty sig deducts a fixed cost. Initial proposal: 1,000 (44) / 2,000 (87); builder confirms by benchmark (portable build, no AVX2) so a block of worst-case ML-DSA spends validates no slower than a block of worst-case Schnorr spends. The signature's own bytes (≥2,420) pay into the budget, so a normal spend always fits.
*Call (mine):* if benchmarks miss the target, raise the per-check cost (up to the signature's own byte length, so a lone signature always still fits). Only if that still fails, drop ML-DSA-87 from this version. The project does not stop on this.

**Sighash coverage:** a hybrid spend is only as strong as its weakest signature's coverage. If the ML-DSA signature used `SIGHASH_NONE`, a quantum attacker who forged the Schnorr half could redirect outputs. So templates, descriptors and the wallet produce only `SIGHASH_DEFAULT`/`SIGHASH_ALL` for both signatures, and policy (§5.4) rejects anything else in `0xc4` leaves. Consensus stays general.

### 5.3 Standard templates

The opcodes are general at consensus level; the **hybrid requirement is enforced by standard templates, descriptors and wallet policy**, not consensus. *Call (mine), flagged for the user:* consensus-level "must have both" is awkward in a script system and would leave dead weight once EC is fully broken; templates give the same guarantee to everyone who uses them.

**Never a single-leaf tree.** BIP-360 (v0.12.0, deliberate rule with a test vector) makes a depth-0 P2MR spend succeed *without executing the leaf*: anyone who knows the script can spend it. So T1 and T2 always sit at depth 1 next to a fixed, provably unspendable sibling: the leaf-version `0xc0` leaf whose script is `OP_RETURN` (auditors can recompute its leaf hash). Cost: +32 bytes witness (8 vB). Never use an unknown leaf version as the sibling (those succeed). Wallets, descriptors and the custodian guide must reject single-leaf hybrid trees; depth-0 P2MR spends are non-standard. *Call (mine).*

- **T1 — single hybrid**
  `<ec_xonly> OP_CHECKSIGVERIFY <mldsa_pk> OP_CHECKSIG_MLDSA`
- **T2 — k-of-n hybrid**
  `<ec_1> OP_CHECKSIG <ec_2> OP_CHECKSIGADD … <k> OP_NUMEQUALVERIFY <pq_1> OP_CHECKSIG_MLDSA <pq_2> OP_CHECKSIGADD_MLDSA … <k> OP_NUMEQUAL`
  Needs k EC and k PQ signatures. The EC side may instead be one MuSig2/FROST aggregate key (`<agg> OP_CHECKSIGVERIFY`).
  *Call (mine):* EC and PQ quorums are counted separately (signer pairing not enforced) — security needs both quorums broken; per-signer pairing costs much more script.
- **T3 — hybrid with recovery**
  P2MR tree with leaf A = T1 or T2, leaf B = `<delay> OP_CHECKSEQUENCEVERIFY OP_DROP` + T1/T2 over recovery keys.

### 5.4 Policy (mempool)

- Bitcoin Core's 80-byte tapscript witness-item rule (`MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE`) is replaced for `0xc4` leaves: a witness item over 80 bytes is standard only if its length is an ML-DSA signature length (2420/2421, 4627/4628). A script push over 80 bytes is standard only if it is an ML-DSA pubkey (1312/2592). Nothing else large is relayed.
- Every ML-DSA pubkey must be 1312 or 2592 B; unknown-length pubkeys and remaining `OP_SUCCESSx` stay non-standard.
- Schnorr and ML-DSA signatures in `0xc4` leaves must use `SIGHASH_DEFAULT` or `SIGHASH_ALL`.
- Standard templates are not required by policy (users may write other scripts), but wallet/descriptor tooling only produces T1–T3.

### 5.5 Key derivation and deposit addresses

**One seed:** ML-DSA keys come from the same BIP32 seed. For a hardened BIP32 path P, `ξ = TaggedHash("MLDSA/seed", privkey(P) ‖ param_byte)`, then `ML-DSA.KeyGen_internal(ξ)`. The PQ purpose is `MLDSA_BIP32_PURPOSE = 9360` (provisional, not yet registered): paths are `m/9360'/...` and every step is hardened, so `privkey(P)` is always a hardened child. `param_byte` is `0x2c` for ML-DSA-44 and `0x57` for ML-DSA-87 (domain-separating the two parameter sets). `TaggedHash` is the BIP-340 construction. Production signing is hedged (32 fresh bytes from `GetStrongRandBytes` as FIPS 204 `rnd`); deterministic signing is for tests only.

**No xpub derivation for ML-DSA.** Watch-only systems cannot derive new ML-DSA pubkeys. Deposit-address scheme for exchanges:
- one ML-DSA key per account (exported once to the watch-only system),
- a fresh EC key per address from the normal xpub,
- each address has a distinct leaf, so addresses stay unique on chain.

ML-DSA is stateless, so key reuse is safe. Cost: spends from the same account are linkable once spent. Documented as a privacy trade-off.

**Two custody modes, both supported.** *Call (mine), flagged for the user:*
- **Seed mode** (software wallets, MPC/multisig custody): one-seed backup as above.
- **HSM-native mode** (keys generated inside a PKCS#11 HSM, never exported): ML-DSA keys are backed up with the HSM's own key-backup mechanism, not the seed. Descriptors accept raw ML-DSA pubkeys without a derivation path. This keeps "no custom HSM firmware" and FIPS key-handling rules intact.

**Rulings (wallet round, R12/R13).**
- EC keys in `mr()` must be account-level and never use the `9360'` branch or the ML-DSA root key.
- **Threat model (R13):** the one-seed backup is quantum-safe only if the master xpub (or any ancestor xpub of the `9360'` branch) never appears in plaintext in wallet files, descriptor exports, watch-only setups or auditor handoffs. An encrypted wallet file still contains public data and remains sensitive. The wallet enforces Rule A (descriptor parser) and Rule B (hybrid descriptors only in a wallet that never exposed the root: use a blank wallet; `createwalletdescriptor` and `addhdkey` refuse protected roots). Strongest option: HSM-native mode.
- **Custody decision (§5.5): Decided by the user: dedicated ML-DSA master seed is the default for institutions.** Ranking: (1) HSM-native, strongest; (2) dedicated ML-DSA master seed, DEFAULT (a BIP 32 master used only for `9360h/...` keys, separate from the EC master; cost: two backups, and losing the ML-DSA master backup makes hybrid outputs unspendable); (3) one-seed mode, allowed but not recommended, quantum-safe only under the R13 condition. No code change: the ML-DSA key's xprv in `mr()` may be a different master than the EC account key; Rules A/B still apply.
- Wallet persistence: `ξ` and root data are stored in an encrypted seed record; `listdescriptors private=true` re-renders the xprv form, or refuses with "use backupwallet" if the root data is missing. HSM-native (hex) keys export as hex.
- No new address type: use `importdescriptors` (non-active, ranged EC + fixed PQ) with `deriveaddresses`/`listdescriptors`.

### 5.6 Wallet and tooling

- **Descriptors:** `mr(...)` for P2MR if BIP-360 doesn't define one; fragments `mldsa(KEY)`, `hybrid(EC, PQ)`, `hybrid_multi(k, EC…, PQ…)`, and recovery trees via the normal tree syntax. PQ KEY = hex pubkey or key origin `[fp/path]` + param set.
- **PSBT:** new input/output fields for ML-DSA pubkey derivation, ML-DSA partial signatures (keyed by leaf hash + pubkey hash), and leaf version `0xc4` scripts.
- **Bitcoin Core wallet:** import/create hybrid descriptors, derive keys per §5.5, sign, finalize. External signers work through PSBT.
- **BIP-322:** message signing/verification for P2MR hybrid leaves (for proof-of-reserves).

**Rulings (wallet round).**
- Never a single-leaf hybrid tree (BIP-360 v0.12.0 depth-0 anyone-can-spend): `mr()` adds the `OP_RETURN` sibling. Safe CSV delays only (1..65535 blocks or 512-s units; bit 31 and ignored bits rejected). `hybrid_multi` allows at most 20 key pairs; duplicate keys are rejected.
- **Activation gate (R12):** before MLDSA_HYBRID is active P2MR outputs are anyone-can-spend, so the wallet refuses to import hybrid descriptors, select P2MR coins or sign. Mainnet never activates in this fork.
- **PSBT:** proprietary identifier `p2mr` (`0xFC`), subtypes `0x00` ML-DSA signature, `0x01` ML-DSA key origin, `0x02` input leaf script, `0x03` output leaf script. This fork owns the identifier; foreign `p2mr` records with other layouts are rejected. Leaf scripts that do not commit to the known UTXO are pruned. P2MR inputs require SIGHASH_DEFAULT.
- **BIP-322:** `signmessagebip322`/`verifymessagebip322`. Signatures are emitted without the BIP-322 v2.1 `smp`/`ful`/`pof` prefix (known interop limitation). A proof with only one of the two signatures is invalid.
- **Fees:** hybrid inputs are sized to the largest leaf the wallet can sign (overpay possible, never underpay); `mr()` is treated as non-segwit in one size path (small overestimate).
- Specs: `doc/bips/bip-hybrid-mldsa-{derivation,psbt,descriptors}.md`; guide `doc/p2mr-hybrid-mldsa.md`.

### 5.7 Activation and networks

- This fork uses **buried deployments** for both P2MR and `MLDSA_HYBRID` (BIP9 can't express "requires P2MR"). Rule: MLDSA height ≥ P2MR height.
- regtest: heights set with `-testactivationheight=p2mr@h1,mldsa_hybrid@h2` (default: both at 1).
- Custom signet: fixed heights in chainparams.
- mainnet / testnet4: never active (height = max int).
- A real activation mechanism is a later, mainnet-facing proposal, out of scope.

**Compatibility with BIP-360 work.** *Call (mine):* P2MR follows the BIP-360 text and its reference code and test vectors where they exist. Leaf version `0xc4`, opcodes `0xbf`/`0xc0` and `key_version = 0x02` must be checked against BIP-360 and other live opcode proposals (OP_CAT, CSFS, CTV…) before coding, and changed if they collide.

### 5.8 Cryptography library

Vendor **mldsa-native** (PQ Code Package; C, constant-time, CBMC proofs, permissive license) as a git subtree, like `secp256k1`. ML-DSA-44 and ML-DSA-87 builds only. *Call (mine):* best-audited portable C option; PQClean is the fallback.

### 5.9 Testing

- Unit tests: opcodes, element-size rules, budget, sighash with `key_version = 0x02`.
- Python reference ML-DSA in the functional test framework (for signing in tests; also the reference implementation).
- Functional tests: T1–T3 spends, failure cases (bad sig, wrong size, missing either signature), activation boundary, policy.
- Published JSON test vectors (valid/invalid spends, key derivation, sighash).
- Fuzz targets: opcode evaluation, ML-DSA verify wrapper, PSBT parsing.
- Benchmarks: ML-DSA verify vs Schnorr verify; worst-case block validation time.

### 5.10 Spec documents

BIP-style drafts: (1) leaf version `0xc4` + opcodes, (2) ML-DSA key derivation, (3) PSBT fields, (4) descriptor fragments.

## 6. Decided by the user

- Fork Bitcoin Core; hybrid EC + ML-DSA; aim at exchanges/custodians.
- Build on BIP-360 P2MR: `OP_CHECKSIG_MLDSA` in P2MR scripts + a standard Schnorr-AND-ML-DSA leaf as the custodian template.
- Include institutional items 1–8 (multisig, 44+87, HSM-compatible signing, one-seed backup, PSBT/descriptors, templates, BIP-322, vectors/fuzzing). Adoption kit deferred.

## 7. Left to the builder

- Which Bitcoin Core release to fork from; how to get a P2MR implementation (port the BIP-360 authors' reference implementation or implement from the BIP text).
- Exact validation-budget costs (from benchmarks).
- PSBT field type numbers, descriptor key-expression encoding, BIP32 purpose number.
- Code layout, test organisation, signet parameters.
