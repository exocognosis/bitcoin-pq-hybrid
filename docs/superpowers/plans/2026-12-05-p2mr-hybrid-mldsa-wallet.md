# Hybrid ML-DSA for P2MR — Plan 2: Keys, Descriptors, Signing, PSBT, Wallet, BIP-322

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Bitcoin Core descriptor wallet that can receive to and spend from hybrid P2MR templates T1–T3, co-sign via PSBT (including external/HSM ML-DSA signers), and sign/verify BIP-322 messages for proof of reserves.

**Architecture:** ML-DSA keys come from a hardened BIP32 private key via a tagged hash (seed mode) or are supplied as raw public keys (HSM-native mode). New descriptor fragments (`mr`, `hybrid`, `hybrid_multi`, `hk`, `delayed`, `mldsa44`, `mldsa87`) expand to P2MR trees and fill a signing provider. A hybrid-template matcher drives a P2MR signer in `sign.cpp`. PSBT carries ML-DSA data in a proprietary namespace. BIP-322 is implemented generically on top of `ProduceSignature`.

**Tech Stack:** C++20 (Bitcoin Core v32.1 fork), mldsa-native, Python functional tests.

**Spec:** `docs/superpowers/specs/2026-12-05-p2mr-hybrid-mldsa-design.md` (§5.3, §5.5, §5.6, §5.10). Builds on Plan 1 (`docs/superpowers/plans/2026-12-05-p2mr-hybrid-mldsa-consensus.md`), already merged on this branch.

## Global Constraints

- Plan 1 constants are fixed: leaf `0xc4`; `OP_CHECKSIG_MLDSA = 0xbf`, `OP_CHECKSIGADD_MLDSA = 0xc0`; ML-DSA-44 pk 1312 / sig 2420; ML-DSA-87 pk 2592 / sig 4627; `MLDSA_KEY_VERSION = 0x02`; ctx `"BTC/P2MR/MLDSA/v1"`.
- **Never a single-leaf hybrid tree.** Any `mr()` with exactly one leaf automatically gets the unspendable sibling (leaf version `0xc0`, script `OP_RETURN`) appended, so the tree has depth 1. No API produces a depth-0 P2MR output.
- Seed derivation (seed mode): `ξ = TaggedHash("MLDSA/seed")(privkey32(P) ‖ param_byte)`, `param_byte = 0x2c` (ML-DSA-44) or `0x57` (ML-DSA-87); keys via FIPS 204 `ML-DSA.KeyGen_internal(ξ)`. Every step of P must be hardened. Conventional path: `m/9360'/coin_type'/account'` (`MLDSA_BIP32_PURPOSE = 9360`, provisional — recorded in spec).
- ML-DSA key expressions are never ranged and never derived from an xpub (no public derivation exists). Public descriptor form shows them as hex pubkeys with origin.
- Wallet-produced ML-DSA and Schnorr signatures in `0xc4` leaves use `SIGHASH_DEFAULT` only.
- Production ML-DSA signing is hedged (`rnd` = 32 bytes from `GetStrongRandBytes`); deterministic signing only in tests.
- ML-DSA secret keys live in `secure_allocator` memory and are cleansed with `memory_cleanse`.
- Wallet/PSBT self-verification uses `WALLET_SCRIPT_VERIFY_FLAGS = STANDARD_SCRIPT_VERIFY_FLAGS | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_MLDSA_HYBRID | SCRIPT_VERIFY_HYBRID_STANDARD_SIGHASH` (activation-independent, since it checks our own signatures).
- PSBT proprietary identifier: `"p2mr"` (type `0xFC`). Subtypes: `0x00` IN_MLDSA_SIG (keydata `leaf_hash32 ‖ SHA256(pq_pk)`, value sig), `0x01` IN_MLDSA_DERIVATION (keydata `pq_pk`, value `param_byte ‖ fingerprint4 ‖ path`), `0x02` IN_P2MR_LEAF_SCRIPT (keydata control block, value `script ‖ leaf_version`), `0x03` OUT_P2MR_LEAF_SCRIPT (same layout, for change outputs). Schnorr sigs in P2MR leaves reuse `PSBT_IN_TAP_SCRIPT_SIG` (leaf hash already commits to the leaf version).
- BIP-322: message hash = `TaggedHash("BIP0322-signed-message")`; to_spend/to_sign exactly as BIP-322; verify flags = `WALLET_SCRIPT_VERIFY_FLAGS`.
- Existing behaviour of all non-P2MR descriptors, PSBT fields, wallet flows and `signmessage`/`verifymessage` is unchanged.

## Review Focus

1. **Ranged or xpub-derived ML-DSA key in a descriptor** (`mldsa44(xpub/0/*)`, `mldsa44(xprv/1/*)`, unhardened path) → parse error naming the rule; never a silently different key. Tests in Task 4.
2. **Wallet holds only some T2 keys** → `walletprocesspsbt` returns `complete=false` with its partial sigs; a second wallet completes it; `finalizepsbt` succeeds. Test in Task 6.
3. **Descriptor address equals the Python template address** for the same keys (T1 auto-sibling, T2, T3), cross-checking C++ against `test_framework/hybrid.py`. Test in Task 4 (unit vector from Python) and Task 6.
4. **Fee estimation for hybrid inputs** → after signing, the actual feerate ≥ the requested feerate (dummy sizes not underestimated), including ML-DSA-87. Test in Task 6.
5. **BIP-322 proof with only one signature** (Schnorr-only or ML-DSA-only witness for a T1 address) → `verifymessagebip322` returns false. Test in Task 7.

---

### Task 1: ML-DSA keygen, signing and seed derivation

**Files:** Modify `src/crypto/mldsa.{h,cpp}`; Create `src/key_mldsa.{h,cpp}`; Test `src/test/mldsa_tests.cpp`, `src/test/key_mldsa_tests.cpp`; data `src/test/data/mldsa_seed_vectors.json`; Python `test/functional/test_framework/hybrid.py` (add `derive_mldsa_seed`).

**Interfaces — Produces:**
- `mldsa::SecretKey` = `std::vector<unsigned char, secure_allocator<unsigned char>>`.
- `bool mldsa::KeyGenFromSeed(ParamSet, std::span<const unsigned char,32> xi, std::vector<unsigned char>& pk_out, SecretKey& sk_out)`.
- `bool mldsa::Sign(ParamSet, const SecretKey& sk, const uint256& msg, std::vector<unsigned char>& sig_out, std::optional<std::array<unsigned char,32>> rnd = std::nullopt)` — nullopt → hedged via `GetStrongRandBytes`; pure ML-DSA with fixed ctx.
- `class CMLDSAKey` (`src/key_mldsa.h`): `static std::optional<CMLDSAKey> FromBIP32(const CKey& hardened_child, mldsa::ParamSet)`, `ParamSet GetParamSet()`, `const std::vector<unsigned char>& GetPubKey()`, `bool Sign(const uint256& msg, std::vector<unsigned char>& sig, std::optional<std::array<unsigned char,32>> rnd = std::nullopt) const`. Destructor cleanses.
- `uint256 DeriveMLDSASeed(const CKey&, mldsa::ParamSet)`; constants `MLDSA_BIP32_PURPOSE = 9360`, `MLDSA_PARAM_BYTE_44 = 0x2c`, `MLDSA_PARAM_BYTE_87 = 0x57`.

- [ ] **Step 1: Failing tests:** `keygen_matches_signfortest` (KeyGenFromSeed(seed) pk == SignForTest pk for the same seed); `sign_verify_hedged` (two hedged sigs differ, both verify); `sign_deterministic_matches_python` (rnd zero → equals `mldsa_python_vectors.json`); `seed_vectors` (privkey + param → ξ and pk match `mldsa_seed_vectors.json`, generated by `hybrid.derive_mldsa_seed` in Python); `secret_cleansed` (CMLDSAKey move-from leaves empty sk).
- [ ] **Step 2: Run** `build/bin/test_bitcoin -t mldsa_tests,key_mldsa_tests` → FAIL. **Step 3:** implement. **Step 4:** → PASS; full `ctest` → PASS.
- [ ] **Step 5: Commit** `crypto: ML-DSA keygen, hedged signing and BIP32 seed derivation`. Record purpose/param bytes in spec §5.5.

### Task 2: Signing provider data and hybrid template matcher

**Files:** Modify `src/script/signingprovider.{h,cpp}`; Create `src/script/hybrid_template.{h,cpp}`; Test `src/test/hybrid_template_tests.cpp`.

**Interfaces — Produces:**
- `struct HybridTemplate { int k; std::vector<XOnlyPubKey> ec_keys; std::vector<std::vector<unsigned char>> pq_keys; std::optional<uint32_t> csv_delay; }` — `ec_keys.size() == pq_keys.size()` for multi; `k == 1`, one of each for T1.
- `std::optional<HybridTemplate> MatchHybridLeaf(const CScript&)` and `CScript BuildHybridLeaf(const HybridTemplate&)` (round-trip exact; byte layout per spec §5.3; delay prefix `<delay> OP_CHECKSEQUENCEVERIFY OP_DROP`).
- `const CScript& UnspendableSiblingScript()` (`OP_RETURN`, leaf version `0xc0`).
- `struct P2MRSpendData { uint256 merkle_root; std::map<std::pair<std::vector<unsigned char>,int>, std::set<std::vector<unsigned char>, ShortestVectorFirstComparator>> scripts; }` (script+leaf version → control blocks).
- `SigningProvider` virtuals: `bool GetP2MRSpendData(const uint256& program, P2MRSpendData&) const`, `bool GetMLDSAKey(const uint256& pq_pk_hash, CMLDSAKey&) const`, `bool GetMLDSAKeyOrigin(const std::vector<unsigned char>& pq_pk, KeyOriginInfo&) const`; `FlatSigningProvider` maps `p2mr_spends`, `mldsa_keys`, `mldsa_origins`; `Merge` and `HidingSigningProvider` updated (hide keys/origins per flags).

- [ ] **Step 1: Failing tests:** match/build round trip for T1-44, T1-87, T2 2-of-3, delayed T2; reject: mismatched counts, k=0, k>n, wrong opcode order, Schnorr key not 32 B, PQ key wrong size; byte-equality of `BuildHybridLeaf` with Python `hybrid.t1_script/t2_script` via a small JSON vector; FlatSigningProvider Merge keeps both maps; HidingSigningProvider hides ML-DSA secrets.
- [ ] **Step 2–4:** FAIL → implement → PASS (+ full ctest).
- [ ] **Step 5: Commit** `script: hybrid template matcher and P2MR signing-provider data`.

### Task 3: P2MR signer and signature creators

**Files:** Modify `src/script/sign.{h,cpp}`, `src/policy/policy.h` (add `WALLET_SCRIPT_VERIFY_FLAGS`); Test `src/test/script_p2mr_sign_tests.cpp`.

**Interfaces:**
- Consumes: Task 1 `CMLDSAKey`; Task 2 provider methods and matcher.
- Produces: `BaseSignatureCreator::CreateMLDSASig(const SigningProvider&, std::vector<unsigned char>& sig, const std::vector<unsigned char>& pq_pk, const uint256& leaf_hash, SigVersion) const`; `MutableTransactionSignatureCreator` supports `SigVersion::HYBRID_TAPSCRIPT` (Schnorr key_version 0x00, ML-DSA 0x02); `SignatureData::mldsa_script_sigs` (map `(leaf_hash, SHA256(pq_pk))` → sig) and `p2mr_spenddata`; `SignStep` handles `WITNESS_V2_P2MR` via `static bool SignP2MR(...)`; dummy creators emit ML-DSA dummies of exact size (2420 / 4627) — `DUMMY_SIGNATURE_CREATOR` and `DUMMY_MAXIMUM_SIGNATURE_CREATOR`.
- Leaf choice in `SignP2MR`: try `0xc4` leaves; prefer a leaf without `csv_delay`; use a delayed leaf only if the input's `nSequence` satisfies it; among completable leaves choose smallest witness. Never select the unspendable sibling. Partial signing: record whatever sigs we can make in `SignatureData` and return false if incomplete.

- [ ] **Step 1: Failing tests:** sign + `VerifyScript(WALLET_SCRIPT_VERIFY_FLAGS)` passes for T1-44, T1-87, T2 2-of-3 (provider with exactly 2 key pairs), T3 primary; T3 recovery when nSequence ≥ delay and refused when lower; provider with 1 of 2 needed keys → returns false and `SignatureData` holds the partial sigs; merging two partial `SignatureData` → complete; dummy-signed witness size == real witness size ± 1 (sighash byte) for each template; sibling leaf never selected.
- [ ] **Step 2–4:** FAIL → implement → PASS (+ full ctest; Plan 1 tests unaffected).
- [ ] **Step 5: Commit** `sign: P2MR hybrid leaf signing with ML-DSA`.

### Task 4: Descriptors

**Files:** Modify `src/script/descriptor.{h,cpp}`; Test `src/test/descriptor_tests.cpp`; data `src/test/data/hybrid_descriptor_vectors.json` (from Python).

**Interfaces:**
- Grammar (new, only inside `mr()`):
  - `mr(TREE)` — TREE like `tr()`'s script tree (`{A,B}` nesting); leaves are the fragments below; single leaf → sibling auto-appended.
  - `hybrid(EC, PQ)` → T1. `hybrid_multi(k, hk(EC,PQ), hk(EC,PQ), …)` → T2 (EC side as separate CHECKSIG/CHECKSIGADD list, PQ side likewise, per spec §5.3). `delayed(N, LEAF)` → prefix CSV delay (T3 recovery leaf).
  - EC = any existing x-only key expression valid in `tr()` (ranged allowed). PQ = `mldsa44(K)` / `mldsa87(K)`, K = hex pubkey of exact size, optionally with `[fp/path]` origin, or an xprv with fully hardened path (private only).
- Produces: `class MRDescriptor`, `class MLDSAPubkeyProvider` (non-ranged; `GetPubKey`, `GetPrivKey → CMLDSAKey`, `ToString(PUBLIC)` → `[origin]hex`), `ParseScriptContext::P2MR`; `InferDescriptor` returns `mr(...)` when the provider has `P2MRSpendData` with matching hybrid leaves, else `addr()`.
- Errors (exact strings in tests): "mldsa keys cannot be ranged", "mldsa keys require a hardened private derivation path", "mldsa key has wrong size for mldsa44", "hybrid_multi key pairs must have k between 1 and n".

- [ ] **Step 1: Failing tests:** parse/expand/`ToString` round trip (public and private) for T1, T2, T3 (`mr({hybrid_multi(2,…),delayed(144,hybrid_multi(2,…))})`); ranged EC + fixed PQ yields distinct addresses per index (deposit scheme); expanded scriptPubKey/address equals `hybrid_descriptor_vectors.json` (generated by Python `hybrid.t1_tree/t2_tree/t3_tree`); single-leaf `mr(hybrid(…))` has depth-1 control block; all four error strings; `mldsa44(xpub…)` and `mldsa44(xprv…/0/*)` rejected (Review Focus 1); checksum stable.
- [ ] **Step 2–4:** FAIL → implement → PASS (+ full ctest).
- [ ] **Step 5: Commit** `descriptor: mr(), hybrid(), hybrid_multi(), delayed(), mldsa44/87()`.

### Task 5: PSBT fields

**Files:** Modify `src/psbt.{h,cpp}`, `src/node/psbt.cpp`, `src/rpc/rawtransaction.cpp` (`decodepsbt` output), `src/wallet/feebumper.cpp`, `src/script/sign.cpp` (flags), `src/psbt.cpp:580-582` (flags); Test `src/test/psbt_p2mr_tests.cpp`, `test/functional/rpc_psbt.py` (append cases).

**Interfaces:** `PSBTInput` gains `m_mldsa_sigs` (map `(uint256 leaf_hash, uint256 pq_pk_hash)` → sig), `m_mldsa_derivations` (map pq_pk → `(param_byte, KeyOriginInfo)`), `m_p2mr_leaf_scripts` (map control block → `(script, leaf_version)`); `PSBTOutput` gains `m_p2mr_leaf_scripts`. Stored under proprietary `"p2mr"` subtypes 0x00–0x03 (Global Constraints). `FillSignatureData`/`FromSignatureData` and `Merge` handle them. `decodepsbt` shows `mldsa_script_sigs`, `mldsa_bip32_derivs`, `p2mr_leaf_scripts`. All self-verification in sign.cpp, psbt.cpp, node/psbt.cpp and feebumper.cpp uses `WALLET_SCRIPT_VERIFY_FLAGS` for P2MR inputs (other inputs unchanged).

- [ ] **Step 1: Failing tests:** serialize → deserialize round trip byte-exact; unknown proprietary subtypes preserved untouched; Merge of two PSBTs each with one ML-DSA sig keeps both; `SignPSBTInput` + `FinalizePSBT` complete a T1 spend from a provider; a PSBT with a Schnorr-only T1 input does not finalize; non-P2MR PSBT round trip byte-identical to before (regression).
- [ ] **Step 2–4:** FAIL → implement → PASS (+ full ctest, `rpc_psbt.py`).
- [ ] **Step 5: Commit** `psbt: proprietary p2mr fields for ML-DSA signatures, derivations and leaf scripts`.

### Task 6: Wallet integration and end-to-end wallet tests

**Files:** Modify `src/wallet/scriptpubkeyman.{h,cpp}` (signing provider exposes ML-DSA keys derived from descriptor xprvs; `FillPSBT` adds derivations + leaf scripts), `src/wallet/spend.cpp` (dummy sizes), `src/wallet/rpc/*` only if needed; Create `test/functional/wallet_p2mr_hybrid.py`; register in `test_runner.py`.

**Interfaces:** Consumes Tasks 1–5. No new RPCs: use `importdescriptors`, `getnewaddress`/`deriveaddresses`, `send`, `walletcreatefundedpsbt`, `walletprocesspsbt`, `combinepsbt`, `finalizepsbt`, `bumpfee`, `listdescriptors`.

- [ ] **Step 1: Write `wallet_p2mr_hybrid.py`** (regtest, both deployments active):
  - Seed mode T1-44 and T1-87: import private `mr(hybrid(…))`, receive, `send` out; tx confirmed; `listdescriptors` (public) shows hex ML-DSA key with origin, no xprv.
  - Deposit scheme: ranged EC + fixed PQ → 5 distinct addresses; all spendable.
  - T2 2-of-3 across 3 wallets: PSBT round trip; wallet A alone → `complete=false`; A+B → complete; finalize + broadcast (Review Focus 2).
  - T3: primary spend; recovery spend only after CSV delay (rejected before).
  - HSM-native mode: watch-only wallet with public descriptor (hex PQ key); Python plays the HSM: reads PSBT, signs ML-DSA with `test_framework.mldsa`, writes proprietary field; wallet signs Schnorr; finalize + broadcast.
  - Fee: for each template and ML-DSA-87, actual feerate ≥ requested (Review Focus 4); `bumpfee` works on a hybrid spend.
  - Address cross-check: descriptor addresses equal Python `hybrid` tree addresses (Review Focus 3).
  - Safety: importing a descriptor never yields a depth-0 tree (check control block length 33 on spends).
- [ ] **Step 2: Run** → FAIL. **Step 3:** implement wallet pieces. **Step 4:** `build/test/functional/test_runner.py wallet_p2mr_hybrid.py wallet_taproot.py rpc_psbt.py wallet_bumpfee.py` → PASS; full ctest → PASS.
- [ ] **Step 5: Commit** `wallet: receive and spend hybrid P2MR outputs`.

### Task 7: BIP-322 message signing

**Files:** Create `src/common/bip322.{h,cpp}`; Modify `src/wallet/rpc/signmessage.cpp` (new RPC `signmessagebip322`), `src/rpc/signmessage.cpp` (new RPC `verifymessagebip322`), CMake lists; Test `src/test/bip322_tests.cpp` (BIP-322 published vectors for P2WPKH + our P2MR vectors), `test/functional/wallet_p2mr_hybrid.py` (append) .

**Interfaces:** `uint256 BIP322MessageHash(std::string_view msg)`; `CMutableTransaction BIP322ToSpend(const uint256& msg_hash, const CScript& spk)`; `CMutableTransaction BIP322ToSign(const CMutableTransaction& to_spend, const CScriptWitness& witness)`; `enum class BIP322Result { VALID, INVALID, INCONCLUSIVE }`; `BIP322Result BIP322Verify(const CScript& spk, std::string_view msg, const std::string& sig_base64)` (simple format = witness only; full format = whole to_sign tx); `bool BIP322Sign(const SigningProvider&, const CScript& spk, std::string_view msg, std::string& sig_base64_out)` via `ProduceSignature`. RPCs: `signmessagebip322 address message` → base64; `verifymessagebip322 address signature message` → bool. Existing `signmessage`/`verifymessage` untouched.

- [ ] **Step 1: Failing tests:** BIP-322 published test vectors (message hash for "" and "Hello World"; P2WPKH simple signatures verify); P2MR T1/T2 sign→verify round trip; tampered message → INVALID; T1 witness with only Schnorr or only ML-DSA → INVALID (Review Focus 5); functional: `signmessagebip322` on a hybrid address, verified by a node without the wallet.
- [ ] **Step 2–4:** FAIL → implement → PASS (+ full ctest).
- [ ] **Step 5: Commit** `rpc: BIP-322 message signing and verification`.

### Task 8: Spec documents and user guide

**Files:** Create `doc/bips/bip-hybrid-mldsa-derivation.md`, `doc/bips/bip-hybrid-mldsa-psbt.md`, `doc/bips/bip-hybrid-mldsa-descriptors.md`; Modify `doc/p2mr-hybrid-mldsa.md` (wallet how-to: seed mode, deposit scheme, multisig PSBT flow, HSM-native flow, BIP-322 proofs); update spec §5.5–5.6 with any rulings.

- [ ] **Step 1:** Write each draft (Status Draft, Author TBD, no personal data) with exact constants from Global Constraints and test-vector references (seed vectors, descriptor vectors, PSBT round-trip vectors exported by a test).
- [ ] **Step 2:** Add a doc-consistency unit test `hybrid_doc_constants` that greps the three drafts for each constant (purpose, param bytes, PSBT subtypes, identifier) and fails on mismatch.
- [ ] **Step 3:** Run it → PASS. **Step 4: Commit** `doc: derivation, PSBT and descriptor drafts plus wallet guide`.
