# Hybrid ML-DSA for P2MR — Plan 1: Consensus, Policy, Tests

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Bitcoin Core fork where P2MR outputs can use a new leaf version `0xc4` containing `OP_CHECKSIG_MLDSA`/`OP_CHECKSIGADD_MLDSA`, with relay policy, a Python reference implementation, functional tests for templates T1–T3, fuzz targets, benchmarks and published test vectors. Regtest/custom signet only.

**Architecture:** P2MR (BIP-360) is added first as a buried deployment. ML-DSA verification is a thin C++ wrapper over vendored mldsa-native. The interpreter gets a new `SigVersion::HYBRID_TAPSCRIPT` that reuses tapscript execution with a raised-but-fenced element limit and two new opcodes. Policy gets a separate witness check for `0xc4` leaves.

**Tech Stack:** C++20 / CMake (Bitcoin Core), mldsa-native (git subtree), Python 3 functional test framework.

**Spec:** `docs/superpowers/specs/2026-12-05-p2mr-hybrid-mldsa-design.md`

**Out of scope (Plan 2):** BIP32-based ML-DSA key derivation, HSM-native mode, descriptors, PSBT fields, Bitcoin Core wallet signing, BIP-322.

## Global Constraints

- Mainnet and testnet4: P2MR and MLDSA_HYBRID heights = `std::numeric_limits<int>::max()` (never active).
- MLDSA_HYBRID height ≥ P2MR height (assert in chainparams and `-testactivationheight` parsing).
- Existing leaf version `0xc0` and all pre-existing output types: behaviour byte-for-byte unchanged.
- Constants (exact):
  - `LEAF_VERSION_HYBRID = 0xc4`
  - `OP_CHECKSIG_MLDSA = 0xbf`, `OP_CHECKSIGADD_MLDSA = 0xc0`
  - `MLDSA44_PUBKEY_SIZE = 1312`, `MLDSA44_SIG_SIZE = 2420`
  - `MLDSA87_PUBKEY_SIZE = 2592`, `MLDSA87_SIG_SIZE = 4627`
  - `MAX_HYBRID_ELEMENT_SIZE = 4700` (large element = size > 520)
  - `MLDSA_KEY_VERSION = 0x02`
  - `MLDSA_CONTEXT = "BTC/P2MR/MLDSA/v1"` (FIPS 204 pure ML-DSA ctx)
  - `VALIDATION_WEIGHT_PER_MLDSA44_SIGOP = 1000`, `VALIDATION_WEIGHT_PER_MLDSA87_SIGOP = 2000` (initial; Task 9 may raise, never above the sig size)
- ML-DSA verify is FIPS 204 **pure** mode, message = 32-byte sighash.
- Policy: in `0xc4` leaves, witness items > 80 B standard only if length ∈ {2420, 2421, 4627, 4628}; script pushes > 80 B standard only if length ∈ {1312, 2592}; both signature kinds must be `SIGHASH_DEFAULT` (no byte) or `SIGHASH_ALL` (0x01).
- No consensus rule forces "both schemes"; that is template-level.

## Review Focus

1. **Explicit sighash byte 0x00 on an ML-DSA sig** (2421 B ending in 0x00) → invalid, as in BIP-341. Test in Task 5.
2. **Leaf version `0xc4` inside a P2TR output** → still unknown-leaf (anyone-can-spend) semantics, opcodes not interpreted. Test in Task 4.
3. **Large element moved via `OP_TOALTSTACK`/`OP_FROMALTSTACK`/`OP_ROLL` then consumed by `OP_CHECKSIG_MLDSA`** → valid; **`OP_PICK`/`OP_OVER` of it** → fail. Test in Task 4.
4. **ML-DSA-87 pubkey with a 2420-byte (ML-DSA-44-sized) sig** → script fails, never "false". Test in Task 5.
5. **Activation boundary:** a `0xc4` spend with an invalid ML-DSA sig is valid in block height h−1 and invalid at h. Test in Task 8.

---

### Task 0: Fork, clone, baseline build

**Files:** none (repo setup).

- [ ] **Step 1: Ask the user to approve creating the GitHub fork** (it creates a repo on their account). On approval: `gh repo fork bitcoin/bitcoin --clone=false`. If `gh` is not authenticated, ask the user to run `gh auth login`.
- [ ] **Step 2: Clone the fork** into a folder the user picks, add `upstream` remote, check out the latest release tag (`git tag -l 'v*' --sort=-v:refname | head -1`), create branch `p2mr-hybrid-mldsa`.
- [ ] **Step 3: Baseline build and tests**
  Run: `cmake -B build -DBUILD_TESTS=ON -DBUILD_BENCH=ON -DBUILD_FUZZ_BINARY=OFF && cmake --build build -j$(sysctl -n hw.ncpu) 2>&1 | tail -5 && ctest --test-dir build -j8 2>&1 | tail -3`
  Expected: build succeeds, `100% tests passed`.
- [ ] **Step 4: Record the base tag** in `doc/p2mr-hybrid-mldsa.md` (one line) and commit.

### Task 1: P2MR (BIP-360) base

**Files:**
- Modify: `src/consensus/params.h` (add `DEPLOYMENT_P2MR` to `BuriedDeployment`), `src/deploymentinfo.cpp`, `src/kernel/chainparams.cpp`, `src/validation.cpp` (`GetBlockScriptFlags`), `src/script/interpreter.{h,cpp}`, `src/script/script.h`, `src/script/solver.{h,cpp}` (`TxoutType::WITNESS_V2_P2MR`), `src/addresstype.{h,cpp}`, `src/key_io.cpp`
- Test: `src/test/script_p2mr_tests.cpp`, `test/functional/feature_p2mr.py`, `test/functional/test_framework/script.py`

**Interfaces:**
- Produces: `SCRIPT_VERIFY_P2MR` flag; `SigVersion::P2MR_TAPSCRIPT` (if BIP-360 executes leaf `0xc0` like tapscript); `ComputeP2MRMerkleRoot(...)`; `VerifyP2MRCommitment(control, program, tapleaf_hash) -> bool`; Python `P2MRInfo`, `p2mr_construct(scripts)` in `test_framework/script.py`; `-testactivationheight=p2mr@N`.

- [ ] **Step 1: Find the reference implementation.** Read BIP-360 text (bitcoin/bips `bip-0360.mediawiki`) and search for its linked reference implementation. If one targets a nearby Core version, cherry-pick it; otherwise implement from the BIP text. Every constant (witness version 2, tagged-hash names, control-block format, address HRP behaviour) comes from the BIP text verbatim. **Before any code:** confirm `0xc4`, `0xbf`, `0xc0` and `key_version 0x02` don't collide with BIP-360 or live opcode proposals (OP_CAT, CSFS, CTV, INTERNALKEY); if one does, pick the next free value, update Global Constraints and spec, and record what was checked in `doc/p2mr-hybrid-mldsa.md`.
- [ ] **Step 2: Write failing unit tests** from BIP-360's test vectors (load into `src/test/data/bip360_vectors.json`): each vector's scriptPubKey, address and valid/invalid spend assert the expected result.
- [ ] **Step 3: Run** `build/bin/test_bitcoin -t script_p2mr_tests` → FAIL.
- [ ] **Step 4: Implement P2MR** per the BIP, gated by `SCRIPT_VERIFY_P2MR`, buried at `DEPLOYMENT_P2MR`.
- [ ] **Step 5: Run unit tests** → PASS. Write `feature_p2mr.py` (create P2MR output with one `0xc0` Schnorr leaf, spend it, check pre-activation anyone-can-spend) → PASS.
- [ ] **Step 6: Full `ctest`** → PASS. Commit `consensus: add P2MR (BIP-360) as buried deployment`.

### Task 2: Vendored ML-DSA + wrapper

**Files:**
- Create: `src/mldsa/` (git subtree of mldsa-native, pinned tag), `src/crypto/mldsa.h`, `src/crypto/mldsa.cpp`, `src/bench/mldsa.cpp`, `src/test/mldsa_tests.cpp`, `src/test/data/mldsa_kat.json`
- Modify: `src/CMakeLists.txt`, `src/crypto/CMakeLists.txt`, `src/bench/CMakeLists.txt`, `src/test/CMakeLists.txt`

**Interfaces:**
- Produces (namespace `mldsa`):
  - `enum class ParamSet { MLDSA44, MLDSA87 };`
  - `std::optional<ParamSet> ParamSetFromPubKeySize(size_t)`
  - `size_t SigSize(ParamSet)`
  - `bool Verify(ParamSet, std::span<const unsigned char> pubkey, std::span<const unsigned char> sig, const uint256& msg)` — pure ML-DSA, ctx = `MLDSA_CONTEXT`
  - Test-only: `bool SignForTest(ParamSet, std::span<const unsigned char,32> seed, const uint256& msg, std::vector<unsigned char>& sig_out, std::vector<unsigned char>& pk_out)` (deterministic)

- [ ] **Step 1: Add subtree** `git subtree add --prefix=src/mldsa <mldsa-native repo> <latest tag> --squash`; build only ML-DSA-44 and ML-DSA-87 portable C (no asm in first pass). Note the tag and license in `doc/dependencies.md`.
- [ ] **Step 2: Write failing tests** in `mldsa_tests.cpp`:
  - `kat_verify`: every entry in `mldsa_kat.json` (from mldsa-native's ACVP vectors, pure mode with context) → `Verify == expected`.
  - `param_from_size`: 1312→44, 2592→87, 1952→nullopt, 0→nullopt.
  - `roundtrip`: `SignForTest` then `Verify` true; flip 1 bit of sig → false; different ctx impossible to pass (wrapper fixes ctx).
- [ ] **Step 3: Run** `test_bitcoin -t mldsa_tests` → FAIL. **Step 4:** implement wrapper. **Step 5:** → PASS.
- [ ] **Step 6: Bench** `MLDSA44Verify`, `MLDSA87Verify` next to existing `SchnorrVerify`. Run `build/bin/bench_bitcoin -filter='MLDSA.*|.*Schnorr.*'` and paste numbers into `doc/p2mr-hybrid-mldsa.md`.
- [ ] **Step 7: Commit** `crypto: vendor mldsa-native and add ML-DSA verify wrapper`.

### Task 3: MLDSA_HYBRID deployment and flag

**Files:** `src/consensus/params.h`, `src/deploymentinfo.cpp`, `src/kernel/chainparams.cpp`, `src/chainparams.cpp` (`-testactivationheight` parsing), `src/validation.cpp`, `src/script/interpreter.h`
**Test:** `src/test/versionbits_tests.cpp` or new `src/test/deployment_mldsa_tests.cpp`

**Interfaces:** Produces `Consensus::DEPLOYMENT_MLDSA_HYBRID`, `SCRIPT_VERIFY_MLDSA_HYBRID`; `-testactivationheight=mldsa_hybrid@N`.

- [ ] **Step 1: Failing tests:** regtest default both heights = 1; mainnet/testnet4 both = INT_MAX; `-testactivationheight=p2mr@100,mldsa_hybrid@50` → startup error "mldsa_hybrid activation height must be >= p2mr"; `GetBlockScriptFlags` includes the flag at h and not at h−1.
- [ ] **Step 2–4:** run (FAIL) → implement → run (PASS).
- [ ] **Step 5: Commit** `consensus: add MLDSA_HYBRID buried deployment`.

### Task 4: Leaf version 0xc4 and the large-element fence

**Files:** `src/script/interpreter.{h,cpp}`, `src/script/script.h`, `src/script/script_error.{h,cpp}`
**Test:** `src/test/script_hybrid_tests.cpp`, `src/test/data/script_tests.json` (append cases)

**Interfaces:**
- Produces: `SigVersion::HYBRID_TAPSCRIPT`; `LEAF_VERSION_HYBRID`; `MAX_HYBRID_ELEMENT_SIZE`; errors `SCRIPT_ERR_HYBRID_LARGE_ELEMENT`, `SCRIPT_ERR_HYBRID_ELEMENT_SIZE`; `static bool OpcodeTouchesLargeElement(opcodetype op, const std::vector<valtype>& stack)` (true if a non-allowlisted opcode would read or copy an element > 520 B; `OP_PICK`/`OP_ROLL` check the referenced index; allowlist per spec §5.1).

- [ ] **Step 1: Failing tests** (each builds a P2MR spend with a `0xc4` leaf, flags = P2MR|MLDSA_HYBRID):
  - `push_4700_ok` / `push_4701_fails` (`SCRIPT_ERR_HYBRID_ELEMENT_SIZE`)
  - `initial_stack_item_4700_ok` / `4701_fails`
  - `large_dup_fails`, `large_sha256_fails`, `large_equal_fails`, `large_pick_fails`, `large_over_fails` → `SCRIPT_ERR_HYBRID_LARGE_ELEMENT`
  - `large_size_ok`, `large_drop_ok`, `large_swap_ok`, `large_roll_ok`, `large_altstack_roundtrip_ok`
  - `leaf_0xc0_unchanged`: 521-byte push in a `0xc0` leaf still fails with `SCRIPT_ERR_PUSH_SIZE`
  - `leaf_0xc4_in_p2tr_is_unknown`: `0xc4` leaf under P2TR with garbage script → succeeds (unknown leaf version)
  - `leaf_0xc4_flag_off`: without `SCRIPT_VERIFY_MLDSA_HYBRID` → succeeds (unknown leaf version)
- [ ] **Step 2: Run** `test_bitcoin -t script_hybrid_tests` → FAIL.
- [ ] **Step 3: Implement**: dispatch `0xc4` under P2MR to `ExecuteWitnessScript` with `SigVersion::HYBRID_TAPSCRIPT`; treat it as tapscript everywhere except element limits (size check uses `MAX_HYBRID_ELEMENT_SIZE`) and the fence check before each opcode.
- [ ] **Step 4: Run** → PASS; full `ctest` → PASS.
- [ ] **Step 5: Commit** `script: add hybrid tapscript leaf version 0xc4 with large-element fence`.

### Task 5: ML-DSA opcodes, sighash, budget

**Files:** `src/script/interpreter.{h,cpp}`, `src/script/script.{h,cpp}` (opcode names), `src/script/script_error.{h,cpp}`, `src/script/sigcache.{h,cpp}` (cache ML-DSA results)
**Test:** `src/test/script_hybrid_tests.cpp`

**Interfaces:**
- Consumes: `mldsa::Verify`, `mldsa::ParamSetFromPubKeySize`, `mldsa::SigSize` (Task 2); `SigVersion::HYBRID_TAPSCRIPT` (Task 4).
- Produces: `OP_CHECKSIG_MLDSA`, `OP_CHECKSIGADD_MLDSA`; `BaseSignatureChecker::CheckMLDSASignature(std::span<const unsigned char> sig, std::span<const unsigned char> pubkey, SigVersion, ScriptExecutionData&, ScriptError*) const -> bool`; `SignatureHashSchnorr(..., uint8_t key_version)` (new param; existing callers pass 0x00); errors `SCRIPT_ERR_MLDSA_SIG_SIZE`, `SCRIPT_ERR_MLDSA_SIG`, `SCRIPT_ERR_MLDSA_PUBKEY_EMPTY`.

- [ ] **Step 1: Failing tests** (use `mldsa::SignForTest` and the real sighash):
  - `t1_valid_44`, `t1_valid_87`: `<ec> OP_CHECKSIGVERIFY <pq> OP_CHECKSIG_MLDSA` with both sigs → success.
  - `t1_missing_mldsa` (empty ML-DSA sig) → `SCRIPT_ERR_EVAL_FALSE`; `t1_missing_schnorr` → fail.
  - `bad_mldsa_sig` (1 bit flipped) → `SCRIPT_ERR_MLDSA_SIG`.
  - `sig_size_mismatch_87_pk_44_sig` → `SCRIPT_ERR_MLDSA_SIG_SIZE` (Review Focus 4).
  - `explicit_sighash_0x00` (2421 B ending 0x00) → `SCRIPT_ERR_SCHNORR_SIG_HASHTYPE`-equivalent for ML-DSA (Review Focus 1).
  - `sighash_all_byte_ok` (2421 B ending 0x01) → success; `sighash_none_consensus_ok` → success (consensus general).
  - `empty_pubkey` → `SCRIPT_ERR_MLDSA_PUBKEY_EMPTY`; `unknown_pubkey_1952` with non-empty sig → success.
  - `key_version_binding`: signature over the sighash computed with key_version 0x00 → fails.
  - `t2_2of3`: `CHECKSIG/CHECKSIGADD … 2 NUMEQUALVERIFY` + `CHECKSIG_MLDSA/CHECKSIGADD_MLDSA … 2 NUMEQUAL` with 2+2 sigs → success; 2 EC + 1 PQ → fail.
  - `budget_exhausted`: script with many `OP_CHECKSIG_MLDSA` on empty-ish witness → `SCRIPT_ERR_TAPSCRIPT_VALIDATION_WEIGHT`.
- [ ] **Step 2: Run** → FAIL.
- [ ] **Step 3: Implement** opcodes mirroring BIP-342 `OP_CHECKSIG`/`OP_CHECKSIGADD` code paths; sighash = tapscript message with `key_version = MLDSA_KEY_VERSION`; deduct the per-param-set weight per non-empty sig; cache results in the signature cache keyed with a distinct tag.
- [ ] **Step 4: Run** → PASS; full `ctest` → PASS.
- [ ] **Step 5: Commit** `script: add OP_CHECKSIG_MLDSA and OP_CHECKSIGADD_MLDSA`.

### Task 6: Relay policy

**Files:** `src/policy/policy.{h,cpp}` (`IsWitnessStandard`, `STANDARD_SCRIPT_VERIFY_FLAGS`)
**Test:** `src/test/transaction_tests.cpp` (or new `src/test/policy_hybrid_tests.cpp`)

**Interfaces:** Produces `static bool IsHybridLeafStandard(const CScript& leaf, const std::vector<valtype>& witness_items)`.

- [ ] **Step 1: Failing tests:** valid T1/T2/T3 spends standard; witness item of 100 B (not a sig length) non-standard; script push of 1000 B non-standard; 1312/2592 push standard; ML-DSA pubkey of 1952 B non-standard; ML-DSA sig with `SIGHASH_NONE` non-standard; Schnorr sig with `SIGHASH_SINGLE` in `0xc4` non-standard; remaining `OP_SUCCESSx` in `0xc4` non-standard.
- [ ] **Step 2–4:** FAIL → implement (add `SCRIPT_VERIFY_P2MR|SCRIPT_VERIFY_MLDSA_HYBRID` to standard flags) → PASS.
- [ ] **Step 5: Commit** `policy: standardness rules for hybrid tapscript leaves`.

### Task 7: Python reference implementation

**Files:** Create `test/functional/test_framework/mldsa.py`, `test/functional/test_framework/hybrid.py`; modify `test/functional/test_framework/script.py`, `test/functional/test_framework/key.py` (if sighash lives there)
**Test:** `test/functional/test_framework/mldsa.py` self-tests run by `test_runner.py`'s framework unit tests

**Interfaces:**
- Produces: `mldsa.keygen(seed: bytes, params: str) -> (pk: bytes, sk: bytes)`, `mldsa.sign(sk: bytes, msg: bytes, ctx: bytes, rnd: bytes = b"\x00"*32) -> bytes`, `mldsa.verify(pk, msg, sig, ctx) -> bool`, `params in {"44","87"}`.
- `hybrid.t1_script(ec_xonly: bytes, pq_pk: bytes) -> CScript`, `hybrid.t2_script(k: int, ec_keys: list[bytes], pq_keys: list[bytes]) -> CScript`, `hybrid.t3_tree(primary: CScript, recovery: CScript, delay: int)`, `hybrid.sighash(tx, input_index, spent_outputs, leaf, key_version: int, hash_type: int) -> bytes`.
- `hybrid.UNSPENDABLE_SIBLING_LEAF` = leaf version 0xc0, script `OP_RETURN`; `t1_tree(...)`/`t2_tree(...)` return two-leaf P2MR trees (template + sibling) — never a single-leaf tree (spec §5.3).
- `script.py`: `OP_CHECKSIG_MLDSA`, `OP_CHECKSIGADD_MLDSA`, `LEAF_VERSION_HYBRID`.

- [ ] **Step 1: Failing self-tests:** `mldsa.py` verifies every entry in `src/test/data/mldsa_kat.json`; keygen+sign+verify roundtrip for 44 and 87; signatures from the Python signer pass C++ `Verify` (cross-check through Task 8's functional test).
- [ ] **Step 2–4:** FAIL → implement FIPS 204 Algorithms 1–8 in readable pure Python (clarity over speed) → PASS.
- [ ] **Step 5: Commit** `test: add Python ML-DSA reference and hybrid template helpers`.

### Task 8: Functional tests

**Files:** Create `test/functional/feature_p2mr_hybrid.py`, `test/functional/mempool_p2mr_hybrid.py`; modify `test/functional/test_runner.py`

- [ ] **Step 1: Write tests:**
  - `feature_p2mr_hybrid.py`: fund and spend T1 (44 and 87), T2 2-of-3, T3 recovery leaf after CSV delay (and rejection before delay); failure cases (each missing signature, bad ML-DSA sig) rejected from blocks; activation boundary with `-testactivationheight=p2mr@100,mldsa_hybrid@200`: invalid-ML-DSA `0xc4` spend mined via `submitblock` at height 199 accepted, at 200 rejected (Review Focus 5).
  - Adversarial (must all fail): for T1, T2, T3 — no signatures; Schnorr only; ML-DSA only; reveal script with empty witness items.
  - Depth-0 danger: a bare single-leaf hybrid tree is spendable by consensus with no signatures (BIP-360 rule) and is rejected by policy as non-standard.
  - `mempool_p2mr_hybrid.py`: `testmempoolaccept` allowed for T1–T3; rejected with reason strings for each Task 6 policy case.
- [ ] **Step 2: Run** `build/test/functional/test_runner.py feature_p2mr_hybrid.py mempool_p2mr_hybrid.py` → PASS (if any fail, fix in the owning task's code).
- [ ] **Step 3: Commit** `test: functional tests for hybrid ML-DSA P2MR spends`.

### Task 9: Fuzzing, worst-case benchmark, budget tuning

**Files:** Create `src/test/fuzz/mldsa.cpp`, `src/bench/hybrid_block.cpp`; modify fuzz/bench CMakeLists; possibly `src/script/interpreter.h` (weight constants)

- [ ] **Step 1: Fuzz targets:** `mldsa_verify` (random pk/sig/msg never crashes; size mismatch always false), `hybrid_script_eval` (random `0xc4` scripts + witness through `VerifyScript`; asserts no crash and fence invariants). Run each 10 min: `FUZZ=mldsa_verify build_fuzz/bin/fuzz -max_total_time=600` → no crashes.
- [ ] **Step 2: Worst-case block bench:** construct a 4 MWU block maximising ML-DSA-44 checks under the budget, and the same for ML-DSA-87, and the existing worst-case Schnorr block. Build portable (no AVX2). Record times in `doc/p2mr-hybrid-mldsa.md`.
- [ ] **Step 3: Tune:** if either ML-DSA block is slower than the Schnorr block, raise that weight constant (cap: the sig size) and rerun; if still slower at the cap, open a note to drop ML-DSA-87 and ask the user. Update the constant in spec §5.2 and this plan's Global Constraints.
- [ ] **Step 4: Commit** `test: fuzz targets and worst-case validation benchmark`.

### Task 10: Test vectors and spec draft

**Files:** Create `doc/bips/bip-hybrid-mldsa.md`, `src/test/data/hybrid_mldsa_vectors.json`, `contrib/hybrid-vectors/generate.py`

- [ ] **Step 1:** `generate.py` (uses `test_framework/hybrid.py`) writes deterministic vectors: sighash with key_version 0x02, T1/T2/T3 scriptPubKeys + addresses, valid and invalid spends (one per Task 4/5 failure case).
- [ ] **Step 2:** Add a unit test `hybrid_vectors` in `script_hybrid_tests.cpp` that loads the JSON and checks every case against C++ → PASS.
- [ ] **Step 3:** Write the BIP draft: motivation, leaf version, element fence, opcode semantics, sighash, budget, policy recommendations, templates T1–T3, deployment, test vectors reference. Codepoints confirmed against BIP-360 and live opcode proposals (record which were checked).
- [ ] **Step 4: Commit** `doc: BIP draft and test vectors for hybrid ML-DSA leaves`.
