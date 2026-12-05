# Hybrid ML-DSA Plan 1 — deferred follow-ups

Final whole-branch review triaged these as 'later'. Must-fix items were fixed in 45ab56c83..a16fa0185.

- Task 4: minor (deferred): fence tests missing for 2OVER/3DUP/WITHIN/CHECKSIGADD/EQUALVERIFY/NUMEQUAL/CLTV/CSV/IF + positive "large below, DUP small top" + ROLL large index
- Task 4: minor (deferred): BIP text must state unknown-pubkey upgrade path unreachable for >520B in 0xc4 (Task 10)
- Task 4: minor (deferred): comment that CLTV/CSV fenced even when flags off
- Task 4: minor (deferred): confirm direct <algorithm> include in interpreter.cpp
- Task 5: minor (deferred): 0xbf/0xc0 render as ML-DSA opcode names in asm for P2TR/0xc0 too.
- Task 5: minor (deferred): dummy checkers (sign.cpp, miniscript_tests) lack ML-DSA; fuzz in Task 9; sign.cpp in Plan 2.
- Task 5: minor (deferred): test SINGLE w/o matching output → MLDSA_SIG_HASHTYPE; tests for CHECKSIGADD_MLDSA bad n (>4B, non-minimal, large)
- Task 5: minor (deferred): ParseScript can't parse new opcode names (tooling)
- Task 6: minor (deferred): depth-0 reject reason reuses DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM; unreachable depth-0 0xc4 branch policy.cpp:406; witness stuffing via sig-sized items (spec note); policy test for empty sigs
- Task 7: minor (deferred): mldsa.sign asserts→ValueError; sk-length KeyError; hybrid.sighash no hashtype validation; more crosscheck vectors
- Task 8: minor (deferred): hybrid_spend MLDSA_CONTEXT duplicate; mempool policy rejections only assert generic bad-witness-nonstandard; block-199 txid inclusion assert; stale comment; split imports
- Task 9: minor (deferred): fuzz no-copy check relies on always-failing checker (counting checker); redundant asserts mldsa.cpp:214/216; try more mutations; gen_fuzz_corpus arg check/docstring; doc mixed-leaf arithmetic
- Task 10: minor (deferred): hybrid_vectors exact-count asserts; CMake data list order
- Final review: C objects in src/crypto/CMakeLists.txt lack core_interface hardening/sanitizer flags (fix before any public signet binary)
- Final review: any -signetchallenge activates P2MR+hybrid at height 1 (document)
- Final review: dead depth-0 0xc4 branch policy.cpp; SignForTest linked into bitcoind
- Fix-wave review: wrapper header instead of duplicate include in mldsa.cpp; fence_table lacks ADD/SUB/comparisons/MIN/MAX/CHECKSIG rows
- Run real libFuzzer + ASan/UBSan (needs LLVM install) on mldsa_verify and hybrid_script_eval
