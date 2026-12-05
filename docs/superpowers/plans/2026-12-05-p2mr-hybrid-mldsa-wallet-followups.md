# Hybrid ML-DSA Plan 2 — deferred follow-ups

Final whole-branch review triaged these as 'later'. Must-fix items were fixed in 25d0a0aa0..e63b1fd72.

- Task 1: minor (deferred): HashWriter residue in DeriveMLDSASeed; xi returned as uint256; SignForTest memset; optional rnd copy; include order; mldsa-native zeroization config unchecked
- Task 1: fix round 1/5 (1 addressed; ca06c6694). minor (deferred): exception path skips cleanse of r in CMLDSAKey::Sign; unused <optional> in crypto/mldsa.h
- Task 2: fix round 1/5 (2 addressed; 10ffe570b). minor (deferred): P2MRSpendData::Merge asserts same root — Tasks 4/5 must insert p2mr_spends only with key == merkle_root (or Merge soft-fails); whitespace line in test
- Task 3: minor (deferred): unknown 32-byte v2 now reports "empty witness" message; DataFromTransaction extraction (Task 5); pre-activation wallet gating (Task 6)
- Task 3: minor (deferred): dummy detection by singleton address → add virtual IsDummy()/IsMaximum(); orphaned doc comment sign.h:48; include order; PSBT should reject non-DEFAULT sighash for P2MR with clear PSBTError (Task 5)
- Task 4: minor (deferred): IsSegwit(desc) treats mr() as non-segwit (small overestimate) — document
- Task 4: minor (deferred): spoofed origin prefix on EC xprv hides real 9360h derivation (self-inflicted misconfig) — also check unprefixed m_path; descriptor.cpp additions ~875 lines
- Task 5: minor (deferred): document that "p2mr" proprietary identifier is owned (other tools' records under it rejected); decodepsbt param_set comment; node/psbt loop break
- Task 5: minor (deferred): pubkey-fallback signing path skip; input decode doesn't reject leaf scripts on known non-P2MR UTXO
- Task 6: minor (deferred): root chaincode briefly in non-locked memory (DataStream/FlatSigningProvider); fingerprint-only protected-root false refusal; pre-fix seed records can't export privately; keygen per GetSigningProvider
- Task 7: minor (deferred): no smp/ful/pof prefix (BIP-322 v2.1 signers MUST prefix) — interop with auditors; timelocked full sigs INCONCLUSIVE before script check; annex not INCONCLUSIVE; P2WPKH/P2TR wallet path untested; include order; friendlier unowned-address error
- Final review: HasMLDSABranchXpub is a string scan (keys after '<' or '{' not scanned); error message could name the 9360' branch
- Final review: descriptorprocesspsbt / signrawtransactionwithkey not activation-gated; deriveaddresses gives mainnet mr() addresses without warning
- Verify mldsa-native zeroization config before any release
