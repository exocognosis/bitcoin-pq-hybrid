```
  BIP: ?
  Layer: Applications
  Title: PSBT Fields for Hybrid ML-DSA P2MR Inputs
  Author: TBD
  Status: Draft (not submitted)
  Type: Specification
  Requires: 174, 370, 371, 360, hybrid-mldsa (consensus draft)
  License: BSD-2-Clause
```

## Abstract

This document defines four PSBT proprietary records under the identifier `p2mr` that carry what
a signer needs to spend a hybrid P2MR output: the ML-DSA signature, the ML-DSA public key origin,
and the leaf script with its control block (inputs and outputs). Schnorr signatures in hybrid
leaves reuse the BIP 371 `PSBT_IN_TAP_SCRIPT_SIG` field.

## Motivation

ML-DSA public keys (1,312 / 2,592 bytes) and signatures (2,420 / 4,627 bytes) do not fit the BIP
371 taproot fields, and BIP 360 has no PSBT fields yet. External signers and HSMs need
these fields to co-sign a hybrid spend.

## Specification

### Identifier

All records are `PSBT_IN_PROPRIETARY` (`0xfc`) or `PSBT_OUT_PROPRIETARY` (`0xfc`) with
identifier `p2mr` (4 ASCII bytes). The key is
`compact_size(0xfc) ‖ compact_size(4) ‖ "p2mr" ‖ compact_size(subtype) ‖ keydata`, the BIP 174
proprietary key layout with the subtype as a compact size.
This fork owns the `p2mr` identifier: records under `p2mr` with another layout (from other tools)
are rejected as malformed rather than preserved, and unknown subtypes stay opaque.

### Subtypes

| Subtype | Scope | Name | keydata | value |
|---|---|---|---|---|
| `0x00` | input | ML-DSA signature | `leaf_hash` (32) ‖ `SHA256(mldsa_pubkey)` (32) | signature, exactly 2,420 (ML-DSA-44) or 4,627 (ML-DSA-87) bytes, no hash-type byte |
| `0x01` | input | ML-DSA key origin | ML-DSA public key (1,312 or 2,592 bytes) | `param_byte` (`0x2c` for ML-DSA-44, `0x57` for ML-DSA-87) ‖ BIP 174 key origin (4-byte fingerprint ‖ 4-byte little-endian path steps) |
| `0x02` | input | leaf script | control block (1 + 32m bytes, m = 0..128, so at most 1 + 32·128; P2MR has no internal key) | script ‖ leaf version byte (`0xc4`) |
| `0x03` | output | leaf script | control block (1 + 32m bytes, same as `0x02`) | script ‖ leaf version byte (same value layout as `0x02`) |

Rules for parsers:

- `0x00`: key not 64 bytes or value not 2,420 / 4,627 bytes is an error.
- `0x01`: key size must be 1,312 or 2,592 and the first value byte must equal the parameter byte
  that matches the key size. The origin is the ML-DSA derivation path of the derivation draft
  (`m/9360'/...`).
- `0x02` / `0x03`: the control block must have a valid size and control byte, the script
  must be non-empty and the leaf version byte must agree with the control byte (`control[0] & 0xfe`).
- ML-DSA signatures use `key_version = 0x02` in the sighash (consensus draft); the signature is over
  the 32-byte hash with context `BTC/P2MR/MLDSA/v1`.
- Schnorr signatures of a hybrid leaf use `PSBT_IN_TAP_SCRIPT_SIG` (BIP 371) keyed by x-only key and
  leaf hash.
- **SIGHASH_DEFAULT only.** P2MR inputs require `SIGHASH_DEFAULT`. A wallet asked to sign with
  another sighash type fails with the PSBTError message "P2MR inputs require SIGHASH_DEFAULT".

### Pruning

A leaf script whose control block does not commit to the input's witness program is never
serialized once the UTXO (`PSBT_IN_WITNESS_UTXO` or `PSBT_IN_NON_WITNESS_UTXO`) is known.
- Decode: if the UTXO is present when the PSBT is decoded, a non-committing leaf script is
  rejected (the PSBT is malformed).
- If the UTXO arrives later (merge, signing, or any update), non-committing leaf scripts are
  pruned, and they are also dropped at serialization.
- While the UTXO is unknown they are kept, because they cannot be checked.

### Combine / finalize

Combiners union the records. A finalizer builds the witness for a hybrid leaf from the Schnorr and
ML-DSA signatures it finds for the leaf. A leaf with only one of the two signatures (T1), or fewer
than k pairs (T2), is not finalized.

## Rationale

**Proprietary, not new key types.** The fork cannot assume BIP numbers for fields. Proprietary
keeps standard PSBT tools working: unknown records pass through combiners unchanged.

**Signature keyed by (leaf hash, SHA256 of pubkey).** The 1,312-byte key would bloat the record key;
its hash identifies it and the origin record carries the key itself.

**Param byte in the origin value.** The key length already identifies the set; the byte makes the
value self-describing and shares the constants with the derivation draft.

## Security considerations

- Leaf scripts in an unsigned PSBT are untrusted; a signer MUST check the commitment to the
  UTXO's program (done by the reference implementation) and SHOULD recompute the sighash itself.
- A PSBT contains public keys and origins of the ML-DSA branch. It MUST NOT contain a master or
  ancestor xpub of the `9360'` branch (see derivation draft). Tools that add global xpubs
  (`PSBT_GLOBAL_XPUB`) break the quantum-safe one-seed property.
- Any sighash type other than default is rejected for P2MR inputs; there is no hash-type byte on
  the wire.

## Test vectors

- `test/functional/wallet_p2mr_hybrid.py`: T2 sequential and parallel signing, T3 recovery, and the
  HSM flow in `test_hsm` (`hsm_sign` adds a subtype `0x00` record: key
  `0xfc ‖ 0x04 "p2mr" ‖ 0x00 ‖ leaf_hash ‖ SHA256(pk)`, value the signature).
- `src/test/psbt_p2mr_tests.cpp`: round trips of the subtypes, malformed records, pruning.
- `test/functional/rpc_psbt.py`: `decodepsbt` and `combinepsbt` with `p2mr` records.
- The RPC `decodepsbt` shows `mldsa_bip32_derivs`, `mldsa_script_sigs`, `p2mr_leaf_scripts`.

## Reference implementation

`src/psbt.{h,cpp}` (`ParseP2MRInputRecord`, `P2MRInputRecords`, `PruneP2MRLeafScripts`),
`src/wallet/` (fill and sign), `src/rpc/rawtransaction.cpp` (decode).
