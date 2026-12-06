// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_COMMON_BIP322_H
#define BITCOIN_COMMON_BIP322_H

#include <primitives/transaction.h>
#include <uint256.h>

#include <string>
#include <string_view>

class SigningProvider;
class CScript;
struct CScriptWitness;

/** BIP-322 generic signed message support (simple and full formats). */

/** TaggedHash("BIP0322-signed-message")(msg). */
uint256 BIP322MessageHash(std::string_view msg);

/** The virtual to_spend transaction committing to msg_hash and paying to spk. */
CMutableTransaction BIP322ToSpend(const uint256& msg_hash, const CScript& spk);

/** The virtual to_sign transaction spending to_spend:0 with the given witness (scriptSig left empty). */
CMutableTransaction BIP322ToSign(const CMutableTransaction& to_spend, const CScriptWitness& witness);

enum class BIP322Result {
    VALID,
    INVALID,
    //! Not provable with the supplied data (upgradable script/witness version, timelocks, proof of funds, ...).
    INCONCLUSIVE,
};

/** Verify a BIP-322 signature (base64, simple = serialized witness stack, full = serialized to_sign transaction,
 *  optionally prefixed "smp"/"ful"/"pof" per BIP-322 v2.1; unprefixed legacy input accepts either encoding)
 *  for spk and msg. Scripts are checked with WALLET_SCRIPT_VERIFY_FLAGS regardless of deployment status. */
BIP322Result BIP322Verify(const CScript& spk, std::string_view msg, const std::string& sig_base64);

/** Encode a signed to_sign as a BIP-322 signature: simple (witness only) when the input has no scriptSig, else full, with the "smp"/"ful" variant prefix. */
std::string BIP322EncodeSignature(const CMutableTransaction& to_sign);

/** Sign msg for spk with provider (ProduceSignature, SIGHASH_DEFAULT-equivalent). Returns false if not completely signed. */
bool BIP322Sign(const SigningProvider& provider, const CScript& spk, std::string_view msg, std::string& sig_base64_out);

#endif // BITCOIN_COMMON_BIP322_H
