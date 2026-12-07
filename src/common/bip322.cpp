// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <common/bip322.h>

#include <hash.h>
#include <policy/policy.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/sign.h>
#include <script/verify_flags.h>
#include <serialize.h>
#include <streams.h>
#include <util/strencodings.h>

#include <exception>
#include <optional>
#include <span>
#include <utility>
#include <vector>

uint256 BIP322MessageHash(std::string_view msg)
{
    HashWriter hw{TaggedHash("BIP0322-signed-message")};
    hw.write(std::as_bytes(std::span{msg.data(), msg.size()}));
    return hw.GetSHA256();
}

CMutableTransaction BIP322ToSpend(const uint256& msg_hash, const CScript& spk)
{
    CMutableTransaction tx;
    tx.version = 0;
    tx.nLockTime = 0;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ZERO), 0xFFFFFFFF}, CScript() << OP_0 << std::vector<unsigned char>(msg_hash.begin(), msg_hash.end()), 0);
    tx.vout.emplace_back(0, spk);
    return tx;
}

CMutableTransaction BIP322ToSign(const CMutableTransaction& to_spend, const CScriptWitness& witness)
{
    CMutableTransaction tx;
    tx.version = 0;
    tx.nLockTime = 0;
    tx.vin.emplace_back(COutPoint{to_spend.GetHash(), 0}, CScript(), 0);
    tx.vin[0].scriptWitness = witness;
    tx.vout.emplace_back(0, CScript() << OP_RETURN);
    return tx;
}

std::string BIP322EncodeSignature(const CMutableTransaction& to_sign)
{
    DataStream ss;
    // BIP-322 v2.1: simple (witness only) is tagged "smp", full (whole to_sign) "ful".
    if (to_sign.vin.at(0).scriptSig.empty()) {
        ss << to_sign.vin[0].scriptWitness.stack;
        return "smp" + EncodeBase64(ss);
    }
    ss << TX_WITH_WITNESS(to_sign);
    return "ful" + EncodeBase64(ss);
}

bool BIP322Sign(const SigningProvider& provider, const CScript& spk, std::string_view msg, std::string& sig_base64_out)
{
    const CMutableTransaction to_spend{BIP322ToSpend(BIP322MessageHash(msg), spk)};
    CMutableTransaction to_sign{BIP322ToSign(to_spend, {})};
    PrecomputedTransactionData txdata;
    txdata.Init(to_sign, {to_spend.vout[0]}, /*force=*/true);
    const MutableTransactionSignatureCreator creator{to_sign, 0, 0, &txdata, SignOptions{}};
    SignatureData sigdata;
    if (!ProduceSignature(provider, creator, spk, sigdata) || !sigdata.complete) return false;
    to_sign.vin[0].scriptSig = sigdata.scriptSig;
    to_sign.vin[0].scriptWitness = sigdata.scriptWitness;
    sig_base64_out = BIP322EncodeSignature(to_sign);
    return true;
}

BIP322Result BIP322Verify(const CScript& spk, std::string_view msg, const std::string& sig_base64)
{
    // Optional variant prefix; unprefixed (legacy) input accepts either encoding.
    enum class Variant { ANY, SIMPLE, FULL } variant{Variant::ANY};
    std::string_view b64{sig_base64};
    if (b64.size() >= 3) {
        const std::string_view tag{b64.substr(0, 3)};
        if (tag == "smp") {
            variant = Variant::SIMPLE;
            b64.remove_prefix(3);
        } else if (tag == "ful") {
            variant = Variant::FULL;
            b64.remove_prefix(3);
        } else if (tag == "pof") {
            // Proof of funds needs the UTXO set; only well-formed base64 is checked here.
            b64.remove_prefix(3);
            const auto pof_raw{DecodeBase64(b64)};
            return pof_raw && !pof_raw->empty() ? BIP322Result::INCONCLUSIVE : BIP322Result::INVALID;
        }
    }
    const auto raw{DecodeBase64(b64)};
    if (!raw || raw->empty()) return BIP322Result::INVALID;

    const CMutableTransaction to_spend{BIP322ToSpend(BIP322MessageHash(msg), spk)};
    CMutableTransaction to_sign;
    bool parsed{false};
    if (variant != Variant::FULL) {
        // Simple format: the whole blob is exactly one serialized witness stack.
        CScriptWitness witness;
        try {
            SpanReader r{*raw};
            r >> witness.stack;
            if (r.empty()) {
                to_sign = BIP322ToSign(to_spend, witness);
                parsed = true;
            }
        } catch (const std::exception&) {
        }
    }
    if (!parsed) {
        if (variant == Variant::SIMPLE) return BIP322Result::INVALID;
        // Full format: the whole to_sign transaction.
        try {
            SpanReader r{*raw};
            CMutableTransaction tx;
            r >> TX_WITH_WITNESS(tx);
            if (!r.empty()) return BIP322Result::INVALID;
            to_sign = std::move(tx);
        } catch (const std::exception&) {
            return BIP322Result::INVALID;
        }
        if (to_sign.vin.empty() || to_sign.vout.size() != 1) return BIP322Result::INVALID;
        if (to_sign.vin[0].prevout != COutPoint{to_spend.GetHash(), 0}) return BIP322Result::INVALID;
        if (to_sign.vout[0].nValue != 0 || to_sign.vout[0].scriptPubKey != CScript() << OP_RETURN) return BIP322Result::INVALID;
        if (to_sign.version != 0 && to_sign.version != 2) return BIP322Result::INVALID;
        // Proof of funds (extra inputs) needs a UTXO set; timelocks need chain state.
        if (to_sign.vin.size() != 1 || to_sign.nLockTime != 0 || to_sign.vin[0].nSequence != 0) return BIP322Result::INCONCLUSIVE;
    }

    PrecomputedTransactionData txdata;
    txdata.Init(to_sign, {to_spend.vout[0]}, /*force=*/true);
    const CTransaction tx{to_sign};
    ScriptError serror{SCRIPT_ERR_OK};
    const bool ok{VerifyScript(tx.vin[0].scriptSig, spk, &tx.vin[0].scriptWitness, WALLET_SCRIPT_VERIFY_FLAGS,
                               TransactionSignatureChecker(&tx, 0, 0, txdata, MissingDataBehavior::FAIL), &serror)};
    if (ok) return BIP322Result::VALID;
    switch (serror) {
    case SCRIPT_ERR_DISCOURAGE_UPGRADABLE_NOPS:
    case SCRIPT_ERR_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM:
    case SCRIPT_ERR_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION:
    case SCRIPT_ERR_DISCOURAGE_OP_SUCCESS:
    case SCRIPT_ERR_DISCOURAGE_UPGRADABLE_PUBKEYTYPE:
        return BIP322Result::INCONCLUSIVE;
    default:
        return BIP322Result::INVALID;
    }
}
