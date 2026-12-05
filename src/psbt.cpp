// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <psbt.h>

#include <common/types.h>
#include <crypto/mldsa.h>
#include <node/types.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/signingprovider.h>
#include <util/check.h>
#include <util/result.h>
#include <util/strencodings.h>

#include <algorithm>
#include <set>

using common::PSBTError;

std::optional<uint8_t> PSBTP2MRParamByte(size_t pq_pk_size)
{
    if (pq_pk_size == mldsa::MLDSA44_PUBKEY_SIZE) return PSBT_P2MR_PARAM_MLDSA44;
    if (pq_pk_size == mldsa::MLDSA87_PUBKEY_SIZE) return PSBT_P2MR_PARAM_MLDSA87;
    return std::nullopt;
}

namespace {
/** Split a proprietary record into (subtype, keydata) if its identifier is "p2mr". */
std::optional<std::pair<uint64_t, std::vector<unsigned char>>> P2MRKeyData(const PSBTProprietary& prop)
{
    if (prop.identifier != PSBT_P2MR_IDENTIFIER) return std::nullopt;
    SpanReader skey{prop.key};
    ReadCompactSize(skey); // type
    std::vector<unsigned char> identifier;
    skey >> identifier;
    ReadCompactSize(skey); // subtype (== prop.subtype)
    // The keydata is the rest of the key.
    return std::make_pair(prop.subtype, std::vector<unsigned char>(prop.key.end() - skey.size(), prop.key.end()));
}

PSBTProprietary MakeP2MRRecord(uint8_t type, uint8_t subtype, std::span<const unsigned char> keydata, std::vector<unsigned char> value)
{
    PSBTProprietary p;
    p.identifier = PSBT_P2MR_IDENTIFIER;
    p.subtype = subtype;
    VectorWriter{p.key, 0, CompactSizeWriter(type), p.identifier, CompactSizeWriter(subtype)};
    p.key.insert(p.key.end(), keydata.begin(), keydata.end());
    p.value = std::move(value);
    return p;
}

/** Structural checks of a P2MR leaf-script record (control block shape per BIP 360, version byte agreement). */
std::pair<std::vector<unsigned char>, int> ParseP2MRLeafScript(const std::vector<unsigned char>& control, const std::vector<unsigned char>& value)
{
    if (control.size() < P2MR_CONTROL_BASE_SIZE || control.size() > P2MR_CONTROL_MAX_SIZE ||
        (control.size() - P2MR_CONTROL_BASE_SIZE) % P2MR_CONTROL_NODE_SIZE != 0) {
        throw std::ios_base::failure("P2MR leaf script control block is not a valid size");
    }
    if ((control[0] & 1) != 1) {
        throw std::ios_base::failure("P2MR leaf script control block has an invalid control byte");
    }
    if (value.empty()) {
        throw std::ios_base::failure("P2MR leaf script value is empty");
    }
    const int leaf_ver{value.back()};
    if (leaf_ver != (control[0] & TAPROOT_LEAF_MASK)) {
        throw std::ios_base::failure("P2MR leaf script version does not match the control block");
    }
    return {std::vector<unsigned char>(value.begin(), value.end() - 1), leaf_ver};
}

void AddLeafScriptRecords(std::set<PSBTProprietary>& out, uint8_t type, uint8_t subtype, const PSBTP2MRLeafScripts& leaf_scripts)
{
    for (const auto& [control, leaf] : leaf_scripts) {
        std::vector<unsigned char> value{leaf.first};
        value.push_back(static_cast<unsigned char>(leaf.second));
        out.insert(MakeP2MRRecord(type, subtype, control, std::move(value)));
    }
}
} // namespace

bool ParseP2MRInputRecord(const PSBTProprietary& prop, PSBTMLDSASigs& sigs, PSBTMLDSADerivations& derivs, PSBTP2MRLeafScripts& leaf_scripts)
{
    const auto kd{P2MRKeyData(prop)};
    if (!kd) return false;
    const auto& [subtype, keydata] = *kd;
    switch (subtype) {
    case PSBT_P2MR_IN_MLDSA_SIG: {
        if (keydata.size() != 2 * uint256::size()) {
            throw std::ios_base::failure("P2MR ML-DSA signature key is not 64 bytes");
        }
        if (prop.value.size() != mldsa::MLDSA44_SIG_SIZE && prop.value.size() != mldsa::MLDSA87_SIG_SIZE) {
            throw std::ios_base::failure("P2MR ML-DSA signature is not 2420 or 4627 bytes");
        }
        const uint256 leaf_hash{std::span{keydata}.first(uint256::size())};
        const uint256 pk_hash{std::span{keydata}.subspan(uint256::size())};
        sigs.emplace(std::make_pair(leaf_hash, pk_hash), prop.value);
        return true;
    }
    case PSBT_P2MR_IN_MLDSA_DERIVATION: {
        const auto param{PSBTP2MRParamByte(keydata.size())};
        if (!param) {
            throw std::ios_base::failure("P2MR ML-DSA derivation public key is not 1312 or 2592 bytes");
        }
        if (prop.value.empty() || prop.value[0] != *param) {
            throw std::ios_base::failure("P2MR ML-DSA derivation parameter byte does not match the public key size");
        }
        SpanReader sval{std::span{prop.value}.subspan(1)};
        KeyOriginInfo origin{DeserializeKeyOrigin(sval, prop.value.size() - 1)};
        derivs.emplace(keydata, std::make_pair(*param, std::move(origin)));
        return true;
    }
    case PSBT_P2MR_IN_LEAF_SCRIPT:
        leaf_scripts.emplace(keydata, ParseP2MRLeafScript(keydata, prop.value));
        return true;
    default:
        return false;
    }
}

bool ParseP2MROutputRecord(const PSBTProprietary& prop, PSBTP2MRLeafScripts& leaf_scripts)
{
    const auto kd{P2MRKeyData(prop)};
    if (!kd || kd->first != PSBT_P2MR_OUT_LEAF_SCRIPT) return false;
    leaf_scripts.emplace(kd->second, ParseP2MRLeafScript(kd->second, prop.value));
    return true;
}

std::set<PSBTProprietary> P2MRInputRecords(const std::set<PSBTProprietary>& opaque, const PSBTMLDSASigs& sigs, const PSBTMLDSADerivations& derivs, const PSBTP2MRLeafScripts& leaf_scripts)
{
    std::set<PSBTProprietary> out{opaque};
    for (const auto& [key, sig] : sigs) {
        std::vector<unsigned char> keydata(key.first.begin(), key.first.end());
        keydata.insert(keydata.end(), key.second.begin(), key.second.end());
        out.insert(MakeP2MRRecord(PSBT_IN_PROPRIETARY, PSBT_P2MR_IN_MLDSA_SIG, keydata, sig));
    }
    for (const auto& [pq_pk, deriv] : derivs) {
        std::vector<unsigned char> value{deriv.first};
        VectorWriter w{value, value.size()};
        SerializeKeyOrigin(w, deriv.second);
        out.insert(MakeP2MRRecord(PSBT_IN_PROPRIETARY, PSBT_P2MR_IN_MLDSA_DERIVATION, pq_pk, std::move(value)));
    }
    AddLeafScriptRecords(out, PSBT_IN_PROPRIETARY, PSBT_P2MR_IN_LEAF_SCRIPT, leaf_scripts);
    return out;
}

std::set<PSBTProprietary> P2MROutputRecords(const std::set<PSBTProprietary>& opaque, const PSBTP2MRLeafScripts& leaf_scripts)
{
    std::set<PSBTProprietary> out{opaque};
    AddLeafScriptRecords(out, PSBT_OUT_PROPRIETARY, PSBT_P2MR_OUT_LEAF_SCRIPT, leaf_scripts);
    return out;
}

bool P2MRLeafScriptCommits(const std::vector<unsigned char>& control, const std::pair<std::vector<unsigned char>, int>& leaf, const CScript& script_pubkey)
{
    if (!script_pubkey.IsPayToMerkleRoot()) return false;
    if (control.size() < P2MR_CONTROL_BASE_SIZE || control.size() > P2MR_CONTROL_MAX_SIZE ||
        (control.size() - P2MR_CONTROL_BASE_SIZE) % P2MR_CONTROL_NODE_SIZE != 0) return false;
    const std::span program{script_pubkey.begin() + 2, script_pubkey.end()};
    return VerifyP2MRCommitment(control, program, ComputeTapleafHash(leaf.second, leaf.first));
}

PSBTP2MRLeafScripts CommittingP2MRLeafScripts(const PSBTP2MRLeafScripts& leaf_scripts, const CScript& script_pubkey)
{
    PSBTP2MRLeafScripts out;
    for (const auto& [control, leaf] : leaf_scripts) {
        if (P2MRLeafScriptCommits(control, leaf, script_pubkey)) out.emplace(control, leaf);
    }
    return out;
}

void CheckP2MRLeafScripts(const PSBTP2MRLeafScripts& leaf_scripts, const CScript& script_pubkey)
{
    if (!script_pubkey.IsPayToMerkleRoot()) return;
    for (const auto& [control, leaf] : leaf_scripts) {
        if (!P2MRLeafScriptCommits(control, leaf, script_pubkey)) {
            throw std::ios_base::failure("P2MR leaf script does not commit to the witness program");
        }
    }
}

PSBTP2MRLeafScripts PSBTInput::SerializableP2MRLeafScripts() const
{
    CTxOut utxo;
    if (m_p2mr_leaf_scripts.empty() || !GetUTXO(utxo) || !utxo.scriptPubKey.IsPayToMerkleRoot()) return m_p2mr_leaf_scripts;
    return CommittingP2MRLeafScripts(m_p2mr_leaf_scripts, utxo.scriptPubKey);
}

void PSBTInput::PruneP2MRLeafScripts()
{
    m_p2mr_leaf_scripts = SerializableP2MRLeafScripts();
}

P2MRSpendData P2MRSpendDataFromLeafScripts(const PSBTP2MRLeafScripts& leaf_scripts, const uint256& program)
{
    P2MRSpendData spenddata;
    spenddata.merkle_root = program;
    for (const auto& [control, leaf] : leaf_scripts) {
        if (control.size() < P2MR_CONTROL_BASE_SIZE || control.size() > P2MR_CONTROL_MAX_SIZE ||
            (control.size() - P2MR_CONTROL_BASE_SIZE) % P2MR_CONTROL_NODE_SIZE != 0) continue;
        if (ComputeP2MRMerkleRoot(control, ComputeTapleafHash(leaf.second, leaf.first)) != program) continue;
        spenddata.scripts[leaf].insert(control);
    }
    return spenddata;
}

PartiallySignedTransaction::PartiallySignedTransaction(const CMutableTransaction& tx, uint32_t version) : m_version(version)
{
    assert(m_version == 0 || m_version == 2);

    tx_version = tx.version;
    fallback_locktime = tx.nLockTime;
    inputs.reserve(tx.vin.size());
    for (const CTxIn& input : tx.vin) {
        inputs.emplace_back(GetVersion(), input.prevout.hash, input.prevout.n, input.nSequence);
    }
    outputs.reserve(tx.vout.size());
    for (const CTxOut& output : tx.vout) {
        outputs.emplace_back(GetVersion(), output.nValue, output.scriptPubKey);
    }
}

bool PartiallySignedTransaction::Merge(const PartiallySignedTransaction& psbt)
{
    // Prohibited to merge two PSBTs over different transactions
    std::optional<Txid> this_id = GetUniqueID();
    std::optional<Txid> psbt_id = psbt.GetUniqueID();
    if (!this_id || !psbt_id || this_id != psbt_id) {
        return false;
    }
    if (GetVersion() != psbt.GetVersion()) {
        return false;
    }

    for (unsigned int i = 0; i < inputs.size(); ++i) {
        inputs[i].Merge(psbt.inputs[i]);
    }
    for (unsigned int i = 0; i < outputs.size(); ++i) {
        outputs[i].Merge(psbt.outputs[i]);
    }
    MergeGlobalXPubs(psbt);
    if (fallback_locktime == std::nullopt && psbt.fallback_locktime != std::nullopt) fallback_locktime = psbt.fallback_locktime;

    // Set m_tx_modifiable only if either PSBT had it set
    if (m_tx_modifiable.has_value() || psbt.m_tx_modifiable.has_value()) {
        // In general, we AND the modifiable flags
        std::bitset<8> this_modifiable = m_tx_modifiable.value_or(0);
        std::bitset<8> psbt_modifiable = psbt.m_tx_modifiable.value_or(0);
        std::bitset<8> final_modifiable = this_modifiable & psbt_modifiable;
        // SIGHASH_SINGLE Modifiable (bit 2) needs to be bitwise OR'd
        final_modifiable.set(2, this_modifiable[2] || psbt_modifiable[2]);

        m_tx_modifiable = final_modifiable;
    }

    m_proprietary.insert(psbt.m_proprietary.begin(), psbt.m_proprietary.end());
    unknown.insert(psbt.unknown.begin(), psbt.unknown.end());

    return true;
}

void PartiallySignedTransaction::MergeGlobalXPubs(const PartiallySignedTransaction& psbt)
{
    for (const auto& [origin, xpubs] : psbt.m_xpubs) {
        for (const CExtPubKey& xpub : xpubs) {
            const bool known{std::ranges::any_of(m_xpubs, [&](const auto& entry) { return entry.second.contains(xpub); })};
            if (!known) m_xpubs[origin].insert(xpub);
        }
    }
}

std::optional<uint32_t> PartiallySignedTransaction::ComputeTimeLock() const
{
    if (GetVersion() >= 2) {
        std::optional<uint32_t> time_lock{0};
        std::optional<uint32_t> height_lock{0};
        for (const PSBTInput& input : inputs) {
            if (input.time_locktime.has_value() && !input.height_locktime.has_value()) {
                height_lock.reset(); // Transaction can no longer have a height locktime
                if (!time_lock.has_value()) {
                    return std::nullopt;
                }
            } else if (!input.time_locktime.has_value() && input.height_locktime.has_value()) {
                time_lock.reset(); // Transaction can no longer have a time locktime
                if (!height_lock.has_value()) {
                    return std::nullopt;
                }
            }
            if (input.time_locktime && time_lock.has_value()) {
                time_lock = std::max(time_lock, input.time_locktime);
            }
            if (input.height_locktime && height_lock.has_value()) {
                height_lock = std::max(height_lock, input.height_locktime);
            }
        }
        if (height_lock.has_value() && *height_lock > 0) {
            return *height_lock;
        }
        if (time_lock.has_value() && *time_lock > 0) {
            return *time_lock;
        }
    }
    return fallback_locktime.value_or(0);
}

std::optional<CMutableTransaction> PartiallySignedTransaction::GetUnsignedTx() const
{
    CMutableTransaction mtx;
    mtx.version = tx_version;
    std::optional<uint32_t> locktime = ComputeTimeLock();
    if (!locktime) {
        return std::nullopt;
    }
    mtx.nLockTime = *locktime;
    uint32_t max_sequence = CTxIn::SEQUENCE_FINAL;
    for (const PSBTInput& input : inputs) {
        CTxIn txin;
        txin.prevout.hash = input.prev_txid;
        txin.prevout.n = input.prev_out;
        txin.nSequence = input.sequence.value_or(max_sequence);
        mtx.vin.push_back(txin);
    }
    for (const PSBTOutput& output : outputs) {
        CTxOut txout;
        txout.nValue = output.amount;
        txout.scriptPubKey = output.script;
        mtx.vout.push_back(txout);
    }
    return mtx;
}

std::optional<Txid> PartiallySignedTransaction::GetUniqueID() const
{
    // Get the unsigned transaction
    std::optional<CMutableTransaction> mtx = GetUnsignedTx();
    if (!mtx) {
        return std::nullopt;
    }
    if (GetVersion() >= 2) {
        for (CTxIn& txin : mtx->vin) {
            txin.nSequence = 0;
        }
    }
    return mtx->GetHash();
}

bool PartiallySignedTransaction::AddInput(const PSBTInput& psbtin)
{
    // The input being added must be for this PSBT's version
    if (psbtin.GetVersion() != GetVersion()) {
        return false;
    }

    // Prevent duplicate inputs
    if (std::find_if(inputs.begin(), inputs.end(),
        [psbtin](const PSBTInput& psbt) {
            return psbt.prev_txid == psbtin.prev_txid && psbt.prev_out == psbtin.prev_out;
        }
    ) != inputs.end()) {
        return false;
    }

    if (GetVersion() < 2) {
        // This is a v0 psbt, so do the v0 AddInput
        inputs.push_back(psbtin);
        inputs.back().partial_sigs.clear();
        inputs.back().final_script_sig.clear();
        inputs.back().final_script_witness.SetNull();
        return true;
    }

    // Check inputs modifiable flag
    if (!m_tx_modifiable.has_value() || !m_tx_modifiable->test(0)) {
        return false;
    }

    // Determine if we need to iterate the inputs.
    // For now, we only do this if the new input has a required time lock.
    // BIP 370 states that we should also do this if m_tx_modifiable's bit 2 is set
    // (Has SIGHASH_SINGLE flag) but since we are only adding inputs at the end of the vector,
    // we don't care about that.
    bool iterate_inputs = psbtin.time_locktime != std::nullopt || psbtin.height_locktime != std::nullopt;
    if (iterate_inputs) {
        std::optional<uint32_t> old_timelock = ComputeTimeLock();
        if (!old_timelock) {
            return false;
        }

        std::optional<uint32_t> time_lock = psbtin.time_locktime;
        std::optional<uint32_t> height_lock = psbtin.height_locktime;
        bool has_sigs = false;
        for (const PSBTInput& input : inputs) {
            if (input.time_locktime.has_value() && !input.height_locktime.has_value()) {
                height_lock.reset(); // Transaction can no longer have a height locktime
                if (time_lock == std::nullopt) {
                    return false;
                }
            } else if (!input.time_locktime.has_value() && input.height_locktime.has_value()) {
                time_lock.reset(); // Transaction can no longer have a time locktime
                if (height_lock == std::nullopt) {
                    return false;
                }
            }
            if (input.time_locktime && time_lock.has_value()) {
                time_lock = std::max(time_lock, input.time_locktime);
            }
            if (input.height_locktime && height_lock.has_value()) {
                height_lock = std::max(height_lock, input.height_locktime);
            }
            if (input.HasSignatures()) {
                has_sigs = true;
            }
        }
        uint32_t new_timelock = fallback_locktime.value_or(0);
        if (height_lock.has_value() && *height_lock > 0) {
            new_timelock = *height_lock;
        } else if (time_lock.has_value() && *time_lock > 0) {
            new_timelock = *time_lock;
        }
        if (has_sigs && *old_timelock != new_timelock) {
            return false;
        }
    }

    // Add the input to the end
    inputs.push_back(psbtin);
    return true;
}

bool PartiallySignedTransaction::AddOutput(const PSBTOutput& psbtout)
{
    // The output being added must be for this PSBT's version
    if (psbtout.GetVersion() != GetVersion()) {
        return false;
    }

    if (GetVersion() < 2) {
        // This is a v0 psbt, do the v0 AddOutput
        outputs.push_back(psbtout);
        return true;
    }

    // No global tx, must be PSBTv2
    // Check outputs are modifiable
    if (!m_tx_modifiable.has_value() || !m_tx_modifiable->test(1)) {
        return false;
    }
    outputs.push_back(psbtout);

    return true;
}

bool PSBTInput::GetUTXO(CTxOut& utxo) const
{
    if (non_witness_utxo) {
        if (prev_out >= non_witness_utxo->vout.size()) {
            return false;
        }
        if (non_witness_utxo->GetHash() != prev_txid) {
            return false;
        }
        utxo = non_witness_utxo->vout[prev_out];
    } else if (!witness_utxo.IsNull()) {
        utxo = witness_utxo;
    } else {
        return false;
    }
    return true;
}

COutPoint PSBTInput::GetOutPoint() const
{
    return COutPoint(prev_txid, prev_out);
}

void PSBTInput::FillSignatureData(SignatureData& sigdata) const
{
    if (!final_script_sig.empty()) {
        sigdata.scriptSig = final_script_sig;
        sigdata.complete = true;
    }
    if (!final_script_witness.IsNull()) {
        sigdata.scriptWitness = final_script_witness;
        sigdata.complete = true;
    }
    if (sigdata.complete) {
        return;
    }

    sigdata.signatures.insert(partial_sigs.begin(), partial_sigs.end());
    if (!redeem_script.empty()) {
        sigdata.redeem_script = redeem_script;
    }
    if (!witness_script.empty()) {
        sigdata.witness_script = witness_script;
    }
    for (const auto& key_pair : hd_keypaths) {
        sigdata.misc_pubkeys.emplace(key_pair.first.GetID(), key_pair);
    }
    if (!m_tap_key_sig.empty()) {
        sigdata.taproot_key_path_sig = m_tap_key_sig;
    }
    for (const auto& [pubkey_leaf, sig] : m_tap_script_sigs) {
        sigdata.taproot_script_sigs.emplace(pubkey_leaf, sig);
    }
    if (!m_tap_internal_key.IsNull()) {
        sigdata.tr_spenddata.internal_key = m_tap_internal_key;
    }
    if (!m_tap_merkle_root.IsNull()) {
        sigdata.tr_spenddata.merkle_root = m_tap_merkle_root;
    }
    for (const auto& [leaf_script, control_block] : m_tap_scripts) {
        sigdata.tr_spenddata.scripts.emplace(leaf_script, control_block);
    }
    for (const auto& [pubkey, leaf_origin] : m_tap_bip32_paths) {
        sigdata.taproot_misc_pubkeys.emplace(pubkey, leaf_origin);
        sigdata.tap_pubkeys.emplace(Hash160(pubkey), pubkey);
    }
    for (const auto& [hash, preimage] : ripemd160_preimages) {
        sigdata.ripemd160_preimages.emplace(std::vector<unsigned char>(hash.begin(), hash.end()), preimage);
    }
    for (const auto& [hash, preimage] : sha256_preimages) {
        sigdata.sha256_preimages.emplace(std::vector<unsigned char>(hash.begin(), hash.end()), preimage);
    }
    for (const auto& [hash, preimage] : hash160_preimages) {
        sigdata.hash160_preimages.emplace(std::vector<unsigned char>(hash.begin(), hash.end()), preimage);
    }
    for (const auto& [hash, preimage] : hash256_preimages) {
        sigdata.hash256_preimages.emplace(std::vector<unsigned char>(hash.begin(), hash.end()), preimage);
    }
    sigdata.musig2_pubkeys.insert(m_musig2_participants.begin(), m_musig2_participants.end());
    for (const auto& [agg_key_lh, pubnonces] : m_musig2_pubnonces) {
        sigdata.musig2_pubnonces[agg_key_lh].insert(pubnonces.begin(), pubnonces.end());
    }
    for (const auto& [agg_key_lh, psigs] : m_musig2_partial_sigs) {
        sigdata.musig2_partial_sigs[agg_key_lh].insert(psigs.begin(), psigs.end());
    }
    // P2MR: ML-DSA signatures and origins, and the leaf scripts that commit to the (known) P2MR program only, so
    // that p2mr_spenddata is always keyed by its own merkle root.
    sigdata.mldsa_script_sigs.insert(m_mldsa_sigs.begin(), m_mldsa_sigs.end());
    for (const auto& [pq_pk, deriv] : m_mldsa_derivations) {
        sigdata.mldsa_misc_pubkeys.emplace(pq_pk, deriv.second);
    }
    CTxOut utxo;
    if (!m_p2mr_leaf_scripts.empty() && GetUTXO(utxo) && utxo.scriptPubKey.IsPayToMerkleRoot()) {
        const uint256 program{std::span{utxo.scriptPubKey}.subspan(2)};
        P2MRSpendData spenddata{P2MRSpendDataFromLeafScripts(m_p2mr_leaf_scripts, program)};
        if (sigdata.p2mr_spenddata.merkle_root.IsNull()) sigdata.p2mr_spenddata.merkle_root = program;
        if (!spenddata.scripts.empty() && sigdata.p2mr_spenddata.merkle_root == program) {
            sigdata.p2mr_spenddata.Merge(std::move(spenddata));
        }
    }
}

void PSBTInput::FromSignatureData(const SignatureData& sigdata)
{
    if (sigdata.complete) {
        partial_sigs.clear();
        hd_keypaths.clear();
        redeem_script.clear();
        witness_script.clear();
        m_mldsa_sigs.clear();
        m_mldsa_derivations.clear();
        m_p2mr_leaf_scripts.clear();

        if (!sigdata.scriptSig.empty()) {
            final_script_sig = sigdata.scriptSig;
        }
        if (!sigdata.scriptWitness.IsNull()) {
            final_script_witness = sigdata.scriptWitness;
        }
        return;
    }

    partial_sigs.insert(sigdata.signatures.begin(), sigdata.signatures.end());
    if (redeem_script.empty() && !sigdata.redeem_script.empty()) {
        redeem_script = sigdata.redeem_script;
    }
    if (witness_script.empty() && !sigdata.witness_script.empty()) {
        witness_script = sigdata.witness_script;
    }
    for (const auto& entry : sigdata.misc_pubkeys) {
        hd_keypaths.emplace(entry.second);
    }
    if (!sigdata.taproot_key_path_sig.empty()) {
        m_tap_key_sig = sigdata.taproot_key_path_sig;
    }
    for (const auto& [pubkey_leaf, sig] : sigdata.taproot_script_sigs) {
        m_tap_script_sigs.emplace(pubkey_leaf, sig);
    }
    if (!sigdata.tr_spenddata.internal_key.IsNull()) {
        m_tap_internal_key = sigdata.tr_spenddata.internal_key;
    }
    if (!sigdata.tr_spenddata.merkle_root.IsNull()) {
        m_tap_merkle_root = sigdata.tr_spenddata.merkle_root;
    }
    for (const auto& [leaf_script, control_block] : sigdata.tr_spenddata.scripts) {
        m_tap_scripts.emplace(leaf_script, control_block);
    }
    for (const auto& [pubkey, leaf_origin] : sigdata.taproot_misc_pubkeys) {
        m_tap_bip32_paths.emplace(pubkey, leaf_origin);
    }
    m_musig2_participants.insert(sigdata.musig2_pubkeys.begin(), sigdata.musig2_pubkeys.end());
    for (const auto& [agg_key_lh, pubnonces] : sigdata.musig2_pubnonces) {
        m_musig2_pubnonces[agg_key_lh].insert(pubnonces.begin(), pubnonces.end());
    }
    for (const auto& [agg_key_lh, psigs] : sigdata.musig2_partial_sigs) {
        m_musig2_partial_sigs[agg_key_lh].insert(psigs.begin(), psigs.end());
    }
    for (const auto& [hash, preimage] : sigdata.ripemd160_preimages) {
        ripemd160_preimages.emplace(std::vector<unsigned char>(hash.begin(), hash.end()), preimage);
    }
    for (const auto& [hash, preimage] : sigdata.sha256_preimages) {
        sha256_preimages.emplace(std::vector<unsigned char>(hash.begin(), hash.end()), preimage);
    }
    for (const auto& [hash, preimage] : sigdata.hash160_preimages) {
        hash160_preimages.emplace(std::vector<unsigned char>(hash.begin(), hash.end()), preimage);
    }
    for (const auto& [hash, preimage] : sigdata.hash256_preimages) {
        hash256_preimages.emplace(std::vector<unsigned char>(hash.begin(), hash.end()), preimage);
    }
    m_mldsa_sigs.insert(sigdata.mldsa_script_sigs.begin(), sigdata.mldsa_script_sigs.end());
    for (const auto& [pq_pk, origin] : sigdata.mldsa_misc_pubkeys) {
        if (const auto param{PSBTP2MRParamByte(pq_pk.size())}) m_mldsa_derivations.emplace(pq_pk, std::make_pair(*param, origin));
    }
    if (!sigdata.p2mr_spenddata.merkle_root.IsNull()) {
        for (const auto& [leaf, control_blocks] : sigdata.p2mr_spenddata.scripts) {
            for (const auto& control : control_blocks) m_p2mr_leaf_scripts.emplace(control, leaf);
        }
    }
}

void PSBTInput::Merge(const PSBTInput& input)
{
    if (!non_witness_utxo && input.non_witness_utxo) non_witness_utxo = input.non_witness_utxo;
    if (witness_utxo.IsNull() && !input.witness_utxo.IsNull()) {
        witness_utxo = input.witness_utxo;
    }

    partial_sigs.insert(input.partial_sigs.begin(), input.partial_sigs.end());
    ripemd160_preimages.insert(input.ripemd160_preimages.begin(), input.ripemd160_preimages.end());
    sha256_preimages.insert(input.sha256_preimages.begin(), input.sha256_preimages.end());
    hash160_preimages.insert(input.hash160_preimages.begin(), input.hash160_preimages.end());
    hash256_preimages.insert(input.hash256_preimages.begin(), input.hash256_preimages.end());
    hd_keypaths.insert(input.hd_keypaths.begin(), input.hd_keypaths.end());
    m_proprietary.insert(input.m_proprietary.begin(), input.m_proprietary.end());
    unknown.insert(input.unknown.begin(), input.unknown.end());
    m_tap_script_sigs.insert(input.m_tap_script_sigs.begin(), input.m_tap_script_sigs.end());
    // Merge by control block, the serialized key (BIP 371), to avoid duplicate keys. Keep the
    // leaf script already present; BIP 174 lets the Combiner pick arbitrarily on conflict.
    std::set<std::vector<unsigned char>> seen_control_blocks;
    for (const auto& [_, control_blocks] : m_tap_scripts) {
        seen_control_blocks.insert(control_blocks.begin(), control_blocks.end());
    }
    for (const auto& [leaf, control_blocks] : input.m_tap_scripts) {
        for (const auto& control_block : control_blocks) {
            if (seen_control_blocks.insert(control_block).second) m_tap_scripts[leaf].insert(control_block);
        }
    }
    m_tap_bip32_paths.insert(input.m_tap_bip32_paths.begin(), input.m_tap_bip32_paths.end());
    m_mldsa_sigs.insert(input.m_mldsa_sigs.begin(), input.m_mldsa_sigs.end());
    m_mldsa_derivations.insert(input.m_mldsa_derivations.begin(), input.m_mldsa_derivations.end());
    // Leaf scripts: on a control block collision prefer the entry that commits to the (now merged) UTXO's program,
    // then drop every entry that does not, so unchecked entries can never make the PSBT undecodable.
    CTxOut utxo;
    const bool have_p2mr_utxo{GetUTXO(utxo) && utxo.scriptPubKey.IsPayToMerkleRoot()};
    for (const auto& [control, leaf] : input.m_p2mr_leaf_scripts) {
        auto [it, inserted] = m_p2mr_leaf_scripts.emplace(control, leaf);
        if (!inserted && have_p2mr_utxo && !P2MRLeafScriptCommits(it->first, it->second, utxo.scriptPubKey) &&
            P2MRLeafScriptCommits(control, leaf, utxo.scriptPubKey)) {
            it->second = leaf;
        }
    }
    PruneP2MRLeafScripts();

    if (redeem_script.empty() && !input.redeem_script.empty()) redeem_script = input.redeem_script;
    if (witness_script.empty() && !input.witness_script.empty()) witness_script = input.witness_script;
    if (final_script_sig.empty() && !input.final_script_sig.empty()) final_script_sig = input.final_script_sig;
    if (final_script_witness.IsNull() && !input.final_script_witness.IsNull()) final_script_witness = input.final_script_witness;
    if (m_tap_key_sig.empty() && !input.m_tap_key_sig.empty()) m_tap_key_sig = input.m_tap_key_sig;
    if (m_tap_internal_key.IsNull() && !input.m_tap_internal_key.IsNull()) m_tap_internal_key = input.m_tap_internal_key;
    if (m_tap_merkle_root.IsNull() && !input.m_tap_merkle_root.IsNull()) m_tap_merkle_root = input.m_tap_merkle_root;
    m_musig2_participants.insert(input.m_musig2_participants.begin(), input.m_musig2_participants.end());
    for (const auto& [agg_key_lh, pubnonces] : input.m_musig2_pubnonces) {
        m_musig2_pubnonces[agg_key_lh].insert(pubnonces.begin(), pubnonces.end());
    }
    for (const auto& [agg_key_lh, psigs] : input.m_musig2_partial_sigs) {
        m_musig2_partial_sigs[agg_key_lh].insert(psigs.begin(), psigs.end());
    }
    if (sighash_type == std::nullopt && input.sighash_type != std::nullopt) sighash_type = input.sighash_type;
    if (sequence == std::nullopt && input.sequence != std::nullopt) sequence = input.sequence;
    if (time_locktime == std::nullopt && input.time_locktime != std::nullopt) time_locktime = input.time_locktime;
    if (height_locktime == std::nullopt && input.height_locktime != std::nullopt) height_locktime = input.height_locktime;
}

bool PSBTInput::HasSignatures() const
{
    return !final_script_sig.empty()
           || !final_script_witness.IsNull()
           || !partial_sigs.empty()
           || !m_tap_key_sig.empty()
           || !m_tap_script_sigs.empty()
           || !m_mldsa_sigs.empty()
           || !m_musig2_partial_sigs.empty();
}

void PSBTOutput::FillSignatureData(SignatureData& sigdata) const
{
    if (!redeem_script.empty()) {
        sigdata.redeem_script = redeem_script;
    }
    if (!witness_script.empty()) {
        sigdata.witness_script = witness_script;
    }
    for (const auto& key_pair : hd_keypaths) {
        sigdata.misc_pubkeys.emplace(key_pair.first.GetID(), key_pair);
    }
    if (!m_tap_tree.empty() && m_tap_internal_key.IsFullyValid()) {
        TaprootBuilder builder;
        for (const auto& [depth, leaf_ver, script] : m_tap_tree) {
            builder.Add((int)depth, script, (int)leaf_ver, /*track=*/true);
        }
        assert(builder.IsComplete());
        builder.Finalize(m_tap_internal_key);
        TaprootSpendData spenddata = builder.GetSpendData();

        sigdata.tr_spenddata.internal_key = m_tap_internal_key;
        sigdata.tr_spenddata.Merge(spenddata);
        sigdata.tr_builder = builder;
    }
    for (const auto& [pubkey, leaf_origin] : m_tap_bip32_paths) {
        sigdata.taproot_misc_pubkeys.emplace(pubkey, leaf_origin);
        sigdata.tap_pubkeys.emplace(Hash160(pubkey), pubkey);
    }
    sigdata.musig2_pubkeys.insert(m_musig2_participants.begin(), m_musig2_participants.end());
    if (!m_p2mr_leaf_scripts.empty() && script.IsPayToMerkleRoot()) {
        const uint256 program{std::span{script}.subspan(2)};
        sigdata.p2mr_spenddata = P2MRSpendDataFromLeafScripts(m_p2mr_leaf_scripts, program);
    }
}

void PSBTOutput::FromSignatureData(const SignatureData& sigdata)
{
    if (redeem_script.empty() && !sigdata.redeem_script.empty()) {
        redeem_script = sigdata.redeem_script;
    }
    if (witness_script.empty() && !sigdata.witness_script.empty()) {
        witness_script = sigdata.witness_script;
    }
    for (const auto& entry : sigdata.misc_pubkeys) {
        hd_keypaths.emplace(entry.second);
    }
    if (!sigdata.tr_spenddata.internal_key.IsNull()) {
        m_tap_internal_key = sigdata.tr_spenddata.internal_key;
    }
    if (sigdata.tr_builder.has_value() && sigdata.tr_builder->HasScripts()) {
        m_tap_tree = sigdata.tr_builder->GetTreeTuples();
    }
    for (const auto& [pubkey, leaf_origin] : sigdata.taproot_misc_pubkeys) {
        m_tap_bip32_paths.emplace(pubkey, leaf_origin);
    }
    m_musig2_participants.insert(sigdata.musig2_pubkeys.begin(), sigdata.musig2_pubkeys.end());
    if (!sigdata.p2mr_spenddata.merkle_root.IsNull()) {
        for (const auto& [leaf, control_blocks] : sigdata.p2mr_spenddata.scripts) {
            for (const auto& control : control_blocks) m_p2mr_leaf_scripts.emplace(control, leaf);
        }
    }
}

void PSBTOutput::Merge(const PSBTOutput& output)
{
    hd_keypaths.insert(output.hd_keypaths.begin(), output.hd_keypaths.end());
    m_proprietary.insert(output.m_proprietary.begin(), output.m_proprietary.end());
    unknown.insert(output.unknown.begin(), output.unknown.end());
    m_tap_bip32_paths.insert(output.m_tap_bip32_paths.begin(), output.m_tap_bip32_paths.end());
    for (const auto& [control, leaf] : output.m_p2mr_leaf_scripts) {
        auto [it, inserted] = m_p2mr_leaf_scripts.emplace(control, leaf);
        if (!inserted && !P2MRLeafScriptCommits(it->first, it->second, script) && P2MRLeafScriptCommits(control, leaf, script)) {
            it->second = leaf;
        }
    }
    m_p2mr_leaf_scripts = CommittingP2MRLeafScripts(m_p2mr_leaf_scripts, script);

    if (redeem_script.empty() && !output.redeem_script.empty()) redeem_script = output.redeem_script;
    if (witness_script.empty() && !output.witness_script.empty()) witness_script = output.witness_script;
    if (m_tap_internal_key.IsNull() && !output.m_tap_internal_key.IsNull()) m_tap_internal_key = output.m_tap_internal_key;
    if (m_tap_tree.empty() && !output.m_tap_tree.empty()) m_tap_tree = output.m_tap_tree;
    m_musig2_participants.insert(output.m_musig2_participants.begin(), output.m_musig2_participants.end());
}

bool PSBTInputSigned(const PSBTInput& input)
{
    return !input.final_script_sig.empty() || !input.final_script_witness.IsNull();
}

bool PSBTInputSignedAndVerified(const PartiallySignedTransaction& psbt, unsigned int input_index, const PrecomputedTransactionData* txdata)
{
    CTxOut utxo;
    assert(input_index < psbt.inputs.size());
    const PSBTInput& input = psbt.inputs[input_index];

    if (input.non_witness_utxo) {
        // If we're taking our information from a non-witness UTXO, verify that it matches the prevout.
        COutPoint prevout = input.GetOutPoint();
        if (prevout.n >= input.non_witness_utxo->vout.size()) {
            return false;
        }
        if (input.non_witness_utxo->GetHash() != prevout.hash) {
            return false;
        }
        utxo = input.non_witness_utxo->vout[prevout.n];
    } else if (!input.witness_utxo.IsNull()) {
        utxo = input.witness_utxo;
    } else {
        return false;
    }

    std::optional<CMutableTransaction> unsigned_tx = psbt.GetUnsignedTx();
    if (!unsigned_tx) {
        return false;
    }
    const CMutableTransaction& tx = *unsigned_tx;
    if (txdata) {
        return VerifyScript(input.final_script_sig, utxo.scriptPubKey, &input.final_script_witness, SelfVerifyScriptFlags(utxo.scriptPubKey), MutableTransactionSignatureChecker{&tx, input_index, utxo.nValue, *txdata, MissingDataBehavior::FAIL});
    } else {
        return VerifyScript(input.final_script_sig, utxo.scriptPubKey, &input.final_script_witness, SelfVerifyScriptFlags(utxo.scriptPubKey), MutableTransactionSignatureChecker{&tx, input_index, utxo.nValue, MissingDataBehavior::FAIL});
    }
}

size_t CountPSBTUnsignedInputs(const PartiallySignedTransaction& psbt) {
    size_t count = 0;
    for (const auto& input : psbt.inputs) {
        if (!PSBTInputSigned(input)) {
            count++;
        }
    }

    return count;
}

void UpdatePSBTOutput(const SigningProvider& provider, PartiallySignedTransaction& psbt, int index)
{
    std::optional<CMutableTransaction> unsigned_tx = psbt.GetUnsignedTx();
    if (!unsigned_tx) {
        return;
    }
    const CTxOut& out = unsigned_tx->vout.at(index);
    PSBTOutput& psbt_out = psbt.outputs.at(index);

    // Fill a SignatureData with output info
    SignatureData sigdata;
    psbt_out.FillSignatureData(sigdata);

    // Construct a would-be spend of this output, to update sigdata with.
    // Note that ProduceSignature is used to fill in metadata (not actual signatures),
    // so provider does not need to provide any private keys (it can be a HidingSigningProvider).
    CMutableTransaction tx{};
    tx.vin.emplace_back();
    // P2MR leaves are only signed with SIGHASH_DEFAULT (no signature is made here: there is no txdata).
    MutableTransactionSignatureCreator creator(tx, /*input_idx=*/0, out.nValue, {.sighash_type = out.scriptPubKey.IsPayToMerkleRoot() ? SIGHASH_DEFAULT : SIGHASH_ALL});
    ProduceSignature(provider, creator, out.scriptPubKey, sigdata);

    // Put redeem_script, witness_script, key paths, into PSBTOutput.
    psbt_out.FromSignatureData(sigdata);
}

std::optional<PrecomputedTransactionData> PrecomputePSBTData(const PartiallySignedTransaction& psbt)
{
    std::optional<CMutableTransaction> unsigned_tx = psbt.GetUnsignedTx();
    if (!unsigned_tx) {
        return std::nullopt;
    }
    const CMutableTransaction& tx = *unsigned_tx;
    bool have_all_spent_outputs = true;
    std::vector<CTxOut> utxos;
    for (const PSBTInput& input : psbt.inputs) {
        if (!input.GetUTXO(utxos.emplace_back())) have_all_spent_outputs = false;
    }
    PrecomputedTransactionData txdata;
    if (have_all_spent_outputs) {
        txdata.Init(tx, std::move(utxos), true);
    } else {
        txdata.Init(tx, {}, true);
    }
    return txdata;
}

util::Expected<void, PSBTError> SignPSBTInput(const SigningProvider& provider, PartiallySignedTransaction& psbt, int index, const PrecomputedTransactionData* txdata, const common::PSBTFillOptions& options,  SignatureData* out_sigdata)
{
    PSBTInput& input = psbt.inputs.at(index);
    std::optional<CMutableTransaction> unsigned_tx = psbt.GetUnsignedTx();
    if (!unsigned_tx) {
        return util::Unexpected{PSBTError::INVALID_TX};
    }
    const CMutableTransaction& tx = *unsigned_tx;

    if (PSBTInputSignedAndVerified(psbt, index, txdata)) {
        return {};
    }

    // Drop P2MR leaf scripts that do not commit to the (known) UTXO before using them.
    input.PruneP2MRLeafScripts();

    // Fill SignatureData with input info
    SignatureData sigdata;
    input.FillSignatureData(sigdata);

    // Get UTXO
    bool require_witness_sig = false;
    CTxOut utxo;

    if (input.non_witness_utxo) {
        // If we're taking our information from a non-witness UTXO, verify that it matches the prevout.
        COutPoint prevout = input.GetOutPoint();
        if (prevout.n >= input.non_witness_utxo->vout.size()) {
            return util::Unexpected{PSBTError::MISSING_INPUTS};
        }
        if (input.non_witness_utxo->GetHash() != prevout.hash) {
            return util::Unexpected{PSBTError::MISSING_INPUTS};
        }
        utxo = input.non_witness_utxo->vout[prevout.n];
    } else if (!input.witness_utxo.IsNull()) {
        utxo = input.witness_utxo;
        // When we're taking our information from a witness UTXO, we can't verify it is actually data from
        // the output being spent. This is safe in case a witness signature is produced (which includes this
        // information directly in the hash), but not for non-witness signatures. Remember that we require
        // a witness signature in this situation.
        require_witness_sig = true;
    } else {
        return util::Unexpected{PSBTError::MISSING_INPUTS};
    }

    // Get the sighash type
    // If both the field and the parameter are provided, they must match
    // If only the parameter is provided, use it and add it to the PSBT if it is other than SIGHASH_DEFAULT
    // for all input types, and not SIGHASH_ALL for non-taproot input types.
    // If neither are provided, use SIGHASH_DEFAULT if it is taproot, and SIGHASH_ALL for everything else.
    const bool is_p2mr{utxo.scriptPubKey.IsPayToMerkleRoot()};
    int sighash{options.sighash_type.value_or(utxo.scriptPubKey.IsPayToTaproot() || is_p2mr ? SIGHASH_DEFAULT : SIGHASH_ALL)};
    // P2MR hybrid leaves are only signed with SIGHASH_DEFAULT.
    if (is_p2mr && (sighash != SIGHASH_DEFAULT || (input.sighash_type && *input.sighash_type != SIGHASH_DEFAULT))) {
        return util::Unexpected{PSBTError::P2MR_SIGHASH};
    }

    // For user safety, the desired sighash must be provided if the PSBT wants something other than the default set in the previous line.
    if (input.sighash_type && input.sighash_type != sighash) {
        return util::Unexpected{PSBTError::SIGHASH_MISMATCH};
    }
    // Set the PSBT sighash field when sighash is not DEFAULT or ALL
    // DEFAULT is allowed for non-taproot inputs since DEFAULT may be passed for them (e.g. the psbt being signed also has taproot inputs)
    // Note that signing already aliases DEFAULT to ALL for non-taproot inputs.
    if (utxo.scriptPubKey.IsPayToTaproot() || is_p2mr ? sighash != SIGHASH_DEFAULT :
                                            (sighash != SIGHASH_DEFAULT && sighash != SIGHASH_ALL)) {
        input.sighash_type = sighash;
    }

    // Check all existing signatures use the sighash type
    if (sighash == SIGHASH_DEFAULT) {
        if (!input.m_tap_key_sig.empty() && input.m_tap_key_sig.size() != 64) {
            return util::Unexpected{PSBTError::SIGHASH_MISMATCH};
        }
        for (const auto& [_, sig] : input.m_tap_script_sigs) {
            if (sig.size() != 64) return util::Unexpected{PSBTError::SIGHASH_MISMATCH};
        }
    } else {
        if (!input.m_tap_key_sig.empty() && (input.m_tap_key_sig.size() != 65 || input.m_tap_key_sig.back() != sighash)) {
            return util::Unexpected{PSBTError::SIGHASH_MISMATCH};
        }
        for (const auto& [_, sig] : input.m_tap_script_sigs) {
            if (sig.size() != 65 || sig.back() != sighash) return util::Unexpected{PSBTError::SIGHASH_MISMATCH};
        }
        for (const auto& [_, sig] : input.partial_sigs) {
            if (sig.second.back() != sighash) return util::Unexpected{PSBTError::SIGHASH_MISMATCH};
        }
    }

    sigdata.witness = false;
    bool sig_complete;
    if (txdata == nullptr) {
        sig_complete = ProduceSignature(provider, DUMMY_SIGNATURE_CREATOR, utxo.scriptPubKey, sigdata);
    } else {
        MutableTransactionSignatureCreator creator(tx, index, utxo.nValue, txdata, {.sighash_type = sighash});
        sig_complete = ProduceSignature(provider, creator, utxo.scriptPubKey, sigdata);
    }
    // Verify that a witness signature was produced in case one was required.
    if (require_witness_sig && !sigdata.witness) return util::Unexpected{PSBTError::INCOMPLETE};

    // If we are not finalizing, set sigdata.complete to false to not set the scriptWitness
    if (!options.finalize && sigdata.complete) sigdata.complete = false;

    input.FromSignatureData(sigdata);

    // If we have a witness signature, put a witness UTXO.
    if (sigdata.witness) {
        input.witness_utxo = utxo;
        // We can remove the non_witness_utxo if and only if there are no non-segwit or segwit v0
        // inputs in this transaction. Since this requires inspecting the entire transaction, this
        // is something for the caller to deal with (i.e. FillPSBT).
    }

    // Fill in the missing info
    if (out_sigdata) {
        out_sigdata->missing_pubkeys = sigdata.missing_pubkeys;
        out_sigdata->missing_sigs = sigdata.missing_sigs;
        out_sigdata->missing_redeem_script = sigdata.missing_redeem_script;
        out_sigdata->missing_witness_script = sigdata.missing_witness_script;
    }

    if (!sig_complete) return util::Unexpected{PSBTError::INCOMPLETE};
    return {};
}

void RemoveUnnecessaryTransactions(PartiallySignedTransaction& psbtx)
{
    // Figure out if any non_witness_utxos should be dropped
    std::vector<unsigned int> to_drop;
    for (unsigned int i = 0; i < psbtx.inputs.size(); ++i) {
        const auto& input = psbtx.inputs.at(i);
        int wit_ver;
        std::vector<unsigned char> wit_prog;
        if (input.witness_utxo.IsNull() || !input.witness_utxo.scriptPubKey.IsWitnessProgram(wit_ver, wit_prog)) {
            // There's a non-segwit input, so we cannot drop any non_witness_utxos
            to_drop.clear();
            break;
        }
        if (wit_ver == 0) {
            // Segwit v0, so we cannot drop any non_witness_utxos
            to_drop.clear();
            break;
        }
        // non_witness_utxos cannot be dropped if the sighash type includes SIGHASH_ANYONECANPAY
        // Since callers should have called SignPSBTInput which updates the sighash type in the PSBT, we only
        // need to look at that field. If it is not present, then we can assume SIGHASH_DEFAULT or SIGHASH_ALL.
        if (input.sighash_type != std::nullopt && (*input.sighash_type & 0x80) == SIGHASH_ANYONECANPAY) {
            to_drop.clear();
            break;
        }

        if (input.non_witness_utxo) {
            to_drop.push_back(i);
        }
    }

    // Drop the non_witness_utxos that we can drop
    for (unsigned int i : to_drop) {
        psbtx.inputs.at(i).non_witness_utxo = nullptr;
    }
}

bool FinalizePSBT(PartiallySignedTransaction& psbtx)
{
    // Finalize input signatures -- in case we have partial signatures that add up to a complete
    //   signature, but have not combined them yet (e.g. because the combiner that created this
    //   PartiallySignedTransaction did not understand them), this will combine them into a final
    //   script.
    bool complete = true;
    std::optional<PrecomputedTransactionData> txdata_res = PrecomputePSBTData(psbtx);
    if (!txdata_res) {
        return false;
    }
    const PrecomputedTransactionData& txdata = *txdata_res;
    for (unsigned int i = 0; i < psbtx.inputs.size(); ++i) {
        PSBTInput& input = psbtx.inputs.at(i);
        const auto sign_result = SignPSBTInput(DUMMY_SIGNING_PROVIDER, psbtx, i, &txdata, {.sighash_type = input.sighash_type, .finalize = true}, /*out_sigdata=*/nullptr);
        complete &= sign_result.has_value();
    }

    return complete;
}

bool FinalizeAndExtractPSBT(PartiallySignedTransaction& psbtx, CMutableTransaction& result)
{
    // It's not safe to extract a PSBT that isn't finalized, and there's no easy way to check
    //   whether a PSBT is finalized without finalizing it, so we just do this.
    if (!FinalizePSBT(psbtx)) {
        return false;
    }

    std::optional<CMutableTransaction> unsigned_tx = psbtx.GetUnsignedTx();
    if (!unsigned_tx) {
        return false;
    }
    result = *unsigned_tx;
    for (unsigned int i = 0; i < result.vin.size(); ++i) {
        result.vin[i].scriptSig = psbtx.inputs[i].final_script_sig;
        result.vin[i].scriptWitness = psbtx.inputs[i].final_script_witness;
    }
    return true;
}

std::optional<PartiallySignedTransaction> CombinePSBTs(const std::vector<PartiallySignedTransaction>& psbtxs)
{
    PartiallySignedTransaction out = psbtxs[0]; // Copy the first one

    // Merge
    for (auto it = std::next(psbtxs.begin()); it != psbtxs.end(); ++it) {
        if (!out.Merge(*it)) {
            return std::nullopt;
        }
    }
    return out;
}

std::string PSBTRoleName(PSBTRole role) {
    switch (role) {
    case PSBTRole::CREATOR: return "creator";
    case PSBTRole::UPDATER: return "updater";
    case PSBTRole::SIGNER: return "signer";
    case PSBTRole::FINALIZER: return "finalizer";
    case PSBTRole::EXTRACTOR: return "extractor";
    } // no default case, so the compiler can warn about missing cases
    assert(false);
}

util::Result<PartiallySignedTransaction> DecodeBase64PSBT(const std::string& base64_tx)
{
    auto tx_data = DecodeBase64(base64_tx);
    if (!tx_data) {
        return util::Error{Untranslated("invalid base64")};
    }
    return DecodeRawPSBT(MakeByteSpan(*tx_data));
}

util::Result<PartiallySignedTransaction> DecodeRawPSBT(std::span<const std::byte> tx_data)
{
    SpanReader ss_data{tx_data};
    try {
        PartiallySignedTransaction psbt(deserialize, ss_data);
        if (!ss_data.empty()) {
            return util::Error{Untranslated("extra data after PSBT")};
        }
        return psbt;
    } catch (const std::exception& e) {
        return util::Error{Untranslated(e.what())};
    }
}

uint32_t PartiallySignedTransaction::GetVersion() const
{
    if (m_version != std::nullopt) {
        return *m_version;
    }
    return 0;
}
