// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <consensus/amount.h>
#include <crypto/mldsa.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/script_error.h>
#include <script/verify_flags.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <uint256.h>
#include <util/check.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <vector>

namespace {

/** Sizes that sit on interesting boundaries for public keys and signatures. */
constexpr std::array<size_t, 14> BOUNDARY_SIZES{0, 1, 32, 520, 521, 1312, 1313, 2419, 2420, 2421, 2592, 4627, 4628, 4700};

std::vector<unsigned char> ConsumeBlobNearBoundary(FuzzedDataProvider& provider)
{
    size_t size;
    if (provider.ConsumeBool()) {
        size = provider.PickValueInArray(BOUNDARY_SIZES);
    } else {
        size = provider.ConsumeIntegralInRange<size_t>(0, 5000);
    }
    // Content is a repeated seed block so that large blobs do not exhaust the fuzz input.
    const auto seed{provider.ConsumeBytes<unsigned char>(provider.ConsumeIntegralInRange<size_t>(1, 32))};
    std::vector<unsigned char> blob(size);
    for (size_t i = 0; i < size; ++i) blob[i] = seed.empty() ? 0 : seed[i % seed.size()];
    return blob;
}

} // namespace

FUZZ_TARGET(mldsa_verify)
{
    FuzzedDataProvider provider(buffer.data(), buffer.size());

    // Arbitrary pubkey / signature / message: never crashes, and any size mismatch is rejected.
    {
        const auto pk{ConsumeBlobNearBoundary(provider)};
        const auto sig{ConsumeBlobNearBoundary(provider)};
        const uint256 msg{ConsumeUInt256(provider)};
        for (const auto ps : {mldsa::ParamSet::MLDSA44, mldsa::ParamSet::MLDSA87}) {
            const bool ok{mldsa::Verify(ps, pk, sig, msg)};
            if (pk.size() != mldsa::PubKeySize(ps) || sig.size() != mldsa::SigSize(ps)) Assert(!ok);
        }
        const auto ps_from_pk{mldsa::ParamSetFromPubKeySize(pk.size())};
        Assert(ps_from_pk.has_value() == (pk.size() == mldsa::PubKeySize(mldsa::ParamSet::MLDSA44) || pk.size() == mldsa::PubKeySize(mldsa::ParamSet::MLDSA87)));

        const auto ctx{provider.ConsumeBytes<unsigned char>(provider.ConsumeIntegralInRange<size_t>(0, 300))};
        const auto raw_msg{provider.ConsumeBytes<unsigned char>(provider.ConsumeIntegralInRange<size_t>(0, 64))};
        for (const auto ps : {mldsa::ParamSet::MLDSA44, mldsa::ParamSet::MLDSA87}) {
            const bool ok{mldsa::VerifyWithContext(ps, pk, sig, raw_msg, ctx)};
            if (pk.size() != mldsa::PubKeySize(ps) || sig.size() != mldsa::SigSize(ps)) Assert(!ok);
        }
    }

    // Valid signature verifies; any single-bit corruption of pk, sig or msg, or a truncation/extension, does not.
    if (provider.ConsumeBool()) {
        const auto ps{provider.PickValueInArray({mldsa::ParamSet::MLDSA44, mldsa::ParamSet::MLDSA87})};
        std::array<unsigned char, 32> seed{};
        const auto seed_bytes{provider.ConsumeBytes<unsigned char>(32)};
        std::copy(seed_bytes.begin(), seed_bytes.end(), seed.begin());
        const uint256 msg{ConsumeUInt256(provider)};
        std::vector<unsigned char> sig, pk;
        Assert(mldsa::SignForTest(ps, seed, msg, sig, pk));
        Assert(sig.size() == mldsa::SigSize(ps) && pk.size() == mldsa::PubKeySize(ps));
        Assert(mldsa::Verify(ps, pk, sig, msg));

        switch (provider.ConsumeIntegralInRange<int>(0, 4)) {
        case 0: {
            auto bad{sig};
            bad[provider.ConsumeIntegralInRange<size_t>(0, bad.size() - 1)] ^= 1U << provider.ConsumeIntegralInRange<int>(0, 7);
            Assert(!mldsa::Verify(ps, pk, bad, msg));
            break;
        }
        case 1: {
            auto bad{pk};
            bad[provider.ConsumeIntegralInRange<size_t>(0, bad.size() - 1)] ^= 1U << provider.ConsumeIntegralInRange<int>(0, 7);
            Assert(!mldsa::Verify(ps, bad, sig, msg));
            break;
        }
        case 2: {
            uint256 bad{msg};
            bad.data()[provider.ConsumeIntegralInRange<size_t>(0, 31)] ^= 1U << provider.ConsumeIntegralInRange<int>(0, 7);
            Assert(!mldsa::Verify(ps, pk, sig, bad));
            break;
        }
        case 3: {
            auto bad{sig};
            bad.pop_back();
            Assert(!mldsa::Verify(ps, pk, bad, msg));
            bad = sig;
            bad.push_back(0);
            Assert(!mldsa::Verify(ps, pk, bad, msg));
            break;
        }
        default: {
            // Verifying under the other parameter set never succeeds (sizes differ).
            const auto other{ps == mldsa::ParamSet::MLDSA44 ? mldsa::ParamSet::MLDSA87 : mldsa::ParamSet::MLDSA44};
            Assert(!mldsa::Verify(other, pk, sig, msg));
            break;
        }
        }
    }
}

namespace {

std::vector<unsigned char> ConsumeLargeItem(FuzzedDataProvider& provider)
{
    // Distinct fill bytes make a copy of a large element observable as a repeated value.
    const auto fill{provider.ConsumeIntegral<unsigned char>()};
    const size_t size{provider.ConsumeBool() ? provider.PickValueInArray(BOUNDARY_SIZES) : provider.ConsumeIntegralInRange<size_t>(0, 5000)};
    return std::vector<unsigned char>(size, fill);
}

CScript ConsumeHybridScript(FuzzedDataProvider& provider)
{
    CScript script;
    const size_t n_ops{provider.ConsumeIntegralInRange<size_t>(0, 60)};
    for (size_t i = 0; i < n_ops && provider.remaining_bytes() > 0; ++i) {
        switch (provider.ConsumeIntegralInRange<int>(0, 9)) {
        case 0:
        case 1:
            script << ConsumeLargeItem(provider);
            break;
        case 2:
            script << (provider.ConsumeBool() ? OP_CHECKSIG_MLDSA : OP_CHECKSIGADD_MLDSA);
            break;
        case 3:
            // Fence-relevant opcodes
            script << provider.PickValueInArray({OP_DUP, OP_2DUP, OP_3DUP, OP_OVER, OP_2OVER, OP_PICK, OP_TUCK, OP_ROLL, OP_ROT,
                                                 OP_2ROT, OP_SWAP, OP_2SWAP, OP_NIP, OP_DROP, OP_2DROP, OP_TOALTSTACK,
                                                 OP_FROMALTSTACK, OP_SIZE, OP_EQUAL, OP_SHA256, OP_VERIFY, OP_IFDUP});
            break;
        case 4:
            script << provider.ConsumeIntegralInRange<int64_t>(-1, 16);
            break;
        default:
            script << ConsumeOpcodeType(provider);
            break;
        }
    }
    return script;
}

} // namespace

FUZZ_TARGET(hybrid_script_eval)
{
    FuzzedDataProvider provider(buffer.data(), buffer.size());

    const CScript script{ConsumeHybridScript(provider)};
    std::vector<std::vector<unsigned char>> witness_items;
    const size_t n_items{provider.ConsumeIntegralInRange<size_t>(0, 12)};
    witness_items.reserve(n_items);
    for (size_t i = 0; i < n_items; ++i) witness_items.push_back(ConsumeLargeItem(provider));

    // Supply of large (> MAX_SCRIPT_ELEMENT_SIZE) values: witness items plus pushes in the script text.
    std::map<std::vector<unsigned char>, size_t> large_supply;
    bool any_large{false}, any_oversized{false}, has_op_success{false}, parse_ok{true};
    for (const auto& item : witness_items) {
        if (item.size() > MAX_SCRIPT_ELEMENT_SIZE) { ++large_supply[item]; any_large = true; }
        if (item.size() > MAX_HYBRID_ELEMENT_SIZE) any_oversized = true;
    }
    {
        auto pc{script.begin()};
        while (pc < script.end()) {
            opcodetype opcode;
            std::vector<unsigned char> data;
            if (!script.GetOp(pc, opcode, data)) { parse_ok = false; break; }
            if (data.size() > MAX_SCRIPT_ELEMENT_SIZE) { ++large_supply[data]; any_large = true; }
            if (data.size() > MAX_HYBRID_ELEMENT_SIZE) any_oversized = true;
            if (IsOpSuccess(opcode) && opcode != OP_CHECKSIG_MLDSA && opcode != OP_CHECKSIGADD_MLDSA) has_op_success = true;
        }
    }

    // 1. EvalScript in hybrid tapscript against an arbitrary initial stack: no crash, deterministic, fence invariants.
    {
        const script_verify_flags flags{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_P2MR | SCRIPT_VERIFY_MLDSA_HYBRID};
        // Both runs must see identical weight budgets, so the consumed choice is captured once.
        const bool big_budget{provider.ConsumeBool()};
        const auto run_fixed{[&](ScriptError& err, std::vector<std::vector<unsigned char>>& stack) {
            stack = witness_items;
            ScriptExecutionData execdata;
            execdata.m_validation_weight_left = big_budget ? 1'000'000 : 3000;
            execdata.m_validation_weight_left_init = true;
            return EvalScript(stack, script, flags, BaseSignatureChecker{}, SigVersion::HYBRID_TAPSCRIPT, execdata, &err);
        }};
        ScriptError err1{SCRIPT_ERR_OK}, err2{SCRIPT_ERR_OK};
        std::vector<std::vector<unsigned char>> stack1, stack2;
        const bool r1{run_fixed(err1, stack1)};
        const bool r2{run_fixed(err2, stack2)};
        Assert(r1 == r2 && err1 == err2 && stack1 == stack2);

        // The fence can only fire if some large element existed; the element-size rule only if one exceeded 4700.
        if (err1 == SCRIPT_ERR_HYBRID_LARGE_ELEMENT) Assert(any_large);
        if (err1 == SCRIPT_ERR_HYBRID_ELEMENT_SIZE) Assert(any_oversized);
        if (r1) Assert(err1 == SCRIPT_ERR_OK);
        // Without any large element, the fence is inert.
        if (!any_large) Assert(err1 != SCRIPT_ERR_HYBRID_LARGE_ELEMENT);
        // No opcode that the fence admits can duplicate a large element: every large value left on the stack is
        // covered by the supply of that value (witness items plus pushes in the script).
        std::map<std::vector<unsigned char>, size_t> left;
        for (const auto& elem : stack1) {
            if (elem.size() > MAX_SCRIPT_ELEMENT_SIZE) ++left[elem];
        }
        for (const auto& [value, count] : left) {
            const auto it{large_supply.find(value)};
            Assert(it != large_supply.end() && count <= it->second);
        }
    }

    // 2. Full VerifyScript through a P2MR output with a depth-1 hybrid leaf and a signature checker over a real tx.
    {
        const uint8_t leaf_version{provider.ConsumeBool() ? LEAF_VERSION_HYBRID : static_cast<uint8_t>(provider.ConsumeBool() ? TAPROOT_LEAF_TAPSCRIPT : 0xc6)};
        uint256 sibling{ConsumeUInt256(provider)};
        std::vector<unsigned char> control{static_cast<unsigned char>(leaf_version | 1)};
        control.insert(control.end(), sibling.begin(), sibling.end());
        const uint256 root{ComputeTapbranchHash(ComputeTapleafHash(leaf_version, script), sibling)};
        const bool corrupt_commitment{provider.ConsumeIntegralInRange<int>(0, 7) == 0};
        uint256 program{root};
        if (corrupt_commitment) program.data()[0] ^= 1;
        const CTxOut prevout{1000, CScript() << OP_2 << ToByteVector(program)};

        CMutableTransaction mtx;
        mtx.vin.resize(1);
        mtx.vout.emplace_back(900, CScript() << OP_TRUE);
        mtx.vin[0].scriptWitness.stack = witness_items;
        mtx.vin[0].scriptWitness.stack.emplace_back(script.begin(), script.end());
        mtx.vin[0].scriptWitness.stack.push_back(control);
        const CTransaction tx{mtx};
        PrecomputedTransactionData txdata;
        txdata.Init(tx, std::vector<CTxOut>{prevout});
        const TransactionSignatureChecker checker{&tx, 0, prevout.nValue, txdata, MissingDataBehavior::ASSERT_FAIL};

        script_verify_flags flags{SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_P2MR};
        const bool hybrid_enabled{provider.ConsumeIntegralInRange<int>(0, 3) != 0};
        if (hybrid_enabled) flags |= SCRIPT_VERIFY_MLDSA_HYBRID;
        if (provider.ConsumeBool()) flags |= SCRIPT_VERIFY_HYBRID_STANDARD_SIGHASH;
        if (provider.ConsumeBool()) flags |= SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE;

        ScriptError err{SCRIPT_ERR_OK};
        const bool ok{VerifyScript(CScript{}, prevout.scriptPubKey, &tx.vin[0].scriptWitness, flags, checker, &err)};
        Assert(ok == (err == SCRIPT_ERR_OK));
        if (err == SCRIPT_ERR_HYBRID_LARGE_ELEMENT) Assert(any_large);
        if (err == SCRIPT_ERR_HYBRID_ELEMENT_SIZE) Assert(any_oversized);
        if (leaf_version != LEAF_VERSION_HYBRID || !hybrid_enabled) {
            // Hybrid-only rules never apply to other leaf versions (or when the deployment flag is off).
            Assert(err != SCRIPT_ERR_HYBRID_LARGE_ELEMENT && err != SCRIPT_ERR_HYBRID_ELEMENT_SIZE);
            Assert(err != SCRIPT_ERR_MLDSA_SIG_SIZE && err != SCRIPT_ERR_MLDSA_SIG && err != SCRIPT_ERR_MLDSA_PUBKEY_EMPTY);
        }
        // An oversized hybrid element is only tolerated by a leaf that never reaches the element-size check.
        if (ok && !corrupt_commitment && hybrid_enabled && leaf_version == LEAF_VERSION_HYBRID && parse_ok && any_oversized) {
            Assert(has_op_success);
        }
    }
}
