// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

// mr() descriptors (BIP 360 P2MR with hybrid leaves): parse, round trip, tree shape, delays, inference and the
// satisfaction-size bound against real signatures.
//
// The input is descriptor text. Placeholders are replaced by fixed pool keys (test/fuzz/util/hybrid.h) so inputs stay
// small and every placeholder key can sign: $e0..$e5 = x-only EC key (hex), $q0..$q3 = ML-DSA-44 public key (hex),
// $Q0..$Q3 = ML-DSA-87 public key (hex). Any other text (real hex keys, [origin]xprv/..h paths) is passed through.

#include <addresstype.h>
#include <chainparams.h>
#include <policy/policy.h>
#include <primitives/transaction.h>
#include <script/descriptor.h>
#include <script/hybrid_template.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/sign.h>
#include <script/signingprovider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util/hybrid.h>
#include <util/chaintype.h>
#include <util/check.h>
#include <util/strencodings.h>

#include <cstdint>
#include <cstdio>
#include <set>
#include <string>
#include <vector>

namespace {

struct Stats {
    uint64_t runs{0}, parsed{0}, mr{0}, no_output{0}, expanded{0}, delayed{0}, sign_attempts{0}, signed_complete{0};
    ~Stats()
    {
        if (runs) std::fprintf(stderr, "mr_descriptor_parse stats: runs=%llu parsed=%llu mr=%llu no_output=%llu expanded=%llu with_delay=%llu sign_attempts=%llu signed_complete=%llu\n",
                               (unsigned long long)runs, (unsigned long long)parsed, (unsigned long long)mr, (unsigned long long)no_output, (unsigned long long)expanded,
                               (unsigned long long)delayed, (unsigned long long)sign_attempts, (unsigned long long)signed_complete);
    }
} g_stats;

void initialize_mr_descriptor_parse()
{
    static ECC_Context ecc_context{};
    SelectParams(ChainType::MAIN);
    (void)HybridKeys();
}

std::string ExpandPlaceholders(std::string_view in)
{
    const HybridKeyPool& pool{HybridKeys()};
    std::string out;
    for (size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '$' && i + 2 < in.size() && in[i + 2] >= '0' && in[i + 2] <= '9') {
            const size_t idx{static_cast<size_t>(in[i + 2] - '0')};
            if (in[i + 1] == 'e' && idx < HybridKeyPool::N_EC) {
                out += HexStr(pool.ec_x[idx]);
                i += 2;
                continue;
            }
            if ((in[i + 1] == 'q' || in[i + 1] == 'Q') && idx < HybridKeyPool::N_PQ) {
                out += HexStr(pool.PQ(in[i + 1] == 'Q', idx)->GetPubKey());
                i += 2;
                continue;
            }
        }
        out += in[i];
    }
    return out;
}

} // namespace

FUZZ_TARGET(mr_descriptor_parse, .init = initialize_mr_descriptor_parse)
{
    if (buffer.size() > 20000) return;
    ++g_stats.runs;
    const std::string text{ExpandPlaceholders(std::string_view{reinterpret_cast<const char*>(buffer.data()), buffer.size()})};

    FlatSigningProvider parse_keys;
    std::string error;
    const auto descs{Parse(text, parse_keys, error, /*require_checksum=*/false)};
    for (const auto& desc : descs) {
        Assert(desc);
        ++g_stats.parsed;

        // Round trip: the canonical string parses (checksum required) to the same canonical string.
        const std::string canonical{desc->ToString()};
        FlatSigningProvider keys2;
        std::string error2;
        const auto again{Parse(canonical, keys2, error2, /*require_checksum=*/true)};
        Assert(again.size() == 1);
        Assert(again[0]->ToString() == canonical);
        Assert(again[0]->IsP2MR() == desc->IsP2MR());
        if (!desc->IsP2MR()) continue;
        ++g_stats.mr;

        // The private string (when available) round trips to the same public descriptor.
        std::string priv;
        if (desc->ToPrivateString(parse_keys, priv)) {
            FlatSigningProvider keys3;
            const auto from_priv{Parse(priv, keys3, error2, /*require_checksum=*/true)};
            Assert(from_priv.size() == 1 && from_priv[0]->ToString() == canonical);
        }

        const auto max_weight{desc->MaxSatisfactionWeight(/*use_max_sig=*/true)};
        const auto max_elems{desc->MaxSatisfactionElems()};
        Assert(max_weight.has_value() && max_elems.has_value());
        Assert(desc->MaxSatisfactionWeight(/*use_max_sig=*/false) == max_weight);

        for (const int pos : {0, 1}) {
            if (pos == 1 && !desc->IsRange()) break;
            FlatSigningProvider out, out2;
            std::vector<CScript> spks, spks2;
            DescriptorCache cache;
            const bool ok{desc->Expand(pos, parse_keys, spks, out, &cache)};
            const bool ok2{again[0]->Expand(pos, keys2, spks2, out2)};
            // Expanding the reparsed public string may lack hardened xprv-only steps; when it works it agrees.
            if (ok2) Assert(ok && spks == spks2);
            if (!ok) continue;
            // A leaf whose (e.g. ranged) EC keys collide at this index has no script: documented "expansion without
            // output" (HybridLeafDescriptor::MakeScripts).
            if (spks.empty()) {
                ++g_stats.no_output;
                continue;
            }
            ++g_stats.expanded;
            Assert(spks.size() == 1 && spks[0].IsPayToMerkleRoot());
            const uint256 program{std::span{spks[0]}.subspan(2, 32)};
            const auto it{out.p2mr_spends.find(program)};
            Assert(it != out.p2mr_spends.end() && it->second.merkle_root == program);

            // Tree shape: never depth 0, every control block commits, only safe hybrid leaves plus the OP_RETURN sibling.
            size_t n_hybrid{0}, n_pq_keys{0};
            std::set<uint32_t> delays;
            for (const auto& [leaf, control_blocks] : it->second.scripts) {
                const auto& [script, leaf_ver] = leaf;
                Assert(!control_blocks.empty());
                for (const auto& cb : control_blocks) {
                    Assert(cb.size() >= P2MR_CONTROL_BASE_SIZE + P2MR_CONTROL_NODE_SIZE);
                    Assert(VerifyP2MRCommitment(cb, program, ComputeTapleafHash(leaf_ver, script)));
                }
                if (leaf_ver == LEAF_VERSION_HYBRID) {
                    const auto tmpl{MatchHybridLeaf(CScript(script.begin(), script.end()))};
                    Assert(tmpl.has_value());
                    if (tmpl->csv_delay) {
                        Assert(IsSafeHybridCsvDelay(*tmpl->csv_delay));
                        delays.insert(*tmpl->csv_delay);
                    }
                    ++n_hybrid;
                    n_pq_keys += tmpl->pq_keys.size();
                } else {
                    Assert(leaf_ver == TAPROOT_LEAF_TAPSCRIPT && CScript(script.begin(), script.end()) == UnspendableSiblingScript());
                    Assert(it->second.scripts.size() == 2);
                }
            }
            Assert(n_hybrid >= 1);
            if (!delays.empty()) ++g_stats.delayed;

            // Inference from the scriptPubKey and spend data gives back the same output.
            const auto inferred{InferDescriptor(spks[0], out)};
            Assert(inferred && inferred->IsP2MR());
            std::vector<CScript> spks3;
            FlatSigningProvider out3;
            Assert(inferred->Expand(0, out, spks3, out3) && spks3 == spks);

            // Small cases: sign with every key we know (pool + descriptor secrets); a complete witness verifies and
            // fits MaxSatisfactionWeight / MaxSatisfactionElems.
            if (n_pq_keys > 8) continue;
            FlatSigningProvider signer{out};
            desc->ExpandPrivate(pos, parse_keys, signer);
            for (size_t i = 0; i < HybridKeyPool::N_EC; ++i) AddHybridECKey(signer, i, /*origin_only=*/false);
            for (const bool is87 : {false, true}) {
                for (size_t i = 0; i < HybridKeyPool::N_PQ; ++i) AddHybridPQKey(signer, is87, i, /*origin_only=*/false);
            }
            std::vector<uint32_t> sequences{CTxIn::SEQUENCE_FINAL};
            if (!delays.empty()) sequences.push_back(*delays.rbegin());
            for (const uint32_t sequence : sequences) {
                CMutableTransaction mtx;
                mtx.version = 2;
                mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
                mtx.vin[0].nSequence = sequence;
                mtx.vout.emplace_back(1000, CScript() << OP_TRUE);
                const CTxOut prevout{2000, spks[0]};
                PrecomputedTransactionData txdata;
                txdata.Init(mtx, std::vector<CTxOut>{prevout}, /*force=*/true);
                const MutableTransactionSignatureCreator creator{mtx, 0, prevout.nValue, &txdata, SignOptions{}};
                SignatureData sigdata;
                ++g_stats.sign_attempts;
                if (!ProduceSignature(signer, creator, spks[0], sigdata)) continue;
                ++g_stats.signed_complete;
                const MutableTransactionSignatureChecker checker{&mtx, 0, prevout.nValue, txdata, MissingDataBehavior::FAIL};
                Assert(VerifyScript(CScript{}, spks[0], &sigdata.scriptWitness, WALLET_SCRIPT_VERIFY_FLAGS, checker));
                Assert(WitnessItemsSize(sigdata.scriptWitness.stack) <= *max_weight);
                Assert(static_cast<int64_t>(sigdata.scriptWitness.stack.size()) <= *max_elems);
            }
        }
    }
}
