// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chain.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <common/args.h>
#include <consensus/params.h>
#include <deploymentinfo.h>
#include <script/interpreter.h>
#include <test/util/setup_common.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/strencodings.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <limits>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
constexpr int NEVER{std::numeric_limits<int>::max()};

void SetHeights(ArgsManager& args, std::vector<std::string> heights)
{
    std::vector<const char*> argv{"test"};
    for (auto& h : heights) h = "-testactivationheight=" + h;
    for (const auto& h : heights) argv.push_back(h.c_str());
    std::string error;
    BOOST_REQUIRE(args.ParseParameters(argv.size(), argv.data(), error));
}
} // namespace

BOOST_AUTO_TEST_SUITE(deployment_mldsa_tests)

BOOST_AUTO_TEST_CASE(names_and_defaults)
{
    BOOST_CHECK_EQUAL(DeploymentName(Consensus::DEPLOYMENT_MLDSA_HYBRID), "mldsa_hybrid");
    BOOST_CHECK(GetBuriedDeployment("mldsa_hybrid") == Consensus::DEPLOYMENT_MLDSA_HYBRID);
    BOOST_CHECK(Consensus::ValidDeployment(Consensus::DEPLOYMENT_MLDSA_HYBRID));

    for (const auto& params : {CChainParams::Main(), CChainParams::TestNet(), CChainParams::TestNet4(), CChainParams::SigNet()}) {
        BOOST_CHECK_EQUAL(params->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_MLDSA_HYBRID), NEVER);
    }
    CChainParams::SigNetOptions custom_signet;
    custom_signet.challenge = ParseHex("51");
    const auto signet{CChainParams::SigNet(custom_signet)};
    BOOST_CHECK_EQUAL(signet->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_MLDSA_HYBRID), 1);
    BOOST_CHECK_EQUAL(signet->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_P2MR), 1);

    const auto regtest{CChainParams::RegTest()};
    BOOST_CHECK_EQUAL(regtest->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_MLDSA_HYBRID), 1);
    BOOST_CHECK_EQUAL(regtest->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_P2MR), 1);
}

BOOST_AUTO_TEST_CASE(activation_height_ordering)
{
    const std::string msg{"mldsa_hybrid activation height must be >= p2mr"};
    const auto check_msg = [&](const std::runtime_error& e) { return std::string{e.what()} == msg; };

    const auto Create = [](std::vector<std::string> heights) {
        ArgsManager args;
        SetupChainParamsBaseOptions(args);
        SetHeights(args, std::move(heights));
        return CreateChainParams(args, ChainType::REGTEST);
    };
    // Both given, wrong order.
    BOOST_CHECK_EXCEPTION(Create({"p2mr@100", "mldsa_hybrid@50"}), std::runtime_error, check_msg);
    // Only mldsa_hybrid given below the default p2mr height of regtest (1).
    BOOST_CHECK_EXCEPTION(Create({"mldsa_hybrid@0"}), std::runtime_error, check_msg);
    // Only p2mr raised above the default mldsa_hybrid height.
    BOOST_CHECK_EXCEPTION(Create({"p2mr@100"}), std::runtime_error, check_msg);

    // Valid orderings.
    auto params{Create({"p2mr@50", "mldsa_hybrid@50"})};
    BOOST_CHECK_EQUAL(params->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_MLDSA_HYBRID), 50);
    params = Create({"p2mr@100", "mldsa_hybrid@150"});
    BOOST_CHECK_EQUAL(params->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_P2MR), 100);
    BOOST_CHECK_EQUAL(params->GetConsensus().DeploymentHeight(Consensus::DEPLOYMENT_MLDSA_HYBRID), 150);
}

BOOST_FIXTURE_TEST_CASE(block_script_flags, RegTestingSetup)
{
    // Regtest default activation height is 1; build an index chain at heights 0..2.
    const Consensus::Params& cp{Params().GetConsensus()};
    BOOST_REQUIRE_EQUAL(cp.DeploymentHeight(Consensus::DEPLOYMENT_MLDSA_HYBRID), 1);
    CBlockIndex idx0, idx1;
    const uint256 h0{uint256::ONE}, h1{uint256::ZERO};
    idx0.nHeight = 0;
    idx0.phashBlock = &h0;
    idx1.nHeight = 1;
    idx1.pprev = &idx0;
    idx1.phashBlock = &h1;
    ChainstateManager& chainman{*Assert(m_node.chainman)};
    BOOST_CHECK(!(GetBlockScriptFlags(idx0, chainman) & SCRIPT_VERIFY_MLDSA_HYBRID));
    BOOST_CHECK(GetBlockScriptFlags(idx1, chainman) & SCRIPT_VERIFY_MLDSA_HYBRID);
}

BOOST_AUTO_TEST_SUITE_END()
