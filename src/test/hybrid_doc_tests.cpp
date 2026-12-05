// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <fstream>
#include <iterator>
#include <string>
#include <vector>

// HYBRID_DOC_DIR is defined by src/test/CMakeLists.txt (the source tree's doc/bips directory).

BOOST_FIXTURE_TEST_SUITE(hybrid_doc_constants, BasicTestingSetup)

static std::string ReadDoc(const std::string& name)
{
    std::ifstream in{std::string{HYBRID_DOC_DIR} + "/" + name, std::ios::binary};
    BOOST_REQUIRE_MESSAGE(in.good(), "cannot open " << name);
    return {std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
}

static void RequireAll(const std::string& doc_name, const std::vector<std::string>& constants)
{
    const std::string doc{ReadDoc(doc_name)};
    for (const auto& c : constants) {
        BOOST_CHECK_MESSAGE(doc.find(c) != std::string::npos, doc_name << " is missing constant " << c);
    }
}

BOOST_AUTO_TEST_CASE(derivation_draft)
{
    RequireAll("bip-hybrid-mldsa-derivation.md", {"9360", "0x2c", "0x57", "MLDSA/seed", "KeyGen_internal", "PROVISIONAL",
                                                   "Status: Draft", "Author: TBD", "xpub", "hardened"});
}

BOOST_AUTO_TEST_CASE(psbt_draft)
{
    RequireAll("bip-hybrid-mldsa-psbt.md", {"p2mr", "0xfc", "`0x00`", "`0x01`", "`0x02`", "`0x03`", "0x2c", "0x57", "0xc4",
                                            "0x02", "SIGHASH_DEFAULT", "Status: Draft", "Author: TBD"});
}

BOOST_AUTO_TEST_CASE(descriptor_draft)
{
    RequireAll("bip-hybrid-mldsa-descriptors.md", {"9360", "0xc4", "0xbf", "0xc0", "mr(", "hybrid_multi", "delayed",
                                                    "mldsa44", "mldsa87", "OP_RETURN", "Status: Draft", "Author: TBD"});
}

BOOST_AUTO_TEST_CASE(consensus_draft)
{
    RequireAll("bip-hybrid-mldsa.md", {"0xc4", "0xbf", "0xc0", "`0x02`", "BTC/P2MR/MLDSA/v1"});
}

BOOST_AUTO_TEST_SUITE_END()
