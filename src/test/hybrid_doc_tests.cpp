// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <key_mldsa.h>
#include <psbt.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <test/util/setup_common.h>
#include <util/fs.h>
#include <util/strencodings.h>
#include <util/string.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <fstream>
#include <iterator>
#include <map>
#include <regex>
#include <string>
#include <utility>
#include <vector>

// HYBRID_DOC_DIR (doc/) and HYBRID_SRC_DIR (src/) are defined by src/test/CMakeLists.txt.

namespace {
// Cross-built test binaries (e.g. Windows) run on a machine without the source
// tree; these doc/source consistency checks run on every native build instead.
struct SourceTreeAvailable {
    boost::test_tools::assertion_result operator()(boost::unit_test::test_unit_id) const
    {
        boost::test_tools::assertion_result res{fs::is_directory(fs::u8path(HYBRID_DOC_DIR))};
        res.message() << "source tree not found at " << HYBRID_DOC_DIR;
        return res;
    }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(hybrid_doc_tests, BasicTestingSetup, *boost::unit_test::precondition(SourceTreeAvailable{}))

static std::string ReadFile(const std::string& path)
{
    std::ifstream in{path, std::ios::binary};
    BOOST_REQUIRE_MESSAGE(in.good(), "cannot open " << path);
    return {std::istreambuf_iterator<char>{in}, std::istreambuf_iterator<char>{}};
}
static std::string Doc(const std::string& name) { return ReadFile(std::string{HYBRID_DOC_DIR} + "/" + name); }
static std::string Src(const std::string& name) { return ReadFile(std::string{HYBRID_SRC_DIR} + "/" + name); }

static std::string Hex2(uint8_t v) { return "0x" + HexStr(std::span<const uint8_t>{&v, 1}); }
static std::string Tick(const std::string& s) { return "`" + s + "`"; }

static void RequireAll(const std::string& doc_name, const std::string& doc, const std::vector<std::string>& needles)
{
    for (const auto& n : needles) {
        BOOST_CHECK_MESSAGE(doc.find(n) != std::string::npos, doc_name << " is missing: " << n);
    }
}

static const char* DERIVATION{"bips/bip-hybrid-mldsa-derivation.md"};
static const char* PSBT{"bips/bip-hybrid-mldsa-psbt.md"};
static const char* DESCRIPTORS{"bips/bip-hybrid-mldsa-descriptors.md"};
static const char* CONSENSUS{"bips/bip-hybrid-mldsa.md"};
static const char* GUIDE{"p2mr-hybrid-mldsa.md"};

BOOST_AUTO_TEST_CASE(derivation_draft)
{
    const std::string purpose{util::ToString(MLDSA_BIP32_PURPOSE)};
    RequireAll(DERIVATION, Doc(DERIVATION), {
        "`" + purpose + "` (PROVISIONAL", "m/" + purpose + "'/", purpose + "'",
        "tagged hash tag | `MLDSA/seed`", "| `param_byte` ML-DSA-44 | `" + Hex2(MLDSA_PARAM_BYTE_44) + "`",
        "| `param_byte` ML-DSA-87 | `" + Hex2(MLDSA_PARAM_BYTE_87) + "`",
        "KeyGen_internal", "Status: Draft", "Author: TBD", "R13", "master xpub", "hardened",
    });
}

BOOST_AUTO_TEST_CASE(psbt_draft)
{
    const std::string doc{Doc(PSBT)};
    const std::string id{PSBT_P2MR_IDENTIFIER.begin(), PSBT_P2MR_IDENTIFIER.end()};
    RequireAll(PSBT, doc, {
        "identifier `" + id + "`", "`" + Hex2(PSBT_IN_PROPRIETARY) + "`", "`" + Hex2(PSBT_OUT_PROPRIETARY) + "`",
        "| " + Tick(Hex2(PSBT_P2MR_IN_MLDSA_SIG)) + " | input | ML-DSA signature |",
        "| " + Tick(Hex2(PSBT_P2MR_IN_MLDSA_DERIVATION)) + " | input | ML-DSA key origin |",
        "| " + Tick(Hex2(PSBT_P2MR_IN_LEAF_SCRIPT)) + " | input | leaf script |",
        "| " + Tick(Hex2(PSBT_P2MR_OUT_LEAF_SCRIPT)) + " | output | leaf script |",
        Tick(Hex2(PSBT_P2MR_PARAM_MLDSA44)) + " for ML-DSA-44", Tick(Hex2(PSBT_P2MR_PARAM_MLDSA87)) + " for ML-DSA-87",
        Tick(Hex2(LEAF_VERSION_HYBRID)), "key_version = " + Hex2(MLDSA_KEY_VERSION),
        "1 + 32m", "SIGHASH_DEFAULT", "Status: Draft", "Author: TBD",
    });
    BOOST_CHECK_MESSAGE(doc.find("33 + 32m") == std::string::npos, "PSBT draft still has the wrong control block size");
}

BOOST_AUTO_TEST_CASE(descriptor_draft)
{
    const std::string purpose{util::ToString(MLDSA_BIP32_PURPOSE)};
    RequireAll(DESCRIPTORS, Doc(DESCRIPTORS), {
        Tick(purpose + "h") + " branch", "[fp/" + purpose + "h/", Tick(Hex2(LEAF_VERSION_HYBRID)),
        "OP_CHECKSIG_MLDSA` `" + Hex2(OP_CHECKSIG_MLDSA) + "`", "OP_CHECKSIGADD_MLDSA` `" + Hex2(OP_CHECKSIGADD_MLDSA) + "`",
        "mr(", "hybrid_multi", "delayed", "mldsa44", "mldsa87", "OP_RETURN", "Status: Draft", "Author: TBD", "R13",
        "two different keys",
    });
}

BOOST_AUTO_TEST_CASE(consensus_draft)
{
    RequireAll(CONSENSUS, Doc(CONSENSUS), {
        "| `LEAF_VERSION_HYBRID` | `" + Hex2(LEAF_VERSION_HYBRID) + "`",
        "| `OP_CHECKSIG_MLDSA` | `" + Hex2(OP_CHECKSIG_MLDSA) + "`",
        "| `OP_CHECKSIGADD_MLDSA` | `" + Hex2(OP_CHECKSIGADD_MLDSA) + "`",
        "(BIP 342 `key_version`) | `" + Hex2(MLDSA_KEY_VERSION) + "`",
    });
}

BOOST_AUTO_TEST_CASE(guide)
{
    const std::string doc{Doc(GUIDE)};
    // R13 warning: within the first 40 lines, with its distinctive phrases.
    size_t end{0};
    for (int i = 0; i < 40 && end != std::string::npos; ++i) end = doc.find('\n', end + (i ? 1 : 0));
    const std::string head{doc.substr(0, end)};
    RequireAll(std::string{GUIDE} + " (first 40 lines)", head, {
        "WARNING: the one-seed backup is quantum-safe only if the master xpub", "9360'", "**use a blank wallet**",
        "HSM-native mode", "dedicated master seed",
    });
    RequireAll(GUIDE, doc, {
        "`" + Hex2(PSBT_P2MR_PARAM_MLDSA44) + "`", "`" + Hex2(PSBT_P2MR_PARAM_MLDSA87) + "`", "blank=true",
        "createwallet wallet_name=t1_44 blank=true", "createwallet wallet_name=deposit blank=true", "two different keys",
        "signmessagebip322", "verifymessagebip322", "smp", "INVALID", "Address not found in wallet",
    });
}

// Literal regtest descriptors in the guide must carry valid checksums.
BOOST_AUTO_TEST_CASE(guide_vector_checksums)
{
    const std::string doc{Doc(GUIDE)};
    const std::regex re{"(mr\\(hybrid\\(\\[[0-9a-f]{8}/[^ \"'`]*tprv[^ \"'`]*\\)\\))#([a-z0-9]{8})"};
    size_t found{0};
    for (std::sregex_iterator it{doc.begin(), doc.end(), re}, end; it != end; ++it) {
        ++found;
        BOOST_CHECK_EQUAL(GetDescriptorChecksum((*it)[1].str()), (*it)[2].str());
    }
    BOOST_CHECK_EQUAL(found, 3U); // t1_44, one-seed and deposit examples
}

// Every error string the docs quote must be in the docs AND in the source it comes from.
BOOST_AUTO_TEST_CASE(quoted_errors)
{
    const std::vector<std::pair<std::string, std::string>> errors{
        // {source file, string}
        {"script/descriptor.cpp", "mldsa keys cannot be ranged"},
        {"script/descriptor.cpp", "mldsa keys require a hardened private derivation path"},
        {"script/descriptor.cpp", "mldsa key derivation path must start with 9360h"},
        {"script/descriptor.cpp", "mldsa key has wrong size for"},
        {"script/descriptor.cpp", "ec keys must not use the 9360h mldsa branch"},
        {"script/descriptor.cpp", "ec keys must not use the mldsa root key; use an account-level key"},
        {"script/descriptor.cpp", "ec and mldsa keys must not share a derivation path"},
        {"script/descriptor.cpp", "mr() leaves must be hybrid(), hybrid_multi() or delayed()"},
        {"script/descriptor.cpp", "mr() requires at least one hybrid leaf"},
        {"script/descriptor.cpp", "hybrid_multi supports at most"},
        {"script/descriptor.cpp", "hybrid_multi key pairs must have k between 1 and n"},
        {"script/descriptor.cpp", "hybrid_multi keys must be unique"},
        {"script/descriptor.cpp", "delayed() cannot be nested"},
        {"script/descriptor.cpp", "unsafe csv delay"},
        {"wallet/wallet.cpp", "this wallet exposes the ML-DSA root key; use a blank wallet"},
        {"wallet/wallet.cpp", "descriptor uses the reserved 9360' ML-DSA branch"},
        {"rpc/rawtransaction.cpp", "P2MR inputs cannot be signed before the MLDSA_HYBRID deployment is active"},
        {"wallet/scriptpubkeyman.cpp", "use backupwallet"},
        {"common/messages.cpp", "P2MR hybrid descriptors require the MLDSA_HYBRID deployment to be active"},
        {"common/messages.cpp", "P2MR inputs require SIGHASH_DEFAULT"},
    };
    std::string docs;
    for (const char* d : {DERIVATION, PSBT, DESCRIPTORS, GUIDE}) docs += Doc(d);
    // Each quoted string must appear in the docs...
    for (const auto& [file, str] : errors) {
        BOOST_CHECK_MESSAGE(docs.find(str) != std::string::npos, "docs do not quote: " << str);
    }
    // ...and in its source file (a changed source message must be changed in the docs).
    std::map<std::string, std::string> cache;
    for (const auto& [file, str] : errors) {
        if (!cache.contains(file)) cache[file] = Src(file);
        BOOST_CHECK_MESSAGE(cache[file].find(str) != std::string::npos, file << " no longer contains: " << str);
    }
}

BOOST_AUTO_TEST_SUITE_END()
