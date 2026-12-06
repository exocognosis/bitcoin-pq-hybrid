// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <crypto/mldsa.h>

#include <bench/bench.h>
#include <key.h>
#include <pubkey.h>
#include <uint256.h>

#include <array>
#include <cassert>
#include <optional>
#include <span>
#include <vector>

static void MLDSAVerify(benchmark::Bench& bench, mldsa::ParamSet ps)
{
    const uint256 msg{uint256::FromHex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20").value()};
    std::array<unsigned char, 32> seed{};
    std::vector<unsigned char> sig, pk;
    assert(mldsa::SignForTest(ps, seed, msg, sig, pk));
    bench.batch(1).unit("sigverify").run([&] {
        assert(mldsa::Verify(ps, pk, sig, msg));
    });
}

static void MLDSA44Verify(benchmark::Bench& bench) { MLDSAVerify(bench, mldsa::ParamSet::MLDSA44); }
static void MLDSA87Verify(benchmark::Bench& bench) { MLDSAVerify(bench, mldsa::ParamSet::MLDSA87); }

// Reference point: BIP340 Schnorr verification.
static void SchnorrVerify(benchmark::Bench& bench)
{
    ECC_Context ecc_context{};
    CKey key;
    key.MakeNewKey(true);
    const uint256 msg{uint256::FromHex("0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20").value()};
    std::vector<unsigned char> sig(64);
    assert(key.SignSchnorr(msg, sig, nullptr, uint256{}));
    const XOnlyPubKey xpk{key.GetPubKey()};
    bench.batch(1).unit("sigverify").run([&] {
        assert(xpk.VerifySchnorr(msg, sig));
    });
}

BENCHMARK(MLDSA44Verify);
BENCHMARK(MLDSA87Verify);
BENCHMARK(SchnorrVerify);
