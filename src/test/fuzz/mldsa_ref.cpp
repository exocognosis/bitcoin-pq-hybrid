// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <test/fuzz/mldsa_ref.h>

#include <cstring>

// Declarations of the reference build (src/test/fuzz/CMakeLists.txt), taken from the vendored header with the
// reference configuration, once per parameter set (as crypto/mldsa.cpp does for the production build).
#define MLD_CONFIG_FILE "test/fuzz/mldsa_ref_config.h"
#define MLD_CONFIG_PARAMETER_SET 44
#include <mldsa/mldsa/mldsa_native.h> // IWYU pragma: keep (first parameter set)
#undef MLD_H
#undef MLD_CONFIG_PARAMETER_SET
#define MLD_CONFIG_PARAMETER_SET 87
#include <mldsa/mldsa/mldsa_native.h> // IWYU pragma: keep (second parameter set)

static_assert(MLDSA44_PUBLICKEYBYTES == mldsa::MLDSA44_PUBKEY_SIZE);
static_assert(MLDSA44_BYTES == mldsa::MLDSA44_SIG_SIZE);
static_assert(MLDSA87_PUBLICKEYBYTES == mldsa::MLDSA87_PUBKEY_SIZE);
static_assert(MLDSA87_BYTES == mldsa::MLDSA87_SIG_SIZE);

namespace mldsa_ref {

bool VerifyWithContext(mldsa::ParamSet ps, std::span<const unsigned char> pubkey, std::span<const unsigned char> sig,
                       std::span<const unsigned char> msg, std::span<const unsigned char> ctx)
{
    // Same gates as mldsa::VerifyWithContext: the C API takes fixed-size arrays.
    if (pubkey.size() != mldsa::PubKeySize(ps) || sig.size() != mldsa::SigSize(ps) || ctx.size() > 255) return false;
    const int ret{ps == mldsa::ParamSet::MLDSA44
        ? mldsa_ref44_verify(sig.data(), msg.data(), msg.size(), ctx.data(), ctx.size(), pubkey.data())
        : mldsa_ref87_verify(sig.data(), msg.data(), msg.size(), ctx.data(), ctx.size(), pubkey.data())};
    return ret == 0;
}

bool SignForTest(mldsa::ParamSet ps, std::span<const unsigned char, 32> seed, std::span<const unsigned char> msg,
                 std::span<const unsigned char> ctx, std::vector<unsigned char>& sig_out, std::vector<unsigned char>& pk_out)
{
    if (ctx.size() > 255) return false;
    const bool is44{ps == mldsa::ParamSet::MLDSA44};
    std::vector<unsigned char> sk(is44 ? MLDSA44_SECRETKEYBYTES : MLDSA87_SECRETKEYBYTES);
    pk_out.assign(mldsa::PubKeySize(ps), 0);
    sig_out.assign(mldsa::SigSize(ps), 0);
    if ((is44 ? mldsa_ref44_keypair_internal(pk_out.data(), sk.data(), seed.data())
              : mldsa_ref87_keypair_internal(pk_out.data(), sk.data(), seed.data())) != 0) return false;
    // M' = 0x00 (pure) || len(ctx) || ctx || msg
    std::vector<unsigned char> pre(2 + ctx.size());
    pre[0] = 0;
    pre[1] = static_cast<unsigned char>(ctx.size());
    if (!ctx.empty()) std::memcpy(pre.data() + 2, ctx.data(), ctx.size());
    const unsigned char rnd[32]{};
    const int ret{is44
        ? mldsa_ref44_signature_internal(sig_out.data(), msg.data(), msg.size(), pre.data(), pre.size(), rnd, sk.data(), 0)
        : mldsa_ref87_signature_internal(sig_out.data(), msg.data(), msg.size(), pre.data(), pre.size(), rnd, sk.data(), 0)};
    return ret == 0;
}

} // namespace mldsa_ref
