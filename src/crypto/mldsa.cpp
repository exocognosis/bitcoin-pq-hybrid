// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <crypto/mldsa.h>

#include <crypto/mldsa_config.h>
#include <support/cleanse.h>
#include <uint256.h>

#include <cstdint>
#include <cstring>
#include <new>

// NOTE: bitcoin_crypto must stay standalone: do not include util/ or support/ headers here (support/cleanse is
// compiled into bitcoin_crypto itself, like for chacha20.cpp).
// Declarations of the two multi-level builds (see crypto/CMakeLists.txt), taken from the vendored header so that
// any signature drift breaks the build. Same configuration as the CMake build: multi-level with a per-level
// namespace prefix (mldsa44_*, mldsa87_*), included once per parameter set.
#define MLD_CONFIG_FILE "crypto/mldsa_config.h"
#define MLD_CONFIG_PARAMETER_SET 44
#include <mldsa/mldsa/mldsa_native.h> // IWYU pragma: keep
#include <crypto/mldsa_native87.h> // IWYU pragma: keep

static_assert(MLDSA44_PUBLICKEYBYTES == mldsa::MLDSA44_PUBKEY_SIZE);
static_assert(MLDSA44_BYTES == mldsa::MLDSA44_SIG_SIZE);
static_assert(MLDSA87_PUBLICKEYBYTES == mldsa::MLDSA87_PUBKEY_SIZE);
static_assert(MLDSA87_BYTES == mldsa::MLDSA87_SIG_SIZE);

namespace {
constexpr std::align_val_t MLDSA_ALLOC_ALIGN{64};
} // namespace

extern "C" void* bitcoin_mldsa_alloc(size_t size)
{
    return ::operator new(size, MLDSA_ALLOC_ALIGN, std::nothrow);
}

extern "C" void bitcoin_mldsa_free(void* ptr)
{
    ::operator delete(ptr, MLDSA_ALLOC_ALIGN);
}

namespace mldsa {
namespace {
constexpr size_t MLDSA44_SK_SIZE{MLDSA44_SECRETKEYBYTES};
constexpr size_t MLDSA87_SK_SIZE{MLDSA87_SECRETKEYBYTES};
constexpr size_t RND_SIZE{32};
} // namespace

std::optional<ParamSet> ParamSetFromPubKeySize(size_t size)
{
    switch (size) {
    case MLDSA44_PUBKEY_SIZE: return ParamSet::MLDSA44;
    case MLDSA87_PUBKEY_SIZE: return ParamSet::MLDSA87;
    default: return std::nullopt;
    }
}

size_t PubKeySize(ParamSet ps) { return ps == ParamSet::MLDSA44 ? MLDSA44_PUBKEY_SIZE : MLDSA87_PUBKEY_SIZE; }
size_t SigSize(ParamSet ps) { return ps == ParamSet::MLDSA44 ? MLDSA44_SIG_SIZE : MLDSA87_SIG_SIZE; }

bool VerifyWithContext(ParamSet ps, std::span<const unsigned char> pubkey, std::span<const unsigned char> sig,
                       std::span<const unsigned char> msg, std::span<const unsigned char> ctx)
{
    if (pubkey.size() != PubKeySize(ps) || sig.size() != SigSize(ps) || ctx.size() > 255) return false;
    const uint8_t* m{msg.data()};
    const uint8_t* c{ctx.data()};
    const int ret{ps == ParamSet::MLDSA44
        ? mldsa44_verify(sig.data(), m, msg.size(), c, ctx.size(), pubkey.data())
        : mldsa87_verify(sig.data(), m, msg.size(), c, ctx.size(), pubkey.data())};
    return ret == 0;
}

bool Verify(ParamSet ps, std::span<const unsigned char> pubkey, std::span<const unsigned char> sig, const uint256& msg)
{
    return VerifyWithContext(ps, pubkey, sig, std::span{msg.begin(), msg.size()},
                             {reinterpret_cast<const unsigned char*>(MLDSA_CONTEXT), sizeof(MLDSA_CONTEXT) - 1});
}

bool SignForTest(ParamSet ps, std::span<const unsigned char, 32> seed, const uint256& msg,
                 std::vector<unsigned char>& sig_out, std::vector<unsigned char>& pk_out)
{
    const bool is44{ps == ParamSet::MLDSA44};
    std::vector<unsigned char> sk(is44 ? MLDSA44_SK_SIZE : MLDSA87_SK_SIZE);
    pk_out.assign(PubKeySize(ps), 0);
    sig_out.assign(SigSize(ps), 0);
    if ((is44 ? mldsa44_keypair_internal(pk_out.data(), sk.data(), seed.data())
              : mldsa87_keypair_internal(pk_out.data(), sk.data(), seed.data())) != 0) return false;

    // M' = 0x00 (pure) || len(ctx) || ctx || msg
    const size_t ctxlen{sizeof(MLDSA_CONTEXT) - 1};
    std::vector<unsigned char> pre(2 + ctxlen);
    pre[0] = 0;
    pre[1] = static_cast<unsigned char>(ctxlen);
    std::memcpy(pre.data() + 2, MLDSA_CONTEXT, ctxlen);
    const unsigned char rnd[RND_SIZE]{};
    const int ret{is44
        ? mldsa44_signature_internal(sig_out.data(), msg.begin(), msg.size(), pre.data(), pre.size(), rnd, sk.data(), 0)
        : mldsa87_signature_internal(sig_out.data(), msg.begin(), msg.size(), pre.data(), pre.size(), rnd, sk.data(), 0)};
    memory_cleanse(sk.data(), sk.size()); // plain memset before free may be elided
    return ret == 0;
}

size_t SecretKeySize(ParamSet ps) { return ps == ParamSet::MLDSA44 ? MLDSA44_SK_SIZE : MLDSA87_SK_SIZE; }

bool KeyGenFromSeed(ParamSet ps, std::span<const unsigned char, 32> xi, std::vector<unsigned char>& pk_out,
                    std::span<unsigned char> sk_out)
{
    if (sk_out.size() != SecretKeySize(ps)) return false;
    pk_out.assign(PubKeySize(ps), 0);
    const int ret{ps == ParamSet::MLDSA44 ? mldsa44_keypair_internal(pk_out.data(), sk_out.data(), xi.data())
                                          : mldsa87_keypair_internal(pk_out.data(), sk_out.data(), xi.data())};
    if (ret != 0) pk_out.clear();
    return ret == 0;
}

bool Sign(ParamSet ps, std::span<const unsigned char> sk, const uint256& msg, std::span<const unsigned char, 32> rnd,
          std::vector<unsigned char>& sig_out)
{
    const bool is44{ps == ParamSet::MLDSA44};
    if (sk.size() != SecretKeySize(ps)) return false;
    // M' = 0x00 (pure) || len(ctx) || ctx
    const size_t ctxlen{sizeof(MLDSA_CONTEXT) - 1};
    std::vector<unsigned char> pre(2 + ctxlen);
    pre[0] = 0;
    pre[1] = static_cast<unsigned char>(ctxlen);
    std::memcpy(pre.data() + 2, MLDSA_CONTEXT, ctxlen);
    sig_out.assign(SigSize(ps), 0);
    const int ret{is44
        ? mldsa44_signature_internal(sig_out.data(), msg.begin(), msg.size(), pre.data(), pre.size(), rnd.data(), sk.data(), 0)
        : mldsa87_signature_internal(sig_out.data(), msg.begin(), msg.size(), pre.data(), pre.size(), rnd.data(), sk.data(), 0)};
    if (ret != 0) sig_out.clear();
    return ret == 0;
}

} // namespace mldsa
