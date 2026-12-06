// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

// Consensus differential: ML-DSA verification of the production build (crypto/mldsa.cpp: portable C, or the
// AArch64/AVX2 native backend with -DWITH_MLDSA_NATIVE_BACKEND=ON) against a second, always-portable copy of
// mldsa-native linked into the fuzz binary only (test/fuzz/mldsa_ref.cpp, symbols mldsa_ref44_*/mldsa_ref87_*).
// Any accept/reject disagreement would be a consensus split between nodes built with different backends.
//
// Explicit byte layout (so contrib/hybrid-vectors/gen_fuzz_corpus.py can write exact seeds):
//   byte 0 bit 0: mode. Short reads are zero-padded.
//   mode 0 (raw):   byte 1: bit 0 = ML-DSA-87, bit 1 = consensus Verify (MLDSA_CONTEXT, 32-byte msg) instead of
//                   VerifyWithContext; u16le pk_len, pk; u16le sig_len, sig; then either msg[32], or u16le msg_len,
//                   msg, u16le ctx_len, ctx (lengths capped at 5000; ctx > 255 exercises the gate).
//   mode 1 (KAT + mutations): byte 1: bit 0 = ML-DSA-87; seed[32]; msg[32]; byte n_mut (mod 17); n_mut times
//                   {region, u16le offset, op, value}: region 0 = c~, 1 = z, 2 = h (hint: omega index bytes then
//                   k counts), 3 = public key, 4 = message; op 0 = flip bit (value & 7), 1 = set byte, 2 = xor
//                   (value | 1), 3 = add. A valid deterministic signature is made by both builds (and must be
//                   byte-identical), then mutated, then verified by both.

#include <crypto/mldsa.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/mldsa_ref.h>
#include <uint256.h>
#include <util/check.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <span>
#include <vector>

namespace {

struct Stats {
    uint64_t runs{0}, raw{0}, raw_accept{0}, kat{0}, kat_mutated{0}, mutated_accept{0}, reject{0};
    ~Stats()
    {
        if (runs) std::fprintf(stderr, "mldsa_backend_diff stats: runs=%llu raw=%llu raw_accept=%llu kat=%llu kat_mutated=%llu mutated_accept=%llu reject=%llu\n",
                               (unsigned long long)runs, (unsigned long long)raw, (unsigned long long)raw_accept, (unsigned long long)kat,
                               (unsigned long long)kat_mutated, (unsigned long long)mutated_accept, (unsigned long long)reject);
    }
} g_stats;

class Reader
{
    std::span<const uint8_t> m_buf;
    size_t m_pos{0};

public:
    explicit Reader(std::span<const uint8_t> buf) : m_buf{buf} {}
    uint8_t U8() { return m_pos < m_buf.size() ? m_buf[m_pos++] : 0; }
    uint16_t U16() { const uint16_t lo{U8()}; return lo | (uint16_t{U8()} << 8); }
    std::vector<unsigned char> Bytes(size_t n)
    {
        std::vector<unsigned char> out(n, 0);
        const size_t avail{std::min(n, m_buf.size() - std::min(m_pos, m_buf.size()))};
        std::copy_n(m_buf.begin() + m_pos, avail, out.begin());
        m_pos += avail;
        return out;
    }
};

const std::span<const unsigned char> CONSENSUS_CTX{reinterpret_cast<const unsigned char*>(mldsa::MLDSA_CONTEXT), sizeof(mldsa::MLDSA_CONTEXT) - 1};

/** c~ size (lambda/4) and hint size (omega + k) per FIPS 204; z is the rest. */
size_t CTildeSize(mldsa::ParamSet ps) { return ps == mldsa::ParamSet::MLDSA44 ? 32 : 64; }
size_t HintSize(mldsa::ParamSet ps) { return ps == mldsa::ParamSet::MLDSA44 ? 80 + 4 : 75 + 8; }

} // namespace

FUZZ_TARGET(mldsa_backend_diff)
{
    ++g_stats.runs;
    Reader r{buffer};
    const uint8_t mode{r.U8()};
    const uint8_t flags{r.U8()};
    const auto ps{(flags & 1) ? mldsa::ParamSet::MLDSA87 : mldsa::ParamSet::MLDSA44};

    if ((mode & 1) == 0) {
        ++g_stats.raw;
        const auto pk{r.Bytes(std::min<size_t>(r.U16(), 5000))};
        const auto sig{r.Bytes(std::min<size_t>(r.U16(), 5000))};
        bool prod, ref;
        if (flags & 2) {
            const auto msg_bytes{r.Bytes(32)};
            uint256 msg;
            std::copy(msg_bytes.begin(), msg_bytes.end(), msg.begin());
            prod = mldsa::Verify(ps, pk, sig, msg);
            ref = mldsa_ref::VerifyWithContext(ps, pk, sig, msg_bytes, CONSENSUS_CTX);
        } else {
            const auto msg{r.Bytes(std::min<size_t>(r.U16(), 5000))};
            const auto ctx{r.Bytes(std::min<size_t>(r.U16(), 5000))};
            prod = mldsa::VerifyWithContext(ps, pk, sig, msg, ctx);
            ref = mldsa_ref::VerifyWithContext(ps, pk, sig, msg, ctx);
        }
        Assert(prod == ref);
        if (prod) ++g_stats.raw_accept; else ++g_stats.reject;
        return;
    }

    ++g_stats.kat;
    std::array<unsigned char, 32> seed;
    const auto seed_bytes{r.Bytes(32)};
    std::copy(seed_bytes.begin(), seed_bytes.end(), seed.begin());
    auto msg_bytes{r.Bytes(32)};
    uint256 msg;
    std::copy(msg_bytes.begin(), msg_bytes.end(), msg.begin());

    // Keygen + deterministic signing agree byte for byte, and both builds accept the result.
    std::vector<unsigned char> sig, pk, ref_sig, ref_pk;
    Assert(mldsa::SignForTest(ps, seed, msg, sig, pk));
    Assert(mldsa_ref::SignForTest(ps, seed, msg_bytes, CONSENSUS_CTX, ref_sig, ref_pk));
    Assert(sig == ref_sig && pk == ref_pk);
    Assert(mldsa::Verify(ps, pk, sig, msg));
    Assert(mldsa_ref::VerifyWithContext(ps, pk, sig, msg_bytes, CONSENSUS_CTX));

    const size_t ct{CTildeSize(ps)}, hint{HintSize(ps)};
    const size_t z{sig.size() - ct - hint};
    const int n_mut{r.U8() % 17};
    for (int i = 0; i < n_mut; ++i) {
        const uint8_t region{static_cast<uint8_t>(r.U8() % 5)};
        const uint16_t off{r.U16()};
        const uint8_t op{static_cast<uint8_t>(r.U8() % 4)};
        const uint8_t val{r.U8()};
        unsigned char* p;
        switch (region) {
        case 0: p = &sig[off % ct]; break;
        case 1: p = &sig[ct + off % z]; break;
        case 2: p = &sig[ct + z + off % hint]; break;
        case 3: p = &pk[off % pk.size()]; break;
        default: p = &msg_bytes[off % msg_bytes.size()]; break;
        }
        switch (op) {
        case 0: *p ^= 1U << (val & 7); break;
        case 1: *p = val; break;
        case 2: *p ^= val | 1; break;
        default: *p += val; break;
        }
    }
    if (n_mut) ++g_stats.kat_mutated;
    std::copy(msg_bytes.begin(), msg_bytes.end(), msg.begin());
    const bool prod{mldsa::Verify(ps, pk, sig, msg)};
    const bool ref{mldsa_ref::VerifyWithContext(ps, pk, sig, msg_bytes, CONSENSUS_CTX)};
    Assert(prod == ref);
    if (prod && n_mut) ++g_stats.mutated_accept;
    if (!prod) ++g_stats.reject;
}
