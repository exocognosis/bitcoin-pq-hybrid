// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit/.

#include <key_mldsa.h>

#include <hash.h>
#include <key.h>
#include <random.h>
#include <support/cleanse.h>

#include <cassert>

#include <span>
#include <utility>

uint256 DeriveMLDSASeed(const CKey& hardened_child, mldsa::ParamSet ps)
{
    assert(hardened_child.IsValid());
    const unsigned char param_byte{ps == mldsa::ParamSet::MLDSA44 ? MLDSA_PARAM_BYTE_44 : MLDSA_PARAM_BYTE_87};
    HashWriter h{TaggedHash("MLDSA/seed")};
    h.write(std::span<const std::byte>{hardened_child.data(), hardened_child.size()});
    h << param_byte;
    return h.GetSHA256();
}

std::optional<CMLDSAKey> CMLDSAKey::FromBIP32(const CKey& hardened_child, mldsa::ParamSet ps)
{
    if (!hardened_child.IsValid()) return std::nullopt;
    uint256 xi{DeriveMLDSASeed(hardened_child, ps)};
    CMLDSAKey key;
    key.m_ps = ps;
    key.m_sk.assign(mldsa::SecretKeySize(ps), 0);
    const bool ok{mldsa::KeyGenFromSeed(ps, std::span<const unsigned char, 32>{xi.begin(), 32}, key.m_pk, key.m_sk)};
    memory_cleanse(xi.begin(), xi.size());
    if (!ok) return std::nullopt; // key's destructor cleanses m_sk
    return key;
}

CMLDSAKey::CMLDSAKey(CMLDSAKey&& other) noexcept
    : m_ps{other.m_ps}, m_pk{std::move(other.m_pk)}, m_sk{std::move(other.m_sk)}
{
    other.Wipe();
}

CMLDSAKey& CMLDSAKey::operator=(CMLDSAKey&& other) noexcept
{
    if (this != &other) {
        Wipe();
        m_ps = other.m_ps;
        m_pk = std::move(other.m_pk);
        m_sk = std::move(other.m_sk);
        other.Wipe();
    }
    return *this;
}

CMLDSAKey::~CMLDSAKey() { Wipe(); }

void CMLDSAKey::Wipe()
{
    if (!m_sk.empty()) memory_cleanse(m_sk.data(), m_sk.size());
    m_sk.clear();
    m_pk.clear();
}

bool CMLDSAKey::Sign(const uint256& msg, std::vector<unsigned char>& sig, std::optional<std::array<unsigned char, 32>> rnd) const
{
    if (m_sk.empty()) return false;
    std::array<unsigned char, 32> r;
    if (rnd) {
        r = *rnd;
    } else {
        GetStrongRandBytes(r); // hedged
    }
    const bool ok{mldsa::Sign(m_ps, m_sk, msg, r, sig)};
    memory_cleanse(r.data(), r.size());
    return ok;
}
