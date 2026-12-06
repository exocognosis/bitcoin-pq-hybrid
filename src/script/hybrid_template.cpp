// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <script/hybrid_template.h>

#include <crypto/mldsa.h>
#include <primitives/transaction.h>

#include <compare>
#include <limits>
#include <span>
#include <utility>

namespace {

struct Op {
    opcodetype opcode;
    std::vector<unsigned char> data;
    bool IsPush() const { return opcode <= OP_PUSHDATA4; }
};

bool Parse(const CScript& script, std::vector<Op>& ops)
{
    CScript::const_iterator it = script.begin();
    while (it < script.end()) {
        Op op;
        if (!script.GetOp(it, op.opcode, op.data)) return false;
        ops.push_back(std::move(op));
    }
    return true;
}

/** Numeric value of a small-int opcode or minimal-length data push (canonicality is verified by rebuilding). */
std::optional<int64_t> Num(const Op& op)
{
    if (op.opcode == OP_0) return 0;
    if (op.opcode >= OP_1 && op.opcode <= OP_16) return int64_t{op.opcode} - (OP_1 - 1);
    if (op.IsPush() && op.data.size() <= 5) {
        try {
            return CScriptNum(op.data, /*fRequireMinimal=*/true, 5).GetInt64();
        } catch (const scriptnum_error&) {
        }
    }
    return std::nullopt;
}

bool IsOp(const Op& op, opcodetype code) { return op.opcode == code; }

bool EcKey(const Op& op, XOnlyPubKey& out)
{
    if (!op.IsPush() || op.data.size() != 32) return false;
    out = XOnlyPubKey{op.data};
    return true;
}

bool PqKey(const Op& op, std::vector<unsigned char>& out)
{
    if (!op.IsPush()) return false;
    if (op.data.size() != mldsa::MLDSA44_PUBKEY_SIZE && op.data.size() != mldsa::MLDSA87_PUBKEY_SIZE) return false;
    out = op.data;
    return true;
}

} // namespace

static CScript BuildHybridLeafUnchecked(const HybridTemplate& t);

std::optional<HybridTemplate> MatchHybridLeaf(const CScript& script)
{
    std::vector<Op> ops;
    if (!Parse(script, ops)) return std::nullopt;

    HybridTemplate t;
    size_t pos = 0;
    if (ops.size() >= 3 && IsOp(ops[1], OP_CHECKSEQUENCEVERIFY) && IsOp(ops[2], OP_DROP)) {
        const auto d = Num(ops[0]);
        if (!d || *d < 0 || *d > std::numeric_limits<uint32_t>::max()) return std::nullopt;
        t.csv_delay = static_cast<uint32_t>(*d);
        pos = 3;
    }
    const size_t body = ops.size() - pos;
    const Op* o = ops.data() + pos;

    if (body == 4 && IsOp(o[1], OP_CHECKSIGVERIFY)) {
        // T1
        XOnlyPubKey ec;
        std::vector<unsigned char> pq;
        if (!EcKey(o[0], ec) || !PqKey(o[2], pq) || !IsOp(o[3], OP_CHECKSIG_MLDSA)) return std::nullopt;
        t.k = 1;
        t.shape = HybridShape::SINGLE;
        t.ec_keys.push_back(ec);
        t.pq_keys.push_back(std::move(pq));
    } else {
        // T2: 4n + 4 ops
        if (body < 8 || body % 4 != 0) return std::nullopt;
        const size_t n = (body - 4) / 4;
        for (size_t i = 0; i < n; ++i) {
            XOnlyPubKey ec;
            if (!EcKey(o[2 * i], ec) || !IsOp(o[2 * i + 1], i == 0 ? OP_CHECKSIG : OP_CHECKSIGADD)) return std::nullopt;
            t.ec_keys.push_back(ec);
        }
        const auto k = Num(o[2 * n]);
        if (!k || *k < 1 || static_cast<uint64_t>(*k) > n || !IsOp(o[2 * n + 1], OP_NUMEQUALVERIFY)) return std::nullopt;
        for (size_t i = 0; i < n; ++i) {
            std::vector<unsigned char> pq;
            if (!PqKey(o[2 * n + 2 + 2 * i], pq) || !IsOp(o[2 * n + 3 + 2 * i], i == 0 ? OP_CHECKSIG_MLDSA : OP_CHECKSIGADD_MLDSA)) return std::nullopt;
            t.pq_keys.push_back(std::move(pq));
        }
        const auto k2 = Num(o[4 * n + 2]);
        if (!k2 || *k2 != *k || !IsOp(o[4 * n + 3], OP_NUMEQUAL)) return std::nullopt;
        t.k = static_cast<int>(*k);
        t.shape = HybridShape::MULTI;
    }
    // Reject non-canonical encodings (non-minimal pushes etc.) so matching and building are exact inverses.
    if (BuildHybridLeafUnchecked(t) != script) return std::nullopt;
    return t;
}

static CScript BuildHybridLeafUnchecked(const HybridTemplate& t)
{
    CScript s;
    if (t.csv_delay) s << int64_t{*t.csv_delay} << OP_CHECKSEQUENCEVERIFY << OP_DROP;
    if (t.shape == HybridShape::SINGLE) {
        s << std::vector<unsigned char>(t.ec_keys.at(0).begin(), t.ec_keys.at(0).end()) << OP_CHECKSIGVERIFY
          << t.pq_keys.at(0) << OP_CHECKSIG_MLDSA;
        return s;
    }
    for (size_t i = 0; i < t.ec_keys.size(); ++i) {
        s << std::vector<unsigned char>(t.ec_keys[i].begin(), t.ec_keys[i].end()) << (i == 0 ? OP_CHECKSIG : OP_CHECKSIGADD);
    }
    s << int64_t{t.k} << OP_NUMEQUALVERIFY;
    for (size_t i = 0; i < t.pq_keys.size(); ++i) {
        s << t.pq_keys[i] << (i == 0 ? OP_CHECKSIG_MLDSA : OP_CHECKSIGADD_MLDSA);
    }
    s << int64_t{t.k} << OP_NUMEQUAL;
    return s;
}

bool IsSafeHybridCsvDelay(uint32_t d)
{
    constexpr uint32_t allowed{CTxIn::SEQUENCE_LOCKTIME_TYPE_FLAG | CTxIn::SEQUENCE_LOCKTIME_MASK};
    return (d & ~allowed) == 0 && (d & CTxIn::SEQUENCE_LOCKTIME_MASK) >= 1;
}

std::optional<CScript> BuildHybridLeaf(const HybridTemplate& t)
{
    const size_t n = t.ec_keys.size();
    if (n < 1 || n > MAX_HYBRID_MULTI_KEYS || t.pq_keys.size() != n) return std::nullopt;
    if (t.k < 1 || static_cast<size_t>(t.k) > n) return std::nullopt;
    if (t.shape == HybridShape::SINGLE && (n != 1 || t.k != 1)) return std::nullopt;
    for (const auto& pq : t.pq_keys) {
        if (pq.size() != mldsa::MLDSA44_PUBKEY_SIZE && pq.size() != mldsa::MLDSA87_PUBKEY_SIZE) return std::nullopt;
    }
    for (const auto& ec : t.ec_keys) {
        if (!ec.IsFullyValid()) return std::nullopt;
    }
    if (t.csv_delay && !IsSafeHybridCsvDelay(*t.csv_delay)) return std::nullopt;
    return BuildHybridLeafUnchecked(t);
}

const CScript& UnspendableSiblingScript()
{
    static const CScript script{CScript() << OP_RETURN};
    return script;
}
