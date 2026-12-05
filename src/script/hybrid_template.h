// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_HYBRID_TEMPLATE_H
#define BITCOIN_SCRIPT_HYBRID_TEMPLATE_H

#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/script.h>

#include <cstdint>
#include <optional>
#include <vector>

/** Which byte layout a hybrid leaf uses (T1 single vs T2 multi; T2 with n=1 is still MULTI). */
enum class HybridShape { SINGLE, MULTI };

/** A parsed hybrid leaf (spec 5.3). For T1: k == 1 with one key pair. */
struct HybridTemplate {
    int k{0};
    std::vector<XOnlyPubKey> ec_keys;
    std::vector<std::vector<unsigned char>> pq_keys;
    std::optional<uint32_t> csv_delay;
    HybridShape shape{HybridShape::MULTI};
};

/** Match a hybrid leaf script (T1/T2, optional `<delay> OP_CHECKSEQUENCEVERIFY OP_DROP` prefix).
 *  Only canonical encodings match: BuildHybridLeaf(*result) == script. */
std::optional<HybridTemplate> MatchHybridLeaf(const CScript& script);

/** Maximum n for a T2 leaf built by wallet code. Each of the 2n keys is an item on the stack
 *  during execution, and the tapscript stack limit is 1000 items (plus signatures/counters),
 *  so n must stay well below 499. */
static constexpr size_t MAX_HYBRID_MULTI_KEYS{20};
static_assert(MAX_HYBRID_MULTI_KEYS <= 499, "2n witness signatures plus counters must fit the 1000-item stack limit");

/** Whether a CSV delay is a sane BIP-68 relative locktime for a recovery leaf: only the type flag
 *  (bit 22) and the 16-bit value may be set; value is 1..65535. Blocks when the type flag is
 *  clear, 512-second units when it is set. Bit 31 (disable flag) and the ignored bits are rejected. */
bool IsSafeHybridCsvDelay(uint32_t d);

/** Build the exact leaf script for a template; nullopt if the template is invalid or unsafe
 *  (k out of range, n out of 1..MAX_HYBRID_MULTI_KEYS, count mismatch, bad SINGLE shape, wrong PQ
 *  key size, invalid EC key, unsafe CSV delay). */
std::optional<CScript> BuildHybridLeaf(const HybridTemplate& tmpl);

/** `OP_RETURN`, used as the unspendable sibling leaf (leaf version 0xc0). */
const CScript& UnspendableSiblingScript();

#endif // BITCOIN_SCRIPT_HYBRID_TEMPLATE_H
