// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_SCRIPT_HYBRID_TEMPLATE_H
#define BITCOIN_SCRIPT_HYBRID_TEMPLATE_H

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

/** Build the exact leaf script for a template. */
CScript BuildHybridLeaf(const HybridTemplate& tmpl);

/** `OP_RETURN`, used as the unspendable sibling leaf (leaf version 0xc0). */
const CScript& UnspendableSiblingScript();

#endif // BITCOIN_SCRIPT_HYBRID_TEMPLATE_H
