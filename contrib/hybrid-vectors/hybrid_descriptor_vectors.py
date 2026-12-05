#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Generate src/test/data/hybrid_descriptor_vectors.json: mr() descriptors with fixed keys and the
P2MR trees that test_framework.hybrid (t1_tree/t2_tree/t3_tree) builds for them. Checked by C++
descriptor_tests/mr_descriptor_python_vectors (scriptPubKey, mainnet address, every leaf's control block).

Usage: contrib/hybrid-vectors/hybrid_descriptor_vectors.py > src/test/data/hybrid_descriptor_vectors.json
"""

import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..", "test", "functional"))
from test_framework.key import compute_xonly_pubkey  # noqa: E402
from test_framework.hybrid import t1_script, t1_tree, t2_script, t2_tree, t3_tree  # noqa: E402
from test_framework.script import p2mr_control_block  # noqa: E402
from test_framework.segwit_addr import encode_segwit_address  # noqa: E402

PQ_SIZE = {"44": 1312, "87": 2592}


def ec(i):
    return compute_xonly_pubkey(hashlib.sha256(b"hybrid_descriptor_vectors/ec/%d" % i).digest())[0]


def pq(i, params):
    # Descriptors accept any hex string of the exact size; the bytes need not be a real ML-DSA key.
    return bytes([0x21 + i]) * PQ_SIZE[params]


def hk(i, params):
    return "hk(%s,mldsa%s(%s))" % (ec(i).hex(), params, pq(i, params).hex())


def hybrid(i, params):
    return "hybrid(%s,mldsa%s(%s))" % (ec(i).hex(), params, pq(i, params).hex())


def hybrid_multi(k, idx, params):
    return "hybrid_multi(%d,%s)" % (k, ",".join(hk(i, p) for i, p in zip(idx, params)))


def main():
    cases = []

    def add(name, desc, info):
        leaves = [{"script": bytes(leaf.script).hex(), "leaf_version": leaf.version,
                   "control_block": p2mr_control_block(info, n).hex()} for n, leaf in sorted(info.leaves.items())]
        cases.append({"name": name, "descriptor": desc, "scriptPubKey": bytes(info.scriptPubKey).hex(),
                      "address": encode_segwit_address("bc", 2, info.merkle_root), "leaves": leaves})

    add("t1_44", "mr(%s)" % hybrid(0, "44"), t1_tree(ec(0), pq(0, "44")))
    add("t1_87", "mr(%s)" % hybrid(1, "87"), t1_tree(ec(1), pq(1, "87")))
    add("t2_2of3_44", "mr(%s)" % hybrid_multi(2, [0, 1, 2], ["44"] * 3),
        t2_tree(2, [ec(i) for i in range(3)], [pq(i, "44") for i in range(3)]))
    add("t2_1of1_87", "mr(%s)" % hybrid_multi(1, [3], ["87"]), t2_tree(1, [ec(3)], [pq(3, "87")]))
    add("t3_2of3_recovery_144",
        "mr({%s,delayed(144,%s)})" % (hybrid_multi(2, [0, 1, 2], ["44"] * 3), hybrid_multi(2, [3, 4, 5], ["44"] * 3)),
        t3_tree(t2_script(2, [ec(i) for i in range(3)], [pq(i, "44") for i in range(3)]),
                t2_script(2, [ec(i) for i in range(3, 6)], [pq(i, "44") for i in range(3, 6)]), 144))
    add("t3_t1_recovery_4320",
        "mr({%s,delayed(4320,%s)})" % (hybrid(0, "44"), hybrid(1, "87")),
        t3_tree(t1_script(ec(0), pq(0, "44")), t1_script(ec(1), pq(1, "87")), 4320))
    json.dump(cases, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
