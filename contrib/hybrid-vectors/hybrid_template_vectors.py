#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Generate src/test/data/hybrid_template_vectors.json: hybrid leaf scripts built by
test_framework.hybrid (t1_script/t2_script, optional CSV delay prefix). Checked by C++
hybrid_template_tests/python_byte_equality.

Usage: contrib/hybrid-vectors/hybrid_template_vectors.py > src/test/data/hybrid_template_vectors.json
"""

import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..", "test", "functional"))
from test_framework.key import compute_xonly_pubkey  # noqa: E402
from test_framework.hybrid import t1_script, t2_script  # noqa: E402
from test_framework.script import CScript, OP_CHECKSEQUENCEVERIFY, OP_DROP  # noqa: E402

PQ_SIZE = {"44": 1312, "87": 2592}


def ec(i):
    # Valid x-only keys (BuildHybridLeaf requires IsFullyValid).
    return compute_xonly_pubkey(hashlib.sha256(b"hybrid_template_vectors/ec/%d" % i).digest())[0]


def pq(i, params):
    return bytes([0x11 + i]) * PQ_SIZE[params]


def main():
    cases = []

    def add(name, shape, k, params, n, delay=None):
        ecs = [ec(i) for i in range(n)]
        pqs = [pq(i, params[i]) for i in range(n)]
        if shape == "single":
            script = t1_script(ecs[0], pqs[0])
        else:
            script = t2_script(k, ecs, pqs)
        script = bytes(script)
        if delay is not None:
            script = bytes(CScript([delay, OP_CHECKSEQUENCEVERIFY, OP_DROP])) + script
        cases.append({"name": name, "shape": shape, "k": k, "ec_keys": [e.hex() for e in ecs],
                      "pq_keys": [p.hex() for p in pqs], "delay": delay, "script": script.hex()})

    add("t1_44", "single", 1, ["44"], 1)
    add("t1_87", "single", 1, ["87"], 1)
    add("t2_2of3_44", "multi", 2, ["44"] * 3, 3)
    add("t2_1of1_44", "multi", 1, ["44"], 1)
    add("t2_3of3_87", "multi", 3, ["87"] * 3, 3)
    add("t2_2of3_mixed", "multi", 2, ["44", "87", "44"], 3)
    add("t1_delay_144", "single", 1, ["44"], 1, 144)
    add("t2_delay_16", "multi", 2, ["44"] * 3, 3, 16)
    # matcher-only (unsafe delay): BuildHybridLeaf refuses 65536
    add("t2_delay_65536", "multi", 2, ["87"] * 3, 3, 65536)
    json.dump(cases, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
