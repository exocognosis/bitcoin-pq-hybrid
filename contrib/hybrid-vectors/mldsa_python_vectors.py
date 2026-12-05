#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Generate src/test/data/mldsa_python_vectors.json with the functional test framework's
pure-Python ML-DSA (test/functional/test_framework/mldsa.py).

Each vector is (seed, msg) -> (pk, sig) using deterministic signing (rnd = 32 zero bytes) and
ctx = "BTC/P2MR/MLDSA/v1", matching the C++ mldsa::SignForTest. The C++ unit test
mldsa_tests/mldsa_python_crosscheck checks both implementations agree byte for byte.

Usage: contrib/hybrid-vectors/mldsa_python_vectors.py > src/test/data/mldsa_python_vectors.json
"""

import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..", "test", "functional"))
from test_framework import mldsa  # noqa: E402

CONTEXT = b"BTC/P2MR/MLDSA/v1"
VECTORS_PER_SET = 3


def main():
    out = {}
    for params in ("44", "87"):
        vecs = []
        for i in range(VECTORS_PER_SET):
            seed = hashlib.sha256(f"mldsa_python_vectors/{params}/{i}/seed".encode()).digest()
            msg = hashlib.sha256(f"mldsa_python_vectors/{params}/{i}/msg".encode()).digest()
            pk, sk = mldsa.keygen(seed, params)
            sig = mldsa.sign(sk, msg, CONTEXT)
            assert mldsa.verify(pk, msg, sig, CONTEXT)
            vecs.append({"seed": seed.hex(), "msg": msg.hex(), "pk": pk.hex(), "sig": sig.hex()})
        out["MLDSA" + params] = vecs
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
