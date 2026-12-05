#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Generate src/test/data/mldsa_seed_vectors.json: privkey + param set -> xi (hybrid.derive_mldsa_seed)
and ML-DSA public key (test_framework.mldsa.keygen). Checked by C++ key_mldsa_tests/seed_vectors.

Usage: contrib/hybrid-vectors/mldsa_seed_vectors.py > src/test/data/mldsa_seed_vectors.json
"""

import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..", "test", "functional"))
from test_framework import mldsa  # noqa: E402
from test_framework.hybrid import derive_mldsa_seed  # noqa: E402

VECTORS_PER_SET = 3


def main():
    out = {}
    for params in ("44", "87"):
        vecs = []
        for i in range(VECTORS_PER_SET):
            priv = hashlib.sha256(f"mldsa_seed_vectors/{params}/{i}/privkey".encode()).digest()
            xi = derive_mldsa_seed(priv, params)
            pk, _ = mldsa.keygen(xi, params)
            vecs.append({"privkey": priv.hex(), "xi": xi.hex(), "pk": pk.hex()})
        out["MLDSA" + params] = vecs
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
