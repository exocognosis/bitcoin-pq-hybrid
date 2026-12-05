#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Generate a throwaway corpus for fuzz targets, for builds without libFuzzer.

Usage: gen_fuzz_corpus.py OUTDIR [COUNT] [SEED]

Writes COUNT files into OUTDIR. A third are uniformly random blobs of varied length, a third are blobs built
from repeated short seeds with boundary-size runs (1312/2420/2592/4627/4700 bytes; matches how the hybrid fuzz
targets expand their input), and a third are bit/byte mutations or splices of earlier files. FuzzedDataProvider
reads integrals from the end of the buffer and byte strings from the front, so random tails drive the target's
control-flow choices.

Then run:  FUZZ=<target> build_fuzz/bin/fuzz OUTDIR
"""
import os
import random
import sys

BOUNDARIES = [0, 1, 32, 64, 520, 521, 1312, 1313, 2419, 2420, 2421, 2592, 4627, 4628, 4700, 4701]


def structured(rng):
    parts = []
    for _ in range(rng.randint(1, 24)):
        size = rng.choice(BOUNDARIES) if rng.random() < 0.7 else rng.randint(0, 6000)
        seed = bytes(rng.getrandbits(8) for _ in range(rng.randint(1, 8)))
        parts.append((seed * (size // len(seed) + 1))[:size] if size else b"")
        # an opcode-ish byte run between blobs
        parts.append(bytes(rng.choice([0x4c, 0x4d, 0xbf, 0xc0, 0x76, 0x6e, 0x6f, 0x7a, 0xac, 0xad, 0x00, 0x51, 0x61, 0x75, 0x6d, 0x73, 0x74, 0x79, 0x7b, 0x7c]) for _ in range(rng.randint(0, 6))))
    # trailing control bytes (consumed as integrals/bools from the end)
    parts.append(bytes(rng.getrandbits(8) for _ in range(rng.randint(8, 64))))
    return b"".join(parts)


def mutate(rng, base):
    b = bytearray(base)
    for _ in range(rng.randint(1, 8)):
        if not b:
            break
        op = rng.randint(0, 3)
        i = rng.randrange(len(b))
        if op == 0:
            b[i] ^= 1 << rng.randint(0, 7)
        elif op == 1:
            b[i] = rng.getrandbits(8)
        elif op == 2:
            del b[i:i + rng.randint(1, 64)]
        else:
            b[i:i] = bytes(rng.getrandbits(8) for _ in range(rng.randint(1, 64)))
    return bytes(b) or bytes(rng.getrandbits(8) for _ in range(16))


def main():
    outdir = sys.argv[1]
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 2000
    rng = random.Random(int(sys.argv[3]) if len(sys.argv) > 3 else 1)
    os.makedirs(outdir, exist_ok=True)
    made = []
    for n in range(count):
        kind = n % 3
        if kind == 0 or not made:
            data = bytes(rng.getrandbits(8) for _ in range(rng.choice([rng.randint(0, 200), rng.randint(0, 3000)])))
        elif kind == 1:
            data = structured(rng)
        else:
            data = mutate(rng, rng.choice(made))
        made.append(data)
        with open(os.path.join(outdir, f"{n:05d}"), "wb") as f:
            f.write(data)
    print(f"wrote {count} files to {outdir}")


if __name__ == "__main__":
    main()
