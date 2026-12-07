#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Generate a throwaway corpus for fuzz targets, for builds without libFuzzer.

Usage: gen_fuzz_corpus.py OUTDIR [COUNT] [SEED] [--target TARGET]

Without --target (the generic corpus for mldsa_verify / hybrid_script_eval): writes COUNT files into OUTDIR. A third are uniformly random blobs of varied length, a third are blobs built
from repeated short seeds with boundary-size runs (1312/2420/2592/4627/4700 bytes; matches how the hybrid fuzz
targets expand their input), and a third are bit/byte mutations or splices of earlier files. FuzzedDataProvider
reads integrals from the end of the buffer and byte strings from the front, so random tails drive the target's
control-flow choices.

With --target, writes structured seeds for that target followed by mutations of them (COUNT files in all):
  mr_descriptor_parse  mr() descriptor text (pool-key placeholders $e0..$e5/$q0..$q3/$Q0..$Q3, real-key vectors from
                       src/test/data/hybrid_descriptor_vectors.json, xprv/origin keys, unsafe delays, deep/invalid trees)
  psbt_p2mr            serialized PSBTs with "p2mr" records (committing / non-committing leaf scripts, UTXO known or
                       not, malformed records); the same bytes also drive the target's structured half
  hybrid_sign_verify   FuzzedDataProvider bytes (random and small-value-biased, so most keys get secrets)
  mldsa_backend_diff   explicit layout (see src/test/fuzz/mldsa_backend_diff.cpp): KAT signatures with single-bit /
                       byte mutations in c~, z and hint, out-of-range z coefficients, malformed hints, and raw
                       pk/sig/msg/ctx of boundary sizes
Output is deterministic for a given (COUNT, SEED, TARGET).

Then run:  FUZZ=<target> build_fuzz/bin/fuzz OUTDIR
"""
import hashlib
import json
import os
import random
import struct
import sys

HERE = os.path.dirname(os.path.realpath(__file__))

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


def generic_corpus(rng, count):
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
    return made


# ---- mr_descriptor_parse ----------------------------------------------------------------------------------------

MR_XPRV = "xprv9s21ZrQH143K31xYSDQpPDxsXRTUcvj2iNHm5NUtrGiGG5e2DtALGdso3pGz6ssrdK4PFmM8NSpSBHNqPqm55Qn3LqFtT2emdEXVYsCzC2U"
MR_XPRV2 = "xprvA1RpRA33e1JQ7ifknakTFpgNXPmW2YvmhqLQYMmrj4xJXXWYpDPS3xz7iAxn8L39njGVyuoseXzU6rcxFLJ8HFsTjSyQbLYnMpCqE2VbFWc"
SAFE_DELAYS = [1, 2, 144, 1000, 65535, 0x400000 | 1, 0x400000 | 0xffff]
UNSAFE_DELAYS = [0, 65536, 0x400000, 0x80000000 | 10, 0x200000 | 5, 0xffffffff, 0x10000 | 3]
DESC_TOKENS = ["{", "}", ",", "(", ")", "hybrid(", "hybrid_multi(", "hk(", "delayed(", "mldsa44(", "mldsa87(", "mr(",
               "$e0", "$e1", "$q0", "$Q1", "h", "/", "*", "<0;1>", "/0/*", "0", "1", "2", "21", "65536", "#"]


def descsum(s):
    sys.path.insert(0, os.path.join(HERE, "..", "..", "test", "functional"))
    from test_framework.descriptors import descsum_create
    return descsum_create(s)


def mr_ec(rng):
    r = rng.random()
    if r < 0.85:
        return "$e%d" % rng.randrange(6)
    if r < 0.93:
        return MR_XPRV2 + rng.choice(["/0/*", "/1", "/0h/*", "/<0;1>/*"])
    return "[deadbeef/86h/0h]$e%d" % rng.randrange(6)


def mr_pq(rng):
    params = rng.choice(["44", "87"])
    ph = "$q" if params == "44" else "$Q"
    r = rng.random()
    if r < 0.85:
        key = "%s%d" % (ph, rng.randrange(4))
    elif r < 0.93:
        key = MR_XPRV + rng.choice(["/9360h/0h/0h", "/9360h/1h/%dh" % rng.randrange(3), "/9360h/0h/0", "/9360h/0h/*h"])
    else:
        key = "[cafebabe/9360h/0h/0h]%s%d" % (ph, rng.randrange(4))
    return "mldsa%s(%s)" % (params, key)


def mr_leaf(rng, allow_delay=True):
    r = rng.random()
    if r < 0.45:
        leaf = "hybrid(%s,%s)" % (mr_ec(rng), mr_pq(rng))
    else:
        n = rng.choice([1, 1, 2, 2, 3, 3, 4, 21])
        k = rng.randint(0 if rng.random() < 0.05 else 1, n + (1 if rng.random() < 0.05 else 0))
        leaf = "hybrid_multi(%d,%s)" % (k, ",".join("hk(%s,%s)" % (mr_ec(rng), mr_pq(rng)) for _ in range(n)))
    if allow_delay and rng.random() < 0.3:
        d = rng.choice(SAFE_DELAYS) if rng.random() < 0.7 else rng.choice(UNSAFE_DELAYS)
        leaf = "delayed(%d,%s)" % (d, mr_leaf(rng, allow_delay=rng.random() < 0.1) if rng.random() < 0.05 else leaf)
    return leaf


def mr_tree(rng, depth=0):
    if depth >= 4 or rng.random() < 0.55:
        return mr_leaf(rng)
    return "{%s,%s}" % (mr_tree(rng, depth + 1), mr_tree(rng, depth + 1))


def mr_descriptor(rng):
    r = rng.random()
    if r < 0.8:
        d = "mr(%s)" % mr_tree(rng)
    elif r < 0.85:
        d = "mr(%s%s%s)" % ("{" * 129, mr_leaf(rng), ",%s}" % mr_leaf(rng) * 129)  # deeper than 128
    elif r < 0.9:
        d = rng.choice(["tr($e0,%s)", "wsh(%s)", "sh(%s)", "mr(%s,%s)", "mr()", "mr(mr(%s))", "%s"]).replace("%s", mr_leaf(rng))
    else:
        d = "mr(%s)" % ",".join(mr_leaf(rng) for _ in range(rng.randint(2, 3)))  # leaves without braces
    if rng.random() < 0.3 and "$" not in d:
        d = descsum(d)
    return d.encode()


def mutate_text(rng, base):
    b = bytearray(base)
    for _ in range(rng.randint(1, 4)):
        if not b:
            break
        op = rng.randint(0, 4)
        i = rng.randrange(len(b))
        if op == 0:
            j = rng.randrange(len(b))
            b[i:i] = b[j:j + rng.randint(1, 40)]
        elif op == 1:
            del b[i:i + rng.randint(1, 20)]
        elif op == 2:
            b[i:i] = rng.choice(DESC_TOKENS).encode()
        elif op == 3 and chr(b[i]).isdigit():
            b[i] = ord(str(rng.randrange(10)))
        else:
            b[i] ^= 1 << rng.randint(0, 6)
    return bytes(b)


def mr_seeds(rng):
    seeds = []
    path = os.path.join(HERE, "..", "..", "src", "test", "data", "hybrid_descriptor_vectors.json")
    if os.path.exists(path):
        with open(path, encoding="utf8") as f:
            seeds += [case["descriptor"].encode() for case in json.load(f)]
    seeds += [
        b"mr(hybrid($e0,mldsa44($q0)))",
        b"mr(hybrid($e1,mldsa87($Q1)))",
        b"mr(hybrid_multi(2,hk($e0,mldsa44($q0)),hk($e1,mldsa87($Q1)),hk($e2,mldsa44($q2))))",
        b"mr({hybrid($e0,mldsa44($q0)),delayed(144,hybrid($e3,mldsa44($q3)))})",
        b"mr({hybrid($e0,mldsa44($q0)),delayed(4194305,hybrid_multi(1,hk($e3,mldsa87($Q3))))})",
        b"mr(delayed(65536,hybrid($e0,mldsa44($q0))))",
        b"mr(delayed(0,hybrid($e0,mldsa44($q0))))",
        b"mr(delayed(2147483658,hybrid($e0,mldsa44($q0))))",
        ("mr(hybrid(%s/0/*,mldsa44(%s/9360h/1h/0h)))" % (MR_XPRV2, MR_XPRV)).encode(),
        ("mr(hybrid(%s/<0;1>/*,mldsa87(%s/9360h/0h/0h)))" % (MR_XPRV2, MR_XPRV)).encode(),
        ("mr(hybrid($e0,mldsa44(%s/9360h/0h/0)))" % MR_XPRV).encode(),
        b"mr(hybrid($e0,mldsa44($Q0)))",
        b"mr(hybrid($e0,$q0))",
        b"mr({hybrid($e0,mldsa44($q0)),{hybrid($e1,mldsa44($q1)),hybrid($e2,mldsa87($Q2))}})",
    ]
    return seeds


# ---- psbt_p2mr --------------------------------------------------------------------------------------------------

def psbt_seeds(rng):
    sys.path.insert(0, os.path.join(HERE, "..", "..", "test", "functional"))
    from test_framework.hybrid import t1_tree, t3_tree, t1_script
    from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut, ser_compact_size
    from test_framework.script import CScript, OP_TRUE, p2mr_control_block

    def ec(i):
        return hashlib.sha256(b"gen_fuzz_corpus/ec/%d" % i).digest()

    def pq(i, size=1312):
        return bytes([0x30 + i]) * size

    trees = [t1_tree(ec(0), pq(0)), t1_tree(ec(1), pq(1, 2592)),
             t3_tree(t1_script(ec(2), pq(2)), t1_script(ec(3), pq(3)), 144)]

    def rec(type_byte, subtype, keydata):
        return bytes([type_byte]) + ser_compact_size(4) + b"p2mr" + bytes([subtype]) + keydata

    def leaf_record(type_byte, info, name, mangle=None):
        leaf = info.leaves[name]
        control = p2mr_control_block(info, name)
        value = bytes(leaf.script) + bytes([leaf.version])
        if mangle == "control_byte":
            control = bytes([control[0] & 0xfe]) + control[1:]
        elif mangle == "control_size":
            control = control + b"\x00"
        elif mangle == "version":
            value = value[:-1] + bytes([value[-1] ^ 0x04])
        elif mangle == "empty":
            value = b""
        return rec(type_byte, 0x02 if type_byte == 0xfc and name != "out" else 0x03, control), value

    def leaf_hash_of(info, name):
        return info.leaves[name].leaf_hash

    def first_leaf(info):
        return sorted(n for n in info.leaves if n != "sibling")[0]

    def build(variant):
        n_in = 1 + (variant % 2)
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(COutPoint(rng.getrandbits(256), i)) for i in range(n_in)]
        out_tree = trees[variant % 3]
        tx.vout = [CTxOut(1000, out_tree.scriptPubKey), CTxOut(2000, CScript([OP_TRUE]))]
        g = {0x00: tx.serialize_without_witness()}
        ins = []
        for i in range(n_in):
            info = trees[(variant + i) % 3]
            m = {}
            utxo_known = variant % 4 != 3
            if utxo_known:
                m[0x01] = CTxOut(10000, info.scriptPubKey).serialize()
            name = first_leaf(info)
            k, v = leaf_record(0xfc, info, name)
            m[k] = v
            if variant % 5 == 1:  # leaf script of another tree: rejected iff the UTXO is known
                other = trees[(variant + i + 1) % 3]
                k, v = leaf_record(0xfc, other, first_leaf(other))
                m[k] = v
            if variant % 7 == 2:
                k, v = leaf_record(0xfc, info, name, rng.choice(["control_byte", "control_size", "version", "empty"]))
                m[k] = v
            bad = rng.random() < 0.25  # at most one malformed p2mr record per input
            what = rng.choice(["pk", "sig", "hash"]) if bad else None
            pk = pq(variant % 4, 1311 if what == "pk" else rng.choice([1312, 2592]))
            sig_size = rng.choice([2419, 0, 4628]) if what == "sig" else rng.choice([2420, 4627])
            m[rec(0xfc, 0x00, leaf_hash_of(info, name) + hashlib.sha256(pk).digest()[: 31 if what == "hash" else 32])] = bytes([0x11]) * sig_size
            param = {1312: 0x2c, 2592: 0x57}.get(len(pk), 0x2c)
            if not bad and rng.random() < 0.05:
                param ^= 0x7b
            m[rec(0xfc, 0x01, pk)] = bytes([param]) + struct.pack("<I", 0xdeadbeef) + struct.pack("<II", 0x80002490, 0x80000000 | i)
            if rng.random() < 0.3:
                m[rec(0xfc, rng.choice([0x04, 0x10, 0x7f]), b"\x01")] = b"opaque"
            ins.append(m)
        outs = []
        for j in range(2):
            m = {}
            if j == 0 or rng.random() < 0.05:  # an output leaf script on the non-P2MR output is rejected
                k, v = leaf_record(0xfc, out_tree, first_leaf(out_tree))
                m[rec(0xfc, 0x03, k[len(rec(0xfc, 0x02, b"")):])] = v
            if rng.random() < 0.3:
                m[rec(0xfc, rng.choice([0x00, 0x02]), b"\x02")] = b"opaque-out"
            outs.append(m)

        def ser_map(m):
            out = b""
            for k, v in m.items():
                k = bytes([k]) if isinstance(k, int) else k
                out += ser_compact_size(len(k)) + k + ser_compact_size(len(v)) + v
            return out + b"\x00"
        return b"psbt\xff" + ser_map(g) + b"".join(ser_map(m) for m in ins) + b"".join(ser_map(m) for m in outs)

    return [build(v) for v in range(84)]


# ---- hybrid_sign_verify -----------------------------------------------------------------------------------------

def sign_seeds(rng):
    seeds = []
    for n in range(64):
        size = rng.randint(24, 400)
        if n % 2:
            seeds.append(bytes(rng.choice([0, 0, 0, 1, 2, 3, rng.getrandbits(8)]) for _ in range(size)))
        else:
            seeds.append(bytes(rng.getrandbits(8) for _ in range(size)))
    return seeds


# ---- mldsa_backend_diff -----------------------------------------------------------------------------------------

DIFF_REGIONS = {"ctilde": 0, "z": 1, "hint": 2, "pk": 3, "msg": 4}
HINT_OMEGA_K = {0: (80, 4), 1: (75, 8)}  # ML-DSA-44, ML-DSA-87


def diff_kat(rng, ps, muts):
    out = bytes([1, ps]) + bytes(rng.getrandbits(8) for _ in range(64)) + bytes([len(muts)])
    for region, off, op, val in muts:
        out += bytes([DIFF_REGIONS[region]]) + struct.pack("<H", off) + bytes([op, val])
    return out


def diff_seeds(rng):
    seeds = []
    for ps in (0, 1):
        omega, k = HINT_OMEGA_K[ps]
        zlen = 2304 if ps == 0 else 4480
        seeds.append(diff_kat(rng, ps, []))  # valid
        for region, size in (("ctilde", 32 if ps == 0 else 64), ("z", zlen), ("hint", omega + k), ("pk", 4), ("msg", 32)):
            for _ in range(6):  # single-bit / single-byte mutations
                seeds.append(diff_kat(rng, ps, [(region, rng.randrange(size), rng.choice([0, 1, 2]), rng.getrandbits(8))]))
        for val in (0x00, 0xff, 0x7f, 0x80):  # out-of-range / extreme z coefficients
            seeds.append(diff_kat(rng, ps, [("z", rng.randrange(zlen), 1, val) for _ in range(rng.randint(1, 3))]))
        # malformed hints: count > omega, decreasing counts, non-increasing indices, nonzero padding
        seeds.append(diff_kat(rng, ps, [("hint", omega + k - 1, 1, omega + 1)]))
        seeds.append(diff_kat(rng, ps, [("hint", omega, 1, 0xff), ("hint", omega + 1, 1, 0)]))
        seeds.append(diff_kat(rng, ps, [("hint", 1, 1, 0), ("hint", 0, 1, 0xff)]))
        seeds.append(diff_kat(rng, ps, [("hint", omega - 1, 1, 0x01)]))
        seeds.append(diff_kat(rng, ps, [("hint", omega - 2, 2, 0x01), ("hint", omega - 1, 2, 0x01)]))
        seeds.append(diff_kat(rng, ps, [("hint", omega + j, 1, 0) for j in range(k)]))
        # raw: boundary sizes, random content, consensus and context paths, oversized ctx
        pk_size, sig_size = (1312, 2420) if ps == 0 else (2592, 4627)
        for pks, sigs in ((pk_size, sig_size), (pk_size - 1, sig_size), (pk_size, sig_size + 1), (0, 0)):
            for fixed in (0, 2):
                body = struct.pack("<H", pks) + bytes(rng.getrandbits(8) for _ in range(pks))
                body += struct.pack("<H", sigs) + bytes(rng.getrandbits(8) for _ in range(sigs))
                if fixed:
                    body += bytes(rng.getrandbits(8) for _ in range(32))
                else:
                    ctx_len = rng.choice([0, 17, 255, 256])
                    body += struct.pack("<H", 32) + bytes(32) + struct.pack("<H", ctx_len) + bytes(ctx_len)
                seeds.append(bytes([0, ps | fixed]) + body)
    return seeds


def mutate_diff(rng, base):
    if base[0] & 1 and rng.random() < 0.7:
        # KAT seed: add / change structured mutations
        b = bytearray(base[:67])
        muts = [bytes(base[67 + 5 * i:72 + 5 * i]) for i in range(base[66] % 17) if len(base) >= 72 + 5 * i]
        for _ in range(rng.randint(1, 3)):
            muts.append(bytes([rng.randrange(5)]) + struct.pack("<H", rng.getrandbits(16)) + bytes([rng.randrange(4), rng.getrandbits(8)]))
        muts = muts[:16]
        b[66] = len(muts)
        return bytes(b) + b"".join(muts)
    return mutate(rng, base)


TARGETS = {
    "mr_descriptor_parse": (mr_seeds, mutate_text, mr_descriptor),
    "psbt_p2mr": (psbt_seeds, mutate, None),
    "hybrid_sign_verify": (sign_seeds, mutate, None),
    "mldsa_backend_diff": (diff_seeds, mutate_diff, None),
}


def target_corpus(rng, count, target):
    seed_fn, mutate_fn, extra_fn = TARGETS[target]
    made = list(seed_fn(rng))[:count]
    base = list(made)
    while len(made) < count:
        if extra_fn and len(made) % 2:
            data = extra_fn(rng)
            base.append(data)
        else:
            data = mutate_fn(rng, rng.choice(base))
        made.append(data)
    return made


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--target")]
    target = None
    for i, a in enumerate(sys.argv):
        if a == "--target":
            target = sys.argv[i + 1]
            args.remove(target)
        elif a.startswith("--target="):
            target = a.split("=", 1)[1]
    outdir = args[0]
    count = int(args[1]) if len(args) > 1 else 2000
    rng = random.Random(int(args[2]) if len(args) > 2 else 1)
    os.makedirs(outdir, exist_ok=True)
    made = generic_corpus(rng, count) if target is None else target_corpus(rng, count, target)
    for n, data in enumerate(made):
        with open(os.path.join(outdir, f"{n:05d}"), "wb") as f:
            f.write(data)
    print(f"wrote {len(made)} files to {outdir}")


if __name__ == "__main__":
    main()
