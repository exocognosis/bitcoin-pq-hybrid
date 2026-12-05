#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Hybrid Schnorr + ML-DSA template helpers for P2MR (leaf version 0xc4)."""

import unittest

from .script import (
    CScript,
    LEAF_VERSION_HYBRID,
    LEAF_VERSION_TAPSCRIPT,
    OP_CHECKSEQUENCEVERIFY,
    OP_CHECKSIG,
    OP_CHECKSIGADD,
    OP_CHECKSIGADD_MLDSA,
    OP_CHECKSIGVERIFY,
    OP_CHECKSIG_MLDSA,
    OP_DROP,
    OP_NUMEQUAL,
    OP_NUMEQUALVERIFY,
    OP_RETURN,
    TaggedHash,
    TaprootSignatureMsg,
    p2mr_construct,
    p2mr_control_block,
)

KEY_VERSION_SCHNORR = 0x00
KEY_VERSION_MLDSA = 0x02

# ML-DSA seed derivation (spec 5.5): xi = TaggedHash("MLDSA/seed", privkey32 || param_byte).
MLDSA_PARAM_BYTE = {"44": 0x2C, "87": 0x57}


def derive_mldsa_seed(privkey, params):
    """32-byte ML-DSA.KeyGen_internal seed from a 32-byte (hardened BIP32 child) private key."""
    assert len(privkey) == 32
    return TaggedHash("MLDSA/seed", privkey + bytes([MLDSA_PARAM_BYTE[params]]))

# BIP-360 makes a depth-0 (single-leaf) P2MR spend succeed without executing the leaf, so T1/T2 always
# sit at depth 1 next to this provably unspendable sibling: a tapscript (0xc0) leaf whose script is
# OP_RETURN. Never use an unknown leaf version here (those succeed). (name, script, leaf version)
UNSPENDABLE_SIBLING_LEAF = ("sibling", CScript([OP_RETURN]), LEAF_VERSION_TAPSCRIPT)


def t1_script(ec_xonly, pq_pk):
    """T1 single hybrid: <ec_xonly> OP_CHECKSIGVERIFY <mldsa_pk> OP_CHECKSIG_MLDSA."""
    assert len(ec_xonly) == 32
    return CScript([ec_xonly, OP_CHECKSIGVERIFY, pq_pk, OP_CHECKSIG_MLDSA])


def t2_script(k, ec_keys, pq_keys):
    """T2 k-of-n hybrid: EC quorum (OP_CHECKSIG/OP_CHECKSIGADD, <k> OP_NUMEQUALVERIFY) then
    PQ quorum (OP_CHECKSIG_MLDSA/OP_CHECKSIGADD_MLDSA, <k> OP_NUMEQUAL)."""
    assert len(ec_keys) == len(pq_keys) and 1 <= k <= len(ec_keys)
    ops = []
    for i, key in enumerate(ec_keys):
        assert len(key) == 32
        ops += [key, OP_CHECKSIG if i == 0 else OP_CHECKSIGADD]
    ops += [k, OP_NUMEQUALVERIFY]
    for i, key in enumerate(pq_keys):
        ops += [key, OP_CHECKSIG_MLDSA if i == 0 else OP_CHECKSIGADD_MLDSA]
    ops += [k, OP_NUMEQUAL]
    return CScript(ops)


def t1_tree(ec_xonly, pq_pk):
    """Two-leaf P2MR tree: leaf "t1" (0xc4) next to UNSPENDABLE_SIBLING_LEAF."""
    return p2mr_construct([("t1", t1_script(ec_xonly, pq_pk), LEAF_VERSION_HYBRID), UNSPENDABLE_SIBLING_LEAF])


def t2_tree(k, ec_keys, pq_keys):
    """Two-leaf P2MR tree: leaf "t2" (0xc4) next to UNSPENDABLE_SIBLING_LEAF."""
    return p2mr_construct([("t2", t2_script(k, ec_keys, pq_keys), LEAF_VERSION_HYBRID), UNSPENDABLE_SIBLING_LEAF])


def t3_tree(primary, recovery, delay):
    """T3 hybrid with recovery: leaf "primary" = primary (T1/T2 script), leaf "recovery" =
    <delay> OP_CHECKSEQUENCEVERIFY OP_DROP + recovery (T1/T2 script); both leaf version 0xc4."""
    rec = CScript(bytes(CScript([delay, OP_CHECKSEQUENCEVERIFY, OP_DROP])) + bytes(recovery))
    return p2mr_construct([("primary", primary, LEAF_VERSION_HYBRID), ("recovery", rec, LEAF_VERSION_HYBRID)])


def sighash(tx, input_index, spent_outputs, leaf, key_version, hash_type, codeseparator_pos=0xffffffff, annex=None):
    """BIP-342 script-path signature hash for a P2MR leaf (a TaprootLeafInfo from P2MRInfo.leaves).

    codeseparator_pos defaults to 0xffffffff (no OP_CODESEPARATOR executed). key_version is 0x00 for Schnorr and 0x02 (KEY_VERSION_MLDSA) for ML-DSA signatures."""
    msg = TaprootSignatureMsg(tx, spent_outputs, hash_type, input_index, scriptpath=True, leaf_script=leaf.script,
                              codeseparator_pos=codeseparator_pos, annex=annex, leaf_ver=leaf.version,
                              key_version=key_version)
    return TaggedHash("TapSighash", msg)


class TestFrameworkHybrid(unittest.TestCase):
    EC = [bytes([0x02 + i]) * 32 for i in range(3)]
    PQ = [bytes([0x11 + i]) * 1312 for i in range(3)]

    def check_two_leaf(self, info, expected):
        self.assertEqual(len(info.leaves), len(expected))
        for name, (script, version) in expected.items():
            leaf = info.leaves[name]
            self.assertEqual(leaf.version, version)
            self.assertEqual(bytes(leaf.script), bytes(script))
            cb = p2mr_control_block(info, name)
            self.assertEqual(len(cb), 33)  # depth 1: never a depth-0 (anyone-can-spend) leaf
            self.assertEqual(cb[0], version | 1)
        self.assertEqual(info.scriptPubKey[0], 0x52)  # OP_2: witness v2

    def test_sibling(self):
        name, script, version = UNSPENDABLE_SIBLING_LEAF
        self.assertEqual(version, LEAF_VERSION_TAPSCRIPT)
        self.assertEqual(bytes(script), bytes([OP_RETURN]))
        # Auditable: leaf hash recomputed from scratch.
        self.assertEqual(TaggedHash("TapLeaf", bytes([0xc0, 0x01, 0x6a])).hex(),
                         TaggedHash("TapLeaf", bytes([version, len(script)]) + bytes(script)).hex())

    def test_t1(self):
        s = t1_script(self.EC[0], self.PQ[0])
        self.assertEqual(bytes(s), bytes([0x20]) + self.EC[0] + bytes([0xad, 0x4d, 0x20, 0x05]) + self.PQ[0] + bytes([0xbf]))
        info = t1_tree(self.EC[0], self.PQ[0])
        self.check_two_leaf(info, {"t1": (s, LEAF_VERSION_HYBRID), "sibling": (CScript([OP_RETURN]), LEAF_VERSION_TAPSCRIPT)})

    def test_t2(self):
        s = t2_script(2, self.EC, self.PQ)
        ops = list(s)
        self.assertEqual(ops[1], 0xac)  # OP_CHECKSIG
        self.assertEqual(ops[3], 0xba)  # OP_CHECKSIGADD
        self.assertEqual(ops[6:8], [2, 0x9d])  # 2 OP_NUMEQUALVERIFY
        self.assertEqual(ops[9], 0xbf)  # OP_CHECKSIG_MLDSA
        self.assertEqual(ops[11], 0xc0)  # OP_CHECKSIGADD_MLDSA
        self.assertEqual(ops[-2:], [2, 0x9c])  # 2 OP_NUMEQUAL
        info = t2_tree(2, self.EC, self.PQ)
        self.check_two_leaf(info, {"t2": (s, LEAF_VERSION_HYBRID), "sibling": (CScript([OP_RETURN]), LEAF_VERSION_TAPSCRIPT)})
        with self.assertRaises(AssertionError):
            t2_script(2, self.EC, self.PQ[:2])

    def test_t3(self):
        primary = t1_script(self.EC[0], self.PQ[0])
        recovery = t2_script(2, self.EC[1:], self.PQ[1:])
        info = t3_tree(primary, recovery, 144)
        rec = bytes([0x02, 0x90, 0x00, 0xb2, 0x75]) + bytes(recovery)  # <144> OP_CSV OP_DROP
        self.check_two_leaf(info, {"primary": (primary, LEAF_VERSION_HYBRID), "recovery": (rec, LEAF_VERSION_HYBRID)})

    def test_sighash_key_version(self):
        from .messages import COutPoint, CTransaction, CTxIn, CTxOut
        from .script import TaprootSignatureHash
        info = t1_tree(self.EC[0], self.PQ[0])
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(1, 0))]
        tx.vout = [CTxOut(1000, CScript([OP_RETURN]))]
        spent = [CTxOut(2000, info.scriptPubKey)]
        leaf = info.leaves["t1"]
        schnorr = sighash(tx, 0, spent, leaf, KEY_VERSION_SCHNORR, 0)
        mldsa = sighash(tx, 0, spent, leaf, KEY_VERSION_MLDSA, 0)
        self.assertEqual(schnorr, TaprootSignatureHash(tx, spent, 0, 0, scriptpath=True, leaf_script=leaf.script, codeseparator_pos=0xffffffff, leaf_ver=LEAF_VERSION_HYBRID))
        self.assertNotEqual(schnorr, mldsa)
        self.assertEqual(len(mldsa), 32)
