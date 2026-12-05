#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Generate src/test/data/hybrid_mldsa_vectors.json: deterministic test vectors for hybrid
Schnorr + ML-DSA leaves (leaf version 0xc4) in P2MR outputs.

All keys come from fixed seeds and both signers are deterministic (BIP 340 with aux = 32 zero
bytes; ML-DSA with rnd = 32 zero bytes), so the output is byte-identical on every run.

Contents:
  - constants: leaf version, key_version, codepoints, size limits, budget costs, context string.
  - sighash: BIP 342 signature messages for a 0xc4 leaf under key_version 0x00 and 0x02.
  - templates: T1 (ML-DSA-44 and -87), T2 2-of-3, T3 (primary + timelocked recovery) as depth-1 P2MR
    trees, with leaf hashes, Merkle root, scriptPubKey and regtest (bcrt1z...) address.
  - spends: valid spends and one invalid spend per failure class. Every case lists `checks`, each a
    (flags, expected script error) pair. Expected errors are written by hand here, never copied from
    the C++ interpreter. The C++ unit test script_hybrid_tests/hybrid_vectors replays every check.

Usage: contrib/hybrid-vectors/generate.py > src/test/data/hybrid_mldsa_vectors.json
"""

import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.realpath(__file__)), "..", "..", "test", "functional"))
from test_framework import mldsa  # noqa: E402
from test_framework.address import program_to_witness  # noqa: E402
from test_framework.hybrid import (  # noqa: E402
    KEY_VERSION_MLDSA,
    KEY_VERSION_SCHNORR,
    UNSPENDABLE_SIBLING_LEAF,
    sighash,
    t1_script,
    t1_tree,
    t2_tree,
    t3_tree,
)
from test_framework.hybrid_spend import (  # noqa: E402
    MLDSA_CONTEXT,
    HybridKey,
    Template,
    corrupt,
    make_spend,
    set_witness,
)
from test_framework.key import sign_schnorr  # noqa: E402
from test_framework.messages import COutPoint, CTxOut  # noqa: E402
from test_framework.script import (  # noqa: E402
    LEAF_VERSION_HYBRID,
    OP_0,
    OP_1,
    OP_2DROP,
    OP_CHECKSIG_MLDSA,
    OP_CHECKSIGADD_MLDSA,
    OP_CHECKSIGVERIFY,
    OP_DROP,
    OP_DUP,
    CScript,
    TaggedHash,
    p2mr_construct,
    p2mr_control_block,
)

SIGHASH_ALL = 0x01
SIGHASH_NONE = 0x02

CONSENSUS = "P2SH,DERSIG,CHECKLOCKTIMEVERIFY,CHECKSEQUENCEVERIFY,WITNESS,NULLDUMMY,TAPROOT,P2MR,MLDSA_HYBRID"
# Before MLDSA_HYBRID activates, leaf version 0xc4 is an unknown leaf version (anyone-can-spend).
PRE_ACTIVATION = "P2SH,DERSIG,CHECKLOCKTIMEVERIFY,CHECKSEQUENCEVERIFY,WITNESS,NULLDUMMY,TAPROOT,P2MR"
# Script-level policy flags relevant to hybrid leaves (subset of STANDARD_SCRIPT_VERIFY_FLAGS).
POLICY = CONSENSUS + (",DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM,DISCOURAGE_UPGRADABLE_TAPROOT_VERSION,"
                      "DISCOURAGE_OP_SUCCESS,DISCOURAGE_UPGRADABLE_PUBKEYTYPE,HYBRID_STANDARD_SIGHASH")

AMOUNT = 100_000
FEE = 1_000
OUT_SCRIPT = CScript([OP_0, hashlib.sha256(b"hybrid_vectors/out").digest()[:20]])
T3_DELAY = 144


def tag(s):
    return f"hybrid_vectors/{s}".encode()


def outpoint(name):
    return COutPoint(int.from_bytes(hashlib.sha256(tag("prevout/" + name)).digest(), "little"), 0)


def tapleaf_hash(version, script):
    """BIP 341 tapleaf hash: TaggedHash("TapLeaf", version || compact_size(len) || script)."""
    script = bytes(script)
    n = len(script)
    if n < 253:
        size = bytes([n])
    elif n <= 0xffff:
        size = bytes([253]) + n.to_bytes(2, "little")
    else:
        size = bytes([254]) + n.to_bytes(4, "little")
    return TaggedHash("TapLeaf", bytes([version]) + size + script)


def with_sibling(name, script):
    """Depth-1 tree: a 0xc4 leaf next to the unspendable OP_RETURN sibling (never a single leaf)."""
    return p2mr_construct([(name, script, LEAF_VERSION_HYBRID), UNSPENDABLE_SIBLING_LEAF])


class Builder:
    def __init__(self):
        self.k44 = [HybridKey(tag(f"key44/{i}"), "44") for i in range(3)]
        self.k87 = HybridKey(tag("key87/0"), "87")
        self.rec = HybridKey(tag("key44/recovery"), "44")
        ec = [k.ec_pub for k in self.k44]
        pq = [k.pq_pk for k in self.k44]
        self.t1_44 = Template(t1_tree(self.k44[0].ec_pub, self.k44[0].pq_pk), "t1", [self.k44[0]], [self.k44[0]])
        self.t1_87 = Template(t1_tree(self.k87.ec_pub, self.k87.pq_pk), "t1", [self.k87], [self.k87])
        self.t2 = Template(t2_tree(2, ec, pq), "t2", self.k44, self.k44)
        primary = t1_script(self.k44[0].ec_pub, self.k44[0].pq_pk)
        recovery = t1_script(self.rec.ec_pub, self.rec.pq_pk)
        t3 = t3_tree(primary, recovery, T3_DELAY)
        self.t3_primary = Template(t3, "primary", [self.k44[0]], [self.k44[0]])
        self.t3_recovery = Template(t3, "recovery", [self.rec], [self.rec])
        self.spends = []

    # --- templates ---------------------------------------------------------------------------

    def template_vectors(self):
        out = []
        for name, params, tmpl, keys in (
            ("T1_MLDSA44", "44", self.t1_44, {"ec": [self.k44[0].ec_pub], "pq": [self.k44[0].pq_pk]}),
            ("T1_MLDSA87", "87", self.t1_87, {"ec": [self.k87.ec_pub], "pq": [self.k87.pq_pk]}),
            ("T2_2OF3_MLDSA44", "44", self.t2, {"ec": [k.ec_pub for k in self.k44], "pq": [k.pq_pk for k in self.k44]}),
            ("T3_MLDSA44_RECOVERY144", "44", self.t3_primary,
             {"ec": [self.k44[0].ec_pub, self.rec.ec_pub], "pq": [self.k44[0].pq_pk, self.rec.pq_pk]}),
        ):
            info = tmpl.info
            leaves = []
            for leaf_name in sorted(info.leaves):
                leaf = info.leaves[leaf_name]
                h = tapleaf_hash(leaf.version, leaf.script)
                assert h == leaf.leaf_hash
                leaves.append({"name": leaf_name, "leaf_version": leaf.version, "script": bytes(leaf.script).hex(),
                               "leaf_hash": h.hex(), "control_block": p2mr_control_block(info, leaf_name).hex()})
            out.append({
                "name": name,
                "mldsa_params": params,
                "ec_xonly_pubkeys": [k.hex() for k in keys["ec"]],
                "mldsa_pubkeys": [k.hex() for k in keys["pq"]],
                "leaves": leaves,
                "merkle_root": info.merkle_root.hex(),
                "scriptPubKey": bytes(info.scriptPubKey).hex(),
                "address_regtest": program_to_witness(2, info.merkle_root),
            })
        return out

    # --- sighash -----------------------------------------------------------------------------

    def sighash_vectors(self):
        out = []
        for tmpl_name, tmpl in (("T1_MLDSA44", self.t1_44), ("T1_MLDSA87", self.t1_87)):
            utxo = CTxOut(AMOUNT, tmpl.spk)
            tx = make_spend(outpoint("sighash/" + tmpl_name), utxo, OUT_SCRIPT, FEE)
            set_witness(tx, tmpl.bare_stack())
            hash_types = (0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83) if tmpl is self.t1_44 else (0x00, 0x01)
            for hash_type in hash_types:
                for key_version in (KEY_VERSION_SCHNORR, KEY_VERSION_MLDSA):
                    out.append({
                        "template": tmpl_name,
                        "tx": tx.serialize().hex(),
                        "prevouts": [{"amount": AMOUNT, "scriptPubKey": bytes(tmpl.spk).hex()}],
                        "input_index": 0,
                        "leaf_version": tmpl.leaf.version,
                        "leaf_script": bytes(tmpl.leaf.script).hex(),
                        "codeseparator_pos": 0xffffffff,
                        "hash_type": hash_type,
                        "key_version": key_version,
                        "sighash": sighash(tx, 0, [utxo], tmpl.leaf, key_version, hash_type).hex(),
                    })
        return out

    # --- spends ------------------------------------------------------------------------------

    def add(self, case_id, cls, description, tx, utxo, checks):
        self.spends.append({
            "id": case_id,
            "class": cls,
            "description": description,
            "tx": tx.serialize().hex(),
            "prevouts": [{"amount": utxo.nValue, "scriptPubKey": bytes(utxo.scriptPubKey).hex()}],
            "input_index": 0,
            "checks": [{"flags": f, "expected": e} for f, e in checks],
        })

    def base(self, tmpl, name, sequence=0xffffffff):
        utxo = CTxOut(AMOUNT, tmpl.spk)
        tx = make_spend(outpoint(name), utxo, OUT_SCRIPT, FEE, sequence=sequence)
        set_witness(tx, tmpl.bare_stack())  # placeholder; signatures do not cover the witness
        return tx, utxo, [utxo]

    def template_spend(self, case_id, cls, description, tmpl, checks, *, ec=None, pq=None, sequence=0xffffffff, **kw):
        """Spend `tmpl`; ec/pq are callables (tx, spent) -> list of sigs in key order (default: all sign)."""
        tx, utxo, spent = self.base(tmpl, case_id, sequence)
        ec_sigs = ec(tx, spent) if ec else [tmpl.ec_sig(k, tx, spent, kw.get("ec_ht", 0)) for k in tmpl.ec_keys]
        pq_sigs = pq(tx, spent) if pq else [tmpl.pq_sig(k, tx, spent, kw.get("pq_ht", 0)) for k in tmpl.pq_keys]
        set_witness(tx, tmpl.stack(ec_sigs, pq_sigs))
        self.add(case_id, cls, description, tx, utxo, checks)

    def custom_spend(self, case_id, cls, description, script, items, checks, *, sign=None):
        """Spend a depth-1 tree {0xc4 leaf `script`, sibling}. items: list of witness items, or a callable
        (tx, spent, leaf) -> items that may sign."""
        info = with_sibling("leaf", script)
        utxo = CTxOut(AMOUNT, info.scriptPubKey)
        tx = make_spend(outpoint(case_id), utxo, OUT_SCRIPT, FEE)
        stack = items(tx, [utxo], info.leaves["leaf"]) if callable(items) else items
        set_witness(tx, stack + [bytes(script), p2mr_control_block(info, "leaf")])
        self.add(case_id, cls, description, tx, utxo, checks)

    def build_spends(self):
        k0 = self.k44[0]
        ok3 = [(CONSENSUS, "OK"), (PRE_ACTIVATION, "OK"), (POLICY, "OK")]

        def fail(err, policy_err=None):
            return [(CONSENSUS, err), (PRE_ACTIVATION, "OK"), (POLICY, policy_err or err)]

        # Valid spends.
        self.template_spend("t1_44_valid", "valid", "T1 ML-DSA-44, both signatures SIGHASH_DEFAULT", self.t1_44, ok3)
        self.template_spend("t1_87_valid", "valid", "T1 ML-DSA-87, both signatures SIGHASH_DEFAULT", self.t1_87, ok3)
        self.template_spend("t1_44_sighash_all", "valid", "T1 ML-DSA-44, both signatures with explicit SIGHASH_ALL byte (65 / 2421 bytes)",
                            self.t1_44, ok3, ec_ht=SIGHASH_ALL, pq_ht=SIGHASH_ALL)
        self.template_spend("t2_2of3_valid", "valid", "T2 2-of-3: Schnorr signers 0,2 and ML-DSA signers 0,2", self.t2, ok3,
                            ec=lambda tx, sp: self.t2.sigs(tx, sp, [0, 2], [])[0],
                            pq=lambda tx, sp: self.t2.sigs(tx, sp, [], [0, 2])[1])
        self.template_spend("t3_primary_valid", "valid", "T3 primary leaf (T1 ML-DSA-44), no timelock", self.t3_primary, ok3)
        self.template_spend("t3_recovery_valid", "valid", f"T3 recovery leaf: {T3_DELAY} OP_CHECKSEQUENCEVERIFY OP_DROP + T1 over recovery keys, nSequence = {T3_DELAY}",
                            self.t3_recovery, ok3, sequence=T3_DELAY)

        # Consensus-valid but non-standard.
        self.template_spend("t1_44_mldsa_sighash_none", "nonstandard",
                            "ML-DSA signature with SIGHASH_NONE (2421 bytes ending 0x02): valid by consensus, rejected by HYBRID_STANDARD_SIGHASH",
                            self.t1_44, fail("OK", "HYBRID_SIGHASH_TYPE"), pq_ht=SIGHASH_NONE)
        self.template_spend("t1_44_schnorr_sighash_none", "nonstandard",
                            "Schnorr signature with SIGHASH_NONE in a 0xc4 leaf: valid by consensus, rejected by HYBRID_STANDARD_SIGHASH",
                            self.t1_44, fail("OK", "HYBRID_SIGHASH_TYPE"), ec_ht=SIGHASH_NONE)
        unknown_pk = bytes([0x5a]) * 1952
        self.custom_spend("unknown_mldsa_pubkey_type", "nonstandard",
                          "1952-byte (unknown type) ML-DSA pubkey with a 1-byte signature: succeeds by consensus (upgrade hook, costs 50 budget), "
                          "DISCOURAGE_UPGRADABLE_PUBKEYTYPE under policy (also non-standard by size policy)",
                          CScript([unknown_pk, OP_CHECKSIG_MLDSA]), [b"\x01"],
                          fail("OK", "DISCOURAGE_UPGRADABLE_PUBKEYTYPE"))
        bare = p2mr_construct([("t1", t1_script(k0.ec_pub, k0.pq_pk), LEAF_VERSION_HYBRID)], allow_depth0=True)
        utxo = CTxOut(AMOUNT, bare.scriptPubKey)
        tx = make_spend(outpoint("depth0_bare_leaf"), utxo, OUT_SCRIPT, FEE)
        set_witness(tx, [bytes(bare.leaves["t1"].script), p2mr_control_block(bare, "t1")])
        self.add("depth0_bare_leaf", "valid_by_consensus_nonstandard",
                 "DANGER: single-leaf (depth-0) P2MR tree holding a T1 leaf, spent with NO signatures. BIP 360 makes depth-0 spends "
                 "succeed without executing the leaf, so anyone who knows the script can spend it. Non-standard "
                 "(DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM); wallets MUST NOT create single-leaf hybrid trees.",
                 tx, utxo, fail("OK", "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM"))

        # Invalid spends: one mutation of a valid T1 spend (or a minimal custom 0xc4 leaf) per failure class.
        self.template_spend("bad_mldsa_sig", "invalid", "T1 ML-DSA-44 with one bit flipped in the ML-DSA signature", self.t1_44,
                            fail("MLDSA_SIG"), pq=lambda tx, sp: [corrupt(self.t1_44.pq_sig(k0, tx, sp))])
        self.template_spend("bad_schnorr_sig", "invalid", "T1 ML-DSA-44 with one bit flipped in the Schnorr signature", self.t1_44,
                            fail("SCHNORR_SIG"), ec=lambda tx, sp: [corrupt(self.t1_44.ec_sig(k0, tx, sp))])
        self.template_spend("wrong_sig_size_truncated", "invalid", "T1 ML-DSA-44 with the ML-DSA signature truncated to 2419 bytes", self.t1_44,
                            fail("MLDSA_SIG_SIZE"), pq=lambda tx, sp: [self.t1_44.pq_sig(k0, tx, sp)[:-1]])
        self.template_spend("wrong_sig_size_87pk_44sig", "invalid", "T1 ML-DSA-87 key with a 2420-byte (ML-DSA-44 sized) signature", self.t1_87,
                            fail("MLDSA_SIG_SIZE"), pq=lambda tx, sp: [mldsa.sign(k0.pq_sk, b"\x00" * 32, MLDSA_CONTEXT)])
        self.template_spend("explicit_hashtype_0x00", "invalid", "T1 ML-DSA-44, ML-DSA signature followed by an explicit 0x00 hash type byte (2421 bytes)",
                            self.t1_44, fail("MLDSA_SIG_HASHTYPE", "HYBRID_SIGHASH_TYPE"),
                            pq=lambda tx, sp: [self.t1_44.pq_sig(k0, tx, sp) + b"\x00"])
        self.template_spend("undefined_hashtype_0x04", "invalid", "T1 ML-DSA-44, ML-DSA signature with undefined hash type 0x04",
                            self.t1_44, fail("MLDSA_SIG_HASHTYPE", "HYBRID_SIGHASH_TYPE"),
                            pq=lambda tx, sp: [self.t1_44.pq_sig(k0, tx, sp) + b"\x04"])
        self.template_spend("missing_mldsa_sig", "invalid", "T1 ML-DSA-44 with an empty ML-DSA signature (Schnorr only)", self.t1_44,
                            fail("EVAL_FALSE"), pq=lambda tx, sp: [b""])
        self.template_spend("missing_schnorr_sig", "invalid", "T1 ML-DSA-44 with an empty Schnorr signature (ML-DSA only)", self.t1_44,
                            fail("CHECKSIGVERIFY"), ec=lambda tx, sp: [b""])
        self.template_spend("t2_missing_one_mldsa", "invalid", "T2 2-of-3 with 2 Schnorr but only 1 ML-DSA signature", self.t2,
                            fail("EVAL_FALSE"), ec=lambda tx, sp: self.t2.sigs(tx, sp, [0, 1], [])[0],
                            pq=lambda tx, sp: self.t2.sigs(tx, sp, [], [1])[1])

        def wrong_kv_pq(tx, sp):
            return [self.t1_44.pq_sig(k0, tx, sp, key_version=KEY_VERSION_SCHNORR)]

        def wrong_kv_ec(tx, sp):
            return [sign_schnorr(k0.ec_priv, sighash(tx, 0, sp, self.t1_44.leaf, KEY_VERSION_MLDSA, 0))]
        self.template_spend("wrong_key_version_mldsa", "invalid", "T1 ML-DSA-44, ML-DSA signature over the key_version 0x00 sighash",
                            self.t1_44, fail("MLDSA_SIG"), pq=wrong_kv_pq)
        self.template_spend("wrong_key_version_schnorr", "invalid", "T1 ML-DSA-44, Schnorr signature over the key_version 0x02 sighash",
                            self.t1_44, fail("SCHNORR_SIG"), ec=wrong_kv_ec)
        self.template_spend("t3_recovery_too_early", "invalid", f"T3 recovery leaf with nSequence = {T3_DELAY - 1}", self.t3_recovery,
                            fail("UNSATISFIED_LOCKTIME"), sequence=T3_DELAY - 1)

        def empty_pk_items(tx, sp, leaf):
            ec_sig = sign_schnorr(k0.ec_priv, sighash(tx, 0, sp, leaf, KEY_VERSION_SCHNORR, 0))
            return [b"\x01", ec_sig]
        self.custom_spend("empty_mldsa_pubkey", "invalid", "<ec> OP_CHECKSIGVERIFY OP_0 OP_CHECKSIG_MLDSA with a valid Schnorr and non-empty ML-DSA signature",
                          CScript([k0.ec_pub, OP_CHECKSIGVERIFY, OP_0, OP_CHECKSIG_MLDSA]), empty_pk_items, fail("MLDSA_PUBKEY_EMPTY"))
        self.custom_spend("fence_dup_large", "invalid", "OP_DUP on a 2420-byte witness item (large-element fence)",
                          CScript([OP_DUP, OP_2DROP, OP_1]), [bytes([0x33]) * 2420], fail("HYBRID_LARGE_ELEMENT"))
        self.custom_spend("witness_item_4701", "invalid", "4701-byte initial witness item (> MAX_HYBRID_ELEMENT_SIZE)",
                          CScript([OP_DROP, OP_1]), [bytes([0x44]) * 4701], fail("HYBRID_ELEMENT_SIZE"))
        self.custom_spend("witness_item_4700", "valid", "4700-byte initial witness item dropped (at the limit; not a standard size)",
                          CScript([OP_DROP, OP_1]), [bytes([0x44]) * 4700], [(CONSENSUS, "OK"), (PRE_ACTIVATION, "OK")])
        self.custom_spend("script_push_4701", "invalid", "4701-byte push in the 0xc4 leaf script (> MAX_HYBRID_ELEMENT_SIZE)",
                          CScript([bytes([0x55]) * 4701, OP_DROP, OP_1]), [], fail("HYBRID_ELEMENT_SIZE"))
        budget_script = CScript([OP_1, OP_1, OP_CHECKSIG_MLDSA, OP_DROP] * 20 + [OP_1])
        self.custom_spend("budget_exhausted", "invalid",
                          "20 x (OP_1 OP_1 OP_CHECKSIG_MLDSA OP_DROP): 1-byte unknown-type pubkeys with non-empty sigs cost 50 each, "
                          "exceeding 50 + witness size (under policy the first unknown-type pubkey is already rejected)",
                          budget_script, [], fail("TAPSCRIPT_VALIDATION_WEIGHT", "DISCOURAGE_UPGRADABLE_PUBKEYTYPE"))


def main():
    b = Builder()
    b.build_spends()
    sib_name, sib_script, sib_version = UNSPENDABLE_SIBLING_LEAF
    out = {
        "_comment": "Generated by contrib/hybrid-vectors/generate.py; do not edit. Checked by script_hybrid_tests/hybrid_vectors.",
        "constants": {
            "leaf_version_hybrid": LEAF_VERSION_HYBRID,
            "mldsa_key_version": KEY_VERSION_MLDSA,
            "op_checksig_mldsa": OP_CHECKSIG_MLDSA,
            "op_checksigadd_mldsa": OP_CHECKSIGADD_MLDSA,
            "max_hybrid_element_size": 4700,
            "mldsa_context": MLDSA_CONTEXT.decode(),
            "mldsa44": {"pubkey_size": 1312, "sig_size": 2420, "validation_weight": 1000},
            "mldsa87": {"pubkey_size": 2592, "sig_size": 4627, "validation_weight": 2000},
            "unspendable_sibling": {"leaf_version": sib_version, "script": bytes(sib_script).hex(),
                                    "leaf_hash": tapleaf_hash(sib_version, sib_script).hex()},
        },
        "sighash": b.sighash_vectors(),
        "templates": b.template_vectors(),
        "spends": b.spends,
    }
    json.dump(out, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
