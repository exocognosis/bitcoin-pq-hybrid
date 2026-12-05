#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test relay policy for hybrid Schnorr + ML-DSA P2MR spends (leaf version 0xc4).

- Standard T1, T2 and T3 spends are accepted by testmempoolaccept once mldsa_hybrid is active, and rejected before.
- Each policy rule is rejected with its reason: depth-0 spends, annex, oversized witness items and script pushes,
  non-ML-DSA OP_SUCCESSx, unparseable scripts, hash types other than DEFAULT/ALL, unknown ML-DSA key types.
"""

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.hybrid import UNSPENDABLE_SIBLING_LEAF, t1_script, t1_tree, t2_script, t2_tree, t3_tree
from test_framework.hybrid_spend import HybridKey, Template, make_spend, set_witness
from test_framework.messages import COutPoint, CTxOut
from test_framework.script import (
    CScript,
    LEAF_VERSION_HYBRID,
    OP_CHECKSIGVERIFY,
    OP_CHECKSIG_MLDSA,
    OP_DROP,
    SIGHASH_ALL,
    SIGHASH_NONE,
    SIGHASH_SINGLE,
    p2mr_construct,
    p2mr_control_block,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal
from test_framework.wallet import MiniWallet

AMOUNT = 100_000
FEE = 20_000
DELAY = 10
P2MR_HEIGHT = 102
HYBRID_HEIGHT = 110

NONSTANDARD = "bad-witness-nonstandard"
RESERVED = "Witness version reserved for soft-fork upgrades"


class P2MRHybridMempoolTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[f"-testactivationheight=p2mr@{P2MR_HEIGHT}", f"-testactivationheight=mldsa_hybrid@{HYBRID_HEIGHT}"]]

    def accept(self, tx):
        res = self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]
        assert res["allowed"], res
        return res

    def reject(self, tx, reason):
        res = self.nodes[0].testmempoolaccept([tx.serialize().hex()])[0]
        assert not res["allowed"], res
        assert reason in res["reject-reason"], res

    def run_test(self):
        node = self.nodes[0]
        wallet = MiniWallet(node)
        out_script = wallet.get_output_script()
        self.generate(wallet, COINBASE_MATURITY + 4)
        assert_equal(node.getblockcount(), 104)

        def custom_tree(script):
            """Depth-1 hybrid tree around a hand-made leaf, funded and returned as a Template."""
            return Template(p2mr_construct([("leaf", script, LEAF_VERSION_HYBRID), UNSPENDABLE_SIBLING_LEAF]), "leaf", [key], [key])

        key = HybridKey(b"mempool", "44")
        k87 = HybridKey(b"mempool-87", "87")
        ec, pq = key.ec_pub, key.pq_pk
        t1_44 = Template(t1_tree(ec, pq), "t1", [key], [key])
        t1_87 = Template(t1_tree(k87.ec_pub, k87.pq_pk), "t1", [k87], [k87])
        keys = [HybridKey(b"mp-t2-%d" % i, p) for i, p in enumerate(["44", "87", "44"])]
        t2 = Template(t2_tree(2, [k.ec_pub for k in keys], [k.pq_pk for k in keys]), "t2", keys, keys)
        rk = [HybridKey(b"mp-rec-0", "87"), HybridKey(b"mp-rec-1", "44")]
        t3_info = t3_tree(t1_script(ec, pq), t2_script(2, [k.ec_pub for k in rk], [k.pq_pk for k in rk]), DELAY)
        t3_primary = Template(t3_info, "primary", [key], [key])
        t3_recovery = Template(t3_info, "recovery", rk, rk)
        fat_push = custom_tree(CScript([b"\x01" * 100, OP_DROP, ec, OP_CHECKSIGVERIFY, pq, OP_CHECKSIG_MLDSA]))
        op_success = custom_tree(CScript(bytes([0xbb]) + bytes(t1_script(ec, pq))))
        unparseable = custom_tree(CScript(bytes([0x4c])))  # OP_PUSHDATA1 with no length
        upgradable_pk = custom_tree(CScript([ec, OP_CHECKSIGVERIFY, b"\x05" * 40, OP_CHECKSIG_MLDSA]))
        depth0_script = t1_script(ec, pq)
        depth0 = p2mr_construct([("only", depth0_script, LEAF_VERSION_HYBRID)], allow_depth0=True)

        templates = [t1_44, t1_87, t2, t3_primary, t3_recovery, fat_push, op_success, unparseable, upgradable_pk]
        outs = {}
        for name, t in zip(["t1_44", "t1_87", "t2", "t3_primary", "t3_recovery", "fat_push", "op_success", "unparseable", "upgradable_pk"], templates):
            res = wallet.send_to(from_node=node, scriptPubKey=t.spk, amount=AMOUNT)
            outs[name] = (COutPoint(int(res["txid"], 16), res["sent_vout"]), CTxOut(AMOUNT, t.spk))
        res = wallet.send_to(from_node=node, scriptPubKey=depth0.scriptPubKey, amount=AMOUNT)
        outs["depth0"] = (COutPoint(int(res["txid"], 16), res["sent_vout"]), CTxOut(AMOUNT, depth0.scriptPubKey))
        self.generate(node, 1)
        assert_equal(node.getblockcount(), 105)

        def spend(name, t, ec_signers=(0,), pq_signers=(0,), *, sequence=0xffffffff, mutate=None, **kw):
            """Signed spend of outs[name] through t's leaf; `mutate(stack)` may edit the witness stack."""
            outpoint, utxo = outs[name]
            tx = make_spend(outpoint, utxo, out_script, FEE, sequence=sequence)
            ec_sigs, pq_sigs = t.sigs(tx, [utxo], list(ec_signers), list(pq_signers), **kw)
            stack = t.stack(ec_sigs, pq_sigs)
            if mutate:
                stack = mutate(stack)
            set_witness(tx, stack)
            return tx

        self.log.info("mldsa_hybrid not yet active: 0xc4 spends are not relayed (unknown leaf version)")
        assert not node.getdeploymentinfo()["deployments"]["mldsa_hybrid"]["active"]
        assert node.getdeploymentinfo()["deployments"]["p2mr"]["active"]
        self.reject(spend("t1_44", t1_44), "Taproot version reserved for soft-fork upgrades")

        self.generate(node, HYBRID_HEIGHT - 1 - node.getblockcount())
        assert node.getdeploymentinfo()["deployments"]["mldsa_hybrid"]["active"]

        self.log.info("T3 recovery leaf is rejected as non-BIP68-final before the delay")
        self.reject(spend("t3_recovery", t3_recovery, [0, 1], [0, 1], sequence=DELAY), "non-BIP68-final")
        self.generate(node, 11)

        self.log.info("Standard T1 (ML-DSA-44 and -87), T2 2-of-3, T3 primary and T3 recovery are accepted")
        self.accept(spend("t1_44", t1_44))
        self.accept(spend("t1_87", t1_87))
        self.accept(spend("t2", t2, [1, 2], [1, 2]))
        self.accept(spend("t3_primary", t3_primary))
        self.accept(spend("t3_recovery", t3_recovery, [0, 1], [0, 1], sequence=DELAY))
        self.log.info("Explicit SIGHASH_ALL on both signatures is standard")
        self.accept(spend("t1_44", t1_44, ec_hash_type=SIGHASH_ALL, pq_hash_type=SIGHASH_ALL))

        self.log.info("Rejected by policy: hash types other than DEFAULT/ALL")
        hashtype_err = "Signature hash type is not SIGHASH_DEFAULT or SIGHASH_ALL in hybrid tapscript"
        self.reject(spend("t1_44", t1_44, pq_hash_type=SIGHASH_SINGLE), hashtype_err)
        self.reject(spend("t1_44", t1_44, ec_hash_type=SIGHASH_NONE), hashtype_err)

        self.log.info("Rejected by policy: annex")
        self.reject(spend("t1_44", t1_44, mutate=lambda s: s + [b"\x50annex"]), NONSTANDARD)

        self.log.info("Rejected by policy: witness item over 80 bytes that is not an ML-DSA signature size")
        self.reject(spend("t1_44", t1_44, mutate=lambda s: [b"\x01" * 100] + s), NONSTANDARD)
        self.reject(spend("t1_44", t1_44, mutate=lambda s: [s[0] + b"\x00\x00"] + s[1:]), NONSTANDARD)

        self.log.info("Rejected by policy: script push over 80 bytes that is not an ML-DSA public key size")
        self.reject(spend("fat_push", fat_push), NONSTANDARD)

        self.log.info("Rejected by policy: OP_SUCCESSx other than the ML-DSA opcodes")
        self.reject(spend("op_success", op_success, mutate=lambda s: s[-2:]), NONSTANDARD)

        self.log.info("Rejected by policy: script that does not parse")
        self.reject(spend("unparseable", unparseable, mutate=lambda s: s[-2:]), NONSTANDARD)

        self.log.info("Rejected by policy: unknown ML-DSA public key type (consensus-valid)")
        self.reject(spend("upgradable_pk", upgradable_pk, mutate=lambda s: [b"\x01"] + s[1:]), "Public key version reserved for soft-fork upgrades")

        self.log.info("Rejected by policy: depth-0 spend (anyone-can-spend by consensus)")
        outpoint, utxo = outs["depth0"]
        tx = make_spend(outpoint, utxo, out_script, FEE)
        set_witness(tx, [bytes(depth0_script), p2mr_control_block(depth0, "only")])
        self.reject(tx, RESERVED)

        self.log.info("An accepted T2 spend enters the mempool and is mined")
        tx = spend("t2", t2, [0, 2], [0, 2])
        node.sendrawtransaction(tx.serialize().hex())
        assert tx.txid_hex in node.getrawmempool()
        block = self.generate(node, 1)[0]
        assert tx.txid_hex not in node.getrawmempool()
        assert tx.txid_hex in node.getblock(block)["tx"]


if __name__ == '__main__':
    P2MRHybridMempoolTest(__file__).main()
