#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test hybrid Schnorr + ML-DSA P2MR spends (leaf version 0xc4) at the consensus level.

- T1 (ML-DSA-44 and -87), T2 (2-of-3) and T3 (primary leaf and CSV-delayed recovery leaf) are funded and spent
  with signatures from the Python signer, proving its sighash and ML-DSA signatures match the C++ verifier.
- Spends missing either kind of signature, or with a bad signature, are rejected from blocks.
- A depth-0 hybrid leaf is anyone-can-spend by consensus (BIP 360) but non-standard.
- Activation boundary: with -testactivationheight=p2mr@100,mldsa_hybrid@200 an invalid-ML-DSA 0xc4 spend is
  valid in block 199 (unknown leaf version) and invalid in block 200.
"""

from test_framework.blocktools import COINBASE_MATURITY, add_witness_commitment, create_block
from test_framework.hybrid import t1_script, t1_tree, t2_script, t2_tree, t3_tree
from test_framework.hybrid_spend import HybridKey, Template, corrupt, make_spend, set_witness
from test_framework.hybrid import KEY_VERSION_SCHNORR
from test_framework.messages import COutPoint, CTxOut
from test_framework.script import LEAF_VERSION_HYBRID, SEQUENCE_LOCKTIME_DISABLE_FLAG, p2mr_construct, p2mr_control_block
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet

AMOUNT = 100_000
FEE = 20_000
DELAY = 10

SCRIPT_FAIL = "block-script-verify-flag-failed ({})"
STACK = "Operation not valid with the current stack size"
CHECKSIGVERIFY = "Script failed an OP_CHECKSIGVERIFY operation"
NUMEQUALVERIFY = "Script failed an OP_NUMEQUALVERIFY operation"
EVAL_FALSE = "Script evaluated without error but finished with a false/empty top stack element"
BAD_MLDSA = "Invalid ML-DSA signature"
BAD_SCHNORR = "Invalid Schnorr signature"


class P2MRHybridTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            [],  # p2mr and mldsa_hybrid active from height 1
            ["-testactivationheight=p2mr@100", "-testactivationheight=mldsa_hybrid@200"],
        ]

    def setup_network(self):
        self.setup_nodes()  # the nodes follow independent chains: do not connect them

    def gen(self, node, n):
        return self.generate(node, n, sync_fun=self.no_op)

    def fund(self, node, wallet, templates):
        """Fund one output per template (or script pubkey) in one block; return [(outpoint, CTxOut)]."""
        outs = []
        for t in templates:
            spk = t.spk if isinstance(t, Template) else t
            res = wallet.send_to(from_node=node, scriptPubKey=spk, amount=AMOUNT)
            outs.append((COutPoint(int(res["txid"], 16), res["sent_vout"]), CTxOut(AMOUNT, spk)))
        self.gen(node, 1)
        return outs

    def block_fail(self, node, tx, reason):
        assert_raises_rpc_error(-25, SCRIPT_FAIL.format(reason), self.generateblock, node,
                                output=self.wallet0.get_address(), transactions=[tx.serialize().hex()], sync_fun=self.no_op)

    def block_ok(self, node, tx):
        block = self.generateblock(node, output=self.wallet0.get_address(), transactions=[tx.serialize().hex()], sync_fun=self.no_op)["hash"]
        assert tx.txid_hex in node.getblock(block)["tx"]

    def submit(self, node, tx):
        tmpl = node.getblocktemplate({"rules": ["segwit"]})
        block = create_block(tmpl=tmpl, txlist=[tx])
        add_witness_commitment(block)
        block.solve()
        return node.submitblock(block.serialize().hex())

    def run_adversarial(self, node, t, outpoint, utxo, ec_all, pq_all, quorum_reasons, sequence=0xffffffff, label=""):
        """Every case here must be rejected from a block; the output is untouched so it is reused. Then spend validly.

        ec_all/pq_all: signer indices of a valid spend. quorum_reasons: expected reasons for (no sigs, schnorr only,
        pq only, bare script) and, for k-of-n, one fewer signature of each kind."""
        no_sigs, ec_only, pq_only, bare = quorum_reasons[:4]
        spk = self.wallet0.get_output_script()

        def tx_with(stack_fn):
            tx = make_spend(outpoint, utxo, spk, FEE, sequence=sequence)
            ec, pq = t.sigs(tx, [utxo], ec_all, pq_all)
            set_witness(tx, stack_fn(tx, ec, pq))
            return tx

        n = len(t.ec_keys)
        cases = [
            ("no signatures", lambda tx, ec, pq: t.stack([b""] * n, [b""] * n), no_sigs),
            ("Schnorr only", lambda tx, ec, pq: t.stack(ec, [b""] * n), ec_only),
            ("ML-DSA only", lambda tx, ec, pq: t.stack([b""] * n, pq), pq_only),
            ("bare script, empty witness items", lambda tx, ec, pq: t.bare_stack(), bare),
            ("bad ML-DSA signature", lambda tx, ec, pq: t.stack(ec, [corrupt(pq[i]) if pq[i] else b"" for i in range(n)]), BAD_MLDSA),
            ("bad Schnorr signature", lambda tx, ec, pq: t.stack([corrupt(ec[i]) if ec[i] else b"" for i in range(n)], pq), BAD_SCHNORR),
            ("ML-DSA signature over the Schnorr key version sighash", lambda tx, ec, pq: t.stack(
                ec, [t.pq_sig(t.pq_keys[i], tx, [utxo], key_version=KEY_VERSION_SCHNORR) if pq[i] else b"" for i in range(n)]), BAD_MLDSA),
        ]
        if n > 1:  # k-of-n: one signature short in each quorum
            cases += [
                ("one Schnorr signature short", lambda tx, ec, pq: t.stack([b"" if i == ec_all[0] else ec[i] for i in range(n)], pq), NUMEQUALVERIFY),
                ("one ML-DSA signature short", lambda tx, ec, pq: t.stack(ec, [b"" if i == pq_all[0] else pq[i] for i in range(n)]), EVAL_FALSE),
            ]
        for name, fn, reason in cases:
            self.log.info(f"  {label}: {name}")
            self.block_fail(node, tx_with(fn), reason)
        self.log.info(f"  {label}: valid spend")
        self.block_ok(node, tx_with(lambda tx, ec, pq: t.stack(ec, pq)))

    def run_test(self):
        node = self.nodes[0]
        self.wallet0 = MiniWallet(node)
        self.generate(self.wallet0, COINBASE_MATURITY + 10, sync_fun=self.no_op)
        assert node.getdeploymentinfo()["deployments"]["mldsa_hybrid"]["active"]

        self.test_templates(node)
        self.test_depth0(node)
        self.test_boundary()

    def test_templates(self, node):
        # T1: one Schnorr key and one ML-DSA key (44 / 87). Always depth 1 next to the OP_RETURN sibling.
        k44, k87 = HybridKey(b"t1-44", "44"), HybridKey(b"t1-87", "87")
        t1_44 = Template(t1_tree(k44.ec_pub, k44.pq_pk), "t1", [k44], [k44])
        t1_87 = Template(t1_tree(k87.ec_pub, k87.pq_pk), "t1", [k87], [k87])
        # T2: 2-of-3 with mixed ML-DSA parameter sets
        keys = [HybridKey(b"t2-%d" % i, p) for i, p in enumerate(["44", "87", "44"])]
        t2 = Template(t2_tree(2, [k.ec_pub for k in keys], [k.pq_pk for k in keys]), "t2", keys, keys)
        # T3: primary = T1 (44), recovery = 2-of-2 T2 after a CSV delay
        pk, rk = HybridKey(b"t3-primary", "44"), [HybridKey(b"t3-rec-0", "87"), HybridKey(b"t3-rec-1", "44")]
        primary = t1_script(pk.ec_pub, pk.pq_pk)
        recovery = t2_script(2, [k.ec_pub for k in rk], [k.pq_pk for k in rk])
        t3_info = t3_tree(primary, recovery, DELAY)
        t3_primary = Template(t3_info, "primary", [pk], [pk])
        t3_recovery = Template(t3_info, "recovery", rk, rk)

        for t in (t1_44, t1_87, t2, t3_primary):
            assert_equal(len(p2mr_control_block(t.info, t.leaf_name)), 33)  # depth 1
            assert_equal(p2mr_control_block(t.info, t.leaf_name)[0], LEAF_VERSION_HYBRID | 1)

        # Two outputs for each tree: one for the adversarial run + valid spend, T3 also one per leaf.
        (o1, o2, o3, o4, o5, o_early) = self.fund(node, self.wallet0, [t1_44, t1_87, t2, t3_primary, t3_recovery, t3_recovery])

        self.log.info("T3 recovery leaf before the CSV delay is not spendable")
        spk = self.wallet0.get_output_script()
        # Enough sequence for the script, but the output does not have enough confirmations (BIP 68)
        tx = make_spend(*o_early, spk, FEE, sequence=DELAY)
        ec, pq = t3_recovery.sigs(tx, [o_early[1]], [0, 1], [0, 1])
        set_witness(tx, t3_recovery.stack(ec, pq))
        assert_raises_rpc_error(-25, "bad-txns-nonfinal", self.generateblock, node, output=self.wallet0.get_address(),
                                transactions=[tx.serialize().hex()], sync_fun=self.no_op)
        self.gen(node, DELAY)  # now plenty of confirmations
        # Confirmed long enough, but the input's sequence is below the script's CSV delay / has the disable flag
        for seq in (DELAY - 1, SEQUENCE_LOCKTIME_DISABLE_FLAG | DELAY):
            tx = make_spend(*o_early, spk, FEE, sequence=seq)
            ec, pq = t3_recovery.sigs(tx, [o_early[1]], [0, 1], [0, 1])
            set_witness(tx, t3_recovery.stack(ec, pq))
            self.block_fail(node, tx, "Locktime requirement not satisfied")
        self.log.info("T3 recovery leaf after the CSV delay is spendable")
        tx = make_spend(*o_early, spk, FEE, sequence=DELAY)
        ec, pq = t3_recovery.sigs(tx, [o_early[1]], [0, 1], [0, 1])
        set_witness(tx, t3_recovery.stack(ec, pq))
        self.block_ok(node, tx)

        t1_reasons = (CHECKSIGVERIFY, EVAL_FALSE, CHECKSIGVERIFY, STACK)
        t2_reasons = (NUMEQUALVERIFY, EVAL_FALSE, NUMEQUALVERIFY, STACK)
        self.log.info("T1 (ML-DSA-44 and ML-DSA-87): adversarial cases and valid spends")
        self.run_adversarial(node, t1_44, *o1, [0], [0], t1_reasons, label="T1-44")
        self.run_adversarial(node, t1_87, *o2, [0], [0], t1_reasons, label="T1-87")
        self.log.info("T2 (2-of-3, mixed 44/87): adversarial cases and valid spend")
        self.run_adversarial(node, t2, *o3, [1, 2], [1, 2], t2_reasons, label="T2")
        self.log.info("T3 primary leaf: adversarial cases and valid spend")
        self.run_adversarial(node, t3_primary, *o4, [0], [0], t1_reasons, label="T3-primary")
        self.log.info("T3 recovery leaf (2-of-2 after the delay): adversarial cases and valid spend")
        self.run_adversarial(node, t3_recovery, *o5, [0, 1], [0, 1], t2_reasons, sequence=DELAY, label="T3-recovery")

    def test_depth0(self, node):
        self.log.info("Depth-0 danger: a bare single-leaf hybrid tree is anyone-can-spend by consensus but non-standard")
        key = HybridKey(b"depth0", "44")
        leaf = t1_script(key.ec_pub, key.pq_pk)
        info = p2mr_construct([("only", leaf, LEAF_VERSION_HYBRID)], allow_depth0=True)
        (outpoint, utxo), = self.fund(node, self.wallet0, [info.scriptPubKey])
        tx = make_spend(outpoint, utxo, self.wallet0.get_output_script(), FEE)
        set_witness(tx, [bytes(leaf), p2mr_control_block(info, "only")])  # no signatures at all
        assert_equal(len(tx.wit.vtxinwit[0].scriptWitness.stack[-1]), 1)  # control byte only: depth 0
        res = node.testmempoolaccept([tx.serialize().hex()])[0]
        assert not res["allowed"]
        assert "Witness version reserved for soft-fork upgrades" in res["reject-reason"], res
        self.block_ok(node, tx)

    def test_boundary(self):
        self.log.info("Activation boundary: p2mr@100, mldsa_hybrid@200")
        node = self.nodes[1]
        wallet = MiniWallet(node)
        self.generate(wallet, COINBASE_MATURITY + 10, sync_fun=self.no_op)
        key = HybridKey(b"boundary", "44")
        t = Template(t1_tree(key.ec_pub, key.pq_pk), "t1", [key], [key])
        assert node.getdeploymentinfo()["deployments"]["p2mr"]["active"]
        outs = self.fund(node, wallet, [t, t, t])
        self.gen(node, 198 - node.getblockcount())
        assert_equal(node.getblockcount(), 198)
        assert not node.getdeploymentinfo()["deployments"]["mldsa_hybrid"]["active"]

        def spend(out, *, bad_pq):
            tx = make_spend(*out, wallet.get_output_script(), FEE)
            ec, pq = t.sigs(tx, [out[1]], [0], [0])
            if bad_pq:
                pq = [corrupt(pq[0])]
            set_witness(tx, t.stack(ec, pq))
            return tx

        self.log.info("  height 199 (hybrid not active): invalid ML-DSA 0xc4 spend is valid (unknown leaf version)")
        assert_equal(self.submit(node, spend(outs[0], bad_pq=True)), None)
        assert_equal(node.getblockcount(), 199)
        assert node.getdeploymentinfo()["deployments"]["mldsa_hybrid"]["active"]
        self.log.info("  height 200 (hybrid active): the same spend is rejected, a valid one accepted")
        res = self.submit(node, spend(outs[1], bad_pq=True))
        assert_equal(res, SCRIPT_FAIL.format(BAD_MLDSA))
        assert_equal(node.getblockcount(), 199)
        assert_equal(self.submit(node, spend(outs[1], bad_pq=False)), None)
        assert_equal(node.getblockcount(), 200)
        self.log.info("  height 201: still enforced")
        res = self.submit(node, spend(outs[2], bad_pq=True))
        assert_equal(res, SCRIPT_FAIL.format(BAD_MLDSA))


if __name__ == '__main__':
    P2MRHybridTest(__file__).main()
