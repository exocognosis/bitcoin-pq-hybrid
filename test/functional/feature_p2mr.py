#!/usr/bin/env python3
# Copyright (c) 2026 The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test P2MR (BIP 360) as a buried deployment.

- A P2MR output with a 0xc0 Schnorr leaf can be created and spent after activation.
- Before activation, witness v2 outputs are anyone-can-spend (consensus).
- After activation, invalid P2MR spends are rejected from blocks.
- P2MR spends are standard (see policy_hybrid_tests for the detailed rules).
"""

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.key import compute_xonly_pubkey, generate_privkey, sign_schnorr
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import (
    CScript,
    OP_CHECKSIG,
    OP_RETURN,
    SIGHASH_DEFAULT,
    TaprootSignatureHash,
    p2mr_construct,
    p2mr_control_block,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet import MiniWallet

P2MR_HEIGHT = 150
AMOUNT = 100_000
FEE = 1_000


class P2MRTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[f"-testactivationheight=p2mr@{P2MR_HEIGHT}", f"-testactivationheight=mldsa_hybrid@{P2MR_HEIGHT}"]]

    def p2mr_active(self):
        return self.nodes[0].getdeploymentinfo()["deployments"]["p2mr"]["active"]

    def fund(self, spk):
        """Create and confirm an output to spk; return (outpoint, CTxOut)."""
        res = self.wallet.send_to(from_node=self.nodes[0], scriptPubKey=spk, amount=AMOUNT)
        self.generate(self.nodes[0], 1)
        return COutPoint(int(res["txid"], 16), res["sent_vout"]), CTxOut(AMOUNT, spk)

    def spend_tx(self, outpoint, witness_stack):
        tx = CTransaction()
        tx.vin = [CTxIn(outpoint)]
        tx.vout = [CTxOut(AMOUNT - FEE, self.wallet.get_output_script())]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = witness_stack
        return tx

    def mine(self, tx, *, error=None):
        node = self.nodes[0]
        if error is None:
            block = self.generateblock(node, output=self.wallet.get_address(), transactions=[tx.serialize().hex()])["hash"]
            assert tx.txid_hex in node.getblock(block)["tx"]
        else:
            assert_raises_rpc_error(-25, f"block-script-verify-flag-failed ({error})", self.generateblock,
                                    node, output=self.wallet.get_address(), transactions=[tx.serialize().hex()])

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(node)
        self.generate(self.wallet, COINBASE_MATURITY + 10)

        privkey = generate_privkey()
        pubkey, _ = compute_xonly_pubkey(privkey)
        schnorr_leaf = CScript([pubkey, OP_CHECKSIG])
        info = p2mr_construct([("schnorr", schnorr_leaf), ("burn", CScript([OP_RETURN]))])
        spk = info.scriptPubKey

        self.log.info("P2MR output script is a witness v2 program with a bech32m address")
        decoded = node.decodescript(bytes(spk).hex())
        assert_equal(decoded["type"], "witness_v2_p2mr")
        assert decoded["address"].startswith("bcrt1z")
        assert_equal(node.validateaddress(decoded["address"])["witness_version"], 2)

        def signed_spend(outpoint, utxo):
            tx = self.spend_tx(outpoint, [])
            sighash = TaprootSignatureHash(tx, [utxo], SIGHASH_DEFAULT, 0, scriptpath=True, leaf_script=schnorr_leaf, codeseparator_pos=0xffffffff)
            sig = sign_schnorr(privkey, sighash)
            tx.wit.vtxinwit[0].scriptWitness.stack = [sig, bytes(schnorr_leaf), p2mr_control_block(info, "schnorr")]
            return tx

        self.log.info("Pre-activation: P2MR outputs are anyone-can-spend")
        assert not self.p2mr_active()
        outpoint, utxo = self.fund(spk)
        bad = self.spend_tx(outpoint, [b"\x00"])
        self.mine(bad)

        self.log.info("Pre-activation: P2MR spends are non-standard upgradable witness programs and are not relayed")
        outpoint, utxo = self.fund(spk)
        tx = signed_spend(outpoint, utxo)
        res = node.testmempoolaccept([tx.serialize().hex()])[0]
        assert not res["allowed"]
        assert "Witness version reserved for soft-fork upgrades" in res["reject-reason"], res

        # Fund the post-activation outputs now, then activate.
        late_outputs = [self.fund(spk) for _ in range(2)]
        self.generate(node, P2MR_HEIGHT - 1 - node.getblockcount())
        assert_equal(node.getblockcount(), P2MR_HEIGHT - 1)
        assert self.p2mr_active()  # active for the next block

        self.log.info("Post-activation: invalid P2MR spends are rejected from blocks")
        (op1, u1), (op2, u2) = late_outputs
        self.mine(self.spend_tx(op1, [b"\x00"]), error="P2MR witness needs a script and a control block after removing any annex")
        bad_sig = signed_spend(op1, u1)
        bad_sig.wit.vtxinwit[0].scriptWitness.stack[0] = bytes([bad_sig.wit.vtxinwit[0].scriptWitness.stack[0][0] ^ 1]) + bad_sig.wit.vtxinwit[0].scriptWitness.stack[0][1:]
        self.mine(bad_sig, error="Invalid Schnorr signature")
        bad_parity = signed_spend(op1, u1)
        control = bad_parity.wit.vtxinwit[0].scriptWitness.stack[2]
        bad_parity.wit.vtxinwit[0].scriptWitness.stack[2] = bytes([control[0] & 0xfe]) + control[1:]
        self.mine(bad_parity, error="P2MR control byte must have its low bit set")
        assert_equal(node.getblockcount(), P2MR_HEIGHT - 1)

        self.log.info("Post-activation: spend P2MR output through its 0xc0 Schnorr leaf")
        self.mine(signed_spend(op1, u1))
        assert_equal(node.getblockcount(), P2MR_HEIGHT)

        self.log.info("Post-activation: P2MR spends are relayed")
        tx = signed_spend(op2, u2)
        assert node.testmempoolaccept([tx.serialize().hex()])[0]["allowed"]
        self.mine(tx)

        self.log.info("Post-activation: depth-zero trees are anyone-can-spend (BIP 360)")
        leaf_only = p2mr_construct([("only", CScript([OP_RETURN]))], allow_depth0=True)
        outpoint, _ = self.fund(leaf_only.scriptPubKey)
        depth0 = self.spend_tx(outpoint, [bytes(CScript([OP_RETURN])), p2mr_control_block(leaf_only, "only")])
        self.log.info("Post-activation: depth-zero spends are valid by consensus but non-standard")
        res = node.testmempoolaccept([depth0.serialize().hex()])[0]
        assert not res["allowed"]
        assert "Witness version reserved for soft-fork upgrades" in res["reject-reason"], res
        self.mine(depth0)


if __name__ == '__main__':
    P2MRTest(__file__).main()
