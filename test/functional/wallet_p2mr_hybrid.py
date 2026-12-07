#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test receiving and spending hybrid Schnorr + ML-DSA P2MR outputs with the descriptor wallet.

- Seed mode (T1 ML-DSA-44 and -87): private mr() import, receive, send; the public descriptor shows the ML-DSA key
  as [origin]hex; listdescriptors private shows the xprv form until the wallet is reloaded.
- Deposit scheme: ranged EC key + fixed ML-DSA key gives distinct, spendable addresses.
- T2 2-of-3 across three wallets via PSBT (sequential and combinepsbt); T3 primary and CSV-delayed recovery.
- HSM-native mode: watch-only wallet with the public descriptor; Python signs ML-DSA into the PSBT.
- Fee rate >= requested for every template; bumpfee on a hybrid spend.
- Persistence: the ML-DSA seed survives unloadwallet/loadwallet; it is encrypted (no plaintext record on disk) in
  encrypted wallets, and a locked wallet cannot sign.
- Activation gate (R12): before MLDSA_HYBRID is active mr() imports are refused and P2MR inputs are not signed.
- Every spend uses a depth-1 control block (33 bytes).
"""

import hashlib
import os
import re
import subprocess
from decimal import Decimal

from test_framework import mldsa
from test_framework.descriptors import descsum_create
from test_framework.extendedkey import ExtendedPrivateKey
from test_framework.hybrid import (
    KEY_VERSION_MLDSA,
    derive_mldsa_seed,
    sighash,
    t1_script,
    t1_tree,
    t2_tree,
    t3_tree,
)
from test_framework.hybrid_spend import MLDSA_CONTEXT
from test_framework.messages import COIN, CTransaction, CTxOut, from_binary, ser_string
from test_framework.psbt import PSBT, PSBT_GLOBAL_UNSIGNED_TX, PSBT_IN_PROPRIETARY, PSBT_IN_WITNESS_UTXO
from test_framework.test_framework import BitcoinTestFramework
from test_framework.address import key_to_p2wpkh
from test_framework.util import assert_equal, assert_greater_than_or_equal, assert_raises_rpc_error
from test_framework.wallet_util import bytes_to_wif, generate_keypair

FEE_RATE = 7  # sat/vB
DELAY = 10
R12_ERROR = "P2MR hybrid descriptors require the MLDSA_HYBRID deployment to be active"
NODE_R12_ERROR = "P2MR inputs cannot be signed before the MLDSA_HYBRID deployment is active"
SEED_RECORD = "walletdescriptormldsaseed"
CSEED_RECORD = "walletdescriptorcmldsaseed"
ACCOUNT = "86h/1h/0h"
EC_PATH = f"{ACCOUNT}/0"
ROOT_A_ERROR = "ec keys must not use the mldsa root key; use an account-level key"
ROOT_B_ERROR = "this wallet exposes the ML-DSA root key; use a blank wallet"
BRANCH_ERROR = "descriptor uses the reserved 9360' ML-DSA branch"
NO_ROOT_ERROR = "ML-DSA private keys cannot be exported in descriptor form; use backupwallet"
PQ_PATH = {"44": "9360h/0h/0h", "87": "9360h/1h/0h"}


def xprv(tag):
    return ExtendedPrivateKey.from_seed(hashlib.sha256(tag.encode()).digest())


def ec_xonly(root, index):
    return root.derive_path(f"{EC_PATH}/{index}").key.get_pubkey().get_bytes()[1:]


def ec_key(root, index="0", private=True):
    """Account-level EC key [fp/86h/1h/0h]xprv/0/index: never the master the ML-DSA keys derive from (R13)."""
    acct = root.derive_path(ACCOUNT)
    key = acct.to_string() if private else acct.pubkey().to_string()
    return f"[{root._fingerprint().hex()}/{ACCOUNT}]{key}/0/{index}"


def dump_checksum(lines):
    return hashlib.sha256(hashlib.sha256("".join(lines).encode()).digest()).hexdigest()


def pq_keys(desc):
    """ML-DSA public keys, in descriptor order, from a public descriptor string."""
    return [bytes.fromhex(h) for h in re.findall(r"mldsa(?:44|87)\(\[[0-9a-f]{8}(?:/[0-9]+h)*\]([0-9a-f]+)\)", desc)]


class WalletP2MRHybridTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.extra_args = [
            ["-txindex"],  # p2mr and mldsa_hybrid active from height 1
            ["-testactivationheight=p2mr@500", "-testactivationheight=mldsa_hybrid@500"],
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.setup_nodes()  # independent chains: never connect the late-activation node

    def gen(self, n, node=None):
        return self.generate(node or self.nodes[0], n, sync_fun=self.no_op)

    # ---- descriptor helpers ----

    def pair(self, root, pq, index="0", private=True):
        """'EC,mldsaNN(PQ)' for one key pair (account-level EC key, ML-DSA key from the master); the public ML-DSA
        key comes from getdescriptorinfo."""
        pq_s = f"mldsa{pq}({root.to_string()}/{PQ_PATH[pq]})"
        if not private:
            pub = self.nodes[0].getdescriptorinfo(f"mr(hybrid({ec_key(root, index)},{pq_s}))")["descriptor"]
            pq_s = re.search(r"mldsa(?:44|87)\([^)]*\)", pub).group(0)
        return f"{ec_key(root, index, private)},{pq_s}"

    def import_mr(self, wallet, desc, **kwargs):
        req = {"desc": descsum_create(desc), "timestamp": "now"}
        req.update(kwargs)
        res = wallet.importdescriptors([req])[0]
        assert res["success"], res
        return self.mr_desc(wallet)

    def mr_desc(self, wallet, private=False):
        descs = [d["desc"] for d in wallet.listdescriptors(private)["descriptors"] if d["desc"].startswith("mr(")]
        assert_equal(len(descs), 1)
        return descs[0]

    def spk_of(self, addr):
        return self.nodes[0].validateaddress(addr)["scriptPubKey"]

    # ---- funding / spending checks ----

    def fund(self, addr, amount=Decimal("1")):
        txid = self.funder.sendtoaddress(addr, amount)
        tx = self.funder.gettransaction(txid, verbose=True)["decoded"]
        vout = [o["n"] for o in tx["vout"] if o["scriptPubKey"].get("address") == addr][0]
        self.gen(1)
        return {"txid": txid, "vout": vout}

    def check_spend(self, tx_hex, fee, label, fee_rate=FEE_RATE, largest_leaf=False):
        """Every P2MR input reveals a depth-1 leaf; the fee rate is at least the requested one and at most 0.05 sat/vB
        above it (2x for spends the wallet sizes for a larger leaf or quorum than the one used, R6)."""
        node = self.nodes[0]
        dec = node.decoderawtransaction(tx_hex)
        n_p2mr = 0
        for vin in dec["vin"]:
            prev = node.getrawtransaction(vin["txid"], True)["vout"][vin["vout"]]["scriptPubKey"]["hex"]
            if prev.startswith("5220"):
                n_p2mr += 1
                assert_equal(len(bytes.fromhex(vin["txinwitness"][-1])), 33)
        assert n_p2mr > 0
        fee_sat = int(Decimal(fee) * COIN)
        rate = Decimal(fee_sat) / dec["vsize"]
        self.log.info(f"  fee check {label}: inputs={len(dec['vin'])} vsize={dec['vsize']} fee={fee_sat} sat "
                      f"rate={rate:.3f} sat/vB (requested {fee_rate})")
        self.fee_log.append((label, dec["vsize"], fee_sat, rate))
        assert_greater_than_or_equal(rate, fee_rate)
        assert_greater_than_or_equal(2 * fee_rate if largest_leaf else fee_rate + Decimal("0.05"), rate)
        return dec

    def send_and_check(self, wallet, label, inputs=None, amount=Decimal("0.3"), largest_leaf=False):
        opts = {"fee_rate": FEE_RATE}
        if inputs is not None:
            opts.update(inputs=inputs, add_inputs=False)
        res = wallet.send(outputs=[{self.funder.getnewaddress(): amount}], **opts)
        assert res["complete"], res
        tx = wallet.gettransaction(res["txid"])
        self.check_spend(tx["hex"], -tx["fee"], label, largest_leaf=largest_leaf)
        self.gen(1)
        assert_equal(wallet.gettransaction(res["txid"])["confirmations"], 1)
        return res["txid"]

    def finalize_and_broadcast(self, psbt, label, largest_leaf=False):
        fin = self.nodes[0].finalizepsbt(psbt)
        assert fin["complete"], fin
        fee = self.nodes[0].decodepsbt(psbt)["fee"]
        self.check_spend(fin["hex"], fee, label, largest_leaf=largest_leaf)
        txid = self.nodes[0].sendrawtransaction(fin["hex"])
        self.gen(1)
        return txid

    def test_guide_vectors(self):
        self.log.info("doc/p2mr-hybrid-mldsa.md literal vectors import and derive the documented addresses")
        node = self.nodes[0]
        with open(os.path.join(self.config["environment"]["SRCDIR"], "doc", "p2mr-hybrid-mldsa.md"), encoding="utf-8") as f:
            doc = f.read()
        descs = re.findall(r"mr\(hybrid\(\[[0-9a-f]{8}/[^ \"'`]*tprv[^ \"'`]*\)\)#[a-z0-9]{8}", doc)
        assert_equal(len(descs), 3)
        for i, desc in enumerate(descs):
            assert node.getdescriptorinfo(desc)["checksum"] == desc.split("#")[1]
            name = f"guide_vec{i}"
            node.createwallet(name, blank=True)
            w = node.get_wallet_rpc(name)
            req = {"desc": desc, "timestamp": "now"}
            if "/0/*" in desc:
                req["range"] = [0, 4]
            assert w.importdescriptors([req])[0]["success"]
            pub = w.listdescriptors()["descriptors"][0]["desc"]
            addrs = node.deriveaddresses(pub, [0, 4]) if "/0/*" in desc else node.deriveaddresses(pub)
            for a in addrs:
                assert a in doc, a

    def run_test(self):
        self.fee_log = []
        node = self.nodes[0]
        self.gen(101)
        self.funder = node.get_wallet_rpc(self.default_wallet_name)
        self.test_guide_vectors()
        self.test_seed_mode()
        self.test_bip322()
        self.test_deposit_scheme()
        self.test_t2()
        self.test_t3()
        self.test_hsm()
        self.test_bumpfee()
        self.test_mixed_legacy_inputs()
        self.test_reload()
        self.test_export_import()
        self.test_root_protection()
        self.test_encryption()
        self.test_activation_gate()
        self.log.info("Fee summary: " + "; ".join(f"{l} {v}vB {f}sat {r:.2f}" for l, v, f, r in self.fee_log))

    def test_seed_mode(self):
        node = self.nodes[0]
        for pq in ["44", "87"]:
            self.log.info(f"Seed mode T1 ML-DSA-{pq}: import, receive, send")
            root = xprv(f"t1-{pq}")
            name = f"t1_{pq}"
            node.createwallet(name)
            w = node.get_wallet_rpc(name)
            pub = self.import_mr(w, f"mr(hybrid({self.pair(root, pq)}))")
            # Public descriptor: ML-DSA key as [origin]hex, no xprv anywhere.
            assert "tprv" not in pub
            fp = root._fingerprint().hex()
            assert f"mldsa{pq}([{fp}/{PQ_PATH[pq]}]" in pub
            # The private form keeps the xprv-derived ML-DSA key while the descriptor is in memory.
            assert f"mldsa{pq}({root.to_string()}/{PQ_PATH[pq]})" in self.mr_desc(w, private=True)
            # Address cross-check against the Python tree.
            [pq_pk] = pq_keys(pub)
            addr = node.deriveaddresses(pub)[0]
            assert_equal(self.spk_of(addr), t1_tree(ec_xonly(root, 0), pq_pk).scriptPubKey.hex())
            if pq == "44":
                # xi = TaggedHash("MLDSA/seed", child || param) reproduces the wallet's ML-DSA key.
                seed = derive_mldsa_seed(root.derive_path(PQ_PATH[pq]).key.get_bytes(), pq)
                assert_equal(mldsa.keygen(seed, pq)[0], pq_pk)
            utxo = self.fund(addr)
            assert_equal(w.getbalance(), 1)
            self.send_and_check(w, f"T1-{pq}", inputs=[utxo])

    def test_bip322(self):
        self.log.info("BIP-322: sign with a hybrid wallet, verify on a node without the wallet")
        node, verifier = self.nodes
        for name in ["t1_44", "t1_87"]:
            w = node.get_wallet_rpc(name)
            addr = node.deriveaddresses(self.mr_desc(w))[0]
            for msg in ["", "Hello World"]:
                sig = w.signmessagebip322(addr, msg)
                assert sig.startswith("smp"), sig
                # Named args: with --usecli a long ML-DSA-87 signature sends the args
                # through -stdin, where a trailing empty positional message is lost.
                for n in (node, verifier):
                    assert_equal(n.verifymessagebip322(address=addr, signature=sig, message=msg), True)
                    # Legacy unprefixed form still verifies; a "ful" tag on a simple payload does not.
                    assert_equal(n.verifymessagebip322(address=addr, signature=sig[3:], message=msg), True)
                    assert_equal(n.verifymessagebip322(address=addr, signature="ful" + sig[3:], message=msg), False)
                assert_equal(verifier.verifymessagebip322(address=addr, signature=sig, message=msg + "x"), False)
            # A different hybrid address does not accept the signature.
            other = node.get_wallet_rpc("t1_87" if name == "t1_44" else "t1_44")
            other_addr = node.deriveaddresses(self.mr_desc(other))[0]
            assert_equal(verifier.verifymessagebip322(other_addr, sig, msg), False)
        # Wallet cannot sign for an address it does not own.
        foreign = self.funder.getnewaddress()
        assert_raises_rpc_error(-4, "Address not found in wallet: " + foreign, node.get_wallet_rpc("t1_44").signmessagebip322, foreign, "m")
        assert_raises_rpc_error(-5, "Invalid address", node.get_wallet_rpc("t1_44").signmessagebip322, "notanaddress", "m")
        assert_raises_rpc_error(-5, "Invalid address", verifier.verifymessagebip322, "notanaddress", sig, "m")
        # Legacy signmessage is untouched: P2MR addresses do not refer to a key.
        assert_raises_rpc_error(-3, "Address does not refer to key", node.get_wallet_rpc("t1_44").signmessage, addr, "m")

    def test_deposit_scheme(self):
        self.log.info("Deposit scheme: ranged EC key + fixed ML-DSA key")
        node = self.nodes[0]
        root = xprv("deposit")
        node.createwallet("deposit")
        w = node.get_wallet_rpc("deposit")
        pub = self.import_mr(w, f"mr(hybrid({self.pair(root, '44', index='*')}))", range=[0, 4])
        [pq_pk] = pq_keys(pub)
        addrs = node.deriveaddresses(pub, [0, 4])
        assert_equal(len(set(addrs)), 5)
        for i, addr in enumerate(addrs):
            assert_equal(self.spk_of(addr), t1_tree(ec_xonly(root, i), pq_pk).scriptPubKey.hex())
            assert w.getaddressinfo(addr)["ismine"]
        self.funder.sendmany("", {a: Decimal("0.2") for a in addrs})
        self.gen(1)
        assert_equal(len(w.listunspent()), 5)
        res = w.sendall(recipients=[self.funder.getnewaddress()], fee_rate=FEE_RATE)
        assert res["complete"]
        tx = w.gettransaction(res["txid"])
        dec = self.check_spend(tx["hex"], -tx["fee"], "deposit 5-in")
        assert_equal(len(dec["vin"]), 5)
        self.gen(1)
        assert_equal(w.getbalance(), 0)

    def test_t2(self):
        self.log.info("T2 2-of-3 across three wallets")
        node = self.nodes[0]
        roots = [xprv("t2-a"), xprv("t2-b"), xprv("t2-c")]
        pqs = ["44", "44", "87"]
        wallets = []
        pubs = []
        for i, name in enumerate(["t2_a", "t2_b", "t2_c"]):
            hks = ",".join(f"hk({self.pair(roots[j], pqs[j], private=(i == j))})" for j in range(3))
            node.createwallet(name)
            w = node.get_wallet_rpc(name)
            pubs.append(self.import_mr(w, f"mr(hybrid_multi(2,{hks}))"))
            wallets.append(w)
        assert_equal(len(set(pubs)), 1)
        pq_pks = pq_keys(pubs[0])
        addr = node.deriveaddresses(pubs[0])[0]
        expect = t2_tree(2, [ec_xonly(r, 0) for r in roots], pq_pks).scriptPubKey.hex()
        assert_equal(self.spk_of(addr), expect)
        a, b, c = wallets
        outputs = [{self.funder.getnewaddress(): Decimal("0.5")}]
        opts = {"add_inputs": False, "fee_rate": FEE_RATE}

        self.log.info("  sequential: A alone incomplete, A then B complete")
        utxo = self.fund(addr)
        psbt = a.walletcreatefundedpsbt(inputs=[utxo], outputs=outputs, options=opts)["psbt"]
        dec = node.decodepsbt(psbt)["inputs"][0]
        assert_equal(len(dec["mldsa_bip32_derivs"]), 3)
        assert "p2mr_leaf_scripts" in dec
        pa = a.walletprocesspsbt(psbt)
        assert not pa["complete"]
        assert_equal(len(node.decodepsbt(pa["psbt"])["inputs"][0]["mldsa_script_sigs"]), 1)
        assert not node.finalizepsbt(pa["psbt"])["complete"]
        pab = b.walletprocesspsbt(pa["psbt"])
        assert pab["complete"]
        self.finalize_and_broadcast(pab["psbt"], "T2 2-of-3 (A+B)", largest_leaf=True)

        self.log.info("  parallel: A and C sign separately, combinepsbt, finalize")
        utxo = self.fund(addr)
        psbt = c.walletcreatefundedpsbt(inputs=[utxo], outputs=outputs, options=opts)["psbt"]
        pa = a.walletprocesspsbt(psbt)
        pc = c.walletprocesspsbt(psbt)
        assert not pa["complete"] and not pc["complete"]
        combined = node.combinepsbt([pa["psbt"], pc["psbt"]])
        self.finalize_and_broadcast(combined, "T2 2-of-3 (A+C, ML-DSA-87)")

    def test_t3(self):
        self.log.info("T3: primary leaf, CSV-delayed recovery leaf")
        node = self.nodes[0]
        p_root, r_root = xprv("t3-primary"), xprv("t3-recovery")

        def desc(p_priv, r_priv):
            return (f"mr({{hybrid({self.pair(p_root, '44', private=p_priv)}),"
                    f"delayed({DELAY},hybrid({self.pair(r_root, '87', private=r_priv)}))}})")
        node.createwallet("t3_p")
        node.createwallet("t3_r")
        wp, wr = node.get_wallet_rpc("t3_p"), node.get_wallet_rpc("t3_r")
        pub = self.import_mr(wp, desc(True, False))
        assert_equal(self.import_mr(wr, desc(False, True)), pub)
        pq_p, pq_r = pq_keys(pub)
        addr = node.deriveaddresses(pub)[0]
        expect = t3_tree(t1_script(ec_xonly(p_root, 0), pq_p), t1_script(ec_xonly(r_root, 0), pq_r), DELAY)
        assert_equal(self.spk_of(addr), expect.scriptPubKey.hex())

        utxo = self.fund(addr)
        self.send_and_check(wp, "T3 primary", inputs=[utxo], largest_leaf=True)

        utxo = self.fund(addr)
        outputs = [{self.funder.getnewaddress(): Decimal("0.5")}]
        opts = {"add_inputs": False, "fee_rate": FEE_RATE}
        # Recovery keys only: without the CSV sequence the recovery leaf cannot be satisfied.
        psbt = wr.walletcreatefundedpsbt(inputs=[utxo], outputs=outputs, options=opts)["psbt"]
        assert not wr.walletprocesspsbt(psbt)["complete"]
        psbt = wr.walletcreatefundedpsbt(inputs=[dict(utxo, sequence=DELAY)], outputs=outputs, options=opts)["psbt"]
        signed = wr.walletprocesspsbt(psbt)
        assert signed["complete"]
        fin = node.finalizepsbt(signed["psbt"])
        res = node.testmempoolaccept([fin["hex"]])[0]
        assert_equal(res["reject-reason"], "non-BIP68-final")
        self.gen(DELAY - 2)
        assert_equal(node.testmempoolaccept([fin["hex"]])[0]["reject-reason"], "non-BIP68-final")
        self.gen(1)
        assert node.testmempoolaccept([fin["hex"]])[0]["allowed"]
        self.finalize_and_broadcast(signed["psbt"], "T3 recovery (ML-DSA-87)")

    def hsm_sign(self, psbt_b64, info, pq_pk, pq_sk):
        """Play the HSM: ML-DSA-sign input 0 over the BIP-342 sighash and add a p2mr subtype 0x00 record."""
        psbt = PSBT.from_base64(psbt_b64)
        tx = from_binary(CTransaction, psbt.g.map[PSBT_GLOBAL_UNSIGNED_TX])
        utxo = from_binary(CTxOut, psbt.i[0].map[PSBT_IN_WITNESS_UTXO])
        leaf = info.leaves["t1"]
        msg = sighash(tx, 0, [utxo], leaf, KEY_VERSION_MLDSA, 0)
        sig = mldsa.sign(pq_sk, msg, MLDSA_CONTEXT)
        assert mldsa.verify(pq_pk, msg, sig, MLDSA_CONTEXT)
        key = bytes([PSBT_IN_PROPRIETARY]) + ser_string(b"p2mr") + bytes([0x00]) + leaf.leaf_hash + hashlib.sha256(pq_pk).digest()
        psbt.i[0].map[key] = sig
        return psbt.to_base64()

    def test_hsm(self):
        self.log.info("HSM-native mode: watch-only wallet, Python ML-DSA signer")
        node = self.nodes[0]
        ec_root = xprv("hsm-ec")
        pq_pk, pq_sk = mldsa.keygen(hashlib.sha256(b"hsm-pq").digest(), "44")
        pq = f"mldsa44([deadbeef/9360h/0h/0h]{pq_pk.hex()})"
        node.createwallet("hsm_watch", disable_private_keys=True)
        node.createwallet("hsm_ec")
        watch, ecw = node.get_wallet_rpc("hsm_watch"), node.get_wallet_rpc("hsm_ec")
        pub = self.import_mr(watch, f"mr(hybrid({ec_key(ec_root, private=False)},{pq}))")
        assert_equal(self.import_mr(ecw, f"mr(hybrid({ec_key(ec_root)},{pq}))"), pub)
        info = t1_tree(ec_xonly(ec_root, 0), pq_pk)
        addr = node.deriveaddresses(pub)[0]
        assert_equal(self.spk_of(addr), info.scriptPubKey.hex())
        opts = {"add_inputs": False, "fee_rate": FEE_RATE, "subtractFeeFromOutputs": [0]}

        for order in ["hsm-first", "ec-first"]:
            self.log.info(f"  {order}")
            utxo = self.fund(addr)
            psbt = watch.walletcreatefundedpsbt(inputs=[utxo], outputs=[{self.funder.getnewaddress(): 1}], options=opts, psbt_version=0)["psbt"]
            dec = node.decodepsbt(psbt)["inputs"][0]
            assert_equal(dec["mldsa_bip32_derivs"][0]["pubkey"], pq_pk.hex())
            assert_equal(dec["mldsa_bip32_derivs"][0]["path"], "m/9360h/0h/0h")
            assert "p2mr_leaf_scripts" in dec and "mldsa_script_sigs" not in dec
            assert not watch.walletprocesspsbt(psbt)["complete"]
            if order == "hsm-first":
                psbt = self.hsm_sign(psbt, info, pq_pk, pq_sk)
                res = ecw.walletprocesspsbt(psbt)
                assert res["complete"]
                psbt = res["psbt"]
            else:
                res = ecw.walletprocesspsbt(psbt)
                assert not res["complete"]
                psbt = self.hsm_sign(res["psbt"], info, pq_pk, pq_sk)
            self.finalize_and_broadcast(psbt, f"HSM T1-44 ({order})")
        assert_equal(watch.getbalance(), 0)

    def test_bumpfee(self):
        self.log.info("bumpfee on a hybrid spend")
        w = self.nodes[0].get_wallet_rpc("t1_87")
        utxo = self.fund(self.nodes[0].deriveaddresses(self.mr_desc(w))[0])
        res = w.send(outputs=[{self.funder.getnewaddress(): Decimal("0.3")}], inputs=[utxo], add_inputs=False,
                     fee_rate=FEE_RATE, replaceable=True)
        assert res["complete"]
        bump = w.bumpfee(res["txid"], fee_rate=3 * FEE_RATE)
        tx = w.gettransaction(bump["txid"])
        self.check_spend(tx["hex"], -tx["fee"], "bumpfee T1-87", fee_rate=3 * FEE_RATE)
        assert_equal(self.nodes[0].getmempoolentry(bump["txid"])["fees"]["base"], -tx["fee"])
        self.gen(1)
        assert_equal(w.gettransaction(bump["txid"])["confirmations"], 1)

    def test_mixed_legacy_inputs(self):
        self.log.info("Fees: one P2MR input with many P2PKH inputs is sized as a segwit transaction")
        node = self.nodes[0]
        node.createwallet("mixed", blank=True)
        w = node.get_wallet_rpc("mixed")
        self.import_mr(w, f"mr(hybrid({self.pair(xprv('mixed'), '44')}))")
        pkh = {"desc": descsum_create(f"pkh({ec_key(xprv('mixed-pkh'), '*')})"), "timestamp": "now", "active": True,
               "range": [0, 20]}
        change = {"desc": descsum_create(f"tr({ec_key(xprv('mixed-change'), '*')})"), "timestamp": "now", "active": True,
                  "internal": True}
        assert all(r["success"] for r in w.importdescriptors([pkh, change]))
        for n_pkh in [6, 10]:
            mr_addr = node.deriveaddresses(self.mr_desc(w))[0]
            pkh_addrs = [w.getnewaddress(address_type="legacy") for _ in range(n_pkh)]
            txid = self.funder.send(outputs=[{mr_addr: Decimal("0.2")}] + [{a: Decimal("0.05")} for a in pkh_addrs])["txid"]
            self.gen(1)
            inputs = [{"txid": u["txid"], "vout": u["vout"]} for u in w.listunspent() if u["txid"] == txid]
            assert_equal(len(inputs), n_pkh + 1)
            self.send_and_check(w, f"T1-44 + {n_pkh} P2PKH", inputs=inputs, amount=Decimal("0.25"))

    def test_reload(self):
        self.log.info("Reload: the ML-DSA secret survives unloadwallet/loadwallet")
        node = self.nodes[0]
        for pq in ["44", "87"]:
            name = f"t1_{pq}"
            root = xprv(f"t1-{pq}")
            addr = node.deriveaddresses(self.mr_desc(node.get_wallet_rpc(name)))[0]
            node.unloadwallet(name)
            # Load while the mempool holds a payment to the mr() address (mempool sync runs under wallet locks).
            txid = self.funder.sendtoaddress(addr, 1)
            node.loadwallet(name)
            w = node.get_wallet_rpc(name)
            assert txid in [u["txid"] for u in w.listunspent(minconf=0)]
            # The private form is rebuilt from the seed record: exactly the imported xprv form of the ML-DSA key.
            priv = self.mr_desc(w, private=True)
            assert f"mldsa{pq}({root.to_string()}/{PQ_PATH[pq]})" in priv
            assert root.derive_path(ACCOUNT).to_string() in priv
            self.gen(1)
            vout = [u["vout"] for u in w.listunspent() if u["txid"] == txid][0]
            self.send_and_check(w, f"T1-{pq} after reload", inputs=[{"txid": txid, "vout": vout}])

    def test_export_import(self):
        self.log.info("Backup: listdescriptors private after reload imports into a blank wallet that can spend")
        node = self.nodes[0]
        src = node.get_wallet_rpc("t1_87")
        priv = self.mr_desc(src, private=True)
        node.createwallet("t1_87_copy", blank=True)
        copy = node.get_wallet_rpc("t1_87_copy")
        utxo = self.fund(node.deriveaddresses(self.mr_desc(src))[0])
        res = copy.importdescriptors([{"desc": priv, "timestamp": 0}])[0]
        assert res["success"], res
        # Only for change: a blank wallet has no active descriptors.
        change = {"desc": descsum_create(f"tr({ec_key(xprv('copy-change'), '*')})"), "timestamp": "now", "active": True, "internal": True}
        assert copy.importdescriptors([change])[0]["success"]
        assert_equal(self.mr_desc(copy, private=True), priv)
        self.send_and_check(copy, "T1-87 from exported descriptor", inputs=[utxo])

        if not self.is_wallet_tool_compiled():
            return
        self.log.info("  a seed record without its root refuses private export")
        node.unloadwallet("t1_44")
        dumpfile = node.datadir_path / "t1_44_full.dump"
        self.run_wallet_tool("t1_44", f"-dumpfile={dumpfile}", "dump")
        node.loadwallet("t1_44")
        lines = [line + "\n" for line in dumpfile.read_text().splitlines()]
        prefix = ser_string(SEED_RECORD.encode()).hex()
        out = []
        for line in lines[:-1]:  # the last line is the checksum
            key, value = line.rstrip("\n").split(",")
            if key.startswith(prefix):
                value = value[:2] + "20" + value[4:4 + 64]  # param byte, then only the 32-byte seed
            out.append(f"{key},{value}\n")
        out.append(f"checksum,{dump_checksum(out)}\n")
        edited = node.datadir_path / "t1_44_noroot.dump"
        edited.write_text("".join(out))
        self.run_wallet_tool("t1_44_noroot", f"-dumpfile={edited}", "createfromdump")
        node.loadwallet("t1_44_noroot")
        w = node.get_wallet_rpc("t1_44_noroot")
        assert_raises_rpc_error(-4, NO_ROOT_ERROR, w.listdescriptors, True)
        w.listdescriptors()
        utxo = self.fund(node.deriveaddresses(self.mr_desc(w))[0])
        self.send_and_check(w, "T1-44 seed without root", inputs=[utxo])

    def test_root_protection(self):
        self.log.info("R13: ML-DSA root xpubs never reach the stored descriptors")
        node = self.nodes[0]
        root = xprv("r13")
        node.createwallet("r13_a", blank=True)
        w = node.get_wallet_rpc("r13_a")
        req = {"desc": descsum_create(f"mr(hybrid({root.to_string()}/{EC_PATH}/0,mldsa44({root.to_string()}/9360h/0h/0h)))"), "timestamp": "now"}
        res = w.importdescriptors([req])[0]
        assert not res["success"]
        assert_equal(res["error"]["message"], ROOT_A_ERROR)

        # A default wallet stores its master xpub: an ML-DSA key from that master is refused there.
        master = re.search(r"tprv[1-9A-HJ-NP-Za-km-z]+", [d["desc"] for d in self.funder.listdescriptors(True)["descriptors"]
                                                         if d["desc"].startswith("pkh(")][0]).group(0)
        desc = f"mr(hybrid({ec_key(root)},mldsa44({master}/9360h/0h/0h)))"
        res = self.funder.importdescriptors([{"desc": descsum_create(desc), "timestamp": "now"}])[0]
        assert not res["success"]
        assert_equal(res["error"]["message"], ROOT_B_ERROR)
        # A blank wallet accepts it, and from then on refuses descriptors that would store that master's xpub.
        self.import_mr(w, desc)
        res = w.importdescriptors([{"desc": descsum_create(f"tr({master}/86h/1h/0h/1/*)"), "timestamp": "now"}])[0]
        assert_equal(res["error"]["message"], ROOT_B_ERROR)
        assert w.importdescriptors([{"desc": descsum_create(f"tr({ec_key(root, '*')})"), "timestamp": "now"}])[0]["success"]
        node.unloadwallet("r13_a")
        node.loadwallet("r13_a")
        res = w.importdescriptors([{"desc": descsum_create(f"wpkh({master}/84h/1h/0h/0/*)"), "timestamp": "now"}])[0]
        assert_equal(res["error"]["message"], ROOT_B_ERROR)

        self.log.info("  no xpub inside the 9360' branch, whatever its origin or hardened derivation")
        fp = root._fingerprint().hex()
        branch = root.derive_path("9360h/0h")
        for d in [f"tr([{fp}/9360h/0h]{branch.pubkey().to_string()}/0/*)",
                  f"tr([{fp}/9360'/0']{branch.pubkey().to_string()}/0/*)",
                  f"wpkh([{fp}/9360h]{root.derive_path('9360h').to_string()}/0h/0/*)",
                  f"tr({xprv('r13-fresh').to_string()}/9360h/0h/0/*)",
                  f"tr({root.derive_path('9360h').to_string()}/0/*)",  # no origin: the 9360' node itself
                  # Keys inside multipath and tree expressions (#9).
                  f"tr([{fp}/9360h/0h]{branch.pubkey().to_string()}/<0;1>/*)",
                  f"tr({xprv('r13-multi').to_string()}/<0h;9360h>/0/*)",
                  f"tr({xprv('r13-int').pubkey().to_string()}/0/*,{{pk({xprv('r13-leaf').pubkey().to_string()}/0/*),pk([{fp}/9360h/0h]{branch.pubkey().to_string()}/1/*)}})",
                  f"tr({xprv('r13-int').pubkey().to_string()}/0/*,{{pk({xprv('r13-leaf').pubkey().to_string()}/0/*),{{pk({xprv('r13-leaf2').pubkey().to_string()}/0/*),pk({xprv('r13-tree').to_string()}/9360h/0h/1/*)}}}})",
                  f"tr(musig({xprv('r13-leaf').pubkey().to_string()},[{fp}/9360h/0h]{branch.pubkey().to_string()})/0/*)"]:
            res = w.importdescriptors([{"desc": descsum_create(d), "timestamp": "now"}])[0]
            assert not res["success"], d
            assert_equal(res["error"]["message"], BRANCH_ERROR)
        # Same refusal in a wallet without any hybrid descriptor; a non-9360' origin is still accepted.
        assert_equal(self.funder.importdescriptors([{"desc": descsum_create(f"tr([{fp}/9360h/0h]{branch.pubkey().to_string()}/0/*)"),
                                                     "timestamp": "now"}])[0]["error"]["message"], BRANCH_ERROR)
        assert w.importdescriptors([{"desc": descsum_create(f"tr([{fp}/86h/1h/1h]{root.derive_path('86h/1h/1h').to_string()}/0/*)"),
                                     "timestamp": "now"}])[0]["success"]

        self.log.info("  createwalletdescriptor and addhdkey cannot store a protected root either")
        pq_root, other = xprv("r13-pq"), xprv("r13-other")
        node.createwallet("r13_c", blank=True)
        wc = node.get_wallet_rpc("r13_c")
        self.import_mr(wc, f"mr(hybrid({ec_key(root)},mldsa44({pq_root.to_string()}/9360h/0h/0h)))")
        assert_raises_rpc_error(-4, ROOT_B_ERROR, wc.addhdkey, pq_root.to_string())
        assert_raises_rpc_error(-4, ROOT_B_ERROR, wc.createwalletdescriptor, "bech32m", hdkey=pq_root.pubkey().to_string())
        assert_equal(wc.addhdkey(other.to_string())["xpub"], other.pubkey().to_string())
        wc.createwalletdescriptor("bech32m", hdkey=other.pubkey().to_string())
        wc.createwalletdescriptor("bech32")  # no hdkey: the active descriptors' key
        assert_raises_rpc_error(-4, ROOT_B_ERROR, wc.createwalletdescriptor, "legacy", hdkey=pq_root.pubkey().to_string())
        stored = " ".join(d["desc"] for d in wc.listdescriptors()["descriptors"])
        assert pq_root.pubkey().to_string() not in stored
        assert wc.getnewaddress(address_type="bech32").startswith("bcrt1q")

    def run_wallet_tool(self, name, *args):
        node = self.nodes[0]
        base = [f"-datadir={node.datadir_path}", f"-chain={self.chain}", f"-wallet={name}"]
        subprocess.run(self.get_binaries().wallet_argv() + base + list(args), check=True, capture_output=True)

    def dump_records(self, name):
        """Record keys (hex) of an unloaded wallet, via bitcoin-wallet dump."""
        node = self.nodes[0]
        dumpfile = node.datadir_path / f"{name}.dump"
        args = [f"-datadir={node.datadir_path}", f"-chain={self.chain}", f"-wallet={name}", f"-dumpfile={dumpfile}", "dump"]
        subprocess.run(self.get_binaries().wallet_argv() + args, check=True, capture_output=True)
        keys = [line.split(",")[0] for line in dumpfile.read_text().splitlines()]
        dumpfile.unlink()
        return keys

    def count_records(self, keys, record):
        prefix = ser_string(record.encode()).hex()
        return sum(1 for k in keys if k.startswith(prefix))

    def test_encryption(self):
        node = self.nodes[0]
        for mode in ["encrypt-after-import", "import-into-encrypted"]:
            self.log.info(f"Encrypted wallet ({mode})")
            name = f"enc_{mode[:3]}"
            root = xprv(f"enc-{mode}")
            desc = f"mr(hybrid({self.pair(root, '87')}))"
            if mode == "encrypt-after-import":
                node.createwallet(name)
                w = node.get_wallet_rpc(name)
                self.import_mr(w, desc)
                w.encryptwallet("pass")
            else:
                node.createwallet(name, passphrase="pass")
                w = node.get_wallet_rpc(name)
                w.walletpassphrase("pass", 600)
                self.import_mr(w, desc)
                w.walletlock()
            utxo = self.fund(node.deriveaddresses(self.mr_desc(w))[0])
            # Locked: no signing.
            outputs = [{self.funder.getnewaddress(): Decimal("0.3")}]
            res = w.send(outputs=outputs, inputs=[utxo], add_inputs=False)
            assert not res["complete"]
            assert "mldsa_script_sigs" not in node.decodepsbt(res["psbt"])["inputs"][0]
            psbt = w.walletcreatefundedpsbt(inputs=[utxo], outputs=outputs, options={"add_inputs": False})["psbt"]
            assert_raises_rpc_error(-13, "Please enter the wallet passphrase", w.walletprocesspsbt, psbt)
            assert "mldsa_script_sigs" not in node.decodepsbt(w.walletprocesspsbt(psbt, sign=False)["psbt"])["inputs"][0]
            # On disk: the ML-DSA seed is stored encrypted only.
            node.unloadwallet(name)
            if self.is_wallet_tool_compiled():
                keys = self.dump_records(name)
                assert_equal(self.count_records(keys, SEED_RECORD), 0)
                assert_equal(self.count_records(keys, CSEED_RECORD), 1)
            node.loadwallet(name)
            w = node.get_wallet_rpc(name)
            assert_raises_rpc_error(-13, "Please enter the wallet passphrase", w.walletprocesspsbt, psbt)
            w.walletpassphrase("pass", 600)
            signed = w.walletprocesspsbt(psbt)
            assert signed["complete"]
            w.walletlock()
            assert_raises_rpc_error(-13, "Please enter the wallet passphrase", w.walletprocesspsbt, psbt)
            w.walletpassphrase("pass", 600)
            self.send_and_check(w, f"T1-87 encrypted ({mode})", inputs=[utxo])
            w.walletlock()
        # An unencrypted wallet stores the seed in plaintext, exactly once.
        if self.is_wallet_tool_compiled():
            node.unloadwallet("t1_44")
            keys = self.dump_records("t1_44")
            assert_equal(self.count_records(keys, SEED_RECORD), 1)
            assert_equal(self.count_records(keys, CSEED_RECORD), 0)
            node.loadwallet("t1_44")
            self.test_plaintext_seed_in_encrypted_wallet()

    def test_plaintext_seed_in_encrypted_wallet(self):
        self.log.info("  a plaintext ML-DSA seed planted into an encrypted wallet makes it fail to load as corrupt")
        node = self.nodes[0]
        root = xprv("enc-planted")
        # Public EC key, private ML-DSA key: the descriptor holds no EC private key, so only the seed check applies.
        desc = f"mr(hybrid({ec_key(root, private=False)},mldsa87({root.to_string()}/{PQ_PATH['87']})))"
        node.createwallet("enc_planted", passphrase="pass", blank=True)
        w = node.get_wallet_rpc("enc_planted")
        w.walletpassphrase("pass", 600)
        self.import_mr(w, desc)
        node.unloadwallet("enc_planted")
        dumpfile = node.datadir_path / "enc_planted.dump"
        self.run_wallet_tool("enc_planted", f"-dumpfile={dumpfile}", "dump")
        cprefix, prefix = ser_string(CSEED_RECORD.encode()).hex(), ser_string(SEED_RECORD.encode()).hex()
        # Drop the encrypted ML-DSA root key too: without any encrypted key in the descriptor, only the
        # "plaintext seed in an encrypted wallet" check can reject the planted record.
        ckey_prefix = ser_string(b"walletdescriptorckey").hex()
        seed = derive_mldsa_seed(root.derive_path(PQ_PATH["87"]).key.get_bytes(), "87")
        out, planted = [], 0
        for line in dumpfile.read_text().splitlines()[:-1]:  # the last line is the checksum
            key, value = line.split(",")
            if key.startswith(ckey_prefix):
                continue
            if key.startswith(cprefix):
                key, value = prefix + key[len(cprefix):], value[:2] + "20" + seed.hex()
                planted += 1
            out.append(f"{key},{value}\n")
        assert_equal(planted, 1)
        out.append(f"checksum,{dump_checksum(out)}\n")
        edited = node.datadir_path / "enc_planted_plain.dump"
        edited.write_text("".join(out))
        self.run_wallet_tool("enc_planted_plain", f"-dumpfile={edited}", "createfromdump")
        assert_raises_rpc_error(-4, "Wallet corrupted", node.loadwallet, "enc_planted_plain")
        # The untouched encrypted wallet still loads.
        node.loadwallet("enc_planted")

    def test_activation_gate(self):
        self.log.info("R12: before MLDSA_HYBRID activation mr() imports are refused and P2MR inputs are not signed")
        node0, late = self.nodes
        self.gen(110, node=late)
        assert late.getblockcount() < 499
        late.createwallet("late")
        w = late.get_wallet_rpc("late")
        root = xprv("late")
        res = w.importdescriptors([{"desc": descsum_create(f"mr(hybrid({self.pair(root, '44')}))"), "timestamp": "now"}])[0]
        assert not res["success"]
        assert_equal(res["error"]["message"], R12_ERROR)
        assert_equal([d for d in w.listdescriptors()["descriptors"] if d["desc"].startswith("mr(")], [])
        # Non-P2MR imports are unaffected.
        assert w.importdescriptors([{"desc": descsum_create(f"tr({root.to_string()}/86h/1h/0h/1/*)"), "timestamp": "now"}])[0]["success"]

        # A wallet holding an mr() descriptor (restored from a backup) must not sign P2MR inputs pre-activation.
        backup = node0.datadir_path / "t1_44.bak"
        node0.get_wallet_rpc("t1_44").backupwallet(backup)
        late.restorewallet("late_t1", backup)
        wr = late.get_wallet_rpc("late_t1")
        addr = node0.deriveaddresses(self.mr_desc(wr))[0]
        late_funder = late.get_wallet_rpc(self.default_wallet_name)
        txid = late_funder.sendtoaddress(addr, 1)
        self.gen(1, node=late)
        vout = [o["n"] for o in late_funder.gettransaction(txid, verbose=True)["decoded"]["vout"] if o["scriptPubKey"].get("address") == addr][0]
        raw = late.createrawtransaction([{"txid": txid, "vout": vout}], [{late_funder.getnewaddress(): Decimal("0.9")}])
        res = wr.signrawtransactionwithwallet(raw)
        assert not res["complete"]
        assert_equal(res["errors"][0]["error"], R12_ERROR)
        assert_raises_rpc_error(-5, R12_ERROR, wr.signmessagebip322, addr, "m")
        psbt = wr.walletcreatefundedpsbt(inputs=[{"txid": txid, "vout": vout}], outputs=[{late_funder.getnewaddress(): Decimal("0.5")}],
                                         options={"add_inputs": False})["psbt"]
        assert_raises_rpc_error(-4, R12_ERROR, wr.walletprocesspsbt, psbt)
        dec = late.decodepsbt(wr.walletprocesspsbt(psbt, sign=False)["psbt"])["inputs"][0]
        assert "mldsa_script_sigs" not in dec and "taproot_script_path_sigs" not in dec
        # Not available for coin selection either.
        assert_equal([u for u in wr.listunspent() if u["txid"] == txid], [])
        assert_raises_rpc_error(-4, "Insufficient funds", wr.send, outputs=[{late_funder.getnewaddress(): Decimal("0.5")}])
        # Any descriptor producing P2MR outputs is refused (here addr() of a P2MR address).
        res = w.importdescriptors([{"desc": descsum_create(f"addr({addr})"), "timestamp": "now"}])[0]
        assert_equal(res["error"]["message"], R12_ERROR)

        self.log.info("  node RPCs: descriptorprocesspsbt and signrawtransactionwithkey refuse P2MR inputs too (#9)")
        mr_priv = f"mr(hybrid({self.pair(xprv('t1-44'), '44')}))"
        ec_wif = bytes_to_wif(xprv("t1-44").derive_path(f"{EC_PATH}/0").key.get_bytes())
        # Control: a P2WPKH input on the same chain still signs through both RPCs.
        wif, pub = generate_keypair(wif=True)
        wpkh_addr = key_to_p2wpkh(pub)
        wtxid = late_funder.sendtoaddress(wpkh_addr, 1)
        self.gen(1, node=late)
        wvout = [o["n"] for o in late_funder.gettransaction(wtxid, verbose=True)["decoded"]["vout"] if o["scriptPubKey"].get("address") == wpkh_addr][0]
        out = [{late_funder.getnewaddress(): Decimal("0.9")}]
        assert late.signrawtransactionwithkey(late.createrawtransaction([{"txid": wtxid, "vout": wvout}], out), [wif])["complete"]
        wpsbt = late.createpsbt([{"txid": wtxid, "vout": wvout}], out)
        assert late.descriptorprocesspsbt(wpsbt, [descsum_create(f"wpkh({wif})")])["complete"]
        p2mr_psbt = late.createpsbt([{"txid": txid, "vout": vout}], out)
        mixed_raw = late.createrawtransaction([{"txid": wtxid, "vout": wvout}, {"txid": txid, "vout": vout}], [{late_funder.getnewaddress(): Decimal("1.9")}])

        def refused():
            assert_raises_rpc_error(-25, NODE_R12_ERROR, late.signrawtransactionwithkey, raw, [ec_wif])
            assert_raises_rpc_error(-25, NODE_R12_ERROR, late.signrawtransactionwithkey, mixed_raw, [wif, ec_wif])
            assert_raises_rpc_error(-25, NODE_R12_ERROR, late.descriptorprocesspsbt, p2mr_psbt, [descsum_create(mr_priv)])
        refused()
        # Activation is judged at tip+1: still refused with the tip at 498, accepted once the tip is 499.
        self.gen(498 - late.getblockcount(), node=late)
        refused()
        self.gen(1, node=late)
        assert_equal(late.getblockcount(), 499)
        assert_equal(late.signrawtransactionwithkey(mixed_raw, [wif])["errors"][0]["txid"], txid)  # only the P2MR input is unsigned
        late.signrawtransactionwithkey(raw, [ec_wif])  # no activation error (an EC key alone cannot complete a hybrid leaf)
        res = late.descriptorprocesspsbt(p2mr_psbt, [descsum_create(mr_priv)])
        assert res["complete"], res
        late.sendrawtransaction(res["hex"])


if __name__ == '__main__':
    WalletP2MRHybridTest(__file__).main()
