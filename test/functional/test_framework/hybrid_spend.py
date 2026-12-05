#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Signing and witness-assembly helpers shared by the hybrid ML-DSA P2MR functional tests."""

import hashlib

from . import mldsa
from .hybrid import KEY_VERSION_MLDSA, KEY_VERSION_SCHNORR, sighash
from .key import compute_xonly_pubkey, sign_schnorr
from .messages import CTransaction, CTxIn, CTxInWitness, CTxOut
from .script import SIGHASH_DEFAULT, p2mr_control_block

MLDSA_CONTEXT = b"BTC/P2MR/MLDSA/v1"
SEQUENCE_FINAL = 0xffffffff


class HybridKey:
    """A deterministic Schnorr key plus ML-DSA key pair (params "44" or "87")."""

    def __init__(self, tag, params):
        self.params = params
        self.ec_priv = hashlib.sha256(b"ec" + tag).digest()
        self.ec_pub, _ = compute_xonly_pubkey(self.ec_priv)
        self.pq_pk, self.pq_sk = mldsa.keygen(hashlib.sha256(b"pq" + tag).digest(), params)


def make_spend(outpoint, utxo, out_script, fee, *, sequence=SEQUENCE_FINAL):
    """One-input, one-output version 2 transaction spending `utxo` (a CTxOut) with an empty witness."""
    tx = CTransaction()
    tx.version = 2
    tx.vin = [CTxIn(outpoint, nSequence=sequence)]
    tx.vout = [CTxOut(utxo.nValue - fee, out_script)]
    tx.wit.vtxinwit = [CTxInWitness()]
    return tx


def set_witness(tx, stack):
    tx.wit.vtxinwit[0].scriptWitness.stack = stack


def corrupt(sig):
    """Flip one bit in the middle of a signature (size is preserved)."""
    i = len(sig) // 2
    return sig[:i] + bytes([sig[i] ^ 1]) + sig[i + 1:]


class Template:
    """A funded hybrid script tree and the keys for its `leaf_name` leaf (script is a T1/T2 style leaf)."""

    def __init__(self, info, leaf_name, ec_keys, pq_keys):
        self.info, self.leaf_name, self.ec_keys, self.pq_keys = info, leaf_name, ec_keys, pq_keys
        self.leaf = info.leaves[leaf_name]
        self.spk = info.scriptPubKey

    def ec_sig(self, key, tx, spent, hash_type=SIGHASH_DEFAULT, input_index=0):
        sig = sign_schnorr(key.ec_priv, sighash(tx, input_index, spent, self.leaf, KEY_VERSION_SCHNORR, hash_type))
        return sig + bytes([hash_type]) if hash_type else sig

    def pq_sig(self, key, tx, spent, hash_type=SIGHASH_DEFAULT, key_version=KEY_VERSION_MLDSA, input_index=0):
        msg = sighash(tx, input_index, spent, self.leaf, key_version, hash_type)
        sig = mldsa.sign(key.pq_sk, msg, MLDSA_CONTEXT)
        return sig + bytes([hash_type]) if hash_type else sig

    def sigs(self, tx, spent, ec_signers, pq_signers, **kwargs):
        """(ec_sigs, pq_sigs) in key order; b"" for keys not in the signer index lists."""
        ec = [self.ec_sig(k, tx, spent, kwargs.get("ec_hash_type", SIGHASH_DEFAULT)) if i in ec_signers else b""
              for i, k in enumerate(self.ec_keys)]
        pq = [self.pq_sig(k, tx, spent, kwargs.get("pq_hash_type", SIGHASH_DEFAULT)) if i in pq_signers else b""
              for i, k in enumerate(self.pq_keys)]
        return ec, pq

    def stack(self, ec_sigs, pq_sigs):
        """Witness stack: the script consumes EC signatures first (key 0 on top), then ML-DSA signatures."""
        return list(reversed(pq_sigs)) + list(reversed(ec_sigs)) + [bytes(self.leaf.script), p2mr_control_block(self.info, self.leaf_name)]

    def bare_stack(self):
        """Reveal the script with no witness items at all."""
        return [bytes(self.leaf.script), p2mr_control_block(self.info, self.leaf_name)]
