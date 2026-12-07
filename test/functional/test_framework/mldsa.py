#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Test-only pure-Python implementation of FIPS 204 ML-DSA (pure mode, ML-DSA-44 and ML-DSA-87).

Algorithm numbers in comments refer to FIPS 204 (August 2024). It is written for readability and
cross-checking against the C++ implementation, not for speed.

WARNING: This code is slow and trivially vulnerable to side channel attacks. Do not use for
anything but tests.
"""

import configparser
import hashlib
import json
import os
import unittest

Q = 8380417
N = 256
D = 13
ZETA = 1753


class Params:
    def __init__(self, name, k, l, eta, tau, gamma1, gamma2, omega, lam):
        self.name, self.k, self.l, self.eta, self.tau = name, k, l, eta, tau
        self.gamma1, self.gamma2, self.omega, self.lam = gamma1, gamma2, omega, lam
        self.beta = tau * eta
        self.ctilde_len = lam // 4
        self.z_bits = 1 + (gamma1 - 1).bit_length()
        self.eta_bits = (2 * eta).bit_length()
        self.pk_len = 32 + 32 * k * ((Q - 1).bit_length() - D)
        self.sk_len = 128 + 32 * ((k + l) * self.eta_bits + D * k)
        self.sig_len = self.ctilde_len + 32 * l * self.z_bits + omega + k


PARAMS = {
    "44": Params("44", k=4, l=4, eta=2, tau=39, gamma1=1 << 17, gamma2=(Q - 1) // 88, omega=80, lam=128),
    "87": Params("87", k=8, l=7, eta=2, tau=60, gamma1=1 << 19, gamma2=(Q - 1) // 32, omega=75, lam=256),
}
PARAMS_BY_PK_LEN = {p.pk_len: p for p in PARAMS.values()}
PARAMS_BY_SK_LEN = {p.sk_len: p for p in PARAMS.values()}
assert [(p.pk_len, p.sig_len) for p in PARAMS.values()] == [(1312, 2420), (2592, 4627)]


def H(data, n):
    """SHAKE256 with n output bytes."""
    return hashlib.shake_256(data).digest(n)


class XOF:
    """Incremental squeeze over hashlib's one-shot SHAKE (re-derives a longer output when exhausted)."""
    def __init__(self, shake, data, initial):
        self.shake, self.data, self.buf, self.pos = shake, data, shake(data).digest(initial), 0

    def read(self, n):
        while self.pos + n > len(self.buf):
            self.buf = self.shake(self.data).digest(2 * len(self.buf))
        out = self.buf[self.pos:self.pos + n]
        self.pos += n
        return out


def mod_pm(r, alpha):
    """r mod+- alpha: the representative in (-alpha/2, alpha/2]."""
    r %= alpha
    return r - alpha if r > alpha // 2 else r


def inf_norm(vec):
    return max(abs(mod_pm(c, Q)) for poly in vec for c in poly)


# ---- NTT (Algorithms 41, 42) ----

def _brv8(x):
    return int(f"{x:08b}"[::-1], 2)


ZETAS = [pow(ZETA, _brv8(m), Q) for m in range(256)]


def ntt(w):
    """Algorithm 41: NTT(w)."""
    w = list(w)
    m, length = 0, 128
    while length >= 1:
        for start in range(0, 256, 2 * length):
            m += 1
            z = ZETAS[m]
            for j in range(start, start + length):
                t = z * w[j + length] % Q
                w[j + length] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
        length //= 2
    return w


def ntt_inv(w):
    """Algorithm 42: NTT^-1(w)."""
    w = list(w)
    m, length = 256, 1
    while length < 256:
        for start in range(0, 256, 2 * length):
            m -= 1
            z = Q - ZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % Q
                w[j + length] = z * (t - w[j + length]) % Q
        length *= 2
    return [8347681 * c % Q for c in w]


def pointwise(a, b):
    return [x * y % Q for x, y in zip(a, b)]


def poly_add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def poly_sub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def mat_vec_ntt(A_hat, v_hat):
    """A_hat o v_hat in the NTT domain (Algorithm 48 MatrixVectorNTT)."""
    out = []
    for row in A_hat:
        acc = [0] * N
        for a, v in zip(row, v_hat):
            acc = [(x + y * z) for x, y, z in zip(acc, a, v)]
        out.append([x % Q for x in acc])
    return out


# ---- Bit packing (Algorithms 16-21) ----

def simple_bit_pack(w, b):
    """Algorithm 16: coefficients in [0, b]."""
    bits = b.bit_length()
    return sum(c << (i * bits) for i, c in enumerate(w)).to_bytes(32 * bits, "little")


def bit_pack(w, a, b):
    """Algorithm 17: coefficients in [-a, b], stored as b - w_i."""
    bits = (a + b).bit_length()
    return sum(((b - mod_pm(c, Q)) << (i * bits)) for i, c in enumerate(w)).to_bytes(32 * bits, "little")


def simple_bit_unpack(v, b):
    """Algorithm 18."""
    bits = b.bit_length()
    x, mask = int.from_bytes(v, "little"), (1 << bits) - 1
    return [(x >> (i * bits)) & mask for i in range(N)]


def bit_unpack(v, a, b):
    """Algorithm 19: returns coefficients b - packed (mod q)."""
    bits = (a + b).bit_length()
    x, mask = int.from_bytes(v, "little"), (1 << bits) - 1
    return [(b - ((x >> (i * bits)) & mask)) % Q for i in range(N)]


def hint_bit_pack(p, h):
    """Algorithm 20."""
    y = bytearray(p.omega + p.k)
    idx = 0
    for i in range(p.k):
        for j in range(N):
            if h[i][j]:
                y[idx] = j
                idx += 1
        y[p.omega + i] = idx
    return bytes(y)


def hint_bit_unpack(p, y):
    """Algorithm 21: returns None (malformed) unless indices are strictly increasing and padding is zero."""
    h = [[0] * N for _ in range(p.k)]
    idx = 0
    for i in range(p.k):
        if y[p.omega + i] < idx or y[p.omega + i] > p.omega:
            return None
        first = idx
        while idx < y[p.omega + i]:
            if idx > first and y[idx - 1] >= y[idx]:
                return None
            h[i][y[idx]] = 1
            idx += 1
    if any(y[idx:p.omega]):
        return None
    return h


# ---- Key and signature encodings (Algorithms 22-28) ----

T1_MAX = (1 << ((Q - 1).bit_length() - D)) - 1


def pk_encode(rho, t1):
    """Algorithm 22."""
    return rho + b"".join(simple_bit_pack(poly, T1_MAX) for poly in t1)


def pk_decode(p, pk):
    """Algorithm 23."""
    size = 32 * T1_MAX.bit_length()
    return pk[:32], [simple_bit_unpack(pk[32 + i * size:32 + (i + 1) * size], T1_MAX) for i in range(p.k)]


def sk_encode(p, rho, K, tr, s1, s2, t0):
    """Algorithm 24."""
    out = rho + K + tr
    out += b"".join(bit_pack(poly, p.eta, p.eta) for poly in s1 + s2)
    out += b"".join(bit_pack(poly, (1 << (D - 1)) - 1, 1 << (D - 1)) for poly in t0)
    return out


def sk_decode(p, sk):
    """Algorithm 25."""
    rho, K, tr, pos = sk[:32], sk[32:64], sk[64:128], 128
    es = 32 * p.eta_bits
    s = [bit_unpack(sk[pos + i * es:pos + (i + 1) * es], p.eta, p.eta) for i in range(p.l + p.k)]
    pos += (p.l + p.k) * es
    t0 = [bit_unpack(sk[pos + i * 32 * D:pos + (i + 1) * 32 * D], (1 << (D - 1)) - 1, 1 << (D - 1)) for i in range(p.k)]
    return rho, K, tr, s[:p.l], s[p.l:], t0


def sig_encode(p, c_tilde, z, h):
    """Algorithm 26."""
    return c_tilde + b"".join(bit_pack(poly, p.gamma1 - 1, p.gamma1) for poly in z) + hint_bit_pack(p, h)


def sig_decode(p, sig):
    """Algorithm 27."""
    c_tilde, pos, zs = sig[:p.ctilde_len], p.ctilde_len, 32 * p.z_bits
    z = [bit_unpack(sig[pos + i * zs:pos + (i + 1) * zs], p.gamma1 - 1, p.gamma1) for i in range(p.l)]
    return c_tilde, z, hint_bit_unpack(p, sig[pos + p.l * zs:])


def w1_encode(p, w1):
    """Algorithm 28."""
    return b"".join(simple_bit_pack(poly, (Q - 1) // (2 * p.gamma2) - 1) for poly in w1)


# ---- Sampling (Algorithms 29-34) ----

def sample_in_ball(p, rho):
    """Algorithm 29: the whole c_tilde (lambda/4 bytes) is absorbed."""
    xof = XOF(hashlib.shake_256, rho, 272)
    signs = int.from_bytes(xof.read(8), "little")
    c = [0] * N
    for i in range(N - p.tau, N):
        j = xof.read(1)[0]
        while j > i:
            j = xof.read(1)[0]
        c[i] = c[j]
        c[j] = Q - 1 if (signs >> (i + p.tau - N)) & 1 else 1
    return c


def rej_ntt_poly(rho):
    """Algorithm 30 (with Algorithm 14 CoeffFromThreeBytes)."""
    xof = XOF(hashlib.shake_128, rho, 840)
    a = []
    while len(a) < N:
        b = xof.read(3)
        z = b[0] | (b[1] << 8) | ((b[2] & 0x7f) << 16)
        if z < Q:
            a.append(z)
    return a


def coeff_from_half_byte(p, b):
    """Algorithm 15 (eta = 2 only)."""
    assert p.eta == 2
    return (2 - b % 5) % Q if b < 15 else None


def rej_bounded_poly(p, rho):
    """Algorithm 31."""
    xof = XOF(hashlib.shake_256, rho, 272)
    a = []
    while len(a) < N:
        z = xof.read(1)[0]
        for c in (coeff_from_half_byte(p, z & 15), coeff_from_half_byte(p, z >> 4)):
            if c is not None and len(a) < N:
                a.append(c)
    return a


def expand_a(p, rho):
    """Algorithm 32: A_hat[r][s] from rho || s || r."""
    return [[rej_ntt_poly(rho + bytes([s, r])) for s in range(p.l)] for r in range(p.k)]


def expand_s(p, rho):
    """Algorithm 33."""
    s = [rej_bounded_poly(p, rho + r.to_bytes(2, "little")) for r in range(p.l + p.k)]
    return s[:p.l], s[p.l:]


def expand_mask(p, rho, mu):
    """Algorithm 34."""
    n = 32 * p.z_bits
    return [bit_unpack(H(rho + (mu + r).to_bytes(2, "little"), n), p.gamma1 - 1, p.gamma1) for r in range(p.l)]


# ---- Rounding (Algorithms 35-40) ----

def power2round(r):
    """Algorithm 35: returns (r1, r0 mod q)."""
    r0 = mod_pm(r, 1 << D)
    return (r - r0) >> D, r0 % Q


def decompose(p, r):
    """Algorithm 36: returns (r1, r0) with r0 centered."""
    r0 = mod_pm(r, 2 * p.gamma2)
    if r - r0 == Q - 1:
        return 0, r0 - 1
    return (r - r0) // (2 * p.gamma2), r0


def high_bits(p, r):
    """Algorithm 37."""
    return decompose(p, r)[0]


def low_bits(p, r):
    """Algorithm 38."""
    return decompose(p, r)[1]


def make_hint(p, z, r):
    """Algorithm 39."""
    return int(high_bits(p, r) != high_bits(p, (r + z) % Q))


def use_hint(p, h, r):
    """Algorithm 40."""
    m = (Q - 1) // (2 * p.gamma2)
    r1, r0 = decompose(p, r)
    if h and r0 > 0:
        return (r1 + 1) % m
    if h:
        return (r1 - 1) % m
    return r1


# ---- Internal algorithms (Algorithms 6-8) ----

def keygen_internal(p, xi):
    """Algorithm 6: ML-DSA.KeyGen_internal(xi)."""
    seed = H(xi + bytes([p.k, p.l]), 128)
    rho, rho_prime, K = seed[:32], seed[32:96], seed[96:]
    A_hat = expand_a(p, rho)
    s1, s2 = expand_s(p, rho_prime)
    t = [poly_add(ntt_inv(x), y) for x, y in zip(mat_vec_ntt(A_hat, [ntt(s) for s in s1]), s2)]
    t1 = [[power2round(c)[0] for c in poly] for poly in t]
    t0 = [[power2round(c)[1] for c in poly] for poly in t]
    pk = pk_encode(rho, t1)
    tr = H(pk, 64)
    return pk, sk_encode(p, rho, K, tr, s1, s2, t0)


def sign_internal(p, sk, m_prime, rnd):
    """Algorithm 7: ML-DSA.Sign_internal(sk, M', rnd)."""
    rho, K, tr, s1, s2, t0 = sk_decode(p, sk)
    s1_hat, s2_hat, t0_hat = [ntt(x) for x in s1], [ntt(x) for x in s2], [ntt(x) for x in t0]
    A_hat = expand_a(p, rho)
    mu = H(tr + m_prime, 64)
    rho_pp = H(K + rnd + mu, 64)
    kappa = 0
    while True:
        y = expand_mask(p, rho_pp, kappa)
        kappa += p.l
        w = [ntt_inv(x) for x in mat_vec_ntt(A_hat, [ntt(x) for x in y])]
        w1 = [[high_bits(p, c) for c in poly] for poly in w]
        c_tilde = H(mu + w1_encode(p, w1), p.ctilde_len)
        c_hat = ntt(sample_in_ball(p, c_tilde))
        cs1 = [ntt_inv(pointwise(c_hat, x)) for x in s1_hat]
        cs2 = [ntt_inv(pointwise(c_hat, x)) for x in s2_hat]
        z = [poly_add(a, b) for a, b in zip(y, cs1)]
        w_cs2 = [poly_sub(a, b) for a, b in zip(w, cs2)]
        if inf_norm(z) >= p.gamma1 - p.beta:
            continue
        if max(abs(low_bits(p, c)) for poly in w_cs2 for c in poly) >= p.gamma2 - p.beta:
            continue
        ct0 = [ntt_inv(pointwise(c_hat, x)) for x in t0_hat]
        if inf_norm(ct0) >= p.gamma2:
            continue
        h = [[make_hint(p, (Q - a) % Q, (b + a) % Q) for a, b in zip(ct0_i, wi)] for ct0_i, wi in zip(ct0, w_cs2)]
        if sum(map(sum, h)) > p.omega:
            continue
        return sig_encode(p, c_tilde, z, h)


def verify_internal(p, pk, m_prime, sig):
    """Algorithm 8: ML-DSA.Verify_internal(pk, M', sigma)."""
    rho, t1 = pk_decode(p, pk)
    c_tilde, z, h = sig_decode(p, sig)
    if h is None:
        return False
    if inf_norm(z) >= p.gamma1 - p.beta:
        return False
    A_hat = expand_a(p, rho)
    tr = H(pk, 64)
    mu = H(tr + m_prime, 64)
    c_hat = ntt(sample_in_ball(p, c_tilde))
    az = mat_vec_ntt(A_hat, [ntt(x) for x in z])
    t1_hat = [ntt([(c << D) % Q for c in poly]) for poly in t1]
    w_approx = [ntt_inv(poly_sub(a, pointwise(c_hat, t))) for a, t in zip(az, t1_hat)]
    w1 = [[use_hint(p, hb, c) for hb, c in zip(hi, wi)] for hi, wi in zip(h, w_approx)]
    return H(mu + w1_encode(p, w1), p.ctilde_len) == c_tilde


# ---- External (pure) API (Algorithms 1-3) ----

def _m_prime(msg, ctx):
    return bytes([0, len(ctx)]) + ctx + msg


def keygen(seed, params):
    """Algorithm 1 with the 32-byte seed xi supplied: returns (pk, sk). params is "44" or "87"."""
    assert len(seed) == 32
    return keygen_internal(PARAMS[params], seed)


def sign(sk, msg, ctx, rnd=b"\x00" * 32):
    """Algorithm 2 (pure ML-DSA). rnd = 32 zero bytes gives the deterministic variant."""
    p = PARAMS_BY_SK_LEN[len(sk)]
    assert len(ctx) <= 255 and len(rnd) == 32
    return sign_internal(p, sk, _m_prime(msg, ctx), rnd)


def verify(pk, msg, sig, ctx):
    """Algorithm 3 (pure ML-DSA). The parameter set follows from len(pk). Never raises on bad input."""
    p = PARAMS_BY_PK_LEN.get(len(pk))
    if p is None or len(sig) != p.sig_len or len(ctx) > 255:
        return False
    return verify_internal(p, bytes(pk), _m_prime(bytes(msg), bytes(ctx)), bytes(sig))


def _kat_path():
    """Locate src/test/data/mldsa_kat.json. Build trees symlink this file on Unix (so the source tree is three levels
    up from its real path) but copy it on Windows, where the source tree is only known from test/config.ini."""
    here = os.path.dirname(os.path.realpath(__file__))
    rel = os.path.join("src", "test", "data", "mldsa_kat.json")
    config = configparser.ConfigParser()
    config.read(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "config.ini"), encoding="utf8")
    if config.has_option("environment", "SRCDIR"):
        return os.path.join(config["environment"]["SRCDIR"], rel)
    return os.path.join(here, "..", "..", "..", rel)


KAT_PATH = _kat_path()
CONTEXT = b"BTC/P2MR/MLDSA/v1"


class TestFrameworkMLDSA(unittest.TestCase):
    def test_kat_verify(self):
        """Every ACVP sigVer vector (src/test/data/mldsa_kat.json) matches its expected validity."""
        with open(KAT_PATH, encoding="utf8") as f:
            kat = json.load(f)
        for name in ("MLDSA44", "MLDSA87"):
            self.assertEqual(len(kat[name]), 15)
            for i, t in enumerate(kat[name]):
                got = verify(bytes.fromhex(t["pk"]), bytes.fromhex(t["msg"]), bytes.fromhex(t["sig"]), bytes.fromhex(t["ctx"]))
                self.assertEqual(got, t["valid"], f"{name} vector {i}")

    def test_roundtrip(self):
        msg = bytes(range(1, 33))
        for params, pk_len, sig_len in (("44", 1312, 2420), ("87", 2592, 4627)):
            pk, sk = keygen(bytes(32), params)
            self.assertEqual(len(pk), pk_len)
            sig = sign(sk, msg, CONTEXT)
            self.assertEqual(len(sig), sig_len)
            self.assertTrue(verify(pk, msg, sig, CONTEXT))
            # Deterministic with the default all-zero rnd; hedged signing differs but verifies.
            self.assertEqual(sign(sk, msg, CONTEXT), sig)
            sig_r = sign(sk, msg, CONTEXT, rnd=b"\x01" * 32)
            self.assertNotEqual(sig_r, sig)
            self.assertTrue(verify(pk, msg, sig_r, CONTEXT))
            # Wrong message, wrong context, flipped bits, bad lengths all fail (never raise).
            self.assertFalse(verify(pk, b"\xff" + msg[1:], sig, CONTEXT))
            self.assertFalse(verify(pk, msg, sig, b"other"))
            for pos in (0, sig_len // 2, sig_len - 1):
                bad = bytearray(sig)
                bad[pos] ^= 1
                self.assertFalse(verify(pk, msg, bytes(bad), CONTEXT))
            self.assertFalse(verify(pk, msg, sig[:-1], CONTEXT))
            self.assertFalse(verify(pk[:-1], msg, sig, CONTEXT))
            self.assertFalse(verify(pk, msg, sig, bytes(256)))
