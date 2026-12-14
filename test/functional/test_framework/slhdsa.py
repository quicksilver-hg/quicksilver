#!/usr/bin/env python3
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Pure-Python SLH-DSA-SHA2-128s (FIPS 205, August 2024), for tests only.

Slow and not constant-time: never use it to protect real funds.
It mirrors src/crypto/slhdsa (the same parameter set and encodings):
    public key  PK = PK.seed || PK.root                       (32 bytes)
    secret key  SK = SK.seed || SK.prf || PK.seed || PK.root  (64 bytes)
    signature  SIG = R || SIG_FORS || SIG_HT                  (7,856 bytes)
Only hashlib and hmac are used.
"""

import configparser
import hashlib
import hmac
import json
import os
import unittest

# SLH-DSA-SHA2-128s parameters (FIPS 205, Table 2).
N = 16
H = 63
D = 7
HP = 9          # h' = h / d
A = 12
K = 14
LG_W = 4
W = 1 << LG_W
M = 30
LEN1 = 8 * N // LG_W        # 32
LEN2 = 3                    # floor(log2(LEN1 * (W - 1)) / LG_W) + 1
LEN = LEN1 + LEN2           # 35

PUBLIC_KEY_SIZE = 2 * N
SECRET_KEY_SIZE = 4 * N
SEED_SIZE = 3 * N
SIGNATURE_SIZE = N + K * (A + 1) * N + (H + D * LEN) * N
assert SIGNATURE_SIZE == 7856

# Address types (FIPS 205, section 4.2).
WOTS_HASH = 0
WOTS_PK = 1
TREE = 2
FORS_TREE = 3
FORS_ROOTS = 4
WOTS_PRF = 5
FORS_PRF = 6


class _Adrs:
    """The 32-byte address, kept as fields; c() gives the 22-byte compressed form used with SHA2."""
    __slots__ = ("layer", "tree", "type", "w1", "w2", "w3")

    def __init__(self):
        self.layer = 0
        self.tree = 0
        self.type = 0
        self.w1 = 0   # key pair address
        self.w2 = 0   # chain address / tree height
        self.w3 = 0   # hash address / tree index

    def copy(self):
        a = _Adrs()
        a.layer, a.tree, a.type, a.w1, a.w2, a.w3 = self.layer, self.tree, self.type, self.w1, self.w2, self.w3
        return a

    def set_type_and_clear(self, t):
        self.type = t
        self.w1 = self.w2 = self.w3 = 0

    def prefix(self):
        """The first 14 bytes of ADRSc: layer, tree (low 8 bytes), type, key pair."""
        return bytes([self.layer]) + self.tree.to_bytes(8, "big") + bytes([self.type]) + self.w1.to_bytes(4, "big")

    def c(self):
        return self.prefix() + self.w2.to_bytes(4, "big") + self.w3.to_bytes(4, "big")


class _Ctx:
    """Per-key hashing context: SHA-256 with PK.seed || toByte(0, 64 - n) already absorbed."""

    def __init__(self, pk_seed):
        assert len(pk_seed) == N
        self.pk_seed = pk_seed
        self.base = hashlib.sha256(pk_seed + bytes(64 - N))

    def thash(self, adrs_c, m):
        """F, H and T_l: Trunc_n(SHA-256(PK.seed || toByte(0, 64 - n) || ADRSc || M))."""
        h = self.base.copy()
        h.update(adrs_c)
        h.update(m)
        return h.digest()[:N]


def _prf(ctx, sk_seed, adrs):
    return ctx.thash(adrs.c(), sk_seed)


def _prf_msg(sk_prf, opt_rand, msg):
    return hmac.new(sk_prf, opt_rand + msg, hashlib.sha256).digest()[:N]


def _mgf1_sha256(seed, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha256(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def _h_msg(r, pk_seed, pk_root, msg):
    return _mgf1_sha256(r + pk_seed + hashlib.sha256(r + pk_seed + pk_root + msg).digest(), M)


def _base_2b(x, b, out_len):
    out = []
    pos = 0
    bits = 0
    total = 0
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) | x[pos]
            pos += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & ((1 << b) - 1))
    return out


# --- WOTS+ (FIPS 205, section 5) ---

def _chain(ctx, x, start, steps, prefix_c, chain_addr):
    pre = prefix_c + chain_addr.to_bytes(4, "big")
    for j in range(start, start + steps):
        x = ctx.thash(pre + j.to_bytes(4, "big"), x)
    return x


def _wots_msg(m):
    msg = _base_2b(m, LG_W, LEN1)
    csum = sum(W - 1 - v for v in msg)
    csum <<= (8 - ((LEN2 * LG_W) % 8)) % 8
    return msg + _base_2b(csum.to_bytes((LEN2 * LG_W + 7) // 8, "big"), LG_W, LEN2)


def _wots_sk(ctx, sk_seed, adrs, i):
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(WOTS_PRF)
    sk_adrs.w1 = adrs.w1
    sk_adrs.w2 = i
    return _prf(ctx, sk_seed, sk_adrs)


def _wots_pk_compress(ctx, adrs, tmp):
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(WOTS_PK)
    pk_adrs.w1 = adrs.w1
    return ctx.thash(pk_adrs.c(), b"".join(tmp))


def _wots_pkgen(ctx, sk_seed, adrs):
    prefix_c = adrs.prefix()
    tmp = [_chain(ctx, _wots_sk(ctx, sk_seed, adrs, i), 0, W - 1, prefix_c, i) for i in range(LEN)]
    return _wots_pk_compress(ctx, adrs, tmp)


def _wots_sign(ctx, m, sk_seed, adrs):
    prefix_c = adrs.prefix()
    msg = _wots_msg(m)
    return b"".join(_chain(ctx, _wots_sk(ctx, sk_seed, adrs, i), 0, msg[i], prefix_c, i) for i in range(LEN))


def _wots_pk_from_sig(ctx, sig, m, adrs):
    prefix_c = adrs.prefix()
    msg = _wots_msg(m)
    tmp = [_chain(ctx, sig[i * N:(i + 1) * N], msg[i], W - 1 - msg[i], prefix_c, i) for i in range(LEN)]
    return _wots_pk_compress(ctx, adrs, tmp)


# --- XMSS (FIPS 205, section 6) ---

def _xmss_tree(ctx, sk_seed, adrs):
    """All levels of one XMSS tree: levels[z][i] is node i at height z."""
    leaves = []
    for i in range(1 << HP):
        leaf_adrs = adrs.copy()
        leaf_adrs.set_type_and_clear(WOTS_HASH)
        leaf_adrs.w1 = i
        leaves.append(_wots_pkgen(ctx, sk_seed, leaf_adrs))
    levels = [leaves]
    node_adrs = adrs.copy()
    node_adrs.set_type_and_clear(TREE)
    for z in range(1, HP + 1):
        below = levels[-1]
        node_adrs.w2 = z
        level = []
        for i in range(len(below) // 2):
            node_adrs.w3 = i
            level.append(ctx.thash(node_adrs.c(), below[2 * i] + below[2 * i + 1]))
        levels.append(level)
    return levels


def _xmss_sign(ctx, m, sk_seed, idx, adrs):
    """Returns (SIG_XMSS, root of this tree)."""
    levels = _xmss_tree(ctx, sk_seed, adrs)
    auth = b"".join(levels[j][(idx >> j) ^ 1] for j in range(HP))
    wots_adrs = adrs.copy()
    wots_adrs.set_type_and_clear(WOTS_HASH)
    wots_adrs.w1 = idx
    return _wots_sign(ctx, m, sk_seed, wots_adrs) + auth, levels[HP][0]


def _xmss_pk_from_sig(ctx, idx, sig_xmss, m, adrs):
    adrs = adrs.copy()
    adrs.set_type_and_clear(WOTS_HASH)
    adrs.w1 = idx
    node = _wots_pk_from_sig(ctx, sig_xmss[:LEN * N], m, adrs)
    auth = sig_xmss[LEN * N:]
    adrs.set_type_and_clear(TREE)
    adrs.w3 = idx
    for k in range(HP):
        adrs.w2 = k + 1
        a_k = auth[k * N:(k + 1) * N]
        if (idx >> k) % 2 == 0:
            adrs.w3 = adrs.w3 // 2
            node = ctx.thash(adrs.c(), node + a_k)
        else:
            adrs.w3 = (adrs.w3 - 1) // 2
            node = ctx.thash(adrs.c(), a_k + node)
    return node


# --- Hypertree (FIPS 205, section 7) ---

def _ht_sign(ctx, m, sk_seed, idx_tree, idx_leaf):
    adrs = _Adrs()
    adrs.tree = idx_tree
    sig_tmp, root = _xmss_sign(ctx, m, sk_seed, idx_leaf, adrs)
    sig_ht = sig_tmp
    for j in range(1, D):
        idx_leaf = idx_tree % (1 << HP)
        idx_tree >>= HP
        adrs.layer = j
        adrs.tree = idx_tree
        sig_tmp, root = _xmss_sign(ctx, root, sk_seed, idx_leaf, adrs)
        sig_ht += sig_tmp
    return sig_ht


def _ht_verify(ctx, m, sig_ht, idx_tree, idx_leaf, pk_root):
    xmss_size = (HP + LEN) * N
    adrs = _Adrs()
    adrs.tree = idx_tree
    node = _xmss_pk_from_sig(ctx, idx_leaf, sig_ht[:xmss_size], m, adrs)
    for j in range(1, D):
        idx_leaf = idx_tree % (1 << HP)
        idx_tree >>= HP
        adrs.layer = j
        adrs.tree = idx_tree
        node = _xmss_pk_from_sig(ctx, idx_leaf, sig_ht[j * xmss_size:(j + 1) * xmss_size], node, adrs)
    return node == pk_root


# --- FORS (FIPS 205, section 8) ---

def _fors_sk(ctx, sk_seed, adrs, idx):
    sk_adrs = adrs.copy()
    sk_adrs.set_type_and_clear(FORS_PRF)
    sk_adrs.w1 = adrs.w1
    sk_adrs.w3 = idx
    return _prf(ctx, sk_seed, sk_adrs)


def _fors_sign(ctx, md, sk_seed, adrs):
    indices = _base_2b(md, A, K)
    sig = b""
    node_adrs = adrs.copy()
    for i in range(K):
        base = i << A
        # Leaves of tree i, then every level up to its root.
        node_adrs.w2 = 0
        leaves = []
        for j in range(1 << A):
            node_adrs.w3 = base + j
            leaves.append(ctx.thash(node_adrs.c(), _fors_sk(ctx, sk_seed, adrs, base + j)))
        levels = [leaves]
        for z in range(1, A):
            below = levels[-1]
            node_adrs.w2 = z
            level = []
            offset = i << (A - z)
            for t in range(len(below) // 2):
                node_adrs.w3 = offset + t
                level.append(ctx.thash(node_adrs.c(), below[2 * t] + below[2 * t + 1]))
            levels.append(level)
        sig += _fors_sk(ctx, sk_seed, adrs, base + indices[i])
        sig += b"".join(levels[j][(indices[i] >> j) ^ 1] for j in range(A))
    return sig


def _fors_pk_from_sig(ctx, sig_fors, md, adrs):
    indices = _base_2b(md, A, K)
    adrs = adrs.copy()
    roots = []
    for i in range(K):
        part = sig_fors[i * (A + 1) * N:(i + 1) * (A + 1) * N]
        sk = part[:N]
        auth = part[N:]
        adrs.w2 = 0
        adrs.w3 = (i << A) + indices[i]
        node = ctx.thash(adrs.c(), sk)
        for j in range(A):
            adrs.w2 = j + 1
            a_j = auth[j * N:(j + 1) * N]
            if (indices[i] >> j) % 2 == 0:
                adrs.w3 = adrs.w3 // 2
                node = ctx.thash(adrs.c(), node + a_j)
            else:
                adrs.w3 = (adrs.w3 - 1) // 2
                node = ctx.thash(adrs.c(), a_j + node)
        roots.append(node)
    pk_adrs = adrs.copy()
    pk_adrs.set_type_and_clear(FORS_ROOTS)
    pk_adrs.w1 = adrs.w1
    return ctx.thash(pk_adrs.c(), b"".join(roots))


# --- SLH-DSA (FIPS 205, sections 9 and 10) ---

def _split_digest(digest):
    md_len = (K * A + 7) // 8                    # 21
    tree_len = (H - H // D + 7) // 8             # 7
    leaf_len = (H // D + 7) // 8                 # 2
    md = digest[:md_len]
    idx_tree = int.from_bytes(digest[md_len:md_len + tree_len], "big") % (1 << (H - H // D))
    idx_leaf = int.from_bytes(digest[md_len + tree_len:md_len + tree_len + leaf_len], "big") % (1 << (H // D))
    return md, idx_tree, idx_leaf


def keygen(seed):
    """slh_keygen_internal: seed = SK.seed || SK.prf || PK.seed (48 bytes). Returns (pk, sk)."""
    assert len(seed) == SEED_SIZE
    sk_seed, sk_prf, pk_seed = seed[:N], seed[N:2 * N], seed[2 * N:]
    ctx = _Ctx(pk_seed)
    adrs = _Adrs()
    adrs.layer = D - 1
    pk_root = _xmss_tree(ctx, sk_seed, adrs)[HP][0]
    pk = pk_seed + pk_root
    return pk, sk_seed + sk_prf + pk


def sign_internal(sk, msg, addrnd=None):
    """slh_sign_internal. addrnd None: deterministic (opt_rand = PK.seed)."""
    assert len(sk) == SECRET_KEY_SIZE
    sk_seed, sk_prf, pk_seed, pk_root = sk[:N], sk[N:2 * N], sk[2 * N:3 * N], sk[3 * N:]
    opt_rand = pk_seed if addrnd is None else addrnd
    assert len(opt_rand) == N
    ctx = _Ctx(pk_seed)
    r = _prf_msg(sk_prf, opt_rand, msg)
    md, idx_tree, idx_leaf = _split_digest(_h_msg(r, pk_seed, pk_root, msg))
    adrs = _Adrs()
    adrs.tree = idx_tree
    adrs.set_type_and_clear(FORS_TREE)
    adrs.w1 = idx_leaf
    sig_fors = _fors_sign(ctx, md, sk_seed, adrs)
    pk_fors = _fors_pk_from_sig(ctx, sig_fors, md, adrs)
    sig = r + sig_fors + _ht_sign(ctx, pk_fors, sk_seed, idx_tree, idx_leaf)
    assert len(sig) == SIGNATURE_SIZE
    return sig


def verify_internal(pk, msg, sig):
    """slh_verify_internal."""
    if len(pk) != PUBLIC_KEY_SIZE or len(sig) != SIGNATURE_SIZE:
        return False
    pk_seed, pk_root = pk[:N], pk[N:]
    ctx = _Ctx(pk_seed)
    r = sig[:N]
    fors_size = K * (A + 1) * N
    sig_fors = sig[N:N + fors_size]
    sig_ht = sig[N + fors_size:]
    md, idx_tree, idx_leaf = _split_digest(_h_msg(r, pk_seed, pk_root, msg))
    adrs = _Adrs()
    adrs.tree = idx_tree
    adrs.set_type_and_clear(FORS_TREE)
    adrs.w1 = idx_leaf
    pk_fors = _fors_pk_from_sig(ctx, sig_fors, md, adrs)
    return _ht_verify(ctx, pk_fors, sig_ht, idx_tree, idx_leaf, pk_root)


def _pure_message(msg, ctx):
    assert len(ctx) <= 255
    return bytes([0, len(ctx)]) + ctx + msg


def sign(sk, msg, ctx=b"", addrnd=None):
    """slh_sign, pure interface: signs 0x00 || len(ctx) || ctx || msg."""
    return sign_internal(sk, _pure_message(msg, ctx), addrnd)


def verify(pk, msg, sig, ctx=b""):
    """slh_verify, pure interface."""
    if len(ctx) > 255:
        return False
    return verify_internal(pk, _pure_message(msg, ctx), sig)


class TestFrameworkSLHDSA(unittest.TestCase):
    """Checks against the NIST ACVP subset that src/test/slhdsa_tests.cpp uses."""

    @classmethod
    def setUpClass(cls):
        # The vectors live in the source tree. Where the functional tests are symlinks the
        # module loads from there; where they are copies (Windows) it loads from the build
        # tree, and the build's config.ini names the source tree.
        here = os.path.dirname(os.path.realpath(__file__))
        srcdir = os.path.join(here, "..", "..", "..")
        config_path = os.path.join(here, "..", "..", "config.ini")
        if os.path.exists(config_path):
            config = configparser.ConfigParser()
            config.read(config_path, encoding="utf8")
            srcdir = config["environment"]["SRCDIR"]
        path = os.path.join(srcdir, "src", "test", "data", "slhdsa_sha2_128s.json")
        with open(path, encoding="utf8") as f:
            cls.vectors = [v for v in json.load(f) if isinstance(v, dict)]

    def of_type(self, kind):
        return [v for v in self.vectors if v["type"] == kind]

    def test_keygen(self):
        # Each key generation builds a full XMSS tree (about a second in Python); two cases suffice
        # next to the C++ suite, which runs all of them.
        cases = self.of_type("keyGen")
        self.assertEqual(len(cases), 10)
        for v in cases[:2]:
            seed = bytes.fromhex(v["sk_seed"] + v["sk_prf"] + v["pk_seed"])
            pk, sk = keygen(seed)
            self.assertEqual(pk.hex().upper(), v["pk"].upper())
            self.assertEqual(sk.hex().upper(), v["sk"].upper())

    def test_siggen(self):
        # One pure deterministic, one pure hedged and one internal case, each by its signature hash.
        cases = self.of_type("sigGen")
        self.assertEqual(len(cases), 17)
        picks = [
            next(v for v in cases if v["interface"] == "external" and v["deterministic"]),
            next(v for v in cases if v["interface"] == "external" and not v["deterministic"]),
            next(v for v in cases if v["interface"] == "internal"),
        ]
        for v in picks:
            sk = bytes.fromhex(v["sk"])
            pk = bytes.fromhex(v["pk"])
            msg = bytes.fromhex(v["msg"])
            addrnd = bytes.fromhex(v["addrnd"]) if v["addrnd"] else None
            if v["interface"] == "external":
                ctx = bytes.fromhex(v["ctx"])
                sig = sign(sk, msg, ctx, addrnd)
                self.assertTrue(verify(pk, msg, sig, ctx))
            else:
                sig = sign_internal(sk, msg, addrnd)
                self.assertTrue(verify_internal(pk, msg, sig))
            self.assertEqual(hashlib.sha256(sig).hexdigest(), v["sig_sha256"].lower(), f"tcId {v['tcId']}")

    def test_sigver(self):
        cases = self.of_type("sigVer")
        self.assertEqual(len(cases), 12)
        for v in cases:
            pk = bytes.fromhex(v["pk"])
            msg = bytes.fromhex(v["msg"])
            sig = bytes.fromhex(v["sig"])
            if v["interface"] == "external":
                result = verify(pk, msg, sig, bytes.fromhex(v["ctx"]))
            else:
                result = verify_internal(pk, msg, sig)
            self.assertEqual(result, v["valid"], f"tcId {v['tcId']} ({v['reason']})")

    def test_wrong_sizes(self):
        pk, sk = keygen(bytes(range(SEED_SIZE)))
        sig = sign(sk, b"msg")
        self.assertTrue(verify(pk, b"msg", sig))
        self.assertFalse(verify(pk, b"msh", sig))
        self.assertFalse(verify(pk, b"msg", sig, b"ctx"))
        self.assertFalse(verify(pk, b"msg", sig[:-1]))
        self.assertFalse(verify(pk[:-1], b"msg", sig))
