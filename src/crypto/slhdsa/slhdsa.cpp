// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// SLH-DSA-SHA2-128s, written from FIPS 205 (August 2024). Algorithm numbers in
// the comments refer to that document. Hash functions are the SHA2 instance for
// security category 1 (FIPS 205 section 11.2.1): PRF, F, H and T_l are
// SHA-256 with the PK.seed block precomputed, H_msg is MGF1-SHA-256, PRF_msg is
// HMAC-SHA-256.

#include <crypto/slhdsa/slhdsa.h>

#include <crypto/common.h>
#include <crypto/hmac_sha256.h>
#include <crypto/sha256.h>
#include <support/cleanse.h>

#include <cstdint>
#include <cstring>

namespace slhdsa {
namespace {

// Parameter set SLH-DSA-SHA2-128s (FIPS 205 Table 2).
constexpr unsigned H_FULL = 63; // h: total hypertree height
constexpr unsigned D = 7;       // d: hypertree layers
constexpr unsigned HP = 9;      // h': XMSS tree height
constexpr unsigned A = 12;      // a: FORS tree height
constexpr unsigned K = 14;      // k: FORS trees
constexpr unsigned LG_W = 4;
constexpr unsigned W = 1u << LG_W;
constexpr unsigned M_LEN = 30; // m: H_msg output bytes
constexpr unsigned LEN1 = 8 * N / LG_W;  // 32
constexpr unsigned LEN2 = 3;             // floor(log2(LEN1 * (W - 1)) / LG_W) + 1
constexpr unsigned LEN = LEN1 + LEN2;    // 35
static_assert(H_FULL == HP * D);
static_assert(LEN1 == 32);

constexpr size_t WOTS_SIG_SIZE = LEN * N;                     // 560
constexpr size_t XMSS_SIG_SIZE = WOTS_SIG_SIZE + HP * N;      // 704
constexpr size_t HT_SIG_SIZE = D * XMSS_SIG_SIZE;             // 4928
constexpr size_t FORS_TREE_SIG_SIZE = (A + 1) * N;            // 208
constexpr size_t FORS_SIG_SIZE = K * FORS_TREE_SIG_SIZE;      // 2912
static_assert(N + FORS_SIG_SIZE + HT_SIG_SIZE == SIGNATURE_SIZE);

constexpr size_t MD_SIZE = (K * A + 7) / 8;                   // 21
constexpr size_t TREE_IDX_SIZE = (H_FULL - HP + 7) / 8;       // 7
constexpr size_t LEAF_IDX_SIZE = (HP + 7) / 8;                // 2
static_assert(MD_SIZE + TREE_IDX_SIZE + LEAF_IDX_SIZE == M_LEN);

constexpr size_t SHA256_BLOCK = 64;

/** Address types (FIPS 205 section 4.2). */
enum AdrsType : unsigned char {
    WOTS_HASH = 0,
    WOTS_PK = 1,
    TREE = 2,
    FORS_TREE = 3,
    FORS_ROOTS = 4,
    WOTS_PRF = 5,
    FORS_PRF = 6,
};

/** An ADRS held directly in its 22-byte compressed form ADRSc (FIPS 205 section 11.2):
 *  layer (1) || tree address low 8 bytes (8) || type (1) || three 4-byte words (12). */
class Adrs
{
    unsigned char m_c[22]{};

public:
    static constexpr size_t SIZE = 22;
    const unsigned char* data() const { return m_c; }

    void SetLayer(uint32_t layer) { m_c[0] = static_cast<unsigned char>(layer); }
    void SetTree(uint64_t tree) { WriteBE64(m_c + 1, tree); }
    void SetTypeAndClear(AdrsType type)
    {
        m_c[9] = type;
        std::memset(m_c + 10, 0, 12);
    }
    void SetKeyPair(uint32_t i) { WriteBE32(m_c + 10, i); }
    uint32_t GetKeyPair() const { return ReadBE32(m_c + 10); }
    void SetChain(uint32_t i) { WriteBE32(m_c + 14, i); }
    void SetTreeHeight(uint32_t z) { WriteBE32(m_c + 14, z); }
    void SetHash(uint32_t i) { WriteBE32(m_c + 18, i); }
    void SetTreeIndex(uint32_t i) { WriteBE32(m_c + 18, i); }
};

/** Up to three message pieces, hashed in order: M' = header || ctx || msg for the pure
 *  interface, or just msg for the internal one. Avoids copying the message. */
struct MsgParts {
    std::span<const unsigned char> header;
    std::span<const unsigned char> ctx;
    std::span<const unsigned char> msg;
};

/** Algorithm 4: base_2b, for b <= 12. */
template <unsigned B>
void Base2b(const unsigned char* x, unsigned out_len, unsigned* out)
{
    static_assert(B >= 1 && B <= 16);
    size_t in = 0;
    unsigned bits = 0;
    uint32_t total = 0;
    for (unsigned o = 0; o < out_len; ++o) {
        while (bits < B) {
            total = (total << 8) | x[in++];
            bits += 8;
        }
        bits -= B;
        out[o] = (total >> bits) & ((1u << B) - 1);
        total &= (1u << bits) - 1;
    }
}

/** WOTS+ base-w digits of a 16-byte message plus checksum (Algorithms 7 and 8, first steps). */
void WotsDigits(const unsigned char* msg, unsigned out[LEN])
{
    Base2b<LG_W>(msg, LEN1, out);
    unsigned csum = 0;
    for (unsigned i = 0; i < LEN1; ++i) csum += W - 1 - out[i];
    csum <<= (8 - ((LEN2 * LG_W) % 8)) % 8;
    const unsigned char csum_bytes[2] = {static_cast<unsigned char>(csum >> 8), static_cast<unsigned char>(csum)};
    static_assert((LEN2 * LG_W + 7) / 8 == sizeof(csum_bytes));
    Base2b<LG_W>(csum_bytes, LEN2, out + LEN1);
}

/** The keyed hash functions, with SHA-256(PK.seed || toByte(0, 64 - n)) precomputed. */
class Context
{
    CSHA256 m_seeded;
    unsigned char m_sk_seed[N]{};

public:
    Context(const unsigned char* pk_seed, const unsigned char* sk_seed)
    {
        unsigned char block[SHA256_BLOCK]{};
        std::memcpy(block, pk_seed, N);
        m_seeded.Write(block, sizeof(block));
        if (sk_seed) std::memcpy(m_sk_seed, sk_seed, N);
    }
    ~Context() { memory_cleanse(m_sk_seed, sizeof(m_sk_seed)); }
    Context(const Context&) = delete;
    Context& operator=(const Context&) = delete;

    /** F, H and T_l: Trunc_n(SHA-256(PK.seed || toByte(0, 64 - n) || ADRSc || in)). in may alias out. */
    void Thash(unsigned char* out, const Adrs& adrs, const unsigned char* in, size_t inlen) const
    {
        CSHA256 hasher = m_seeded;
        unsigned char full[CSHA256::OUTPUT_SIZE];
        hasher.Write(adrs.data(), Adrs::SIZE).Write(in, inlen).Finalize(full);
        std::memcpy(out, full, N);
    }

    /** PRF: Trunc_n(SHA-256(PK.seed || toByte(0, 64 - n) || ADRSc || SK.seed)). */
    void Prf(unsigned char* out, const Adrs& adrs) const
    {
        CSHA256 hasher = m_seeded;
        unsigned char full[CSHA256::OUTPUT_SIZE];
        hasher.Write(adrs.data(), Adrs::SIZE).Write(m_sk_seed, N).Finalize(full);
        std::memcpy(out, full, N);
        memory_cleanse(full, sizeof(full));
        memory_cleanse(&hasher, sizeof(hasher));
    }

    /** Algorithm 5: chain. */
    void Chain(unsigned char* x, unsigned start, unsigned steps, Adrs& adrs) const
    {
        for (unsigned j = start; j < start + steps; ++j) {
            adrs.SetHash(j);
            Thash(x, adrs, x, N);
        }
    }

    /** Algorithm 6: wots_pkGen. adrs has type WOTS_HASH and the key pair address set. */
    void WotsPkGen(unsigned char* out, Adrs& adrs) const
    {
        Adrs sk_adrs = adrs;
        sk_adrs.SetTypeAndClear(WOTS_PRF);
        sk_adrs.SetKeyPair(adrs.GetKeyPair());
        unsigned char tmp[LEN * N];
        for (unsigned i = 0; i < LEN; ++i) {
            sk_adrs.SetChain(i);
            Prf(tmp + i * N, sk_adrs);
            adrs.SetChain(i);
            Chain(tmp + i * N, 0, W - 1, adrs);
        }
        Adrs pk_adrs = adrs;
        pk_adrs.SetTypeAndClear(WOTS_PK);
        pk_adrs.SetKeyPair(adrs.GetKeyPair());
        Thash(out, pk_adrs, tmp, sizeof(tmp));
    }

    /** Algorithm 7: wots_sign. */
    void WotsSign(unsigned char* sig, const unsigned char* msg, Adrs& adrs) const
    {
        unsigned digits[LEN];
        WotsDigits(msg, digits);
        Adrs sk_adrs = adrs;
        sk_adrs.SetTypeAndClear(WOTS_PRF);
        sk_adrs.SetKeyPair(adrs.GetKeyPair());
        for (unsigned i = 0; i < LEN; ++i) {
            sk_adrs.SetChain(i);
            Prf(sig + i * N, sk_adrs);
            adrs.SetChain(i);
            Chain(sig + i * N, 0, digits[i], adrs);
        }
    }

    /** Algorithm 8: wots_pkFromSig. */
    void WotsPkFromSig(unsigned char* out, const unsigned char* sig, const unsigned char* msg, Adrs& adrs) const
    {
        unsigned digits[LEN];
        WotsDigits(msg, digits);
        unsigned char tmp[LEN * N];
        std::memcpy(tmp, sig, sizeof(tmp));
        for (unsigned i = 0; i < LEN; ++i) {
            adrs.SetChain(i);
            Chain(tmp + i * N, digits[i], W - 1 - digits[i], adrs);
        }
        Adrs pk_adrs = adrs;
        pk_adrs.SetTypeAndClear(WOTS_PK);
        pk_adrs.SetKeyPair(adrs.GetKeyPair());
        Thash(out, pk_adrs, tmp, sizeof(tmp));
    }

    /** Algorithm 9: xmss_node. */
    void XmssNode(unsigned char* out, uint32_t i, unsigned z, Adrs& adrs) const
    {
        if (z == 0) {
            adrs.SetTypeAndClear(WOTS_HASH);
            adrs.SetKeyPair(i);
            WotsPkGen(out, adrs);
            return;
        }
        unsigned char lr[2 * N];
        XmssNode(lr, 2 * i, z - 1, adrs);
        XmssNode(lr + N, 2 * i + 1, z - 1, adrs);
        adrs.SetTypeAndClear(TREE);
        adrs.SetTreeHeight(z);
        adrs.SetTreeIndex(i);
        Thash(out, adrs, lr, sizeof(lr));
    }

    /** Algorithm 10: xmss_sign. sig receives XMSS_SIG_SIZE bytes. */
    void XmssSign(unsigned char* sig, const unsigned char* msg, uint32_t idx, Adrs& adrs) const
    {
        for (unsigned j = 0; j < HP; ++j) {
            const uint32_t k = (idx >> j) ^ 1;
            XmssNode(sig + WOTS_SIG_SIZE + j * N, k, j, adrs);
        }
        adrs.SetTypeAndClear(WOTS_HASH);
        adrs.SetKeyPair(idx);
        WotsSign(sig, msg, adrs);
    }

    /** Algorithm 11: xmss_pkFromSig. out may alias msg. */
    void XmssPkFromSig(unsigned char* out, uint32_t idx, const unsigned char* sig, const unsigned char* msg, Adrs& adrs) const
    {
        adrs.SetTypeAndClear(WOTS_HASH);
        adrs.SetKeyPair(idx);
        unsigned char node[N];
        WotsPkFromSig(node, sig, msg, adrs);
        adrs.SetTypeAndClear(TREE);
        const unsigned char* auth = sig + WOTS_SIG_SIZE;
        unsigned char buf[2 * N];
        for (unsigned k = 0; k < HP; ++k) {
            adrs.SetTreeHeight(k + 1);
            adrs.SetTreeIndex(idx >> (k + 1));
            if (((idx >> k) & 1) == 0) {
                std::memcpy(buf, node, N);
                std::memcpy(buf + N, auth + k * N, N);
            } else {
                std::memcpy(buf, auth + k * N, N);
                std::memcpy(buf + N, node, N);
            }
            Thash(node, adrs, buf, sizeof(buf));
        }
        std::memcpy(out, node, N);
    }

    /** Algorithm 12: ht_sign. sig receives HT_SIG_SIZE bytes. */
    void HtSign(unsigned char* sig, const unsigned char* msg, uint64_t idx_tree, uint32_t idx_leaf) const
    {
        Adrs adrs;
        adrs.SetTree(idx_tree);
        XmssSign(sig, msg, idx_leaf, adrs);
        unsigned char root[N];
        XmssPkFromSig(root, idx_leaf, sig, msg, adrs);
        for (unsigned j = 1; j < D; ++j) {
            idx_leaf = static_cast<uint32_t>(idx_tree & ((1u << HP) - 1));
            idx_tree >>= HP;
            adrs.SetLayer(j);
            adrs.SetTree(idx_tree);
            unsigned char* layer_sig = sig + j * XMSS_SIG_SIZE;
            XmssSign(layer_sig, root, idx_leaf, adrs);
            if (j < D - 1) XmssPkFromSig(root, idx_leaf, layer_sig, root, adrs);
        }
    }

    /** Algorithm 13: ht_verify. */
    bool HtVerify(const unsigned char* msg, const unsigned char* sig, uint64_t idx_tree, uint32_t idx_leaf, const unsigned char* pk_root) const
    {
        Adrs adrs;
        adrs.SetTree(idx_tree);
        unsigned char node[N];
        XmssPkFromSig(node, idx_leaf, sig, msg, adrs);
        for (unsigned j = 1; j < D; ++j) {
            idx_leaf = static_cast<uint32_t>(idx_tree & ((1u << HP) - 1));
            idx_tree >>= HP;
            adrs.SetLayer(j);
            adrs.SetTree(idx_tree);
            XmssPkFromSig(node, idx_leaf, sig + j * XMSS_SIG_SIZE, node, adrs);
        }
        return std::memcmp(node, pk_root, N) == 0;
    }

    /** Algorithm 14: fors_skGen. */
    void ForsSkGen(unsigned char* out, const Adrs& adrs, uint32_t idx) const
    {
        Adrs sk_adrs = adrs;
        sk_adrs.SetTypeAndClear(FORS_PRF);
        sk_adrs.SetKeyPair(adrs.GetKeyPair());
        sk_adrs.SetTreeIndex(idx);
        Prf(out, sk_adrs);
    }

    /** Algorithm 15: fors_node. */
    void ForsNode(unsigned char* out, uint32_t i, unsigned z, Adrs& adrs) const
    {
        if (z == 0) {
            unsigned char sk[N];
            ForsSkGen(sk, adrs, i);
            adrs.SetTreeHeight(0);
            adrs.SetTreeIndex(i);
            Thash(out, adrs, sk, N);
            memory_cleanse(sk, sizeof(sk));
            return;
        }
        unsigned char lr[2 * N];
        ForsNode(lr, 2 * i, z - 1, adrs);
        ForsNode(lr + N, 2 * i + 1, z - 1, adrs);
        adrs.SetTreeHeight(z);
        adrs.SetTreeIndex(i);
        Thash(out, adrs, lr, sizeof(lr));
    }

    /** Algorithm 16: fors_sign. sig receives FORS_SIG_SIZE bytes. */
    void ForsSign(unsigned char* sig, const unsigned char* md, Adrs& adrs) const
    {
        unsigned indices[K];
        Base2b<A>(md, K, indices);
        for (unsigned i = 0; i < K; ++i) {
            unsigned char* tree_sig = sig + i * FORS_TREE_SIG_SIZE;
            ForsSkGen(tree_sig, adrs, (i << A) + indices[i]);
            for (unsigned j = 0; j < A; ++j) {
                const uint32_t s = (indices[i] >> j) ^ 1;
                ForsNode(tree_sig + N + j * N, (i << (A - j)) + s, j, adrs);
            }
        }
    }

    /** Algorithm 17: fors_pkFromSig. */
    void ForsPkFromSig(unsigned char* out, const unsigned char* sig, const unsigned char* md, Adrs& adrs) const
    {
        unsigned indices[K];
        Base2b<A>(md, K, indices);
        unsigned char roots[K * N];
        unsigned char buf[2 * N];
        for (unsigned i = 0; i < K; ++i) {
            const unsigned char* sk = sig + i * FORS_TREE_SIG_SIZE;
            const unsigned char* auth = sk + N;
            const uint32_t idx = (i << A) + indices[i];
            unsigned char* node = roots + i * N;
            adrs.SetTreeHeight(0);
            adrs.SetTreeIndex(idx);
            Thash(node, adrs, sk, N);
            for (unsigned j = 0; j < A; ++j) {
                adrs.SetTreeHeight(j + 1);
                adrs.SetTreeIndex(idx >> (j + 1));
                if (((indices[i] >> j) & 1) == 0) {
                    std::memcpy(buf, node, N);
                    std::memcpy(buf + N, auth + j * N, N);
                } else {
                    std::memcpy(buf, auth + j * N, N);
                    std::memcpy(buf + N, node, N);
                }
                Thash(node, adrs, buf, sizeof(buf));
            }
        }
        Adrs pk_adrs = adrs;
        pk_adrs.SetTypeAndClear(FORS_ROOTS);
        pk_adrs.SetKeyPair(adrs.GetKeyPair());
        Thash(out, pk_adrs, roots, sizeof(roots));
    }
};

/** H_msg(R, PK.seed, PK.root, M) = MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M), m). */
void HashMsg(unsigned char out[M_LEN], const unsigned char* r, const unsigned char* pk_seed, const unsigned char* pk_root, const MsgParts& m)
{
    unsigned char seed[2 * N + CSHA256::OUTPUT_SIZE];
    std::memcpy(seed, r, N);
    std::memcpy(seed + N, pk_seed, N);
    CSHA256()
        .Write(r, N)
        .Write(pk_seed, N)
        .Write(pk_root, N)
        .Write(m.header.data(), m.header.size())
        .Write(m.ctx.data(), m.ctx.size())
        .Write(m.msg.data(), m.msg.size())
        .Finalize(seed + 2 * N);
    // m = 30 <= 32, so MGF1 needs only counter 0.
    static_assert(M_LEN <= CSHA256::OUTPUT_SIZE);
    const unsigned char counter[4] = {0, 0, 0, 0};
    unsigned char full[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(seed, sizeof(seed)).Write(counter, sizeof(counter)).Finalize(full);
    std::memcpy(out, full, M_LEN);
}

/** PRF_msg(SK.prf, opt_rand, M) = Trunc_n(HMAC-SHA-256(SK.prf, opt_rand || M)). */
void PrfMsg(unsigned char* out, const unsigned char* sk_prf, const unsigned char* opt_rand, const MsgParts& m)
{
    CHMAC_SHA256 hmac(sk_prf, N);
    unsigned char full[CHMAC_SHA256::OUTPUT_SIZE];
    hmac.Write(opt_rand, N)
        .Write(m.header.data(), m.header.size())
        .Write(m.ctx.data(), m.ctx.size())
        .Write(m.msg.data(), m.msg.size())
        .Finalize(full);
    std::memcpy(out, full, N);
    memory_cleanse(full, sizeof(full));
}

/** Split the H_msg digest (Algorithms 19 and 20). */
void SplitDigest(const unsigned char digest[M_LEN], uint64_t& idx_tree, uint32_t& idx_leaf)
{
    uint64_t tree = 0;
    for (size_t i = 0; i < TREE_IDX_SIZE; ++i) tree = (tree << 8) | digest[MD_SIZE + i];
    idx_tree = tree & ((uint64_t{1} << (H_FULL - HP)) - 1);
    const uint32_t leaf = (uint32_t{digest[MD_SIZE + TREE_IDX_SIZE]} << 8) | digest[MD_SIZE + TREE_IDX_SIZE + 1];
    static_assert(LEAF_IDX_SIZE == 2);
    idx_leaf = leaf & ((1u << HP) - 1);
}

/** Algorithm 19: slh_sign_internal. */
bool SignImpl(std::span<const unsigned char, SECRET_KEY_SIZE> sk, const MsgParts& m,
              std::span<unsigned char, SIGNATURE_SIZE> sig, std::span<const unsigned char> addrnd)
{
    if (!addrnd.empty() && addrnd.size() != ADDRND_SIZE) return false;
    const unsigned char* sk_seed = sk.data();
    const unsigned char* sk_prf = sk.data() + N;
    const unsigned char* pk_seed = sk.data() + 2 * N;
    const unsigned char* pk_root = sk.data() + 3 * N;
    const unsigned char* opt_rand = addrnd.empty() ? pk_seed : addrnd.data();

    unsigned char* r = sig.data();
    PrfMsg(r, sk_prf, opt_rand, m);
    unsigned char digest[M_LEN];
    HashMsg(digest, r, pk_seed, pk_root, m);
    uint64_t idx_tree;
    uint32_t idx_leaf;
    SplitDigest(digest, idx_tree, idx_leaf);

    const Context ctx(pk_seed, sk_seed);
    Adrs adrs;
    adrs.SetTree(idx_tree);
    adrs.SetTypeAndClear(FORS_TREE);
    adrs.SetKeyPair(idx_leaf);
    unsigned char* fors_sig = sig.data() + N;
    ctx.ForsSign(fors_sig, digest, adrs);
    unsigned char pk_fors[N];
    ctx.ForsPkFromSig(pk_fors, fors_sig, digest, adrs);
    ctx.HtSign(fors_sig + FORS_SIG_SIZE, pk_fors, idx_tree, idx_leaf);
    return true;
}

/** Algorithm 20: slh_verify_internal. */
bool VerifyImpl(std::span<const unsigned char> pk, const MsgParts& m, std::span<const unsigned char> sig)
{
    if (pk.size() != PUBLIC_KEY_SIZE || sig.size() != SIGNATURE_SIZE) return false;
    const unsigned char* pk_seed = pk.data();
    const unsigned char* pk_root = pk.data() + N;
    const unsigned char* r = sig.data();
    const unsigned char* fors_sig = sig.data() + N;

    unsigned char digest[M_LEN];
    HashMsg(digest, r, pk_seed, pk_root, m);
    uint64_t idx_tree;
    uint32_t idx_leaf;
    SplitDigest(digest, idx_tree, idx_leaf);

    const Context ctx(pk_seed, nullptr);
    Adrs adrs;
    adrs.SetTree(idx_tree);
    adrs.SetTypeAndClear(FORS_TREE);
    adrs.SetKeyPair(idx_leaf);
    unsigned char pk_fors[N];
    ctx.ForsPkFromSig(pk_fors, fors_sig, digest, adrs);
    return ctx.HtVerify(pk_fors, fors_sig + FORS_SIG_SIZE, idx_tree, idx_leaf, pk_root);
}

} // namespace

void KeyGen(std::span<const unsigned char, SEED_SIZE> seed,
            std::span<unsigned char, PUBLIC_KEY_SIZE> pk_out,
            std::span<unsigned char, SECRET_KEY_SIZE> sk_out)
{
    // Algorithm 18: slh_keygen_internal(SK.seed, SK.prf, PK.seed).
    const unsigned char* sk_seed = seed.data();
    const unsigned char* pk_seed = seed.data() + 2 * N;
    unsigned char pk_root[N];
    {
        const Context ctx(pk_seed, sk_seed);
        Adrs adrs;
        adrs.SetLayer(D - 1);
        ctx.XmssNode(pk_root, 0, HP, adrs);
    }
    // seed may alias sk_out: write sk_out only after the last read of seed.
    std::memmove(sk_out.data(), seed.data(), SEED_SIZE);
    std::memcpy(sk_out.data() + SEED_SIZE, pk_root, N);
    std::memcpy(pk_out.data(), sk_out.data() + 2 * N, PUBLIC_KEY_SIZE);
}

bool Sign(std::span<const unsigned char, SECRET_KEY_SIZE> sk,
          std::span<const unsigned char> msg,
          std::span<const unsigned char> ctx,
          std::span<unsigned char, SIGNATURE_SIZE> sig_out,
          std::span<const unsigned char> addrnd)
{
    // Algorithm 22: slh_sign, pure interface.
    if (ctx.size() > MAX_CONTEXT_SIZE) return false;
    const unsigned char header[2] = {0x00, static_cast<unsigned char>(ctx.size())};
    return SignImpl(sk, MsgParts{header, ctx, msg}, sig_out, addrnd);
}

bool Verify(std::span<const unsigned char> pk,
            std::span<const unsigned char> msg,
            std::span<const unsigned char> ctx,
            std::span<const unsigned char> sig)
{
    // Algorithm 24: slh_verify, pure interface.
    if (ctx.size() > MAX_CONTEXT_SIZE) return false;
    const unsigned char header[2] = {0x00, static_cast<unsigned char>(ctx.size())};
    return VerifyImpl(pk, MsgParts{header, ctx, msg}, sig);
}

bool SignInternal(std::span<const unsigned char, SECRET_KEY_SIZE> sk,
                  std::span<const unsigned char> msg,
                  std::span<unsigned char, SIGNATURE_SIZE> sig_out,
                  std::span<const unsigned char> addrnd)
{
    return SignImpl(sk, MsgParts{{}, {}, msg}, sig_out, addrnd);
}

bool VerifyInternal(std::span<const unsigned char> pk,
                    std::span<const unsigned char> msg,
                    std::span<const unsigned char> sig)
{
    return VerifyImpl(pk, MsgParts{{}, {}, msg}, sig);
}

} // namespace slhdsa
