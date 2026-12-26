// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_TEST_UTIL_PQ_H
#define QUICKSILVER_TEST_UTIL_PQ_H

// Shared helpers for the witness v2 (SLH-DSA, F-724) unit tests.

#include <crypto/slhdsa/slhdsa.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <uint256.h>
#include <util/check.h>

#include <array>
#include <cstdint>
#include <span>
#include <vector>

namespace pq_test {

using Bytes = std::vector<unsigned char>;

struct PQKey {
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk{};
    std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk{};
};

inline PQKey MakePQKey(unsigned char tweak)
{
    std::array<unsigned char, slhdsa::SEED_SIZE> seed;
    for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<unsigned char>(i * 7 + tweak);
    PQKey k;
    slhdsa::KeyGen(seed, k.pk, k.sk);
    return k;
}

inline CScript V2Script(const PQKey& k)
{
    return CScript() << OP_2 << Bytes(k.pk.begin(), k.pk.end());
}

//! Witness v2 (SLH-DSA) message hash for input 0 of tx (SignatureHashPQ, no annex).
inline uint256 PQSighash(const CMutableTransaction& tx, const CTxOut& spent, uint8_t hash_type)
{
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true);
    uint256 hash;
    Assert(SignatureHashPQ(hash, tx, 0, hash_type, txdata, MissingDataBehavior::FAIL));
    return hash;
}

inline Bytes PQSign(const PQKey& k, const uint256& hash, uint8_t hash_type)
{
    Bytes sig(slhdsa::SIGNATURE_SIZE);
    Assert(slhdsa::Sign(k.sk, std::span<const unsigned char>{hash.begin(), hash.size()}, /*ctx=*/{},
                               std::span<unsigned char, slhdsa::SIGNATURE_SIZE>{sig.data(), slhdsa::SIGNATURE_SIZE}));
    if (hash_type != SIGHASH_DEFAULT) sig.push_back(hash_type);
    return sig;
}

} // namespace pq_test

#endif // QUICKSILVER_TEST_UTIL_PQ_H
