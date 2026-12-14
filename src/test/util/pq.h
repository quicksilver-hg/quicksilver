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

//! BIP341-style message hash for input 0 of tx, under the given sigversion (key path, no annex).
inline uint256 SchnorrStyleSighash(const CMutableTransaction& tx, const CTxOut& spent, uint8_t hash_type, SigVersion sigversion,
                            const uint256* tapleaf_hash = nullptr)
{
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{spent}, /*force=*/true);
    ScriptExecutionData execdata;
    execdata.m_annex_init = true;
    execdata.m_annex_present = false;
    if (tapleaf_hash) {
        execdata.m_tapleaf_hash = *tapleaf_hash;
        execdata.m_tapleaf_hash_init = true;
        execdata.m_codeseparator_pos = 0xFFFFFFFF;
        execdata.m_codeseparator_pos_init = true;
    }
    uint256 hash;
    Assert(SignatureHashSchnorr(hash, execdata, tx, 0, hash_type, sigversion, txdata, MissingDataBehavior::FAIL));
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
