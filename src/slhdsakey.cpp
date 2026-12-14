// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <slhdsakey.h>

#include <crypto/hmac_sha512.h>
#include <key.h>
#include <span.h>

#include <algorithm>
#include <cassert>

SLHDSAKey& SLHDSAKey::operator=(const SLHDSAKey& other)
{
    if (this == &other) return *this;
    if (other.m_sk) {
        if (!m_sk) m_sk = make_secure_unique<SecretKey>();
        *m_sk = *other.m_sk;
    } else {
        m_sk.reset();
    }
    return *this;
}

SLHDSAKey SLHDSAKey::FromSeed(std::span<const unsigned char, slhdsa::SEED_SIZE> seed)
{
    SLHDSAKey ret;
    ret.m_sk = make_secure_unique<SecretKey>();
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk;
    slhdsa::KeyGen(seed, pk, *ret.m_sk);
    return ret;
}

SLHDSAKey SLHDSAKey::FromExtKey(const CExtKey& ext)
{
    if (!ext.key.IsValid()) return {};
    auto data = make_secure_unique<std::array<unsigned char, 64>>();
    std::copy(UCharCast(ext.key.begin()), UCharCast(ext.key.end()), data->begin());
    std::copy(ext.chaincode.begin(), ext.chaincode.end(), data->begin() + 32);
    auto out = make_secure_unique<std::array<unsigned char, CHMAC_SHA512::OUTPUT_SIZE>>();
    CHMAC_SHA512{reinterpret_cast<const unsigned char*>(SLHDSA_SEED_HMAC_KEY.data()), SLHDSA_SEED_HMAC_KEY.size()}
        .Write(data->data(), data->size())
        .Finalize(out->data());
    return FromSeed(std::span<const unsigned char, slhdsa::SEED_SIZE>{out->data(), slhdsa::SEED_SIZE});
}

std::span<const unsigned char, slhdsa::SEED_SIZE> SLHDSAKey::GetSeed() const
{
    assert(m_sk);
    return std::span<const unsigned char, slhdsa::SEED_SIZE>{m_sk->data(), slhdsa::SEED_SIZE};
}

uint256 SLHDSAKey::GetPubKey() const
{
    assert(m_sk);
    // FIPS 205: SK = SK.seed || SK.prf || PK.seed || PK.root, and PK = PK.seed || PK.root.
    uint256 pk;
    std::copy(m_sk->begin() + 2 * slhdsa::N, m_sk->end(), pk.begin());
    return pk;
}

bool SLHDSAKey::Sign(const uint256& msg, std::vector<unsigned char>& sig) const
{
    if (!m_sk) return false;
    sig.resize(slhdsa::SIGNATURE_SIZE);
    return slhdsa::Sign(*m_sk, std::span<const unsigned char>{msg.data(), msg.size()}, /*ctx=*/{}, std::span<unsigned char, slhdsa::SIGNATURE_SIZE>{sig.data(), slhdsa::SIGNATURE_SIZE});
}
