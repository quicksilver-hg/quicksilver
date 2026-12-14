// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_SLHDSAKEY_H
#define QUICKSILVER_SLHDSAKEY_H

#include <crypto/slhdsa/slhdsa.h>
#include <support/allocators/secure.h>
#include <uint256.h>

#include <array>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

struct CExtKey;

/** Tag of the HMAC-SHA512 that turns a BIP32 child into an SLH-DSA seed (doc/design/slhdsa-key-derivation.md). */
inline constexpr std::string_view SLHDSA_SEED_HMAC_KEY{"Quicksilver SLH-DSA seed"};

/** BIP32 purpose of the vault's SLH-DSA keys: m/360h/<coin>h/<account>h/<0|1>h/<index>h, every step hardened. */
inline constexpr uint32_t SLHDSA_BIP32_PURPOSE{360};

/** An SLH-DSA-SHA2-128s key pair (F-724). The secret key lives in secure memory.
 *
 *  Its public key is the 32-byte witness v2 program, kept as a uint256 (the byte order is the
 *  key's own: uint256's bytes are the program's bytes). */
class SLHDSAKey
{
    using SecretKey = std::array<unsigned char, slhdsa::SECRET_KEY_SIZE>;
    secure_unique_ptr<SecretKey> m_sk;

public:
    SLHDSAKey() = default;
    SLHDSAKey(const SLHDSAKey& other) { *this = other; }
    SLHDSAKey& operator=(const SLHDSAKey& other);
    SLHDSAKey(SLHDSAKey&&) noexcept = default;
    SLHDSAKey& operator=(SLHDSAKey&&) noexcept = default;

    /** Key generation from a 48-byte seed (SK.seed || SK.prf || PK.seed), FIPS 205 slh_keygen_internal. */
    static SLHDSAKey FromSeed(std::span<const unsigned char, slhdsa::SEED_SIZE> seed);

    /** The vault's derivation: seed = first 48 bytes of
     *  HMAC-SHA512(key="Quicksilver SLH-DSA seed", data=child private key (32) || child chain code (32)).
     *  Returns an invalid key if ext has no valid private key. */
    static SLHDSAKey FromExtKey(const CExtKey& ext);

    bool IsValid() const { return m_sk != nullptr; }

    /** The 48-byte seed this key was made from (SK.seed || SK.prf || PK.seed, the first 48 bytes of
     *  the secret key). FromSeed of it gives this key back. Requires IsValid(). */
    std::span<const unsigned char, slhdsa::SEED_SIZE> GetSeed() const;

    /** The 32-byte public key (PK.seed || PK.root). Requires IsValid(). */
    uint256 GetPubKey() const;

    /** Pure FIPS 205 signing, deterministic variant, empty context, of a 32-byte message.
     *  sig receives the 7,856-byte signature.
     *
     *  The empty context is reserved for witness v2 spends. Any other use of these keys (message
     *  signing, anything added later) must sign with a distinct non-empty context, so that no such
     *  signature can ever be valid as a v2 spend. That is why this method takes no context. */
    bool Sign(const uint256& msg, std::vector<unsigned char>& sig) const;
};

#endif // QUICKSILVER_SLHDSAKEY_H
