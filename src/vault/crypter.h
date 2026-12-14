// Copyright (c) 2009-2021 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_VAULT_CRYPTER_H
#define QUICKSILVER_VAULT_CRYPTER_H

#include <pubkey.h>
#include <serialize.h>
#include <script/signingprovider.h>
#include <support/allocators/secure.h>
#include <support/cleanse.h>
#include <uint256.h>

#include <chrono>
#include <cstring>
#include <functional>
#include <optional>
#include <span>
#include <vector>


namespace vault {
const unsigned int VAULT_CRYPTO_KEY_SIZE = 32;
const unsigned int VAULT_CRYPTO_SALT_SIZE = 8;
const unsigned int VAULT_CRYPTO_IV_SIZE = 16;

/**
 * Private key encryption is done based on a CMasterKey,
 * which holds a salt and random encryption key.
 *
 * CMasterKeys are encrypted using AES-256-CBC using a key
 * derived with SHA-512 (EVP_BytesToKey equivalent) and
 * derivation iterations nDeriveIterations.
 *
 * Vault Private Keys are then encrypted using AES-256-CBC
 * with the double-sha256 of the public key as the IV, and the
 * master key's key as the encryption key (see CCrypter below).
 */

/** How long one master-key derivation should take on the machine that sets the
 *  passphrase. The iteration count it yields is stored in the key record
 *  (CMasterKey::nDeriveIterations), so a vault keeps the strength it was given
 *  until its passphrase is next set or changed. */
static constexpr std::chrono::milliseconds VAULT_KDF_TARGET{1000};
/** The fewest iterations a newly set passphrase is given, however fast or slow
 *  the calibration measured the machine. Records with fewer still open.
 *  Raised tenfold with the target (F-680): the floor stays the count that met the
 *  target on the slowest hardware the old 25,000 was chosen for. */
static constexpr unsigned int VAULT_KDF_MIN_ROUNDS{250'000};

/** Master key for vault encryption */
class CMasterKey
{
public:
    std::vector<unsigned char> vchCryptedKey;
    std::vector<unsigned char> vchSalt;
    unsigned int nDeriveIterations;

    SERIALIZE_METHODS(CMasterKey, obj)
    {
        READWRITE(obj.vchCryptedKey, obj.vchSalt, obj.nDeriveIterations);
        SER_READ(obj, if (obj.nDeriveIterations == 0) throw std::ios_base::failure(
            "Pre-Quicksilver master key record; this vault cannot be opened"));
    }

    CMasterKey()
    {
        nDeriveIterations = VAULT_KDF_MIN_ROUNDS;
    }
};

typedef std::vector<unsigned char, secure_allocator<unsigned char> > CKeyingMaterial;

namespace vault_crypto_tests
{
    class TestCrypter;
}

/** Encryption/decryption context with key information */
class CCrypter
{
friend class vault_crypto_tests::TestCrypter; // for test access to chKey/chIV
private:
    std::vector<unsigned char, secure_allocator<unsigned char>> vchKey;
    std::vector<unsigned char, secure_allocator<unsigned char>> vchIV;
    bool fKeySet;

    int BytesToKeySHA512AES(std::span<const unsigned char> salt, const SecureString& key_data, int count, unsigned char* key, unsigned char* iv) const;

public:
    bool SetKeyFromPassphrase(const SecureString& key_data, std::span<const unsigned char> salt, const unsigned int rounds);
    bool Encrypt(const CKeyingMaterial& vchPlaintext, std::vector<unsigned char> &vchCiphertext) const;
    bool Encrypt(std::span<const unsigned char> plaintext, std::vector<unsigned char>& ciphertext) const;
    bool Decrypt(std::span<const unsigned char> ciphertext, CKeyingMaterial& plaintext) const;
    bool Decrypt(std::span<const unsigned char> ciphertext, std::vector<unsigned char>& plaintext) const;
    bool SetKey(const CKeyingMaterial& new_key, std::span<const unsigned char> new_iv);

    void CleanKey()
    {
        memory_cleanse(vchKey.data(), vchKey.size());
        memory_cleanse(vchIV.data(), vchIV.size());
        fKeySet = false;
    }

    CCrypter()
    {
        fKeySet = false;
        vchKey.resize(VAULT_CRYPTO_KEY_SIZE);
        vchIV.resize(VAULT_CRYPTO_IV_SIZE);
    }

    ~CCrypter()
    {
        CleanKey();
    }
};

/** Choose the master-key iteration count for a passphrase being set.
 *  time_rounds derives once with the given count and returns how long it took,
 *  or nullopt if the derivation failed. Two timed derivations scale the count
 *  towards target; the result is at least VAULT_KDF_MIN_ROUNDS and at most the
 *  largest count CCrypter::SetKeyFromPassphrase accepts. Returns 0 if a timed
 *  derivation failed. */
unsigned int CalibrateDeriveIterations(const std::function<std::optional<std::chrono::nanoseconds>(unsigned int)>& time_rounds,
                                       std::chrono::nanoseconds target = VAULT_KDF_TARGET);
/** The same, timing real derivations of passphrase with salt on this machine. */
unsigned int CalibrateDeriveIterations(const SecureString& passphrase, std::span<const unsigned char> salt);

bool EncryptSecret(const CKeyingMaterial& vMasterKey, const CKeyingMaterial &vchPlaintext, const uint256& nIV, std::vector<unsigned char> &vchCiphertext);
bool DecryptSecret(const CKeyingMaterial& master_key, std::span<const unsigned char> ciphertext, const uint256& iv, CKeyingMaterial& plaintext);
bool DecryptKey(const CKeyingMaterial& master_key, std::span<const unsigned char> crypted_secret, const CPubKey& pub_key, CKey& key);
} // namespace vault

#endif // QUICKSILVER_VAULT_CRYPTER_H
