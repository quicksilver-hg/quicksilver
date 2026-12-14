// Copyright (c) 2009-2021 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <vault/crypter.h>

#include <common/system.h>
#include <crypto/aes.h>
#include <crypto/sha512.h>
#include <support/cleanse.h>
#include <util/time.h>

#include <algorithm>
#include <limits>
#include <type_traits>
#include <vector>

namespace vault {
int CCrypter::BytesToKeySHA512AES(const std::span<const unsigned char> salt, const SecureString& key_data, int count, unsigned char* key, unsigned char* iv) const
{
    // This mimics the behavior of openssl's EVP_BytesToKey with an aes256cbc
    // cipher and sha512 message digest. Because sha512's output size (64b) is
    // greater than the aes256 block size (16b) + aes256 key size (32b),
    // there's no need to process more than once (D_0).

    if(count <= 0 || !key || !iv)
        return 0;

    unsigned char buf[CSHA512::OUTPUT_SIZE];
    CSHA512 di;

    di.Write(UCharCast(key_data.data()), key_data.size());
    di.Write(salt.data(), salt.size());
    di.Finalize(buf);

    for(int i = 0; i != count - 1; i++)
        di.Reset().Write(buf, sizeof(buf)).Finalize(buf);

    memcpy(key, buf, VAULT_CRYPTO_KEY_SIZE);
    memcpy(iv, buf + VAULT_CRYPTO_KEY_SIZE, VAULT_CRYPTO_IV_SIZE);
    memory_cleanse(&di, sizeof(di));
    memory_cleanse(buf, sizeof(buf));
    return VAULT_CRYPTO_KEY_SIZE;
}

bool CCrypter::SetKeyFromPassphrase(const SecureString& key_data, const std::span<const unsigned char> salt, const unsigned int rounds)
{
    if (rounds < 1 || rounds > static_cast<unsigned int>(std::numeric_limits<int>::max()) || salt.size() != VAULT_CRYPTO_SALT_SIZE) {
        return false;
    }

    int i = BytesToKeySHA512AES(salt, key_data, rounds, vchKey.data(), vchIV.data());

    if (i != (int)VAULT_CRYPTO_KEY_SIZE)
    {
        memory_cleanse(vchKey.data(), vchKey.size());
        memory_cleanse(vchIV.data(), vchIV.size());
        fKeySet = false;
        return false;
    }

    fKeySet = true;
    return true;
}

unsigned int CalibrateDeriveIterations(const std::function<std::optional<std::chrono::nanoseconds>(unsigned int)>& time_rounds,
                                       const std::chrono::nanoseconds target)
{
    // SetKeyFromPassphrase refuses anything larger, so a calibrated count never may exceed it.
    constexpr double max_rounds{std::numeric_limits<int>::max()};
    // Rounds that would take target, given that `rounds` took the measured time. The
    // measurement is floored at 1 ns so a clock that reports no elapsed time cannot divide
    // by zero, and the result is clamped before conversion so it cannot overflow
    // (S0187-C-05 (c)).
    const auto scaled = [&](unsigned int rounds) -> std::optional<double> {
        const std::optional<std::chrono::nanoseconds> took{time_rounds(rounds)};
        if (!took) return std::nullopt;
        const double elapsed_ns = std::max<std::chrono::nanoseconds::rep>(took->count(), 1);
        return std::min(double(rounds) * double(target.count()) / elapsed_ns, max_rounds);
    };
    const std::optional<double> first{scaled(VAULT_KDF_MIN_ROUNDS)};
    if (!first) return 0;
    const unsigned int probe = std::max(static_cast<unsigned int>(*first), 1U);
    const std::optional<double> second{scaled(probe)};
    if (!second) return 0;
    const double averaged{(double(probe) + *second) / 2};
    return static_cast<unsigned int>(std::clamp(averaged, double(VAULT_KDF_MIN_ROUNDS), max_rounds));
}

unsigned int CalibrateDeriveIterations(const SecureString& passphrase, const std::span<const unsigned char> salt)
{
    CCrypter crypter;
    return CalibrateDeriveIterations([&](unsigned int rounds) -> std::optional<std::chrono::nanoseconds> {
        const auto start{SteadyClock::now()};
        if (!crypter.SetKeyFromPassphrase(passphrase, salt, rounds)) return std::nullopt;
        return SteadyClock::now() - start;
    });
}

bool CCrypter::SetKey(const CKeyingMaterial& new_key, const std::span<const unsigned char> new_iv)
{
    if (new_key.size() != VAULT_CRYPTO_KEY_SIZE || new_iv.size() != VAULT_CRYPTO_IV_SIZE) {
        return false;
    }

    memcpy(vchKey.data(), new_key.data(), new_key.size());
    memcpy(vchIV.data(), new_iv.data(), new_iv.size());

    fKeySet = true;
    return true;
}

bool CCrypter::Encrypt(const CKeyingMaterial& vchPlaintext, std::vector<unsigned char> &vchCiphertext) const
{
    return Encrypt(std::span{vchPlaintext}, vchCiphertext);
}

bool CCrypter::Encrypt(std::span<const unsigned char> vchPlaintext, std::vector<unsigned char>& vchCiphertext) const
{
    if (!fKeySet)
        return false;

    // max ciphertext len for a n bytes of plaintext is
    // n + AES_BLOCKSIZE bytes
    vchCiphertext.resize(vchPlaintext.size() + AES_BLOCKSIZE);

    AES256CBCEncrypt enc(vchKey.data(), vchIV.data(), true);
    size_t nLen = enc.Encrypt(vchPlaintext.data(), vchPlaintext.size(), vchCiphertext.data());
    if(nLen < vchPlaintext.size())
        return false;
    vchCiphertext.resize(nLen);

    return true;
}

bool CCrypter::Decrypt(const std::span<const unsigned char> ciphertext, CKeyingMaterial& plaintext) const
{
    if (!fKeySet)
        return false;

    // plaintext will always be equal to or lesser than length of ciphertext
    plaintext.resize(ciphertext.size());

    AES256CBCDecrypt dec(vchKey.data(), vchIV.data(), true);
    int len = dec.Decrypt(ciphertext.data(), ciphertext.size(), plaintext.data());
    if (len == 0) {
        return false;
    }
    plaintext.resize(len);
    return true;
}

bool CCrypter::Decrypt(const std::span<const unsigned char> ciphertext, std::vector<unsigned char>& plaintext) const
{
    if (!fKeySet) return false;
    plaintext.resize(ciphertext.size());
    AES256CBCDecrypt dec(vchKey.data(), vchIV.data(), true);
    const int len{dec.Decrypt(ciphertext.data(), ciphertext.size(), plaintext.data())};
    if (len == 0) return false;
    plaintext.resize(len);
    return true;
}

bool EncryptSecret(const CKeyingMaterial& vMasterKey, const CKeyingMaterial &vchPlaintext, const uint256& nIV, std::vector<unsigned char> &vchCiphertext)
{
    CCrypter cKeyCrypter;
    std::vector<unsigned char> chIV(VAULT_CRYPTO_IV_SIZE);
    memcpy(chIV.data(), &nIV, VAULT_CRYPTO_IV_SIZE);
    if(!cKeyCrypter.SetKey(vMasterKey, chIV))
        return false;
    return cKeyCrypter.Encrypt(vchPlaintext, vchCiphertext);
}

bool DecryptSecret(const CKeyingMaterial& master_key, const std::span<const unsigned char> ciphertext, const uint256& iv, CKeyingMaterial& plaintext)
{
    CCrypter key_crypter;
    static_assert(VAULT_CRYPTO_IV_SIZE <= std::remove_reference_t<decltype(iv)>::size());
    const std::span iv_prefix{iv.data(), VAULT_CRYPTO_IV_SIZE};
    if (!key_crypter.SetKey(master_key, iv_prefix)) {
        return false;
    }
    return key_crypter.Decrypt(ciphertext, plaintext);
}

bool DecryptKey(const CKeyingMaterial& master_key, const std::span<const unsigned char> crypted_secret, const CPubKey& pub_key, CKey& key)
{
    CKeyingMaterial secret;
    if (!DecryptSecret(master_key, crypted_secret, pub_key.GetHash(), secret)) {
        return false;
    }

    if (secret.size() != 32) {
        return false;
    }

    key.Set(secret.begin(), secret.end(), pub_key.IsCompressed());
    return key.VerifyPubKey(pub_key);
}
} // namespace vault
