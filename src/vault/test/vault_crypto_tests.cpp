// Copyright (c) 2014-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>
#include <vault/crypter.h>

#include <chrono>
#include <limits>
#include <optional>
#include <vector>

#include <boost/test/unit_test.hpp>

using namespace util::hex_literals;

namespace vault {
BOOST_FIXTURE_TEST_SUITE(vault_crypto_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(reject_rounds_that_overflow_the_kdf_counter)
{
    CCrypter crypter;
    const std::vector<unsigned char> salt(VAULT_CRYPTO_SALT_SIZE, 0);
    BOOST_CHECK(!crypter.SetKeyFromPassphrase(SecureString{"test"}, salt, std::numeric_limits<unsigned int>::max()));
}

class TestCrypter
{
public:
static void TestPassphraseSingle(const std::span<const unsigned char> salt, const SecureString& passphrase, uint32_t rounds,
                                 const std::span<const unsigned char> correct_key = {},
                                 const std::span<const unsigned char> correct_iv = {})
{
    CCrypter crypt;
    BOOST_REQUIRE(crypt.SetKeyFromPassphrase(passphrase, salt, rounds));

    if (!correct_key.empty()) {
        BOOST_CHECK_MESSAGE(memcmp(crypt.vchKey.data(), correct_key.data(), crypt.vchKey.size()) == 0,
            HexStr(crypt.vchKey) + std::string(" != ") + HexStr(correct_key));
    }
    if (!correct_iv.empty()) {
        BOOST_CHECK_MESSAGE(memcmp(crypt.vchIV.data(), correct_iv.data(), crypt.vchIV.size()) == 0,
            HexStr(crypt.vchIV) + std::string(" != ") + HexStr(correct_iv));
    }
}

static void TestPassphrase(const std::span<const unsigned char> salt, const SecureString& passphrase, uint32_t rounds,
                           const std::span<const unsigned char> correct_key = {},
                           const std::span<const unsigned char> correct_iv = {})
{
    TestPassphraseSingle(salt, passphrase, rounds, correct_key, correct_iv);
    for (SecureString::const_iterator it{passphrase.begin()}; it != passphrase.end(); ++it) {
        TestPassphraseSingle(salt, SecureString{it, passphrase.end()}, rounds);
    }
}

static void TestDecrypt(const CCrypter& crypt, const std::span<const unsigned char> ciphertext,
                        const std::span<const unsigned char> correct_plaintext = {})
{
    CKeyingMaterial decrypted;
    const bool ok = crypt.Decrypt(ciphertext, decrypted);
    if (!correct_plaintext.empty()) {
        BOOST_REQUIRE(ok);
        BOOST_CHECK_EQUAL_COLLECTIONS(decrypted.begin(), decrypted.end(), correct_plaintext.begin(), correct_plaintext.end());
        return;
    }
    if (ok) {
        std::vector<unsigned char> recrypted;
        BOOST_REQUIRE(crypt.Encrypt(decrypted, recrypted));
        BOOST_CHECK_EQUAL_COLLECTIONS(recrypted.begin(), recrypted.end(), ciphertext.begin(), ciphertext.end());
    }
}

static void TestDecryptRejects(const CCrypter& crypt, const std::span<const unsigned char> ciphertext)
{
    CKeyingMaterial decrypted;
    BOOST_CHECK(!crypt.Decrypt(ciphertext, decrypted));
}

static void TestEncryptSingle(const CCrypter& crypt, const CKeyingMaterial& plaintext,
                              const std::span<const unsigned char> correct_ciphertext = {})
{
    std::vector<unsigned char> ciphertext;
    crypt.Encrypt(plaintext, ciphertext);

    if (!correct_ciphertext.empty()) {
        BOOST_CHECK_EQUAL_COLLECTIONS(ciphertext.begin(), ciphertext.end(), correct_ciphertext.begin(), correct_ciphertext.end());
    }

    TestDecrypt(crypt, ciphertext, /*correct_plaintext=*/plaintext);
}

static void TestEncrypt(const CCrypter& crypt, const std::span<const unsigned char> plaintext,
                        const std::span<const unsigned char> correct_ciphertext = {})
{
    TestEncryptSingle(crypt, CKeyingMaterial{plaintext.begin(), plaintext.end()}, correct_ciphertext);
    for (auto it{plaintext.begin()}; it != plaintext.end(); ++it) {
        TestEncryptSingle(crypt, CKeyingMaterial{it, plaintext.end()});
    }
}

};

BOOST_AUTO_TEST_CASE(passphrase) {
    // These are expensive.

    TestCrypter::TestPassphrase("0000deadbeef0000"_hex_u8, "test", 25000,
                                "fc7aba077ad5f4c3a0988d8daa4810d0d4a0e3bcb53af662998898f33df0556a"_hex_u8,
                                "cf2f2691526dd1aa220896fb8bf7c369"_hex_u8);

    std::string hash(GetRandHash().ToString());
    std::vector<unsigned char> vchSalt(8);
    GetRandBytes(vchSalt);
    // SetKeyFromPassphrase refuses 0 rounds, so draw from [1, 30000] (S0208-B-05).
    const uint32_t rounds{1 + m_rng.randrange(30000U)};
    TestCrypter::TestPassphrase(vchSalt, SecureString(hash.begin(), hash.end()), rounds);
}

BOOST_AUTO_TEST_CASE(encrypt) {
    constexpr std::array<uint8_t, VAULT_CRYPTO_SALT_SIZE> salt{"0000deadbeef0000"_hex_u8};
    CCrypter crypt;
    BOOST_REQUIRE(crypt.SetKeyFromPassphrase("passphrase", salt, 25000));
    TestCrypter::TestEncrypt(crypt, "22bcade09ac03ff6386914359cfe885cfeb5f77ff0d670f102f619687453b29d"_hex_u8);

    for (int i = 0; i != 100; i++)
    {
        uint256 hash(GetRandHash());
        TestCrypter::TestEncrypt(crypt, std::span<unsigned char>{hash.begin(), hash.end()});
    }

}

BOOST_AUTO_TEST_CASE(decrypt) {
    constexpr std::array<uint8_t, VAULT_CRYPTO_SALT_SIZE> salt{"0000deadbeef0000"_hex_u8};
    CCrypter crypt;
    // Without a key every vector below is refused before padding is read, so
    // the key must be set and shown to work (S0208-B-01).
    BOOST_REQUIRE(crypt.SetKeyFromPassphrase("passphrase", salt, 25000));
    {
        const CKeyingMaterial plaintext{0x22, 0xbc, 0xad, 0xe0, 0x9a, 0xc0, 0x3f, 0xf6};
        std::vector<unsigned char> ciphertext;
        BOOST_REQUIRE(crypt.Encrypt(plaintext, ciphertext));
        CKeyingMaterial decrypted;
        BOOST_REQUIRE(crypt.Decrypt(ciphertext, decrypted));
        BOOST_CHECK(decrypted == plaintext);
    }

    // Corner cases from testing. Independent oracle (python hashlib SHA-512
    // EVP_BytesToKey equivalent, which reproduces the committed passphrase
    // key/IV for "test"; then openssl enc -aes-256-cbc -d -nopad and PKCS#7
    // unpad) decrypts all six to padsize 0, so Decrypt must return false.
    TestCrypter::TestDecryptRejects(crypt,"795643ce39d736088367822cdc50535ec6f103715e3e48f4f3b1a60a08ef59ca"_hex_u8);
    TestCrypter::TestDecryptRejects(crypt,"de096f4a8f9bd97db012aa9d90d74de8cdea779c3ee8bc7633d8b5d6da703486"_hex_u8);
    TestCrypter::TestDecryptRejects(crypt,"32d0a8974e3afd9c6c3ebf4d66aa4e6419f8c173de25947f98cf8b7ace49449c"_hex_u8);
    TestCrypter::TestDecryptRejects(crypt,"e7c055cca2faa78cb9ac22c9357a90b4778ded9b2cc220a14cea49f931e596ea"_hex_u8);
    TestCrypter::TestDecryptRejects(crypt,"b88efddd668a6801d19516d6830da4ae9811988ccbaf40df8fbb72f3f4d335fd"_hex_u8);
    TestCrypter::TestDecryptRejects(crypt,"8cae76aa6a43694e961ebcb28c8ca8f8540b84153d72865e8561ddd93fa7bfa9"_hex_u8);

    for (int i = 0; i != 100; i++)
    {
        uint256 hash(GetRandHash());
        TestCrypter::TestDecrypt(crypt, std::vector<unsigned char>(hash.begin(), hash.end()));
    }
}

// F-680 (owner ruling 4A, 2026-12-01): a newly set passphrase is calibrated to one
// second of derivation on the machine that sets it, and never gets fewer than
// 250,000 rounds: the old 100 ms target and its 25,000 floor, both raised tenfold.
BOOST_AUTO_TEST_CASE(kdf_target_and_floor)
{
    BOOST_CHECK(VAULT_KDF_TARGET == std::chrono::seconds{1});
    BOOST_CHECK_EQUAL(VAULT_KDF_MIN_ROUNDS, 250'000U);
    BOOST_CHECK_EQUAL(CMasterKey{}.nDeriveIterations, VAULT_KDF_MIN_ROUNDS);
}

BOOST_AUTO_TEST_CASE(kdf_calibration_scales_to_the_target)
{
    using std::chrono::nanoseconds;
    // A machine that derives one round per microsecond reaches one second at a million rounds.
    std::vector<unsigned int> timed;
    const auto one_us_per_round = [&](unsigned int rounds) -> std::optional<nanoseconds> {
        timed.push_back(rounds);
        return nanoseconds{1'000} * rounds;
    };
    BOOST_CHECK_EQUAL(CalibrateDeriveIterations(one_us_per_round), 1'000'000U);
    // The first probe runs at the floor, the second at the first estimate.
    BOOST_CHECK(timed == (std::vector<unsigned int>{VAULT_KDF_MIN_ROUNDS, 1'000'000U}));

    // A machine too slow to reach the floor in the target time still gets the floor.
    const auto one_ms_per_round = [](unsigned int rounds) -> std::optional<nanoseconds> {
        return nanoseconds{1'000'000} * rounds;
    };
    BOOST_CHECK_EQUAL(CalibrateDeriveIterations(one_ms_per_round), VAULT_KDF_MIN_ROUNDS);

    // A clock that reports no elapsed time is neither a division by zero nor an
    // overflow: the count stops at the largest one SetKeyFromPassphrase accepts.
    const auto no_time = [](unsigned int) -> std::optional<nanoseconds> { return nanoseconds{0}; };
    BOOST_CHECK_EQUAL(CalibrateDeriveIterations(no_time), static_cast<unsigned int>(std::numeric_limits<int>::max()));

    // A failed derivation fails the calibration.
    const auto fails = [](unsigned int) -> std::optional<nanoseconds> { return std::nullopt; };
    BOOST_CHECK_EQUAL(CalibrateDeriveIterations(fails), 0U);
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace vault
