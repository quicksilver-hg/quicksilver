// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/data/slhdsa_sha2_128s.json.h>

#include <crypto/sha256.h>
#include <crypto/slhdsa/slhdsa.h>
#include <test/util/json.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <util/string.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <cstring>
#include <span>
#include <string>
#include <vector>

namespace {
using Bytes = std::vector<unsigned char>;

Bytes HexField(const UniValue& test, const std::string& key)
{
    const std::string& hex = test[key].get_str();
    auto bytes = TryParseHex<unsigned char>(hex);
    BOOST_REQUIRE_MESSAGE(bytes.has_value(), "bad hex in " + key);
    return *bytes;
}

std::string Sha256Hex(std::span<const unsigned char> data)
{
    unsigned char hash[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(data.data(), data.size()).Finalize(hash);
    return HexStr(hash);
}

std::span<const unsigned char, slhdsa::SECRET_KEY_SIZE> AsSecretKey(const Bytes& sk)
{
    BOOST_REQUIRE_EQUAL(sk.size(), slhdsa::SECRET_KEY_SIZE);
    return std::span<const unsigned char, slhdsa::SECRET_KEY_SIZE>{sk.data(), slhdsa::SECRET_KEY_SIZE};
}

struct SlhKeys {
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk;
    std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk;
};

SlhKeys TestKeys(unsigned char tweak)
{
    std::array<unsigned char, slhdsa::SEED_SIZE> seed;
    for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<unsigned char>(i * 31 + tweak);
    SlhKeys kp;
    slhdsa::KeyGen(seed, kp.pk, kp.sk);
    return kp;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(slhdsa_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(slhdsa_sizes)
{
    BOOST_CHECK_EQUAL(slhdsa::PUBLIC_KEY_SIZE, 32U);
    BOOST_CHECK_EQUAL(slhdsa::SECRET_KEY_SIZE, 64U);
    BOOST_CHECK_EQUAL(slhdsa::SIGNATURE_SIZE, 7856U);
    BOOST_CHECK_EQUAL(slhdsa::SEED_SIZE, 48U);
    BOOST_CHECK_EQUAL(slhdsa::MAX_CONTEXT_SIZE, 255U);
}

BOOST_AUTO_TEST_CASE(slhdsa_acvp_keygen)
{
    const UniValue tests = read_json(json_tests::slhdsa_sha2_128s);
    int count = 0;
    for (size_t i = 0; i < tests.size(); ++i) {
        const UniValue& test = tests[i];
        if (!test.isObject() || test["type"].get_str() != "keyGen") continue;
        const std::string id = "keyGen tcId " + test["tcId"].getValStr();
        Bytes seed = HexField(test, "sk_seed");
        const Bytes sk_prf = HexField(test, "sk_prf");
        const Bytes pk_seed = HexField(test, "pk_seed");
        seed.insert(seed.end(), sk_prf.begin(), sk_prf.end());
        seed.insert(seed.end(), pk_seed.begin(), pk_seed.end());
        BOOST_REQUIRE_EQUAL(seed.size(), slhdsa::SEED_SIZE);
        std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk;
        std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk;
        slhdsa::KeyGen(std::span<const unsigned char, slhdsa::SEED_SIZE>{seed.data(), slhdsa::SEED_SIZE}, pk, sk);
        BOOST_CHECK_MESSAGE(HexStr(pk) == HexStr(HexField(test, "pk")), id + " pk");
        BOOST_CHECK_MESSAGE(HexStr(sk) == HexStr(HexField(test, "sk")), id + " sk");
        ++count;
    }
    BOOST_CHECK_EQUAL(count, 10);
}

BOOST_AUTO_TEST_CASE(slhdsa_acvp_siggen)
{
    const UniValue tests = read_json(json_tests::slhdsa_sha2_128s);
    int count = 0, pure = 0, hedged = 0;
    for (size_t i = 0; i < tests.size(); ++i) {
        const UniValue& test = tests[i];
        if (!test.isObject() || test["type"].get_str() != "sigGen") continue;
        const std::string id = "sigGen tcId " + test["tcId"].getValStr();
        const Bytes sk = HexField(test, "sk");
        const Bytes pk = HexField(test, "pk");
        const Bytes msg = HexField(test, "msg");
        const Bytes ctx = HexField(test, "ctx");
        const Bytes addrnd = HexField(test, "addrnd");
        const bool is_pure = test["interface"].get_str() == "external";
        const bool deterministic = test["deterministic"].get_bool();
        BOOST_REQUIRE_EQUAL(addrnd.empty(), deterministic);
        BOOST_REQUIRE(std::equal(pk.begin(), pk.end(), sk.begin() + 32));

        std::array<unsigned char, slhdsa::SIGNATURE_SIZE> sig;
        bool ok;
        if (is_pure) {
            ok = slhdsa::Sign(AsSecretKey(sk), msg, ctx, sig, addrnd);
        } else {
            BOOST_REQUIRE(ctx.empty());
            ok = slhdsa::SignInternal(AsSecretKey(sk), msg, sig, addrnd);
        }
        BOOST_REQUIRE_MESSAGE(ok, id + " signing failed");
        BOOST_CHECK_MESSAGE(Sha256Hex(sig) == ToLower(test["sig_sha256"].get_str()), id + " signature differs");
        if (is_pure) {
            BOOST_CHECK_MESSAGE(slhdsa::Verify(pk, msg, ctx, sig), id + " own signature does not verify");
            BOOST_CHECK_MESSAGE(!slhdsa::VerifyInternal(pk, msg, sig), id + " pure signature verifies as internal");
        } else {
            BOOST_CHECK_MESSAGE(slhdsa::VerifyInternal(pk, msg, sig), id + " own signature does not verify");
        }
        ++count;
        pure += is_pure;
        hedged += !deterministic;
    }
    BOOST_CHECK_EQUAL(count, 17);
    BOOST_CHECK_EQUAL(pure, 11);
    BOOST_CHECK_EQUAL(hedged, 7);
}

BOOST_AUTO_TEST_CASE(slhdsa_acvp_sigver)
{
    const UniValue tests = read_json(json_tests::slhdsa_sha2_128s);
    int count = 0, valid = 0;
    for (size_t i = 0; i < tests.size(); ++i) {
        const UniValue& test = tests[i];
        if (!test.isObject() || test["type"].get_str() != "sigVer") continue;
        const std::string id = "sigVer tcId " + test["tcId"].getValStr() + " (" + test["reason"].get_str() + ")";
        const Bytes pk = HexField(test, "pk");
        const Bytes msg = HexField(test, "msg");
        const Bytes ctx = HexField(test, "ctx");
        const Bytes sig = HexField(test, "sig");
        const bool expected = test["valid"].get_bool();
        bool result;
        if (test["interface"].get_str() == "external") {
            result = slhdsa::Verify(pk, msg, ctx, sig);
        } else {
            BOOST_REQUIRE(ctx.empty());
            result = slhdsa::VerifyInternal(pk, msg, sig);
        }
        BOOST_CHECK_MESSAGE(result == expected, id);
        ++count;
        valid += expected;
    }
    BOOST_CHECK_EQUAL(count, 12);
    BOOST_CHECK_EQUAL(valid, 3);
}

BOOST_AUTO_TEST_CASE(slhdsa_sign_verify_negative)
{
    const SlhKeys kp = TestKeys(5);
    BOOST_CHECK(std::equal(kp.pk.begin(), kp.pk.end(), kp.sk.begin() + 32));
    const Bytes msg{'q', 'u', 'i', 'c', 'k', 's', 'i', 'l', 'v', 'e', 'r'};
    const Bytes ctx{'h', 'g'};

    std::array<unsigned char, slhdsa::SIGNATURE_SIZE> sig;
    BOOST_REQUIRE(slhdsa::Sign(kp.sk, msg, ctx, sig));
    BOOST_CHECK(slhdsa::Verify(kp.pk, msg, ctx, sig));

    // Deterministic: the same inputs give the same signature; addrnd changes it and still verifies.
    std::array<unsigned char, slhdsa::SIGNATURE_SIZE> sig2;
    BOOST_REQUIRE(slhdsa::Sign(kp.sk, msg, ctx, sig2));
    BOOST_CHECK(sig == sig2);
    const std::array<unsigned char, slhdsa::ADDRND_SIZE> addrnd{9, 8, 7};
    BOOST_REQUIRE(slhdsa::Sign(kp.sk, msg, ctx, sig2, addrnd));
    BOOST_CHECK(sig != sig2);
    BOOST_CHECK(slhdsa::Verify(kp.pk, msg, ctx, sig2));
    // addrnd must be empty or 16 bytes.
    const std::array<unsigned char, slhdsa::ADDRND_SIZE + 1> bad_addrnd{};
    BOOST_CHECK(!slhdsa::Sign(kp.sk, msg, ctx, sig2, std::span{bad_addrnd}.first(1)));
    BOOST_CHECK(!slhdsa::Sign(kp.sk, msg, ctx, sig2, bad_addrnd));

    // A flipped bit anywhere in the signature: R, FORS, each hypertree layer, the last byte.
    for (size_t pos : {size_t{0}, size_t{15}, size_t{16}, size_t{1500}, size_t{2927}, size_t{2928}, size_t{3700},
                       size_t{4500}, size_t{6000}, size_t{7000}, slhdsa::SIGNATURE_SIZE - 1}) {
        for (unsigned bit : {0u, 7u}) {
            auto bad = sig;
            bad[pos] ^= static_cast<unsigned char>(1u << bit);
            BOOST_CHECK_MESSAGE(!slhdsa::Verify(kp.pk, msg, ctx, bad), "sig byte " + util::ToString(pos) + " bit " + util::ToString(bit));
        }
    }
    // A flipped bit in the public key (PK.seed and PK.root).
    for (size_t pos : {size_t{0}, size_t{15}, size_t{16}, size_t{31}}) {
        auto bad = kp.pk;
        bad[pos] ^= 0x01;
        BOOST_CHECK_MESSAGE(!slhdsa::Verify(bad, msg, ctx, sig), "pk byte " + util::ToString(pos));
    }
    // A flipped bit in the message or the context; a different message or context length.
    for (size_t pos = 0; pos < msg.size(); ++pos) {
        Bytes bad = msg;
        bad[pos] ^= 0x80;
        BOOST_CHECK(!slhdsa::Verify(kp.pk, bad, ctx, sig));
    }
    for (size_t pos = 0; pos < ctx.size(); ++pos) {
        Bytes bad = ctx;
        bad[pos] ^= 0x01;
        BOOST_CHECK(!slhdsa::Verify(kp.pk, msg, bad, sig));
    }
    {
        Bytes longer = msg;
        longer.push_back(0);
        BOOST_CHECK(!slhdsa::Verify(kp.pk, longer, ctx, sig));
        BOOST_CHECK(!slhdsa::Verify(kp.pk, std::span{msg}.first(msg.size() - 1), ctx, sig));
        BOOST_CHECK(!slhdsa::Verify(kp.pk, msg, {}, sig));
        BOOST_CHECK(!slhdsa::Verify(kp.pk, msg, std::span{ctx}.first(1), sig));
        // Moving a byte between context and message changes M'.
        Bytes ctx_plus{'h', 'g', 'q'};
        BOOST_CHECK(!slhdsa::Verify(kp.pk, std::span{msg}.subspan(1), ctx_plus, sig));
        // The pure signature is not a valid internal signature over the same message.
        BOOST_CHECK(!slhdsa::VerifyInternal(kp.pk, msg, sig));
    }
    // Truncated and oversized signatures, wrong-length public keys.
    BOOST_CHECK(!slhdsa::Verify(kp.pk, msg, ctx, std::span{sig}.first(slhdsa::SIGNATURE_SIZE - 1)));
    BOOST_CHECK(!slhdsa::Verify(kp.pk, msg, ctx, std::span{sig}.first(0)));
    {
        Bytes oversized(sig.begin(), sig.end());
        oversized.push_back(0);
        BOOST_CHECK(!slhdsa::Verify(kp.pk, msg, ctx, oversized));
        BOOST_CHECK(!slhdsa::VerifyInternal(kp.pk, msg, oversized));
    }
    BOOST_CHECK(!slhdsa::Verify(std::span{kp.pk}.first(31), msg, ctx, sig));
    {
        Bytes pk33(kp.pk.begin(), kp.pk.end());
        pk33.push_back(0);
        BOOST_CHECK(!slhdsa::Verify(pk33, msg, ctx, sig));
    }
    // A signature from another key does not verify.
    const SlhKeys other = TestKeys(6);
    BOOST_CHECK(!slhdsa::Verify(other.pk, msg, ctx, sig));
}

BOOST_AUTO_TEST_CASE(slhdsa_context_length)
{
    const SlhKeys kp = TestKeys(11);
    const Bytes msg{};
    const Bytes ctx255(255, 0xa5);
    const Bytes ctx256(256, 0xa5);
    std::array<unsigned char, slhdsa::SIGNATURE_SIZE> sig;
    BOOST_CHECK(!slhdsa::Sign(kp.sk, msg, ctx256, sig));
    BOOST_REQUIRE(slhdsa::Sign(kp.sk, msg, ctx255, sig));
    BOOST_CHECK(slhdsa::Verify(kp.pk, msg, ctx255, sig));
    BOOST_CHECK(!slhdsa::Verify(kp.pk, msg, ctx256, sig));
    BOOST_CHECK(!slhdsa::Verify(kp.pk, msg, std::span{ctx255}.first(254), sig));
}

BOOST_AUTO_TEST_SUITE_END()
