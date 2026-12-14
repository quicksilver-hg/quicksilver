// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>
#include <crypto/slhdsa/slhdsa.h>

#include <array>
#include <cassert>

namespace {
struct Keys {
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk;
    std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk;
};

Keys MakeKeys()
{
    std::array<unsigned char, slhdsa::SEED_SIZE> seed;
    for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<unsigned char>(i * 7 + 1);
    Keys k;
    slhdsa::KeyGen(seed, k.pk, k.sk);
    return k;
}

// A 32-byte message, the size of a transaction signature hash.
constexpr std::array<unsigned char, 32> MSG{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
                                            17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
} // namespace

static void SLHDSA_SHA2_128S_KEYGEN(benchmark::Bench& bench)
{
    std::array<unsigned char, slhdsa::SEED_SIZE> seed{};
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk;
    std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk;
    bench.unit("keygen").run([&] {
        slhdsa::KeyGen(seed, pk, sk);
        ++seed[0];
    });
}

static void SLHDSA_SHA2_128S_SIGN(benchmark::Bench& bench)
{
    const Keys k = MakeKeys();
    std::array<unsigned char, 32> msg = MSG;
    std::array<unsigned char, slhdsa::SIGNATURE_SIZE> sig;
    bench.unit("sign").run([&] {
        const bool ok = slhdsa::Sign(k.sk, msg, {}, sig);
        assert(ok);
        ++msg[0];
    });
}

static void SLHDSA_SHA2_128S_VERIFY(benchmark::Bench& bench)
{
    const Keys k = MakeKeys();
    std::array<unsigned char, slhdsa::SIGNATURE_SIZE> sig;
    const bool signed_ok = slhdsa::Sign(k.sk, MSG, {}, sig);
    assert(signed_ok);
    bench.unit("verify").run([&] {
        const bool ok = slhdsa::Verify(k.pk, MSG, {}, sig);
        assert(ok);
    });
}

BENCHMARK(SLHDSA_SHA2_128S_KEYGEN, benchmark::PriorityLevel::HIGH);
BENCHMARK(SLHDSA_SHA2_128S_SIGN, benchmark::PriorityLevel::HIGH);
BENCHMARK(SLHDSA_SHA2_128S_VERIFY, benchmark::PriorityLevel::HIGH);
