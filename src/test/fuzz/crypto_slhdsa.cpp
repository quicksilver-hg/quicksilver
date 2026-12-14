// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <crypto/slhdsa/slhdsa.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>

#include <array>
#include <cassert>
#include <cstdint>
#include <vector>

namespace {
struct Signed {
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk;
    std::array<unsigned char, slhdsa::SIGNATURE_SIZE> sig;
};

// One fixed message, context and valid signature, made once.
constexpr std::array<unsigned char, 32> SIGNED_MESSAGE{0x51, 0x48, 0x67};
constexpr std::array<unsigned char, 3> CTX{'h', 'g', '1'};

const Signed& ValidSignature()
{
    static const Signed s = [] {
        std::array<unsigned char, slhdsa::SEED_SIZE> seed{};
        for (size_t i = 0; i < seed.size(); ++i) seed[i] = static_cast<unsigned char>(i);
        std::array<unsigned char, slhdsa::SECRET_KEY_SIZE> sk;
        Signed r;
        slhdsa::KeyGen(seed, r.pk, sk);
        const bool ok = slhdsa::Sign(sk, SIGNED_MESSAGE, CTX, r.sig);
        assert(ok);
        assert(slhdsa::Verify(r.pk, SIGNED_MESSAGE, CTX, r.sig));
        return r;
    }();
    return s;
}
} // namespace

void initialize_crypto_slhdsa_verify() { (void)ValidSignature(); }

FUZZ_TARGET(crypto_slhdsa_verify, .init = initialize_crypto_slhdsa_verify)
{
    FuzzedDataProvider fdp{buffer.data(), buffer.size()};
    const Signed& valid = ValidSignature();

    if (fdp.ConsumeBool()) {
        // Arbitrary inputs of arbitrary lengths; mostly the right key and signature lengths so verification runs.
        const bool right_lengths = fdp.ConsumeBool();
        const auto pk = right_lengths ? ConsumeFixedLengthByteVector(fdp, slhdsa::PUBLIC_KEY_SIZE) : ConsumeRandomLengthByteVector(fdp, 64);
        const auto ctx = ConsumeRandomLengthByteVector(fdp, 300);
        const auto msg = ConsumeRandomLengthByteVector(fdp, 1024);
        const auto sig = right_lengths ? ConsumeFixedLengthByteVector(fdp, slhdsa::SIGNATURE_SIZE) : ConsumeRandomLengthByteVector(fdp, slhdsa::SIGNATURE_SIZE + 16);
        const bool ok = slhdsa::Verify(pk, msg, ctx, sig);
        if (pk.size() != slhdsa::PUBLIC_KEY_SIZE || sig.size() != slhdsa::SIGNATURE_SIZE || ctx.size() > slhdsa::MAX_CONTEXT_SIZE) assert(!ok);
        return;
    }

    // The valid signature with fuzzer-chosen bytes changed: it verifies only if nothing changed.
    std::array<unsigned char, slhdsa::PUBLIC_KEY_SIZE> pk = valid.pk;
    std::array<unsigned char, slhdsa::SIGNATURE_SIZE> sig = valid.sig;
    LIMITED_WHILE(fdp.remaining_bytes() > 0, 64)
    {
        const uint8_t mask = fdp.ConsumeIntegral<uint8_t>();
        if (fdp.ConsumeBool()) {
            pk[fdp.ConsumeIntegralInRange<size_t>(0, pk.size() - 1)] ^= mask;
        } else {
            sig[fdp.ConsumeIntegralInRange<size_t>(0, sig.size() - 1)] ^= mask;
        }
    }
    const bool changed = pk != valid.pk || sig != valid.sig;
    assert(slhdsa::Verify(pk, SIGNED_MESSAGE, CTX, sig) == !changed);
}
