// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_CRYPTO_SLHDSA_SLHDSA_H
#define QUICKSILVER_CRYPTO_SLHDSA_SLHDSA_H

#include <cstddef>
#include <span>

/** SLH-DSA (FIPS 205, August 2024), parameter set SLH-DSA-SHA2-128s only:
 *  n=16, h=63, d=7, h'=9, a=12, k=14, lg_w=4, m=30.
 *
 *  Keys and signatures are plain byte strings in the FIPS 205 encodings:
 *    public key  PK = PK.seed || PK.root                       (32 bytes)
 *    secret key  SK = SK.seed || SK.prf || PK.seed || PK.root  (64 bytes)
 *    signature  SIG = R || SIG_FORS || SIG_HT                  (7,856 bytes)
 *
 *  All hashing goes through CSHA256 / CHMAC_SHA256. Verification is safe on
 *  attacker-controlled input of any length: wrong-length keys, signatures and
 *  contexts are rejected before anything is read.
 */
namespace slhdsa {

static constexpr size_t N = 16;
static constexpr size_t PUBLIC_KEY_SIZE = 2 * N;     // 32
static constexpr size_t SECRET_KEY_SIZE = 4 * N;     // 64
static constexpr size_t SIGNATURE_SIZE = 7856;
static constexpr size_t SEED_SIZE = 3 * N;           // 48: SK.seed || SK.prf || PK.seed
static constexpr size_t ADDRND_SIZE = N;             // 16
static constexpr size_t MAX_CONTEXT_SIZE = 255;

/** FIPS 205 slh_keygen_internal (Algorithm 18).
 *  seed = SK.seed || SK.prf || PK.seed (48 bytes). Writes pk (32 bytes) and sk (64 bytes).
 *  The caller owns and cleanses seed and sk. */
void KeyGen(std::span<const unsigned char, SEED_SIZE> seed,
            std::span<unsigned char, PUBLIC_KEY_SIZE> pk_out,
            std::span<unsigned char, SECRET_KEY_SIZE> sk_out);

/** FIPS 205 slh_sign (Algorithm 22), pure interface:
 *  signs M' = 0x00 || len(ctx) || ctx || msg.
 *  addrnd empty: deterministic variant (opt_rand = PK.seed).
 *  addrnd of 16 bytes: hedged variant with that randomness (for tests; production signing is deterministic).
 *  Returns false, leaving sig_out unspecified, if ctx is longer than 255 bytes or addrnd is neither 0 nor 16 bytes. */
[[nodiscard]] bool Sign(std::span<const unsigned char, SECRET_KEY_SIZE> sk,
                        std::span<const unsigned char> msg,
                        std::span<const unsigned char> ctx,
                        std::span<unsigned char, SIGNATURE_SIZE> sig_out,
                        std::span<const unsigned char> addrnd = {});

/** FIPS 205 slh_verify (Algorithm 24), pure interface.
 *  Returns false for a pk that is not 32 bytes, a sig that is not 7,856 bytes or a ctx longer than 255 bytes. */
[[nodiscard]] bool Verify(std::span<const unsigned char> pk,
                          std::span<const unsigned char> msg,
                          std::span<const unsigned char> ctx,
                          std::span<const unsigned char> sig);

/** FIPS 205 slh_sign_internal (Algorithm 19): signs msg as given (no domain separator or context).
 *  Exposed for the known-answer tests; use Sign. addrnd as for Sign. */
[[nodiscard]] bool SignInternal(std::span<const unsigned char, SECRET_KEY_SIZE> sk,
                                std::span<const unsigned char> msg,
                                std::span<unsigned char, SIGNATURE_SIZE> sig_out,
                                std::span<const unsigned char> addrnd = {});

/** FIPS 205 slh_verify_internal (Algorithm 20). Exposed for the known-answer tests; use Verify. */
[[nodiscard]] bool VerifyInternal(std::span<const unsigned char> pk,
                                  std::span<const unsigned char> msg,
                                  std::span<const unsigned char> sig);

} // namespace slhdsa

#endif // QUICKSILVER_CRYPTO_SLHDSA_SLHDSA_H
