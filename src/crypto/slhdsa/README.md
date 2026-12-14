# SLH-DSA-SHA2-128s

Stateless hash-based signatures, FIPS 205 (August 2024), parameter set
SLH-DSA-SHA2-128s only (n=16, h=63, d=7, h'=9, a=12, k=14, lg_w=4, m=30;
public key 32 bytes, secret key 64 bytes, signature 7,856 bytes).

Source: written for Quicksilver directly from FIPS 205 (final, not SPHINCS+
round 3); no third-party code is vendored here. MIT licence, like the rest of
the tree. All hashing uses the tree's `CSHA256` and `CHMAC_SHA256`, so the
SHA-256 SIMD paths selected by `SHA256AutoDetect` are reused; this parameter set
needs no SHA-512.

API (`slhdsa.h`): `KeyGen` (`slh_keygen_internal` from a 48-byte seed),
`Sign` / `Verify` (the pure interface, `M' = 0x00 || len(ctx) || ctx || M`;
deterministic unless a 16-byte `addrnd` is given), and `SignInternal` /
`VerifyInternal` (`slh_sign_internal` / `slh_verify_internal`, for the
known-answer tests).

Known-answer tests: `src/test/slhdsa_tests.cpp` with
`src/test/data/slhdsa_sha2_128s.json`, a subset of the NIST ACVP-Server vectors
(github.com/usnistgov/ACVP-Server, commit
c719d09ba78c58c8a2083f0967c23fafb2e088bc,
`gen-val/json-files/SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205/internalProjection.json`):
all 10 keyGen cases; 17 sigGen cases (pure and internal interface,
deterministic and with addrnd, contexts up to 255 bytes), checked by the
SHA-256 of the expected signature; 12 sigVer cases, including modified R,
SIG_FORS, SIG_HT and message, and too-short and too-long signatures. The
vectors are NIST data, see COPYING.
