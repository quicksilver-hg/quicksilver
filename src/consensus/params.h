// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_CONSENSUS_PARAMS_H
#define QUICKSILVER_CONSENSUS_PARAMS_H

#include <consensus/amount.h>
#include <uint256.h>

#include <chrono>
#include <cstdint>
#include <limits>

namespace Consensus {

/**
 * Parameters that influence chain consensus.
 */
struct Params {
    uint256 hashGenesisBlock;
    /** Proof of work parameters */
    uint256 powLimit;
    /** Quicksilver: Cuckatoo graph size for the BLOCK PoW. Consensus.
     *  {19 sandbox, 28 publictest/main}. Unified with the per-tx PoW graph size so a
     *  single E28 solver serves both; block difficulty comes from the target
     *  (cycles-per-block), not a larger graph. */
    uint8_t nEdgeBits;
    /** Quicksilver: Cuckatoo graph size for the PER-TX PoW. Consensus.
     *  {19 sandbox, 28 publictest/main}. Verify cost is EDGEBITS-invariant. */
    uint8_t nTxEdgeBits;
    /** Quicksilver: per-tx PoW target ceiling (the value thresholded against
     *  blake2b(cycle)). GetTxPowTarget applies the block-coupled congestion law
     *  and never returns a target easier than this ceiling. */
    uint256 txPowLimit;
    /** Quicksilver per-transaction PoW anchor: max age (in blocks) of a tx's PoW anchor: the W grace
     *  window. A tx's nAnchorHeight must satisfy tip_height - nMaxAnchorAge <=
     *  nAnchorHeight <= tip_height. */
    int nMaxAnchorAge;
    /** Quicksilver congestion-floor parameters. Public-network values
     *  are Phase 3 calibrated; sandbox keeps smaller windows/targets for fast tests. */
    int nCongestionTargetPermille; //!< target block fullness T, in permille (500 = 0.5)
    int nCongestionStepDenom;      //!< max per-block step s = 1/denom
    int nCongestionMaxMultiplier;  //!< m_cap: ceiling on the congestion multiplier
    int nBaseWorkMAWindow;         //!< blocks averaged for base_coupled (difficulty smoothing)
    uint32_t nTxWorkCouplingK;     //!< K: divides MA(blockwork) to set the per-tx base floor
    /** Quicksilver Frame-B mint: coins minted to the block miner per valid
     *  per-tx PoW (the cap C). Public-network values are Phase 3 calibrated;
     *  sandbox keeps a test-scale value. */
    CAmount nTxPowMint;
    /** Quicksilver byte-pricing flag day: serialized bytes that cost one unit of base
     *  work. RequiredTxWork charges bytes/nTxWorkRefBytes of base, so a transaction
     *  is priced by what it writes to everyone's disk rather than by existing.
     *  Denominated in WITH-WITNESS serialized bytes: weight is 4*total - 3*witness,
     *  so weight overstates an attacker's cost by up to 4x in their favour, and the
     *  witness discount is fee-market residue in a feeless chain. 4,739 = R/4 where
     *  R = 18,957 is the calibration weight reference. Uniform across networks. */
    uint32_t nTxWorkRefBytes;
    /** Quicksilver byte-pricing flag day: net new UTXOs that cost one unit of base work.
     *  ADDITIVE with the byte term, not max() -- under max() it is inert, because
     *  the bloat shape is already byte-heavy. M5 measured chainstate at 75-83% of
     *  an operator's real on-disk cost, so UTXO creation, not transaction bytes, is
     *  what a storage bound must price. Uniform across networks. */
    uint32_t nTxUtxoRefCount;
    /** Quicksilver byte-pricing flag day: ceiling on the total per-tx mint one block may
     *  authorize (decision criterion 4). Without it, maximum issuance depends on
     *  how small transactions are -- M4 measured a 357x span. Applied inside
     *  GetBlockMintAllowance, so the assembler and the validator cannot disagree. */
    CAmount nMaxBlockMint;
    /** Quicksilver tail emission: genesis per-block base subsidy S0 — the top of the
     *  linear bootstrap ramp. FINALIZED (round-S0 anchor): 50 COIN, so the bootstrap
     *  subsidies sum to ≈26.8M COIN at most. A block may claim less than its allowance and
     *  the rest is never created (F-578), so this is a ceiling, not the supply. Legible
     *  headline subsidy, distinct from the 1-COIN tail. See doc/design/tail-emission.md. */
    CAmount nInitialSubsidy;
    /** Quicksilver tail emission: perpetual per-block tail subsidy, reached at the end of
     *  bootstrap and paid forever after. Main and publictest pay 1 COIN per block.
     *  See doc/design/tail-emission.md. */
    CAmount nTailSubsidy;
    /** Quicksilver tail emission: bootstrap length N in blocks. The ramp spans [0, N);
     *  at height >= N the subsidy is exactly nTailSubsidy. FINALIZED: main/publictest
     *  = 1'051'920 (10 yr @ 5-min: 288 blk/day × 365.25 × 10). sandbox uses a small N
     *  (150) as a deliberate test convenience so functional tests cross the tail fast. */
    int nBootstrapBlocks;
    /** Quicksilver 1.0 fork height F (F-724). From F on, the block subsidy follows curve I
     *  (see nForkSubsidy), and every output must be witness v2 or OP_RETURN (D8).
     *  Default: never (int max), so a params block that does not set it keeps the old curve. */
    int nPQForkHeight{std::numeric_limits<int>::max()};
    /** Quicksilver secp256k1 sunset height (F-724). From this height on, any attempt to verify a
     *  non-empty ECDSA signature fails the script (SCRIPT_VERIFY_NO_SECP), so coins locked
     *  only by secp256k1 keys can no longer move. Must be above nPQForkHeight when set.
     *  Default: never (int max). */
    int nSecpSunsetHeight{std::numeric_limits<int>::max()};
    /** Quicksilver curve I: the subsidy at the fork height F. For F <= h < nBootstrapBlocks the
     *  subsidy is min(ramp(h), I(h)), where I falls geometrically from nForkSubsidy at F to
     *  nTailSubsidy at nBootstrapBlocks. Never above the ramp, so the fork is a soft fork.
     *  See GetBlockSubsidy and doc/design/tail-emission.md. */
    CAmount nForkSubsidy{0};
    bool fPowAllowMinDifficultyBlocks;
    bool fPowNoRetargeting;
    /** Quicksilver: when true, BLOCK PoW does not require a real Cuckatoo 42-cycle —
     *  only the (trivial) target threshold on CuckatooProofHash is checked. Restores
     *  upstream's "trivial-but-real" sandbox PoW invariant, which the Cuckatoo
     *  migration broke (real cycle-finding is target-independent in cost, making the
     *  100-block maturity fixtures take ~6 min). Set true ONLY on sandbox — a private,
     *  never-production network. Per-tx PoW is unaffected. Default false (fail-secure:
     *  a params block that forgets to set it still requires real block PoW). */
    bool fBlockPowNoCycle{false};
    /** Quicksilver: when true, per-tx PoW does not require solving or verifying a
     *  real Cuckatoo 42-cycle — only the target threshold on CuckatooProofHash is
     *  produced and checked (the anchor recency check is unaffected). Mirrors
     *  fBlockPowNoCycle for the PER-TX proof. Lets
     *  block-assembly tests that inject many txs (e.g. miner_tests' 1001-tx sigops
     *  case) avoid an infeasible per-tx grind. NOT set on any params by default — it
     *  is opt-in per test, so production and the audit-grade per-tx-PoW suites
     *  (txpow/mint/frame_b) always run the REAL CuckatooVerify. Default false. */
    bool fTxPowNoCycle{false};
    int64_t nPowTargetSpacing;
    int64_t nPowTargetTimespan;
    std::chrono::seconds PowTargetSpacing() const
    {
        return std::chrono::seconds{nPowTargetSpacing};
    }
    int64_t DifficultyAdjustmentInterval() const { return nPowTargetTimespan / nPowTargetSpacing; }
    /** The best chain should have at least this much work */
    uint256 nMinimumChainWork;
    /** By default assume that the signatures in ancestors of this block are valid */
    uint256 defaultAssumeValid;
};

} // namespace Consensus

#endif // QUICKSILVER_CONSENSUS_PARAMS_H
