// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// Quicksilver Cuckatoo PoW — public, consensus-facing API.
// Wraps the vendored Tromp verifier/solver behind a runtime-EDGEBITS interface.
#ifndef QUICKSILVER_CRYPTO_CUCKATOO_CUCKATOO_H
#define QUICKSILVER_CRYPTO_CUCKATOO_CUCKATOO_H

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <utility>
#include <vector>

#include <uint256.h>

namespace cuckatoo {

static constexpr int PROOFSIZE = 42;              // 42-cycle, fixed
using Cycle = std::array<uint32_t, PROOFSIZE>;    // edge indices, ascending
using SolverProgressCallback = std::function<void(uint32_t nonce)>;
//! Decides whether a verified cycle satisfies the caller's target. A rejected
//! cycle does not end the sweep; solving resumes at the following nonce.
//! The multi-device coordinator never calls progress, cancel, or accept concurrently.
using SolverAcceptPredicate = std::function<bool(const Cycle&, uint32_t nonce)>;
//! Polled by every solve loop; returning true abandons the sweep and returns
//! false to the caller. A grind is the longest uninterruptible span in the node
//! — one GPU attempt can block for the full no-progress window and a CPU sweep
//! for its whole budget — so shutdown has to reach inside it, not merely between
//! calls. An empty callback never cancels.
using SolverCancelCallback = std::function<bool()>;

//! Why a GPU solve attempt ended. A bool says only "did we get a cycle", which
//! conflates a dead card with an unlucky nonce window — on a CUDA test node that made a
//! failed GPU look like a slow grind for hours. This layer has no logging (it
//! links Threads and nothing else), so the reason is reported out and the node
//! logs it. Declared here rather than in gpu_solver.h because dispatch passes it
//! through the public solve entry points, and gpu_solver.h includes this header.
enum class GpuSolveStatus {
    kSolved,        //!< a cycle was parsed from stdout; dispatch overwrites this if self-verify fails
    kNoSolver,      //!< no eligible helper configured, CPU-only mode, or preimage too short
    kNoCycle,       //!< the solver ran and exited 0 without producing a cycle
    kNoGpuDevice,   //!< no usable graphics card: none selected, chosen missing, or exit 4
    kDeviceFault,   //!< the device faulted mid-solve, e.g. a driver watchdog reset (exit 5)
    kSolverError,   //!< the solver exited non-zero, or a parsed cycle failed self-verify
    kTimedOut,      //!< killed by the no-progress watchdog
    kCancelled,     //!< the caller cancelled the attempt
};

struct GpuDeviceFault {
    GpuDeviceFault() = default;
    GpuDeviceFault(std::string device_in, GpuSolveStatus status_in, std::string detail_in = {})
        : device{std::move(device_in)}, status{status_in}, detail{std::move(detail_in)} {}
    std::string device;
    GpuSolveStatus status{GpuSolveStatus::kNoCycle};
    //! What the bridge saw, for the debug log: the helper could not be started,
    //! its exit code, or why it was stopped. The status alone cannot tell a
    //! helper that never ran from one that ran and failed (F-727).
    std::string detail;
};

//! Length of a block pre-pow: the CBlockHeader prefix through nNonce. Kept here so
//! the solver entry points do not depend on primitives/block.h; a static_assert in
//! node/block_solve.cpp fences it against CBlockHeader::PREPOW_SIZE.
inline constexpr size_t PREPOW_BYTES{84};

//! SipHash keys derived from a block's 84-byte pre-pow prefix.
struct Keys { uint64_t k0, k1, k2, k3; };

//! Derive keys from the serialized pre-pow header bytes (len is normally PREPOW_BYTES).
Keys CuckatooSetHeader(const unsigned char* header, uint32_t headerlen);

//! blake2b over the LE-serialized cycle. The value thresholded by nBits.
uint256 CuckatooProofHash(const Cycle& cycle);

//! Returns true iff `cycle` is a valid 42-cycle in the graph keyed by `keys`
//! at graph size `edgebits`. Consensus. ~1 us. edgebits must be in {19,28}.
bool CuckatooVerify(const Cycle& cycle, const Keys& keys, uint8_t edgebits);
bool ConsensusVerifiesEdgeBits(uint8_t edgebits);

//! Mining only — NEVER call from validation. Sweeps nonces start_nonce ..
//! start_nonce+max_attempts-1 (written into the pre-pow's nNonce slot), solving
//! the graph keyed by each, until a 42-cycle is found. On success fills `out`
//! with the cycle, sets `out_nonce` to the winning nonce, and returns true.
//! Reuses one multi-threaded solver context across the sweep. edgebits in {19,28}
//! (block PoW shares the per-tx E28 graph size; a single E28 solver serves both).
//! When cpu_fallback is false, a failed GPU attempt returns false WITHOUT running
//! the CPU solver. The caller declined the CPU path at this graph size; see
//! node::CpuBlockMiningAllowed and vault::AllowsTxPowCpuFallback. This layer
//! does not know why.
//! A GPU cycle that fails self-verify is reported as kSolverError, not kSolved.
//! `accept`, when non-empty, is called for every verified cycle. A rejection
//! resumes at the following nonce; only an accepted proof ends the sweep.
//! `discarded_cycles` counts CPU candidates rejected by the consensus verifier.
//! `gpu_faults` receives the cards benched during this call.
//! `gpu_discovery` receives the discovery result from the current call.
bool CuckatooSolve(const std::array<unsigned char, PREPOW_BYTES>& prepow, uint8_t edgebits,
                   uint32_t start_nonce, uint32_t max_attempts,
                   Cycle& out, uint32_t& out_nonce, bool cpu_fallback = true,
                   const SolverProgressCallback& progress = {},
                   const SolverCancelCallback& cancel = {},
                   GpuSolveStatus* gpu_status = nullptr,
                   uint32_t* discarded_cycles = nullptr,
                   const SolverAcceptPredicate& accept = {},
                   std::vector<GpuDeviceFault>* gpu_faults = nullptr,
                   std::string* gpu_discovery = nullptr);

//! Mining only — variable-length pre-image grinder. Sweeps start_nonce ..
//! start_nonce+max_attempts-1, writing each nonce as the trailing 4 LE bytes of a
//! `len`-byte copy of `prepow` (no 4-byte-alignment requirement), solving the graph
//! keyed by each until a 42-cycle is found. On success fills `out`, sets `out_nonce`,
//! returns true. edgebits in {19,28}.
//! When cpu_fallback is false, a failed GPU attempt returns false WITHOUT running
//! the CPU solver. The caller declined the CPU path at this graph size; see
//! node::CpuBlockMiningAllowed and vault::AllowsTxPowCpuFallback. This layer
//! does not know why.
//! A GPU cycle that fails self-verify is reported as kSolverError, not kSolved.
//! A CPU cycle that fails self-verify is swept past; see `discarded_cycles`.
//! `accept`, when non-empty, is called for every verified cycle. A rejection
//! resumes at the following nonce; only an accepted proof ends the sweep.
//! For solver outputs and status reporting, see CuckatooSolve.
bool CuckatooSolveBytes(const unsigned char* prepow, size_t len, uint8_t edgebits,
                        uint32_t start_nonce, uint32_t max_attempts,
                        Cycle& out, uint32_t& out_nonce, bool cpu_fallback = true,
                        const SolverProgressCallback& progress = {},
                        const SolverCancelCallback& cancel = {},
                        GpuSolveStatus* gpu_status = nullptr,
                        uint32_t* discarded_cycles = nullptr,
                        const SolverAcceptPredicate& accept = {},
                        std::vector<GpuDeviceFault>* gpu_faults = nullptr,
                        std::string* gpu_discovery = nullptr);

//! Where the solver's F-265 capture line goes (graph.hpp). The solver cannot reach
//! the logger, so the node installs a sink that writes to debug.log (F-414, owner
//! ruling 2026-10-03: a capture must not fail the test it happens in through stderr;
//! CI greps debug.log for it instead). The sink gets one whole line without its
//! newline. With no sink installed, the line goes to stderr.
using F265CaptureSink = void (*)(const char* line);
void SetF265CaptureSink(F265CaptureSink sink);
F265CaptureSink GetF265CaptureSink();

} // namespace cuckatoo

#endif // QUICKSILVER_CRYPTO_CUCKATOO_CUCKATOO_H
