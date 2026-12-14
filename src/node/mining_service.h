// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_NODE_MINING_SERVICE_H
#define QUICKSILVER_NODE_MINING_SERVICE_H

#include <consensus/amount.h>
#include <crypto/cuckatoo/cuckatoo.h>
#include <interfaces/node.h>
#include <script/script.h>
#include <sync.h>
#include <util/chaintype.h>
#include <util/result.h>
#include <util/time.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <thread>
#include <vector>

class ArgsManager;
class CBlock;
class ChainstateManager;
namespace interfaces { class Mining; }

namespace node {

//! Trailing-window count of solver attempts, so the reported rate describes the
//! miner now rather than averaged over the whole session.
//!
//! The session average it replaces had a ramp: it divides by the seconds since
//! arming, which include the IBD wait, the first template build and the solver
//! process spawn, so a healthy miner reads far below its true rate for as long as
//! that dead time is a meaningful share of the session. It is also unable to
//! answer the question the number exists for -- a card that dies an hour in keeps
//! reporting the hour's average, and a card that comes back takes another hour to
//! say so.
//!
//! One second per bucket over WINDOW_SECONDS. Time is passed in rather than read
//! so the window is testable at exact instants; MiningService passes the steady
//! clock, which cannot step backwards under a wall-clock adjustment.
class AttemptRateWindow
{
public:
    //! Shorter than the 5-minute block interval, so a change in the miner shows up
    //! within one block; four times the solver's 30 s no-progress watchdog, so a
    //! killed solver reads as decay rather than a cliff; and long enough to hold
    //! ~75 samples at the E28 reference rate of ~1.6 s per graph.
    static constexpr int64_t WINDOW_SECONDS{120};

    //! Record one solver attempt observed at `now`.
    void Record(SteadySeconds now) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    //! Attempts per second at `now`, or nullopt when no attempt has ever been
    //! observed -- the genuinely unknown case, which callers must render as a
    //! warming-up state and never as a rate of zero.
    //!
    //! When the last attempt has fallen out of the window the result is the rate
    //! implied by that one attempt, 1/(seconds since it): the upper bound on a
    //! rate consistent with having seen nothing since. A quiet miner therefore
    //! decays towards zero instead of snapping to it, which keeps a legitimately
    //! slow solver (CPU fallback at E28 runs ~52 s per graph) distinguishable from
    //! a stopped one.
    std::optional<double> Rate(SteadySeconds now) const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    //! Forget every recorded attempt; called when a mining session starts.
    void Reset() EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

private:
    static size_t Index(int64_t second) { return static_cast<size_t>(((second % WINDOW_SECONDS) + WINDOW_SECONDS) % WINDOW_SECONDS); }

    mutable Mutex m_mutex;
    std::array<uint64_t, WINDOW_SECONDS> m_buckets GUARDED_BY(m_mutex){};
    //! Second of the first and most recent attempts. Unset before the first one.
    std::optional<int64_t> m_first GUARDED_BY(m_mutex);
    std::optional<int64_t> m_last GUARDED_BY(m_mutex);
};

//! Snapshot of the background mining role's state and this-session mint telemetry.
struct MiningStatus {
    bool active{false};
    std::string address;                 //!< payout address (empty if never started)
    std::string payout_script;           //!< payout script, lowercase hex (empty if never started)
    int64_t blocks_found{0};             //!< blocks mined this session
    CAmount coins_minted_session{0};     //!< sum of coinbase value of blocks mined this session
    uint64_t attempts{0};                //!< graphs attempted this session
    int64_t start_time{0};               //!< unix seconds when the current run started (0 if never)
    int64_t last_block_time{0};          //!< unix seconds of last mined block (0 if none)
    //! Whether the last solver attempt said anything was wrong, and what. A node
    //! with a card off the PCIe bus used to advertise an active mining role and
    //! nothing else for seven hours; these two fields are what names the failure.
    bool solver_ok{true};
    std::string last_solver_error;
    //! True when that fault was a card's (the window returned gpu_faults), so
    //! BuildMiningStatus may clear it once the stats table has no faulted card (F-534).
    bool solver_fault_from_card{false};
    //! True when the fault is specifically "no solver is configured", as opposed to a
    //! solver that ran and failed. The message alone cannot carry this: it is written
    //! for quicksilver-daemon and names -cuckatoosolver, a flag a GUI user has no way to set.
    //! The GUI substitutes its own wording for this case and points at the control it
    //! actually has, so it needs the fault's identity, not its prose.
    bool solver_missing{false};
    //! Whether a block can be solved in this configuration: a graphics card is
    //! in use, or CPU block mining is permitted. False is the halted state
    //! — armed, with no solver and no permitted fallback — and it is known at
    //! arming, not after the first solve attempt. This member is the permit
    //! Start() published for the armed worker; an idle reading asks
    //! BlockSolvingPossible live instead (BuildMiningStatus, F-426), so the
    //! default true is not what an idle snapshot reports.
    bool block_solving_possible{true};
    //! The block the worker is grinding right now, as opposed to the last block
    //! anybody assembled. BlockAssembler's currentblocktx/currentblockweight are
    //! process-wide static variables stamped by whichever caller assembled last -- an RPC
    //! getblocktemplate overwrites them without the miner's template changing at
    //! all -- so they cannot answer "is my transfer in the block being worked
    //! on?". These can: the worker publishes each template it starts grinding,
    //! including replacements triggered by relay-pool updates.
    int64_t template_height{0};          //!< height of the block being ground (0 if none)
    int64_t template_transactions{0};    //!< transactions in it, excluding the coinbase
};

//! Opt-in, off-by-default background block-mining role. Owns one worker thread that
//! builds templates, solves via the CPU/GPU dispatch seam, and submits blocks.
class MiningService
{
public:
    MiningService(ChainstateManager& chainman, interfaces::Mining& mining);
    ~MiningService();

    MiningService(const MiningService&) = delete;
    MiningService& operator=(const MiningService&) = delete;

    //! Launch the worker with the given payout target. Returns false if already active.
    bool Start(const CScript& payout_script, const std::string& payout_address)
        EXCLUSIVE_LOCKS_REQUIRED(!m_thread_mutex, !m_stats_mutex);
    //! Signal the worker to stop and join it. Safe to call when already stopped.
    void Stop() EXCLUSIVE_LOCKS_REQUIRED(!m_thread_mutex);
    //! Signal-only stop (no join); used to order shutdown before joining elsewhere.
    void Interrupt() EXCLUSIVE_LOCKS_REQUIRED(!m_thread_mutex);

    bool IsActive() const { return m_active.load(); }
    //! F-578: the coinbase of every block this service mines claims 0, giving up
    //! the subsidy and the per-transaction mint allowance. Set once from init.
    //! While set, Start() refuses any payout script ZeroClaimPayoutAllowed rejects.
    void SetZeroClaim(bool zero_claim) { m_zero_claim.store(zero_claim); }
    bool ZeroClaim() const { return m_zero_claim.load(); }
    //! D8 (F-724): whether a block built on the current tip may no longer pay this script: from the
    //! post-quantum fork height only witness v2 (slhdsa) and OP_RETURN payouts (see IsAllowedOutputFromPQFork).
    bool PayoutRefusedForNextBlock(const CScript& payout_script) const;
    //! F-610: whether the worker may mine before any peer has sent headers.
    //! Starts at the chain's default (MineWithoutPeersDefault); init sets it
    //! from -minewithoutpeers before RPC becomes callable.
    void SetMineWithoutPeers(bool mine_without_peers) { m_mine_without_peers.store(mine_without_peers); }
    bool MineWithoutPeers() const { return m_mine_without_peers.load(); }
    //! True while the worker is armed and deferring in MiningShouldWaitForSync.
    bool WaitingForSync() const { return m_waiting_for_sync.load(); }
    MiningStatus GetStatus() const EXCLUSIVE_LOCKS_REQUIRED(!m_stats_mutex);
    //! Solver attempts per second over the trailing window, or nullopt when no
    //! attempt has been observed this session. See AttemptRateWindow.
    std::optional<double> RecentAttemptRate() const;
    //! Publish one completed solve window, including faults hidden by another card's success.
    void RecordSolverOutcome(cuckatoo::GpuSolveStatus status, bool cpu_fallback,
                             const std::vector<cuckatoo::GpuDeviceFault>& gpu_faults)
        EXCLUSIVE_LOCKS_REQUIRED(!m_stats_mutex);

    //! Same signature as node::SolveBlockPoW.
    using SolveFn = std::function<bool(ChainstateManager&, CBlock&, uint64_t&, bool,
                                       const std::function<bool()>&, const std::function<void()>&,
                                       cuckatoo::GpuSolveStatus*, std::vector<cuckatoo::GpuDeviceFault>*)>;
    //! Tests only: the worker calls `solve` in place of node::SolveBlockPoW for
    //! every window. Call before Start() only: the worker copies it once when it
    //! starts, so a later call races with nothing and changes nothing until the
    //! next Start(). Empty (the production state) means node::SolveBlockPoW.
    void SetSolveFunctionForTesting(SolveFn solve) { m_solve_for_testing = std::move(solve); }

private:
    void Run(CScript payout_script) EXCLUSIVE_LOCKS_REQUIRED(!m_stats_mutex);

    //! Empty in production; see SetSolveFunctionForTesting.
    SolveFn m_solve_for_testing;

    ChainstateManager& m_chainman;
    interfaces::Mining& m_mining;

    std::atomic<bool> m_active{false};
    std::atomic<bool> m_interrupt{false};
    std::atomic<bool> m_zero_claim{false};
    std::atomic<bool> m_mine_without_peers;
    std::atomic<bool> m_waiting_for_sync{false};
    //! Graphs attempted this session. Counted off the solver's per-attempt progress
    //! callback rather than the nonce budget: the budget bills 4096 for a window
    //! that finds nothing and zero for one that finds a cycle, which made a dead
    //! GPU read as 402k attempts/s. Lock-free because the CPU solver fires this
    //! once per graph.
    std::atomic<uint64_t> m_attempts{0};
    //! Same attempts, bucketed by arrival second, for the reported rate. The
    //! session counter above answers "has this solver ever produced anything";
    //! this answers "is it producing anything now", and only the second question
    //! can be asked of a number.
    AttemptRateWindow m_rate;
    //! Serializes Start/Stop/Interrupt so a concurrent startmining cannot
    //! assign m_thread while Stop is joining it (std::thread assignment to a
    //! joinable thread calls std::terminate). Taken before m_stats_mutex.
    Mutex m_thread_mutex;
    std::thread m_thread GUARDED_BY(m_thread_mutex);

    mutable Mutex m_stats_mutex;
    MiningStatus m_status GUARDED_BY(m_stats_mutex);
};

//! F-706: a block's header time is stamped when its search window starts, so a
//! window must be short for a found block to carry a current time. Each window
//! is sized from the miner's own measured rate to last about
//! WINDOW_TARGET_SECONDS. Nothing is cut off mid-graph: the solver finishes the
//! graphs it was given and returns, and the next window refreshes the time.
static constexpr int64_t WINDOW_TARGET_SECONDS{60};
//! A window still running at twice the target (a card that slowed down after
//! its window was sized) is ended through the abandon predicate. It is an
//! ordinary unsolved window: same template, fresh time, no tip wait.
static constexpr int64_t WINDOW_CAP_SECONDS{2 * WINDOW_TARGET_SECONDS};
//! The window size before F-706, kept as the ceiling for a very fast miner.
static constexpr uint64_t MAX_WINDOW_GRAPHS{4096};
//! Before any rate is known (the first window of a session), a short fixed
//! window: about 9 s on one E28 card at ~0.46 graphs/s, and enough attempts
//! for the next window's rate.
static constexpr uint64_t FIRST_WINDOW_GRAPHS{4};

//! Graphs for the next window at `rate` attempts per second:
//! clamp(round(rate * WINDOW_TARGET_SECONDS), 1, MAX_WINDOW_GRAPHS), or
//! FIRST_WINDOW_GRAPHS when no rate is known yet.
uint64_t MiningWindowBudget(std::optional<double> rate);

//! Whether a solve window sends the worker to the bounded tip wait instead of
//! straight into the next window: no card, no solver, or every card benched,
//! with the CPU fallback off (F-651).
bool WaitForTipAfterWindow(bool solved, cuckatoo::GpuSolveStatus status, bool cpu_fallback,
                           const std::vector<cuckatoo::GpuDeviceFault>& faults);

//! Compute a GUI/RPC-facing status snapshot from the live service + chain tip.
interfaces::MiningStatus BuildMiningStatus(const MiningService& svc, ChainstateManager& chainman);

//! Live read of -allowcpumining through CpuBlockMiningAllowed.
//! MiningService calls this once per arming, at the start of the mining
//! thread, not at process start. A settings change is visible on the next call.
bool CpuBlockFallbackEnabled(uint8_t edgebits);

//! True when this process can solve a block at `edgebits`: a graphics card is
//! in use, or CpuBlockFallbackEnabled. Same live read as the fallback bit.
bool BlockSolvingPossible(uint8_t edgebits);

//! True when the service may mine to `payout_script` with zero-claim on: the
//! script begins with OP_RETURN, so it is provably unspendable and turning
//! zero-claim on by mistake costs nothing.
bool ZeroClaimPayoutAllowed(const CScript& payout_script);

//! Decode an address and start the service on it. Idempotent when the service
//! is already active on the SAME address; errors when active on a different one.
util::Result<void> StartMining(MiningService& svc, const std::string& payout_address);

//! Start the service on a raw payout script. Idempotent when already active on
//! the same script in raw-script mode; errors when active on a different target.
util::Result<void> StartMining(MiningService& svc, const CScript& payout_script);

// Returns true if the background miner should defer instead of building on the
// current tip: the node is still importing blocks from disk, it knows of a
// more-work header chain it has not yet connected, or (unless
// mine_without_peers) no peer has sent it headers since startup (F-610).
// Deliberately does NOT consult the wall-clock tip-age (max_tip_age): a node
// whose peers' headers show it at the frontier mines however old its tip is.
// Takes cs_main internally; the caller must not already hold it.
bool MiningShouldWaitForSync(const ChainstateManager& chainman, bool mine_without_peers);
//! As above, with the chain's default for -minewithoutpeers.
bool MiningShouldWaitForSync(const ChainstateManager& chainman);

//! F-610 (owner, 2026-11-13): main never mines before a peer's headers arrive.
//! The test chains let a lone node mine by default: sandbox, and publictest,
//! where isolated nodes run the real-card checks.
bool MineWithoutPeersDefault(ChainType chain);

//! Reads -minewithoutpeers for this chain. The option does not exist on main,
//! so setting it there is an error rather than silently ignored.
util::Result<bool> ReadMineWithoutPeers(const ArgsManager& args, ChainType chain);

} // namespace node

#endif // QUICKSILVER_NODE_MINING_SERVICE_H
