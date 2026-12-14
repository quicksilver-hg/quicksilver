// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <vault/migration.h>

#include <arith_uint256.h>
#include <chainparams.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <crypto/cuckatoo/cuckatoo.h>
#include <interfaces/chain.h>
#include <key_io.h>
#include <policy/policy.h>
#include <script/solver.h>
#include <serialize.h>
#include <util/check.h>
#include <util/time.h>
#include <util/translation.h>
#include <vault/spend.h>

#include <algorithm>
#include <chrono>
#include <limits>
#include <set>

namespace vault {

int64_t MigrationTxWeight(size_t n_inputs, const MigrationSplitParams& params)
{
    return params.fixed_weight +
           int64_t{WITNESS_SCALE_FACTOR} * GetSizeOfCompactSize(n_inputs) +
           static_cast<int64_t>(n_inputs) * params.input_weight;
}

util::Result<std::vector<size_t>> SplitMigrationInputs(size_t n_inputs, const MigrationSplitParams& params)
{
    if (n_inputs == 0) return util::Error{Untranslated("There are no coins to move.")};
    if (params.input_weight <= 0 || params.fixed_weight < 0) return util::Error{Untranslated("Cannot size the transactions.")};

    // The most inputs one transaction can carry: weight grows with the count, so search it.
    const auto fits{[&](size_t k) {
        if (MigrationTxWeight(k, params) > params.max_weight) return false;
        if (params.input_sigops > 0 && uint64_t{k} * params.input_sigops > params.max_sigops) return false;
        return true;
    }};
    if (!fits(1)) return util::Error{Untranslated("A coin at this address does not fit in a standard transaction.")};
    size_t lo{1}, hi{n_inputs};
    while (lo < hi) {
        const size_t mid{lo + (hi - lo + 1) / 2};
        if (fits(mid)) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    const size_t per_tx{lo};

    // As few transactions as that allows, sized evenly: no small last transaction that
    // pays for its own fixed part.
    const size_t n_txs{(n_inputs + per_tx - 1) / per_tx};
    std::vector<size_t> counts(n_txs, n_inputs / n_txs);
    for (size_t i = 0; i < n_inputs % n_txs; ++i) ++counts[i];
    return counts;
}

std::map<CScript, MigrationAddress> CollectMigrationAddresses(const CVault& vault)
{
    AssertLockHeld(vault.cs_vault);

    // Which of the vault's scripts have been spent from (their key is revealed), and
    // which have a spend that has neither confirmed nor been abandoned.
    std::set<CScript> spent_from;
    std::set<CScript> pending;
    for (const auto& [txid, wtx] : vault.mapVault) {
        if (wtx.IsCoinBase()) continue;
        const bool unconfirmed{!wtx.isAbandoned() && vault.GetTxDepthInMainChain(wtx) == 0};
        for (const CTxIn& txin : wtx.tx->vin) {
            const CVaultTx* prev{vault.GetVaultTx(txin.prevout.hash)};
            if (!prev || txin.prevout.n >= prev->tx->vout.size()) continue;
            const CScript& script{prev->tx->vout[txin.prevout.n].scriptPubKey};
            // Abandoned spends count too: one that expired may have been relayed first.
            spent_from.insert(script);
            if (unconfirmed) pending.insert(script);
        }
    }

    std::map<CScript, MigrationAddress> out;
    const auto entry_for{[&](const CScript& script) -> MigrationAddress* {
        CTxDestination dest;
        if (!ExtractDestination(script, dest)) return nullptr;
        if (std::holds_alternative<WitnessV2SLHDSA>(dest)) return nullptr;
        auto [it, inserted]{out.try_emplace(script)};
        if (inserted) {
            it->second.dest = dest;
            it->second.script = script;
            it->second.exposed = spent_from.contains(script);
            it->second.pending_spend = pending.contains(script);
        }
        return &it->second;
    }};

    const int tip_height{vault.GetLastBlockHeight()};
    for (const auto& [txid, wtx] : vault.mapVault) {
        if (wtx.isAbandoned()) continue;
        const int depth{vault.GetTxDepthInMainChain(wtx)};
        if (depth < 0) continue;
        // Mirrors AvailableCoins: an unconfirmed transaction outside the relay pool may
        // never confirm, so its outputs are not counted.
        if (depth == 0 && !wtx.InRelayPool()) continue;
        const int to_maturity{wtx.IsCoinBase() ? vault.GetTxBlocksToMaturity(wtx) : 0};
        for (uint32_t i = 0; i < wtx.tx->vout.size(); ++i) {
            const CTxOut& txout{wtx.tx->vout[i]};
            if (!(vault.IsMine(txout) & ISMINE_SPENDABLE)) continue;
            const COutPoint outpoint{txid, i};
            if (vault.IsSpent(outpoint)) continue;
            MigrationAddress* entry{entry_for(txout.scriptPubKey)};
            if (!entry) continue;
            MigrationCoin coin{outpoint, txout, depth, to_maturity, vault.IsLockedCoin(outpoint)};
            entry->amount += txout.nValue;
            if (coin.blocks_to_maturity > 0) {
                ++entry->immature;
                const int mature{tip_height + coin.blocks_to_maturity};
                entry->mature_height = std::max(entry->mature_height.value_or(mature), mature);
            }
            if (coin.locked) ++entry->locked;
            if (coin.depth == 0) ++entry->unconfirmed;
            entry->coins.push_back(std::move(coin));
        }
    }
    // An address whose every coin is being spent still has to show: it is not empty yet.
    for (const CScript& script : pending) {
        if (vault.IsMine(script) & ISMINE_SPENDABLE) entry_for(script);
    }
    for (auto& [script, entry] : out) {
        std::sort(entry.coins.begin(), entry.coins.end(),
                  [](const MigrationCoin& a, const MigrationCoin& b) { return a.outpoint < b.outpoint; });
    }
    return out;
}

uint64_t MigrationBaseWork(CVault& vault, int anchor_height)
{
    // RequiredTxWorkForBytes at the reference size and no new outputs is the base itself.
    const auto ref_bytes{static_cast<uint64_t>(Params().GetConsensus().nTxWorkRefBytes)};
    return ExpectedTxPowCycles(vault.chain().txPowTarget(anchor_height, ref_bytes, /*nout=*/1, /*nin=*/1));
}

//! A slhdsa output's script: every one is the same size, so a placeholder sizes it.
static CScript PlaceholderSLHDSAScript()
{
    return GetScriptForDestination(WitnessV2SLHDSA{uint256::ONE});
}

//! The vault's estimate for a migration transaction of n inputs spending `coin`'s script.
static TxSize EstimateMigrationTx(const CVault& vault, const CTxOut& coin, size_t n, const CScript& dest_script)
{
    CMutableTransaction tx;
    tx.vin.resize(n);
    tx.vout.emplace_back(0, dest_script);
    return CalculateMaximumSignedTxSize(CTransaction(tx), &vault, std::vector<CTxOut>(n, coin));
}

namespace {
struct SplitSizing {
    MigrationSplitParams params;
    int64_t input_bytes{0};
    //! Bytes without the inputs and without the input count.
    int64_t fixed_bytes{0};
};
} // namespace

static util::Result<SplitSizing> SizeMigration(const CVault& vault, const CTxOut& coin, const CScript& dest_script)
{
    // Two estimates give the per-input and the fixed part exactly: both counts encode in
    // one byte, and every input spends the same script.
    const TxSize one{EstimateMigrationTx(vault, coin, 1, dest_script)};
    const TxSize two{EstimateMigrationTx(vault, coin, 2, dest_script)};
    if (one.weight < 0 || two.weight < 0) return util::Error{_("Missing solving data for estimating transaction size")};
    SplitSizing sizing;
    sizing.params.input_weight = two.weight - one.weight;
    sizing.params.fixed_weight = one.weight - sizing.params.input_weight - WITNESS_SCALE_FACTOR * GetSizeOfCompactSize(1);
    sizing.params.max_weight = MAX_STANDARD_TX_WEIGHT;
    sizing.params.input_sigops = coin.scriptPubKey.GetSigOpCount(/*fAccurate=*/true);
    sizing.params.max_sigops = MAX_TX_LEGACY_SIGOPS;
    sizing.input_bytes = two.bytes - one.bytes;
    sizing.fixed_bytes = one.bytes - sizing.input_bytes - GetSizeOfCompactSize(1);
    return sizing;
}

util::Result<std::vector<MigrationTxPlan>> PlanMigration(CVault& vault, const MigrationAddress& address, int anchor_height)
{
    AssertLockHeld(vault.cs_vault);
    if (address.coins.empty()) return util::Error{Untranslated("There are no coins to move.")};
    auto sizing{SizeMigration(vault, address.coins.front().txout, PlaceholderSLHDSAScript())};
    if (!sizing) return util::Error{util::ErrorString(sizing)};
    auto counts{SplitMigrationInputs(address.coins.size(), sizing->params)};
    if (!counts) return util::Error{util::ErrorString(counts)};
    std::vector<MigrationTxPlan> plans;
    for (const size_t k : *counts) {
        MigrationTxPlan plan;
        plan.inputs = k;
        plan.weight = MigrationTxWeight(k, sizing->params);
        plan.bytes = sizing->fixed_bytes + GetSizeOfCompactSize(k) + static_cast<int64_t>(k) * sizing->input_bytes;
        plan.cycles = ExpectedTxPowCycles(vault.chain().txPowTarget(anchor_height, static_cast<uint64_t>(plan.bytes), /*nout=*/1, /*nin=*/k));
        plans.push_back(plan);
    }
    return plans;
}

//! Refuse a migration that cannot move the whole address now.
static std::optional<bilingual_str> RefuseMigration(const MigrationAddress& address)
{
    if (address.pending_spend) {
        return Untranslated("A transaction from this address has not confirmed yet. Wait until it confirms or expires.");
    }
    if (address.coins.empty()) return Untranslated("There are no coins to move.");
    if (address.locked > 0) {
        return Untranslated(strprintf("%u of the %u coins at this address are locked. The whole address moves at once: unlock them first.",
                                      address.locked, address.coins.size()));
    }
    if (address.immature > 0) {
        return Untranslated(strprintf("%u coins at this address are immature coinbase outputs. They can move from height %d.",
                                      address.immature, address.mature_height.value_or(0)));
    }
    if (address.unconfirmed > 0) {
        return Untranslated(strprintf("%u coins at this address are unconfirmed. Wait until they confirm.", address.unconfirmed));
    }
    return std::nullopt;
}

util::Result<MigrationResult> MigrateAddress(CVault& vault, const CTxDestination& dest)
{
    using Clock = std::chrono::steady_clock;
    const auto ms_since{[](Clock::time_point t) {
        return static_cast<long long>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t).count());
    }};

    if (std::holds_alternative<WitnessV2SLHDSA>(dest)) return util::Error{Untranslated("This address is already an slhdsa address.")};
    // The outputs are slhdsa, which the vault makes only from the fork height; the inputs
    // are secp256k1, which nothing can spend from the sunset height.
    if (auto refusal{vault.RefuseSLHDSABeforeFork()}) return util::Error{*refusal};
    if (vault.IsSecpSunsetActive()) return util::Error{SecpSunsetError()};

    MigrationResult result;
    std::vector<CMutableTransaction> mtxs;
    // Held from the build until the end, and released on every way out, so the vault is
    // left as it was if the run fails, is cancelled or throws: the reserved address goes
    // back to the pool and the coins are unlocked (in memory only, never written).
    struct RunState {
        CVault& vault;
        std::unique_ptr<ReserveDestination> reserve;
        std::vector<COutPoint> locked;
        ~RunState()
        {
            LOCK(vault.cs_vault);
            for (const COutPoint& outpoint : locked) vault.UnlockCoin(outpoint);
            reserve.reset();
        }
    } run{vault, nullptr, {}};

    // Phase 1: collect, build and sign, with the vault locked.
    {
        const auto lock_start{Clock::now()};
        LOCK(vault.cs_vault);
        uint256 tip_hash;
        if (!vault.TryGetLastBlockHash(tip_hash)) {
            return util::Error{_("The vault has not processed a block yet. Try again once the node has connected one.")};
        }
        const CScript script{GetScriptForDestination(dest)};
        if (!(vault.IsMine(script) & ISMINE_SPENDABLE)) return util::Error{Untranslated("This address is not one this vault can spend from.")};
        const auto addresses{CollectMigrationAddresses(vault)};
        const auto it{addresses.find(script)};
        if (it == addresses.end()) return util::Error{Untranslated("There are no coins to move.")};
        const MigrationAddress& address{it->second};
        if (auto refusal{RefuseMigration(address)}) return util::Error{*refusal};

        const auto anchor{TxPowAnchorHeight(vault)};
        if (!anchor) return util::Error{util::ErrorString(anchor)};
        result.anchor_height = *anchor;
        const Consensus::Params& consensus{Params().GetConsensus()};
        // A block at height h checks the anchor against its parent, h - 1.
        result.last_height = result.anchor_height + consensus.nMaxAnchorAge + 1;
        if (consensus.nSecpSunsetHeight != std::numeric_limits<int>::max()) {
            result.last_height = std::min(result.last_height, consensus.nSecpSunsetHeight - 1);
        }

        run.reserve = std::make_unique<ReserveDestination>(&vault, OutputType::SLHDSA);
        auto reserved{run.reserve->GetReservedDestination(/*internal=*/true)};
        if (!reserved) return util::Error{util::ErrorString(reserved)};
        result.destination = *reserved;
        const CScript dest_script{GetScriptForDestination(result.destination)};

        auto sizing{SizeMigration(vault, address.coins.front().txout, dest_script)};
        if (!sizing) return util::Error{util::ErrorString(sizing)};
        auto counts{SplitMigrationInputs(address.coins.size(), sizing->params)};
        if (!counts) return util::Error{util::ErrorString(counts)};

        size_t next{0};
        for (const size_t k : *counts) {
            CMutableTransaction mtx;
            CAmount value{0};
            for (size_t i = 0; i < k; ++i, ++next) {
                const MigrationCoin& coin{address.coins.at(next)};
                mtx.vin.emplace_back(coin.outpoint, CScript{}, CTxIn::MAX_SEQUENCE_NONFINAL);
                value += coin.txout.nValue;
            }
            mtx.vout.emplace_back(value, dest_script);
            result.amount += value;
            result.inputs += k;
            mtxs.push_back(std::move(mtx));
        }
        CHECK_NONFATAL(next == address.coins.size());
        CHECK_NONFATAL(result.amount == address.amount);

        // Migration spends only secp256k1 coins, and a secp256k1 signature does not cover
        // the proof fields (a witness v2 one does, F-623), so signing goes first, while the
        // lock is held anyway; the grind below needs neither the lock nor the keys.
        const auto sign_start{Clock::now()};
        for (size_t t = 0; t < mtxs.size(); ++t) {
            std::map<int, bilingual_str> input_errors;
            if (!vault.SignTransaction(mtxs[t], input_errors)) {
                if (vault.IsLocked()) return util::Error{Untranslated("The vault locked before the transactions were signed. Unlock it and try again.")};
                const bilingual_str reason{input_errors.empty() ? Untranslated("no signer in this vault could sign it") : input_errors.begin()->second};
                return util::Error{Untranslated(strprintf("Signing transaction %u of %u failed: %s", t + 1, mtxs.size(), reason.original))};
            }
            if (GetTransactionWeight(CTransaction(mtxs[t])) > MAX_STANDARD_TX_WEIGHT) {
                return util::Error{_("Transaction too large")};
            }
        }
        const long long sign_ms{ms_since(sign_start)};

        for (const CMutableTransaction& mtx : mtxs) {
            for (const CTxIn& txin : mtx.vin) {
                vault.LockCoin(txin.prevout);
                run.locked.push_back(txin.prevout);
            }
        }
        vault.VaultLogPrintf("migration: address=%s inputs=%u txs=%u signed in %lld ms; cs_vault held %lld ms\n",
                             EncodeDestination(dest), result.inputs, mtxs.size(), sign_ms, ms_since(lock_start));
    }

    // Phase 2: grind, without cs_vault. Stopped by a node shutdown.
    const auto cancel{[&vault]() { return vault.chain().shutdownRequested(); }};
    const auto grind_start{Clock::now()};
    for (size_t t = 0; t < mtxs.size(); ++t) {
        const auto tx_start{Clock::now()};
        const uint64_t bytes{::GetSerializeSize(TX_WITH_WITNESS(CTransaction(mtxs[t])))};
        if (auto err{GrindTransactionPow(vault, mtxs[t], bytes, result.anchor_height, {}, cancel)}) return util::Error{*err};
        const FinalTxPow final_pow{GetFinalTxPow(vault, CTransaction(mtxs[t]), result.anchor_height)};
        // Signed first, so the bytes are exact and no regrind is needed.
        CHECK_NONFATAL(UintToArith256(cuckatoo::CuckatooProofHash(mtxs[t].nCycle)) <= UintToArith256(final_pow.target));
        result.cycles.push_back(ExpectedTxPowCycles(final_pow.target));
        vault.VaultLogPrintf("migration: tx %u of %u ground: %u bytes, %u inputs, %u cycles expected, %lld ms\n",
                             t + 1, mtxs.size(), static_cast<unsigned>(bytes), mtxs[t].vin.size(), result.cycles.back(), ms_since(tx_start));
        LogFinalTxPow(vault, CTransaction(mtxs[t]), result.anchor_height);
    }
    vault.VaultLogPrintf("migration: ground %u txs in %lld ms\n", mtxs.size(), ms_since(grind_start));

    // Phase 3: check nothing moved meanwhile, keep the address and hand back.
    {
        LOCK(vault.cs_vault);
        for (const CMutableTransaction& mtx : mtxs) {
            for (const CTxIn& txin : mtx.vin) {
                if (vault.IsSpent(txin.prevout)) {
                    return util::Error{Untranslated("A coin at this address was spent while the transactions were being made. Nothing was changed.")};
                }
            }
        }
        run.reserve->KeepDestination();
    }
    for (CMutableTransaction& mtx : mtxs) result.txs.push_back(MakeTransactionRef(std::move(mtx)));
    return result;
}

} // namespace vault
