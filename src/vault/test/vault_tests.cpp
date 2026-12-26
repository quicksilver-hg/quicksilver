// Copyright (c) 2012-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <vault/vault.h>

#include <array>
#include <chrono>
#include <fstream>
#include <functional>
#include <map>
#include <limits>
#include <future>
#include <memory>
#include <optional>
#include <regex>
#include <stdint.h>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <vector>

#include <addresstype.h>
#include <base58.h>
#include <bech32.h>
#include <chain.h>
#include <chainparams.h>
#include <interfaces/chain.h>
#include <interfaces/vault.h>
#include <key_io.h>
#include <node/blockstorage.h>
#include <policy/policy.h>
#include <psqt.h>
#include <script/interpreter.h>
#include <pubkey.h>
#include <rpc/request.h>
#include <rpc/server.h>
#include <rpc/util.h>
#include <script/descriptor.h>
#include <script/solver.h>
#include <slhdsakey.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <streams.h>
#include <hash.h>
#include <vault/crypter.h>
#include <sync.h>
#include <test/util/logging.h>
#include <test/util/pq.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <util/translation.h>
#include <validation.h>
#include <validationinterface.h>
#include <vault/archive.h>
#include <vault/coincontrol.h>
#include <vault/context.h>
#include <vault/receive.h>
#include <vault/rpc/util.h>
#include <vault/spend.h>
#include <vault/test/util.h>
#include <vault/test/vault_test_fixture.h>

#include <boost/test/unit_test.hpp>
#include <univalue.h>

using node::MAX_BLOCKFILE_SIZE;

namespace vault {
RPCHelpMan sendall();

class RejectingChain : public interfaces::Chain
{
public:
    RejectingChain(interfaces::Chain& chain, node::TransactionError error, std::string reason, std::function<bool()> shutdown = {})
        : m_chain{chain}, m_error{error}, m_reason{std::move(reason)}, m_shutdown{std::move(shutdown)}
    {
    }

    std::optional<int> getHeight() override { return m_chain.getHeight(); }
    uint256 getBlockHash(int height) override { return m_chain.getBlockHash(height); }
    uint256 txPowTarget(int anchor_height, uint64_t bytes, size_t nout, size_t nin) override { return m_chain.txPowTarget(anchor_height, bytes, nout, nin); }
    bool haveBlockOnDisk(int height) override { return m_chain.haveBlockOnDisk(height); }
    CBlockLocator getTipLocator() override { return m_chain.getTipLocator(); }
    CBlockLocator getActiveChainLocator(const uint256& block_hash) override { return m_chain.getActiveChainLocator(block_hash); }
    std::optional<int> findLocatorFork(const CBlockLocator& locator) override { return m_chain.findLocatorFork(locator); }
    bool hasBlockFilterIndex(BlockFilterType filter_type) override { return m_chain.hasBlockFilterIndex(filter_type); }
    std::optional<bool> blockFilterMatchesAny(BlockFilterType filter_type, const uint256& block_hash, const GCSFilter::ElementSet& filter_set) override { return m_chain.blockFilterMatchesAny(filter_type, block_hash, filter_set); }
    bool findBlock(const uint256& hash, const interfaces::FoundBlock& block = {}) override { return m_chain.findBlock(hash, block); }
    bool findFirstBlockWithTimeAndHeight(int64_t min_time, int min_height, const interfaces::FoundBlock& block = {}) override { return m_chain.findFirstBlockWithTimeAndHeight(min_time, min_height, block); }
    bool findAncestorByHeight(const uint256& block_hash, int ancestor_height, const interfaces::FoundBlock& ancestor_out = {}) override { return m_chain.findAncestorByHeight(block_hash, ancestor_height, ancestor_out); }
    bool findAncestorByHash(const uint256& block_hash, const uint256& ancestor_hash, const interfaces::FoundBlock& ancestor_out = {}) override { return m_chain.findAncestorByHash(block_hash, ancestor_hash, ancestor_out); }
    bool findCommonAncestor(const uint256& block_hash1, const uint256& block_hash2, const interfaces::FoundBlock& ancestor_out = {}, const interfaces::FoundBlock& block1_out = {}, const interfaces::FoundBlock& block2_out = {}) override { return m_chain.findCommonAncestor(block_hash1, block_hash2, ancestor_out, block1_out, block2_out); }
    void findCoins(std::map<COutPoint, Coin>& coins) override { m_chain.findCoins(coins); }
    double guessVerificationProgress(const uint256& block_hash) override { return m_chain.guessVerificationProgress(block_hash); }
    bool hasBlocks(const uint256& block_hash, int min_height = 0, std::optional<int> max_height = {}) override { return m_chain.hasBlocks(block_hash, min_height, max_height); }
    bool isInRelayPool(const Txid& txid) override { return m_chain.isInRelayPool(txid); }
    node::TransactionError broadcastTransaction(const CTransactionRef& tx, bool, std::string& err_string) override
    {
        broadcasts.push_back(tx->GetHash());
        err_string = m_reason;
        return m_error;
    }
    //! Answer later broadcasts with this instead.
    void SetAnswer(node::TransactionError error, std::string reason)
    {
        m_error = error;
        m_reason = std::move(reason);
    }
    void getTransactionAncestry(const Txid& txid, size_t& ancestors, size_t& descendants, size_t* ancestorsize = nullptr) override { m_chain.getTransactionAncestry(txid, ancestors, descendants, ancestorsize); }
    void getPackageLimits(unsigned int& limit_ancestor_count, unsigned int& limit_descendant_count) override { m_chain.getPackageLimits(limit_ancestor_count, limit_descendant_count); }
    util::Result<void> checkChainLimits(const CTransactionRef& tx) override { return m_chain.checkChainLimits(tx); }
    bool havePruned() override { return m_chain.havePruned(); }
    std::optional<int> getPruneHeight() override { return m_chain.getPruneHeight(); }
    bool isReadyToBroadcast() override { return m_chain.isReadyToBroadcast(); }
    bool isInitialBlockDownload() override { return m_chain.isInitialBlockDownload(); }
    bool shutdownRequested() override
    {
        if (m_shutdown) return m_shutdown();
        return m_chain.shutdownRequested();
    }
    void initMessage(const std::string& message) override { m_chain.initMessage(message); }
    void initWarning(const bilingual_str& message) override { m_chain.initWarning(message); }
    void initError(const bilingual_str& message) override { m_chain.initError(message); }
    void showProgress(const std::string& title, int progress, bool resume_possible) override { m_chain.showProgress(title, progress, resume_possible); }
    std::unique_ptr<interfaces::Handler> handleNotifications(std::shared_ptr<Notifications> notifications) override { return m_chain.handleNotifications(std::move(notifications)); }
    void waitForNotificationsIfTipChanged(const uint256& old_tip) override { m_chain.waitForNotificationsIfTipChanged(old_tip); }
    std::unique_ptr<interfaces::Handler> handleRpc(const CRPCCommand& command) override { return m_chain.handleRpc(command); }
    void rpcRunLater(const std::string& name, std::function<void()> fn, int64_t seconds) override { m_chain.rpcRunLater(name, std::move(fn), seconds); }
    std::vector<common::SettingsValue> getSettingsList(const std::string& arg) override { return m_chain.getSettingsList(arg); }
    common::SettingsValue getRwSetting(const std::string& name) override { return m_chain.getRwSetting(name); }
    bool updateRwSetting(const std::string& name, const interfaces::SettingsUpdate& update_function) override { return m_chain.updateRwSetting(name, update_function); }
    void requestRelayPoolTransactions(Notifications& notifications) override { m_chain.requestRelayPoolTransactions(notifications); }
    bool hasChainstate() override { return m_chain.hasChainstate(); }
    node::NodeContext* context() override { return m_chain.context(); }

    //! Every transaction offered to this chain, in order.
    std::vector<Txid> broadcasts;

protected:
    interfaces::Chain& m_chain;

private:
    node::TransactionError m_error;
    std::string m_reason;
    std::function<bool()> m_shutdown;
};

// Model a tip retreat between chain observations without aborting the test process.
class RetreatingChain final : public RejectingChain
{
public:
    enum class RetreatAt { TIP_METADATA, ANCESTOR_METADATA };
    explicit RetreatingChain(interfaces::Chain& chain) : RejectingChain(chain, node::TransactionError::OK, "") {}

    std::optional<int> getHeight() override { return m_chain.getHeight(); }
    uint256 getBlockHash(int height) override
    {
        if (!armed) return m_chain.getBlockHash(height);
        ++unsafe_height_lookups;
        BOOST_ERROR("An asserting height lookup would abort after the modeled tip retreat.");
        return {};
    }
    CBlockLocator getTipLocator() override
    {
        auto locator{m_chain.getTipLocator()};
        if (armed && !locator.vHave.empty()) {
            snapshot = locator.vHave.front();
            ++tip_snapshots;
        }
        return locator;
    }
    bool findBlock(const uint256& hash, const interfaces::FoundBlock& block = {}) override
    {
        const bool found{m_chain.findBlock(hash, block)};
        if (armed && hash == snapshot && retreat_at == RetreatAt::TIP_METADATA) {
            BOOST_REQUIRE(block.m_in_active_chain);
            *block.m_in_active_chain = false;
            ++retreat_observations;
        }
        return found;
    }
    bool findAncestorByHeight(const uint256& hash, int height, const interfaces::FoundBlock& ancestor = {}) override
    {
        const bool found{m_chain.findAncestorByHeight(hash, height, ancestor)};
        if (armed && hash == snapshot && retreat_at == RetreatAt::ANCESTOR_METADATA) {
            BOOST_REQUIRE(ancestor.m_in_active_chain);
            *ancestor.m_in_active_chain = false;
            ++retreat_observations;
        }
        return found;
    }
    node::TransactionError broadcastTransaction(const CTransactionRef& tx, bool relay, std::string& error) override
    {
        return m_chain.broadcastTransaction(tx, relay, error);
    }

    bool armed{false};
    RetreatAt retreat_at{RetreatAt::TIP_METADATA};
    uint256 snapshot;
    unsigned int tip_snapshots{0};
    unsigned int retreat_observations{0};
    unsigned int unsafe_height_lookups{0};
};

RPCHelpMan gettransaction();
RPCHelpMan listsinceblock();
RPCHelpMan listtransactions();

BOOST_FIXTURE_TEST_SUITE(vault_tests, VaultTestingSetup)

BOOST_FIXTURE_TEST_CASE(auto_selection_bound_policy_and_nonblocking_read, TestChain100Setup)
{
    auto loader = interfaces::MakeVaultLoader(*m_node.chain, *Assert(m_node.args));
    std::shared_ptr<CVault> vault = CreateSyncedVault(
        *m_node.chain,
        WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()),
        coinbaseKey, coinbasePQKey);
    auto vault_interface = interfaces::MakeVault(*loader->context(), vault);
    // The fixture's coinbase outputs are still immature. Add a confirmed
    // ordinary output so the policy table verifies a nonzero trusted bound.
    const CBlockIndex* tip = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip());
    BOOST_REQUIRE(tip);
    CMutableTransaction funded;
    funded.vin.emplace_back(m_coinbase_txns.back()->GetHash(), 0);
    funded.vout.emplace_back(COIN, pq_test::V2Script(coinbasePQKey));
    vault->AddToVault(MakeTransactionRef(funded), TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/1});
    const CAmount balance = vault_interface->getBalances().balance;
    BOOST_REQUIRE_GT(balance, 0);

    vault->SetVaultFlag(VAULT_FLAG_AVOID_REUSE);
    BOOST_CHECK(!vault_interface->tryGetAutoSelectionBound(false));
    BOOST_CHECK(vault_interface->tryGetAutoSelectionBound(true) == std::optional<CAmount>{balance});
    vault->UnsetVaultFlag(VAULT_FLAG_AVOID_REUSE);
    BOOST_CHECK(vault_interface->tryGetAutoSelectionBound(false) == std::optional<CAmount>{balance});
    BOOST_CHECK(vault_interface->tryGetAutoSelectionBound(true) == std::optional<CAmount>{balance});

    std::promise<void> acquired;
    std::promise<void> release;
    auto release_future = release.get_future();
    auto holder = std::async(std::launch::async, [&] {
        LOCK(vault->cs_vault);
        acquired.set_value();
        release_future.wait();
    });
    acquired.get_future().wait();
    const auto busy_bound = vault_interface->tryGetAutoSelectionBound(true);
    release.set_value();
    holder.get();
    BOOST_CHECK(!busy_bound);
    BOOST_CHECK(vault_interface->tryGetAutoSelectionBound(true) == std::optional<CAmount>{balance});

    // An absent processed block must defer even if policy and lock are known.
    auto uninitialized = std::make_shared<CVault>(m_node.chain.get(), "", CreateMockableVaultDatabase());
    auto uninitialized_interface = interfaces::MakeVault(*loader->context(), uninitialized);
    BOOST_CHECK(!uninitialized_interface->tryGetAutoSelectionBound(true));
    BOOST_CHECK(!uninitialized_interface->tryGetAutoSelectionBound(false));
}

// S0189-B-02, S0190-A-01: an outpoint that names an output its vault transaction
// lacks (a corrupt record or a caller's mistake) is treated as unknown, not read
// past the end of vout.
BOOST_FIXTURE_TEST_CASE(outpoint_past_a_vault_tx_outputs_is_unknown, TestChain100Setup)
{
    std::unique_ptr<interfaces::VaultLoader> vault_loader = interfaces::MakeVaultLoader(*m_node.chain, *Assert(m_node.args));
    std::shared_ptr<CVault> vault = CreateSyncedVault(
        *m_node.chain,
        WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()),
        coinbaseKey, coinbasePQKey);
    std::unique_ptr<interfaces::Vault> vault_interface = interfaces::MakeVault(*vault_loader->context(), vault);
    BOOST_REQUIRE(vault_interface);

    const CTransactionRef& coinbase{m_coinbase_txns.back()};
    const COutPoint mine{coinbase->GetHash(), 0};
    const COutPoint past_end{coinbase->GetHash(), static_cast<uint32_t>(coinbase->vout.size())};

    std::vector<interfaces::VaultTxOut> coins;
    BOOST_REQUIRE(vault_interface->tryGetCoins({mine, past_end}, coins));
    BOOST_REQUIRE_EQUAL(coins.size(), 2U);
    BOOST_CHECK(coins[0].txout == coinbase->vout[0]);
    BOOST_CHECK(coins[1].txout.IsNull());
    BOOST_CHECK_EQUAL(coins[1].depth_in_main_chain, -1);

    // Unconfirmed, from this vault, in the relay pool: trusted while its inputs are.
    CMutableTransaction spend;
    spend.vin.emplace_back(mine);
    spend.vout.emplace_back(COIN, pq_test::V2Script(coinbasePQKey));
    vault->AddToVault(MakeTransactionRef(spend), TxStateInRelayPool{});
    CMutableTransaction corrupt{spend};
    corrupt.vin.emplace_back(past_end);
    vault->AddToVault(MakeTransactionRef(corrupt), TxStateInRelayPool{});

    LOCK(vault->cs_vault);
    BOOST_CHECK(CachedTxIsTrusted(*vault, vault->mapVault.at(spend.GetHash())));
    BOOST_CHECK(!CachedTxIsTrusted(*vault, vault->mapVault.at(corrupt.GetHash())));
}

BOOST_FIXTURE_TEST_CASE(spends_unconfirmed_change_waits_for_the_vault_lock, TestChain100Setup)
{
    std::unique_ptr<interfaces::VaultLoader> vault_loader = interfaces::MakeVaultLoader(*m_node.chain, *Assert(m_node.args));
    std::shared_ptr<CVault> vault = CreateSyncedVault(
        *m_node.chain,
        WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()),
        coinbaseKey, coinbasePQKey);
    std::unique_ptr<interfaces::Vault> vault_interface = interfaces::MakeVault(*vault_loader->context(), vault);
    BOOST_REQUIRE(vault_interface);

    CMutableTransaction parent;
    parent.vin.emplace_back(m_coinbase_txns.back()->GetHash(), 0);
    parent.vout.emplace_back(COIN, CScript() << OP_TRUE);
    vault->AddToVault(MakeTransactionRef(parent), TxStateInRelayPool{});
    CMutableTransaction child;
    child.vin.emplace_back(parent.GetHash(), 0);

    // The holder keeps the lock until the non-blocking read has been checked, so
    // that check cannot race the release however slowly this thread runs.
    std::promise<void> lock_acquired;
    std::promise<void> nonblocking_read_checked;
    std::promise<void> lock_releasing;
    std::future<void> nonblocking_read_checked_future = nonblocking_read_checked.get_future();
    std::future<void> lock_releasing_future = lock_releasing.get_future();
    std::future<void> lock_holder = std::async(std::launch::async, [&] {
        LOCK(vault->cs_vault);
        lock_acquired.set_value();
        nonblocking_read_checked_future.wait();
        std::this_thread::sleep_for(std::chrono::milliseconds{200});
        lock_releasing.set_value();
    });
    lock_acquired.get_future().wait();

    interfaces::VaultTxStatus status;
    int num_blocks{0};
    int64_t block_time{0};
    BOOST_CHECK(!vault_interface->tryGetTxStatus(parent.GetHash(), status, num_blocks, block_time));
    nonblocking_read_checked.set_value();
    BOOST_CHECK(vault_interface->spendsUnconfirmedChange(CTransaction{child}));
    BOOST_CHECK(lock_releasing_future.wait_for(std::chrono::milliseconds{0}) == std::future_status::ready);

    lock_holder.get();

    const CBlockIndex* tip{WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip);
    CMutableTransaction confirmed_parent;
    confirmed_parent.vin.emplace_back(m_coinbase_txns[m_coinbase_txns.size() - 2]->GetHash(), 0);
    confirmed_parent.vout.emplace_back(COIN, CScript() << OP_TRUE);
    vault->AddToVault(MakeTransactionRef(confirmed_parent),
                      TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/0});
    CMutableTransaction confirmed_child;
    confirmed_child.vin.emplace_back(confirmed_parent.GetHash(), 0);
    BOOST_CHECK(!vault_interface->spendsUnconfirmedChange(CTransaction{confirmed_child}));

    CMutableTransaction foreign_parent;
    foreign_parent.vin.emplace_back(Txid::FromUint256(m_rng.rand256()), 0);
    foreign_parent.vout.emplace_back(COIN, CScript() << OP_TRUE);
    vault->AddToVault(MakeTransactionRef(foreign_parent), TxStateInRelayPool{});
    CMutableTransaction foreign_child;
    foreign_child.vin.emplace_back(foreign_parent.GetHash(), 0);
    BOOST_CHECK(!vault_interface->spendsUnconfirmedChange(CTransaction{foreign_child}));
}

BOOST_FIXTURE_TEST_CASE(coin_list_marks_unconfirmed_change, NoCycleTestChain100Setup)
{
    // Two mature coinbases: one funds the transfer below, one stays confirmed.
    for (int i = 0; i < 2; ++i) {
        CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    }
    std::unique_ptr<interfaces::VaultLoader> vault_loader = interfaces::MakeVaultLoader(*m_node.chain, *Assert(m_node.args));
    std::shared_ptr<CVault> vault = CreateSyncedVault(
        *m_node.chain,
        WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()),
        coinbaseKey, coinbasePQKey);
    std::unique_ptr<interfaces::Vault> vault_interface = interfaces::MakeVault(*vault_loader->context(), vault);
    BOOST_REQUIRE(vault_interface);

    // An own transfer to someone else, left at depth 0: its change is this vault's unconfirmed change.
    CTransactionRef parent;
    {
        CCoinControl coin_control;
        auto res = CreateTransaction(*vault, {CRecipient{WitnessV2SLHDSA{GetRandHash()}, COIN}}, /*change_pos=*/std::nullopt, coin_control);
        BOOST_REQUIRE(res);
        parent = res->tx;
    }
    vault->SetBroadcastTransactions(true);
    vault->CommitTransaction(parent, {}, {});
    // This vault is not subscribed to chain notifications, so record the relay-pool
    // acceptance the notification would have, after checking it happened.
    BOOST_REQUIRE(m_node.chain->isInRelayPool(parent->GetHash()));
    WITH_LOCK(vault->cs_vault, vault->mapVault.at(parent->GetHash()).m_state = TxStateInRelayPool{});

    const auto list_coins = [&] {
        std::map<COutPoint, interfaces::VaultTxOut> by_outpoint;
        interfaces::Vault::CoinsList coins;
        BOOST_REQUIRE(vault_interface->tryListCoins(coins));
        for (const auto& [dest, group] : coins) {
            for (const auto& [outpoint, out] : group) by_outpoint.emplace(outpoint, out);
        }
        return by_outpoint;
    };

    COutPoint change_outpoint;
    COutPoint confirmed_outpoint;
    for (const auto& [outpoint, out] : list_coins()) {
        if (outpoint.hash == parent->GetHash()) {
            BOOST_CHECK_EQUAL(out.depth_in_main_chain, 0);
            BOOST_CHECK(out.is_unconfirmed_change);
            change_outpoint = outpoint;
        } else {
            BOOST_CHECK(out.depth_in_main_chain >= 1);
            BOOST_CHECK(!out.is_unconfirmed_change);
            confirmed_outpoint = outpoint;
        }
    }
    BOOST_REQUIRE(!change_outpoint.IsNull());
    BOOST_REQUIRE(!confirmed_outpoint.IsNull());

    // A depth-0 transaction paying this vault that this vault did not send is not its change.
    CMutableTransaction foreign;
    foreign.vin.emplace_back(Txid::FromUint256(m_rng.rand256()), 0);
    foreign.vout.emplace_back(COIN, pq_test::V2Script(coinbasePQKey));
    vault->AddToVault(MakeTransactionRef(foreign), TxStateInRelayPool{});
    const COutPoint foreign_outpoint{foreign.GetHash(), 0};

    std::vector<interfaces::VaultTxOut> got;
    BOOST_REQUIRE(vault_interface->tryGetCoins({change_outpoint, confirmed_outpoint, foreign_outpoint}, got));
    BOOST_REQUIRE_EQUAL(got.size(), 3U);
    BOOST_CHECK(got[0].is_unconfirmed_change);
    BOOST_CHECK(!got[1].is_unconfirmed_change);
    BOOST_CHECK_EQUAL(got[2].depth_in_main_chain, 0);
    BOOST_CHECK(!got[2].is_unconfirmed_change);

    // Once a block confirms the transfer, its change is no longer marked.
    CreateAndProcessBlock({CMutableTransaction(*parent)}, pq_test::V2Script(coinbasePQKey));
    {
        LOCK(vault->cs_vault);
        LOCK(Assert(m_node.chainman)->GetMutex());
        const CBlockIndex* tip{m_node.chainman->ActiveChain().Tip()};
        vault->SetLastBlockProcessed(tip->nHeight, tip->GetBlockHash());
        vault->mapVault.at(parent->GetHash()).m_state = TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/1};
    }
    const auto confirmed_coins = list_coins();
    const auto it = confirmed_coins.find(change_outpoint);
    BOOST_REQUIRE(it != confirmed_coins.end());
    BOOST_CHECK_EQUAL(it->second.depth_in_main_chain, 1);
    BOOST_CHECK(!it->second.is_unconfirmed_change);
    BOOST_REQUIRE(vault_interface->tryGetCoins({change_outpoint}, got));
    BOOST_REQUIRE_EQUAL(got.size(), 1U);
    BOOST_CHECK_EQUAL(got[0].depth_in_main_chain, 1);
    BOOST_CHECK(!got[0].is_unconfirmed_change);
}

BOOST_FIXTURE_TEST_CASE(transaction_creation_readiness_distinguishes_lock_contention, TestChain100Setup)
{
    std::unique_ptr<interfaces::VaultLoader> vault_loader = interfaces::MakeVaultLoader(*m_node.chain, *Assert(m_node.args));
    std::shared_ptr<CVault> vault = CreateSyncedVault(
        *m_node.chain,
        WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()),
        coinbaseKey, coinbasePQKey);
    std::unique_ptr<interfaces::Vault> vault_interface = interfaces::MakeVault(*vault_loader->context(), vault);
    BOOST_REQUIRE(vault_interface);
    BOOST_REQUIRE(vault_interface->canCreateTransactionsNow());
    BOOST_REQUIRE(vault_interface->canCreateTransactions());

    std::promise<void> lock_acquired;
    std::promise<void> release_lock;
    std::shared_future<void> release_future{release_lock.get_future()};
    std::future<void> lock_holder = std::async(std::launch::async, [&] {
        LOCK(vault->cs_vault);
        lock_acquired.set_value();
        release_future.wait();
    });
    lock_acquired.get_future().wait();

    // GUI probes must remain nonblocking, but worker preparation must not turn
    // this ordinary contention into a false "header sync unavailable" result.
    BOOST_CHECK(!vault_interface->canCreateTransactionsNow());
    std::future<bool> authoritative_check = std::async(std::launch::async, [&] {
        return vault_interface->canCreateTransactions();
    });
    BOOST_CHECK(authoritative_check.wait_for(std::chrono::milliseconds{50}) == std::future_status::timeout);

    release_lock.set_value();
    lock_holder.get();
    BOOST_CHECK(authoritative_check.get());
}

static void AddKey(CVault& vault, const CKey& key)
{
    LOCK(vault.cs_vault);
    std::string error;
    // F-726: the key's P2PKH and P2WPKH outputs (combo() is gone).
    for (const std::string func : {"pkh", "wpkh"}) {
        FlatSigningProvider provider;
        auto descs = Parse(func + "(" + EncodeSecret(key) + ")", provider, error, /* require_checksum=*/false);
        assert(descs.size() == 1);
        VaultDescriptor w_desc(std::move(descs.at(0)), 0, 0, 1, 1);
        if (!vault.AddVaultDescriptor(w_desc, provider, "", false)) assert(false);
    }
}

//! Sets fTxPowNoCycle on the global consensus params for one fixture and puts
//! the previous value back, so later suites see the chain as configured
//! (S0209-A-04).
class ScopedTxPowNoCycle
{
public:
    ScopedTxPowNoCycle() : m_previous{Params().GetConsensus().fTxPowNoCycle}
    {
        const_cast<Consensus::Params&>(Params().GetConsensus()).fTxPowNoCycle = true;
    }
    ~ScopedTxPowNoCycle()
    {
        const_cast<Consensus::Params&>(Params().GetConsensus()).fTxPowNoCycle = m_previous;
    }
    ScopedTxPowNoCycle(const ScopedTxPowNoCycle&) = delete;
    ScopedTxPowNoCycle& operator=(const ScopedTxPowNoCycle&) = delete;

private:
    const bool m_previous;
};

struct VaultTxPowTestSetup : TestChain100Setup {
    ScopedTxPowNoCycle m_no_cycle;

    void ProveTxPowAtTip(CMutableTransaction& tx)
    {
        LOCK(::cs_main);
        ProveTxPowForTest(tx, *Assert(m_node.chainman->ActiveChain().Tip()), Params().GetConsensus());
    }

    //! Spend output index of from, a witness v2 coin of coinbasePQKey, to script, proven at the tip.
    //! The work is priced on the transaction's bytes, so it is proven over a placeholder witness of
    //! the signature's size, then signed: a SIGHASH_DEFAULT signature commits the PoW tail (F-623).
    CMutableTransaction ProvenV2Spend(const CTransaction& from, uint32_t index, const CScript& script)
    {
        CMutableTransaction mtx;
        mtx.vout.emplace_back(from.vout[index].nValue, script);
        mtx.vin.push_back({CTxIn{from.GetHash(), index}});
        mtx.vin[0].scriptWitness.stack = {std::vector<unsigned char>(slhdsa::SIGNATURE_SIZE)};
        ProveTxPowAtTip(mtx);
        const std::map<COutPoint, Coin> coins{{mtx.vin[0].prevout, Coin{from.vout[index], /*nHeightIn=*/0, from.IsCoinBase()}}};
        BOOST_REQUIRE_EQUAL(SignPQInputs(mtx, coins).size(), 1U);
        return mtx;
    }
};

//! Add pq_key to vault as a single-key slh() descriptor (its private form is the key's seed).
static void AddPQKey(CVault& vault, const pq_test::PQKey& pq_key)
{
    LOCK(vault.cs_vault);
    FlatSigningProvider provider;
    std::string error;
    auto descs = Parse("slh(" + HexStr(std::span<const unsigned char>{pq_key.sk.data(), slhdsa::SEED_SIZE}) + ")", provider, error, /*require_checksum=*/false);
    assert(descs.size() == 1);
    VaultDescriptor w_desc(std::move(descs.at(0)), 0, 0, 1, 1);
    if (!vault.AddVaultDescriptor(w_desc, provider, "", false)) assert(false);
}

BOOST_FIXTURE_TEST_CASE(commit_relaypool_rejection_removes_transaction_and_releases_inputs, VaultTxPowTestSetup)
{
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    RejectingChain rejecting_chain{*m_node.chain, node::TransactionError::CONSENSUS_INVALID, "tx-pow-invalid"};
    std::unique_ptr<CVault> vault{CreateSyncedVault(
        rejecting_chain,
        WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()),
        coinbaseKey, coinbasePQKey)};
    vault->SetBroadcastTransactions(true);

    const CAmount available_before{WITH_LOCK(vault->cs_vault, return AvailableCoins(*vault).GetTotalAmount())};
    const CKey destination_key{GenerateRandomKey()};
    CCoinControl coin_control;
    auto created{CreateTransaction(*vault,
                                   {CRecipient{WitnessV2SLHDSA{GetRandHash()}, COIN}},
                                   /*change_pos=*/std::nullopt,
                                   coin_control)};
    BOOST_REQUIRE_MESSAGE(created, util::ErrorString(created).original);
    const CTransactionRef tx{created->tx};
    BOOST_REQUIRE(!tx->vin.empty());

    const CommitTransactionResult committed{vault->CommitTransaction(tx, {}, {})};
    BOOST_CHECK(!committed);
    BOOST_CHECK_EQUAL(committed.error, node::TransactionError::CONSENSUS_INVALID);
    BOOST_CHECK_EQUAL(committed.reject_reason, "tx-pow-invalid");

    LOCK(vault->cs_vault);
    BOOST_CHECK_EQUAL(vault->mapVault.count(tx->GetHash()), 0U);
    for (const CTxIn& txin : tx->vin) {
        BOOST_CHECK(!vault->IsSpent(txin.prevout));
    }
    BOOST_CHECK_EQUAL(AvailableCoins(*vault).GetTotalAmount(), available_before);
}

BOOST_FIXTURE_TEST_CASE(commit_retryable_rejection_keeps_transaction, VaultTxPowTestSetup)
{
    // A transaction the pool will not take *yet* -- an unmatured locktime is the
    // everyday case -- must survive the commit. Dropping it here would discard a
    // transaction the caller deliberately built ahead of time, and would report a
    // transfer as failed that the vault is still going to make.
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    RejectingChain rejecting_chain{*m_node.chain, node::TransactionError::RELAYPOOL_REJECTED, "non-final"};
    std::unique_ptr<CVault> vault{CreateSyncedVault(
        rejecting_chain,
        WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()),
        coinbaseKey, coinbasePQKey)};
    vault->SetBroadcastTransactions(true);

    const CKey destination_key{GenerateRandomKey()};
    CCoinControl coin_control;
    auto created{CreateTransaction(*vault,
                                   {CRecipient{WitnessV2SLHDSA{GetRandHash()}, COIN}},
                                   /*change_pos=*/std::nullopt,
                                   coin_control)};
    BOOST_REQUIRE_MESSAGE(created, util::ErrorString(created).original);
    const CTransactionRef tx{created->tx};
    BOOST_REQUIRE(!tx->vin.empty());

    const CommitTransactionResult committed{vault->CommitTransaction(tx, {}, {})};
    BOOST_CHECK(committed);
    BOOST_CHECK_EQUAL(committed.error, node::TransactionError::OK);
    // G-01: kept is not the same as sent. The node's refusal travels with the
    // result so the caller can say the transfer is saved but not sent yet.
    BOOST_CHECK_EQUAL(committed.not_accepted_error, node::TransactionError::RELAYPOOL_REJECTED);
    BOOST_CHECK_EQUAL(committed.not_accepted_reason, "non-final");

    LOCK(vault->cs_vault);
    BOOST_CHECK_EQUAL(vault->mapVault.count(tx->GetHash()), 1U);
    for (const CTxIn& txin : tx->vin) {
        BOOST_CHECK(vault->IsSpent(txin.prevout));
    }
}

BOOST_FIXTURE_TEST_CASE(commit_relaypool_full_keeps_transaction_and_carries_reason, VaultTxPowTestSetup)
{
    // A full relay pool is retryable: the vault keeps the transaction, and the
    // result says the node did not take it, with the reason the GUI keys on.
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    RejectingChain rejecting_chain{*m_node.chain, node::TransactionError::RELAYPOOL_REJECTED, "relaypool full"};
    std::unique_ptr<CVault> vault{CreateSyncedVault(
        rejecting_chain,
        WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()),
        coinbaseKey, coinbasePQKey)};
    vault->SetBroadcastTransactions(true);

    const CKey destination_key{GenerateRandomKey()};
    CCoinControl coin_control;
    auto created{CreateTransaction(*vault,
                                   {CRecipient{WitnessV2SLHDSA{GetRandHash()}, COIN}},
                                   /*change_pos=*/std::nullopt,
                                   coin_control)};
    BOOST_REQUIRE_MESSAGE(created, util::ErrorString(created).original);
    const CTransactionRef tx{created->tx};

    const CommitTransactionResult committed{vault->CommitTransaction(tx, {}, {})};
    BOOST_CHECK(committed);
    BOOST_CHECK_EQUAL(committed.error, node::TransactionError::OK);
    BOOST_CHECK_EQUAL(committed.not_accepted_error, node::TransactionError::RELAYPOOL_REJECTED);
    BOOST_CHECK_EQUAL(committed.not_accepted_reason, "relaypool full");

    LOCK(vault->cs_vault);
    BOOST_CHECK_EQUAL(vault->mapVault.count(tx->GetHash()), 1U);
}

BOOST_FIXTURE_TEST_CASE(commit_without_broadcast_carries_no_refusal, VaultTxPowTestSetup)
{
    // With broadcasting off the transaction is never offered to the node, so
    // there is no refusal to report even though this chain would refuse it.
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    RejectingChain rejecting_chain{*m_node.chain, node::TransactionError::RELAYPOOL_REJECTED, "relaypool full"};
    std::unique_ptr<CVault> vault{CreateSyncedVault(
        rejecting_chain,
        WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()),
        coinbaseKey, coinbasePQKey)};
    vault->SetBroadcastTransactions(false);

    const CKey destination_key{GenerateRandomKey()};
    CCoinControl coin_control;
    auto created{CreateTransaction(*vault,
                                   {CRecipient{WitnessV2SLHDSA{GetRandHash()}, COIN}},
                                   /*change_pos=*/std::nullopt,
                                   coin_control)};
    BOOST_REQUIRE_MESSAGE(created, util::ErrorString(created).original);
    const CTransactionRef tx{created->tx};

    const CommitTransactionResult committed{vault->CommitTransaction(tx, {}, {})};
    BOOST_CHECK(committed);
    BOOST_CHECK_EQUAL(committed.error, node::TransactionError::OK);
    BOOST_CHECK_EQUAL(committed.not_accepted_error, node::TransactionError::OK);
    BOOST_CHECK(committed.not_accepted_reason.empty());

    LOCK(vault->cs_vault);
    BOOST_CHECK_EQUAL(vault->mapVault.count(tx->GetHash()), 1U);
}

BOOST_FIXTURE_TEST_CASE(kept_transaction_change_counts_as_pending, VaultTxPowTestSetup)
{
    // F-579: a kept transaction the node refused is not in the relay pool, yet its
    // inputs count as spent. Its change must count somewhere, or the balance drops
    // by the whole change the moment the transfer is saved.
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    RejectingChain rejecting_chain{*m_node.chain, node::TransactionError::RELAYPOOL_REJECTED, "relaypool full"};
    std::unique_ptr<CVault> vault{CreateSyncedVault(
        rejecting_chain,
        WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()),
        coinbaseKey, coinbasePQKey)};
    vault->SetBroadcastTransactions(true);

    const Balance before{GetBalance(*vault)};
    BOOST_REQUIRE_GT(before.m_mine_trusted, COIN);
    BOOST_REQUIRE_EQUAL(before.m_mine_untrusted_pending, 0);

    const CKey destination_key{GenerateRandomKey()};
    CCoinControl coin_control;
    auto created{CreateTransaction(*vault,
                                   {CRecipient{WitnessV2SLHDSA{GetRandHash()}, COIN}},
                                   /*change_pos=*/std::nullopt,
                                   coin_control)};
    BOOST_REQUIRE_MESSAGE(created, util::ErrorString(created).original);
    const CTransactionRef tx{created->tx};
    const CommitTransactionResult committed{vault->CommitTransaction(tx, {}, {})};
    BOOST_REQUIRE(committed);
    BOOST_REQUIRE_EQUAL(committed.not_accepted_error, node::TransactionError::RELAYPOOL_REJECTED);

    // Quicksilver is feeless, so only the amount sent leaves the vault. The change
    // shows as Pending until the node accepts the transaction and it confirms.
    const Balance kept{GetBalance(*vault)};
    BOOST_CHECK_GT(kept.m_mine_untrusted_pending, 0);
    BOOST_CHECK_EQUAL(kept.m_mine_trusted + kept.m_mine_untrusted_pending, before.m_mine_trusted - COIN);

    // Abandoning frees the inputs again, so the change must stop counting or the
    // same money would show twice.
    BOOST_REQUIRE(vault->AbandonTransaction(tx->GetHash()));
    const Balance abandoned{GetBalance(*vault)};
    BOOST_CHECK_EQUAL(abandoned.m_mine_untrusted_pending, 0);
    BOOST_CHECK_EQUAL(abandoned.m_mine_trusted, before.m_mine_trusted);
}

BOOST_FIXTURE_TEST_CASE(kept_transaction_carries_the_refusal_until_a_resubmission_is_accepted, VaultTxPowTestSetup)
{
    // F-576: the refusal stays on the transaction, not only on the commit result,
    // so gettransaction can say it is kept but not sent. Every resubmission sets
    // it with the latest reason or clears it.
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    RejectingChain rejecting_chain{*m_node.chain, node::TransactionError::RELAYPOOL_REJECTED, "relaypool full"};
    std::unique_ptr<CVault> vault{CreateSyncedVault(
        rejecting_chain,
        WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()),
        coinbaseKey, coinbasePQKey)};
    vault->SetBroadcastTransactions(true);

    const CKey destination_key{GenerateRandomKey()};
    CCoinControl coin_control;
    auto created{CreateTransaction(*vault,
                                   {CRecipient{WitnessV2SLHDSA{GetRandHash()}, COIN}},
                                   /*change_pos=*/std::nullopt,
                                   coin_control)};
    BOOST_REQUIRE_MESSAGE(created, util::ErrorString(created).original);
    const CTransactionRef tx{created->tx};
    BOOST_REQUIRE(vault->CommitTransaction(tx, {}, {}));
    const auto reason{[&] { return WITH_LOCK(vault->cs_vault, return vault->mapVault.at(tx->GetHash()).m_not_accepted_reason); }};
    BOOST_CHECK(reason() == std::optional<std::string>{"relaypool full"});

    rejecting_chain.SetAnswer(node::TransactionError::RELAYPOOL_REJECTED, "non-final");
    vault->ResubmitVaultTransactions(/*relay=*/false, /*force=*/true);
    BOOST_CHECK(reason() == std::optional<std::string>{"non-final"});

    rejecting_chain.SetAnswer(node::TransactionError::OK, "");
    vault->ResubmitVaultTransactions(/*relay=*/false, /*force=*/true);
    BOOST_CHECK(!reason().has_value());
    BOOST_CHECK(WITH_LOCK(vault->cs_vault, return vault->mapVault.at(tx->GetHash()).InRelayPool()));
}

BOOST_FIXTURE_TEST_CASE(kept_transaction_entering_the_pool_clears_the_refusal, VaultTxPowTestSetup)
{
    // F-576: the pool can take a kept transaction by another route than this
    // vault's own resubmission (a peer relays it back); it is accepted then too.
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    RejectingChain rejecting_chain{*m_node.chain, node::TransactionError::RELAYPOOL_REJECTED, "relaypool full"};
    std::unique_ptr<CVault> vault{CreateSyncedVault(
        rejecting_chain,
        WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()),
        coinbaseKey, coinbasePQKey)};
    vault->SetBroadcastTransactions(true);

    const CKey destination_key{GenerateRandomKey()};
    CCoinControl coin_control;
    auto created{CreateTransaction(*vault,
                                   {CRecipient{WitnessV2SLHDSA{GetRandHash()}, COIN}},
                                   /*change_pos=*/std::nullopt,
                                   coin_control)};
    BOOST_REQUIRE_MESSAGE(created, util::ErrorString(created).original);
    const CTransactionRef tx{created->tx};
    BOOST_REQUIRE(vault->CommitTransaction(tx, {}, {}));
    BOOST_REQUIRE(WITH_LOCK(vault->cs_vault, return vault->mapVault.at(tx->GetHash()).m_not_accepted_reason.has_value()));

    vault->transactionAddedToRelayPool(tx);
    BOOST_CHECK(!WITH_LOCK(vault->cs_vault, return vault->mapVault.at(tx->GetHash()).m_not_accepted_reason.has_value()));
}

// F-582: a proof anchors VAULT_ANCHOR_DEPTH below the tip and expires nMaxAnchorAge
// blocks after its anchor, everywhere at once. A locktime past that point can never
// be accepted, so the vault refuses it before grinding a proof for it.
BOOST_FIXTURE_TEST_CASE(send_refuses_a_locktime_the_proof_cannot_outlive, VaultTxPowTestSetup)
{
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    std::unique_ptr<CVault> vault{CreateSyncedVault(
        *m_node.chain,
        WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()),
        coinbaseKey, coinbasePQKey)};
    const int tip{*m_node.chain->getHeight()};
    const int max_anchor_age{Params().GetConsensus().nMaxAnchorAge};
    const int last_accepted{tip - VAULT_ANCHOR_DEPTH + max_anchor_age};
    const std::string refusal{strprintf(
        "This locktime is too far ahead. A transfer's proof of work expires about %d blocks after it is made, "
        "so this transfer could never be accepted. Use a locktime at most %d blocks ahead.",
        max_anchor_age - VAULT_ANCHOR_DEPTH, max_anchor_age - VAULT_ANCHOR_DEPTH)};

    // The grind asks whether to cancel before it starts, so a refusal that never
    // reaches it never asks.
    const auto create = [&](uint32_t locktime, int& grind_started) {
        CCoinControl coin_control;
        coin_control.m_locktime = locktime;
        return CreateTransaction(*vault, {CRecipient{WitnessV2SLHDSA{GetRandHash()}, COIN}},
                                 /*change_pos=*/std::nullopt, coin_control, /*sign=*/true,
                                 /*tx_proof_progress=*/{}, [&] { ++grind_started; return false; });
    };

    int grind_started{0};
    const auto refused{create(last_accepted + 1, grind_started)};
    BOOST_REQUIRE(!refused);
    BOOST_CHECK_EQUAL(util::ErrorString(refused).original, refusal);
    BOOST_CHECK_EQUAL(grind_started, 0);

    const auto accepted{create(last_accepted, grind_started)};
    BOOST_REQUIRE_MESSAGE(accepted, util::ErrorString(accepted).original);
    BOOST_CHECK_GT(grind_started, 0);

    // The boundary is the node's: the largest locktime the vault builds is taken
    // into the relay pool at the last height its proof is still valid.
    while (*m_node.chain->getHeight() < last_accepted) {
        CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    }
    std::string err_string;
    BOOST_CHECK_EQUAL(m_node.chain->broadcastTransaction(accepted->tx, /*relay=*/false, err_string), node::TransactionError::OK);
    BOOST_CHECK_MESSAGE(m_node.chain->isInRelayPool(accepted->tx->GetHash()), err_string);
}

BOOST_FIXTURE_TEST_CASE(send_refuses_a_time_locktime_the_proof_cannot_outlive, VaultTxPowTestSetup)
{
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    std::unique_ptr<CVault> vault{CreateSyncedVault(
        *m_node.chain,
        WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()),
        coinbaseKey, coinbasePQKey)};
    const Consensus::Params& params{Params().GetConsensus()};
    const int span{params.nMaxAnchorAge - VAULT_ANCHOR_DEPTH};
    const int64_t mtp{WITH_LOCK(::cs_main, return Assert(m_node.chainman->ActiveChain().Tip())->GetMedianTimePast())};
    // A time locktime matures when the median time passes it. At the target spacing
    // that is the median time now plus the blocks the proof has left.
    const int64_t last_accepted{mtp + span * params.nPowTargetSpacing};
    BOOST_REQUIRE_GE(last_accepted, LOCKTIME_THRESHOLD);

    const auto create = [&](int64_t locktime) {
        CCoinControl coin_control;
        coin_control.m_locktime = static_cast<uint32_t>(locktime);
        return CreateTransaction(*vault, {CRecipient{WitnessV2SLHDSA{GetRandHash()}, COIN}},
                                 /*change_pos=*/std::nullopt, coin_control);
    };

    const auto refused{create(last_accepted + 1)};
    BOOST_REQUIRE(!refused);
    BOOST_CHECK_EQUAL(util::ErrorString(refused).original, strprintf(
        "This locktime is too far ahead. A transfer's proof of work expires about %d blocks after it is made, "
        "so this transfer could never be accepted. Use a locktime at most %d blocks ahead.", span, span));
    const auto accepted{create(last_accepted)};
    BOOST_CHECK_MESSAGE(accepted, util::ErrorString(accepted).original);
}

BOOST_FIXTURE_TEST_CASE(send_ignores_a_locktime_every_input_disables, VaultTxPowTestSetup)
{
    // With every input's sequence final the locktime does not bind, so it cannot
    // keep the transfer out of a block and is no reason to refuse it.
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    std::unique_ptr<CVault> vault{CreateSyncedVault(
        *m_node.chain,
        WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()),
        coinbaseKey, coinbasePQKey)};
    const COutPoint input{WITH_LOCK(vault->cs_vault, return AvailableCoins(*vault).All().front().outpoint)};

    CCoinControl coin_control;
    coin_control.m_locktime = *m_node.chain->getHeight() + 1000;
    coin_control.m_allow_other_inputs = false;
    coin_control.Select(input).SetSequence(CTxIn::SEQUENCE_FINAL);
    const auto created{CreateTransaction(*vault, {CRecipient{WitnessV2SLHDSA{GetRandHash()}, COIN}},
                                         /*change_pos=*/std::nullopt, coin_control)};
    BOOST_CHECK_MESSAGE(created, util::ErrorString(created).original);
}

namespace {
//! A kept transfer from this vault, refused by the chain, and a child spending its change.
struct ExpiringTransfer {
    CTransactionRef parent;
    CTransactionRef child;
};

ExpiringTransfer KeepAnExpiringTransfer(CVault& vault, bool with_child, int child_anchor)
{
    ExpiringTransfer kept;
    CCoinControl coin_control;
    auto created{CreateTransaction(vault, {CRecipient{WitnessV2SLHDSA{GetRandHash()}, COIN}},
                                   /*change_pos=*/std::nullopt, coin_control)};
    BOOST_REQUIRE_MESSAGE(created, util::ErrorString(created).original);
    kept.parent = created->tx;
    const CommitTransactionResult committed{vault.CommitTransaction(kept.parent, {}, {})};
    BOOST_REQUIRE(committed);
    BOOST_REQUIRE(committed.not_accepted_error != node::TransactionError::OK);
    if (!with_child) return kept;

    // A later transfer that spends the kept one's change, its own proof still fresh.
    LOCK(vault.cs_vault);
    for (uint32_t n = 0; n < kept.parent->vout.size(); ++n) {
        if (!vault.IsMine(kept.parent->vout[n])) continue;
        CMutableTransaction child;
        child.vin.emplace_back(COutPoint{kept.parent->GetHash(), n}, CScript{}, CTxIn::MAX_SEQUENCE_NONFINAL);
        child.vout.emplace_back(kept.parent->vout[n].nValue, GetScriptForDestination(WitnessV2SLHDSA{GetRandHash()}));
        child.nAnchorHeight = static_cast<uint32_t>(child_anchor);
        kept.child = MakeTransactionRef(std::move(child));
        BOOST_REQUIRE(vault.AddToVault(kept.child, TxStateInactive{}));
        break;
    }
    BOOST_REQUIRE(kept.child);
    return kept;
}

bool IsAbandoned(CVault& vault, const CTransactionRef& tx)
{
    return WITH_LOCK(vault.cs_vault, return vault.mapVault.at(tx->GetHash()).isAbandoned());
}

std::string ExpiredLogLine(const CTransactionRef& tx)
{
    return "Transfer failed: its proof of work expired before this node accepted it. "
           "Nothing was spent; please try again. tx=" + tx->GetHash().ToString();
}
} // namespace

BOOST_FIXTURE_TEST_CASE(expired_kept_transfer_is_abandoned_on_startup_resubmission, VaultTxPowTestSetup)
{
    // F-582: once the tip is more than nMaxAnchorAge past a kept transfer's anchor,
    // no node or block will take it again. The vault abandons it instead of offering
    // the same bytes forever, which releases its inputs and its pending change.
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    RejectingChain rejecting_chain{*m_node.chain, node::TransactionError::RELAYPOOL_REJECTED, "relaypool full"};
    std::unique_ptr<CVault> vault{CreateSyncedVault(
        rejecting_chain,
        WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()),
        coinbaseKey, coinbasePQKey)};
    vault->SetBroadcastTransactions(true);
    const int max_anchor_age{Params().GetConsensus().nMaxAnchorAge};
    const int anchor{*m_node.chain->getHeight() - VAULT_ANCHOR_DEPTH};
    const ExpiringTransfer kept{KeepAnExpiringTransfer(*vault, /*with_child=*/true, /*child_anchor=*/anchor + max_anchor_age)};
    BOOST_REQUIRE_EQUAL(kept.parent->nAnchorHeight, static_cast<uint32_t>(anchor));

    // An expired transaction this vault only receives is not a transfer it made.
    CMutableTransaction foreign;
    foreign.vin.emplace_back(Txid::FromUint256(m_rng.rand256()), 0);
    foreign.vout.emplace_back(COIN, pq_test::V2Script(coinbasePQKey));
    const CTransactionRef foreign_tx{MakeTransactionRef(std::move(foreign))};
    BOOST_REQUIRE(WITH_LOCK(vault->cs_vault, return vault->AddToVault(foreign_tx, TxStateInactive{})));

    int notified{0};
    vault->NotifyTransferExpired.connect([&] { ++notified; });
    const auto advance_to = [&](int height) {
        while (*m_node.chain->getHeight() < height) {
            CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
        }
        LOCK2(vault->cs_vault, ::cs_main);
        const CBlockIndex* tip{Assert(m_node.chainman->ActiveChain().Tip())};
        vault->SetLastBlockProcessed(tip->nHeight, tip->GetBlockHash());
    };

    // The last height the proof is valid at: still offered, untouched.
    advance_to(anchor + max_anchor_age);
    rejecting_chain.SetAnswer(node::TransactionError::RELAYPOOL_REJECTED, "non-final");
    vault->ResubmitVaultTransactions(/*relay=*/false, /*force=*/true);
    BOOST_CHECK(!IsAbandoned(*vault, kept.parent));
    BOOST_CHECK(WITH_LOCK(vault->cs_vault, return vault->mapVault.at(kept.parent->GetHash()).m_not_accepted_reason) == std::optional<std::string>{"non-final"});
    BOOST_CHECK_EQUAL(notified, 0);
    BOOST_CHECK(vault->TakeExpiredTransfers().empty());

    // One block later it has expired: abandoned, not offered.
    advance_to(anchor + max_anchor_age + 1);
    // Read at this tip: the blocks above matured older coinbases, so the balance from
    // before the transfer is no reference.
    const Balance before{GetBalance(*vault)};
    CAmount inputs{0};
    {
        LOCK(vault->cs_vault);
        for (const CTxIn& txin : kept.parent->vin) inputs += vault->mapVault.at(txin.prevout.hash).tx->vout.at(txin.prevout.n).nValue;
    }
    rejecting_chain.broadcasts.clear();
    {
        ASSERT_DEBUG_LOG(ExpiredLogLine(kept.parent));
        vault->ResubmitVaultTransactions(/*relay=*/false, /*force=*/true);
    }
    BOOST_CHECK(IsAbandoned(*vault, kept.parent));
    BOOST_CHECK(IsAbandoned(*vault, kept.child));
    BOOST_CHECK(!IsAbandoned(*vault, foreign_tx));
    BOOST_CHECK(std::find(rejecting_chain.broadcasts.begin(), rejecting_chain.broadcasts.end(), kept.parent->GetHash()) == rejecting_chain.broadcasts.end());
    {
        LOCK(vault->cs_vault);
        for (const CTxIn& txin : kept.parent->vin) BOOST_CHECK(!vault->IsSpent(txin.prevout));
    }
    const Balance after{GetBalance(*vault)};
    BOOST_CHECK_EQUAL(after.m_mine_untrusted_pending, 0);
    BOOST_CHECK_EQUAL(after.m_mine_trusted, before.m_mine_trusted + inputs);

    // One notice per transfer whose own proof expired. The child is abandoned with
    // its parent, but its proof did not expire, so the notice's words do not fit it.
    BOOST_CHECK_EQUAL(notified, 1);
    BOOST_CHECK(vault->TakeExpiredTransfers() == std::vector<Txid>{kept.parent->GetHash()});
    BOOST_CHECK(vault->TakeExpiredTransfers().empty());
    vault->ResubmitVaultTransactions(/*relay=*/false, /*force=*/true);
    BOOST_CHECK_EQUAL(notified, 1);
}

BOOST_FIXTURE_TEST_CASE(expired_kept_transfer_is_abandoned_on_periodic_resubmission, VaultTxPowTestSetup)
{
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    RejectingChain rejecting_chain{*m_node.chain, node::TransactionError::RELAYPOOL_REJECTED, "relaypool full"};
    std::unique_ptr<CVault> vault{CreateSyncedVault(
        rejecting_chain,
        WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()),
        coinbaseKey, coinbasePQKey)};
    vault->SetBroadcastTransactions(true);
    const int expired_at{*m_node.chain->getHeight() - VAULT_ANCHOR_DEPTH + Params().GetConsensus().nMaxAnchorAge + 1};
    const ExpiringTransfer kept{KeepAnExpiringTransfer(*vault, /*with_child=*/false, /*child_anchor=*/0)};

    while (*m_node.chain->getHeight() < expired_at) {
        CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    }
    {
        LOCK2(vault->cs_vault, ::cs_main);
        const CBlockIndex* tip{Assert(m_node.chainman->ActiveChain().Tip())};
        vault->SetLastBlockProcessed(tip->nHeight, tip->GetBlockHash(), tip->GetBlockTime());
    }
    // F-579 counts a kept transfer's change as pending; abandoning releases it.
    BOOST_REQUIRE_GT(GetBalance(*vault).m_mine_untrusted_pending, 0);
    rejecting_chain.broadcasts.clear();
    vault->ResubmitVaultTransactions(/*relay=*/true, /*force=*/false);
    BOOST_CHECK(IsAbandoned(*vault, kept.parent));
    BOOST_CHECK(rejecting_chain.broadcasts.empty());
    BOOST_CHECK_EQUAL(GetBalance(*vault).m_mine_untrusted_pending, 0);
    BOOST_CHECK(vault->TakeExpiredTransfers() == std::vector<Txid>{kept.parent->GetHash()});
}

BOOST_FIXTURE_TEST_CASE(expired_kept_transfer_is_abandoned_within_a_minute, VaultTxPowTestSetup)
{
    // The periodic resubmission runs 12 to 36 hours apart, so it cannot be what
    // releases an expired transfer. The minute task does, whether or not this vault
    // broadcasts: an expired proof is refused everywhere, not only by this node.
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    RejectingChain rejecting_chain{*m_node.chain, node::TransactionError::RELAYPOOL_REJECTED, "relaypool full"};
    std::shared_ptr<CVault> vault{CreateSyncedVault(
        rejecting_chain,
        WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()),
        coinbaseKey, coinbasePQKey)};
    vault->SetBroadcastTransactions(true);
    const int expired_at{*m_node.chain->getHeight() - VAULT_ANCHOR_DEPTH + Params().GetConsensus().nMaxAnchorAge + 1};
    const ExpiringTransfer kept{KeepAnExpiringTransfer(*vault, /*with_child=*/false, /*child_anchor=*/0)};
    vault->SetBroadcastTransactions(false);

    while (*m_node.chain->getHeight() < expired_at) {
        CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    }
    {
        LOCK2(vault->cs_vault, ::cs_main);
        const CBlockIndex* tip{Assert(m_node.chainman->ActiveChain().Tip())};
        vault->SetLastBlockProcessed(tip->nHeight, tip->GetBlockHash());
    }
    VaultContext context;
    context.args = &m_args;
    context.chain = &rejecting_chain;
    BOOST_REQUIRE(AddVault(context, vault));
    BOOST_REQUIRE(!vault->ShouldResend());
    MaybeResendVaultTxs(context);
    WITH_LOCK(context.vaults_mutex, context.vaults.clear());
    BOOST_CHECK(IsAbandoned(*vault, kept.parent));
    BOOST_CHECK(vault->TakeExpiredTransfers() == std::vector<Txid>{kept.parent->GetHash()});
}

BOOST_FIXTURE_TEST_CASE(expiry_check_waits_for_a_tip, TestChain100Setup)
{
    // A vault that has not processed a block yet (loading, -reindex) has no tip to
    // judge expiry against. The startup resubmission reaches it then; it must not
    // judge, and must not abort.
    CVault vault{m_node.chain.get(), "", CreateMockableVaultDatabase()};
    BOOST_REQUIRE(!WITH_LOCK(vault.cs_vault, uint256 hash; return vault.TryGetLastBlockHash(hash)));
    CMutableTransaction mtx;
    mtx.vin.emplace_back(Txid::FromUint256(m_rng.rand256()), 0);
    mtx.vout.emplace_back(COIN, pq_test::V2Script(coinbasePQKey));
    BOOST_REQUIRE(WITH_LOCK(vault.cs_vault, return vault.AddToVault(MakeTransactionRef(std::move(mtx)), TxStateInactive{})));
    vault.ResubmitVaultTransactions(/*relay=*/false, /*force=*/true);
    vault.AbandonExpiredTransactions();
    BOOST_CHECK(vault.TakeExpiredTransfers().empty());
}

BOOST_FIXTURE_TEST_CASE(resubmit_keeps_transactions_that_share_an_order_position, TestChain100Setup)
{
    // S0195-A-03: nOrderPos is unique only by convention. Two unconfirmed
    // transactions that share one must both be offered again. Mutation: make
    // to_submit a std::set again; the second transaction is never offered and
    // keeps no refusal reason.
    RejectingChain rejecting_chain{*m_node.chain, node::TransactionError::RELAYPOOL_REJECTED, "refused"};
    CVault vault{&rejecting_chain, "", CreateMockableVaultDatabase()};
    vault.SetBroadcastTransactions(true);
    std::vector<Txid> txids;
    for (int i = 0; i < 2; ++i) {
        CMutableTransaction mtx;
        mtx.vin.emplace_back(Txid::FromUint256(m_rng.rand256()), 0);
        mtx.vout.emplace_back(COIN, pq_test::V2Script(coinbasePQKey));
        const CTransactionRef tx{MakeTransactionRef(std::move(mtx))};
        BOOST_REQUIRE(WITH_LOCK(vault.cs_vault, return vault.AddToVault(tx, TxStateInactive{})));
        txids.push_back(tx->GetHash());
    }
    WITH_LOCK(vault.cs_vault, vault.mapVault.at(txids[1]).nOrderPos = vault.mapVault.at(txids[0]).nOrderPos);
    vault.ResubmitVaultTransactions(/*relay=*/false, /*force=*/true);
    LOCK(vault.cs_vault);
    for (const Txid& txid : txids) {
        BOOST_CHECK(vault.mapVault.at(txid).m_not_accepted_reason == std::optional<std::string>{"refused"});
    }
}

BOOST_FIXTURE_TEST_CASE(scan_for_vault_transactions, TestChain100Setup)
{
    // Cap last block file size, and mine new block in a new block file.
    CBlockIndex* oldTip = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip());
    const CAmount old_tip_coinbase_value{m_coinbase_txns.back()->vout[0].nValue};
    WITH_LOCK(::cs_main, m_node.chainman->m_blockman.GetBlockFileInfo(oldTip->GetBlockPos().nFile)->nSize = MAX_BLOCKFILE_SIZE);
    const CBlock new_block{CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey))};
    const CAmount new_tip_coinbase_value{new_block.vtx[0]->vout[0].nValue};
    CBlockIndex* newTip = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Tip());

    // Verify ScanForVaultTransactions fails to read an unknown start block.
    {
        CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
        {
            LOCK(vault.cs_vault);
            LOCK(Assert(m_node.chainman)->GetMutex());
            vault.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
            vault.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(vault, coinbaseKey);
        AddPQKey(vault, coinbasePQKey);
        VaultRescanReserver reserver(vault);
        BOOST_REQUIRE(reserver.reserve());
        CVault::ScanResult result = vault.ScanForVaultTransactions(/*start_block=*/{}, /*start_height=*/0, /*max_height=*/{}, reserver, /*fUpdate=*/false, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, CVault::ScanResult::FAILURE);
        BOOST_CHECK(result.last_failed_block.IsNull());
        BOOST_CHECK(result.last_scanned_block.IsNull());
        BOOST_CHECK(!result.last_scanned_height);
        BOOST_CHECK_EQUAL(GetBalance(vault).m_mine_immature, 0);
    }

    // Verify ScanForVaultTransactions picks up transactions in both the old
    // and new block files.
    {
        CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
        {
            LOCK(vault.cs_vault);
            LOCK(Assert(m_node.chainman)->GetMutex());
            vault.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
            vault.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(vault, coinbaseKey);
        AddPQKey(vault, coinbasePQKey);
        VaultRescanReserver reserver(vault);
        std::chrono::steady_clock::time_point fake_time;
        reserver.setNow([&] { fake_time += 60s; return fake_time; });
        BOOST_REQUIRE(reserver.reserve());

        {
            CBlockLocator locator;
            BOOST_CHECK(!VaultBatch{vault.GetDatabase()}.ReadBestBlock(locator));
            BOOST_CHECK(locator.IsNull());
        }

        CVault::ScanResult result = vault.ScanForVaultTransactions(/*start_block=*/oldTip->GetBlockHash(), /*start_height=*/oldTip->nHeight, /*max_height=*/{}, reserver, /*fUpdate=*/false, /*save_progress=*/true);
        BOOST_CHECK_EQUAL(result.status, CVault::ScanResult::SUCCESS);
        BOOST_CHECK(result.last_failed_block.IsNull());
        BOOST_CHECK_EQUAL(result.last_scanned_block, newTip->GetBlockHash());
        BOOST_CHECK_EQUAL(*result.last_scanned_height, newTip->nHeight);
        BOOST_CHECK_EQUAL(GetBalance(vault).m_mine_immature, old_tip_coinbase_value + new_tip_coinbase_value);

        {
            CBlockLocator locator;
            BOOST_CHECK(VaultBatch{vault.GetDatabase()}.ReadBestBlock(locator));
            BOOST_CHECK(!locator.IsNull());
        }
    }

    // Prune the older block file.
    int file_number;
    {
        LOCK(cs_main);
        file_number = oldTip->GetBlockPos().nFile;
        Assert(m_node.chainman)->m_blockman.PruneOneBlockFile(file_number);
    }
    m_node.chainman->m_blockman.UnlinkPrunedFiles({file_number});

    // Verify ScanForVaultTransactions only picks transactions in the new block
    // file.
    {
        CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
        {
            LOCK(vault.cs_vault);
            LOCK(Assert(m_node.chainman)->GetMutex());
            vault.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
            vault.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(vault, coinbaseKey);
        AddPQKey(vault, coinbasePQKey);
        VaultRescanReserver reserver(vault);
        BOOST_REQUIRE(reserver.reserve());
        CVault::ScanResult result = vault.ScanForVaultTransactions(/*start_block=*/oldTip->GetBlockHash(), /*start_height=*/oldTip->nHeight, /*max_height=*/{}, reserver, /*fUpdate=*/false, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, CVault::ScanResult::FAILURE);
        BOOST_CHECK_EQUAL(result.last_failed_block, oldTip->GetBlockHash());
        BOOST_CHECK_EQUAL(result.last_scanned_block, newTip->GetBlockHash());
        BOOST_CHECK_EQUAL(*result.last_scanned_height, newTip->nHeight);
        BOOST_CHECK_EQUAL(GetBalance(vault).m_mine_immature, new_tip_coinbase_value);
    }

    // Prune the remaining block file.
    {
        LOCK(cs_main);
        file_number = newTip->GetBlockPos().nFile;
        Assert(m_node.chainman)->m_blockman.PruneOneBlockFile(file_number);
    }
    m_node.chainman->m_blockman.UnlinkPrunedFiles({file_number});

    // Verify ScanForVaultTransactions scans no blocks.
    {
        CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
        {
            LOCK(vault.cs_vault);
            LOCK(Assert(m_node.chainman)->GetMutex());
            vault.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
            vault.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        }
        AddKey(vault, coinbaseKey);
        AddPQKey(vault, coinbasePQKey);
        VaultRescanReserver reserver(vault);
        BOOST_REQUIRE(reserver.reserve());
        CVault::ScanResult result = vault.ScanForVaultTransactions(/*start_block=*/oldTip->GetBlockHash(), /*start_height=*/oldTip->nHeight, /*max_height=*/{}, reserver, /*fUpdate=*/false, /*save_progress=*/false);
        BOOST_CHECK_EQUAL(result.status, CVault::ScanResult::FAILURE);
        BOOST_CHECK_EQUAL(result.last_failed_block, newTip->GetBlockHash());
        BOOST_CHECK(result.last_scanned_block.IsNull());
        BOOST_CHECK(!result.last_scanned_height);
        BOOST_CHECK_EQUAL(GetBalance(vault).m_mine_immature, 0);
    }
}

static int64_t BlockMaxTime(interfaces::Chain& chain, int height)
{
    int64_t time_max = 0;
    BOOST_REQUIRE(chain.findBlock(chain.getBlockHash(height), interfaces::FoundBlock().maxTime(time_max)));
    return time_max;
}

// startTime whose first scanned block is `height`. RescanFromTime subtracts
// TIMESTAMP_WINDOW before it searches.
static int64_t ImportTimeForHeight(interfaces::Chain& chain, int height)
{
    int64_t block_time = 0;
    BOOST_REQUIRE(chain.findBlock(chain.getBlockHash(height), interfaces::FoundBlock().time(block_time)));
    int found_height = -1;
    BOOST_REQUIRE(chain.findFirstBlockWithTimeAndHeight(block_time, 0, interfaces::FoundBlock().height(found_height)));
    BOOST_REQUIRE_EQUAL(found_height, height);
    return block_time + TIMESTAMP_WINDOW;
}

static std::unique_ptr<CVault> MakeVaultSyncedToTip(interfaces::Chain& chain, node::NodeContext& node, const CKey& key)
{
    auto vault = std::make_unique<CVault>(&chain, "", CreateMockableVaultDatabase());
    {
        LOCK(vault->cs_vault);
        LOCK(Assert(node.chainman)->GetMutex());
        vault->SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
        vault->SetLastBlockProcessed(node.chainman->ActiveChain().Height(), node.chainman->ActiveChain().Tip()->GetBlockHash());
    }
    AddKey(*vault, key);
    BOOST_REQUIRE(VaultBatch{vault->GetDatabase()}.WriteBestBlock(chain.getTipLocator()));
    return vault;
}

static int StoredBestBlockHeight(CVault& vault, interfaces::Chain& chain)
{
    CBlockLocator locator;
    BOOST_REQUIRE(VaultBatch{vault.GetDatabase()}.ReadBestBlock(locator));
    BOOST_REQUIRE(!locator.IsNull());
    const std::optional<int> fork = chain.findLocatorFork(locator);
    BOOST_REQUIRE(fork.has_value());
    return *fork;
}

// RescanFromTime, not a live importdescriptors RPC. A shutdown stub stands in
// for chain().shutdownRequested(). The import caller reports "Rescan aborted."
// when this returns a time above the request, shutdown is set, and the user
// did not call abortrescan.
BOOST_FIXTURE_TEST_CASE(shutdown_interrupted_rescan_is_not_finished, TestChain100Setup)
{
    const int tip_height = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Height());
    constexpr int start_height = 10;
    BOOST_REQUIRE_GT(tip_height, start_height + 5);
    const int64_t start_time = ImportTimeForHeight(*m_node.chain, start_height);

    {
        auto vault = MakeVaultSyncedToTip(*m_node.chain, m_node, coinbaseKey);
        VaultRescanReserver reserver(*vault);
        BOOST_REQUIRE(reserver.reserve());
        BOOST_CHECK_EQUAL(vault->RescanFromTime(start_time, reserver, /*update=*/false), start_time);
        BOOST_CHECK_EQUAL(StoredBestBlockHeight(*vault, *m_node.chain), tip_height);
        BOOST_CHECK(!vault->IsAbortingRescan());
    }

    {
        int calls = 0;
        RejectingChain chain{*m_node.chain, node::TransactionError::CONSENSUS_INVALID, "unused", [&] {
                                 ++calls;
                                 return true;
                             }};
        auto vault = MakeVaultSyncedToTip(chain, m_node, coinbaseKey);
        VaultRescanReserver reserver(*vault);
        BOOST_REQUIRE(reserver.reserve());
        const int64_t scanned = vault->RescanFromTime(start_time, reserver, /*update=*/false);
        BOOST_CHECK_GT(calls, 0);
        BOOST_CHECK(!vault->IsAbortingRescan());
        BOOST_CHECK_EQUAL(scanned, BlockMaxTime(chain, start_height) + TIMESTAMP_WINDOW + 1);
        BOOST_CHECK_EQUAL(StoredBestBlockHeight(*vault, chain), start_height);
        vault->chainStateFlushed(chain.getTipLocator());
        BOOST_CHECK_EQUAL(StoredBestBlockHeight(*vault, chain), start_height);
    }

    // shutdownRequested() is polled at the top of each scan iteration and once
    // more after the loop. Two false answers enter two blocks; the third aborts
    // before the next block. That call count is what this test is coupled to.
    {
        int calls = 0;
        constexpr int blocks_entered = 2;
        RejectingChain chain{*m_node.chain, node::TransactionError::CONSENSUS_INVALID, "unused", [&] {
                                 ++calls;
                                 return calls > blocks_entered;
                             }};
        auto vault = MakeVaultSyncedToTip(chain, m_node, coinbaseKey);
        VaultRescanReserver reserver(*vault);
        BOOST_REQUIRE(reserver.reserve());
        const int64_t scanned = vault->RescanFromTime(start_time, reserver, /*update=*/false);
        const int unscanned_height = start_height + blocks_entered;
        BOOST_CHECK(!vault->IsAbortingRescan());
        BOOST_CHECK_EQUAL(scanned, BlockMaxTime(chain, unscanned_height) + TIMESTAMP_WINDOW + 1);
        BOOST_CHECK_EQUAL(StoredBestBlockHeight(*vault, chain), unscanned_height);
        vault->chainStateFlushed(chain.getTipLocator());
        BOOST_CHECK_EQUAL(StoredBestBlockHeight(*vault, chain), unscanned_height);
    }
}

BOOST_FIXTURE_TEST_CASE(user_abort_rescan_keeps_the_sync_point, TestChain100Setup)
{
    const int tip_height = WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Height());
    constexpr int start_height = 10;
    BOOST_REQUIRE_GT(tip_height, start_height + 5);
    const int64_t start_time = ImportTimeForHeight(*m_node.chain, start_height);

    auto vault = MakeVaultSyncedToTip(*m_node.chain, m_node, coinbaseKey);
    VaultRescanReserver reserver(*vault);
    int now_calls = 0;
    reserver.setNow([&] {
        ++now_calls;
        // now() runs twice before the loop and then at the start of each
        // iteration, before that block is read. The iteration still finishes
        // its block; the next loop check observes the abort.
        if (now_calls == 3) vault->AbortRescan();
        return std::chrono::steady_clock::time_point{};
    });
    BOOST_REQUIRE(reserver.reserve());
    const int64_t scanned = vault->RescanFromTime(start_time, reserver, /*update=*/false);
    BOOST_CHECK(vault->IsAbortingRescan());
    BOOST_CHECK_EQUAL(scanned, BlockMaxTime(*m_node.chain, start_height + 1) + TIMESTAMP_WINDOW + 1);
    BOOST_CHECK_EQUAL(StoredBestBlockHeight(*vault, *m_node.chain), tip_height);
    vault->chainStateFlushed(m_node.chain->getActiveChainLocator(m_node.chain->getBlockHash(0)));
    BOOST_CHECK_EQUAL(StoredBestBlockHeight(*vault, *m_node.chain), 0);
}

// This test verifies that vault settings can be added and removed
// concurrently, ensuring no race conditions occur during either process.
BOOST_FIXTURE_TEST_CASE(write_vault_settings_concurrently, TestingSetup)
{
    auto chain = m_node.chain.get();
    const auto NUM_VAULTS{5};

    // Since we're counting the number of vaults, ensure we start without any.
    BOOST_REQUIRE(chain->getRwSetting("vault").isNull());

    const auto& check_concurrent_vault = [&](const auto& settings_function, int num_expected_vaults) {
        std::vector<std::thread> threads;
        threads.reserve(NUM_VAULTS);
        for (auto i{0}; i < NUM_VAULTS; ++i)
            threads.emplace_back(settings_function, i);
        for (auto& t : threads)
            t.join();

        auto vaults = chain->getRwSetting("vault");
        BOOST_CHECK_EQUAL(vaults.getValues().size(), num_expected_vaults);
    };

    // Add NUM_VAULTS vaults concurrently, ensure we end up with NUM_VAULTS stored.
    check_concurrent_vault([&chain](int i) {
        Assert(AddVaultSetting(*chain, strprintf("vault_%d", i)));
    },
                           /*num_expected_vaults=*/NUM_VAULTS);

    // Remove NUM_VAULTS vaults concurrently, ensure we end up with 0 vaults.
    check_concurrent_vault([&chain](int i) {
        Assert(RemoveVaultSetting(*chain, strprintf("vault_%d", i)));
    },
                           /*num_expected_vaults=*/0);
}

// `Close vault` unlists a vault so it stays closed. Handing one over to node
// initialisation must not: that list is exactly how the node finds it again, so
// clearing it would turn an intended reopen into a disappearance.
BOOST_FIXTURE_TEST_CASE(remove_vault_load_on_start_controls_the_startup_list, TestingSetup)
{
    VaultContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();

    // Ask whether the vault is listed rather than how many names are listed: this
    // test module shares a process with others that write the same setting, and the
    // question here is about one vault's membership, not the size of the list.
    const auto listed = [&context] {
        const common::SettingsValue setting = context.chain->getRwSetting("vault");
        if (!setting.isArray()) return false;
        for (const auto& value : setting.getValues()) {
            if (value.isStr() && value.get_str().empty()) return true;
        }
        return false;
    };

    BOOST_REQUIRE(AddVaultSetting(*context.chain, ""));
    BOOST_REQUIRE(listed());

    {
        auto vault = TestLoadVault(context);
        BOOST_REQUIRE(AddVault(context, vault));
        std::vector<bilingual_str> warnings;
        BOOST_CHECK(RemoveVault(context, vault, /*load_on_start=*/std::nullopt, warnings));
        WaitForDeleteVault(std::move(vault));
    }
    // Unloaded, and still named in the startup list for whoever loads it next.
    BOOST_CHECK(listed());

    {
        auto vault = TestLoadVault(context);
        BOOST_REQUIRE(AddVault(context, vault));
        std::vector<bilingual_str> warnings;
        BOOST_CHECK(RemoveVault(context, vault, /*load_on_start=*/false, warnings));
        WaitForDeleteVault(std::move(vault));
    }
    BOOST_CHECK(!listed());
}

// A cancelled grind has to say it was cancelled. The solver returns false for a
// cancel exactly as it does for a missing GPU, and telling someone who pressed
// Cancel that they need to install a solver sends them hunting for a fault that is
// not there.
BOOST_FIXTURE_TEST_CASE(grind_transaction_pow_reports_cancellation, VaultTxPowTestSetup)
{
    VaultContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    auto vault = TestLoadVault(context);

    const auto anchor_height = TxPowAnchorHeight(*vault);
    BOOST_REQUIRE(anchor_height);

    CMutableTransaction tx;
    tx.vin.emplace_back();
    tx.vout.emplace_back(CENT, GetScriptForDestination(PKHash(coinbaseKey.GetPubKey())));

    const auto error = GrindTransactionPow(*vault, tx, /*bytes=*/1000, *anchor_height,
                                           /*progress=*/{}, /*cancel=*/[] { return true; });
    BOOST_REQUIRE(error.has_value());
    BOOST_CHECK_EQUAL(error->original, "Transfer proof-of-work canceled");

    TestUnloadVault(std::move(vault));
}

BOOST_AUTO_TEST_CASE(tx_pow_cpu_fallback_covers_shipped_networks)
{
    BOOST_CHECK(AllowsTxPowCpuFallback(/*sandbox=*/19));
    BOOST_CHECK(AllowsTxPowCpuFallback(/*main/publictest=*/28));
    BOOST_CHECK(!AllowsTxPowCpuFallback(/*unsupported=*/29));
    // Only those two sizes: not a range between them, nor around either (S0209-A-06).
    for (const uint8_t edgebits : {0, 1, 18, 20, 24, 27, 31, 255}) {
        BOOST_CHECK_MESSAGE(!AllowsTxPowCpuFallback(edgebits), "edgebits " << int{edgebits});
    }
}

// Check that GetImmatureCredit() returns a newly calculated value instead of
// the cached value after a MarkDirty() call.
//
// This is a regression test written to verify a bugfix for the immature credit
// function. Similar tests probably should be written for the other credit and
// debit functions.
BOOST_FIXTURE_TEST_CASE(coin_mark_dirty_immature_credit, TestChain100Setup)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());

    LOCK(vault.cs_vault);
    LOCK(Assert(m_node.chainman)->GetMutex());
    CVaultTx wtx{m_coinbase_txns.back(), TxStateConfirmed{m_node.chainman->ActiveChain().Tip()->GetBlockHash(), m_node.chainman->ActiveChain().Height(), /*index=*/0}};
    vault.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
    vault.SetupDescriptorScriptPubKeyMans();

    vault.SetLastBlockProcessed(m_node.chainman->ActiveChain().Height(), m_node.chainman->ActiveChain().Tip()->GetBlockHash());

    // Call GetImmatureCredit() once before adding the key to the vault to
    // cache the current immature credit amount, which is 0.
    BOOST_CHECK_EQUAL(CachedTxGetImmatureCredit(vault, wtx, ISMINE_SPENDABLE), 0);

    // Invalidate the cached value, add the key, and make sure a new immature
    // credit amount is calculated.
    wtx.MarkDirty();
    AddKey(vault, coinbaseKey);
    AddPQKey(vault, coinbasePQKey);
    BOOST_CHECK_EQUAL(CachedTxGetImmatureCredit(vault, wtx, ISMINE_SPENDABLE), m_coinbase_txns.back()->vout[0].nValue);
}

// D8 (F-726, Review Focus 5): a secp256k1 coin can never be spent, at any height. It is in no
// balance (GetBalance, which getbalances and the Qt balances read), it is never offered for
// selection, and listunspent still lists it (include_unspendable).
BOOST_FIXTURE_TEST_CASE(secp_coin_is_in_no_balance, TestChain100Setup)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());

    LOCK(vault.cs_vault);
    LOCK(Assert(m_node.chainman)->GetMutex());
    vault.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
    vault.SetupDescriptorScriptPubKeyMans();
    AddKey(vault, coinbaseKey);
    AddPQKey(vault, coinbasePQKey);
    const CBlockIndex* tip{m_node.chainman->ActiveChain().Tip()};
    vault.SetLastBlockProcessed(tip->nHeight, tip->GetBlockHash());

    const CScript secp_script{GetScriptForDestination(WitnessV0KeyHash{coinbaseKey.GetPubKey()})};
    const CScript v2_script{pq_test::V2Script(coinbasePQKey)};
    BOOST_CHECK(vault.IsMine(secp_script) & ISMINE_SPENDABLE);
    BOOST_CHECK(vault.IsMine(v2_script) & ISMINE_SPENDABLE);

    // A confirmed payment with one output of each kind.
    CMutableTransaction payment;
    payment.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    payment.vout.emplace_back(1 * COIN, secp_script);
    payment.vout.emplace_back(2 * COIN, v2_script);
    BOOST_REQUIRE(vault.AddToVault(MakeTransactionRef(payment), TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/1}));
    // An immature coinbase with one output of each kind.
    CMutableTransaction coinbase;
    coinbase.vin.emplace_back(COutPoint{});
    coinbase.vin[0].scriptSig = CScript() << OP_0 << OP_0;
    coinbase.vout.emplace_back(4 * COIN, secp_script);
    coinbase.vout.emplace_back(8 * COIN, v2_script);
    BOOST_REQUIRE(CTransaction{coinbase}.IsCoinBase());
    BOOST_REQUIRE(vault.AddToVault(MakeTransactionRef(coinbase), TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/0}));

    const Balance balance{GetBalance(vault)};
    BOOST_CHECK_EQUAL(balance.m_mine_trusted, 2 * COIN);
    BOOST_CHECK_EQUAL(balance.m_mine_untrusted_pending, 0);
    BOOST_CHECK_EQUAL(balance.m_mine_immature, 8 * COIN);

    CoinsResult selectable{AvailableCoins(vault)};
    BOOST_CHECK_EQUAL(selectable.Size(), 1U);
    BOOST_CHECK_EQUAL(selectable.GetTotalAmount(), 2 * COIN);

    CoinFilterParams listed_params;
    listed_params.include_unspendable = true;
    CoinsResult listed{AvailableCoins(vault, /*coinControl=*/nullptr, listed_params)};
    BOOST_CHECK_EQUAL(listed.Size(), 2U);
    BOOST_CHECK_EQUAL(listed.GetTotalAmount(), 3 * COIN);
}

static int64_t AddTx(ChainstateManager& chainman, CVault& vault, uint32_t lockTime, int64_t mockTime, int64_t blockTime)
{
    CMutableTransaction tx;
    TxState state = TxStateInactive{};
    tx.nLockTime = lockTime;
    SetMockTime(std::chrono::seconds{mockTime});
    CBlockIndex* block = nullptr;
    if (blockTime > 0) {
        LOCK(cs_main);
        auto inserted = chainman.BlockIndex().emplace(std::piecewise_construct, std::make_tuple(GetRandHash()), std::make_tuple());
        assert(inserted.second);
        const uint256& hash = inserted.first->first;
        block = &inserted.first->second;
        block->nTime = blockTime;
        block->phashBlock = &hash;
        state = TxStateConfirmed{hash, block->nHeight, /*index=*/0};
    }
    return vault.AddToVault(MakeTransactionRef(tx), state, [&](CVaultTx& wtx, bool /* new_tx */) {
                    // Assign wtx.m_state to simplify test and avoid the need to simulate
                    // reorg events. Without this, AddToVault asserts false when the same
                    // transaction is confirmed in different blocks.
                    wtx.m_state = state;
                    return true;
                })
        ->nTimeSmart;
}

// Simple test to verify assignment of CVaultTx::nSmartTime value. Could be
// expanded to cover more corner cases of smart time logic.
BOOST_AUTO_TEST_CASE(ComputeTimeSmart)
{
    // New transaction should use clock time if lower than block time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_vault, 1, 100, 120), 100);

    // Test that updating existing transaction does not change smart time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_vault, 1, 200, 220), 100);

    // New transaction should use clock time if there's no block time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_vault, 2, 300, 0), 300);

    // New transaction should use block time if lower than clock time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_vault, 3, 420, 400), 400);

    // New transaction should use latest entry time if higher than
    // min(block time, clock time).
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_vault, 4, 500, 390), 400);

    // If there are future entries, new transaction should use time of the
    // newest entry that is no more than 300 seconds ahead of the clock time.
    BOOST_CHECK_EQUAL(AddTx(*m_node.chainman, m_vault, 5, 50, 600), 300);
}

// F-567: the copy alone proves nothing, so it no longer marks the vault as backed up; only a recorded check does.
BOOST_AUTO_TEST_CASE(backup_copy_does_not_record_backup)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    BOOST_CHECK(!vault.IsBackupRecorded());

    BOOST_CHECK(vault.BackupVault("successful-backup.dat"));
    BOOST_CHECK(!vault.IsBackupRecorded());
    BOOST_CHECK(vault.GetBackupState() == BackupState::NEEDED);

    GetMockableDatabase(vault).m_backup_pass = false;
    BOOST_CHECK(!vault.BackupVault("failed-backup.dat"));
    BOOST_CHECK(!vault.IsBackupRecorded());

    // A legacy flag survives a failed copy.
    BOOST_CHECK(vault.SetBackupRecorded(true));
    BOOST_CHECK(!vault.BackupVault("failed-later-backup.dat"));
    BOOST_CHECK(vault.IsBackupRecorded());
}

static void EnableDescriptorVault(CVault& vault)
{
    LOCK(vault.cs_vault);
    vault.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
    vault.SetupDescriptorScriptPubKeyMans();
}

//! F-724 (D7): an allotment is slh(A), and creating one is refused before the post-quantum fork,
//! whose height main leaves unset. Allotment tests run on sandbox with the fork active from the start.
struct AllotmentVaultSetup : public TestingSetup {
    AllotmentVaultSetup() : TestingSetup{ChainType::SANDBOX, {.extra_args = {"-testactivationheight=pqfork@0"}}} {}
};

// F-687 c04-17 (S0191-A-03): a failed descriptor write must not hand out an address whose index was not saved.
BOOST_AUTO_TEST_CASE(new_address_fails_when_index_write_fails)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    EnableDescriptorVault(vault);
    LOCK(vault.cs_vault);
    BOOST_REQUIRE(vault.GetNewDestination(OutputType::SLHDSA, ""));
    GetMockableDatabase(vault).m_fail_write_types = {DBKeys::VAULTDESCRIPTOR};
    BOOST_CHECK(!vault.GetNewDestination(OutputType::SLHDSA, ""));
    GetMockableDatabase(vault).m_fail_write_types.clear();
    BOOST_CHECK(vault.GetNewDestination(OutputType::SLHDSA, ""));
}

// F-723: a new receiving address cost four separate commits (keypool top-up, next index,
// address-book purpose, address-book name), each a full set of disk syncs. It now costs one,
// however many addresses the vault already holds, and everything it hands out is saved.
BOOST_AUTO_TEST_CASE(new_address_costs_one_commit_at_any_vault_size)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    EnableDescriptorVault(vault);
    LOCK(vault.cs_vault);
    MockableDatabase& mock{GetMockableDatabase(vault)};

    constexpr int calls{200};
    std::vector<size_t> commits;
    CTxDestination last;
    for (int i = 0; i < calls; ++i) {
        mock.m_commits = {};
        const auto dest{vault.GetNewDestination(OutputType::SLHDSA, strprintf("label %d", i))};
        BOOST_REQUIRE(dest);
        commits.push_back(mock.m_commits.Total());
        last = *dest;
    }
    BOOST_TEST_MESSAGE("commits for the first address: " << commits.front() << ", for address " << calls << ": " << commits.back());
    for (const size_t c : commits) BOOST_CHECK_EQUAL(c, 1U);

    // A change address (no address-book entry) also costs one.
    auto* change_spk{vault.GetScriptPubKeyMan(OutputType::SLHDSA, /*internal=*/true)};
    BOOST_REQUIRE(change_spk);
    mock.m_commits = {};
    BOOST_REQUIRE(change_spk->GetNewDestination(OutputType::SLHDSA));
    BOOST_CHECK_EQUAL(mock.m_commits.Total(), 1U);

    // What the one commit holds is what the four held: the index and the labelled entry.
    CVault reloaded(m_node.chain.get(), "", DuplicateMockDatabase(vault.GetDatabase()));
    BOOST_REQUIRE_EQUAL(reloaded.LoadVault(), DBErrors::LOAD_OK);
    LOCK(reloaded.cs_vault);
    auto* spk{dynamic_cast<DescriptorScriptPubKeyMan*>(reloaded.GetScriptPubKeyMan(OutputType::SLHDSA, /*internal=*/false))};
    BOOST_REQUIRE(spk);
    BOOST_CHECK_EQUAL(WITH_LOCK(spk->cs_desc_man, return spk->GetVaultDescriptor().next_index), calls);
    // The top-up runs before the index is taken, so the window is counted from the last index handed out.
    // The vault makes slh() addresses only (F-726), whose look-ahead is SLHDSA_KEYPOOL_SIZE.
    BOOST_CHECK_EQUAL(WITH_LOCK(spk->cs_desc_man, return spk->GetVaultDescriptor().range_end), calls - 1 + int32_t(SLHDSA_KEYPOOL_SIZE));
    const CAddressBookData* entry{reloaded.FindAddressBookEntry(last)};
    BOOST_REQUIRE(entry);
    BOOST_CHECK_EQUAL(entry->GetLabel(), strprintf("label %d", calls - 1));
    BOOST_CHECK(entry->purpose == AddressPurpose::RECEIVE);
}

// F-723: the index and the address-book entry are saved together or not at all. Before, a
// failed address-book write still handed the address out, with its label unsaved.
BOOST_AUTO_TEST_CASE(new_address_fails_whole_when_address_book_write_fails)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    EnableDescriptorVault(vault);
    LOCK(vault.cs_vault);
    auto* spk{dynamic_cast<DescriptorScriptPubKeyMan*>(vault.GetScriptPubKeyMan(OutputType::SLHDSA, /*internal=*/false))};
    BOOST_REQUIRE(spk);
    BOOST_REQUIRE(vault.GetNewDestination(OutputType::SLHDSA, "first"));
    const VaultDescriptor before{WITH_LOCK(spk->cs_desc_man, return spk->GetVaultDescriptor())};
    const size_t book_before{vault.m_address_book.size()};

    for (const std::string& type : {DBKeys::NAME, DBKeys::PURPOSE}) {
        GetMockableDatabase(vault).m_fail_write_types = {type};
        BOOST_CHECK_MESSAGE(!vault.GetNewDestination(OutputType::SLHDSA, "second"), "failing " << type);
        GetMockableDatabase(vault).m_fail_write_types.clear();
        const VaultDescriptor after{WITH_LOCK(spk->cs_desc_man, return spk->GetVaultDescriptor())};
        BOOST_CHECK_EQUAL(after.next_index, before.next_index);
        BOOST_CHECK_EQUAL(after.range_end, before.range_end);
        BOOST_CHECK_EQUAL(vault.m_address_book.size(), book_before);
    }

    // The index the failed calls would have used is handed out next, not skipped.
    std::vector<CScript> scripts;
    FlatSigningProvider keys;
    BOOST_REQUIRE(before.descriptor->ExpandFromCache(before.next_index, before.cache, scripts, keys));
    const auto dest{vault.GetNewDestination(OutputType::SLHDSA, "second")};
    BOOST_REQUIRE(dest);
    BOOST_CHECK(GetScriptForDestination(*dest) == scripts.at(0));
    BOOST_CHECK_EQUAL(vault.FindAddressBookEntry(*dest)->GetLabel(), "second");
}

// F-687 c04-17: a backup is stamped with the best block first; a failed stamp fails the backup.
BOOST_AUTO_TEST_CASE(backup_fails_when_best_block_write_fails)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    {
        LOCK(vault.cs_vault);
        const CBlockIndex* tip{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Tip())};
        vault.SetLastBlockProcessed(tip->nHeight, tip->GetBlockHash());
    }
    BOOST_CHECK(vault.BackupVault("stamped-backup.dat"));
    GetMockableDatabase(vault).m_fail_write_types = {DBKeys::BESTBLOCK};
    BOOST_CHECK(!vault.BackupVault("unstamped-backup.dat"));
}

//! The agent's key A: the 32-byte public key inside the public descriptor slh(A).
static std::optional<uint256> DescriptorAgentKey(const std::string& funding_descriptor)
{
    static const std::regex shape{R"(^slh\(([0-9a-f]{64})\)#[0-9a-z]{8}$)"};
    std::smatch match;
    if (!std::regex_match(funding_descriptor, match, shape)) return std::nullopt;
    const std::vector<unsigned char> bytes{ParseHex(match[1].str())};
    return uint256{Span{bytes}};
}

//! The SLH-DSA key whose 48-byte seed is `seed_hex`, as an agent bundle carries it.
static SLHDSAKey AgentKeyFromSeed(const std::string& seed_hex)
{
    BOOST_REQUIRE_EQUAL(seed_hex.size(), 2 * slhdsa::SEED_SIZE);
    BOOST_REQUIRE(IsHex(seed_hex));
    const std::vector<unsigned char> seed{ParseHex(seed_hex)};
    return SLHDSAKey::FromSeed(std::span<const unsigned char, slhdsa::SEED_SIZE>{seed.data(), slhdsa::SEED_SIZE});
}

//! Every single SLH-DSA key seed, slh(<96 hex>), inside a private descriptor.
static std::vector<std::string> SLHSeedsIn(const std::string& text)
{
    static const std::regex seed{R"(slh\(([0-9a-f]{96})\))"};
    std::vector<std::string> found;
    for (auto it{std::sregex_iterator(text.begin(), text.end(), seed)}; it != std::sregex_iterator(); ++it) {
        found.push_back((*it)[1].str());
    }
    return found;
}

// Secret-leak checks (F-668, S0209-A-01). These used to search for "xprv", "tprv",
// "qprv" and "tqrv": upstream and other-chain prefixes, none of which the chain
// under test emits, so they could never fail, and WIF keys were not checked at all.
// They now look for what the vault actually holds and for any extended key the
// active chain can decode, and leak_checks_catch_planted_secrets shows they fire.

//! Every extended key of the active chain inside `text`: private ones when `priv`,
//! public ones otherwise. The length comes from the chain's own encoding.
static std::vector<std::string> ExtendedKeysIn(std::string_view text, bool priv)
{
    CExtKey sample;
    const std::array<std::byte, 32> seed{};
    sample.SetSeed(seed);
    const size_t len{priv ? EncodeExtKey(sample).size() : EncodeExtPubKey(sample.Neuter()).size()};
    std::vector<std::string> found;
    for (size_t i{0}; i + len <= text.size(); ++i) {
        const std::string candidate{text.substr(i, len)};
        if (priv ? DecodeExtKey(candidate).key.IsValid() : DecodeExtPubKey(candidate).pubkey.IsValid()) {
            found.push_back(candidate);
        }
    }
    return found;
}

//! Every WIF private key of the active chain inside `text`.
static std::vector<std::string> SecretKeysIn(std::string_view text)
{
    const size_t len{EncodeSecret(GenerateRandomKey()).size()};
    std::vector<std::string> found;
    for (size_t i{0}; i + len <= text.size(); ++i) {
        const std::string candidate{text.substr(i, len)};
        if (DecodeSecret(candidate).IsValid()) found.push_back(candidate);
    }
    return found;
}

//! The vault's spending secrets as text, read from each descriptor's private form:
//! every extended private key and the WIF of its key, every WIF key, and every
//! single SLH-DSA key's seed (an allotment's key A).
static std::vector<std::string> VaultSecrets(CVault& vault)
{
    std::vector<std::string> secrets;
    LOCK(vault.cs_vault);
    for (ScriptPubKeyMan* spk_man : vault.GetAllScriptPubKeyMans()) {
        auto* desc_spk_man{dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man)};
        BOOST_REQUIRE(desc_spk_man);
        std::string private_descriptor;
        BOOST_REQUIRE(desc_spk_man->GetDescriptorString(private_descriptor, /*priv=*/true));
        for (const std::string& extkey : ExtendedKeysIn(private_descriptor, /*priv=*/true)) {
            secrets.push_back(extkey);
            secrets.push_back(EncodeSecret(DecodeExtKey(extkey).key));
        }
        for (std::string& wif : SecretKeysIn(private_descriptor)) secrets.push_back(std::move(wif));
        for (std::string& seed : SLHSeedsIn(private_descriptor)) secrets.push_back(std::move(seed));
    }
    return secrets;
}

//! The first of `secrets`, or the first extended private key of the active chain,
//! found in `text`.
static std::optional<std::string> FindSecretIn(std::string_view text, const std::vector<std::string>& secrets)
{
    for (const std::string& secret : secrets) {
        if (text.find(secret) != std::string_view::npos) return secret;
    }
    auto extkeys{ExtendedKeysIn(text, /*priv=*/true)};
    if (!extkeys.empty()) return extkeys.front();
    return std::nullopt;
}

BOOST_AUTO_TEST_CASE(leak_checks_catch_planted_secrets)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    EnableDescriptorVault(vault);

    const std::vector<std::string> secrets{VaultSecrets(vault)};
    size_t extkeys{0};
    size_t wifs{0};
    for (const std::string& secret : secrets) {
        if (DecodeExtKey(secret).key.IsValid()) ++extkeys;
        if (DecodeSecret(secret).IsValid()) ++wifs;
    }
    BOOST_CHECK_GT(extkeys, 0U);
    BOOST_CHECK_GT(wifs, 0U);
    BOOST_CHECK_EQUAL(extkeys + wifs, secrets.size());

    BOOST_CHECK(!FindSecretIn("{\"descriptor\":\"tr(00)\"}", secrets));
    for (const std::string& secret : secrets) {
        const std::string leaking{"{\"descriptor\":\"tr(" + secret + "/0/*)\"}"};
        BOOST_CHECK_EQUAL(FindSecretIn(leaking, secrets).value_or(""), secret);
    }
    // An extended private key of this chain is caught even when it is not one of the
    // vault's own, and an extended public key is seen by the public scan only.
    CExtKey other;
    const std::array<std::byte, 32> other_seed{std::byte{1}};
    other.SetSeed(other_seed);
    const std::string other_priv{EncodeExtKey(other)};
    const std::string other_pub{EncodeExtPubKey(other.Neuter())};
    BOOST_CHECK_EQUAL(FindSecretIn("pk(" + other_priv + ")", secrets).value_or(""), other_priv);
    BOOST_CHECK(!FindSecretIn("pk(" + other_pub + ")", secrets));
    BOOST_CHECK_EQUAL(ExtendedKeysIn("pk(" + other_pub + ")", /*priv=*/false).size(), 1U);
    BOOST_CHECK(ExtendedKeysIn("pk(" + other_priv + ")", /*priv=*/false).empty());
}

BOOST_FIXTURE_TEST_CASE(agent_allotment_setup_records_vault_metadata, AllotmentVaultSetup)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    BOOST_CHECK(vault.ListAgentAllotmentRecords().empty());

    BOOST_CHECK(!vault.RecordAgentAllotmentSetup("", COIN, 0));
    BOOST_CHECK(!vault.RecordAgentAllotmentSetup("test-agent", 0, 0));
    BOOST_CHECK(!vault.RecordAgentAllotmentSetup("test-agent", COIN, -1));
    BOOST_CHECK(vault.ListAgentAllotmentRecords().empty());

    EnableDescriptorVault(vault);

    auto first = vault.RecordAgentAllotmentSetup(" test-agent ", COIN, COIN / 2);
    BOOST_REQUIRE(first);
    BOOST_CHECK_EQUAL(first->version, AgentAllotmentRecord::CURRENT_VERSION);
    BOOST_CHECK_EQUAL(AgentAllotmentRecord::CURRENT_VERSION, 2);
    BOOST_CHECK_EQUAL(first->id, "agent-1");
    BOOST_CHECK_EQUAL(first->label, "test-agent");
    BOOST_CHECK_EQUAL(first->funding_limit, COIN);
    BOOST_CHECK_EQUAL(first->daily_limit, COIN / 2);
    BOOST_CHECK_GT(first->risk_accepted_time, 0);
    BOOST_CHECK_EQUAL(first->stopped_time, 0);
    BOOST_CHECK(!first->funding_descriptor.empty());
    BOOST_CHECK(IsValidDestinationString(first->funding_address));
    const std::string policy_request{vault.AgentAllotmentPolicyRequest(*first, COIN)};
    BOOST_CHECK_NE(policy_request.find(R"("type":"quicksilver.agent_allotment_policy_request")"), std::string::npos);
    BOOST_CHECK_NE(policy_request.find(R"("version":2)"), std::string::npos);
    BOOST_CHECK_NE(policy_request.find(strprintf(R"("chain":"%s")", Params().GetChainTypeString())), std::string::npos);
    BOOST_CHECK_NE(policy_request.find(strprintf(R"("genesis_hash":"%s")", Params().GenesisBlock().GetHash().ToString())), std::string::npos);
    BOOST_CHECK_NE(policy_request.find(R"("id":"agent-1")"), std::string::npos);
    BOOST_CHECK_NE(policy_request.find(R"("label":"test-agent")"), std::string::npos);
    BOOST_CHECK_NE(policy_request.find(strprintf(R"("funding_address":"%s")", first->funding_address)), std::string::npos);
    BOOST_CHECK_NE(policy_request.find(strprintf(R"("funding_descriptor":"%s")", first->funding_descriptor)), std::string::npos);
    BOOST_CHECK_NE(policy_request.find(R"("funding_limit_cinnabar":"100000000")"), std::string::npos);
    BOOST_CHECK_NE(policy_request.find(R"("funding_available_cinnabar":"100000000")"), std::string::npos);
    BOOST_CHECK_NE(policy_request.find(R"("daily_limit_cinnabar":"50000000")"), std::string::npos);
    BOOST_CHECK_NE(policy_request.find(R"("request_created_time":")"), std::string::npos);
    BOOST_CHECK_EQUAL(policy_request.find("policy_status"), std::string::npos);
    BOOST_CHECK_EQUAL(policy_request.find("backend_created"), std::string::npos);
    auto validated_policy_request = vault.ValidateAgentAllotmentPolicyRequest(policy_request);
    BOOST_REQUIRE(validated_policy_request);
    BOOST_CHECK_EQUAL(validated_policy_request->id, first->id);
    BOOST_CHECK_EQUAL(validated_policy_request->label, first->label);
    BOOST_CHECK_EQUAL(validated_policy_request->funding_address, first->funding_address);
    BOOST_CHECK_EQUAL(validated_policy_request->funding_descriptor, first->funding_descriptor);
    BOOST_CHECK_EQUAL(validated_policy_request->funding_limit, first->funding_limit);
    BOOST_CHECK_EQUAL(validated_policy_request->funding_available, COIN);
    BOOST_CHECK_EQUAL(validated_policy_request->daily_limit, first->daily_limit);
    BOOST_CHECK_EQUAL(validated_policy_request->risk_accepted_time, first->risk_accepted_time);
    BOOST_CHECK_GT(validated_policy_request->request_created_time, 0);

    auto replace_first = [](std::string value, const std::string& from, const std::string& to) {
        const size_t pos{value.find(from)};
        BOOST_REQUIRE_NE(pos, std::string::npos);
        value.replace(pos, from.size(), to);
        return value;
    };
    BOOST_CHECK(!vault.ValidateAgentAllotmentPolicyRequest("[]"));
    BOOST_CHECK(!vault.ValidateAgentAllotmentPolicyRequest(replace_first(policy_request, R"("version":2)", R"("version":1)")));
    BOOST_CHECK(!vault.ValidateAgentAllotmentPolicyRequest(replace_first(
        policy_request,
        strprintf(R"("chain":"%s")", Params().GetChainTypeString()),
        R"("chain":"wrong-chain")")));
    BOOST_CHECK(!vault.ValidateAgentAllotmentPolicyRequest(replace_first(
        policy_request,
        strprintf(R"("genesis_hash":"%s")", Params().GenesisBlock().GetHash().ToString()),
        R"("genesis_hash":"00")")));
    BOOST_CHECK(!vault.ValidateAgentAllotmentPolicyRequest(replace_first(
        policy_request,
        strprintf(R"("funding_address":"%s")", first->funding_address),
        R"("funding_address":"not-a-quicksilver-address")")));
    BOOST_CHECK(!vault.ValidateAgentAllotmentPolicyRequest(replace_first(
        policy_request,
        R"("funding_descriptor":")",
        R"("funding_descriptor":"not-the-recorded-descriptor)")));
    BOOST_CHECK(!vault.ValidateAgentAllotmentPolicyRequest(replace_first(
        policy_request,
        R"("funding_limit_cinnabar":"100000000")",
        R"("funding_limit_cinnabar":"-1")")));
    BOOST_CHECK(!vault.ValidateAgentAllotmentPolicyRequest(replace_first(
        policy_request,
        R"("id":"agent-1")",
        R"("id":"agent-unknown")")));
    BOOST_CHECK(!vault.ExportAgentAllotmentPolicyBundle(replace_first(
        policy_request,
        R"("id":"agent-1")",
        R"("id":"agent-unknown")")));
    BOOST_CHECK(!vault.ValidateAgentAllotmentPolicyRequest(replace_first(
        policy_request,
        R"("daily_limit_cinnabar":"50000000")",
        R"("daily_limit_cinnabar":"25000000")")));
    {
        LOCK(vault.cs_vault);
        const CTxDestination dest{DecodeDestination(first->funding_address)};
        const CAddressBookData* entry{vault.FindAddressBookEntry(dest)};
        BOOST_REQUIRE(entry);
        BOOST_CHECK_EQUAL(entry->GetLabel(), "agent:test-agent");
        BOOST_REQUIRE(entry->purpose);
        BOOST_CHECK(*entry->purpose == vault::AddressPurpose::RECEIVE);
        BOOST_CHECK(vault.IsMine(dest) & vault::ISMINE_SPENDABLE);
    }

    auto second = vault.RecordAgentAllotmentSetup("second-agent", 2 * COIN, 0);
    BOOST_REQUIRE(second);
    BOOST_CHECK_EQUAL(second->id, "agent-2");
    BOOST_CHECK(IsValidDestinationString(second->funding_address));
    BOOST_CHECK_NE(second->funding_address, first->funding_address);
    BOOST_CHECK_NE(second->funding_descriptor, first->funding_descriptor);
    BOOST_CHECK_EQUAL(second->stopped_time, 0);

    const auto records = vault.ListAgentAllotmentRecords();
    BOOST_REQUIRE_EQUAL(records.size(), 2U);
    BOOST_CHECK_EQUAL(records[0].label, "test-agent");
    BOOST_CHECK_EQUAL(records[0].funding_address, first->funding_address);
    BOOST_CHECK_EQUAL(records[0].funding_descriptor, first->funding_descriptor);
    BOOST_CHECK_EQUAL(records[0].stopped_time, 0);
    BOOST_CHECK_EQUAL(records[1].label, "second-agent");
    BOOST_CHECK_EQUAL(records[1].funding_address, second->funding_address);
    BOOST_CHECK_EQUAL(records[1].funding_descriptor, second->funding_descriptor);
    BOOST_CHECK_EQUAL(records[1].stopped_time, 0);
}

//! The agent allotment record layout before 0.1.2, kept only so a test can write one.
struct AgentAllotmentRecordV1 {
    int version{1};
    std::string id;
    std::string label;
    CAmount funding_limit{0};
    CAmount daily_limit{0};
    int64_t risk_accepted_time{0};
    bool backend_created{false};
    std::string funding_address;
    uint8_t policy_status{0};

    SERIALIZE_METHODS(AgentAllotmentRecordV1, obj)
    {
        READWRITE(obj.version, obj.id, obj.label, obj.funding_limit, obj.daily_limit, obj.risk_accepted_time, obj.backend_created, obj.funding_address, obj.policy_status);
    }
};

static void CheckAllotmentSetupRefusesUnreadableRecord(interfaces::Chain& chain, bool newer, bool read_error)
{
    CVault vault(&chain, "", CreateMockableVaultDatabase());
    EnableDescriptorVault(vault);
    const auto records_key{std::make_pair(DBKeys::SETTINGS, std::string{"agent_allotment_records"})};
    AgentAllotmentRecord existing;
    existing.id = "agent-1";
    BOOST_REQUIRE(vault.GetDatabase().MakeBatch()->Write(records_key, std::vector<AgentAllotmentRecord>{existing}));
    auto& db{GetMockableDatabase(vault)};
    DataStream key_stream{};
    key_stream << records_key;
    const SerializeData key{key_stream.begin(), key_stream.end()};
    auto& stored{db.m_records.at(key)};
    if (newer) {
        // CompactSize list length (01), then little-endian int32 record version (03 00 00 00).
        stored[1] = std::byte{3};
    } else if (!read_error) {
        stored = {std::byte{0xff}};
    }
    const SerializeData original{stored};
    const auto managers_before{WITH_LOCK(vault.cs_vault, return vault.GetAllScriptPubKeyMans().size())};
    db.m_allotment_read_error = read_error;
    BOOST_CHECK(!vault.RecordAgentAllotmentSetup("new-agent", COIN, 0));
    BOOST_CHECK(db.m_records.at(key) == original);
    BOOST_CHECK_EQUAL(WITH_LOCK(vault.cs_vault, return vault.GetAllScriptPubKeyMans().size()), managers_before);
}

BOOST_FIXTURE_TEST_CASE(allotment_setup_refuses_newer_record, AllotmentVaultSetup)
{
    CheckAllotmentSetupRefusesUnreadableRecord(*m_node.chain, /*newer=*/true, /*read_error=*/false);
}

BOOST_FIXTURE_TEST_CASE(allotment_setup_refuses_corrupt_record, AllotmentVaultSetup)
{
    CheckAllotmentSetupRefusesUnreadableRecord(*m_node.chain, /*newer=*/false, /*read_error=*/false);
}

BOOST_FIXTURE_TEST_CASE(allotment_setup_refuses_on_read_error, AllotmentVaultSetup)
{
    CheckAllotmentSetupRefusesUnreadableRecord(*m_node.chain, /*newer=*/false, /*read_error=*/true);
}

BOOST_FIXTURE_TEST_CASE(agent_allotment_setup_replaces_pre_012_records, AllotmentVaultSetup)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    EnableDescriptorVault(vault);

    const auto records_key{std::make_pair(DBKeys::SETTINGS, std::string{"agent_allotment_records"})};
    const std::vector<AgentAllotmentRecordV1> old_records{{.id = "agent-1", .label = "old-agent", .funding_limit = COIN, .funding_address = "old-funding-address"}};
    BOOST_REQUIRE(vault.GetDatabase().MakeBatch()->Write(records_key, old_records));
    const COutPoint old_funding{Txid::FromUint256(uint256::ONE), 0};
    {
        LOCK(vault.cs_vault);
        VaultBatch batch{vault.GetDatabase()};
        BOOST_REQUIRE(vault.LockCoin(old_funding, &batch));
    }
    BOOST_CHECK(vault.ListAgentAllotmentRecords().empty());

    {
        ASSERT_DEBUG_LOG("Agent allotment records from before 0.1.2 were not loaded");
        auto record{vault.RecordAgentAllotmentSetup("new-agent", COIN, 0)};
        BOOST_REQUIRE(record);
        BOOST_CHECK_EQUAL(record->id, "agent-1");
    }

    auto records{vault.ListAgentAllotmentRecords()};
    BOOST_REQUIRE_EQUAL(records.size(), 1U);
    BOOST_CHECK_EQUAL(records[0].label, "new-agent");
    BOOST_CHECK_EQUAL(records[0].version, AgentAllotmentRecord::CURRENT_VERSION);
    {
        LOCK(vault.cs_vault);
        BOOST_CHECK(vault.IsLockedCoin(old_funding));
    }
    BOOST_CHECK(vault.GetDatabase().MakeBatch()->Exists(std::make_pair(DBKeys::LOCKED_UTXO, std::make_pair(old_funding.hash, old_funding.n))));

    // The key now holds a current record, so a second setup reads it and appends.
    auto second{vault.RecordAgentAllotmentSetup("second-agent", COIN, 0)};
    BOOST_REQUIRE(second);
    BOOST_CHECK_EQUAL(second->id, "agent-2");
    records = vault.ListAgentAllotmentRecords();
    BOOST_REQUIRE_EQUAL(records.size(), 2U);
    BOOST_CHECK_EQUAL(records[0].label, "new-agent");
}

BOOST_FIXTURE_TEST_CASE(agent_allotment_setup_imports_slh_descriptor, AllotmentVaultSetup)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    EnableDescriptorVault(vault);

    auto record{vault.RecordAgentAllotmentSetup("slh-agent", COIN, 0)};
    BOOST_REQUIRE(record);
    const CTxDestination dest{DecodeDestination(record->funding_address)};
    BOOST_REQUIRE(std::holds_alternative<WitnessV2SLHDSA>(dest));

    // The recorded descriptor is the public form slh(A): no private key of either kind parses out of it.
    FlatSigningProvider parsed;
    std::string error;
    const auto descs{Parse(record->funding_descriptor, parsed, error, /*require_checksum=*/true)};
    BOOST_REQUIRE_MESSAGE(descs.size() == 1, error);
    BOOST_CHECK(parsed.keys.empty());
    BOOST_CHECK(parsed.slh_keys.empty());
    std::string private_descriptor;
    BOOST_CHECK(!descs[0]->ToPrivateString(parsed, private_descriptor));
    const auto agent_pubkey{DescriptorAgentKey(record->funding_descriptor)};
    BOOST_REQUIRE(agent_pubkey);
    BOOST_CHECK(std::get<WitnessV2SLHDSA>(dest).GetPubKey() == *agent_pubkey);
    const auto leak{FindSecretIn(record->funding_descriptor, VaultSecrets(vault))};
    BOOST_CHECK_MESSAGE(!leak, "funding descriptor carries a vault secret: " << leak.value_or(""));

    LOCK(vault.cs_vault);
    BOOST_CHECK(vault.IsMine(dest) & ISMINE_SPENDABLE);
}

BOOST_FIXTURE_TEST_CASE(agent_allotment_agent_key_is_not_a_vault_child, AllotmentVaultSetup)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    EnableDescriptorVault(vault);

    auto record{vault.RecordAgentAllotmentSetup("fresh-agent", COIN, 0)};
    BOOST_REQUIRE(record);
    const std::string policy_request{vault.AgentAllotmentPolicyRequest(*record, 0)};
    auto bundle{vault.ExportAgentAllotmentPolicyBundle(policy_request)};
    BOOST_REQUIRE_MESSAGE(bundle, util::ErrorString(bundle).original);
    const SLHDSAKey agent_key{AgentKeyFromSeed(bundle->agent_secret)};
    const CScript allotment_script{GetScriptForDestination(WitnessV2SLHDSA{agent_key.GetPubKey()})};
    BOOST_REQUIRE(allotment_script == GetScriptForDestination(DecodeDestination(record->funding_address)));

    // A's script belongs to the allotment's own descriptor only: no other descriptor of the
    // vault, its own slh() pair included, derives it.
    int seen_in_allotment{0};
    int seen_elsewhere{0};
    {
        LOCK(vault.cs_vault);
        for (ScriptPubKeyMan* spk_man : vault.GetAllScriptPubKeyMans()) {
            auto* desc_spk_man{dynamic_cast<DescriptorScriptPubKeyMan*>(spk_man)};
            BOOST_REQUIRE(desc_spk_man);
            const bool allotment{WITH_LOCK(desc_spk_man->cs_desc_man, return desc_spk_man->GetVaultDescriptor().descriptor->ToString()) == record->funding_descriptor};
            if (!desc_spk_man->GetScriptPubKeys().contains(allotment_script)) continue;
            if (allotment) {
                ++seen_in_allotment;
            } else {
                ++seen_elsewhere;
            }
        }
    }
    BOOST_CHECK_EQUAL(seen_in_allotment, 1);
    BOOST_CHECK_EQUAL(seen_elsewhere, 0);
    // The bundle exists to hand over the agent's key, so A's seed is expected in it.
    // No other vault secret is, and no extended key of either kind.
    BOOST_CHECK_NE(bundle->bundle_json.find(bundle->agent_secret), std::string::npos);
    std::vector<std::string> secrets{VaultSecrets(vault)};
    const size_t before{secrets.size()};
    std::erase(secrets, bundle->agent_secret);
    BOOST_CHECK_EQUAL(secrets.size(), before - 1);
    BOOST_CHECK_GT(secrets.size(), 0U);
    const auto leak{FindSecretIn(bundle->bundle_json, secrets)};
    BOOST_CHECK_MESSAGE(!leak, "agent bundle carries a vault secret: " << leak.value_or(""));
    BOOST_CHECK(ExtendedKeysIn(bundle->bundle_json, /*priv=*/false).empty());
}

BOOST_FIXTURE_TEST_CASE(agent_allotment_setup_requires_unlocked_vault, AllotmentVaultSetup)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    EnableDescriptorVault(vault);
    const SecureString passphrase{"test"};
    BOOST_REQUIRE(vault.EncryptVault(passphrase));
    BOOST_CHECK(vault.IsCrypted());
    BOOST_CHECK(vault.IsLocked());

    auto refused{vault.RecordAgentAllotmentSetup("locked-agent", COIN, 0)};
    BOOST_CHECK(!refused);
    BOOST_CHECK_EQUAL(util::ErrorString(refused).original, "Unlock this vault to create an agent allotment.");
    BOOST_CHECK(vault.ListAgentAllotmentRecords().empty());
}

BOOST_FIXTURE_TEST_CASE(agent_allotment_setup_refuses_private_keys_disabled, AllotmentVaultSetup)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    EnableDescriptorVault(vault);
    {
        LOCK(vault.cs_vault);
        vault.SetVaultFlag(VAULT_FLAG_DISABLE_PRIVATE_KEYS);
    }
    const auto managers_before{WITH_LOCK(vault.cs_vault, return vault.GetAllScriptPubKeyMans().size())};
    auto result{vault.RecordAgentAllotmentSetup("watch-only-agent", COIN, 0)};
    BOOST_REQUIRE(!result);
    BOOST_CHECK_EQUAL(util::ErrorString(result).original, "Agent allotment setup requires a vault with private keys.");
    BOOST_CHECK(vault.ListAgentAllotmentRecords().empty());
    BOOST_CHECK_EQUAL(WITH_LOCK(vault.cs_vault, return vault.GetAllScriptPubKeyMans().size()), managers_before);
}

// F-567: a vault backed by a real SQLite file, so its backups are real files the check can reopen.
static std::unique_ptr<CVault> MakeFileVault(interfaces::Chain* chain, const fs::path& dir)
{
    DatabaseOptions options;
    options.require_create = true;
    options.require_format = DatabaseFormat::SQLITE;
    DatabaseStatus status;
    bilingual_str error;
    auto database{MakeDatabase(dir, options, status, error)};
    BOOST_REQUIRE_MESSAGE(database, error.original);
    auto vault{std::make_unique<CVault>(chain, "", std::move(database))};
    BOOST_REQUIRE(vault->LoadVault() == DBErrors::LOAD_OK);
    EnableDescriptorVault(*vault);
    return vault;
}

static BackupCheck BackUpAndCheck(CVault& vault, const fs::path& file, const SecureString* passphrase = nullptr)
{
    BOOST_REQUIRE(vault.BackupVault(fs::PathToString(file)));
    const BackupCheck check{vault.VerifyBackup(file, passphrase)};
    BOOST_REQUIRE(vault.RecordBackupCheck(check));
    return check;
}

BOOST_AUTO_TEST_CASE(backup_check_good_backup_is_done)
{
    auto vault{MakeFileVault(m_node.chain.get(), m_path_root / "good")};
    BOOST_CHECK(vault->GetBackupState() == BackupState::NEEDED);
    const BackupCheck check{BackUpAndCheck(*vault, m_path_root / "good.bak")};
    BOOST_CHECK(check.result == BackupCheckResult::OK);
    BOOST_CHECK(!check.encrypted);
    BOOST_CHECK(!check.passphrase_tested);
    BOOST_CHECK(check.fingerprint == vault->GetBackupFingerprint());
    BOOST_CHECK(vault->GetBackupState() == BackupState::DONE);
}

BOOST_AUTO_TEST_CASE(backup_check_unreadable_files)
{
    auto vault{MakeFileVault(m_node.chain.get(), m_path_root / "unreadable")};
    const fs::path good{m_path_root / "unreadable.bak"};
    BOOST_REQUIRE(vault->BackupVault(fs::PathToString(good)));

    BOOST_CHECK(vault->VerifyBackup(m_path_root / "missing.bak", nullptr).result == BackupCheckResult::UNREADABLE);

    const fs::path garbage{m_path_root / "garbage.bak"};
    {
        std::ofstream out{garbage, std::ios::binary};
        out << std::string(8192, 'x');
    }
    BOOST_CHECK(vault->VerifyBackup(garbage, nullptr).result == BackupCheckResult::UNREADABLE);

    const fs::path truncated{m_path_root / "truncated.bak"};
    fs::copy_file(good, truncated, fs::copy_options::none);
    fs::resize_file(truncated, fs::file_size(good) / 2);
    BOOST_CHECK(vault->VerifyBackup(truncated, nullptr).result == BackupCheckResult::UNREADABLE);

    // A failed check is recorded, and it leaves the backup Needed.
    BOOST_REQUIRE(vault->RecordBackupCheck(vault->VerifyBackup(garbage, nullptr)));
    BOOST_CHECK(vault->GetBackupState() == BackupState::NEEDED);
}

BOOST_AUTO_TEST_CASE(backup_check_other_vault_is_different_vault)
{
    auto vault{MakeFileVault(m_node.chain.get(), m_path_root / "mine")};
    auto other{MakeFileVault(m_node.chain.get(), m_path_root / "other")};
    const fs::path other_backup{m_path_root / "other.bak"};
    BOOST_REQUIRE(other->BackupVault(fs::PathToString(other_backup)));
    BOOST_CHECK(vault->VerifyBackup(other_backup, nullptr).result == BackupCheckResult::DIFFERENT_VAULT);
}

BOOST_FIXTURE_TEST_CASE(backup_check_after_agent_allotment_is_older_copy, AllotmentVaultSetup)
{
    auto vault{MakeFileVault(m_node.chain.get(), m_path_root / "allot")};
    const fs::path file{m_path_root / "allot.bak"};
    BOOST_CHECK(BackUpAndCheck(*vault, file).result == BackupCheckResult::OK);
    BOOST_CHECK(vault->GetBackupState() == BackupState::DONE);

    BOOST_REQUIRE(vault->RecordAgentAllotmentSetup("backup-agent", COIN, 0));
    BOOST_CHECK(vault->GetBackupState() == BackupState::NEEDED);
    BOOST_CHECK(vault->VerifyBackup(file, nullptr).result == BackupCheckResult::OLDER_COPY);
}

// F-567: encrypting makes a new seed and new descriptors, so a backup made before it lacks every key used afterwards.
BOOST_AUTO_TEST_CASE(encrypt_after_backup_needs_new_backup)
{
    auto vault{MakeFileVault(m_node.chain.get(), m_path_root / "encrypt")};
    const fs::path file{m_path_root / "before-encrypt.bak"};
    BOOST_CHECK(BackUpAndCheck(*vault, file).result == BackupCheckResult::OK);
    BOOST_CHECK(vault->GetBackupState() == BackupState::DONE);

    BOOST_REQUIRE(vault->EncryptVault(SecureString{"test"}));
    BOOST_CHECK(vault->GetBackupState() == BackupState::NEEDED);
    BOOST_CHECK(vault->VerifyBackup(file, nullptr).result == BackupCheckResult::OLDER_COPY);
}

BOOST_AUTO_TEST_CASE(passphrase_change_after_backup_is_protection_differs)
{
    auto vault{MakeFileVault(m_node.chain.get(), m_path_root / "rekey")};
    BOOST_REQUIRE(vault->EncryptVault(SecureString{"old"}));
    const fs::path file{m_path_root / "rekey.bak"};
    BOOST_CHECK(BackUpAndCheck(*vault, file).result == BackupCheckResult::OK);
    BOOST_CHECK(vault->GetBackupState() == BackupState::DONE);

    BOOST_REQUIRE(vault->ChangeVaultPassphrase(SecureString{"old"}, SecureString{"new"}));
    BOOST_CHECK(vault->GetBackupState() == BackupState::NEEDED);
    BOOST_CHECK(vault->VerifyBackup(file, nullptr).result == BackupCheckResult::PROTECTION_DIFFERS);
}

BOOST_AUTO_TEST_CASE(encrypt_failed_txn_begin_leaves_vault_unencrypted)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    EnableDescriptorVault(vault);
    GetMockableDatabase(vault).m_fail_txn_begin = true;
    BOOST_CHECK(!vault.EncryptVault(SecureString{"test"}));
    BOOST_CHECK(!vault.IsCrypted());
}

BOOST_AUTO_TEST_CASE(passphrase_change_failed_write_keeps_old_passphrase)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    EnableDescriptorVault(vault);
    BOOST_REQUIRE(vault.EncryptVault(SecureString{"old"}));
    GetMockableDatabase(vault).m_fail_master_key_write = true;
    BOOST_CHECK(!vault.ChangeVaultPassphrase(SecureString{"old"}, SecureString{"new"}));
    BOOST_CHECK(vault.Unlock(SecureString{"old"}));
    vault.Lock();
    BOOST_CHECK(!vault.Unlock(SecureString{"new"}));
}

// F-680: the stronger derivation needs no format change. A master-key record made at
// the old strength (25,000 rounds, the old floor) still opens with its passphrase,
// unlocking leaves its count alone, and the next passphrase change gives it the
// current strength.
BOOST_AUTO_TEST_CASE(old_strength_master_key_opens_and_upgrades_on_change)
{
    const fs::path dir{m_path_root / "old-strength"};
    const SecureString passphrase{"old strength"};
    const SecureString changed{"new strength"};
    constexpr unsigned int old_rounds{25'000};
    const auto reopen = [&] {
        DatabaseOptions options;
        options.require_existing = true;
        options.require_format = DatabaseFormat::SQLITE;
        DatabaseStatus status;
        bilingual_str error;
        auto database{MakeDatabase(dir, options, status, error)};
        BOOST_REQUIRE_MESSAGE(database, error.original);
        auto vault{std::make_unique<CVault>(m_node.chain.get(), "", std::move(database))};
        BOOST_REQUIRE(vault->LoadVault() == DBErrors::LOAD_OK);
        return vault;
    };
    const auto only_rounds = [](const CVault& vault) {
        BOOST_REQUIRE_EQUAL(vault.mapMasterKeys.size(), 1U);
        return vault.mapMasterKeys.begin()->second.nDeriveIterations;
    };

    {
        auto vault{MakeFileVault(m_node.chain.get(), dir)};
        BOOST_REQUIRE(vault->EncryptVault(passphrase));
        BOOST_CHECK_GE(only_rounds(*vault), VAULT_KDF_MIN_ROUNDS);
        // Re-wrap the same master key at the old count, as a vault encrypted before F-680 holds it.
        LOCK(vault->cs_vault);
        auto& [id, master] = *vault->mapMasterKeys.begin();
        CCrypter crypter;
        CKeyingMaterial master_secret;
        BOOST_REQUIRE(crypter.SetKeyFromPassphrase(passphrase, master.vchSalt, master.nDeriveIterations));
        BOOST_REQUIRE(crypter.Decrypt(master.vchCryptedKey, master_secret));
        BOOST_REQUIRE(crypter.SetKeyFromPassphrase(passphrase, master.vchSalt, old_rounds));
        BOOST_REQUIRE(crypter.Encrypt(master_secret, master.vchCryptedKey));
        master.nDeriveIterations = old_rounds;
        BOOST_REQUIRE(VaultBatch{vault->GetDatabase()}.WriteMasterKey(id, master));
    }
    {
        auto vault{reopen()};
        BOOST_CHECK_EQUAL(only_rounds(*vault), old_rounds);
        BOOST_CHECK(!vault->Unlock(changed));
        BOOST_CHECK(vault->Unlock(passphrase));
        vault->Lock();
        BOOST_CHECK_EQUAL(only_rounds(*vault), old_rounds);
        BOOST_REQUIRE(vault->ChangeVaultPassphrase(passphrase, changed));
        BOOST_CHECK_GE(only_rounds(*vault), VAULT_KDF_MIN_ROUNDS);
    }
    {
        auto vault{reopen()};
        BOOST_CHECK_GE(only_rounds(*vault), VAULT_KDF_MIN_ROUNDS);
        BOOST_CHECK(!vault->Unlock(passphrase));
        BOOST_CHECK(vault->Unlock(changed));
    }
}

BOOST_AUTO_TEST_CASE(crypted_descriptor_key_write_checks_plaintext_erase)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    const CPubKey pubkey{GenerateRandomKey().GetPubKey()};
    GetMockableDatabase(vault).m_fail_descriptor_key_erase = true;
    VaultBatch batch{vault.GetDatabase()};
    BOOST_CHECK(!batch.WriteCryptedDescriptorKey(uint256::ONE, pubkey, std::vector<unsigned char>{1, 2, 3}));
}

BOOST_AUTO_TEST_CASE(backup_check_passphrase)
{
    auto vault{MakeFileVault(m_node.chain.get(), m_path_root / "phrase")};
    const SecureString right{"right"};
    const SecureString wrong{"wrong"};
    BOOST_REQUIRE(vault->EncryptVault(right));
    BOOST_REQUIRE(vault->IsLocked());
    const fs::path file{m_path_root / "phrase.bak"};
    BOOST_REQUIRE(vault->BackupVault(fs::PathToString(file)));

    // Steps 1-3 only.
    const BackupCheck skipped{vault->VerifyBackup(file, nullptr)};
    BOOST_CHECK(skipped.result == BackupCheckResult::OK);
    BOOST_CHECK(skipped.encrypted);
    BOOST_CHECK(!skipped.passphrase_tested);

    // A wrong passphrase is its own result, not a damaged file, and it leaves the vault locked.
    const BackupCheck bad{vault->VerifyBackup(file, &wrong)};
    BOOST_CHECK(bad.result == BackupCheckResult::WRONG_PASSPHRASE);
    BOOST_CHECK(bad.StepsPassed());
    BOOST_CHECK(vault->IsLocked());

    const BackupCheck good{vault->VerifyBackup(file, &right)};
    BOOST_CHECK(good.result == BackupCheckResult::OK);
    BOOST_CHECK(good.passphrase_tested);
    BOOST_CHECK(vault->IsLocked());

    // The check reads the backup's master key: an unlocked vault stays unlocked, and the live key is not used.
    BOOST_REQUIRE(vault->Unlock(right));
    BOOST_CHECK(vault->VerifyBackup(file, &wrong).result == BackupCheckResult::WRONG_PASSPHRASE);
    BOOST_CHECK(!vault->IsLocked());

    // Skip records Done; a passed passphrase test records Done (passphrase checked).
    BOOST_REQUIRE(vault->RecordBackupCheck(bad));
    BOOST_CHECK(vault->GetBackupState() == BackupState::DONE);
    BOOST_REQUIRE(vault->RecordBackupCheck(skipped));
    BOOST_CHECK(vault->GetBackupState() == BackupState::DONE);
    BOOST_REQUIRE(vault->RecordBackupCheck(good));
    BOOST_CHECK(vault->GetBackupState() == BackupState::DONE_PASSPHRASE);
}

BOOST_AUTO_TEST_CASE(legacy_backup_flag_is_not_checked)
{
    auto vault{MakeFileVault(m_node.chain.get(), m_path_root / "legacy")};
    BOOST_REQUIRE(vault->SetBackupRecorded(true));
    BOOST_CHECK(vault->GetBackupState() == BackupState::NOT_CHECKED);

    // A recorded check replaces the legacy flag.
    BackUpAndCheck(*vault, m_path_root / "legacy.bak");
    BOOST_CHECK(vault->GetBackupState() == BackupState::DONE);
}

// F-567: a legacy flag says a backup was made but not when, so the node's load ties it to the vault as it is then.
// Encrypting afterwards makes new keys that backup lacks, so the row must drop to Needed, not stay at Saved, not checked.
BOOST_AUTO_TEST_CASE(legacy_backup_flag_then_encrypt_needs_new_backup)
{
    const fs::path dir{m_path_root / "legacy-encrypt"};
    {
        auto vault{MakeFileVault(m_node.chain.get(), dir)};
        BOOST_REQUIRE(vault->SetBackupRecorded(true));
    }
    DatabaseOptions options;
    options.require_existing = true;
    DatabaseStatus status;
    bilingual_str error;
    auto database{MakeDatabase(dir, options, status, error)};
    BOOST_REQUIRE_MESSAGE(database, error.original);
    VaultContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    auto vault{TestLoadVault(std::move(database), context, VAULT_FLAG_DESCRIPTORS)};
    BOOST_REQUIRE(vault);
    BOOST_CHECK(vault->GetBackupState() == BackupState::NOT_CHECKED);

    BOOST_REQUIRE(vault->EncryptVault(SecureString{"test"}));
    BOOST_CHECK(vault->GetBackupState() == BackupState::NEEDED);
    TestUnloadVault(std::move(vault));
}

BOOST_AUTO_TEST_CASE(restored_backup_starts_needed)
{
    auto vault{MakeFileVault(m_node.chain.get(), m_path_root / "source")};
    BackUpAndCheck(*vault, m_path_root / "source.bak");
    BOOST_CHECK(vault->GetBackupState() == BackupState::DONE);

    const fs::path restored_dir{m_path_root / "restored"};
    fs::create_directories(restored_dir);
    fs::copy_file(m_path_root / "source.bak", restored_dir / "vault.dat", fs::copy_options::none);
    DatabaseOptions options;
    options.require_existing = true;
    DatabaseStatus status;
    bilingual_str error;
    auto database{MakeDatabase(restored_dir, options, status, error)};
    BOOST_REQUIRE_MESSAGE(database, error.original);
    CVault restored(m_node.chain.get(), "", std::move(database));
    BOOST_REQUIRE(restored.LoadVault() == DBErrors::LOAD_OK);
    BOOST_CHECK(!restored.IsBackupRecorded());
    BOOST_CHECK(restored.GetBackupState() == BackupState::NEEDED);
}

// F-567 Q4 through the real restore: a copy carries whatever backup state the live vault held when it was made (the record
// of the check before it, or a pre-F-567 flag), and the restored vault must still start at Needed.
BOOST_AUTO_TEST_CASE(restore_starts_needed_whatever_the_copy_carries)
{
    const fs::path carries_record{m_path_root / "carries-record.bak"};
    {
        auto vault{MakeFileVault(m_node.chain.get(), m_path_root / "record-source")};
        BackUpAndCheck(*vault, m_path_root / "first.bak");
        BackUpAndCheck(*vault, carries_record);
        BOOST_REQUIRE(vault->GetBackupState() == BackupState::DONE);
    }
    const fs::path carries_flag{m_path_root / "carries-flag.bak"};
    {
        auto vault{MakeFileVault(m_node.chain.get(), m_path_root / "flag-source")};
        BOOST_REQUIRE(vault->SetBackupRecorded(true));
        BOOST_REQUIRE(vault->BackupVault(fs::PathToString(carries_flag)));
    }

    VaultContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    for (const auto& [file, name] : {std::pair{carries_record, "restored-record"}, std::pair{carries_flag, "restored-flag"}}) {
        DatabaseStatus status;
        bilingual_str error;
        std::vector<bilingual_str> warnings;
        auto restored{RestoreVault(context, file, name, /*load_on_start=*/std::nullopt, status, error, warnings)};
        BOOST_REQUIRE_MESSAGE(restored, error.original);
        BOOST_CHECK_MESSAGE(restored->GetBackupState() == BackupState::NEEDED, name);
        BOOST_CHECK(RemoveVault(context, restored, /*load_on_start=*/std::nullopt, warnings));
        WaitForDeleteVault(std::move(restored));
    }
}

BOOST_FIXTURE_TEST_CASE(agent_allotment_setup_clears_backup_recorded, AllotmentVaultSetup)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    EnableDescriptorVault(vault);
    BOOST_CHECK(vault.SetBackupRecorded(true));
    BOOST_CHECK(vault.IsBackupRecorded());

    auto record{vault.RecordAgentAllotmentSetup("backup-agent", COIN, 0)};
    BOOST_REQUIRE(record);
    BOOST_CHECK(!vault.IsBackupRecorded());
}

BOOST_FIXTURE_TEST_CASE(agent_allotment_bundle_is_single_key_bundle, AllotmentVaultSetup)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    EnableDescriptorVault(vault);
    auto record{vault.RecordAgentAllotmentSetup("bundle-agent", COIN, COIN / 2)};
    BOOST_REQUIRE(record);
    const std::string policy_request{vault.AgentAllotmentPolicyRequest(*record, COIN)};
    auto bundle{vault.ExportAgentAllotmentPolicyBundle(policy_request)};
    BOOST_REQUIRE_MESSAGE(bundle, util::ErrorString(bundle).original);
    BOOST_CHECK_EQUAL(bundle->agent_secret, bundle->bundle_json.substr(bundle->bundle_json.find(bundle->agent_secret), bundle->agent_secret.size()));
    BOOST_CHECK_EQUAL(bundle->funding_descriptor, record->funding_descriptor);
    BOOST_CHECK_EQUAL(bundle->policy_request, policy_request);

    UniValue bundle_json{UniValue::VOBJ};
    BOOST_REQUIRE(bundle_json.read(bundle->bundle_json));
    BOOST_CHECK_EQUAL(bundle_json.find_value("type").get_str(), "quicksilver.agent_allotment_bundle");
    BOOST_CHECK_EQUAL(bundle_json.find_value("version").getInt<int>(), 1);
    BOOST_CHECK(bundle_json.find_value("policy_request").isObject());
    BOOST_CHECK_EQUAL(bundle_json.find_value("funding_address").get_str(), record->funding_address);
    BOOST_CHECK_EQUAL(bundle_json.find_value("funding_descriptor").get_str(), record->funding_descriptor);
    BOOST_CHECK_EQUAL(bundle_json.find_value("agent_secret_seed").get_str(), bundle->agent_secret);
    BOOST_CHECK(!bundle_json.exists("agent_secret_wif"));
    BOOST_CHECK(!bundle_json.exists("funding_secret_wif"));
    BOOST_CHECK(!bundle_json.exists("policy_enforcement"));
    BOOST_CHECK(!bundle_json.find_value("policy_request").exists("policy_status"));
    BOOST_CHECK(!bundle_json.find_value("policy_request").exists("backend_created"));
    BOOST_CHECK_EQUAL(bundle->bundle_json.find("\"funding_secret_wif\""), std::string::npos);
    BOOST_CHECK_EQUAL(bundle->bundle_json.find("\"policy_enforcement\""), std::string::npos);
    BOOST_CHECK_EQUAL(bundle->bundle_json.find("\"policy_status\""), std::string::npos);
    BOOST_CHECK_EQUAL(bundle->bundle_json.find("\"backend_created\""), std::string::npos);

    // The seed is A's: it makes the key in slh(A).
    const SLHDSAKey agent_key{AgentKeyFromSeed(bundle->agent_secret)};
    const auto agent_pubkey{DescriptorAgentKey(record->funding_descriptor)};
    BOOST_REQUIRE(agent_pubkey);
    BOOST_CHECK(agent_key.GetPubKey() == *agent_pubkey);
}

void TestLoadVault(const std::string& name, DatabaseFormat format, std::function<void(std::shared_ptr<CVault>)> f)
{
    node::NodeContext node;
    auto chain{interfaces::MakeChain(node)};
    DatabaseOptions options;
    options.require_format = format;
    DatabaseStatus status;
    bilingual_str error;
    std::vector<bilingual_str> warnings;
    auto database{MakeVaultDatabase(name, options, status, error)};
    BOOST_REQUIRE_MESSAGE(database, error.original);
    auto vault{std::make_shared<CVault>(chain.get(), "", std::move(database))};
    BOOST_CHECK_EQUAL(vault->LoadVault(), DBErrors::LOAD_OK);
    WITH_LOCK(vault->cs_vault, f(vault));
}

BOOST_FIXTURE_TEST_CASE(LoadReceiveRequests, TestingSetup)
{
    for (DatabaseFormat format : DATABASE_FORMATS) {
        const std::string name{strprintf("receive-requests-%i", format)};
        TestLoadVault(name, format, [](std::shared_ptr<CVault> vault) EXCLUSIVE_LOCKS_REQUIRED(vault->cs_vault) {
            BOOST_CHECK(!vault->IsAddressPreviouslySpent(PKHash()));
            VaultBatch batch{vault->GetDatabase()};
            BOOST_CHECK(batch.WriteAddressPreviouslySpent(PKHash(), true));
            BOOST_CHECK(batch.WriteAddressPreviouslySpent(WitnessV0KeyHash(), true));
            BOOST_CHECK(vault->SetAddressReceiveRequest(batch, PKHash(), "0", "val_rr00"));
            BOOST_CHECK(vault->EraseAddressReceiveRequest(batch, PKHash(), "0"));
            BOOST_CHECK(vault->SetAddressReceiveRequest(batch, PKHash(), "1", "val_rr10"));
            BOOST_CHECK(vault->SetAddressReceiveRequest(batch, PKHash(), "1", "val_rr11"));
            BOOST_CHECK(vault->SetAddressReceiveRequest(batch, WitnessV0KeyHash(), "2", "val_rr20"));
        });
        TestLoadVault(name, format, [](std::shared_ptr<CVault> vault) EXCLUSIVE_LOCKS_REQUIRED(vault->cs_vault) {
            BOOST_CHECK(vault->IsAddressPreviouslySpent(PKHash()));
            BOOST_CHECK(vault->IsAddressPreviouslySpent(WitnessV0KeyHash()));
            auto requests = vault->GetAddressReceiveRequests();
            auto erequests = {"val_rr11", "val_rr20"};
            BOOST_CHECK_EQUAL_COLLECTIONS(requests.begin(), requests.end(), std::begin(erequests), std::end(erequests));
            RunWithinTxn(vault->GetDatabase(), /*process_desc*/ "test", [](VaultBatch& batch) {
                BOOST_CHECK(batch.WriteAddressPreviouslySpent(PKHash(), false));
                BOOST_CHECK(batch.EraseAddressData(WitnessV0KeyHash()));
                return true;
            });
        });
        TestLoadVault(name, format, [](std::shared_ptr<CVault> vault) EXCLUSIVE_LOCKS_REQUIRED(vault->cs_vault) {
            BOOST_CHECK(!vault->IsAddressPreviouslySpent(PKHash()));
            BOOST_CHECK(!vault->IsAddressPreviouslySpent(WitnessV0KeyHash()));
            auto requests = vault->GetAddressReceiveRequests();
            auto erequests = {"val_rr11"};
            BOOST_CHECK_EQUAL_COLLECTIONS(requests.begin(), requests.end(), std::begin(erequests), std::end(erequests));
        });
    }
}

class ListCoinsTestingSetup : public TestChain100Setup
{
public:
    explicit ListCoinsTestingSetup(TestOpts opts = {}) : TestChain100Setup{ChainType::SANDBOX, std::move(opts)}
    {
        CreateAndProcessBlock({}, CoinbaseScriptAt(WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Height()) + 1));
        vault = CreateSyncedVault(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey, coinbasePQKey);
    }

    ~ListCoinsTestingSetup()
    {
        vault.reset();
    }

    CVaultTx& AddTx(CRecipient recipient)
    {
        CTransactionRef tx;
        CCoinControl dummy;
        {
            auto res = CreateTransaction(*vault, {recipient}, /*change_pos=*/std::nullopt, dummy);
            BOOST_REQUIRE_MESSAGE(res, util::ErrorString(res).original);
            tx = res->tx;
        }
        vault->CommitTransaction(tx, {}, {});
        CMutableTransaction blocktx;
        {
            LOCK(vault->cs_vault);
            blocktx = CMutableTransaction(*vault->mapVault.at(tx->GetHash()).tx);
        }
        // D8: from the post-quantum fork height a coinbase may pay only witness v2 or OP_RETURN.
        const bool pq_only{WITH_LOCK(cs_main, return IsPQActiveAt(m_node.chainman->ActiveChain().Height() + 1, m_node.chainman->GetConsensus()))};
        CreateAndProcessBlock({CMutableTransaction(blocktx)}, pq_only ? CScript() << OP_RETURN : GetScriptForDestination(PKHash(coinbaseKey.GetPubKey())));

        LOCK(vault->cs_vault);
        LOCK(Assert(m_node.chainman)->GetMutex());
        vault->SetLastBlockProcessed(vault->GetLastBlockHeight() + 1, m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        auto it = vault->mapVault.find(tx->GetHash());
        BOOST_CHECK(it != vault->mapVault.end());
        it->second.m_state = TxStateConfirmed{m_node.chainman->ActiveChain().Tip()->GetBlockHash(), m_node.chainman->ActiveChain().Height(), /*index=*/1};
        return it->second;
    }

    std::unique_ptr<CVault> vault;
};

//! ListCoinsTestingSetup with the post-quantum fork at the first block after its chain (height 102),
//! so allotments, slh(A), can be made. TestChain100Setup checks its fixed 100-block chain, so the fork
//! cannot start earlier.
struct AllotmentListCoinsSetup : public ListCoinsTestingSetup {
    // The sandbox default (fork at 1) pays the fixed chain witness v2, which allotments spend (D8, F-726).
    AllotmentListCoinsSetup() : ListCoinsTestingSetup{} {}
};

BOOST_FIXTURE_TEST_CASE(ListCoinsTest, ListCoinsTestingSetup)
{
    // The coinbases pay witness v2 to coinbasePQKey (outputs are witness v2 from the fork, D8).
    const WitnessV2SLHDSA coinbaseAddress{uint256{Span<const unsigned char>{coinbasePQKey.pk}}};

    // Confirm ListCoins initially returns 1 coin grouped under coinbaseKey
    // address.
    std::map<CTxDestination, std::vector<COutput>> list;
    {
        LOCK(vault->cs_vault);
        list = ListCoins(*vault);
    }
    BOOST_CHECK_EQUAL(list.size(), 1U);
    BOOST_CHECK_EQUAL(std::get<WitnessV2SLHDSA>(list.begin()->first).ToString(), coinbaseAddress.ToString());
    BOOST_CHECK_EQUAL(list.begin()->second.size(), 1U);

    // Check initial balance from one mature coinbase transaction.
    BOOST_CHECK_EQUAL(m_coinbase_txns[0]->vout[0].nValue, WITH_LOCK(vault->cs_vault, return AvailableCoins(*vault).GetTotalAmount()));

    // Add a transaction creating a change address, and confirm ListCoins still
    // returns the coin associated with the change address underneath the
    // coinbaseKey pubkey, even though the change address has a different
    // pubkey.
    AddTx(CRecipient{WitnessV2SLHDSA{}, 1 * COIN});
    {
        LOCK(vault->cs_vault);
        list = ListCoins(*vault);
    }
    BOOST_CHECK_EQUAL(list.size(), 1U);
    BOOST_CHECK_EQUAL(std::get<WitnessV2SLHDSA>(list.begin()->first).ToString(), coinbaseAddress.ToString());
    BOOST_CHECK_EQUAL(list.begin()->second.size(), 2U);

    // Lock both coins. Confirm number of available coins drops to 0.
    {
        LOCK(vault->cs_vault);
        BOOST_CHECK_EQUAL(AvailableCoins(*vault).Size(), 2U);
    }
    for (const auto& group : list) {
        for (const auto& coin : group.second) {
            LOCK(vault->cs_vault);
            vault->LockCoin(coin.outpoint);
        }
    }
    {
        LOCK(vault->cs_vault);
        BOOST_CHECK_EQUAL(AvailableCoins(*vault).Size(), 0U);
    }
    // Confirm ListCoins still returns same result as before, despite coins
    // being locked.
    {
        LOCK(vault->cs_vault);
        list = ListCoins(*vault);
    }
    BOOST_CHECK_EQUAL(list.size(), 1U);
    BOOST_CHECK_EQUAL(std::get<WitnessV2SLHDSA>(list.begin()->first).ToString(), coinbaseAddress.ToString());
    BOOST_CHECK_EQUAL(list.begin()->second.size(), 2U);
}

void TestCoinsResult(ListCoinsTestingSetup& context, OutputType out_type, CAmount amount,
                     std::map<OutputType, size_t>& expected_coins_sizes)
{
    LOCK(context.vault->cs_vault);
    util::Result<CTxDestination> dest = Assert(context.vault->GetNewDestination(out_type, ""));
    CVaultTx& wtx = context.AddTx(CRecipient{*dest, amount});
    CoinFilterParams filter;
    filter.skip_locked = false;
    CoinsResult available_coins = AvailableCoins(*context.vault, nullptr, filter);
    // Lock outputs so they are not spent in follow-up transactions
    for (uint32_t i = 0; i < wtx.tx->vout.size(); i++)
        context.vault->LockCoin({wtx.GetHash(), i});
    for (const auto& [type, size] : expected_coins_sizes)
        BOOST_CHECK_EQUAL(size, available_coins.coins[type].size());
}

//! Import and activate a single-key descriptor (pkh() or wpkh()) under its address type, as a vault
//! made before D5 holds them. A new vault no longer gets one (F-726: it gets slh() only).
static void AddActiveSecpDescriptor(CVault& vault, const std::string& func, OutputType type, bool internal)
{
    LOCK(vault.cs_vault);
    CExtKey master;
    const std::vector<unsigned char> seed(32, 0x86);
    master.SetSeed(MakeByteSpan(seed));
    FlatSigningProvider provider;
    std::string error;
    auto descs{Parse(func + "(" + EncodeExtKey(master) + (internal ? "/1/*)" : "/0/*)"), provider, error, /*require_checksum=*/false)};
    BOOST_REQUIRE_EQUAL(descs.size(), 1U);
    VaultDescriptor w_desc(std::move(descs.at(0)), /*creation_time=*/1, /*range_start=*/0, /*range_end=*/1, /*next_index=*/0);
    auto* spkm{vault.AddVaultDescriptor(w_desc, provider, "", internal)};
    BOOST_REQUIRE(spkm);
    vault.AddActiveScriptPubKeyMan(spkm->GetID(), type, internal);
}

BOOST_FIXTURE_TEST_CASE(BasicOutputTypesTest, ListCoinsTestingSetup)
{
    std::map<OutputType, size_t> expected_coins_sizes;
    for (const auto& out_type : OUTPUT_TYPES) {
        expected_coins_sizes[out_type] = 0U;
    }

    // Verify our vault has one usable coinbase UTXO before starting.
    // The coinbase pays witness v2 (D8), so it shows up in the slhdsa bucket.
    expected_coins_sizes[OutputType::SLHDSA] = 1U;
    CoinsResult available_coins = WITH_LOCK(vault->cs_vault, return AvailableCoins(*vault));
    BOOST_CHECK_EQUAL(available_coins.Size(), expected_coins_sizes[OutputType::SLHDSA]);
    for (const auto& [type, size] : expected_coins_sizes) BOOST_CHECK_EQUAL(size, available_coins.coins[type].size());

    // A self transfer to a new slhdsa address puts its outputs in the slhdsa bucket.
    // We expect 3 UTXOs of that type following the self transfer:
    //   1. One UTXO as the recipient
    //   2. One UTXO from the change, due to payment address matching logic
    //   3. The next coinbase, which matures with the block that confirms the transfer: like
    //      the coinbase the transfer spends (which leaves the bucket), it is witness v2 (D8)
    expected_coins_sizes[OutputType::SLHDSA] = 3U;
    TestCoinsResult(*this, OutputType::SLHDSA, 1 * COIN, expected_coins_sizes);
    {
        LOCK(vault->cs_vault);
        CoinFilterParams filter;
        filter.skip_locked = false;
        CoinsResult available{AvailableCoins(*vault, nullptr, filter)};
        const auto& coins{available.coins[OutputType::SLHDSA]};
        BOOST_REQUIRE_GE(m_coinbase_txns.size(), 2U);
        BOOST_CHECK_EQUAL(std::count_if(coins.begin(), coins.end(), [&](const COutput& coin) { return coin.outpoint.hash == m_coinbase_txns[1]->GetHash(); }), 1);
        BOOST_CHECK_EQUAL(std::count_if(coins.begin(), coins.end(), [&](const COutput& coin) { return coin.outpoint.hash == m_coinbase_txns[0]->GetHash(); }), 0);
    }
}

// A thin vault cannot rescan, so the archive is the only thing standing between a lost
// vault file and lost history. See doc/design/vault-backup.md.
BOOST_FIXTURE_TEST_CASE(vault_archive_round_trip, ListCoinsTestingSetup)
{
    const fs::path archive_path{m_args.GetDataDirNet() / "history.qsva"};
    const SecureString passphrase{"correct horse battery staple"};

    auto dest{vault->GetNewDestination(OutputType::SLHDSA, "archived")};
    BOOST_REQUIRE(dest);
    AddTx(CRecipient{*dest, COIN / 8});

    auto archive{BuildVaultArchive(*vault)};
    BOOST_REQUIRE_MESSAGE(archive, util::ErrorString(archive).original);
    BOOST_CHECK(!archive->descriptors.empty());
    BOOST_CHECK(!archive->transactions.empty());
    // The address book distinguishes a payment from change, so it is history too.
    BOOST_CHECK(!archive->addresses.empty());
    BOOST_CHECK_EQUAL(archive->chain, Params().GetChainTypeString());
    // The archive must never carry spending material: that is the vault-file backup's
    // job, and a history backup that also unlocks the money is a different, worse artifact.
    const std::vector<std::string> secrets{VaultSecrets(*vault)};
    BOOST_REQUIRE(!secrets.empty());
    size_t public_extkeys{0};
    for (const VaultArchiveDescriptor& desc : archive->descriptors) {
        const auto leak{FindSecretIn(desc.descriptor, secrets)};
        BOOST_CHECK_MESSAGE(!leak, "archive descriptor carries a vault secret: " << leak.value_or(""));
        public_extkeys += ExtendedKeysIn(desc.descriptor, /*priv=*/false).size();
    }
    // The scan recognises this chain's keys in these very strings: the history needs
    // the public half, so it is there.
    BOOST_CHECK_GT(public_extkeys, 0U);
    const size_t exported_transactions{archive->transactions.size()};

    BOOST_REQUIRE(WriteVaultArchive(*archive, archive_path, passphrase));
    BOOST_CHECK(fs::exists(archive_path));

    // A wrong passphrase is reported as a wrong passphrase, not as a corrupt file.
    auto wrong{ReadVaultArchive(archive_path, SecureString{"correct horse battery stapl"})};
    BOOST_CHECK(!wrong);
    BOOST_CHECK_NE(util::ErrorString(wrong).original.find("passphrase is incorrect"), std::string::npos);

    auto reread{ReadVaultArchive(archive_path, passphrase)};
    BOOST_REQUIRE_MESSAGE(reread, util::ErrorString(reread).original);
    BOOST_CHECK_EQUAL(reread->transactions.size(), exported_transactions);
    BOOST_CHECK_EQUAL(reread->descriptors.size(), archive->descriptors.size());
    BOOST_CHECK_EQUAL(reread->chain, archive->chain);
    BOOST_CHECK(reread->genesis_hash == archive->genesis_hash);
    BOOST_CHECK_EQUAL(reread->birth_time, archive->birth_time);
    for (size_t i = 0; i < exported_transactions; ++i) {
        BOOST_CHECK(reread->transactions[i].tx->GetHash() == archive->transactions[i].tx->GetHash());
        BOOST_CHECK_EQUAL(reread->transactions[i].confirmed, archive->transactions[i].confirmed);
        BOOST_CHECK_EQUAL(reread->transactions[i].block_height, archive->transactions[i].block_height);
        BOOST_CHECK_EQUAL(reread->transactions[i].time_received, archive->transactions[i].time_received);
    }

    // Restoring into a fresh vault reproduces the history.
    CVault restored(m_node.chain.get(), "restored", CreateMockableVaultDatabase());
    {
        LOCK(restored.cs_vault);
        restored.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
    }
    auto imported{ImportVaultArchive(restored, *reread, "test.qsva")};
    BOOST_REQUIRE_MESSAGE(imported, util::ErrorString(imported).original);
    BOOST_CHECK_EQUAL(imported->transactions_imported, exported_transactions);
    BOOST_CHECK_EQUAL(imported->transactions_skipped, 0U);
    BOOST_CHECK_EQUAL(imported->descriptors_imported, archive->descriptors.size());
    BOOST_CHECK_EQUAL(imported->addresses_imported, archive->addresses.size());
    BOOST_CHECK_EQUAL(WITH_LOCK(restored.cs_vault, return restored.mapVault.size()), exported_transactions);
    {
        LOCK(restored.cs_vault);
        std::vector<const VaultArchiveTx*> ordered;
        for (const auto& tx : archive->transactions) {
            const auto& saved{restored.mapVault.at(tx.tx->GetHash())};
            BOOST_CHECK_EQUAL(saved.nTimeReceived, tx.time_received);
            BOOST_CHECK_EQUAL(saved.nTimeSmart, tx.time_smart);
            ordered.push_back(&tx);
        }
        std::sort(ordered.begin(), ordered.end(), [](const auto* a, const auto* b) {
            return std::tuple{a->order_pos == -1, a->order_pos, a->time_received, a->tx->GetHash()} <
                   std::tuple{b->order_pos == -1, b->order_pos, b->time_received, b->tx->GetHash()};
        });
        auto ordered_it{restored.wtxOrdered.begin()};
        for (const auto* tx : ordered) {
            BOOST_REQUIRE(ordered_it != restored.wtxOrdered.end());
            BOOST_CHECK(ordered_it->second->GetHash() == tx->tx->GetHash());
            ++ordered_it;
        }
    }

    // Importing the same archive again must change nothing rather than duplicate history.
    auto reimported{ImportVaultArchive(restored, *reread, "test.qsva")};
    BOOST_REQUIRE_MESSAGE(reimported, util::ErrorString(reimported).original);
    BOOST_CHECK_EQUAL(reimported->transactions_imported, 0U);
    BOOST_CHECK_EQUAL(reimported->transactions_skipped, exported_transactions);
    BOOST_CHECK_EQUAL(reimported->descriptors_imported, 0U);
    BOOST_CHECK_EQUAL(WITH_LOCK(restored.cs_vault, return restored.m_address_book.size()),
                      archive->addresses.size());
    BOOST_CHECK_EQUAL(WITH_LOCK(restored.cs_vault, return restored.mapVault.size()), exported_transactions);
}

// F-734: the public form of an slh() range expands only from derived keys in the descriptor
// cache. An archive whose slh() range holds keys but carries none of them (as every v2 archive)
// cannot be restored into a vault without that descriptor, and the import must refuse it before
// it changes anything, not after some descriptors are already in.
BOOST_FIXTURE_TEST_CASE(vault_archive_slh_range_without_keys_is_refused_whole, ListCoinsTestingSetup)
{
    auto dest{vault->GetNewDestination(OutputType::SLHDSA, "archived")};
    BOOST_REQUIRE(dest);
    AddTx(CRecipient{*dest, COIN / 8});

    auto archive{BuildVaultArchive(*vault)};
    BOOST_REQUIRE_MESSAGE(archive, util::ErrorString(archive).original);
    auto slh{std::find_if(archive->descriptors.begin(), archive->descriptors.end(),
                          [](const VaultArchiveDescriptor& d) { return d.descriptor.starts_with("slh(") && d.is_range; })};
    BOOST_REQUIRE(slh != archive->descriptors.end());
    // Put the slh() range at the back, so a non-atomic import would add the others first.
    std::iter_swap(slh, archive->descriptors.end() - 1);
    VaultArchiveDescriptor& archived_slh{archive->descriptors.back()};
    BOOST_REQUIRE(archived_slh.descriptor.starts_with("slh("));
    archived_slh.range_end = 1;
    archived_slh.slh_pubkeys.clear();
    archive->version = 2;

    CVault restored(m_node.chain.get(), "restored", CreateMockableVaultDatabase());
    {
        LOCK(restored.cs_vault);
        restored.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
    }
    auto imported{ImportVaultArchive(restored, *archive, "test.qsva")};
    BOOST_REQUIRE(!imported);
    BOOST_CHECK_EQUAL(util::ErrorString(imported).original, "Vault archive descriptor could not be added to this vault.");
    BOOST_CHECK(restored.GetAllScriptPubKeyMans().empty());
    BOOST_CHECK_EQUAL(WITH_LOCK(restored.cs_vault, return restored.m_address_book.size()), 0U);
    BOOST_CHECK_EQUAL(WITH_LOCK(restored.cs_vault, return restored.mapVault.size()), 0U);

    // A v3 archive carries one derived key per index of the range, no more and no fewer.
    archive->version = VAULT_ARCHIVE_VERSION;
    archived_slh.slh_pubkeys.assign(2, uint256::ONE);
    auto mismatched{ImportVaultArchive(restored, *archive, "test.qsva")};
    BOOST_REQUIRE(!mismatched);
    BOOST_CHECK(restored.GetAllScriptPubKeyMans().empty());
}

BOOST_FIXTURE_TEST_CASE(vault_archive_v2_preserves_unconfirmed_states, ListCoinsTestingSetup)
{
    const uint256 block_hash{Params().GenesisBlock().GetHash()};
    std::array<TxState, 3> states{
        TxStateInactive{/*abandoned=*/true},
        TxStateBlockConflicted{block_hash, /*height=*/0},
        TxStateInactive{},
    };
    std::vector<Txid> ids;
    for (size_t i = 0; i < states.size(); ++i) {
        CMutableTransaction mtx;
        mtx.nLockTime = i + 1;
        mtx.vin.resize(1);
        mtx.vin[0].prevout = COutPoint{Txid::FromUint256(uint256::ONE), static_cast<uint32_t>(i)};
        mtx.vout.emplace_back(COIN, CScript{});
        CTransactionRef tx{MakeTransactionRef(std::move(mtx))};
        ids.push_back(tx->GetHash());
        BOOST_REQUIRE(WITH_LOCK(vault->cs_vault, return vault->AddToVault(tx, states[i])));
    }

    auto archive{BuildVaultArchive(*vault)};
    BOOST_REQUIRE_MESSAGE(archive, util::ErrorString(archive).original);
    const fs::path path{m_path_root / "states.qsva"};
    const SecureString passphrase{"archive state test"};
    BOOST_REQUIRE(WriteVaultArchive(*archive, path, passphrase));
    auto reread{ReadVaultArchive(path, passphrase)};
    BOOST_REQUIRE_MESSAGE(reread, util::ErrorString(reread).original);
    BOOST_CHECK_EQUAL(reread->version, 3U);

    CVault restored(m_node.chain.get(), "restored", CreateMockableVaultDatabase());
    { LOCK(restored.cs_vault); restored.SetVaultFlag(VAULT_FLAG_DESCRIPTORS); }
    BOOST_REQUIRE(ImportVaultArchive(restored, *reread, "test.qsva"));
    LOCK(restored.cs_vault);
    BOOST_CHECK(restored.mapVault.at(ids[0]).isAbandoned());
    BOOST_CHECK(!restored.mapVault.at(ids[0]).isUnconfirmed());
    BOOST_CHECK(restored.mapVault.at(ids[1]).isBlockConflicted());
    BOOST_CHECK(!restored.mapVault.at(ids[1]).isUnconfirmed());
    BOOST_CHECK(restored.mapVault.at(ids[2]).isUnconfirmed());
}

// Written by the b1a45281 base daemon using test/functional/vault_archive.py
// with --nocleanup. The passphrase is the test's "correct horse battery staple".
BOOST_FIXTURE_TEST_CASE(vault_archive_reads_base_v1_fixture, ListCoinsTestingSetup)
{
    const fs::path path{fs::PathFromString(QS_VAULT_TEST_DATA_DIR) / "archive-v1-base.qsva"};
    auto archive{ReadVaultArchive(path, SecureString{"correct horse battery staple"})};
    BOOST_REQUIRE_MESSAGE(archive, util::ErrorString(archive).original);
    BOOST_CHECK_EQUAL(archive->version, 1U);
    BOOST_CHECK(!archive->transactions.empty());
    CVault restored(m_node.chain.get(), "restored", CreateMockableVaultDatabase());
    { LOCK(restored.cs_vault); restored.SetVaultFlag(VAULT_FLAG_DESCRIPTORS); }
    auto imported{ImportVaultArchive(restored, *archive, "test.qsva")};
    BOOST_REQUIRE_MESSAGE(imported, util::ErrorString(imported).original);
    BOOST_CHECK_EQUAL(imported->transactions_imported, archive->transactions.size());
}

BOOST_FIXTURE_TEST_CASE(vault_archive_rejects_hostile_metadata, ListCoinsTestingSetup)
{
    auto archive{BuildVaultArchive(*vault)};
    BOOST_REQUIRE(archive);
    const SecureString passphrase{"hostile archive test"};
    const fs::path path{m_path_root / "hostile.qsva"};

    archive->transactions.front().state = static_cast<VaultArchiveTxState>(255);
    BOOST_REQUIRE(WriteVaultArchive(*archive, path, passphrase));
    auto bad_state{ReadVaultArchive(path, passphrase)};
    BOOST_CHECK(!bad_state);
    BOOST_CHECK_NE(util::ErrorString(bad_state).original.find("unknown transaction state"), std::string::npos);

    archive->transactions.front().state = VaultArchiveTxState::PENDING;
    archive->transactions.front().confirmed = true;
    archive->transactions.front().block_height = -1;
    CVault restored(m_node.chain.get(), "restored", CreateMockableVaultDatabase());
    { LOCK(restored.cs_vault); restored.SetVaultFlag(VAULT_FLAG_DESCRIPTORS); }
    auto bad_position{ImportVaultArchive(restored, *archive, "test.qsva")};
    BOOST_CHECK(!bad_position);
    BOOST_CHECK_NE(util::ErrorString(bad_position).original.find("invalid confirmed transaction position"), std::string::npos);

    // Container: magic (4), version (4), salt length (1), salt (8), rounds (4).
    archive->transactions.front().confirmed = false;
    BOOST_REQUIRE(WriteVaultArchive(*archive, path, passphrase));
    {
        std::fstream file{path, std::ios::binary | std::ios::in | std::ios::out};
        BOOST_REQUIRE(file.is_open());
        file.seekp(17);
        const std::array<char, 4> excessive_rounds{char(0xff), char(0xff), char(0xff), char(0x7f)};
        file.write(excessive_rounds.data(), excessive_rounds.size());
        BOOST_REQUIRE(file.good());
    }
    auto bad_rounds{ReadVaultArchive(path, passphrase)};
    BOOST_CHECK(!bad_rounds);
    BOOST_CHECK_NE(util::ErrorString(bad_rounds).original.find("corrupt"), std::string::npos);
}

//! Seal a hand-built body the way WriteVaultArchive does (hash prefix, AES, container), with one KDF round.
static void WriteCraftedArchive(const fs::path& path, const SecureString& passphrase, const DataStream& body)
{
    const uint256 body_hash{Hash(body)};
    std::vector<unsigned char> plaintext(body_hash.begin(), body_hash.end());
    for (const std::byte b : body) plaintext.push_back(static_cast<unsigned char>(b));
    const std::vector<unsigned char> salt(VAULT_CRYPTO_SALT_SIZE, 7);
    CCrypter crypter;
    BOOST_REQUIRE(crypter.SetKeyFromPassphrase(passphrase, salt, 1));
    std::vector<unsigned char> ciphertext;
    BOOST_REQUIRE(crypter.Encrypt(std::span{plaintext}, ciphertext));
    DataStream container;
    container << uint32_t{0x41565351} << uint32_t{1} << salt << uint32_t{1} << ciphertext;
    std::ofstream file{path, std::ios::binary};
    file.write(reinterpret_cast<const char*>(container.data()), container.size());
    BOOST_REQUIRE(file.good());
}

// F-687 c04-13 (S0186-B-05): a count is refused when the bytes left cannot hold that many
// records, before anything is allocated for them, not after a resize from a hostile file.
BOOST_AUTO_TEST_CASE(vault_archive_counts_capped_by_remaining_bytes)
{
    const SecureString passphrase{"crafted"};
    const fs::path path{m_path_root / "crafted.qsva"};
    auto header = [] {
        DataStream body;
        body << uint32_t{2} << std::string{"regtest"} << uint256{} << std::string{"crafted"} << int64_t{0} << int64_t{0};
        return body;
    };

    DataStream descriptors{header()};
    descriptors << uint64_t{10'000};
    WriteCraftedArchive(path, passphrase, descriptors);
    auto read_descriptors{ReadVaultArchive(path, passphrase)};
    BOOST_REQUIRE(!read_descriptors);
    BOOST_CHECK_NE(util::ErrorString(read_descriptors).original.find("declares more descriptors"), std::string::npos);

    DataStream addresses{header()};
    addresses << uint64_t{0} << uint64_t{1'000'000};
    WriteCraftedArchive(path, passphrase, addresses);
    auto read_addresses{ReadVaultArchive(path, passphrase)};
    BOOST_REQUIRE(!read_addresses);
    BOOST_CHECK_NE(util::ErrorString(read_addresses).original.find("declares more addresses"), std::string::npos);

    DataStream transactions{header()};
    transactions << uint64_t{0} << uint64_t{0} << uint64_t{1'000'000};
    WriteCraftedArchive(path, passphrase, transactions);
    auto read_transactions{ReadVaultArchive(path, passphrase)};
    BOOST_REQUIRE(!read_transactions);
    BOOST_CHECK_NE(util::ErrorString(read_transactions).original.find("declares more transactions"), std::string::npos);
}

BOOST_AUTO_TEST_CASE(vault_archive_large_body_round_trip)
{
    VaultArchive archive;
    archive.chain = Params().GetChainTypeString();
    archive.genesis_hash = Params().GenesisBlock().GetHash();
    for (uint32_t i = 0; i < 5'000; ++i) {
        CMutableTransaction tx;
        tx.nLockTime = i;
        tx.vin.resize(1);
        tx.vout.emplace_back(0, CScript() << std::vector<unsigned char>(256, static_cast<unsigned char>(i)));
        VaultArchiveTx archived;
        archived.tx = MakeTransactionRef(std::move(tx));
        archive.transactions.push_back(std::move(archived));
    }
    const fs::path path{m_path_root / "large.qsva"};
    const SecureString passphrase{"large archive test"};
    BOOST_REQUIRE(WriteVaultArchive(archive, path, passphrase));
    BOOST_CHECK_GT(fs::file_size(path), 1'048'576U);
    auto reread{ReadVaultArchive(path, passphrase)};
    BOOST_REQUIRE_MESSAGE(reread, util::ErrorString(reread).original);
    BOOST_REQUIRE_EQUAL(reread->transactions.size(), archive.transactions.size());
    for (size_t i = 0; i < archive.transactions.size(); ++i) {
        BOOST_CHECK(reread->transactions[i].tx->GetHash() == archive.transactions[i].tx->GetHash());
    }
}

BOOST_FIXTURE_TEST_CASE(vault_archive_import_checks_chain, ListCoinsTestingSetup)
{
    auto archive{BuildVaultArchive(*vault)};
    BOOST_REQUIRE(archive);
    BOOST_REQUIRE(!archive->transactions.empty());
    archive->transactions.front().confirmed = true;
    archive->transactions.front().block_hash = uint256::ONE;
    archive->transactions.front().block_height = 123;
    CVault restored(m_node.chain.get(), "restored", CreateMockableVaultDatabase());
    { LOCK(restored.cs_vault); restored.SetVaultFlag(VAULT_FLAG_DESCRIPTORS); }
    BOOST_REQUIRE(ImportVaultArchive(restored, *archive, "test.qsva"));
    LOCK(restored.cs_vault);
    BOOST_CHECK(restored.mapVault.at(archive->transactions.front().tx->GetHash()).isInactive());
}

BOOST_FIXTURE_TEST_CASE(vault_archive_import_validates_before_writing, ListCoinsTestingSetup)
{
    auto base{BuildVaultArchive(*vault)};
    BOOST_REQUIRE(base);
    BOOST_REQUIRE(!base->descriptors.empty());
    for (const bool private_key : {true, false}) {
        VaultArchive archive{*base};
        auto bad{archive.descriptors.back()};
        if (private_key) bad.descriptor = "wpkh(" + EncodeSecret(GenerateRandomKey()) + ")";
        else bad.range_end = std::numeric_limits<int64_t>::max();
        archive.descriptors.push_back(std::move(bad));
        CVault restored(m_node.chain.get(), "restored", CreateMockableVaultDatabase());
        { LOCK(restored.cs_vault); restored.SetVaultFlag(VAULT_FLAG_DESCRIPTORS); }
        BOOST_CHECK(!ImportVaultArchive(restored, archive, "test.qsva"));
        LOCK(restored.cs_vault);
        BOOST_CHECK(restored.GetAllScriptPubKeyMans().empty());
        BOOST_CHECK(restored.m_address_book.empty());
        BOOST_CHECK(restored.mapVault.empty());
    }
}

// An archive names the chain it came from, so history cannot be restored onto the wrong
// network -- where the block heights it carries would refer to different blocks.
BOOST_FIXTURE_TEST_CASE(vault_archive_rejects_foreign_chain, ListCoinsTestingSetup)
{
    auto archive{BuildVaultArchive(*vault)};
    BOOST_REQUIRE_MESSAGE(archive, util::ErrorString(archive).original);

    archive->chain = "some-other-network";

    CVault restored(m_node.chain.get(), "restored", CreateMockableVaultDatabase());
    {
        LOCK(restored.cs_vault);
        restored.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
    }
    auto imported{ImportVaultArchive(restored, *archive, "test.qsva")};
    BOOST_CHECK(!imported);
    BOOST_CHECK_NE(util::ErrorString(imported).original.find("some-other-network"), std::string::npos);
}

// An archive encodes "purpose was never recorded" as 0 (see VaultArchiveAddress), so an
// import can be handed a labelled address with no purpose. Restoring it must classify the
// address rather than refuse the archive: purpose is what tells one of our own receiving
// addresses from somebody we paid, and the address book has no second source for it.
BOOST_FIXTURE_TEST_CASE(vault_archive_restores_address_without_purpose, ListCoinsTestingSetup)
{
    auto mine{vault->GetNewDestination(OutputType::SLHDSA, "ours")};
    BOOST_REQUIRE(mine);
    const CTxDestination theirs{WitnessV2SLHDSA{GetRandHash()}};
    BOOST_REQUIRE(vault->SetAddressBook(theirs, "payee", AddressPurpose::SEND));

    auto archive{BuildVaultArchive(*vault)};
    BOOST_REQUIRE_MESSAGE(archive, util::ErrorString(archive).original);

    // Strip the purpose from both, exactly as an archive written before the address ever
    // had one carries it.
    const std::string mine_encoded{EncodeDestination(*mine)};
    const std::string theirs_encoded{EncodeDestination(theirs)};
    size_t stripped{0};
    for (VaultArchiveAddress& addr : archive->addresses) {
        if (addr.destination == mine_encoded || addr.destination == theirs_encoded) {
            BOOST_REQUIRE(addr.has_label);
            addr.purpose = 0;
            ++stripped;
        }
    }
    BOOST_REQUIRE_EQUAL(stripped, 2U);

    CVault restored(m_node.chain.get(), "restored", CreateMockableVaultDatabase());
    {
        LOCK(restored.cs_vault);
        restored.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
    }
    auto imported{ImportVaultArchive(restored, *archive, "test.qsva")};
    BOOST_REQUIRE_MESSAGE(imported, util::ErrorString(imported).original);
    BOOST_CHECK_EQUAL(imported->addresses_imported, archive->addresses.size());

    LOCK(restored.cs_vault);
    const CAddressBookData* ours{restored.FindAddressBookEntry(*mine, /*allow_change=*/false)};
    BOOST_REQUIRE(ours);
    BOOST_REQUIRE(ours->purpose);
    BOOST_CHECK(*ours->purpose == AddressPurpose::RECEIVE);

    const CAddressBookData* payee{restored.FindAddressBookEntry(theirs, /*allow_change=*/false)};
    BOOST_REQUIRE(payee);
    BOOST_REQUIRE(payee->purpose);
    BOOST_CHECK(*payee->purpose == AddressPurpose::SEND);
}

// F-726 (owner ruling 2026-12-23, 8b): an archive taken by an earlier version can hold an address
// this build cannot decode, such as a P2TR one. The archive restores without it, with one log line
// for it, and the entries whose address decodes are restored.
BOOST_FIXTURE_TEST_CASE(vault_archive_drops_address_that_no_longer_decodes, ListCoinsTestingSetup)
{
    const CTxDestination payee{WitnessV2SLHDSA{GetRandHash()}};
    BOOST_REQUIRE(vault->SetAddressBook(payee, "payee", AddressPurpose::SEND));
    auto archive{BuildVaultArchive(*vault)};
    BOOST_REQUIRE_MESSAGE(archive, util::ErrorString(archive).original);
    const size_t decodable{archive->addresses.size()};

    // A P2TR address, written as text: this build has no P2TR destination.
    std::vector<unsigned char> program_5bit{1};
    const std::vector<unsigned char> program(32, 0x22);
    ConvertBits<8, 5, true>([&](unsigned char c) { program_5bit.push_back(c); }, program.begin(), program.end());
    const std::string p2tr{bech32::Encode(bech32::Encoding::BECH32M, Params().Bech32HRP(), program_5bit)};
    BOOST_REQUIRE(!IsValidDestination(DecodeDestination(p2tr)));
    archive->addresses.push_back(VaultArchiveAddress{.destination = p2tr, .has_label = true, .label = "old", .purpose = 2});
    // A P2SH address with this network's removed script prefix (main 50, publictest 117, sandbox 125).
    std::vector<unsigned char> p2sh_data(21, 0x55);
    p2sh_data[0] = Params().GetChainType() == ChainType::MAIN ? 50 : Params().GetChainType() == ChainType::PUBLIC_TEST ? 117 : 125;
    const std::string p2sh{EncodeBase58Check(p2sh_data)};
    BOOST_REQUIRE(!IsValidDestination(DecodeDestination(p2sh)));
    archive->addresses.push_back(VaultArchiveAddress{.destination = p2sh, .has_label = true, .label = "old p2sh", .purpose = 2});

    CVault restored(m_node.chain.get(), "restored", CreateMockableVaultDatabase());
    {
        LOCK(restored.cs_vault);
        restored.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
    }
    int logged_p2tr{0};
    DebugLogHelper counter_p2tr("Removed address book entry " + p2tr + ": the address no longer decodes", [&](const std::string* s) {
        if (s) ++logged_p2tr;
        return false;
    });
    int logged_p2sh{0};
    DebugLogHelper counter_p2sh("Removed address book entry " + p2sh + ": the address no longer decodes", [&](const std::string* s) {
        if (s) ++logged_p2sh;
        return false;
    });
    auto imported{ImportVaultArchive(restored, *archive, "test.qsva")};
    BOOST_REQUIRE_MESSAGE(imported, util::ErrorString(imported).original);
    BOOST_CHECK_EQUAL(logged_p2tr, 1);
    BOOST_CHECK_EQUAL(logged_p2sh, 1);
    BOOST_CHECK_EQUAL(imported->addresses_imported, decodable);

    LOCK(restored.cs_vault);
    BOOST_CHECK(!restored.m_address_book.contains(CNoDestination{}));
    BOOST_CHECK_EQUAL(restored.m_address_book.size(), decodable);
    const CAddressBookData* entry{restored.FindAddressBookEntry(payee, /*allow_change=*/false)};
    BOOST_REQUIRE(entry);
    BOOST_CHECK_EQUAL(entry->GetLabel(), "payee");
}

// F-726 (owner ruling 2026-12-24): an address that is not for this network at all (another
// bech32 HRP, another base58 prefix, or not an address) is no removed form of ours, so the
// archive is not one of this network's vaults: the whole restore is refused, before anything
// is written.
BOOST_FIXTURE_TEST_CASE(vault_archive_refuses_address_of_another_network, ListCoinsTestingSetup)
{
    const CTxDestination payee{WitnessV2SLHDSA{GetRandHash()}};
    BOOST_REQUIRE(vault->SetAddressBook(payee, "payee", AddressPurpose::SEND));
    auto base{BuildVaultArchive(*vault)};
    BOOST_REQUIRE_MESSAGE(base, util::ErrorString(base).original);

    const std::string other_hrp{Params().Bech32HRP() == "hg" ? "phg" : "hg"};
    std::vector<unsigned char> program_5bit{2};
    const std::vector<unsigned char> program(32, 0x33);
    ConvertBits<8, 5, true>([&](unsigned char c) { program_5bit.push_back(c); }, program.begin(), program.end());
    std::vector<unsigned char> other_p2pkh(21, 0x44);
    other_p2pkh[0] = Params().Base58Prefix(CChainParams::PUBKEY_ADDRESS)[0] == 58 ? 55 : 58;
    for (const std::string& foreign : {bech32::Encode(bech32::Encoding::BECH32M, other_hrp, program_5bit),
                                       EncodeBase58Check(other_p2pkh), std::string{"not an address"}}) {
        BOOST_TEST_MESSAGE(foreign);
        VaultArchive archive{*base};
        archive.addresses.push_back(VaultArchiveAddress{.destination = foreign, .has_label = true, .label = "foreign", .purpose = 2});
        CVault restored(m_node.chain.get(), "restored", CreateMockableVaultDatabase());
        {
            LOCK(restored.cs_vault);
            restored.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
        }
        auto imported{ImportVaultArchive(restored, archive, "history.qsva")};
        BOOST_REQUIRE(!imported);
        BOOST_CHECK_EQUAL(util::ErrorString(imported).original, "Unable to decode, history.qsva does not appear to be a Quicksilver archive");
        LOCK(restored.cs_vault);
        BOOST_CHECK(restored.GetAllScriptPubKeyMans().empty());
        BOOST_CHECK(restored.m_address_book.empty());
        BOOST_CHECK(restored.mapVault.empty());
    }
}

//! The outputs of `vault` paid to `script`, locked or not.
static std::vector<COutPoint> OutputsTo(const CVault& vault, const CScript& script) EXCLUSIVE_LOCKS_REQUIRED(vault.cs_vault)
{
    CoinFilterParams params;
    params.skip_locked = false;
    std::vector<COutPoint> outpoints;
    for (const COutput& coin : AvailableCoins(vault, /*coinControl=*/nullptr, params).All()) {
        if (coin.txout.scriptPubKey == script) outpoints.push_back(coin.outpoint);
    }
    return outpoints;
}

// F-724 (D7): the vault holds a copy of A, so it can spend what is paid to the allotment.
// Every such output is locked as it arrives, so ordinary coin selection leaves the agent's
// funding and change alone; the bundle then lists them. A collision does not double-spend,
// but it does throw away a full transaction grind. See doc/design/agent-client.md.
BOOST_FIXTURE_TEST_CASE(agent_allotment_funding_outputs_lock_on_arrival, AllotmentListCoinsSetup)
{
    auto record{vault->RecordAgentAllotmentSetup("locking-agent", COIN, COIN / 2)};
    BOOST_REQUIRE(record);
    const CTxDestination funding_dest{DecodeDestination(record->funding_address)};
    BOOST_REQUIRE(std::holds_alternative<WitnessV2SLHDSA>(funding_dest));
    const CScript funding_script{GetScriptForDestination(funding_dest)};

    AddTx(CRecipient{funding_dest, COIN / 4});

    std::vector<COutPoint> funding_outpoints;
    {
        LOCK(vault->cs_vault);
        funding_outpoints = OutputsTo(*vault, funding_script);
        BOOST_REQUIRE_EQUAL(funding_outpoints.size(), 1U);
        BOOST_CHECK(vault->IsLockedCoin(funding_outpoints[0]));
        // The point of the lock: ordinary coin selection cannot reach them.
        for (const COutput& coin : AvailableCoins(*vault).All()) {
            BOOST_CHECK(coin.txout.scriptPubKey != funding_script);
        }
    }

    // The export lists the locked outputs, and a re-export still does, or handing the same
    // agent a refreshed bundle would silently tell it that it has nothing to spend.
    const std::string policy_request{vault->AgentAllotmentPolicyRequest(*record, COIN / 4)};
    for (int i{0}; i < 2; ++i) {
        auto policy_bundle{vault->ExportAgentAllotmentPolicyBundle(policy_request)};
        BOOST_REQUIRE_MESSAGE(policy_bundle, util::ErrorString(policy_bundle).original);
        BOOST_REQUIRE_EQUAL(policy_bundle->funding_outputs.size(), 1U);
        BOOST_CHECK_EQUAL(policy_bundle->funding_outputs[0].txid, funding_outpoints[0].hash.ToString());
        BOOST_CHECK_EQUAL(policy_bundle->funding_outputs[0].vout, funding_outpoints[0].n);
        BOOST_CHECK(WITH_LOCK(vault->cs_vault, return vault->IsLockedCoin(funding_outpoints[0])));
    }
}

// The lock takes the agent's outputs out of coin selection, so the balance reported as
// spendable drops by exactly that much as they arrive and shows as delegated. Reporting them
// as available would show a figure that a send then refuses to honour.
// See doc/design/agent-client.md.
BOOST_FIXTURE_TEST_CASE(agent_allotment_funding_is_delegated_on_arrival, AllotmentListCoinsSetup)
{
    constexpr CAmount funding_amount{COIN / 4};

    auto record{vault->RecordAgentAllotmentSetup("delegating-agent", COIN, COIN / 2)};
    BOOST_REQUIRE(record);
    const CTxDestination funding_dest{DecodeDestination(record->funding_address)};
    BOOST_REQUIRE(IsValidDestination(funding_dest));

    BOOST_CHECK_EQUAL(GetBalance(*vault).m_mine_delegated, 0);

    AddTx(CRecipient{funding_dest, funding_amount});

    // As it arrived: locked, so delegated.
    const Balance after{GetBalance(*vault)};
    BOOST_CHECK_EQUAL(after.m_mine_delegated, funding_amount);
    // The same vault without that lock: AddTx also matured a coinbase, so compare against
    // this, not the balance before the funding.
    COutPoint funding_outpoint;
    Balance before;
    {
        LOCK(vault->cs_vault);
        const std::vector<COutPoint> outpoints{OutputsTo(*vault, GetScriptForDestination(funding_dest))};
        BOOST_REQUIRE_EQUAL(outpoints.size(), 1U);
        funding_outpoint = outpoints[0];
        BOOST_REQUIRE(vault->IsLockedCoin(funding_outpoint));
        BOOST_REQUIRE(vault->UnlockCoin(funding_outpoint));
    }
    before = GetBalance(*vault);
    BOOST_CHECK_EQUAL(before.m_mine_delegated, 0);
    BOOST_REQUIRE(WITH_LOCK(vault->cs_vault, return vault->LockCoin(funding_outpoint)));
    BOOST_CHECK_EQUAL(after.m_mine_trusted, before.m_mine_trusted - funding_amount);
    // Nothing left the vault, so what it owns in total is unchanged. Quicksilver is
    // feeless, so a self-send moves the money without shrinking it.
    BOOST_CHECK_EQUAL(after.m_mine_trusted + after.m_mine_delegated, before.m_mine_trusted);

    // Exporting the bundle changes nothing: the funding was delegated already.
    const std::string policy_request{vault->AgentAllotmentPolicyRequest(*record, funding_amount)};
    BOOST_REQUIRE(vault->ExportAgentAllotmentPolicyBundle(policy_request));
    const Balance exported{GetBalance(*vault)};
    BOOST_CHECK_EQUAL(exported.m_mine_delegated, funding_amount);
    BOOST_CHECK_EQUAL(exported.m_mine_trusted, after.m_mine_trusted);
}

// S0192-A-02: the export locks any of the agent's outputs the user unlocked in coin control.
// When the DB transaction that locks them fails, the export fails and no output stays
// locked in memory. Mutation: lock through LockCoin inside RunWithinTxn with no roll-back;
// the outputs then stay locked after the error.
BOOST_FIXTURE_TEST_CASE(failed_agent_export_leaves_no_coin_locked, AllotmentListCoinsSetup)
{
    constexpr CAmount funding_amount{COIN / 4};
    auto record{vault->RecordAgentAllotmentSetup("failing-agent", COIN, COIN / 2)};
    BOOST_REQUIRE(record);
    const CTxDestination funding_dest{DecodeDestination(record->funding_address)};
    BOOST_REQUIRE(IsValidDestination(funding_dest));
    const CScript funding_script{GetScriptForDestination(funding_dest)};
    AddTx(CRecipient{funding_dest, funding_amount});
    {
        LOCK(vault->cs_vault);
        const std::vector<COutPoint> outpoints{OutputsTo(*vault, funding_script)};
        BOOST_REQUIRE_EQUAL(outpoints.size(), 1U);
        BOOST_REQUIRE(vault->UnlockCoin(outpoints[0]));
    }

    const std::string policy_request{vault->AgentAllotmentPolicyRequest(*record, funding_amount)};
    GetMockableDatabase(*vault).m_fail_txn_commit = true;
    BOOST_CHECK(!vault->ExportAgentAllotmentPolicyBundle(policy_request));
    GetMockableDatabase(*vault).m_fail_txn_commit = false;

    LOCK(vault->cs_vault);
    bool found{false};
    for (const COutput& coin : AvailableCoins(*vault).All()) {
        if (coin.txout.scriptPubKey == funding_script) found = true;
    }
    BOOST_CHECK(found);
    std::vector<COutPoint> locked;
    vault->ListLockedCoins(locked);
    BOOST_CHECK(locked.empty());
}

// S0192-A-09 (F-681): exporting a bundle from a locked vault fails because no private
// key is available. The error has to tell the user to unlock, not report the agent
// key or the key metadata as missing: both are intact.
BOOST_FIXTURE_TEST_CASE(locked_vault_agent_export_asks_to_unlock, AllotmentListCoinsSetup)
{
    constexpr CAmount funding_amount{COIN / 4};
    auto record{vault->RecordAgentAllotmentSetup("locked-agent", COIN, COIN / 2)};
    BOOST_REQUIRE(record);
    const CTxDestination funding_dest{DecodeDestination(record->funding_address)};
    BOOST_REQUIRE(IsValidDestination(funding_dest));
    AddTx(CRecipient{funding_dest, funding_amount});

    const std::string policy_request{vault->AgentAllotmentPolicyRequest(*record, funding_amount)};
    BOOST_REQUIRE(vault->EncryptVault(SecureString{"test"}));
    BOOST_REQUIRE(vault->Lock());
    BOOST_REQUIRE(vault->IsLocked());

    const auto bundle{vault->ExportAgentAllotmentPolicyBundle(policy_request)};
    BOOST_REQUIRE(!bundle);
    BOOST_CHECK_EQUAL(util::ErrorString(bundle).original, "Unlock this vault to export an agent allotment policy bundle.");
}

// F-724 (D7): the user reclaims the allotment without the agent, with a coin-control send
// that the vault signs with its own copy of A.
BOOST_FIXTURE_TEST_CASE(agent_allotment_reclaim_signs_with_the_vaults_copy, AllotmentListCoinsSetup)
{
    constexpr CAmount funding_amount{COIN / 4};
    auto record{vault->RecordAgentAllotmentSetup("reclaim-agent", COIN, 0)};
    BOOST_REQUIRE(record);
    const CTxDestination funding_dest{DecodeDestination(record->funding_address)};
    BOOST_REQUIRE(std::holds_alternative<WitnessV2SLHDSA>(funding_dest));
    const CScript funding_script{GetScriptForDestination(funding_dest)};

    AddTx(CRecipient{funding_dest, funding_amount});

    COutPoint funding_outpoint;
    {
        LOCK(vault->cs_vault);
        const std::vector<COutPoint> outpoints{OutputsTo(*vault, funding_script)};
        BOOST_REQUIRE_EQUAL(outpoints.size(), 1U);
        funding_outpoint = outpoints[0];
    }

    const CTxDestination fresh{*Assert(vault->GetNewDestination(OutputType::SLHDSA, ""))};
    CCoinControl coin_control;
    coin_control.m_allow_other_inputs = false;
    coin_control.Select(funding_outpoint);
    auto created{CreateTransaction(*vault, {CRecipient{fresh, funding_amount}}, /*change_pos=*/std::nullopt, coin_control)};
    BOOST_REQUIRE_MESSAGE(created, util::ErrorString(created).original);
    const CTransaction& tx{*created->tx};
    BOOST_REQUIRE_EQUAL(tx.vin.size(), 1U);
    BOOST_CHECK(tx.vin[0].prevout == funding_outpoint);
    BOOST_REQUIRE_EQUAL(tx.vin[0].scriptWitness.stack.size(), 1U);
    BOOST_CHECK_EQUAL(tx.vin[0].scriptWitness.stack[0].size(), SLHDSA_SIGNATURE_SIZE);
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{CTxOut{funding_amount, funding_script}});
    ScriptError serror;
    BOOST_CHECK(VerifyScript(tx.vin[0].scriptSig, funding_script, &tx.vin[0].scriptWitness, STANDARD_SCRIPT_VERIFY_FLAGS,
                             TransactionSignatureChecker{&tx, 0, funding_amount, txdata, MissingDataBehavior::FAIL}, &serror));
    BOOST_CHECK_EQUAL(serror, SCRIPT_ERR_OK);
}

namespace {
//! Sets TxPowSecondsPerCycle() for one case: sandbox's graph needs no estimate, so it is zero there.
struct SecondsPerCycleForTesting {
    explicit SecondsPerCycleForTesting(int64_t seconds) { SetTxPowSecondsPerCycleForTesting(seconds); }
    ~SecondsPerCycleForTesting() { SetTxPowSecondsPerCycleForTesting(std::nullopt); }
};

//! A v2 coin of the vault's own, confirmed. A secp256k1 coin can never be spent (D8, F-726), so the
//! checks below have no secp256k1 arm.
COutPoint FundV2Coin(ListCoinsTestingSetup& setup)
{
    CVault& vault{*setup.vault};
    const CTxDestination v2_dest{*Assert(vault.GetNewDestination(OutputType::SLHDSA, ""))};
    const CScript v2_script{GetScriptForDestination(v2_dest)};
    setup.AddTx(CRecipient{v2_dest, COIN});
    LOCK(vault.cs_vault);
    const std::vector<COutPoint> v2{OutputsTo(vault, v2_script)};
    BOOST_REQUIRE_EQUAL(v2.size(), 1U);
    return v2[0];
}

util::Result<CreatedTransactionResult> SpendOne(CVault& vault, const COutPoint& coin, bool sign = true, bool signs_after_proof = false)
{
    CCoinControl coin_control;
    coin_control.m_allow_other_inputs = false;
    coin_control.m_signs_after_proof = signs_after_proof;
    coin_control.Select(coin);
    const CTxDestination to{WitnessV2SLHDSA{uint256::ONE}};
    return CreateTransaction(vault, {CRecipient{to, COIN / 2}}, /*change_pos=*/std::nullopt, coin_control, sign);
}

void SetRelockIn(CVault& vault, int64_t seconds)
{
    LOCK(vault.cs_vault);
    vault.nRelockTime = seconds == 0 ? 0 : TicksSinceEpoch<std::chrono::seconds>(NodeClock::now()) + seconds;
}

constexpr std::string_view LOCKS_AGAIN{"The vault locks again in "};
} // namespace

// F-623: every spend the vault signs is proved first and signed second, whatever its inputs. A grind
// that outlives a timed unlock (vaultpassphrase) ends with the vault locked and the work lost, hours of
// it on mainnet, so the vault refuses to start one: at the boundary, the remaining unlock must be at
// least the expected grind. Both numbers are in the message.
BOOST_FIXTURE_TEST_CASE(timed_unlock_must_outlast_the_proof_boundary, AllotmentListCoinsSetup)
{
    const COutPoint v2_coin{FundV2Coin(*this)};
    BOOST_REQUIRE(vault->EncryptVault(SecureString{"test"}));
    BOOST_REQUIRE(vault->Unlock(SecureString{"test"}));
    const SecondsPerCycleForTesting per_cycle{600};
    SetMockTime(GetTime<std::chrono::seconds>() + std::chrono::seconds{1});

    constexpr uint64_t bytes{300'000};
    const int anchor{*Assert(TxPowAnchorHeight(*vault))};
    const uint64_t cycles{ExpectedTxPowCycles(vault->chain().txPowTarget(anchor, bytes, /*nout=*/1, /*nin=*/1))};
    // Big enough that minutes and seconds both show.
    BOOST_REQUIRE_GT(cycles, 1U);
    const int64_t expected{static_cast<int64_t>(cycles) * 600};

    LOCK(vault->cs_vault);
    const int64_t now{TicksSinceEpoch<std::chrono::seconds>(NodeClock::now())};
    const auto duration{[](int64_t s) {
        const auto unit{[](int64_t n, const char* name) { return strprintf("%d %s%s", n, name, n == 1 ? "" : "s"); }};
        if (s < 60) return unit(s, "second");
        if (s < 3600) return unit(s / 60, "minute") + (s % 60 ? " " + unit(s % 60, "second") : "");
        return unit(s / 3600, "hour") + ((s % 3600) / 60 ? " " + unit((s % 3600) / 60, "minute") : "");
    }};
    for (const COutPoint& coin : {v2_coin}) {
        CMutableTransaction tx;
        tx.vin.emplace_back(coin);
        tx.vout.emplace_back(COIN, GetScriptForDestination(WitnessV2SLHDSA{uint256::ONE}));
        vault->nRelockTime = now + expected - 1;
        const auto refused{CheckUnlockOutlastsProof(*vault, tx, bytes, anchor)};
        BOOST_REQUIRE(refused);
        BOOST_CHECK_EQUAL(refused->original, strprintf("The vault locks again in %s, but proving this transfer is expected to take about %s. Unlock the vault for longer, then try again.",
                                                       duration(expected - 1), duration(expected)));
        vault->nRelockTime = now + expected;
        BOOST_CHECK(!CheckUnlockOutlastsProof(*vault, tx, bytes, anchor));

        // Unlocked without a timer: nothing runs out.
        vault->nRelockTime = 0;
        BOOST_CHECK(!CheckUnlockOutlastsProof(*vault, tx, bytes, anchor));
    }
    SetMockTime(std::chrono::seconds{0});
}

// The same check, on the paths that grind and then sign: CreateTransaction signing itself (sendtoaddress,
// the desktop), and CreateTransaction for a caller that signs right after (send). An unencrypted vault, one unlocked without a timer, one whose unlock outlasts the
// grind and a spend that nobody signs right after it (a funded PSQT) go ahead.
BOOST_FIXTURE_TEST_CASE(timed_unlock_must_outlast_the_proof_create_transaction, AllotmentListCoinsSetup)
{
    const COutPoint v2_coin{FundV2Coin(*this)};
    // Each cycle a week: no unlock below outlasts this grind except the one set to. The clock
    // stands still, so the time left is exactly what was set.
    const SecondsPerCycleForTesting per_cycle{7 * 24 * 3600};
    SetMockTime(GetTime<std::chrono::seconds>() + std::chrono::seconds{1});

    // Unencrypted: there is no unlock to run out, whatever the timer field says.
    SetRelockIn(*vault, 60);
    {
        const auto res{SpendOne(*vault, v2_coin)};
        BOOST_CHECK_MESSAGE(res, util::ErrorString(res).original);
    }

    BOOST_REQUIRE(vault->EncryptVault(SecureString{"test"}));
    BOOST_REQUIRE(vault->Unlock(SecureString{"test"}));

    SetRelockIn(*vault, 60);
    for (const auto& [coin, sign] : {std::pair{v2_coin, true}, std::pair{v2_coin, false}}) {
        const auto res{SpendOne(*vault, coin, sign, /*signs_after_proof=*/!sign)};
        BOOST_REQUIRE(!res);
        const std::string error{util::ErrorString(res).original};
        BOOST_CHECK_MESSAGE(error.starts_with(std::string{LOCKS_AGAIN} + "1 minute, but proving this transfer is expected to take about "), error);
        // Whole weeks: a number of hours.
        BOOST_CHECK_MESSAGE(error.ends_with(" hours. Unlock the vault for longer, then try again."), error);
        BOOST_CHECK(!vault->IsLocked());
    }

    // Nobody signs after the grind: a funded PSQT is signed later, by whoever holds it.
    for (const COutPoint& coin : {v2_coin}) {
        const auto res{SpendOne(*vault, coin, /*sign=*/false)};
        BOOST_CHECK_MESSAGE(res, util::ErrorString(res).original);
    }
    // Long enough: a thousand years.
    SetRelockIn(*vault, int64_t{1000} * 365 * 24 * 3600);
    for (const COutPoint& coin : {v2_coin}) {
        const auto res{SpendOne(*vault, coin)};
        BOOST_CHECK_MESSAGE(res, util::ErrorString(res).original);
    }
    // No timer.
    SetRelockIn(*vault, 0);
    {
        const auto res{SpendOne(*vault, v2_coin)};
        BOOST_REQUIRE_MESSAGE(res, util::ErrorString(res).original);
        BOOST_REQUIRE_EQUAL(res->tx->vin.size(), 1U);
        BOOST_CHECK_EQUAL(res->tx->vin[0].scriptWitness.stack.at(0).size(), SLHDSA_SIGNATURE_SIZE);
    }
    SetMockTime(std::chrono::seconds{0});
}

// The same check on sendall, which builds its own body and proves and signs it in FinishTransaction:
// refused when the unlock runs out first, and made when it does not.
BOOST_FIXTURE_TEST_CASE(timed_unlock_must_outlast_the_proof_sendall, AllotmentListCoinsSetup)
{
    const COutPoint v2_coin{FundV2Coin(*this)};
    BOOST_REQUIRE(vault->EncryptVault(SecureString{"test"}));
    BOOST_REQUIRE(vault->Unlock(SecureString{"test"}));
    const SecondsPerCycleForTesting per_cycle{7 * 24 * 3600};
    SetMockTime(GetTime<std::chrono::seconds>() + std::chrono::seconds{1});

    VaultContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    // Not owned here: the fixture destroys the vault.
    const std::shared_ptr<CVault> shared{vault.get(), [](CVault*) {}};
    BOOST_REQUIRE(AddVault(context, shared));
    const auto call_sendall{[&](const COutPoint& coin) -> std::optional<std::string> {
        JSONRPCRequest request;
        request.context = &context;
        request.mode = JSONRPCRequest::EXECUTE;
        UniValue recipients{UniValue::VARR};
        recipients.push_back(EncodeDestination(WitnessV2SLHDSA{uint256::ONE}));
        UniValue input{UniValue::VOBJ};
        input.pushKV("txid", coin.hash.GetHex());
        input.pushKV("vout", static_cast<int>(coin.n));
        UniValue inputs{UniValue::VARR};
        inputs.push_back(std::move(input));
        UniValue options{UniValue::VOBJ};
        options.pushKV("inputs", std::move(inputs));
        options.pushKV("add_to_vault", false);
        request.params = UniValue{UniValue::VARR};
        request.params.push_back(std::move(recipients));
        request.params.push_back(std::move(options));
        try {
            const UniValue result{sendall().HandleRequest(request)};
            BOOST_CHECK(result["complete"].get_bool());
            return std::nullopt;
        } catch (const UniValue& error) {
            return error["message"].get_str();
        }
    }};

    SetRelockIn(*vault, 60);
    for (const COutPoint& coin : {v2_coin}) {
        const auto error{call_sendall(coin)};
        BOOST_REQUIRE(error);
        BOOST_CHECK_MESSAGE(error->starts_with(std::string{LOCKS_AGAIN} + "1 minute, but proving this transfer is expected to take about "), *error);
        BOOST_CHECK_MESSAGE(error->ends_with(" hours. Unlock the vault for longer, then try again."), *error);
    }
    SetRelockIn(*vault, int64_t{1000} * 365 * 24 * 3600);
    for (const COutPoint& coin : {v2_coin}) {
        const auto error{call_sendall(coin)};
        BOOST_CHECK_MESSAGE(!error, error.value_or(""));
    }
    WITH_LOCK(context.vaults_mutex, context.vaults.clear());
    SetMockTime(std::chrono::seconds{0});
}

BOOST_FIXTURE_TEST_CASE(unconfirmed_delegated_output_is_not_pending, AllotmentListCoinsSetup)
{
    constexpr CAmount funding_amount{COIN / 4};
    auto record{vault->RecordAgentAllotmentSetup("pending-agent", COIN, COIN / 2)};
    BOOST_REQUIRE(record);
    const CTxDestination funding_dest{DecodeDestination(record->funding_address)};
    BOOST_REQUIRE(IsValidDestination(funding_dest));
    const CScript funding_script{GetScriptForDestination(funding_dest)};

    CTransactionRef tx;
    {
        CCoinControl dummy;
        auto res = CreateTransaction(*vault, {CRecipient{funding_dest, funding_amount}}, /*change_pos=*/std::nullopt, dummy);
        BOOST_REQUIRE_MESSAGE(res, util::ErrorString(res).original);
        tx = res->tx;
    }
    vault->CommitTransaction(tx, {}, {});

    LOCK(vault->cs_vault);
    CVaultTx& wtx{vault->mapVault.at(tx->GetHash())};
    std::optional<COutPoint> funding_outpoint;
    for (unsigned int i = 0; i < tx->vout.size(); ++i) {
        if (tx->vout[i].scriptPubKey == funding_script) funding_outpoint = COutPoint{tx->GetHash(), i};
    }
    BOOST_REQUIRE(funding_outpoint);
    // The output was locked as it arrived. Unlock it to measure the balance without the lock.
    BOOST_REQUIRE(vault->IsLockedCoin(*funding_outpoint));
    BOOST_REQUIRE(vault->UnlockCoin(*funding_outpoint));
    // Kept: saved, not accepted by the node, so untrusted and counted as pending.
    wtx.m_state = TxStateInactive{};
    wtx.MarkDirty();
    const Balance before{GetBalance(*vault)};
    BOOST_REQUIRE_GE(before.m_mine_untrusted_pending, funding_amount);

    // The lock on arrival is what makes a confirmed output delegated.
    BOOST_REQUIRE(vault->LockCoin(*funding_outpoint));
    wtx.MarkDirty();

    const Balance after{GetBalance(*vault)};
    BOOST_CHECK_EQUAL(after.m_mine_untrusted_pending, before.m_mine_untrusted_pending - funding_amount);
    BOOST_CHECK_EQUAL(after.m_mine_delegated, 0);
    BOOST_CHECK_EQUAL(after.m_mine_trusted, before.m_mine_trusted);
}

BOOST_FIXTURE_TEST_CASE(vault_disableprivkeys, TestChain100Setup)
{
    const std::shared_ptr<CVault> vault = std::make_shared<CVault>(m_node.chain.get(), "", CreateMockableVaultDatabase());
    LOCK(vault->cs_vault);
    vault->SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
    vault->SetMinVersion();
    vault->SetVaultFlag(VAULT_FLAG_DISABLE_PRIVATE_KEYS);
    BOOST_CHECK(!vault->GetNewDestination(OutputType::SLHDSA, ""));
}

bool malformed_descriptor(std::ios_base::failure e)
{
    std::string s(e.what());
    return s.find("Missing checksum") != std::string::npos;
}

BOOST_FIXTURE_TEST_CASE(vault_descriptor_test, BasicTestingSetup)
{
    std::vector<unsigned char> malformed_record;
    VectorWriter vw{malformed_record, 0};
    vw << std::string("notadescriptor");
    vw << uint64_t{0};
    vw << int32_t{0};
    vw << int32_t{0};
    vw << int32_t{1};

    SpanReader vr{malformed_record};
    VaultDescriptor w_desc;
    BOOST_CHECK_EXCEPTION(vr >> w_desc, std::ios_base::failure, malformed_descriptor);
}

//! Test CVault::Create() and its behavior handling potential race
//! conditions if it's called the same time an incoming transaction shows up in
//! the relaypool or a new block.
//!
//! It isn't possible to verify there aren't race condition in every case, so
//! this test just checks two specific cases and ensures that timing of
//! notifications in these cases doesn't prevent the vault from detecting
//! transactions.
//!
//! In the first case, block and relaypool transactions are created before the
//! vault is loaded, but notifications about these transactions are delayed
//! until after it is loaded. The notifications are superfluous in this case, so
//! the test verifies the transactions are detected before they arrive.
//!
//! In the second case, block and relaypool transactions are created after the
//! vault rescan and notifications are immediately synced, to verify the vault
//! must already have a handler in place for them, and there's no gap after
//! rescanning where new transactions in new blocks could be lost.
BOOST_FIXTURE_TEST_CASE(CreateVault, VaultTxPowTestSetup)
{
    m_args.ForceSetArg("-unsafesqlitesync", "1");
    // Create new vault with known key and unload it.
    VaultContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    auto vault = TestLoadVault(context);
    CKey key = GenerateRandomKey();
    AddKey(*vault, key);
    // Outputs are witness v2 from the post-quantum fork (D8): the vault's coins pay key_pq.
    const pq_test::PQKey key_pq{pq_test::MakePQKey(/*tweak=*/3)};
    AddPQKey(*vault, key_pq);
    TestUnloadVault(std::move(vault));


    // Add log hook to detect AddToVault events from rescans, blockConnected,
    // and transactionAddedToRelayPool notifications
    int addtx_count = 0;
    DebugLogHelper addtx_counter("saved tx=", [&](const std::string* s) {
        if (s && s->find(" vault=default") != std::string::npos) ++addtx_count;
        return false;
    });


    bool rescan_completed = false;
    DebugLogHelper rescan_check("rescanned ok=1", [&](const std::string* s) {
        if (s && s->find(" vault=default") != std::string::npos) rescan_completed = true;
        return false;
    });


    // Block the queue to prevent the vault receiving blockConnected and
    // transactionAddedToRelayPool notifications, and create block and relaypool
    // transactions paying to the vault
    std::promise<void> promise;
    m_node.validation_signals->CallFunctionInValidationInterfaceQueue([&promise] {
        promise.get_future().wait();
    });
    std::string error;
    // Outputs are witness v2 or OP_RETURN from the post-quantum fork (D8), so the block and
    // relay-pool transactions pay key_pq's witness v2 script.
    m_coinbase_txns.push_back(CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey)).vtx[0]);
    auto block_tx = ProvenV2Spend(*m_coinbase_txns[0], 0, pq_test::V2Script(key_pq));
    m_coinbase_txns.push_back(CreateAndProcessBlock({block_tx}, pq_test::V2Script(coinbasePQKey)).vtx[0]);
    auto relaypool_tx = ProvenV2Spend(*m_coinbase_txns[1], 0, pq_test::V2Script(key_pq));
    BOOST_CHECK_EQUAL(m_node.chain->broadcastTransaction(MakeTransactionRef(relaypool_tx), false, error), node::TransactionError::OK);


    // Reload vault and make sure new transactions are detected despite events
    // being blocked
    // Loading will also ask for current relaypool transactions
    vault = TestLoadVault(context);
    BOOST_CHECK(rescan_completed);
    // AddToVault events for block_tx and relaypool_tx (x2)
    BOOST_CHECK_EQUAL(addtx_count, 3);
    {
        LOCK(vault->cs_vault);
        BOOST_CHECK_EQUAL(vault->mapVault.count(block_tx.GetHash()), 1U);
        BOOST_CHECK_EQUAL(vault->mapVault.count(relaypool_tx.GetHash()), 1U);
    }


    // Unblock notification queue and make sure stale blockConnected and
    // transactionAddedToRelayPool events are processed
    promise.set_value();
    m_node.validation_signals->SyncWithValidationInterfaceQueue();
    // AddToVault events for block_tx and relaypool_tx events are counted a
    // second time as the notification queue is processed
    BOOST_CHECK_EQUAL(addtx_count, 5);


    TestUnloadVault(std::move(vault));


    // Load vault again, this time creating new block and relaypool transactions
    // paying to the vault as the vault finishes loading and syncing the
    // queue so the events have to be handled immediately. Releasing the vault
    // lock during the sync is a little artificial but is needed to avoid a
    // deadlock during the sync and simulates a new block notification happening
    // as soon as possible.
    addtx_count = 0;
    auto handler = HandleLoadVault(context, [&](std::unique_ptr<interfaces::Vault> vault) {
        BOOST_CHECK(rescan_completed);
        m_coinbase_txns.push_back(CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey)).vtx[0]);
        block_tx = ProvenV2Spend(*m_coinbase_txns[2], 0, pq_test::V2Script(key_pq));
        m_coinbase_txns.push_back(CreateAndProcessBlock({block_tx}, pq_test::V2Script(coinbasePQKey)).vtx[0]);
        relaypool_tx = ProvenV2Spend(*m_coinbase_txns[3], 0, pq_test::V2Script(key_pq));
        BOOST_CHECK_EQUAL(m_node.chain->broadcastTransaction(MakeTransactionRef(relaypool_tx), false, error), node::TransactionError::OK);
        m_node.validation_signals->SyncWithValidationInterfaceQueue();
    });
    vault = TestLoadVault(context);
    // Since relaypool transactions are requested at the end of loading, there will
    // be 2 additional AddToVault calls, one from the previous test, and a duplicate for relaypool_tx
    BOOST_CHECK_EQUAL(addtx_count, 2 + 2);
    {
        LOCK(vault->cs_vault);
        BOOST_CHECK_EQUAL(vault->mapVault.count(block_tx.GetHash()), 1U);
        BOOST_CHECK_EQUAL(vault->mapVault.count(relaypool_tx.GetHash()), 1U);
    }


    TestUnloadVault(std::move(vault));
}

BOOST_FIXTURE_TEST_CASE(CreateVaultWithoutChain, BasicTestingSetup)
{
    VaultContext context;
    context.args = &m_args;
    auto vault = TestLoadVault(context);
    BOOST_CHECK(vault);
    WaitForDeleteVault(std::move(vault));
}

/**
 * A vault that files a descriptor under the wrong address type must say so.
 *
 * The active-ScriptPubKeyMan record stores the type as a raw ordinal. If a
 * corrupt registration files a manager under a different type, destination
 * generation must return a useful error instead of throwing through the GUI.
 */
BOOST_FIXTURE_TEST_CASE(get_new_destination_reports_a_misfiled_descriptor, TestingSetup)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    {
        LOCK(vault.cs_vault);
        vault.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
        vault.SetupDescriptorScriptPubKeyMans();
    }

    // A new vault has no wpkh() descriptor (F-726); import one to misfile.
    AddActiveSecpDescriptor(vault, "wpkh", OutputType::BECH32, /*internal=*/false);

    // Sanity: as set up, both managers serve their own addresses. (The vault itself refuses
    // bech32 addresses, D8, so the wpkh() manager is asked directly.)
    BOOST_REQUIRE(vault.GetNewDestination(OutputType::SLHDSA, ""));
    ScriptPubKeyMan* bech32{vault.GetScriptPubKeyMan(OutputType::BECH32, /*internal=*/false)};
    BOOST_REQUIRE(bech32);
    BOOST_REQUIRE(bech32->GetNewDestination(OutputType::BECH32));
    // Re-file it under SLHDSA, the one type the vault hands out, to model a corrupt active-manager registration.
    WITH_LOCK(vault.cs_vault, vault.LoadActiveScriptPubKeyMan(bech32->GetID(), OutputType::SLHDSA, /*internal=*/false));

    const auto misfiled{vault.GetNewDestination(OutputType::SLHDSA, "")};
    BOOST_CHECK(!misfiled);
    // The message has to name both types because "inconsistent" alone does not
    // identify the damaged registration.
    const std::string message{util::ErrorString(misfiled).original};
    BOOST_CHECK_NE(message.find("slhdsa"), std::string::npos);
    BOOST_CHECK_NE(message.find("bech32"), std::string::npos);
    BOOST_CHECK_NE(message.find("numbered address types differently"), std::string::npos);
}

/**
 * D5: Taproot outputs show their key on the chain, so the vault never picks Taproot
 * unasked. A new vault gets no tr() descriptor (F-726: it gets slh() only). F-677: nor
 * does it make Taproot when asked (see taproot_is_never_created).
 */
BOOST_FIXTURE_TEST_CASE(taproot_is_never_a_default, TestingSetup)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    {
        LOCK(vault.cs_vault);
        vault.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
        vault.SetupDescriptorScriptPubKeyMans();
    }

    for (bool internal : {false, true}) {
        BOOST_CHECK(vault.GetScriptPubKeyMan(OutputType::SLHDSA, internal));
    }
    for (const auto* spkm : vault.GetAllScriptPubKeyMans()) {
        const auto* desc_spkm{dynamic_cast<const DescriptorScriptPubKeyMan*>(spkm)};
        BOOST_REQUIRE(desc_spkm);
        BOOST_CHECK(!WITH_LOCK(desc_spkm->cs_desc_man, return desc_spkm->GetVaultDescriptor().descriptor->ToString()).starts_with("tr("));
    }
    BOOST_CHECK(vault.GetDefaultAddressType() == OutputType::SLHDSA);
}

//! Whether the vault file holds a record whose serialized key starts with these fields.
template <typename... Args>
static bool HasRecordWithPrefix(CVault& vault, const Args&... args)
{
    DataStream prefix;
    SerializeMany(prefix, args...);
    const auto bytes{MakeUCharSpan(prefix)};
    for (const auto& [key, value] : GetMockableDatabase(vault).m_records) {
        if (key.size() >= bytes.size() && std::equal(bytes.begin(), bytes.end(), UCharCast(key.data()))) return true;
    }
    return false;
}

/**
 * F-726 (owner ruling 2026-12-21): a vault made before D5 holds tr() descriptors next to its
 * pkh() and wpkh() ones, with no outputs. This build has no tr(): the vault drops each tr()
 * record on load, recognised by its text, together with its key and cache records and its
 * active-manager records, and keeps everything else.
 */
BOOST_FIXTURE_TEST_CASE(tr_descriptor_records_are_dropped_on_load, TestingSetup)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    {
        LOCK(vault.cs_vault);
        vault.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
        vault.SetupDescriptorScriptPubKeyMans();
    }
    for (const bool internal : {false, true}) {
        AddActiveSecpDescriptor(vault, "pkh", OutputType::BASE58, internal);
        AddActiveSecpDescriptor(vault, "wpkh", OutputType::BECH32, internal);
    }

    // The tr() records, as a build before F-726 wrote them for the receive and change chains:
    // the descriptor, a key, a cache entry, and the active-manager record under stored type 2.
    CExtKey master;
    const std::vector<unsigned char> seed(32, 0x86);
    master.SetSeed(MakeByteSpan(seed));
    const CPubKey pubkey{master.key.GetPubKey()};
    std::vector<uint256> tr_ids;
    {
        auto batch{GetMockableDatabase(vault).MakeBatch()};
        for (const bool internal : {false, true}) {
            const std::string body{"tr(" + EncodeExtPubKey(master.Neuter()) + "/86h/0h/0h/" + (internal ? "1" : "0") + "/*)"};
            const std::string text{body + "#" + GetDescriptorChecksum(body)};
            const uint256 id{Hash(text)};
            tr_ids.push_back(id);
            BOOST_REQUIRE(batch->Write(std::make_pair(DBKeys::VAULTDESCRIPTOR, id),
                                       std::make_pair(text, std::make_pair(uint64_t{1}, std::make_pair(int32_t{0}, std::make_pair(int32_t{0}, int32_t{1}))))));
            BOOST_REQUIRE(batch->Write(std::make_pair(DBKeys::VAULTDESCRIPTORKEY, std::make_pair(id, pubkey)),
                                       std::make_pair(CPrivKey{}, uint256{})));
            BOOST_REQUIRE(batch->Write(std::make_pair(std::string{"vaultdescriptorcache"}, std::make_pair(id, uint32_t{0})),
                                       std::vector<unsigned char>(BIP32_EXTKEY_SIZE)));
            BOOST_REQUIRE(batch->Write(std::make_pair(internal ? DBKeys::ACTIVEINTERNALSPK : DBKeys::ACTIVEEXTERNALSPK, uint8_t{2}), id));
        }
    }

    CVault reloaded(m_node.chain.get(), "", DuplicateMockDatabase(vault.GetDatabase()));
    BOOST_REQUIRE_EQUAL(reloaded.LoadVault(), DBErrors::LOAD_OK);
    for (const uint256& id : tr_ids) {
        BOOST_CHECK(!HasRecordWithPrefix(reloaded, DBKeys::VAULTDESCRIPTOR, id));
        BOOST_CHECK(!HasRecordWithPrefix(reloaded, DBKeys::VAULTDESCRIPTORKEY, id));
        BOOST_CHECK(!HasRecordWithPrefix(reloaded, std::string{"vaultdescriptorcache"}, id));
    }
    for (const bool internal : {false, true}) {
        BOOST_CHECK(!HasRecordWithPrefix(reloaded, internal ? DBKeys::ACTIVEINTERNALSPK : DBKeys::ACTIVEEXTERNALSPK, uint8_t{2}));
        // Everything else stays: the pkh(), wpkh() and slh() managers, still active.
        BOOST_CHECK(reloaded.GetScriptPubKeyMan(OutputType::BASE58, internal));
        BOOST_CHECK(reloaded.GetScriptPubKeyMan(OutputType::BECH32, internal));
        BOOST_CHECK(reloaded.GetScriptPubKeyMan(OutputType::SLHDSA, internal));
    }
    BOOST_CHECK_EQUAL(reloaded.GetAllScriptPubKeyMans().size(), vault.GetAllScriptPubKeyMans().size());
    for (const auto* spkm : reloaded.GetAllScriptPubKeyMans()) {
        const auto* desc_spkm{dynamic_cast<const DescriptorScriptPubKeyMan*>(spkm)};
        BOOST_REQUIRE(desc_spkm);
        BOOST_CHECK(!WITH_LOCK(desc_spkm->cs_desc_man, return desc_spkm->GetVaultDescriptor().descriptor->ToString()).starts_with("tr("));
    }
    BOOST_CHECK(reloaded.GetNewDestination(OutputType::SLHDSA, ""));

    // The next load has nothing left to drop.
    CVault again(m_node.chain.get(), "", DuplicateMockDatabase(reloaded.GetDatabase()));
    BOOST_REQUIRE_EQUAL(again.LoadVault(), DBErrors::LOAD_OK);
    BOOST_CHECK_EQUAL(again.GetAllScriptPubKeyMans().size(), vault.GetAllScriptPubKeyMans().size());
}

BOOST_FIXTURE_TEST_CASE(RemoveTxs, VaultTxPowTestSetup)
{
    m_args.ForceSetArg("-unsafesqlitesync", "1");
    VaultContext context;
    context.args = &m_args;
    context.chain = m_node.chain.get();
    auto vault = TestLoadVault(context);
    CKey key = GenerateRandomKey();
    AddKey(*vault, key);
    // Outputs are witness v2 from the post-quantum fork (D8): the vault's coins pay key_pq.
    const pq_test::PQKey key_pq{pq_test::MakePQKey(/*tweak=*/3)};
    AddPQKey(*vault, key_pq);

    std::string error;
    m_coinbase_txns.push_back(CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey)).vtx[0]);
    auto block_tx = ProvenV2Spend(*m_coinbase_txns[0], 0, pq_test::V2Script(key_pq));
    CreateAndProcessBlock({block_tx}, pq_test::V2Script(coinbasePQKey));

    m_node.validation_signals->SyncWithValidationInterfaceQueue();

    {
        auto block_hash = block_tx.GetHash();
        auto prev_tx = m_coinbase_txns[0];

        LOCK(vault->cs_vault);
        BOOST_CHECK(vault->HasVaultSpend(prev_tx));
        BOOST_CHECK_EQUAL(vault->mapVault.count(block_hash), 1u);

        std::vector<Txid> vHashIn{block_hash};
        BOOST_CHECK(vault->RemoveTxs(vHashIn));

        BOOST_CHECK(!vault->HasVaultSpend(prev_tx));
        BOOST_CHECK_EQUAL(vault->mapVault.count(block_hash), 0u);
    }

    TestUnloadVault(std::move(vault));
}

BOOST_FIXTURE_TEST_CASE(abandon_leaves_an_unresolved_descendant, TestChain100Setup)
{
    // S0195-A-08: AbandonTransaction refuses a transaction whose stored block
    // reference is unresolved; a descendant in that state must not be abandoned
    // through its parent either. Mutation: drop the isBlockUnresolved() guard in
    // try_updating_state; the child is then marked abandoned.
    CVault vault{m_node.chain.get(), "", CreateMockableVaultDatabase()};
    CMutableTransaction parent;
    parent.vin.emplace_back(Txid::FromUint256(m_rng.rand256()), 0);
    parent.vout.emplace_back(COIN, GetScriptForDestination(PKHash(coinbaseKey.GetPubKey())));
    const CTransactionRef parent_tx{MakeTransactionRef(std::move(parent))};
    CMutableTransaction child;
    child.vin.emplace_back(parent_tx->GetHash(), 0);
    child.vout.emplace_back(COIN, GetScriptForDestination(PKHash(coinbaseKey.GetPubKey())));
    const CTransactionRef child_tx{MakeTransactionRef(std::move(child))};
    LOCK(vault.cs_vault);
    BOOST_REQUIRE(vault.AddToVault(parent_tx, TxStateInactive{}));
    BOOST_REQUIRE(vault.AddToVault(child_tx, TxStateInactive{}));
    vault.mapVault.at(child_tx->GetHash()).m_state = TxStateBlockUnresolved{m_rng.rand256(), 0};
    BOOST_REQUIRE(vault.AbandonTransaction(parent_tx->GetHash()));
    BOOST_CHECK(vault.mapVault.at(parent_tx->GetHash()).isAbandoned());
    BOOST_CHECK(vault.mapVault.at(child_tx->GetHash()).isBlockUnresolved());
}

BOOST_FIXTURE_TEST_CASE(remove_txs_keeps_a_conflicting_spend, TestChain100Setup)
{
    // S0195-A-07: removing one of two transactions that spend the same outpoint
    // must leave the other's spend record. Mutation: erase by outpoint again;
    // the outpoint then reads as unspent.
    CVault vault{m_node.chain.get(), "", CreateMockableVaultDatabase()};
    const COutPoint shared{Txid::FromUint256(m_rng.rand256()), 0};
    std::vector<Txid> txids;
    for (int i = 0; i < 2; ++i) {
        CMutableTransaction mtx;
        mtx.vin.emplace_back(shared);
        mtx.vout.emplace_back(COIN + i, GetScriptForDestination(PKHash(coinbaseKey.GetPubKey())));
        const CTransactionRef tx{MakeTransactionRef(std::move(mtx))};
        BOOST_REQUIRE(WITH_LOCK(vault.cs_vault, return vault.AddToVault(tx, TxStateInactive{})));
        txids.push_back(tx->GetHash());
    }
    LOCK(vault.cs_vault);
    BOOST_REQUIRE(vault.IsSpent(shared));
    std::vector<Txid> remove{txids[0]};
    BOOST_REQUIRE(vault.RemoveTxs(remove));
    BOOST_CHECK_EQUAL(vault.mapVault.count(txids[0]), 0u);
    BOOST_CHECK(vault.IsSpent(shared));
}

/**
 * Checks a vault invalid state where the inputs (prev-txs) of a new arriving transaction are not marked dirty,
 * while the transaction that spends them exist inside the in-memory vault tx map (not stored on db due a db write failure).
 */
BOOST_FIXTURE_TEST_CASE(vault_sync_tx_invalid_state_test, TestingSetup)
{
    CVault vault(m_node.chain.get(), "", CreateMockableVaultDatabase());
    {
        LOCK(vault.cs_vault);
        vault.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
        vault.SetupDescriptorScriptPubKeyMans();
    }

    // Add tx to vault
    const auto op_dest{*Assert(vault.GetNewDestination(OutputType::SLHDSA, ""))};

    CMutableTransaction mtx;
    mtx.vout.emplace_back(COIN, GetScriptForDestination(op_dest));
    mtx.vin.emplace_back(Txid::FromUint256(m_rng.rand256()), 0);
    const auto& tx_id_to_spend = vault.AddToVault(MakeTransactionRef(mtx), TxStateInRelayPool{})->GetHash();

    {
        // Cache and verify available balance for the wtx
        LOCK(vault.cs_vault);
        const CVaultTx* wtx_to_spend = vault.GetVaultTx(tx_id_to_spend);
        BOOST_CHECK_EQUAL(CachedTxGetAvailableCredit(vault, *wtx_to_spend), 1 * COIN);
    }

    // Now the good case:
    // 1) Add a transaction that spends the previously created transaction
    // 2) Verify that the available balance of this new tx and the old one is updated (prev tx is marked dirty)

    mtx.vin.clear();
    mtx.vin.emplace_back(tx_id_to_spend, 0);
    vault.transactionAddedToRelayPool(MakeTransactionRef(mtx));
    const auto good_tx_id{mtx.GetHash()};

    {
        // Verify balance update for the new tx and the old one
        LOCK(vault.cs_vault);
        const CVaultTx* new_wtx = vault.GetVaultTx(good_tx_id);
        BOOST_CHECK_EQUAL(CachedTxGetAvailableCredit(vault, *new_wtx), 1 * COIN);

        // Now the old wtx
        const CVaultTx* wtx_to_spend = vault.GetVaultTx(tx_id_to_spend);
        BOOST_CHECK_EQUAL(CachedTxGetAvailableCredit(vault, *wtx_to_spend), 0 * COIN);
    }

    // Now the bad case:
    // 1) Make db always fail
    // 2) Try to add a transaction that spends the previously created transaction and
    //    verify that we are not moving forward if the vault cannot store it
    GetMockableDatabase(vault).m_pass = false;
    mtx.vin.clear();
    mtx.vin.emplace_back(good_tx_id, 0);
    BOOST_CHECK_EXCEPTION(vault.transactionAddedToRelayPool(MakeTransactionRef(mtx)),
                          std::runtime_error,
                          HasReason("DB error adding transaction to vault, write failed"));
}

BOOST_FIXTURE_TEST_CASE(create_vault_without_chainstate, BasicTestingSetup)
{
    // The GUI's bootstrap screen offers Vault as the primary action and Consensus
    // as optional. Taking it at its word leaves m_node.chainman null while the
    // vault still holds a live Chain pointer, and every Chain method asserts on
    // chainman. Creating a vault in that state must succeed, not abort.
    BOOST_REQUIRE(!m_node.chainman);
    std::unique_ptr<interfaces::Chain> chain = interfaces::MakeChain(m_node);
    BOOST_CHECK(!chain->hasChainstate());
    // Every chain-backed query used by vault startup must fail closed while
    // AppInitMain has not installed a ChainstateManager. A load error should be
    // reported to the user, never converted into an Assert(m_node.chainman).
    BOOST_CHECK(!chain->getHeight());
    BOOST_CHECK(chain->getBlockHash(0).IsNull());
    BOOST_CHECK(chain->getTipLocator().IsNull());
    BOOST_CHECK(!chain->findBlock(uint256::ZERO, interfaces::FoundBlock{}));
    BOOST_CHECK(!chain->haveBlockOnDisk(0));
    BOOST_CHECK(!chain->havePruned());
    BOOST_CHECK(!chain->getPruneHeight());
    BOOST_CHECK(!chain->isReadyToBroadcast());
    BOOST_CHECK(chain->isInitialBlockDownload());

    VaultContext context;
    context.chain = chain.get();
    context.args = &m_args;

    bilingual_str error;
    std::vector<bilingual_str> warnings;
    std::shared_ptr<CVault> vault = CVault::Create(
        context, "", CreateMockableVaultDatabase(), VAULT_FLAG_DESCRIPTORS, error, warnings);

    BOOST_REQUIRE_MESSAGE(vault != nullptr, error.original);
    // No chainstate means no birth locator: the vault must later rescan from
    // genesis. That is the documented cost of creating one before consensus.
    //
    // Asserted through TryGetLastBlockProcessed rather than GetLastBlockHash:
    // the latter asserts m_last_block_processed_height >= 0, which is exactly
    // the condition this test creates, so calling it here aborts on its own
    // precondition instead of measuring anything. The Try form is the accessor
    // for the may-be-absent case, and it is the stronger check -- a null hash
    // recorded against a real height would satisfy "hash is null" but not this.
    int last_height{0};
    uint256 last_hash;
    BOOST_CHECK(!WITH_LOCK(vault->cs_vault,
                           return vault->TryGetLastBlockProcessed(last_height, last_hash)));
}

BOOST_FIXTURE_TEST_CASE(load_confirmed_tx_without_chainstate_keeps_depth_unresolved, BasicTestingSetup)
{
    BOOST_REQUIRE(!m_node.chainman);
    std::unique_ptr<interfaces::Chain> chain = interfaces::MakeChain(m_node);
    BOOST_REQUIRE(!chain->hasChainstate());

    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vin[0].prevout.SetNull();
    coinbase.vout.emplace_back(COIN, CScript() << OP_TRUE);
    CVaultTx stored{MakeTransactionRef(coinbase),
                    TxStateConfirmed{Params().GenesisBlock().GetHash(), /*height=*/0, /*index=*/0}};
    stored.nOrderPos = 0;

    std::unique_ptr<VaultDatabase> database = CreateMockableVaultDatabase();
    BOOST_REQUIRE(VaultBatch(*database).WriteTx(stored));

    CVault vault{chain.get(), "", std::move(database)};
    BOOST_REQUIRE_EQUAL(vault.LoadVault(), DBErrors::LOAD_OK);

    LOCK(vault.cs_vault);
    const CVaultTx* loaded = vault.GetVaultTx(stored.GetHash());
    BOOST_REQUIRE(loaded);
    // A serialized block reference is only a historical claim until an active
    // chain resolves it. It must not enter the confirmed/conflicted variants
    // with their height invariant violated.
    BOOST_REQUIRE(!loaded->state<TxStateConfirmed>());
    BOOST_REQUIRE(!loaded->state<TxStateBlockConflicted>());
    BOOST_CHECK(loaded->isBlockUnresolved());
    BOOST_CHECK(!loaded->isUnconfirmed());
    BOOST_CHECK_EQUAL(TxStateSerializedBlockHash(loaded->m_state), Params().GenesisBlock().GetHash());
    BOOST_CHECK_EQUAL(TxStateSerializedIndex(loaded->m_state), 0);

    // This is the balance path the GUI transaction model takes while opening a
    // startup vault before AppInitMain has installed a chainstate.
    BOOST_CHECK_EQUAL(CachedTxGetCredit(vault, *loaded, ISMINE_SPENDABLE), 0);
    BOOST_CHECK_EQUAL(vault.GetTxDepthInMainChain(*loaded), 0);
    BOOST_CHECK_EQUAL(vault.GetTxBlocksToMaturity(*loaded), COINBASE_MATURITY + 1);
    BOOST_CHECK(!vault.AbandonTransaction(stored.GetHash()));

    vault.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
    auto archive = BuildVaultArchive(vault);
    BOOST_CHECK(!archive);
    BOOST_CHECK_NE(util::ErrorString(archive).original.find("unresolved block confirmations"), std::string::npos);
}

BOOST_FIXTURE_TEST_CASE(load_confirmed_tx_with_chainstate_resolves_stored_block, TestChain100Setup)
{
    BOOST_REQUIRE(m_node.chainman);
    BOOST_REQUIRE(m_node.chain->hasChainstate());

    const CBlockIndex* tip{WITH_LOCK(m_node.chainman->GetMutex(), return m_node.chainman->ActiveChain().Tip())};
    BOOST_REQUIRE(tip);
    CVaultTx stored{m_coinbase_txns.back(),
                    TxStateConfirmed{tip->GetBlockHash(), tip->nHeight, /*index=*/0}};
    stored.nOrderPos = 0;

    std::unique_ptr<VaultDatabase> database = CreateMockableVaultDatabase();
    BOOST_REQUIRE(VaultBatch(*database).WriteTx(stored));

    CVault vault{m_node.chain.get(), "", std::move(database)};
    BOOST_REQUIRE_EQUAL(vault.LoadVault(), DBErrors::LOAD_OK);

    LOCK(vault.cs_vault);
    const CVaultTx* loaded = vault.GetVaultTx(stored.GetHash());
    BOOST_REQUIRE(loaded);
    const TxStateConfirmed* confirmed = loaded->state<TxStateConfirmed>();
    BOOST_REQUIRE(confirmed);
    BOOST_CHECK_EQUAL(confirmed->confirmed_block_hash, tip->GetBlockHash());
    BOOST_CHECK_EQUAL(confirmed->confirmed_block_height, tip->nHeight);
    BOOST_CHECK_EQUAL(confirmed->position_in_block, 0);
}

BOOST_FIXTURE_TEST_CASE(thin_header_tip_refreshes_vault_without_enabling_spends, BasicTestingSetup)
{
    BOOST_REQUIRE(!m_node.chainman);
    std::unique_ptr<interfaces::Chain> chain = interfaces::MakeChain(m_node);
    std::unique_ptr<interfaces::VaultLoader> loader = interfaces::MakeVaultLoader(*chain, m_args);
    VaultContext& context = *loader->context();

    bilingual_str error;
    std::vector<bilingual_str> warnings;
    std::shared_ptr<CVault> vault = CVault::Create(
        context, "", CreateMockableVaultDatabase(), VAULT_FLAG_DESCRIPTORS, error, warnings);
    BOOST_REQUIRE_MESSAGE(vault != nullptr, error.original);
    BOOST_REQUIRE(AddVault(context, vault));

    std::unique_ptr<interfaces::Vault> vault_interface = interfaces::MakeVault(context, vault);
    const CBlockHeader& genesis{Params().GenesisBlock()};
    CMutableTransaction confirmed_tx;
    confirmed_tx.vout.emplace_back(COIN, CScript() << OP_TRUE);
    vault->AddToVault(MakeTransactionRef(confirmed_tx), TxStateConfirmed{genesis.GetHash(), 0, 0});
    BOOST_REQUIRE(loader->setHeaderTip(/*height=*/0, genesis.GetHash(), genesis.GetBlockTime()));

    uint256 refresh_hash;
    interfaces::VaultBalances balances;
    BOOST_CHECK(vault_interface->tryGetBalanceUpdateBlockHash(refresh_hash));
    BOOST_CHECK_EQUAL(refresh_hash, genesis.GetHash());
    BOOST_CHECK(vault_interface->tryGetBalances(balances, refresh_hash));
    BOOST_CHECK_EQUAL(refresh_hash, genesis.GetHash());
    BOOST_CHECK(!vault_interface->canCreateTransactionsNow());
    BOOST_CHECK(!vault_interface->canCreateTransactions());

    interfaces::VaultTxStatus tx_status;
    int num_blocks{-1};
    int64_t block_time{-1};
    interfaces::Chain* context_chain{context.chain};
    context.chain = nullptr;
    BOOST_CHECK(vault_interface->tryGetTxStatus(confirmed_tx.GetHash(), tx_status, num_blocks, block_time));
    context.chain = context_chain;
    BOOST_CHECK_EQUAL(tx_status.depth_in_main_chain, 1);
    BOOST_CHECK_EQUAL(num_blocks, 0);
    BOOST_CHECK_EQUAL(block_time, genesis.GetBlockTime());

    BOOST_CHECK(!loader->setHeaderTip(/*height=*/0, uint256::ONE, genesis.GetBlockTime()));
    BOOST_CHECK(!loader->setHeaderTip(/*height=*/-1, genesis.GetHash(), genesis.GetBlockTime()));

    CVault ahead_vault{chain.get(), "ahead", CreateMockableVaultDatabase()};
    BOOST_REQUIRE_EQUAL(ahead_vault.LoadVault(), DBErrors::LOAD_OK);
    ahead_vault.AddToVault(MakeTransactionRef(confirmed_tx), TxStateConfirmed{uint256::ONE, 1, 0});
    BOOST_CHECK(!WITH_LOCK(ahead_vault.cs_vault, return ahead_vault.ApplyHeaderTip(
        /*block_height=*/0, genesis.GetHash(), genesis.GetBlockTime())));

    BOOST_REQUIRE(RemoveVault(context, vault, /*load_on_start=*/std::nullopt));
    vault_interface.reset();
    WaitForDeleteVault(std::move(vault));
}

//! A vault as an earlier release made it: pkh() and wpkh() descriptors from one seed. A vault no
//! longer makes these (F-726), but one that holds them still loads and tracks their coins, with the
//! -keypool look-ahead the tests below measure.
static void SetupOldDescriptors(CVault& vault) EXCLUSIVE_LOCKS_REQUIRED(vault.cs_vault)
{
    CExtKey master;
    const std::vector<unsigned char> seed(32, 0x31);
    master.SetSeed(MakeByteSpan(seed));
    VaultBatch batch(vault.GetDatabase());
    for (bool internal : {false, true}) {
        for (OutputType type : {OutputType::BASE58, OutputType::BECH32}) {
            vault.SetupDescriptorScriptPubKeyMan(batch, master, type, internal);
        }
    }
}

// F-609: a payment to a receive address far ahead of the keypool's next unused index
// makes the vault record every skipped address in the address book. Each of those used to
// be its own database commit, so a payment at index 999 held the vault for minutes
// (8 fdatasync per address on SQLite). The number of commits must not depend on how far
// ahead the payment is, and the address book must come out the same.
BOOST_FIXTURE_TEST_CASE(far_receive_writes_skipped_addresses_in_one_transaction, TestChain100Setup)
{
    struct Outcome {
        size_t commits;
        size_t skipped;
        size_t book_entries_after_reload;
    };
    const auto run = [&](int index) {
        auto database = CreateMockableVaultDatabase();
        MockableDatabase& mock = dynamic_cast<MockableDatabase&>(*database);
        CVault vault(m_node.chain.get(), "", std::move(database));
        LOCK(vault.cs_vault);
        vault.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
        SetupOldDescriptors(vault);
        auto* spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(vault.GetScriptPubKeyMan(OutputType::BECH32, /*internal=*/false));
        BOOST_REQUIRE(spk_man);

        // The script of keypool index i is the one in the set from i that is not in the set from i + 1.
        const auto script_at = [&](int i) {
            auto from_i = spk_man->GetScriptPubKeys(i);
            const auto after = spk_man->GetScriptPubKeys(i + 1);
            for (const CScript& script : after) from_i.erase(script);
            BOOST_REQUIRE_EQUAL(from_i.size(), 1U);
            return *from_i.begin();
        };
        std::vector<CTxDestination> skipped;
        for (int i = 0; i <= index; ++i) {
            CTxDestination dest;
            BOOST_REQUIRE(ExtractDestination(script_at(i), dest));
            skipped.push_back(dest);
        }
        for (const CTxDestination& dest : skipped) BOOST_REQUIRE(!vault.FindAddressBookEntry(dest));

        CMutableTransaction tx;
        tx.vin.emplace_back(Txid::FromUint256(uint256{7}), 0);
        tx.vout.emplace_back(COIN, script_at(index));

        mock.m_commits = {};
        vault.transactionAddedToRelayPool(MakeTransactionRef(tx));
        const size_t commits = mock.m_commits.Total();

        // Every skipped receive address is in the address book, unlabelled, as a receive address.
        for (const CTxDestination& dest : skipped) {
            const CAddressBookData* entry = vault.FindAddressBookEntry(dest);
            BOOST_REQUIRE(entry);
            BOOST_CHECK(entry->GetLabel() == "");
            BOOST_CHECK(entry->purpose == AddressPurpose::RECEIVE);
        }

        // And the same entries come back from the database.
        CVault reloaded(m_node.chain.get(), "", DuplicateMockDatabase(vault.GetDatabase()));
        BOOST_REQUIRE_EQUAL(reloaded.LoadVault(), DBErrors::LOAD_OK);
        LOCK(reloaded.cs_vault);
        size_t reloaded_entries{0};
        for (const CTxDestination& dest : skipped) {
            const CAddressBookData* entry = reloaded.FindAddressBookEntry(dest);
            BOOST_REQUIRE(entry);
            BOOST_CHECK(entry->GetLabel() == "");
            BOOST_CHECK(entry->purpose == AddressPurpose::RECEIVE);
            ++reloaded_entries;
        }
        return Outcome{commits, skipped.size(), reloaded_entries};
    };

    const Outcome near_ahead = run(100);
    const Outcome far_ahead = run(200);
    BOOST_CHECK_EQUAL(near_ahead.skipped, 101U);
    BOOST_CHECK_EQUAL(far_ahead.skipped, 201U);
    BOOST_CHECK_EQUAL(near_ahead.book_entries_after_reload, near_ahead.skipped);
    BOOST_CHECK_EQUAL(far_ahead.book_entries_after_reload, far_ahead.skipped);
    // 100 more skipped addresses must not cost a single extra commit.
    BOOST_CHECK_EQUAL(far_ahead.commits, near_ahead.commits);
    BOOST_TEST_MESSAGE("commits for 101 skipped: " << near_ahead.commits << ", for 201 skipped: " << far_ahead.commits);
}

// F-721: a transaction paying hundreds of this vault's addresses held block connection for
// over a minute. Every owned output topped its keypool up in a database transaction of its
// own (one SQLite commit, several fdatasync), whether or not anything changed. The number of
// commits must not depend on how many of the vault's outputs one transaction carries, for
// addresses already handed out and for addresses the payment reveals, and the keypool state
// must come back the same from the database.
BOOST_FIXTURE_TEST_CASE(many_owned_outputs_cost_a_fixed_number_of_commits, TestChain100Setup)
{
    struct Outcome {
        size_t commits;
        int32_t next_index;
        int32_t next_index_after_reload;
        int32_t range_end_after_reload;
    };
    // handed_out: the addresses were given out by GetNewDestination before the payment
    // (a payout to a list of fresh receive addresses). Otherwise the payment reveals them,
    // as a restored backup sees them.
    const auto run = [&](int outputs, bool handed_out) {
        auto database = CreateMockableVaultDatabase();
        MockableDatabase& mock = dynamic_cast<MockableDatabase&>(*database);
        CVault vault(m_node.chain.get(), "", std::move(database));
        LOCK(vault.cs_vault);
        vault.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
        SetupOldDescriptors(vault);
        auto* spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(vault.GetScriptPubKeyMan(OutputType::BECH32, /*internal=*/false));
        BOOST_REQUIRE(spk_man);

        std::vector<CScript> scripts;
        if (handed_out) {
            for (int i = 0; i < outputs; ++i) {
                auto dest{spk_man->GetNewDestination(OutputType::BECH32)};
                BOOST_REQUIRE(dest);
                scripts.push_back(GetScriptForDestination(*dest));
            }
        } else {
            const auto script_at = [&](int i) {
                auto from_i = spk_man->GetScriptPubKeys(i);
                const auto after = spk_man->GetScriptPubKeys(i + 1);
                for (const CScript& script : after) from_i.erase(script);
                BOOST_REQUIRE_EQUAL(from_i.size(), 1U);
                return *from_i.begin();
            };
            for (int i = 0; i < outputs; ++i) scripts.push_back(script_at(i));
        }

        CMutableTransaction tx;
        tx.vin.emplace_back(Txid::FromUint256(uint256{7}), 0);
        for (const CScript& script : scripts) tx.vout.emplace_back(COIN, script);

        mock.m_commits = {};
        vault.transactionAddedToRelayPool(MakeTransactionRef(tx));
        const size_t commits = mock.m_commits.Total();
        BOOST_REQUIRE(vault.mapVault.count(tx.GetHash()));
        const int32_t next_index{WITH_LOCK(spk_man->cs_desc_man, return spk_man->GetVaultDescriptor().next_index)};

        CVault reloaded(m_node.chain.get(), "", DuplicateMockDatabase(vault.GetDatabase()));
        BOOST_REQUIRE_EQUAL(reloaded.LoadVault(), DBErrors::LOAD_OK);
        LOCK(reloaded.cs_vault);
        auto* reloaded_spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(reloaded.GetScriptPubKeyMan(OutputType::BECH32, /*internal=*/false));
        BOOST_REQUIRE(reloaded_spk_man);
        const VaultDescriptor reloaded_desc{WITH_LOCK(reloaded_spk_man->cs_desc_man, return reloaded_spk_man->GetVaultDescriptor())};
        return Outcome{commits, next_index, reloaded_desc.next_index, reloaded_desc.range_end};
    };

    for (const bool handed_out : {true, false}) {
        const Outcome few{run(20, handed_out)};
        const Outcome many{run(60, handed_out)};
        BOOST_TEST_MESSAGE("handed_out=" << handed_out << " commits for 20 outputs: " << few.commits << ", for 60: " << many.commits);
        // 40 more owned outputs must not cost a single extra commit.
        BOOST_CHECK_EQUAL(many.commits, few.commits);
        BOOST_CHECK_EQUAL(few.next_index, 20);
        BOOST_CHECK_EQUAL(many.next_index, 60);
        BOOST_CHECK_EQUAL(few.next_index_after_reload, 20);
        BOOST_CHECK_EQUAL(many.next_index_after_reload, 60);
        BOOST_CHECK_EQUAL(few.range_end_after_reload, 20 + DEFAULT_KEYPOOL_SIZE);
        BOOST_CHECK_EQUAL(many.range_end_after_reload, 60 + DEFAULT_KEYPOOL_SIZE);
    }
}

// F-721 keeps this: an output beyond the look-ahead window is found when an earlier output of
// the same transaction moves the window over it, because the keypool tops up as each output is
// marked, not once at the end.
BOOST_FIXTURE_TEST_CASE(earlier_output_widens_window_for_later_output_of_same_tx, TestChain100Setup)
{
    constexpr int64_t keypool{10};
    auto database = CreateMockableVaultDatabase();
    CVault vault(m_node.chain.get(), "", std::move(database));
    vault.m_keypool_size = keypool;
    LOCK(vault.cs_vault);
    vault.SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
    SetupOldDescriptors(vault);
    auto* spk_man = dynamic_cast<DescriptorScriptPubKeyMan*>(vault.GetScriptPubKeyMan(OutputType::BECH32, /*internal=*/false));
    BOOST_REQUIRE(spk_man);

    // Derive the scripts at indexes 8, 17 and 26 from a scratch copy of the same descriptor,
    // so this vault's window (10 wide) only reaches 17 once 8 is marked, and 26 once 17 is.
    const VaultDescriptor desc{WITH_LOCK(spk_man->cs_desc_man, return spk_man->GetVaultDescriptor())};
    const auto script_at = [&](int i) {
        std::vector<CScript> scripts;
        FlatSigningProvider out;
        BOOST_REQUIRE(desc.descriptor->ExpandFromCache(i, desc.cache, scripts, out) ||
                      desc.descriptor->Expand(i, DUMMY_SIGNING_PROVIDER, scripts, out));
        BOOST_REQUIRE_EQUAL(scripts.size(), 1U);
        return scripts[0];
    };
    const std::vector<int> indexes{8, 17, 26};
    CMutableTransaction tx;
    tx.vin.emplace_back(Txid::FromUint256(uint256{7}), 0);
    for (int i : indexes) tx.vout.emplace_back(COIN, script_at(i));
    BOOST_REQUIRE(!vault.IsMine(tx.vout[1].scriptPubKey));
    BOOST_REQUIRE(!vault.IsMine(tx.vout[2].scriptPubKey));

    vault.transactionAddedToRelayPool(MakeTransactionRef(tx));
    BOOST_REQUIRE(vault.mapVault.count(tx.GetHash()));
    for (const CTxOut& out : tx.vout) BOOST_CHECK(vault.IsMine(out.scriptPubKey));
    BOOST_CHECK_EQUAL(WITH_LOCK(spk_man->cs_desc_man, return spk_man->GetVaultDescriptor().next_index), 27);
    BOOST_CHECK_EQUAL(CachedTxGetCredit(vault, vault.mapVault.at(tx.GetHash()), ISMINE_SPENDABLE), 3 * COIN);
}

BOOST_FIXTURE_TEST_CASE(coinbase_matures_at_101_confirmations, TestChain100Setup)
{
    // F-676 (ruled 2026-11-21): consensus lets a coinbase output be spent at 100 confirmations,
    // and the vault waits one block more, as Bitcoin Core does. At 100 it is still immature with
    // 1 block to go; at 101 it is mature and coin selection can spend it.
    const CTransactionRef first{m_coinbase_txns.front()};
    const COutPoint first_output{first->GetHash(), 0};
    const auto check{[&](int depth, int to_go) {
        std::unique_ptr<CVault> vault{CreateSyncedVault(
            *m_node.chain,
            WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()),
            coinbaseKey, coinbasePQKey)};
        LOCK(vault->cs_vault);
        const CVaultTx* wtx{vault->GetVaultTx(first->GetHash())};
        BOOST_REQUIRE(wtx);
        BOOST_REQUIRE_EQUAL(vault->GetTxDepthInMainChain(*wtx), depth);
        BOOST_CHECK_EQUAL(vault->GetTxBlocksToMaturity(*wtx), to_go);
        BOOST_CHECK_EQUAL(vault->IsTxImmatureCoinBase(*wtx), to_go > 0);
        const auto coins{AvailableCoins(*vault).All()};
        const bool selectable{std::any_of(coins.begin(), coins.end(), [&](const COutput& c) { return c.outpoint == first_output; })};
        BOOST_CHECK_EQUAL(selectable, to_go == 0);
    }};
    check(/*depth=*/COINBASE_MATURITY, /*to_go=*/1);
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    check(/*depth=*/COINBASE_MATURITY + 1, /*to_go=*/0);
}

// S0203-B-05: the same window for every caller of a transaction's depth (balances,
// listtransactions, gettransaction, coin listing): a vault that holds confirmed and
// conflicted transactions but has processed no block yet reports no depth, not an
// assertion abort.
BOOST_AUTO_TEST_CASE(tx_depth_is_zero_before_the_first_block)
{
    CVault vault{m_node.chain.get(), "", CreateMockableVaultDatabase()};
    CMutableTransaction confirmed;
    confirmed.vin.emplace_back(Txid::FromUint256(uint256::ONE), 0);
    confirmed.vout.emplace_back(COIN, CScript() << OP_TRUE);
    CMutableTransaction conflicted{confirmed};
    conflicted.vout[0].nValue = 2 * COIN;
    LOCK(vault.cs_vault);
    uint256 no_block;
    BOOST_REQUIRE(!vault.TryGetLastBlockHash(no_block));
    const CVaultTx* wtx_confirmed{vault.AddToVault(MakeTransactionRef(confirmed), TxStateConfirmed{uint256::ONE, /*height=*/5, /*index=*/0})};
    const CVaultTx* wtx_conflicted{vault.AddToVault(MakeTransactionRef(conflicted), TxStateBlockConflicted{uint256::ONE, /*height=*/5})};
    BOOST_REQUIRE(wtx_confirmed);
    BOOST_REQUIRE(wtx_conflicted);
    BOOST_CHECK_EQUAL(vault.GetTxDepthInMainChain(*wtx_confirmed), 0);
    BOOST_CHECK_EQUAL(vault.GetTxDepthInMainChain(*wtx_conflicted), 0);

    // Calls that need the vault's tip (listsinceblock, rescanblockchain, importprunedfunds,
    // importdescriptors) refuse with a warm-up error instead.
    BOOST_CHECK_EXCEPTION(EnsureVaultHasProcessedABlock(vault), UniValue,
                          [](const UniValue& e) { return e.find_value("code").getInt<int>() == RPC_IN_WARMUP; });
    vault.SetLastBlockProcessed(0, uint256::ONE);
    BOOST_CHECK_NO_THROW(EnsureVaultHasProcessedABlock(vault));
}

BOOST_AUTO_TEST_CASE(last_processed_block_is_absent_before_the_first_block)
{
    // S0204-A-02: during -reindex a vault can be attached before the first block connects.
    // getvaultinfo, getbalances and gettransaction then must leave lastprocessedblock out,
    // not abort the node on the getters' height assertion.
    CVault vault{m_node.chain.get(), "", CreateMockableVaultDatabase()};
    LOCK(vault.cs_vault);
    UniValue entry{UniValue::VOBJ};
    AppendLastProcessedBlock(entry, vault);
    BOOST_CHECK(!entry.exists("lastprocessedblock"));

    vault.SetLastBlockProcessed(7, uint256::ONE);
    AppendLastProcessedBlock(entry, vault);
    BOOST_REQUIRE(entry.exists("lastprocessedblock"));
    BOOST_CHECK_EQUAL(entry["lastprocessedblock"]["height"].getInt<int>(), 7);
    BOOST_CHECK_EQUAL(entry["lastprocessedblock"]["hash"].get_str(), uint256::ONE.GetHex());
}

namespace {
//! A block whose first transaction stands in for the coinbase, as blockDisconnected expects.
CBlock RevivalTestBlock(const uint256& prev, std::vector<CTransactionRef> txs, uint32_t nonce)
{
    CBlock block;
    block.hashPrevBlock = prev;
    block.nNonce = nonce;
    CMutableTransaction coinbase;
    coinbase.vin.emplace_back(COutPoint{});
    coinbase.vin.back().scriptSig = CScript{} << nonce;
    coinbase.vout.emplace_back(0, CScript{} << OP_RETURN);
    block.vtx.push_back(MakeTransactionRef(coinbase));
    for (auto& tx : txs) block.vtx.push_back(std::move(tx));
    return block;
}

void ConnectRevivalTestBlock(CVault& vault, const CBlock& block, int height)
{
    const uint256 hash{block.GetHash()};
    interfaces::BlockInfo info{hash};
    info.prev_hash = &block.hashPrevBlock;
    info.height = height;
    info.data = &block;
    info.chain_time_max = std::numeric_limits<unsigned int>::max();
    vault.blockConnected(info);
}

//! Connects the block's transactions as confirmed in the node's genesis block, which stays in the
//! active chain, so a vault reopened over the node keeps them confirmed.
void ConnectAtGenesisRevivalTestBlock(CVault& vault, const CBlock& block, const uint256& genesis)
{
    interfaces::BlockInfo info{genesis};
    info.prev_hash = &block.hashPrevBlock;
    info.height = 0;
    info.data = &block;
    info.chain_time_max = std::numeric_limits<unsigned int>::max();
    vault.blockConnected(info);
}

void DisconnectRevivalTestBlock(CVault& vault, const CBlock& block, int height)
{
    const uint256 hash{block.GetHash()};
    interfaces::BlockInfo info{hash};
    info.prev_hash = &block.hashPrevBlock;
    info.height = height;
    info.data = &block;
    vault.blockDisconnected(info);
}
} // namespace

BOOST_AUTO_TEST_CASE(revived_conflicting_transactions_count_only_the_latest_set)
{
    // F-698: block B1 (T1) is disconnected, then a competing B1' (T2 and T3, which spend the
    // same coins) is mined and disconnected too. All three are revived and none is abandoned.
    // Only the set from the most recently disconnected block, T2 and T3, counts as pending,
    // before and after the vault is written, closed and reopened.
    // The vault's coins are witness v2: a secp256k1 coin is in no balance (D8, F-726).
    const pq_test::PQKey key{pq_test::MakePQKey(/*tweak=*/41)};
    const CScript mine{pq_test::V2Script(key)};
    auto vault{std::make_unique<CVault>(m_node.chain.get(), "", CreateMockableVaultDatabase())};
    {
        LOCK(vault->cs_vault);
        vault->SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
        vault->SetupDescriptorScriptPubKeyMans();
        FlatSigningProvider provider;
        std::string error;
        auto descs{Parse("slh(" + HexStr(std::span<const unsigned char>{key.sk.data(), slhdsa::SEED_SIZE}) + ")", provider, error, /*require_checksum=*/false)};
        BOOST_REQUIRE_EQUAL(descs.size(), 1U);
        VaultDescriptor w_desc(std::move(descs.at(0)), 0, 0, 1, 1);
        BOOST_REQUIRE(vault->AddVaultDescriptor(w_desc, provider, "", false));
    }

    // F pays the vault two coins from outside, so T1, T2 and T3 are the vault's own spends.
    CMutableTransaction funding;
    funding.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    funding.vout.emplace_back(3 * COIN, mine);
    funding.vout.emplace_back(5 * COIN, mine);
    const CTransactionRef f{MakeTransactionRef(funding)};
    CMutableTransaction spend_both;
    spend_both.vin.emplace_back(COutPoint{f->GetHash(), 0});
    spend_both.vin.emplace_back(COutPoint{f->GetHash(), 1});
    // T1 pays 1 coin outside the vault, so its credit (7) tells it apart from T2 + T3 (8).
    spend_both.vout.emplace_back(7 * COIN, mine);
    spend_both.vout.emplace_back(1 * COIN, GetScriptForDestination(PKHash(GenerateRandomKey().GetPubKey())));
    const CTransactionRef t1{MakeTransactionRef(spend_both)};
    CMutableTransaction spend_first;
    spend_first.vin.emplace_back(COutPoint{f->GetHash(), 0});
    spend_first.vout.emplace_back(3 * COIN, mine);
    const CTransactionRef t2{MakeTransactionRef(spend_first)};
    CMutableTransaction spend_second;
    spend_second.vin.emplace_back(COutPoint{f->GetHash(), 1});
    spend_second.vout.emplace_back(5 * COIN, mine);
    const CTransactionRef t3{MakeTransactionRef(spend_second)};

    // F is confirmed in the node's genesis block, so it stays confirmed when the vault is
    // reopened over the node below: T1, T2 and T3 spend coins the vault has counted (F-712).
    const uint256 genesis{WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain().Genesis()->GetBlockHash())};
    const CBlock b0{RevivalTestBlock(uint256::ONE, {f}, 0)};
    const CBlock b1{RevivalTestBlock(genesis, {t1}, 1)};
    const CBlock b1_prime{RevivalTestBlock(genesis, {t2, t3}, 2)};

    ConnectAtGenesisRevivalTestBlock(*vault, b0, genesis);
    ConnectRevivalTestBlock(*vault, b1, 1);
    DisconnectRevivalTestBlock(*vault, b1, 1);
    ConnectRevivalTestBlock(*vault, b1_prime, 1);
    DisconnectRevivalTestBlock(*vault, b1_prime, 1);

    const auto revived{[](CVault& w, const CTransactionRef& tx) {
        LOCK(w.cs_vault);
        const CVaultTx& wtx{w.mapVault.at(tx->GetHash())};
        return wtx.isInactive() && !wtx.isAbandoned();
    }};
    for (const auto& tx : {t1, t2, t3}) BOOST_REQUIRE(revived(*vault, tx));
    BOOST_CHECK_EQUAL(GetBalance(*vault).m_mine_untrusted_pending, 8 * COIN);

    // Write, close and reopen: the order was stored, so the same set wins.
    auto reopened{std::make_unique<CVault>(m_node.chain.get(), "", DuplicateMockDatabase(vault->GetDatabase()))};
    vault.reset();
    BOOST_REQUIRE_EQUAL(reopened->LoadVault(), DBErrors::LOAD_OK);
    // As attaching to the node would: the last block processed is the tip the vault left, genesis.
    WITH_LOCK(reopened->cs_vault, reopened->SetLastBlockProcessed(0, genesis));
    for (const auto& tx : {t1, t2, t3}) BOOST_REQUIRE(revived(*reopened, tx));
    BOOST_CHECK_EQUAL(GetBalance(*reopened).m_mine_untrusted_pending, 8 * COIN);
    // No counter record: the next order continues from the highest stored one.
    BOOST_CHECK_EQUAL(WITH_LOCK(reopened->cs_vault, return reopened->m_next_revival_sequence), 3);

    // Abandoning the losing transaction erases its order and changes nothing shown.
    BOOST_REQUIRE(reopened->AbandonTransaction(t1->GetHash()));
    BOOST_CHECK(!WITH_LOCK(reopened->cs_vault, return reopened->mapVault.at(t1->GetHash()).GetRevivalSequence()));
    BOOST_CHECK_EQUAL(GetBalance(*reopened).m_mine_untrusted_pending, 8 * COIN);

    // When B1' is mined again, T2 and T3 count as confirmed coins, as before, and their
    // order is erased.
    ConnectRevivalTestBlock(*reopened, b1_prime, 1);
    const Balance mined{GetBalance(*reopened)};
    BOOST_CHECK_EQUAL(mined.m_mine_untrusted_pending, 0);
    BOOST_CHECK_EQUAL(mined.m_mine_trusted, 8 * COIN);
    for (const auto& tx : {t2, t3}) {
        LOCK(reopened->cs_vault);
        const CVaultTx& wtx{reopened->mapVault.at(tx->GetHash())};
        BOOST_CHECK(wtx.isConfirmed());
        BOOST_CHECK(!wtx.GetRevivalSequence());
    }
}

BOOST_AUTO_TEST_CASE(kept_spend_of_an_unbacked_parent_is_not_pending)
{
    // F-712, the notification sequence of vault_notifications input in193 reduced to its shape.
    // Block 1 (T1) pays vault A from a coin neither vault holds; block 2 (T2) spends A's coin
    // and pays both vaults; block 3 (T3) spends B's coin. All three blocks are disconnected,
    // then a competing block 1' (T1') spends the same outside coin. A holds T1, so it marks
    // T1 and its descendants conflicted. B never held T1, so its copies of T2 and T3 stay
    // revived. T3 is B's own spend, but its input comes from T2, which B never counted: T2 is
    // not B's spend, not confirmed and not in the relay pool. Counting T3's change as pending
    // showed coins that do not exist.
    const auto make_vault{[&](const pq_test::PQKey& key) {
        auto vault{std::make_unique<CVault>(m_node.chain.get(), "", CreateMockableVaultDatabase())};
        LOCK(vault->cs_vault);
        vault->SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
        vault->SetupDescriptorScriptPubKeyMans();
        FlatSigningProvider provider;
        std::string error;
        auto descs{Parse("slh(" + HexStr(std::span<const unsigned char>{key.sk.data(), slhdsa::SEED_SIZE}) + ")", provider, error, /*require_checksum=*/false)};
        BOOST_REQUIRE_EQUAL(descs.size(), 1U);
        VaultDescriptor w_desc(std::move(descs.at(0)), 0, 0, 1, 1);
        BOOST_REQUIRE(vault->AddVaultDescriptor(w_desc, provider, "", false));
        return vault;
    }};
    // The vaults' coins are witness v2: a secp256k1 coin is in no balance (D8, F-726).
    const pq_test::PQKey key_a{pq_test::MakePQKey(/*tweak=*/41)};
    const pq_test::PQKey key_b{pq_test::MakePQKey(/*tweak=*/42)};
    const CScript script_a{pq_test::V2Script(key_a)};
    const CScript script_b{pq_test::V2Script(key_b)};
    auto a{make_vault(key_a)};
    auto b{make_vault(key_b)};
    const COutPoint outside{Txid::FromUint256(uint256::ONE), 1};
    constexpr CAmount total{10 * COIN};

    CMutableTransaction pay_a;
    pay_a.vin.emplace_back(outside);
    pay_a.vout.emplace_back(total, script_a);
    const CTransactionRef t1{MakeTransactionRef(pay_a)};
    CMutableTransaction split;
    split.vin.emplace_back(COutPoint{t1->GetHash(), 0});
    split.vout.emplace_back(4 * COIN, script_a);
    split.vout.emplace_back(6 * COIN, script_b);
    const CTransactionRef t2{MakeTransactionRef(split)};
    CMutableTransaction b_spends;
    b_spends.vin.emplace_back(COutPoint{t2->GetHash(), 1});
    b_spends.vout.emplace_back(6 * COIN, script_b);
    const CTransactionRef t3{MakeTransactionRef(b_spends)};
    CMutableTransaction respend;
    respend.vin.emplace_back(outside);
    respend.vout.emplace_back(5 * COIN, script_a);
    respend.vout.emplace_back(5 * COIN, script_b);
    const CTransactionRef t1_prime{MakeTransactionRef(respend)};

    const CBlock b1{RevivalTestBlock(uint256::ONE, {t1}, 1)};
    const CBlock b2{RevivalTestBlock(b1.GetHash(), {t2}, 2)};
    const CBlock b3{RevivalTestBlock(b2.GetHash(), {t3}, 3)};
    const CBlock b1_prime{RevivalTestBlock(uint256::ONE, {t1_prime}, 4)};

    const auto shown{[&] {
        const Balance ba{GetBalance(*a)};
        const Balance bb{GetBalance(*b)};
        return ba.m_mine_trusted + bb.m_mine_trusted + ba.m_mine_untrusted_pending + bb.m_mine_untrusted_pending;
    }};
    for (auto* vault : {a.get(), b.get()}) {
        ConnectRevivalTestBlock(*vault, b1, 1);
        ConnectRevivalTestBlock(*vault, b2, 2);
        ConnectRevivalTestBlock(*vault, b3, 3);
    }
    BOOST_CHECK_EQUAL(shown(), total);
    BOOST_REQUIRE(WITH_LOCK(b->cs_vault, return !b->GetVaultTx(t1->GetHash())));

    for (auto* vault : {a.get(), b.get()}) {
        DisconnectRevivalTestBlock(*vault, b3, 3);
        DisconnectRevivalTestBlock(*vault, b2, 2);
        DisconnectRevivalTestBlock(*vault, b1, 1);
    }
    // No relay pool here: nothing the vaults hold is backed by a confirmed or pooled parent.
    BOOST_CHECK_LE(shown(), total);
    BOOST_CHECK_EQUAL(GetBalance(*b).m_mine_untrusted_pending, 0);

    for (auto* vault : {a.get(), b.get()}) ConnectRevivalTestBlock(*vault, b1_prime, 1);
    {
        LOCK(b->cs_vault);
        BOOST_CHECK(b->mapVault.at(t3->GetHash()).isInactive());
    }
    const Balance ba{GetBalance(*a)};
    const Balance bb{GetBalance(*b)};
    BOOST_CHECK_EQUAL(ba.m_mine_trusted, 5 * COIN);
    BOOST_CHECK_EQUAL(bb.m_mine_trusted, 5 * COIN);
    BOOST_CHECK_EQUAL(ba.m_mine_untrusted_pending, 0);
    BOOST_CHECK_EQUAL(bb.m_mine_untrusted_pending, 0);
    BOOST_CHECK_LE(shown(), total);
}

BOOST_AUTO_TEST_CASE(kept_spend_of_a_kept_parent_stays_pending)
{
    // F-712 keeps F-579: a kept spend of this vault's own kept change, the change of a
    // transaction whose input is confirmed, still counts its change as pending.
    // The vault's coins are witness v2: a secp256k1 coin is in no balance (D8, F-726).
    const pq_test::PQKey key{pq_test::MakePQKey(/*tweak=*/41)};
    const CScript mine{pq_test::V2Script(key)};
    auto vault{std::make_unique<CVault>(m_node.chain.get(), "", CreateMockableVaultDatabase())};
    {
        LOCK(vault->cs_vault);
        vault->SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
        vault->SetupDescriptorScriptPubKeyMans();
        FlatSigningProvider provider;
        std::string error;
        auto descs{Parse("slh(" + HexStr(std::span<const unsigned char>{key.sk.data(), slhdsa::SEED_SIZE}) + ")", provider, error, /*require_checksum=*/false)};
        BOOST_REQUIRE_EQUAL(descs.size(), 1U);
        VaultDescriptor w_desc(std::move(descs.at(0)), 0, 0, 1, 1);
        BOOST_REQUIRE(vault->AddVaultDescriptor(w_desc, provider, "", false));
    }
    CMutableTransaction funding;
    funding.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    funding.vout.emplace_back(8 * COIN, mine);
    const CTransactionRef f{MakeTransactionRef(funding)};
    const CScript other{GetScriptForDestination(PKHash(GenerateRandomKey().GetPubKey()))};
    CMutableTransaction first;
    first.vin.emplace_back(COutPoint{f->GetHash(), 0});
    first.vout.emplace_back(1 * COIN, other);
    first.vout.emplace_back(7 * COIN, mine);
    const CTransactionRef s1{MakeTransactionRef(first)};
    CMutableTransaction second;
    second.vin.emplace_back(COutPoint{s1->GetHash(), 1});
    second.vout.emplace_back(2 * COIN, other);
    second.vout.emplace_back(5 * COIN, mine);
    const CTransactionRef s2{MakeTransactionRef(second)};

    const CBlock b0{RevivalTestBlock(uint256::ONE, {f}, 0)};
    const CBlock b1{RevivalTestBlock(b0.GetHash(), {s1, s2}, 1)};
    ConnectRevivalTestBlock(*vault, b0, 1);
    ConnectRevivalTestBlock(*vault, b1, 2);
    DisconnectRevivalTestBlock(*vault, b1, 2);
    const Balance balance{GetBalance(*vault)};
    BOOST_CHECK_EQUAL(balance.m_mine_trusted, 0);
    BOOST_CHECK_EQUAL(balance.m_mine_untrusted_pending, 5 * COIN);
}

BOOST_AUTO_TEST_CASE(kept_spend_of_a_long_kept_chain_stays_pending)
{
    // F-712: whether a kept spend counts walks back through its kept parents, and F-698's
    // check walks back through its revived parents. A chain of 50,000 kept spends, each of
    // the previous one's change, must be walked without overflowing the stack (a recursive
    // walk overflowed an 8 MiB stack here), and its last change still counts as pending (F-579).
    constexpr int links{50'000};
    // The vault's coins are witness v2: a secp256k1 coin is in no balance (D8, F-726).
    const pq_test::PQKey key{pq_test::MakePQKey(/*tweak=*/41)};
    const CScript mine{pq_test::V2Script(key)};
    auto vault{std::make_unique<CVault>(m_node.chain.get(), "", CreateMockableVaultDatabase())};
    {
        LOCK(vault->cs_vault);
        vault->SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
        vault->SetupDescriptorScriptPubKeyMans();
        FlatSigningProvider provider;
        std::string error;
        auto descs{Parse("slh(" + HexStr(std::span<const unsigned char>{key.sk.data(), slhdsa::SEED_SIZE}) + ")", provider, error, /*require_checksum=*/false)};
        BOOST_REQUIRE_EQUAL(descs.size(), 1U);
        VaultDescriptor w_desc(std::move(descs.at(0)), 0, 0, 1, 1);
        BOOST_REQUIRE(vault->AddVaultDescriptor(w_desc, provider, "", false));
    }
    CMutableTransaction funding;
    funding.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    funding.vout.emplace_back(8 * COIN, mine);
    const CTransactionRef f{MakeTransactionRef(funding)};
    std::vector<CTransactionRef> chain;
    chain.reserve(links);
    Txid prev{f->GetHash()};
    for (int i{0}; i < links; ++i) {
        CMutableTransaction link;
        link.vin.emplace_back(COutPoint{prev, 0});
        link.vout.emplace_back(8 * COIN, mine);
        chain.push_back(MakeTransactionRef(link));
        prev = chain.back()->GetHash();
    }

    const CBlock b0{RevivalTestBlock(uint256::ONE, {f}, 0)};
    const CBlock b1{RevivalTestBlock(b0.GetHash(), chain, 1)};
    ConnectRevivalTestBlock(*vault, b0, 1);
    ConnectRevivalTestBlock(*vault, b1, 2);
    DisconnectRevivalTestBlock(*vault, b1, 2);
    const Balance balance{GetBalance(*vault)};
    BOOST_CHECK_EQUAL(balance.m_mine_trusted, 0);
    BOOST_CHECK_EQUAL(balance.m_mine_untrusted_pending, 8 * COIN);
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace vault
