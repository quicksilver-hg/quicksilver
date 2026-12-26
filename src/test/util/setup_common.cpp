// Copyright (c) 2011-present The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/util/setup_common.h>

#include <test/util/mining.h>

#include <addresstype.h>
#include <addrman.h>
#include <arith_uint256.h>
#include <banman.h>
#include <chainparams.h>
#include <common/system.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <crypto/common.h>
#include <crypto/cuckatoo/cuckatoo.h>
#include <crypto/sha256.h>
#include <init.h>
#include <init/common.h>
#include <interfaces/chain.h>
#include <kernel/relaypool_entry.h>
#include <logging.h>
#include <net.h>
#include <net_processing.h>
#include <node/blockstorage.h>
#include <node/chainstatemanager_args.h>
#include <node/chainstate.h>
#include <node/context.h>
#include <node/kernel_notifications.h>
#include <node/relaypool_args.h>
#include <node/miner.h>
#include <node/peerman_args.h>
#include <node/warnings.h>
#include <noui.h>
#include <pow.h>
#include <random.h>
#include <rpc/blockchain.h>
#include <rpc/register.h>
#include <rpc/server.h>
#include <scheduler.h>
#include <script/sigcache.h>
#include <streams.h>
#include <test/util/net.h>
#include <test/util/random.h>
#include <test/util/transaction_utils.h>
#include <test/util/txrelaypool.h>
#include <test/util/validation.h>
#include <txdb.h>
#include <txrelaypool.h>
#include <uint256.h>
#include <util/chaintype.h>
#include <util/check.h>
#include <util/fs_helpers.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/thread.h>
#include <util/threadnames.h>
#include <util/time.h>
#include <util/translation.h>
#include <util/vector.h>
#include <validation.h>
#include <validationinterface.h>
#include <vaultinitinterface.h>

#include <algorithm>
#include <functional>
#include <set>
#include <stdexcept>

using namespace util::hex_literals;
using node::ApplyArgsManOptions;
using node::BlockAssembler;
using node::BlockManager;
using node::KernelNotifications;
using node::LoadChainstate;
using node::RegenerateCommitments;
using node::VerifyLoadedChainstate;

const TranslateFn G_TRANSLATION_FUN{nullptr};

constexpr inline auto TEST_DIR_PATH_ELEMENT{"test_common quicksilver"}; // Includes a space to catch possible path escape issues.
/** Random context to get unique temp data dirs. Separate from m_rng, which can be seeded from a const env var */
static FastRandomContext g_rng_temp_path;
static const bool g_rng_temp_path_init{[] {
    // Must be initialized before any SeedRandomForTest
    Assert(!g_used_g_prng);
    (void)g_rng_temp_path.rand64();
    g_used_g_prng = false;
    return true;
}()};

struct NetworkSetup
{
    NetworkSetup()
    {
        Assert(SetupNetworking());
    }
};
static NetworkSetup g_networksetup_instance;

void SetupCommonTestArgs(ArgsManager& argsman)
{
    argsman.AddArg("-testdatadir", strprintf("Custom data directory (default: %s<random_string>)", fs::PathToString(fs::temp_directory_path() / TEST_DIR_PATH_ELEMENT / "")),
                   ArgsManager::ALLOW_ANY, OptionsCategory::DEBUG_TEST);
}

void ProveTxPowForTest(CMutableTransaction& tx, const CBlockIndex& anchor, const Consensus::Params& consensus)
{
    tx.nAnchorHeight = static_cast<uint32_t>(anchor.nHeight);
    tx.nPowNonce = 0;
    for (uint32_t i = 0; i < tx.nCycle.size(); ++i) tx.nCycle[i] = i + 1;
    // Per-transaction work pricing: required work depends on the transaction's own bytes and outputs, so
    // the target must be taken from the transaction AS IT WILL BE SUBMITTED. nCycle is
    // filled first because it is part of the serialization it is being charged for.
    const uint256 target{GetTxPowTarget(consensus, &anchor, CTransaction(tx))};
    while (UintToArith256(cuckatoo::CuckatooProofHash(tx.nCycle)) > UintToArith256(target)) {
        tx.nCycle[0] += static_cast<uint32_t>(tx.nCycle.size());
    }
}

/** Test setup failure */
static void ExitFailure(std::string_view str_err)
{
    std::cerr << str_err << std::endl;
    exit(EXIT_FAILURE);
}

BasicTestingSetup::BasicTestingSetup(const ChainType chainType, TestOpts opts)
    : m_args{}
{
    if constexpr (!G_FUZZING) {
        SeedRandomForTest(SeedRand::FIXED_SEED);
    }
    m_node.shutdown_signal = &m_interrupt;
    m_node.shutdown_request = [this]{ return m_interrupt(); };
    m_node.args = &gArgs;
    std::vector<const char*> arguments = Cat(
        {
            "dummy",
            "-printtoconsole=0",
            "-logsourcelocations",
            "-logtimemicros",
            "-logthreadnames",
            "-loglevel=trace",
            "-debug",
            "-debugexclude=libevent",
            "-debugexclude=leveldb",
        },
        opts.extra_args);
    const std::vector<const char*> command_line{G_TEST_COMMAND_LINE_ARGUMENTS ? G_TEST_COMMAND_LINE_ARGUMENTS() : std::vector<const char*>{}};
    // F-726: a sandbox fixture's pq_activation heights are passed unless it sets the heights itself.
    // A pqfork@ or secpsunset@ argument counts as setting them.
    // The added arguments go before the test binary's own: ParseParameters stops at the first
    // non-option argument (ctest passes DEBUG_LOG_OUT), and options after it would be dropped.
    std::vector<std::string> pq_activation_args;
    if (chainType == ChainType::SANDBOX && opts.pq_activation) {
        const auto sets_heights{[](const char* arg) {
            const std::string_view a{arg};
            return a.starts_with("-testactivationheight=pqfork@") || a.starts_with("-testactivationheight=secpsunset@");
        }};
        if (std::none_of(arguments.begin(), arguments.end(), sets_heights) &&
            std::none_of(command_line.begin(), command_line.end(), sets_heights)) {
            pq_activation_args.push_back(strprintf("-testactivationheight=pqfork@%d", opts.pq_activation->first));
            pq_activation_args.push_back(strprintf("-testactivationheight=secpsunset@%d", opts.pq_activation->second));
            for (const auto& arg : pq_activation_args) arguments.push_back(arg.c_str());
        }
    }
    arguments = Cat(arguments, command_line);
    util::ThreadRename("test");
    gArgs.ClearPathCache();
    {
        SetupServerArgs(*m_node.args);
        SetupCommonTestArgs(*m_node.args);
        std::string error;
        if (!m_node.args->ParseParameters(arguments.size(), arguments.data(), error)) {
            m_node.args->ClearArgs();
            throw std::runtime_error{error};
        }
    }

    const std::string test_name{G_TEST_GET_FULL_NAME ? G_TEST_GET_FULL_NAME() : ""};
    if (!m_node.args->IsArgSet("-testdatadir")) {
        // To avoid colliding with a leftover prior datadir, and to allow
        // tests, such as the fuzz tests to run in several processes at the
        // same time, add a random element to the path. Keep it small enough to
        // avoid a MAX_PATH violation on Windows.
        const auto rand{HexStr(g_rng_temp_path.randbytes(10))};
        m_path_root = fs::temp_directory_path() / TEST_DIR_PATH_ELEMENT / test_name / rand;
        TryCreateDirectories(m_path_root);
    } else {
        // Custom data directory
        m_has_custom_datadir = true;
        fs::path root_dir{m_node.args->GetPathArg("-testdatadir")};
        if (root_dir.empty()) ExitFailure("-testdatadir argument is empty, please specify a path");

        root_dir = fs::absolute(root_dir);
        m_path_lock = root_dir / TEST_DIR_PATH_ELEMENT / fs::PathFromString(test_name);
        m_path_root = m_path_lock / "datadir";

        // Try to obtain the lock; if unsuccessful don't disturb the existing test.
        TryCreateDirectories(m_path_lock);
        if (util::LockDirectory(m_path_lock, ".lock", /*probe_only=*/false) != util::LockResult::Success) {
            ExitFailure("Cannot obtain a lock on test data lock directory " + fs::PathToString(m_path_lock) + '\n' + "The test executable is probably already running.");
        }

        // Always start with a fresh data directory; this doesn't delete the .lock file located one level above.
        fs::remove_all(m_path_root);
        if (!TryCreateDirectories(m_path_root)) ExitFailure("Cannot create test data directory");

        // Print the test directory name if custom.
        std::cout << "Test directory (will not be deleted): " << m_path_root << std::endl;
    }
    m_args.ForceSetArg("-datadir", fs::PathToString(m_path_root));
    gArgs.ForceSetArg("-datadir", fs::PathToString(m_path_root));

    SelectParams(chainType);
    if (G_TEST_LOG_FUN) LogInstance().PushBackCallback(G_TEST_LOG_FUN);
    InitLogging(*m_node.args);
    AppInitParameterInteraction(*m_node.args);
    LogInstance().StartLogging();
    m_node.warnings = std::make_unique<node::Warnings>();
    m_node.kernel = std::make_unique<kernel::Context>();
    m_node.ecc_context = std::make_unique<ECC_Context>();
    SetupEnvironment();

    m_node.chain = interfaces::MakeChain(m_node);
    static bool noui_connected = false;
    if (!noui_connected) {
        noui_connect();
        noui_connected = true;
    }
}

BasicTestingSetup::~BasicTestingSetup()
{
    m_node.ecc_context.reset();
    m_node.kernel.reset();
    if constexpr (!G_FUZZING) {
        SetMockTime(0s); // Reset mocktime for following tests
    }
    LogInstance().DisconnectTestLogger();
    if (m_has_custom_datadir) {
        // Only remove the lock file, preserve the data directory.
        UnlockDirectory(m_path_lock, ".lock");
        fs::remove(m_path_lock / ".lock");
    } else {
        fs::remove_all(m_path_root);
    }
    gArgs.ClearArgs();
    // ClearArgs() resets the argument registry, not the settings, so without
    // this the next fixture inherits the previous case's runtime settings.
    // Only the read-write settings are cleared: the forced settings hold the
    // -datadir this fixture just pointed at a temporary directory, and erasing
    // that sends the next consumer to the real home datadir.
    gArgs.LockSettings([](common::Settings& settings) { settings.rw_settings.clear(); });
}

ChainTestingSetup::ChainTestingSetup(const ChainType chainType, TestOpts opts)
    : BasicTestingSetup(chainType, opts)
{
    const CChainParams& chainparams = Params();

    // We have to run a scheduler thread to prevent ActivateBestChain
    // from blocking due to queue overrun.
    if (opts.setup_validation_interface) {
        m_node.scheduler = std::make_unique<CScheduler>();
        m_node.scheduler->m_service_thread = std::thread(util::TraceThread, "scheduler", [&] { m_node.scheduler->serviceQueue(); });
        m_node.validation_signals = std::make_unique<ValidationSignals>(std::make_unique<SerialTaskRunner>(*m_node.scheduler));
    }

    bilingual_str error{};
    CTxRelayPool::Options relaypool_opts{RelayPoolOptionsForTest(m_node)};
    if (opts.relaypool_max_size_bytes) {
        // Flatten() requires max_size_bytes >= descendant_size_vbytes * 40.
        // A test that shrinks the pool must shrink those limits too, or
        // construction fails and the full-pool path stays untestable.
        Assert(*opts.relaypool_max_size_bytes > 0);
        relaypool_opts.max_size_bytes = *opts.relaypool_max_size_bytes;
        const int64_t cap{relaypool_opts.max_size_bytes / 40};
        Assert(cap >= 1);
        relaypool_opts.limits.descendant_size_vbytes = std::min(relaypool_opts.limits.descendant_size_vbytes, cap);
        relaypool_opts.limits.ancestor_size_vbytes = std::min(relaypool_opts.limits.ancestor_size_vbytes, cap);
    }
    m_node.relaypool = std::make_unique<CTxRelayPool>(std::move(relaypool_opts), error);
    Assert(error.empty());
    m_node.warnings = std::make_unique<node::Warnings>();

    m_node.notifications = std::make_unique<KernelNotifications>(Assert(m_node.shutdown_request), m_node.exit_status, *Assert(m_node.warnings));

    m_make_chainman = [this, &chainparams, opts] {
        Assert(!m_node.chainman);
        ChainstateManager::Options chainman_opts{
            .chainparams = chainparams,
            .datadir = m_args.GetDataDirNet(),
            .check_block_index = 1,
            .notifications = *m_node.notifications,
            .signals = m_node.validation_signals.get(),
            .worker_threads_num = 2,
        };
        if (opts.min_validation_cache) {
            chainman_opts.script_execution_cache_bytes = 0;
            chainman_opts.signature_cache_bytes = 0;
        }
        Assert(ApplyArgsManOptions(*m_node.args, chainman_opts));
        const BlockManager::Options blockman_opts{
            .chainparams = chainman_opts.chainparams,
            .blocks_dir = m_args.GetBlocksDirPath(),
            .notifications = chainman_opts.notifications,
            .block_tree_db_params = DBParams{
                .path = m_args.GetDataDirNet() / "blocks" / "index",
                .cache_bytes = m_kernel_cache_sizes.block_tree_db,
                .memory_only = opts.block_tree_db_in_memory,
                .wipe_data = m_args.GetBoolArg("-reindex", false),
            },
        };
        m_node.chainman = std::make_unique<TestChainstateManager>(*Assert(m_node.shutdown_signal), chainman_opts, blockman_opts);
    };
    m_make_chainman();
}

ChainTestingSetup::~ChainTestingSetup()
{
    if (m_node.scheduler) m_node.scheduler->stop();
    if (m_node.validation_signals) m_node.validation_signals->FlushBackgroundCallbacks();
    m_node.connman.reset();
    m_node.banman.reset();
    m_node.addrman.reset();
    m_node.netgroupman.reset();
    m_node.args = nullptr;
    m_node.relaypool.reset();
    // Quicksilver feeless: no fee estimator.
    m_node.chainman.reset();
    m_node.validation_signals.reset();
    m_node.scheduler.reset();
}

void ChainTestingSetup::LoadVerifyActivateChainstate()
{
    auto& chainman{*Assert(m_node.chainman)};
    node::ChainstateLoadOptions options;
    options.relaypool = Assert(m_node.relaypool.get());
    options.coins_db_in_memory = m_coins_db_in_memory;
    options.wipe_chainstate_db = m_args.GetBoolArg("-reindex", false) || m_args.GetBoolArg("-reindex-chainstate", false);
    options.prune = chainman.m_blockman.IsPruneMode();
    options.check_blocks = m_args.GetIntArg("-checkblocks", DEFAULT_CHECKBLOCKS);
    options.check_level = m_args.GetIntArg("-checklevel", DEFAULT_CHECKLEVEL);
    options.require_full_verification = m_args.IsArgSet("-checkblocks") || m_args.IsArgSet("-checklevel");
    auto [status, error] = LoadChainstate(chainman, m_kernel_cache_sizes, options);
    assert(status == node::ChainstateLoadStatus::SUCCESS);

    std::tie(status, error) = VerifyLoadedChainstate(chainman, options);
    assert(status == node::ChainstateLoadStatus::SUCCESS);

    BlockValidationState state;
    if (!chainman.ActiveChainstate().ActivateBestChain(state)) {
        throw std::runtime_error(strprintf("ActivateBestChain failed. (%s)", state.ToString()));
    }
}

TestingSetup::TestingSetup(
    const ChainType chainType,
    TestOpts opts)
    : ChainTestingSetup(chainType, opts)
{
    m_coins_db_in_memory = opts.coins_db_in_memory;
    // Ideally we'd move all the RPC tests to the functional testing framework
    // instead of unit tests, but for now we need these here.
    RegisterAllCoreRPCCommands(tableRPC);

    LoadVerifyActivateChainstate();

    if (!opts.setup_net) return;

    m_node.netgroupman = std::make_unique<NetGroupManager>(/*asmap=*/std::vector<bool>());
    m_node.addrman = std::make_unique<AddrMan>(*m_node.netgroupman,
                                               /*deterministic=*/false,
                                               m_node.args->GetIntArg("-checkaddrman", 0));
    m_node.banman = std::make_unique<BanMan>(m_args.GetDataDirBase() / "banlist", nullptr, DEFAULT_MISBEHAVING_BANTIME);
    m_node.connman = std::make_unique<ConnmanTestMsg>(0x1337, 0x1337, *m_node.addrman, *m_node.netgroupman, Params()); // Deterministic randomness for tests.
    PeerManager::Options peerman_opts;
    ApplyArgsManOptions(*m_node.args, peerman_opts);
    peerman_opts.deterministic_rng = true;
    m_node.peerman = PeerManager::make(*m_node.connman, *m_node.addrman,
                                       m_node.banman.get(), *m_node.chainman,
                                       *m_node.relaypool, *m_node.warnings,
                                       peerman_opts);

    {
        CConnman::Options options;
        options.m_msgproc = m_node.peerman.get();
        m_node.connman->Init(options);
    }
}

TestChain100Setup::TestChain100Setup(
    const ChainType chain_type,
    TestOpts opts)
    : TestingSetup{ChainType::SANDBOX, opts}
{
    // This fixture mines 100 blocks with sandbox's CPU-only PoW path.
    Assert(chain_type == ChainType::SANDBOX);
    // Quicksilver: the sandbox genesis time is 1750000000 (set in #1); the test
    // mocktime must be >= it, or BlockAssembler-derived block times land >2h past
    // mocktime and CreateNewBlock fails "time-too-new".
    SetMockTime(std::chrono::seconds{1750000000});
    constexpr std::array<unsigned char, 32> vchKey = {
        {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
    coinbaseKey.Set(vchKey.begin(), vchKey.end(), true);

    // Generate a 100-block chain:
    this->mineBlocks(COINBASE_MATURITY);

    const int pq_fork_height{m_node.chainman->GetConsensus().nPQForkHeight};
    if (pq_fork_height == 1 && m_node.chainman->GetConsensus().nSecpSunsetHeight == 2) {
        // F-726, the default fixture: post-quantum from block 1, so every coinbase pays
        // coinbasePQKey's witness v2 script and the subsidy follows Curve I from block 1.
        // Derived from a run, not predicted; stable across repeat runs.
        LOCK(::cs_main);
        assert(
            m_node.chainman->ActiveChain().Tip()->GetBlockHash().ToString() ==
            "75d6364f6c247d6980f690b2232ad6601d8dbec25e6162b65f60adf4cd424c46");
    } else if (pq_fork_height > COINBASE_MATURITY) {
        // A fixture whose fork comes after these 100 blocks mines the pre-fork chain.
        LOCK(::cs_main);
        // Quicksilver: regenerated for the tail-subsidy ramp — the per-block subsidy now
        // decays with height, so the 100 fixture coinbases (hence the tip hash) differ from
        // the former flat-50-COIN value. Empty-block fixture, so the feeless in==out rule
        // does not move it again. Re-regenerated at per-transaction PoW anchor: the +4B nAnchorHeight field grew
        // every coinbase serialization, shifting the tip hash again. Re-regenerated at per-transaction PoW anchor
        // Phase 3: sandbox block PoW is now trivial-but-real (fBlockPowNoCycle), so every
        // block header carries a fixed degenerate nCycle instead of a real-solved one —
        // changing the header serialization, and thus every block hash, deterministically.
        // Re-regenerated after the per-tx-PoW serialization tail grew coinbase transactions.
        // Re-regenerated after the genesis coinbase scriptSig dropped the Bitcoin 0x1D00FFFF
        // nBits magic: the sandbox genesis hash changed, shifting every descendant block hash.
        // Re-regenerated after the sandbox genesis timestamp string was renamed before launch.
        // Re-regenerated for the 2026-08-16 launch remint: sandbox genesis headline
        // moved (nTime kept as the test-chain clock), shifting every descendant hash.
        // Re-regenerated for the 2026-08-24 launch remint: the genesis mark gained the
        // authors and the headline moved, shifting the sandbox genesis and every
        // descendant hash again.
        // Re-regenerated for the 2026-08-26 header-congestion remint: nCongestion entered
        // the block header (pre-pow 80 -> 84 bytes), which moved the sandbox genesis hash
        // and every descendant hash with it. Derived from a run, not predicted; confirmed
        // stable across repeat runs.
        // Re-regenerated for F-726 (fail-closed spent-output types): P2PK is no longer spendable, so
        // the fixture coinbases pay P2PKH to coinbaseKey, which moves every fixture block hash.
        // Derived from a run.
        assert(
            m_node.chainman->ActiveChain().Tip()->GetBlockHash().ToString() ==
            "61e850c4959c2f5debdb23217c5b5ca4f0fd4007df58eed2f9c228095a0b3206");
    }
}

CScript TestChain100Setup::CoinbaseScriptAt(int height) const
{
    if (height >= m_node.chainman->GetConsensus().nPQForkHeight) return pq_test::V2Script(coinbasePQKey);
    // P2PK is not a spendable output type (fail-closed spent-output types, F-726): pay P2PKH below the fork.
    return GetScriptForDestination(PKHash(coinbaseKey.GetPubKey()));
}

void TestChain100Setup::mineBlocks(int num_blocks)
{
    for (int i = 0; i < num_blocks; i++) {
        std::vector<CMutableTransaction> noTxns;
        const int height{WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Height()) + 1};
        CBlock b = CreateAndProcessBlock(noTxns, CoinbaseScriptAt(height));
        SetMockTime(GetTime<std::chrono::seconds>() + 1s);
        m_coinbase_txns.push_back(b.vtx[0]);
    }
}

CBlock TestChain100Setup::CreateBlock(
    const std::vector<CMutableTransaction>& txns,
    const CScript& scriptPubKey,
    Chainstate& chainstate)
{
    BlockAssembler::Options options;
    options.coinbase_output_script = scriptPubKey;
    CBlock block = BlockAssembler{chainstate, nullptr, options}.CreateNewBlock()->block;

    Assert(block.vtx.size() == 1);
    for (const CMutableTransaction& tx : txns) {
        block.vtx.push_back(MakeTransactionRef(tx));
    }
    RegenerateCommitments(block, *Assert(m_node.chainman));

    SolveBlockPoW(block, m_node.chainman->GetConsensus());

    return block;
}

CBlock TestChain100Setup::CreateAndProcessBlock(
    const std::vector<CMutableTransaction>& txns,
    const CScript& scriptPubKey,
    Chainstate* chainstate,
    bool require_processed)
{
    if (!chainstate) {
        chainstate = &Assert(m_node.chainman)->ActiveChainstate();
    }

    CBlock block = this->CreateBlock(txns, scriptPubKey, *chainstate);
    std::shared_ptr<const CBlock> shared_pblock = std::make_shared<const CBlock>(block);
    const bool processed{Assert(m_node.chainman)->ProcessNewBlock(shared_pblock, true, true, nullptr)};
    if (require_processed) {
        Assert(processed);
        LOCK(cs_main);
        Assert(m_node.chainman->ActiveChain().Tip()->GetBlockHash() == block.GetHash());
    }

    return block;
}

CMutableTransaction TestChain100Setup::CreateValidTransaction(const std::vector<CTransactionRef>& input_transactions,
                                                              const std::vector<COutPoint>& inputs,
                                                              int input_height,
                                                              const std::vector<CKey>& input_signing_keys,
                                                              const std::vector<CTxOut>& outputs)
{
    CMutableTransaction relaypool_txn;
    relaypool_txn.vin.reserve(inputs.size());
    relaypool_txn.vout.reserve(outputs.size());

    for (const auto& outpoint : inputs) {
        relaypool_txn.vin.emplace_back(outpoint, CScript(), CTxIn::MAX_SEQUENCE_NONFINAL);
    }
    relaypool_txn.vout = outputs;

    // - Add the signing key to a keystore
    FillableSigningProvider keystore;
    for (const auto& input_signing_key : input_signing_keys) {
        keystore.AddKey(input_signing_key);
    }
    // - Populate a CoinsViewCache with the unspent output
    CCoinsView coins_view;
    CCoinsViewCache coins_cache(&coins_view);
    for (const auto& input_transaction : input_transactions) {
        AddCoins(coins_cache, *input_transaction.get(), input_height);
    }
    // Build Outpoint to Coin map for SignTransaction
    std::map<COutPoint, Coin> input_coins;
    for (const auto& outpoint_to_spend : inputs) {
        // Use GetCoin to properly populate utxo_to_spend
        auto utxo_to_spend{coins_cache.GetCoin(outpoint_to_spend).value()};
        input_coins.insert({outpoint_to_spend, utxo_to_spend});
    }
    // - Default signature hashing type
    int nHashType = SIGHASH_ALL;
    std::map<int, bilingual_str> input_errors;
    const bool signed_all{SignTransaction(relaypool_txn, &keystore, input_coins, nHashType, input_errors)};
    // - Witness v2 inputs of coinbasePQKey are signed with SLH-DSA (F-726)
    const std::set<unsigned int> pq_signed{SignPQInputs(relaypool_txn, input_coins)};
    if (!signed_all) {
        for (const auto& [index, error] : input_errors) assert(pq_signed.contains(index));
    }
    return relaypool_txn;
}

std::set<unsigned int> TestChain100Setup::SignPQInputs(CMutableTransaction& tx, const std::map<COutPoint, Coin>& coins) const
{
    std::vector<CTxOut> spent_outputs;
    for (const auto& txin : tx.vin) spent_outputs.push_back(coins.at(txin.prevout).out);
    const CScript pq_script{pq_test::V2Script(coinbasePQKey)};
    std::set<unsigned int> pq_signed;
    for (unsigned int i = 0; i < tx.vin.size(); ++i) {
        if (spent_outputs[i].scriptPubKey == pq_script) pq_signed.insert(i);
    }
    if (pq_signed.empty()) return pq_signed;
    // SIGHASH_DEFAULT commits the transaction's PoW tail (F-623): sign after the tail is final.
    PrecomputedTransactionData txdata;
    txdata.Init(tx, std::vector<CTxOut>{spent_outputs}, /*force=*/true);
    for (const unsigned int i : pq_signed) {
        uint256 hash;
        assert(SignatureHashPQ(hash, tx, i, SIGHASH_DEFAULT, txdata, MissingDataBehavior::FAIL));
        tx.vin[i].scriptSig.clear();
        tx.vin[i].scriptWitness.stack = {pq_test::PQSign(coinbasePQKey, hash, SIGHASH_DEFAULT)};
    }
    return pq_signed;
}

CMutableTransaction TestChain100Setup::CreateValidRelayPoolTransaction(const std::vector<CTransactionRef>& input_transactions,
                                                                     const std::vector<COutPoint>& inputs,
                                                                     int input_height,
                                                                     const std::vector<CKey>& input_signing_keys,
                                                                     const std::vector<CTxOut>& outputs,
                                                                     bool submit)
{
    CMutableTransaction relaypool_txn = CreateValidTransaction(input_transactions, inputs, input_height, input_signing_keys, outputs);
    // If submit=true, add transaction to the relaypool.
    if (submit) {
        LOCK(cs_main);
        const CBlockIndex* tip = Assert(m_node.chainman->ActiveChain().Tip());
        relaypool_txn.nAnchorHeight = static_cast<uint32_t>(tip->nHeight);
        const auto pre = CTransaction(relaypool_txn).PowPreimage(tip->GetBlockHash());
        // The work a transaction owes grows with its size, so a large one (a witness v2 spend carries a
        // 7,856-byte signature) may need more than the first cycle. Its witness already has its final size.
        const uint256 target{GetTxPowTarget(m_node.chainman->GetConsensus(), tip, CTransaction(relaypool_txn))};
        cuckatoo::Cycle cycle{};
        uint32_t nonce{0};
        uint32_t start_nonce{0};
        do {
            Assert(cuckatoo::CuckatooSolveBytes(pre.data(), pre.size(), m_node.chainman->GetConsensus().nTxEdgeBits,
                                                start_nonce, 1u << 20, cycle, nonce));
            start_nonce = nonce + 1;
        } while (UintToArith256(cuckatoo::CuckatooProofHash(cycle)) > UintToArith256(target));
        relaypool_txn.nCycle = cycle;
        relaypool_txn.nPowNonce = nonce;
        // The v2 signatures commit the tail just set: sign those inputs again.
        std::map<COutPoint, Coin> input_coins;
        for (const auto& input_transaction : input_transactions) {
            for (uint32_t n = 0; n < input_transaction->vout.size(); ++n) {
                input_coins.emplace(COutPoint{input_transaction->GetHash(), n}, Coin{input_transaction->vout[n], input_height, input_transaction->IsCoinBase()});
            }
        }
        SignPQInputs(relaypool_txn, input_coins);
        const RelayPoolAcceptResult result = m_node.chainman->ProcessTransaction(MakeTransactionRef(relaypool_txn));
        Assert(result.m_result_type == RelayPoolAcceptResult::ResultType::VALID);
    }
    return relaypool_txn;
}

CMutableTransaction TestChain100Setup::CreateValidRelayPoolTransaction(CTransactionRef input_transaction,
                                                                     uint32_t input_vout,
                                                                     int input_height,
                                                                     CKey input_signing_key,
                                                                     CScript output_destination,
                                                                     CAmount output_amount,
                                                                     bool submit)
{
    COutPoint input{input_transaction->GetHash(), input_vout};
    CTxOut output{output_amount, output_destination};
    return CreateValidRelayPoolTransaction(/*input_transactions=*/{input_transaction},
                                         /*inputs=*/{input},
                                         /*input_height=*/input_height,
                                         /*input_signing_keys=*/{input_signing_key},
                                         /*outputs=*/{output},
                                         /*submit=*/submit);
}

std::vector<CTransactionRef> TestChain100Setup::PopulateRelayPool(FastRandomContext& det_rand, size_t num_transactions, bool submit)
{
    std::vector<CTransactionRef> relaypool_transactions;
    std::deque<std::pair<COutPoint, CAmount>> unspent_prevouts;
    std::transform(m_coinbase_txns.begin(), m_coinbase_txns.end(), std::back_inserter(unspent_prevouts),
        [](const auto& tx){ return std::make_pair(COutPoint(tx->GetHash(), 0), tx->vout[0].nValue); });
    while (num_transactions > 0 && !unspent_prevouts.empty()) {
        // The number of inputs and outputs are random, between 1 and 24.
        CMutableTransaction mtx = CMutableTransaction();
        const size_t num_inputs = det_rand.randrange(24) + 1;
        CAmount total_in{0};
        for (size_t n{0}; n < num_inputs; ++n) {
            if (unspent_prevouts.empty()) break;
            const auto& [prevout, amount] = unspent_prevouts.front();
            mtx.vin.emplace_back(prevout, CScript());
            total_in += amount;
            unspent_prevouts.pop_front();
        }
        const size_t num_outputs = det_rand.randrange(24) + 1;
        const CAmount amount_per_output = total_in / num_outputs;
        const CAmount remainder = total_in - amount_per_output * num_outputs;
        for (size_t n{0}; n < num_outputs; ++n) {
            // A P2WPKH-shaped output (scripts are not run here): an output of any type but P2PKH,
            // P2WPKH or witness v2 can never be spent (F-726), so the pool's check would refuse it.
            uint160 h{};
            WriteLE64(h.begin(), num_transactions + n);
            CScript spk = CScript() << OP_0 << ToByteVector(h);
            mtx.vout.emplace_back(amount_per_output + (n == 0 ? remainder : 0), spk);
        }
        CTransactionRef ptx = MakeTransactionRef(mtx);
        relaypool_transactions.push_back(ptx);
        if (amount_per_output > 3000) {
            // If the value is high enough to fund another transaction, keep track of it so
            // it can be used to build a more complex transaction graph. Insert randomly into
            // unspent_prevouts for extra randomness in the resulting structures.
            for (size_t n{0}; n < num_outputs; ++n) {
                unspent_prevouts.emplace_back(COutPoint(ptx->GetHash(), n), ptx->vout[n].nValue);
                std::swap(unspent_prevouts.back(), unspent_prevouts[det_rand.randrange(unspent_prevouts.size())]);
            }
        }
        if (submit) {
            LOCK2(cs_main, m_node.relaypool->cs);
            LockPoints lp;
            auto changeset = m_node.relaypool->GetChangeSet();
            changeset->StageAddition(ptx, /*time=*/0, /*entry_height=*/1, /*entry_sequence=*/0,
                    /*spends_coinbase=*/false, /*sigops_cost=*/4, lp);
            changeset->Apply();
        }
        --num_transactions;
    }
    return relaypool_transactions;
}
/**
 * @returns a deterministic 9-transaction Quicksilver block.
 *
 * The block is assembled natively rather than reconstructed from a foreign chain's
 * serialization, so the per-tx PoW tails and the header's nCycle are the real (default)
 * fields and hashMerkleRoot commits to the tail-bearing txids. Nothing here is spendable
 * or PoW-valid: callers only need a block whose merkle tree has a fixed, known shape.
 */
CBlock getTestBlock9Tx()
{
    CBlock block;
    block.nVersion = 1;
    block.nTime = 1'800'000'000;
    block.nBits = 0x207fffff;
    block.nNonce = 9;

    for (uint8_t i = 0; i < 9; ++i) {
        CMutableTransaction mtx;
        mtx.version = 1;
        // A distinct prevout per transaction keeps all nine txids distinct.
        mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256{static_cast<uint8_t>(i + 1)}), i},
                             CScript() << std::vector<unsigned char>(8, i));
        mtx.vout.emplace_back(CAmount{50 * COIN + i},
                              CScript() << OP_DUP << OP_HASH160
                                        << std::vector<unsigned char>(20, i)
                                        << OP_EQUALVERIFY << OP_CHECKSIG);
        block.vtx.push_back(MakeTransactionRef(std::move(mtx)));
    }
    block.hashMerkleRoot = BlockMerkleRoot(block);
    return block;
}

std::ostream& operator<<(std::ostream& os, const arith_uint256& num)
{
    return os << num.ToString();
}

std::ostream& operator<<(std::ostream& os, const uint160& num)
{
    return os << num.ToString();
}

std::ostream& operator<<(std::ostream& os, const uint256& num)
{
    return os << num.ToString();
}
