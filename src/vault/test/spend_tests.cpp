// Copyright (c) 2021-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <arith_uint256.h>
#include <chain.h>
#include <chainparams.h>
#include <consensus/amount.h>
#include <crypto/cuckatoo/cuckatoo.h>
#include <crypto/cuckatoo/gpu_devices.h>
#include <pow.h>
#include <script/descriptor.h>
#include <script/interpreter.h>
#include <script/solver.h>
#include <test/util/logging.h>
#include <test/util/pq.h>
#include <validation.h>
#include <vault/coincontrol.h>
#include <vault/spend.h>
#include <vault/test/util.h>
#include <vault/test/vault_test_fixture.h>

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <cstdlib>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace vault {
namespace {
//! The grinds below run the real Cuckatoo solver, which asks GPU discovery for a
//! helper first. A helper is only ever named by these variables, so clearing them
//! keeps every grind on the CPU whatever the developer's shell exports, and never
//! starts a card (S0207-C-06). Restored on exit.
class CpuOnlyGrind
{
public:
    CpuOnlyGrind()
    {
        for (const char* name : {"CUCKATOO_GPU_SOLVER", "CUCKATOO_GPU_BUNDLED"}) {
            const char* value{std::getenv(name)};
            m_saved.emplace_back(name, value ? std::optional<std::string>{value} : std::nullopt);
            SetEnv(name, std::nullopt);
        }
        cuckatoo::ResetGpuDiscoveryForTesting();
    }
    ~CpuOnlyGrind()
    {
        for (const auto& [name, value] : m_saved) SetEnv(name, value);
        cuckatoo::ResetGpuDiscoveryForTesting();
    }
    CpuOnlyGrind(const CpuOnlyGrind&) = delete;
    CpuOnlyGrind& operator=(const CpuOnlyGrind&) = delete;

    static void SetEnv(const char* name, const std::optional<std::string>& value)
    {
#ifdef WIN32
        _putenv_s(name, value ? value->c_str() : "");
#else
        if (value) {
            setenv(name, value->c_str(), 1);
        } else {
            unsetenv(name);
        }
#endif
    }
private:
    std::vector<std::pair<const char*, std::optional<std::string>>> m_saved;
};

//! Every case builds its own chain; the suite has no shared fixture (S0207-C-07).
struct SpendTestingSetup : public TestChain100Setup {
    CpuOnlyGrind cpu_only;
};

} // namespace

BOOST_AUTO_TEST_SUITE(spend_tests)

BOOST_FIXTURE_TEST_CASE(ExactValueChange, SpendTestingSetup)
{
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    auto vault = CreateSyncedVault(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey, coinbasePQKey);
    const CAmount input_amount{WITH_LOCK(vault->cs_vault, return AvailableCoins(*vault).GetTotalAmount())};
    BOOST_REQUIRE_GT(input_amount, 0);

    // Quicksilver is feeless: tiny remainders remain exact-value change.
    auto check_tx = [&vault, input_amount](CAmount leftover_input_amount) {
        CRecipient recipient{WitnessV2SLHDSA{}, input_amount - leftover_input_amount};
        CCoinControl coin_control;
        coin_control.m_change_type = OutputType::SLHDSA;
        auto res = CreateTransaction(*vault, {recipient}, /*change_pos=*/std::nullopt, coin_control);
        BOOST_REQUIRE_MESSAGE(res, util::ErrorString(res).original);
        const auto& txr = *res;
        CAmount output_value{0};
        for (const auto& txout : txr.tx->vout) output_value += txout.nValue;
        BOOST_CHECK_EQUAL(output_value, input_amount);
        if (leftover_input_amount == 0) {
            BOOST_CHECK(!txr.change_pos);
            BOOST_REQUIRE_EQUAL(txr.tx->vout.size(), 1);
            BOOST_CHECK_EQUAL(txr.tx->vout[0].nValue, recipient.nAmount);
        } else {
            BOOST_REQUIRE(txr.change_pos);
            BOOST_REQUIRE_EQUAL(txr.tx->vout.size(), 2);
            BOOST_CHECK_EQUAL(txr.tx->vout[*txr.change_pos].nValue, leftover_input_amount);
            const unsigned int recipient_pos{*txr.change_pos == 0 ? 1U : 0U};
            BOOST_CHECK_EQUAL(txr.tx->vout[recipient_pos].nValue, recipient.nAmount);
        }
    };

    check_tx(0);
    check_tx(1);
    check_tx(123);
}

BOOST_FIXTURE_TEST_CASE(vault_duplicated_preset_inputs_test, SpendTestingSetup)
{
    // Verify that the vault's Coin Selection process does not include pre-selected inputs twice in a transaction.

    // Add 4 spendable UTXO, 50 Hg each, to the vault (total balance 200 Hg)
    for (int i = 0; i < 4; i++) CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    auto vault = CreateSyncedVault(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey, coinbasePQKey);

    LOCK(vault->cs_vault);
    auto available_coins = AvailableCoins(*vault);
    std::vector<COutput> coins = available_coins.All();
    BOOST_REQUIRE_GE(coins.size(), 4U);
    // Preselect the first 3 UTXO (150 Hg total)
    std::set<COutPoint> preset_inputs = {coins[0].outpoint, coins[1].outpoint, coins[2].outpoint};

    // Try to create a tx that spends more than what preset inputs + vault selected inputs are covering for.
    // The vault can cover up to 200 Hg, and the tx target is 299 Hg.
    std::vector<CRecipient> recipients{{*Assert(vault->GetNewDestination(OutputType::SLHDSA, "dummy")),
                                           /*nAmount=*/299 * COIN}};
    CCoinControl coin_control;
    coin_control.m_allow_other_inputs = true;
    for (const auto& outpoint : preset_inputs) {
        coin_control.Select(outpoint);
    }

    // Attempt to send 299 Hg from a vault that only has 200 Hg. The vault should exclude
    // the preset inputs from the pool of available coins, realize that there is not enough
    // money to fund the 299 Hg payment, and fail with "Insufficient funds".
    //
    // If the vault does not properly exclude preset inputs from the pool of available coins
    // prior to coin selection, it may create a transaction that does not fund the full payment
    // amount.

    auto res = CreateTransaction(*vault, recipients, /*change_pos=*/std::nullopt, coin_control);
    BOOST_REQUIRE(!res);
    // The named error, not any earlier failure (S0207-C-04).
    BOOST_CHECK_EQUAL(util::ErrorString(res).original, "Insufficient funds");
}

// F-666: the recipient total was summed without a bound. 93 recipients at MAX_MONEY
// overflow a signed 64-bit sum; the wrapped total selected no inputs and aborted the
// node on SetFreshVaultLocktime's `!tx.vin.empty()` assert. The RPCs range-check
// each amount, but the GUI and agent paths reach CreateTransaction with none.
BOOST_FIXTURE_TEST_CASE(recipient_total_out_of_money_range_is_refused, SpendTestingSetup)
{
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    auto vault = CreateSyncedVault(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey, coinbasePQKey);
    const CTxDestination dest{*Assert(vault->GetNewDestination(OutputType::SLHDSA, ""))};
    CCoinControl coin_control;

    // A total that overflows int64.
    const std::vector<CRecipient> overflowing(100, CRecipient{dest, MAX_MONEY});
    auto res = CreateTransaction(*vault, overflowing, /*change_pos=*/std::nullopt, coin_control);
    BOOST_REQUIRE(!res);
    BOOST_CHECK_EQUAL(util::ErrorString(res).original, "Amount out of range");

    // A total one cinnabar past MAX_MONEY, with every amount in range.
    auto res_sum = CreateTransaction(*vault, {{dest, MAX_MONEY}, {dest, 1}}, /*change_pos=*/std::nullopt, coin_control);
    BOOST_REQUIRE(!res_sum);
    BOOST_CHECK_EQUAL(util::ErrorString(res_sum).original, "Amount out of range");

    // One amount past MAX_MONEY on its own.
    auto res_one = CreateTransaction(*vault, {{dest, MAX_MONEY + 1}}, /*change_pos=*/std::nullopt, coin_control);
    BOOST_REQUIRE(!res_one);
    BOOST_CHECK_EQUAL(util::ErrorString(res_one).original, "Amount out of range");

    // A total of exactly MAX_MONEY is a valid amount: it gets past the range check and
    // fails only for want of funds.
    auto res_max = CreateTransaction(*vault, {{dest, MAX_MONEY / 2}, {dest, MAX_MONEY - MAX_MONEY / 2}}, /*change_pos=*/std::nullopt, coin_control);
    BOOST_REQUIRE(!res_max);
    BOOST_CHECK_EQUAL(util::ErrorString(res_max).original, "Insufficient funds");
}

// Per-transaction work pricing: required work depends on serialized bytes, and PowPreimage covers neither
// scriptSig nor the witness -- so the grind happens before the bytes it is charged
// for exist. The vault must therefore grind against an UPPER BOUND on the final size,
// and the size estimate must actually be one. It was not: CalculateMaximumSignedTxSize
// never accounted for the per-tx PoW tail -- nAnchorHeight (4) + nPowNonce (4) +
// 42 * nCycle (168) = 176 bytes, or 704 weight -- so every estimate ran 704 short.
// Harmless while size did not affect validity; an under-grind afterwards.
BOOST_FIXTURE_TEST_CASE(MaximumSignedTxSizeIncludesThePowTail, SpendTestingSetup)
{
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    auto vault = CreateSyncedVault(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey, coinbasePQKey);

    CRecipient recipient{WitnessV2SLHDSA{}, 1 * COIN};
    CCoinControl coin_control;
    coin_control.m_change_type = OutputType::SLHDSA;
    auto res = CreateTransaction(*vault, {recipient}, /*change_pos=*/std::nullopt, coin_control);
    BOOST_REQUIRE_MESSAGE(res, util::ErrorString(res).original);
    const CTransactionRef tx = res->tx;

    LOCK(vault->cs_vault);
    const TxSize est = CalculateMaximumSignedTxSize(*tx, vault.get(), &coin_control);
    BOOST_REQUIRE_GT(est.weight, 0);
    // The estimate must be an UPPER bound on the transaction it estimates. Signatures
    // are estimated at their maximum, so the only way this can fail is a term missing
    // from the estimate entirely.
    BOOST_CHECK_GE(est.weight, GetTransactionWeight(*tx));
    // And the tail is 176 bytes of it, non-witness, so 704 weight.
    BOOST_CHECK_GE(est.weight, 176 * WITNESS_SCALE_FACTOR);

    // The byte bound is what the byte-pricing term is actually charged against, and
    // it must be an upper bound on the finished serialization for the same reason.
    const int64_t actual_bytes{static_cast<int64_t>(::GetSerializeSize(TX_WITH_WITNESS(*tx)))};
    BOOST_CHECK_GE(est.bytes, actual_bytes);
    // It must also be a REAL byte count, not the weight proxy. weight is 3*base +
    // total, and grinding against weight would have charged up to four times the
    // required work. The witness v2 input (D8) has an empty scriptSig, so the
    // estimate's base is the finished transaction's own.
    BOOST_CHECK_LT(est.bytes, est.weight);
    const int64_t base_bytes{static_cast<int64_t>(::GetSerializeSize(TX_NO_WITNESS(*tx)))};
    BOOST_CHECK_EQUAL(est.weight, base_bytes * (WITNESS_SCALE_FACTOR - 1) + est.bytes);
}

// S0192-A-07: the four-argument estimate takes one spent output per input. A list
// that does not match is refused, not read past tx.vin or left short of inputs
// (a short list understated the estimate). S0189-B-02 class: an input naming an
// output its vault transaction lacks is refused rather than asserted.
BOOST_FIXTURE_TEST_CASE(MaximumSignedTxSizeRefusesMismatchedInputs, SpendTestingSetup)
{
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    auto vault = CreateSyncedVault(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey, coinbasePQKey);

    CRecipient recipient{WitnessV2SLHDSA{}, 1 * COIN};
    CCoinControl coin_control;
    coin_control.m_change_type = OutputType::SLHDSA;
    auto res = CreateTransaction(*vault, {recipient}, /*change_pos=*/std::nullopt, coin_control);
    BOOST_REQUIRE_MESSAGE(res, util::ErrorString(res).original);
    const CTransactionRef tx = res->tx;
    BOOST_REQUIRE_EQUAL(tx->vin.size(), 1U);

    LOCK(vault->cs_vault);
    const CVaultTx* parent{vault->GetVaultTx(tx->vin[0].prevout.hash)};
    BOOST_REQUIRE(parent);
    const CTxOut spent{parent->tx->vout.at(tx->vin[0].prevout.n)};

    const TxSize matched{CalculateMaximumSignedTxSize(*tx, vault.get(), {spent}, &coin_control)};
    BOOST_CHECK_GT(matched.weight, 0);
    const TxSize too_few{CalculateMaximumSignedTxSize(*tx, vault.get(), std::vector<CTxOut>{}, &coin_control)};
    BOOST_CHECK_EQUAL(too_few.weight, -1);
    BOOST_CHECK_EQUAL(too_few.bytes, -1);
    const TxSize too_many{CalculateMaximumSignedTxSize(*tx, vault.get(), {spent, spent}, &coin_control)};
    BOOST_CHECK_EQUAL(too_many.weight, -1);
    BOOST_CHECK_EQUAL(too_many.bytes, -1);

    CMutableTransaction past_end{*tx};
    past_end.vin[0].prevout.n = parent->tx->vout.size();
    const TxSize missing{CalculateMaximumSignedTxSize(CTransaction{past_end}, vault.get(), &coin_control)};
    BOOST_CHECK_EQUAL(missing.weight, -1);
}

// The proof must hold against the FINISHED transaction, not against the estimate it
// was ground from. The size estimate is an upper bound by construction, but it is
// built from descriptor metadata that has been wrong before -- upstream's taproot
// estimator assumed a key-path spend and underestimated script-path spends by orders
// of magnitude. Where the vault signs locally it knows the true size, so it should
// check rather than trust: an estimate that ever slips low must cost a regrind, not
// produce a transaction the network rejects.
BOOST_FIXTURE_TEST_CASE(SignedTransactionCarriesEnoughWork, SpendTestingSetup)
{
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    auto vault = CreateSyncedVault(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey, coinbasePQKey);

    // The sandbox's coupling makes the base work 1, so a small transfer needs
    // work 1 and every cycle meets its target: the check below could not fail
    // (F-668, S0207-C-01). The byte and new-output terms still scale, so 150
    // outputs need several cycles' worth of work at the shipped parameters.
    const std::vector<CRecipient> recipients(150, CRecipient{WitnessV2SLHDSA{}, COIN / 100});
    CCoinControl coin_control;
    coin_control.m_change_type = OutputType::SLHDSA;
    auto res = CreateTransaction(*vault, recipients, /*change_pos=*/std::nullopt, coin_control);
    BOOST_REQUIRE_MESSAGE(res, util::ErrorString(res).original);
    const CTransactionRef tx = res->tx;

    // Recompute the requirement from the signed transaction exactly as consensus
    // does, and confirm the proof it carries clears it.
    const Consensus::Params& cp = Params().GetConsensus();
    LOCK(cs_main);
    const CBlockIndex* anchor{m_node.chainman->ActiveChain()[int(tx->nAnchorHeight)]};
    BOOST_REQUIRE(anchor != nullptr);
    const arith_uint256 required{RequiredTxWork(*tx, anchor, cp)};
    BOOST_REQUIRE_MESSAGE(required >= 4, "required work " + required.GetHex() + " is too small for this check to bite");
    const uint256 target{GetTxPowTarget(cp, anchor, *tx)};
    BOOST_CHECK_MESSAGE(CheckTxProofOfWork(*tx, target, anchor->GetBlockHash(), cp),
                        "signed transaction carries less work than its own bytes require");

    // A real cycle that meets a requirement of 1 but not this one is refused, so
    // the check above measures work and not only that a cycle exists.
    CMutableTransaction weak{*tx};
    const auto pre = CTransaction{weak}.PowPreimage(anchor->GetBlockHash());
    cuckatoo::Cycle cycle;
    uint32_t nonce{0};
    const auto misses_target = [&](const cuckatoo::Cycle& candidate, uint32_t) {
        return UintToArith256(cuckatoo::CuckatooProofHash(candidate)) > UintToArith256(target);
    };
    BOOST_REQUIRE(cuckatoo::CuckatooSolveBytes(pre.data(), pre.size(), cp.nTxEdgeBits, /*start_nonce=*/0, /*max_attempts=*/1u << 24,
                                               cycle, nonce, /*cpu_fallback=*/true, /*progress=*/{}, /*cancel=*/{},
                                               /*gpu_status=*/nullptr, /*discarded_cycles=*/nullptr, misses_target));
    weak.nCycle = cycle;
    weak.nPowNonce = nonce;
    const CTransaction weak_tx{weak};
    BOOST_CHECK(CheckTxProofOfWork(weak_tx, ArithToUint256(~arith_uint256(0)), anchor->GetBlockHash(), cp));
    BOOST_CHECK(!CheckTxProofOfWork(weak_tx, target, anchor->GetBlockHash(), cp));
}

//! The per-transaction proof-of-work must not be ground while cs_vault is held.
//!
//! At mainnet edge bits the grind runs for tens of seconds to minutes. Holding the
//! vault lock across it makes every other vault operation — the GUI's own timers,
//! the transaction table, and every RPC — block for that whole time, which was
//! observed on a GUI test node as a frozen desktop and a `getbalances` that took 235 s against
//! 0.00 s idle. Nothing about the grind needs the lock: it reads the chain, not the
//! vault, and writes only nAnchorHeight, nCycle and nPowNonce on a local transaction.
BOOST_FIXTURE_TEST_CASE(create_transaction_does_not_hold_vault_lock_while_grinding, SpendTestingSetup)
{
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    auto vault = CreateSyncedVault(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey, coinbasePQKey);

    std::atomic<bool> probed{false};
    std::atomic<bool> lock_was_available{false};

    // Runs on the grinding thread, once, partway through the proof-of-work.
    const auto progress = [&](uint32_t) {
        if (probed.exchange(true)) return;
        // cs_vault is recursive, so probing it from this thread would succeed even
        // while it is held. Ask from a thread that holds nothing.
        std::thread probe{[&] {
            TRY_LOCK(vault->cs_vault, locked);
            lock_was_available = bool(locked);
        }};
        probe.join();
    };

    CRecipient recipient{WitnessV2SLHDSA{}, 1 * COIN};
    CCoinControl coin_control;
    coin_control.m_change_type = OutputType::SLHDSA;
    auto res = CreateTransaction(*vault, {recipient}, /*change_pos=*/std::nullopt, coin_control,
                                 /*sign=*/true, progress, /*tx_proof_cancel=*/{});
    BOOST_REQUIRE_MESSAGE(res, util::ErrorString(res).original);

    // Guards the guard: without this, a grind that never reported progress would
    // leave lock_was_available false and look like the very bug being tested for.
    BOOST_REQUIRE_MESSAGE(probed.load(), "the grind never reported progress, so the lock was never probed");
    BOOST_CHECK_MESSAGE(lock_was_available.load(),
                        "cs_vault was held during the proof-of-work grind; every other vault "
                        "operation blocks for the grind's full duration");
}

// F-727: a graphics helper that fails on the transfer path is benched and the
// proof is finished on the processor. The card's fault text sends the operator
// to the debug log, which used to say nothing about it.
BOOST_FIXTURE_TEST_CASE(a_failed_graphics_helper_is_logged_on_the_transfer_path, SpendTestingSetup)
{
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    auto vault = CreateSyncedVault(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey, coinbasePQKey);

    // The stub lists one card (its default listing) and exits 2 on every solve.
    const fs::path script{m_path_root / "f727-helper.stub"};
    {
        std::ofstream f{script};
        f << "exit 2\n";
    }
    CpuOnlyGrind::SetEnv("QS_SOLVER_STUB_SCRIPT", fs::PathToString(script));
    CpuOnlyGrind::SetEnv("CUCKATOO_GPU_SOLVER", SOLVER_STUB_PATH);
    cuckatoo::ResetGpuDiscoveryForTesting();

    CRecipient recipient{WitnessV2SLHDSA{}, 1 * COIN};
    CCoinControl coin_control;
    coin_control.m_change_type = OutputType::SLHDSA;
    {
        ASSERT_DEBUG_LOG("tx-pow: graphics helper failed on device pci:0000:01:00.0 (status=solver-error): the helper exited with code 2");
        auto res = CreateTransaction(*vault, {recipient}, /*change_pos=*/std::nullopt, coin_control);
        BOOST_CHECK_MESSAGE(res, util::ErrorString(res).original);
    }
    CpuOnlyGrind::SetEnv("QS_SOLVER_STUB_SCRIPT", std::nullopt);
    CpuOnlyGrind::SetEnv("CUCKATOO_GPU_SOLVER", std::nullopt);
    cuckatoo::ResetGpuDiscoveryForTesting();
    fs::remove(script);
}

// fTxPowNoCycle is an opt-in sandbox boundary for tests whose subject is transaction
// handling rather than the Cuckatoo solver. It already skips cycle verification; the
// creation path must skip the real solver too, while still satisfying the same
// transaction-specific proof-hash target that validation keeps enabled.
BOOST_FIXTURE_TEST_CASE(no_cycle_mode_skips_solver_but_meets_target, NoCycleTestChain100Setup)
{
    auto vault = CreateSyncedVault(*m_node.chain,
                                   WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()),
                                   coinbaseKey);

    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(ArithToUint256(1)), 0});
    tx.vout.emplace_back(COIN, CScript{});
    const auto anchor_height = TxPowAnchorHeight(*vault);
    BOOST_REQUIRE(anchor_height);

    bool solver_reported_progress{false};
    constexpr uint64_t charged_bytes{300'000};
    // The same inputs GrindTransactionPow derives its target from: the
    // transaction's own output count. A different count would assert a target
    // the grind never promised (F-668, S0207-C-02).
    const uint256 target = vault->chain().txPowTarget(*anchor_height, charged_bytes, tx.vout.size(), tx.vin.size());
    // At 300'000 bytes even the sandbox base of 1 needs work above 1, so the
    // target is a real bound.
    BOOST_REQUIRE(UintToArith256(target) < ~arith_uint256(0) / 32);
    const auto error = GrindTransactionPow(*vault, tx, charged_bytes, *anchor_height,
                                           [&](uint32_t) { solver_reported_progress = true; });

    BOOST_CHECK(!error);
    BOOST_CHECK(!solver_reported_progress);
    BOOST_CHECK_EQUAL(tx.nAnchorHeight, static_cast<uint32_t>(*anchor_height));
    BOOST_CHECK_LE(UintToArith256(cuckatoo::CuckatooProofHash(tx.nCycle)), UintToArith256(target));
}

// "Signing transaction failed" must say why (F-520). A locked vault has no keys, and
// the per-input script error it produces ("invalid stack size") points nowhere near
// the cause, so the lock is named instead -- in the message and in the log.
BOOST_FIXTURE_TEST_CASE(signing_failure_names_a_locked_vault, SpendTestingSetup)
{
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    auto vault = CreateSyncedVault(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey, coinbasePQKey);
    BOOST_REQUIRE(vault->EncryptVault(SecureString{"test"}));
    BOOST_REQUIRE(vault->Lock());
    BOOST_REQUIRE(vault->IsLocked());

    CRecipient recipient{WitnessV2SLHDSA{}, 1 * COIN};
    CCoinControl coin_control;
    coin_control.m_change_type = OutputType::SLHDSA;
    {
        ASSERT_DEBUG_LOG("Signing transaction failed: locked=1");
        auto res = CreateTransaction(*vault, {recipient}, /*change_pos=*/std::nullopt, coin_control);
        BOOST_REQUIRE(!res);
        BOOST_CHECK_EQUAL(util::ErrorString(res).original, "Signing transaction failed: the vault locked again before the transfer was signed. Try the transfer again.");
    }
}

// Unlocked but without the key: the message carries the input and its reason.
BOOST_FIXTURE_TEST_CASE(signing_failure_names_the_input_and_reason, SpendTestingSetup)
{
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    auto vault = std::make_unique<CVault>(m_node.chain.get(), "", CreateMockableVaultDatabase());
    {
        LOCK2(vault->cs_vault, ::cs_main);
        const CChain& cchain = m_node.chainman->ActiveChain();
        vault->SetLastBlockProcessed(cchain.Height(), cchain.Tip()->GetBlockHash());
        vault->SetVaultFlag(VAULT_FLAG_DESCRIPTORS);
        vault->SetVaultFlag(VAULT_FLAG_DISABLE_PRIVATE_KEYS);
        FlatSigningProvider provider;
        std::string error;
        // Watch-only for the witness v2 coinbases (outputs are witness v2 from the fork, D8).
        auto descs = Parse("slh(" + HexStr(coinbasePQKey.pk) + ")", provider, error, /*require_checksum=*/false);
        BOOST_REQUIRE_EQUAL(descs.size(), 1U);
        VaultDescriptor w_desc(std::move(descs.at(0)), 0, 0, 1, 1);
        BOOST_REQUIRE(vault->AddVaultDescriptor(w_desc, provider, "", false));
    }
    {
        VaultRescanReserver reserver(*vault);
        reserver.reserve();
        const auto genesis = WITH_LOCK(::cs_main, return m_node.chainman->ActiveChain().Genesis()->GetBlockHash());
        const auto result = vault->ScanForVaultTransactions(genesis, /*start_height=*/0, /*max_height=*/{}, reserver, /*fUpdate=*/false, /*save_progress=*/false);
        BOOST_REQUIRE(result.status == CVault::ScanResult::SUCCESS);
    }
    BOOST_REQUIRE(!vault->IsLocked());

    // One preselected input, so the message's "1 of 1" is fixed.
    const COutPoint spent{WITH_LOCK(vault->cs_vault, return AvailableCoins(*vault).All().at(0).outpoint)};
    CRecipient recipient{WitnessV2SLHDSA{}, 1 * COIN};
    CCoinControl coin_control;
    coin_control.m_change_type = OutputType::SLHDSA;
    coin_control.m_allow_other_inputs = false;
    coin_control.Select(spent);
    // A watch-only vault has no change keys of its own.
    coin_control.destChange = WitnessV2SLHDSA{uint256{Span<const unsigned char>{coinbasePQKey.pk}}};
    // The input is witness v2 (D8): with no key the signer leaves its witness empty, and the
    // interpreter's reason for that input is the one reported.
    {
        ASSERT_DEBUG_LOG("Signing transaction failed: input 0 (" + spent.ToString() + "): Witness program was passed an empty witness");
        auto res = CreateTransaction(*vault, {recipient}, /*change_pos=*/std::nullopt, coin_control, /*sign=*/true);
        BOOST_REQUIRE(!res);
        BOOST_CHECK_EQUAL(util::ErrorString(res).original, "Signing transaction failed for input 1 of 1: Witness program was passed an empty witness");
    }
}

// An input the vault holds no transaction for is reported, not dropped.
BOOST_FIXTURE_TEST_CASE(signing_reports_an_input_not_in_the_vault, SpendTestingSetup)
{
    auto vault = CreateSyncedVault(*m_node.chain, WITH_LOCK(Assert(m_node.chainman)->GetMutex(), return m_node.chainman->ActiveChain()), coinbaseKey, coinbasePQKey);
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint{Txid::FromUint256(ArithToUint256(1)), 0});
    tx.vout.emplace_back(COIN, CScript{});
    std::map<int, bilingual_str> input_errors;
    BOOST_CHECK(!WITH_LOCK(vault->cs_vault, return vault->SignTransaction(tx, input_errors)));
    BOOST_REQUIRE_EQUAL(input_errors.size(), 1U);
    BOOST_CHECK_EQUAL(input_errors.at(0).original, "Input not found in this vault");
}



// F-714: max_tx_weight is a cap on the finished transaction. Coin selection's no-input
// estimate left out the 176-byte anchor and proof tail (704 weight), and the final size
// check compared only against MAX_STANDARD_TX_WEIGHT, so a capped spend could come back up
// to 704 weight over the cap (fuzz seed s144: cap 994, one input, two outputs, 1556).
BOOST_FIXTURE_TEST_CASE(max_tx_weight_caps_the_finished_transaction, SpendTestingSetup)
{
    // Fund a second vault with one witness v2 coin (outputs are witness v2 from the
    // post-quantum fork, D8), so the spend below has one input of a known shape.
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    auto& chainman{*Assert(m_node.chainman)};
    auto funder = CreateSyncedVault(*m_node.chain, WITH_LOCK(chainman.GetMutex(), return chainman.ActiveChain()), coinbaseKey, coinbasePQKey);
    const CKey key{GenerateRandomKey()};
    const pq_test::PQKey pq_key{pq_test::MakePQKey(/*tweak=*/2)};
    const CTxDestination dest{WitnessV2SLHDSA{uint256{Span<const unsigned char>{pq_key.pk}}}};
    CCoinControl fund_control;
    fund_control.m_change_type = OutputType::SLHDSA;
    const auto funding{CreateTransaction(*funder, {{dest, 5 * COIN}}, /*change_pos=*/std::nullopt, fund_control)};
    BOOST_REQUIRE_MESSAGE(funding, util::ErrorString(funding).original);
    CreateAndProcessBlock({CMutableTransaction(*funding->tx)}, pq_test::V2Script(coinbasePQKey));
    auto vault = CreateSyncedVault(*m_node.chain, WITH_LOCK(chainman.GetMutex(), return chainman.ActiveChain()), key, pq_key);
    BOOST_REQUIRE_EQUAL(WITH_LOCK(vault->cs_vault, return AvailableCoins(*vault).GetTotalAmount()), 5 * COIN);

    const CRecipient recipient{WitnessV2SLHDSA{}, 1 * COIN};
    const auto create{[&](std::optional<int> cap) {
        CCoinControl coin_control;
        coin_control.m_change_type = OutputType::SLHDSA;
        coin_control.m_max_tx_weight = cap;
        return CreateTransaction(*vault, {recipient}, /*change_pos=*/std::nullopt, coin_control);
    }};

    // Uncapped: one input, the recipient and change.
    const auto uncapped{create(std::nullopt)};
    BOOST_REQUIRE_MESSAGE(uncapped, util::ErrorString(uncapped).original);
    BOOST_REQUIRE_EQUAL(uncapped->tx->vin.size(), 1U);
    BOOST_REQUIRE_EQUAL(uncapped->tx->vout.size(), 2U);
    const int weight{static_cast<int>(GetTransactionWeight(*uncapped->tx))};
    // An SLH-DSA signature has one size: the input's witness is one element of exactly
    // SLHDSA_SIGNATURE_SIZE bytes (SIGHASH_DEFAULT, no hash-type byte), with no shorter
    // signing to allow for. Its input weighs 41 * 4 + 1 + 3 + 7856 = 8024, a whole number of
    // virtual bytes, so selection's per-input round-up adds nothing either: selection's bound
    // is the finished weight.
    const auto check_v2_witness{[](const CTransaction& tx) {
        for (const CTxIn& txin : tx.vin) {
            BOOST_REQUIRE(txin.scriptSig.empty());
            BOOST_REQUIRE_EQUAL(txin.scriptWitness.stack.size(), 1U);
            BOOST_REQUIRE_EQUAL(txin.scriptWitness.stack[0].size(), SLHDSA_SIGNATURE_SIZE);
        }
    }};
    check_v2_witness(*uncapped->tx);
    const int bound{weight};
    BOOST_TEST_MESSAGE("uncapped weight " << weight << ", selection bound " << bound);

    // The s144 shape: a cap the transaction exceeds is refused, never overshot.
    const auto over{create(994)};
    BOOST_REQUIRE_LT(994, weight);
    if (over) BOOST_ERROR("cap 994 returned a transaction of weight " << GetTransactionWeight(*over->tx));

    // The signed-size estimate is exact for this shape: the bound.
    {
        LOCK(vault->cs_vault);
        CCoinControl coin_control;
        BOOST_CHECK_EQUAL(CalculateMaximumSignedTxSize(*uncapped->tx, vault.get(), &coin_control).weight, bound);
    }

    // A cap exactly at the bound succeeds (F-714 ruling A), and the transaction weighs the bound.
    const auto at_weight{create(bound)};
    BOOST_REQUIRE_MESSAGE(at_weight, util::ErrorString(at_weight).original);
    check_v2_witness(*at_weight->tx);
    BOOST_CHECK_EQUAL(static_cast<int>(GetTransactionWeight(*at_weight->tx)), bound);
    // One under the bound is refused at selection, never returned over the cap.
    const auto under{create(bound - 1)};
    if (under) BOOST_ERROR("cap " << bound - 1 << " returned a transaction of weight " << GetTransactionWeight(*under->tx));
    if (!under) BOOST_CHECK_EQUAL(util::ErrorString(under).original, "The inputs size exceeds the maximum weight. Please try sending a smaller amount or manually consolidating your vault's UTXOs");
}

BOOST_FIXTURE_TEST_CASE(max_tx_weight_never_under_budgets_a_witness_spend, SpendTestingSetup)
{
    // F-714: a spend of a witness program carries the witness marker and flag, which
    // selection must budget. Fund a second vault with one witness v2 coin (outputs are
    // witness v2 from the post-quantum fork, D8), then spend it under
    // caps around its finished weight. Selection may refuse a cap the transaction would
    // have met, but must never pass one the finished transaction exceeds: that would reach
    // the final size check as "Transaction too large".
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    auto& chainman{*Assert(m_node.chainman)};
    auto funder = CreateSyncedVault(*m_node.chain, WITH_LOCK(chainman.GetMutex(), return chainman.ActiveChain()), coinbaseKey, coinbasePQKey);
    const CKey witness_key{GenerateRandomKey()};
    const pq_test::PQKey witness_pq_key{pq_test::MakePQKey(/*tweak=*/2)};
    const CTxDestination witness_dest{WitnessV2SLHDSA{uint256{Span<const unsigned char>{witness_pq_key.pk}}}};
    CCoinControl fund_control;
    fund_control.m_change_type = OutputType::SLHDSA;
    const auto funding{CreateTransaction(*funder, {{witness_dest, 5 * COIN}}, /*change_pos=*/std::nullopt, fund_control)};
    BOOST_REQUIRE_MESSAGE(funding, util::ErrorString(funding).original);
    CreateAndProcessBlock({CMutableTransaction(*funding->tx)}, pq_test::V2Script(coinbasePQKey));
    auto vault = CreateSyncedVault(*m_node.chain, WITH_LOCK(chainman.GetMutex(), return chainman.ActiveChain()), witness_key, witness_pq_key);
    BOOST_REQUIRE_EQUAL(WITH_LOCK(vault->cs_vault, return AvailableCoins(*vault).GetTotalAmount()), 5 * COIN);

    const CRecipient recipient{WitnessV2SLHDSA{}, 1 * COIN};
    const auto create{[&](std::optional<int> cap) {
        CCoinControl coin_control;
        coin_control.m_change_type = OutputType::SLHDSA;
        coin_control.m_max_tx_weight = cap;
        return CreateTransaction(*vault, {recipient}, /*change_pos=*/std::nullopt, coin_control);
    }};
    const auto uncapped{create(std::nullopt)};
    BOOST_REQUIRE_MESSAGE(uncapped, util::ErrorString(uncapped).original);
    BOOST_REQUIRE_EQUAL(uncapped->tx->vin.size(), 1U);
    BOOST_REQUIRE(!uncapped->tx->vin[0].scriptWitness.IsNull());
    const int weight{static_cast<int>(GetTransactionWeight(*uncapped->tx))};
    BOOST_TEST_MESSAGE("uncapped witness spend weight " << weight);

    bool met_a_cap{false};
    for (int cap{weight - 8}; cap <= weight + 8; ++cap) {
        const auto res{create(cap)};
        if (res) {
            BOOST_CHECK_LE(GetTransactionWeight(*res->tx), cap);
            met_a_cap = true;
        } else {
            BOOST_CHECK_MESSAGE(util::ErrorString(res).original == "The inputs size exceeds the maximum weight. Please try sending a smaller amount or manually consolidating your vault's UTXOs",
                                "cap " << cap << ": " << util::ErrorString(res).original);
        }
    }
    BOOST_CHECK(met_a_cap);
}

BOOST_FIXTURE_TEST_CASE(max_tx_weight_is_tight_for_two_witness_inputs, SpendTestingSetup)
{
    // F-714: one spend with two witness v2 inputs. Selection sizes each witness input in
    // whole virtual bytes, so its bound sits above the finished weight by the inputs'
    // round-up and by nothing else: a cap at the bound succeeds, and one under it is
    // refused at selection, never by the final "Transaction too large" check.
    CreateAndProcessBlock({}, pq_test::V2Script(coinbasePQKey));
    auto& chainman{*Assert(m_node.chainman)};
    auto funder = CreateSyncedVault(*m_node.chain, WITH_LOCK(chainman.GetMutex(), return chainman.ActiveChain()), coinbaseKey, coinbasePQKey);
    const CKey key{GenerateRandomKey()};
    const pq_test::PQKey pq_key{pq_test::MakePQKey(/*tweak=*/2)};
    const CTxDestination dest{WitnessV2SLHDSA{uint256{Span<const unsigned char>{pq_key.pk}}}};
    CCoinControl fund_control;
    fund_control.m_change_type = OutputType::SLHDSA;
    const auto funding{CreateTransaction(*funder, {{dest, 2 * COIN}, {dest, 2 * COIN}}, /*change_pos=*/std::nullopt, fund_control)};
    BOOST_REQUIRE_MESSAGE(funding, util::ErrorString(funding).original);
    CreateAndProcessBlock({CMutableTransaction(*funding->tx)}, pq_test::V2Script(coinbasePQKey));
    auto vault = CreateSyncedVault(*m_node.chain, WITH_LOCK(chainman.GetMutex(), return chainman.ActiveChain()), key, pq_key);
    BOOST_REQUIRE_EQUAL(WITH_LOCK(vault->cs_vault, return AvailableCoins(*vault).GetTotalAmount()), 4 * COIN);

    // 3 coins out of two 2-coin coins: selection has to take both.
    const CRecipient recipient{WitnessV2SLHDSA{}, 3 * COIN};
    const auto create{[&](std::optional<int> cap) {
        CCoinControl coin_control;
        coin_control.m_change_type = OutputType::SLHDSA;
        coin_control.m_max_tx_weight = cap;
        return CreateTransaction(*vault, {recipient}, /*change_pos=*/std::nullopt, coin_control);
    }};
    const auto uncapped{create(std::nullopt)};
    BOOST_REQUIRE_MESSAGE(uncapped, util::ErrorString(uncapped).original);
    BOOST_REQUIRE_EQUAL(uncapped->tx->vin.size(), 2U);
    for (const CTxIn& txin : uncapped->tx->vin) BOOST_REQUIRE(!txin.scriptWitness.IsNull());
    const int weight{static_cast<int>(GetTransactionWeight(*uncapped->tx))};

    // The signed-size estimate counts exact weights: it is the finished weight at the
    // largest signatures. Each input's own estimated weight is what one input adds over
    // none, less the marker and flag its witness brings.
    int estimate, round_up{0};
    {
        LOCK(vault->cs_vault);
        CCoinControl coin_control;
        estimate = CalculateMaximumSignedTxSize(*uncapped->tx, vault.get(), &coin_control).weight;
        CMutableTransaction no_inputs{*uncapped->tx};
        no_inputs.vin.clear();
        const int64_t none{CalculateMaximumSignedTxSize(CTransaction{no_inputs}, vault.get(), &coin_control).weight};
        for (const CTxIn& txin : uncapped->tx->vin) {
            CMutableTransaction only_this{*uncapped->tx};
            only_this.vin = {txin};
            const int64_t input_weight{CalculateMaximumSignedTxSize(CTransaction{only_this}, vault.get(), &coin_control).weight - none - 2};
            round_up += static_cast<int>((WITNESS_SCALE_FACTOR - input_weight % WITNESS_SCALE_FACTOR) % WITNESS_SCALE_FACTOR);
        }
    }
    BOOST_REQUIRE_GE(estimate, weight);
    const int bound{estimate + round_up};
    BOOST_TEST_MESSAGE("two-input spend weight " << weight << ", estimate " << estimate << " (round-up " << round_up << "), selection bound " << bound);

    const auto at_bound{create(bound)};
    BOOST_REQUIRE_MESSAGE(at_bound, "cap " << bound << ": " << util::ErrorString(at_bound).original);
    BOOST_CHECK_LE(GetTransactionWeight(*at_bound->tx), bound);
    const auto under{create(bound - 1)};
    if (under) BOOST_ERROR("cap " << bound - 1 << " passed selection: weight " << GetTransactionWeight(*under->tx));
    if (!under) BOOST_CHECK_EQUAL(util::ErrorString(under).original, "The inputs size exceeds the maximum weight. Please try sending a smaller amount or manually consolidating your vault's UTXOs");
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace vault
