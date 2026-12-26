// Copyright (c) 2024-present The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// CreateTransaction on the post-quantum chain (F-726): the sandbox chain's default fork heights, so
// the vault holds slh() descriptors and pays only witness v2 or OP_RETURN outputs (D8). Replaces
// vault_create_transaction, whose vault held pkh/wpkh/tr descriptors on a chain without the fork.
// The spend is built and proved but not signed (CreateTransaction's sign = false, as the send RPC
// and FundTransaction build it), so an iteration makes no SLH-DSA signature; the vault's keys are
// derived once, in init (PQVaultImage).

#include <addresstype.h>
#include <consensus/amount.h>
#include <consensus/validation.h>
#include <policy/policy.h>
#include <script/solver.h>
#include <test/fuzz/FuzzedDataProvider.h>
#include <test/fuzz/fuzz.h>
#include <test/fuzz/util.h>
#include <test/fuzz/util/vault_pq.h>
#include <test/util/random.h>
#include <test/util/setup_common.h>
#include <util/time.h>
#include <validation.h>
#include <vault/coincontrol.h>
#include <vault/spend.h>
#include <vault/test/util.h>
#include <vault/vault.h>

#include <algorithm>
#include <memory>
#include <optional>
#include <vector>

namespace vault {
namespace {
const TestingSetup* g_setup;
const PQVaultImage* g_image;

void initialize_setup()
{
    static const auto testing_setup = MakeNoLogFileContext<const TestingSetup>(ChainType::SANDBOX, {.extra_args = {"-txpownocycle"}});
    g_setup = testing_setup.get();
    static const PQVaultImage image{
        *g_setup->m_node.chain,
        "fuzzed_vault_a",
        "sqrv1wkfAGt6m8urozK3u8rQGJ72EqcN9rDXqwoNKuMbZBLKbk2gy9dhmzErD84KDNHrwCCAuaGSbvN6zrNDaMdDHrgCWAvwiiq6MLYENBN553A",
    };
    g_image = &image;
}

FUZZ_TARGET(vault_create_transaction_pq, .init = initialize_setup)
{
    SeedRandomStateForTest(SeedRand::ZEROS);
    FuzzedDataProvider fuzzed_data_provider{buffer.data(), buffer.size()};
    SetMockTime(std::chrono::seconds{ConsumeTime(fuzzed_data_provider)});
    const auto& node = g_setup->m_node;
    Chainstate& chainstate{node.chainman->ActiveChainstate()};
    PQFuzzedVault fuzzed_vault{*g_setup->m_node.chain, "fuzzed_vault_a", *g_image};

    // In the likely-success mode the change and the recipients are ones the vault
    // pays from the fork (D8): its own slhdsa destinations or OP_RETURN, not a fuzzed destination
    // or output type, which it mostly refuses.
    const bool likely_success{fuzzed_data_provider.ConsumeBool()};
    CCoinControl coin_control;
    if (fuzzed_data_provider.ConsumeBool()) coin_control.m_version = fuzzed_data_provider.ConsumeIntegral<unsigned int>();
    coin_control.m_avoid_partial_spends = fuzzed_data_provider.ConsumeBool();
    coin_control.m_include_unsafe_inputs = fuzzed_data_provider.ConsumeBool();
    CallOneOf(
        fuzzed_data_provider,
        [&] { coin_control.destChange = fuzzed_vault.GetDestination(fuzzed_data_provider); },
        [&] { if (!likely_success) coin_control.destChange = ConsumeTxDestination(fuzzed_data_provider); },
        [&] {
            // No change destination: the vault reserves a new one, unless it has handed out its quota.
            if (!fuzzed_vault.MayAskNew()) coin_control.destChange = fuzzed_vault.GetDestination(fuzzed_data_provider);
        });
    if (fuzzed_data_provider.ConsumeBool()) {
        coin_control.m_change_type = likely_success ? OutputType::SLHDSA : fuzzed_data_provider.PickValueInArray(OUTPUT_TYPES);
    }
    coin_control.m_allow_other_inputs = fuzzed_data_provider.ConsumeBool();
    if (fuzzed_data_provider.ConsumeBool()) coin_control.m_locktime = fuzzed_data_provider.ConsumeIntegral<unsigned int>();

    // S0213-A-03/A-04: draw funded values, recipient amounts and change_pos in
    // ranges where CreateTransaction usually succeeds (a ConsumeMoney draw over
    // all of MAX_MONEY almost never fits the funds), and exercise preselected
    // inputs, depth limits, m_max_tx_weight and m_avoid_address_reuse.
    const auto consume_amount = [&](CAmount max) {
        return likely_success ? fuzzed_data_provider.ConsumeIntegralInRange<CAmount>(COIN / 100, std::max<CAmount>(COIN / 100, max))
                              : ConsumeMoney(fuzzed_data_provider);
    };

    int next_locktime{0};
    CAmount all_values{0};
    std::vector<COutPoint> funded;
    LIMITED_WHILE(fuzzed_data_provider.ConsumeBool() || (likely_success && funded.empty()), 10000)
    {
        CMutableTransaction tx;
        tx.nLockTime = next_locktime++;
        tx.vout.resize(1);
        CAmount n_value{consume_amount(1000 * COIN)};
        all_values += n_value;
        if (all_values > MAX_MONEY) return;
        tx.vout[0].nValue = n_value;
        tx.vout[0].scriptPubKey = fuzzed_vault.GetScriptPubKey(fuzzed_data_provider);
        LOCK(fuzzed_vault.vault->cs_vault);
        auto txid{tx.GetHash()};
        auto ret{fuzzed_vault.vault->mapVault.emplace(std::piecewise_construct, std::forward_as_tuple(txid), std::forward_as_tuple(MakeTransactionRef(std::move(tx)), TxStateConfirmed{chainstate.m_chain.Tip()->GetBlockHash(), chainstate.m_chain.Height(), /*index=*/0}))};
        assert(ret.second);
        funded.emplace_back(txid, 0);
    }

    // Preselected inputs (all funded coins are confirmed at the tip: depth 1).
    std::vector<COutPoint> preselected;
    for (const auto& outpoint : funded) {
        if (fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 3) == 0) {
            coin_control.Select(outpoint);
            preselected.push_back(outpoint);
        }
    }
    if (fuzzed_data_provider.ConsumeBool()) {
        coin_control.m_min_depth = fuzzed_data_provider.ConsumeIntegralInRange<int>(0, 2);
        coin_control.m_max_depth = fuzzed_data_provider.ConsumeBool() ? 1 : DEFAULT_MAX_DEPTH;
    }
    std::optional<int> max_tx_weight;
    if (fuzzed_data_provider.ConsumeBool()) {
        max_tx_weight = fuzzed_data_provider.ConsumeIntegralInRange<int>(1, MAX_STANDARD_TX_WEIGHT);
        coin_control.m_max_tx_weight = max_tx_weight;
    }
    coin_control.m_avoid_address_reuse = fuzzed_data_provider.ConsumeBool();

    std::vector<CRecipient> recipients;
    LIMITED_WHILE(fuzzed_data_provider.ConsumeBool() || (likely_success && recipients.empty()), 100) {
        CTxDestination destination;
        CallOneOf(
            fuzzed_data_provider,
            [&] {
                destination = fuzzed_vault.GetDestination(fuzzed_data_provider);
            },
            [&] {
                CScript script;
                script << OP_RETURN;
                destination = CNoDestination{script};
            },
            [&] {
                destination = likely_success ? fuzzed_vault.GetDestination(fuzzed_data_provider) : ConsumeTxDestination(fuzzed_data_provider);
            }
        );
        // In the likely-success mode the recipients share at most half the funds.
        recipients.push_back({destination, /*nAmount=*/consume_amount(all_values / 2 / static_cast<CAmount>(recipients.size() + 1))});
    }

    std::optional<unsigned int> change_pos;
    if (fuzzed_data_provider.ConsumeBool()) {
        change_pos = likely_success ? fuzzed_data_provider.ConsumeIntegralInRange<unsigned int>(0, recipients.size())
                                    : fuzzed_data_provider.ConsumeIntegral<unsigned int>();
    }
    auto result = CreateTransaction(*fuzzed_vault.vault, recipients, change_pos, coin_control, /*sign=*/false);
    if (result) {
        LOCK(fuzzed_vault.vault->cs_vault);
        assert(fuzzed_vault.vault->GetDebit(*result->tx, ISMINE_SPENDABLE) == result->tx->GetValueOut());
        // From the fork every output is witness v2 or OP_RETURN (D8).
        for (const auto& out : result->tx->vout) assert(IsAllowedOutputFromPQFork(out.scriptPubKey));
        // Every preselected input is spent.
        for (const auto& outpoint : preselected) {
            assert(std::any_of(result->tx->vin.begin(), result->tx->vin.end(), [&](const CTxIn& in) { return in.prevout == outpoint; }));
        }
        // Depth limits: every funded coin has depth 1, so with a minimum depth
        // above 1 only preselected inputs may be spent (preset inputs skip the
        // depth filter, spend.cpp FetchSelectedInputs).
        if (coin_control.m_min_depth > 1) {
            for (const auto& in : result->tx->vin) {
                assert(std::find(preselected.begin(), preselected.end(), in.prevout) != preselected.end());
            }
        }
        // A transaction never exceeds the caller's max_tx_weight (F-714): the unsigned one, nor
        // the signed-size estimate, which bounds it once signed.
        if (max_tx_weight) {
            assert(GetTransactionWeight(*result->tx) <= *max_tx_weight);
            assert(CalculateMaximumSignedTxSize(*result->tx, fuzzed_vault.vault.get(), &coin_control).weight <= *max_tx_weight);
        }
        // A requested in-range change position is honoured when there is change.
        if (change_pos && result->change_pos && *change_pos <= recipients.size()) {
            assert(*result->change_pos == *change_pos);
        }
    }
}
} // namespace
} // namespace vault
