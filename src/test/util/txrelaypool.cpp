// Copyright (c) 2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <test/util/txrelaypool.h>

#include <chainparams.h>
#include <node/context.h>
#include <node/relaypool_args.h>
#include <txrelaypool.h>
#include <util/check.h>
#include <util/time.h>
#include <validation.h>

#include <type_traits>
#include <utility>

namespace {

#define REMOVED_RESULT_PAYLOAD(name) m_base_##name

template <typename T, typename = void>
struct HasRemovedResultPayload : std::false_type {};

template <typename T>
struct HasRemovedResultPayload<T, std::void_t<decltype(std::declval<const T&>().REMOVED_RESULT_PAYLOAD(fees))>> : std::true_type {};

static_assert(!HasRemovedResultPayload<RelayPoolAcceptResult>::value,
              "RelayPoolAcceptResult must not expose removed base fee payload");

#undef REMOVED_RESULT_PAYLOAD

} // namespace

using node::NodeContext;

CTxRelayPool::Options RelayPoolOptionsForTest(const NodeContext& node)
{
    CTxRelayPool::Options relaypool_opts{
        // Default to always checking relaypool regardless of
        // chainparams.DefaultConsistencyChecks for tests
        .check_ratio = 1,
        .signals = node.validation_signals.get(),
    };
    const auto result{ApplyArgsManOptions(*node.args, ::Params(), relaypool_opts)};
    Assert(result);
    return relaypool_opts;
}

CTxRelayPoolEntry TestRelayPoolEntryHelper::FromTx(const CMutableTransaction& tx) const
{
    return FromTx(MakeTransactionRef(tx));
}

CTxRelayPoolEntry TestRelayPoolEntryHelper::FromTx(const CTransactionRef& tx) const
{
    return CTxRelayPoolEntry{tx, TicksSinceEpoch<std::chrono::seconds>(time), nHeight, m_sequence, spendsCoinbase, sigOpCost, lp, txwork_surplus};
}

void AddToRelayPool(CTxRelayPool& tx_pool, const CTxRelayPoolEntry& entry)
{
    LOCK2(cs_main, tx_pool.cs);
    auto changeset = tx_pool.GetChangeSet();
    changeset->StageAddition(entry.GetSharedTx(), entry.GetTime().count(), entry.GetHeight(), entry.GetSequence(),
            entry.GetSpendsCoinbase(), entry.GetSigOpCost(), entry.GetLockPoints(),
            entry.GetTxWorkSurplusValue());
    changeset->Apply();
}
