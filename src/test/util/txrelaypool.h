// Copyright (c) 2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_TEST_UTIL_TXRELAYPOOL_H
#define QUICKSILVER_TEST_UTIL_TXRELAYPOOL_H

#include <txrelaypool.h>
#include <util/time.h>

namespace node {
struct NodeContext;
}

CTxRelayPool::Options RelayPoolOptionsForTest(const node::NodeContext& node);

struct TestRelayPoolEntryHelper {
    // Default values
    NodeSeconds time{};
    unsigned int nHeight{1};
    uint64_t m_sequence{0};
    bool spendsCoinbase{false};
    unsigned int sigOpCost{4};
    LockPoints lp;
    arith_uint256 txwork_surplus{0};

    CTxRelayPoolEntry FromTx(const CMutableTransaction& tx) const;
    CTxRelayPoolEntry FromTx(const CTransactionRef& tx) const;

    // Change the default value
    TestRelayPoolEntryHelper& Time(NodeSeconds tp) { time = tp; return *this; }
    TestRelayPoolEntryHelper& Height(unsigned int _height) { nHeight = _height; return *this; }
    TestRelayPoolEntryHelper& Sequence(uint64_t _seq) { m_sequence = _seq; return *this; }
    TestRelayPoolEntryHelper& SpendsCoinbase(bool _flag) { spendsCoinbase = _flag; return *this; }
    TestRelayPoolEntryHelper& SigOpsCost(unsigned int _sigopsCost) { sigOpCost = _sigopsCost; return *this; }
    TestRelayPoolEntryHelper& TxWorkSurplus(arith_uint256 _surplus) { txwork_surplus = _surplus; return *this; }
};

/** One-line wrapper for creating a relaypool changeset with a single transaction
 *  and applying it. */
void AddToRelayPool(CTxRelayPool& tx_pool, const CTxRelayPoolEntry& entry);

#endif // QUICKSILVER_TEST_UTIL_TXRELAYPOOL_H
