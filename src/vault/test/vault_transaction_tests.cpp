// Copyright (c) 2021 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <vault/transaction.h>

#include <primitives/transaction.h>
#include <streams.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <vault/test/vault_test_fixture.h>

#include <boost/test/unit_test.hpp>

#include <string>

namespace vault {
BOOST_FIXTURE_TEST_SUITE(vault_transaction_tests, VaultTestingSetup)

BOOST_AUTO_TEST_CASE(roundtrip)
{
    for (uint8_t hash = 0; hash < 5; ++hash) {
        for (int index = -2; index < 3; ++index) {
            TxState state = TxStateInterpretSerialized(TxStateUnrecognized{uint256{hash}, index});
            BOOST_CHECK_EQUAL(TxStateSerializedBlockHash(state), uint256{hash});
            BOOST_CHECK_EQUAL(TxStateSerializedIndex(state), index);
        }
    }
}

//! Expected vault.dat bytes: tx, state hash, state index, mapValue, order form, timestamps, fFromMe.
//! No vMerkleBranch, vtxPrev, fSpent, or empty "fromaccount" pad.
static DataStream ExpectedVaultTxDisk(const CVaultTx& wtx)
{
    mapValue_t stored = wtx.mapValue;
    if (wtx.nOrderPos != -1) {
        stored["n"] = util::ToString(wtx.nOrderPos);
    }
    if (wtx.nTimeSmart) {
        stored["timesmart"] = strprintf("%u", wtx.nTimeSmart);
    }
    DataStream expected;
    expected << TX_WITH_WITNESS(wtx.tx)
             << TxStateSerializedBlockHash(wtx.m_state)
             << TxStateSerializedIndex(wtx.m_state)
             << stored
             << wtx.vOrderForm
             << wtx.nTimeReceived
             << wtx.fFromMe;
    return expected;
}

static void FillSampleMetadata(CVaultTx& wtx)
{
    wtx.mapValue["comment"] = "memo";
    wtx.mapValue["to"] = "alice";
    wtx.vOrderForm.emplace_back("Message", "hi");
    wtx.nTimeReceived = 1'700'000'000;
    wtx.nTimeSmart = 1'700'000'100;
    wtx.fFromMe = true;
    wtx.nOrderPos = 42;
}

static void CheckDiskRoundTrip(const CVaultTx& wtx)
{
    DataStream actual;
    actual << wtx;
    BOOST_CHECK_EQUAL(HexStr(actual), HexStr(ExpectedVaultTxDisk(wtx)));
    BOOST_CHECK_EQUAL(HexStr(actual).find(HexStr(std::string{"fromaccount"})), std::string::npos);

    CVaultTx loaded{MakeTransactionRef(CMutableTransaction{}), TxStateInactive{}};
    actual >> loaded;

    BOOST_CHECK(*loaded.tx == *wtx.tx);
    BOOST_CHECK_EQUAL(TxStateString(loaded.m_state), TxStateString(wtx.m_state));
    BOOST_CHECK(loaded.mapValue == wtx.mapValue);
    BOOST_CHECK(loaded.vOrderForm == wtx.vOrderForm);
    BOOST_CHECK_EQUAL(loaded.nTimeReceived, wtx.nTimeReceived);
    BOOST_CHECK_EQUAL(loaded.nTimeSmart, wtx.nTimeSmart);
    BOOST_CHECK_EQUAL(loaded.fFromMe, wtx.fFromMe);
    BOOST_CHECK_EQUAL(loaded.nOrderPos, wtx.nOrderPos);
    BOOST_CHECK(!loaded.mapValue.count("fromaccount"));
    BOOST_CHECK(!loaded.mapValue.count("spent"));
    BOOST_CHECK(!loaded.mapValue.count("n"));
    BOOST_CHECK(!loaded.mapValue.count("timesmart"));
}

BOOST_AUTO_TEST_CASE(disk_format_omits_merkle_compat_padding)
{
    CMutableTransaction mtx;
    mtx.version = 2;
    mtx.nLockTime = 777;

    CVaultTx inactive{MakeTransactionRef(mtx), TxStateInactive{}};
    FillSampleMetadata(inactive);
    CheckDiskRoundTrip(inactive);

    CVaultTx abandoned{MakeTransactionRef(mtx), TxStateInactive{/*abandoned=*/true}};
    FillSampleMetadata(abandoned);
    CheckDiskRoundTrip(abandoned);

    CVaultTx unresolved_confirmed{MakeTransactionRef(mtx), TxStateBlockUnresolved{uint256{3}, /*index=*/5}};
    FillSampleMetadata(unresolved_confirmed);
    CheckDiskRoundTrip(unresolved_confirmed);

    CVaultTx unresolved_conflicted{MakeTransactionRef(mtx), TxStateBlockUnresolved{uint256{4}, /*index=*/-1}};
    FillSampleMetadata(unresolved_conflicted);
    CheckDiskRoundTrip(unresolved_conflicted);

    CVaultTx defaults{MakeTransactionRef(mtx), TxStateInactive{}};
    CheckDiskRoundTrip(defaults);
}

BOOST_AUTO_TEST_CASE(disk_format_matches_fixed_bytes)
{
    // S0210-A-01: vault.dat is a persistent mainnet format. ExpectedVaultTxDisk mirrors
    // Serialize, so a change made to both passes the round trip; these fixed bytes do not
    // move with either. Layout: the transaction (version 2, no inputs or outputs, nLockTime
    // 777, the 176-byte PoW tail), the state's block hash and index, mapValue (with "n" and
    // "timesmart" folded in), vOrderForm, nTimeReceived, fFromMe.
    CMutableTransaction mtx;
    mtx.version = 2;
    mtx.nLockTime = 777;

    CVaultTx defaults{MakeTransactionRef(mtx), TxStateInactive{}};
    DataStream defaults_disk;
    defaults_disk << defaults;
    BOOST_CHECK_EQUAL(HexStr(defaults_disk), "020000000000090300000000000000000000000000000000000000000000000000000000000000000000000000000000"
                                             "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
                                             "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
                                             "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
                                             "00000000000000000000000000000000000000000000000000000000000000000000000000");

    CVaultTx with_metadata{MakeTransactionRef(mtx), TxStateBlockUnresolved{uint256{3}, /*index=*/5}};
    FillSampleMetadata(with_metadata);
    DataStream metadata_disk;
    metadata_disk << with_metadata;
    BOOST_CHECK_EQUAL(HexStr(metadata_disk), "020000000000090300000000000000000000000000000000000000000000000000000000000000000000000000000000"
                                             "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
                                             "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
                                             "000000000000000000000000000000000000000000000000000000000000000000000000000000000000030000000000"
                                             "0000000000000000000000000000000000000000000000000000050000000407636f6d6d656e74046d656d6f016e0234"
                                             "320974696d65736d6172740a3137303030303031303002746f05616c69636501074d65737361676502686900f1536501");
}

BOOST_AUTO_TEST_CASE(live_states_serialize_and_reload)
{
    // S0210-A-04: the states a running vault holds map to these (hash, index) pairs on disk,
    // and reload, before any chain lookup, as these states. A confirmed transaction's height
    // is not stored, so it reloads unresolved; a relay-pool one reloads inactive.
    const uint256 block{7};
    const TxState confirmed{TxStateConfirmed{block, /*height=*/10, /*index=*/3}};
    BOOST_CHECK_EQUAL(TxStateSerializedBlockHash(confirmed), block);
    BOOST_CHECK_EQUAL(TxStateSerializedIndex(confirmed), 3);
    const TxState conflicted{TxStateBlockConflicted{block, /*height=*/10}};
    BOOST_CHECK_EQUAL(TxStateSerializedBlockHash(conflicted), block);
    BOOST_CHECK_EQUAL(TxStateSerializedIndex(conflicted), -1);
    const TxState in_relay_pool{TxStateInRelayPool{}};
    BOOST_CHECK_EQUAL(TxStateSerializedBlockHash(in_relay_pool), uint256::ZERO);
    BOOST_CHECK_EQUAL(TxStateSerializedIndex(in_relay_pool), 0);

    CMutableTransaction mtx;
    mtx.version = 2;
    mtx.nLockTime = 777;
    const auto reload{[&](const TxState& state) {
        CVaultTx wtx{MakeTransactionRef(mtx), TxStateInactive{}};
        wtx.m_state = state;
        DataStream disk;
        disk << wtx;
        CVaultTx loaded{MakeTransactionRef(CMutableTransaction{}), TxStateInactive{}};
        disk >> loaded;
        BOOST_CHECK(disk.empty());
        return TxStateString(loaded.m_state);
    }};
    BOOST_CHECK_EQUAL(reload(confirmed), TxStateString(TxState{TxStateBlockUnresolved{block, 3}}));
    BOOST_CHECK_EQUAL(reload(conflicted), TxStateString(TxState{TxStateBlockUnresolved{block, -1}}));
    BOOST_CHECK_EQUAL(reload(in_relay_pool), TxStateString(TxState{TxStateInactive{}}));
}

BOOST_AUTO_TEST_SUITE_END()
} // namespace vault
