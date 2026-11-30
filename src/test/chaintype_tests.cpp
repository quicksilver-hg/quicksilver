// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <util/chaintype.h>

#include <boost/test/unit_test.hpp>

BOOST_AUTO_TEST_SUITE(chaintype_tests)

BOOST_AUTO_TEST_CASE(signet_is_not_selectable)
{
    BOOST_CHECK(!ChainTypeFromString("signet").has_value());
}

BOOST_AUTO_TEST_CASE(test_alias_is_not_selectable)
{
    BOOST_CHECK(!ChainTypeFromString("test").has_value());
}

// S0330-C-01: the three accepted spellings map to their chains and round-trip through
// ChainTypeToString(); near misses stay rejected.
BOOST_AUTO_TEST_CASE(accepted_names_map_and_round_trip)
{
    BOOST_CHECK(ChainTypeFromString("main") == ChainType::MAIN);
    BOOST_CHECK(ChainTypeFromString("publictest") == ChainType::PUBLIC_TEST);
    BOOST_CHECK(ChainTypeFromString("sandbox") == ChainType::SANDBOX);
    for (const ChainType chain : {ChainType::MAIN, ChainType::PUBLIC_TEST, ChainType::SANDBOX}) {
        BOOST_CHECK(ChainTypeFromString(ChainTypeToString(chain)) == chain);
    }
    for (const char* name : {"", "Main", "MAIN", "main ", "public_test", "publicTest", "regtest", "testnet"}) {
        BOOST_CHECK_MESSAGE(!ChainTypeFromString(name).has_value(), name);
    }
}

BOOST_AUTO_TEST_SUITE_END()
