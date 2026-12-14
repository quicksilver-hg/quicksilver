// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Direct tests for kernel paths the source audit found covered only indirectly (F-674).

#include <kernel/chainparams.h>
#include <kernel/checks.h>
#include <kernel/context.h>
#include <kernel/relaypool_removal_reason.h>
#include <random.h>
#include <util/result.h>
#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <array>
#include <string>

BOOST_FIXTURE_TEST_SUITE(kernel_coverage_tests, BasicTestingSetup)

// S0075-A-03: SanityChecks succeeds on a working RNG.
BOOST_AUTO_TEST_CASE(sanity_checks_pass)
{
    const kernel::Context context{};
    const auto result{kernel::SanityChecks(context)};
    BOOST_CHECK_MESSAGE(result, util::ErrorString(result).original);
}

// S0075-A-03: with an OS randomness source that never writes, Random_SanityCheck gives up after its
// tries and SanityChecks refuses startup with its error. Restoring the OS source passes again.
BOOST_AUTO_TEST_CASE(sanity_checks_fail_without_os_randomness)
{
    struct RestoreOsSource {
        ~RestoreOsSource() { Random_SetSanityCheckSourceForTesting(nullptr); }
    } restore;
    Random_SetSanityCheckSourceForTesting([](unsigned char*) {});
    BOOST_CHECK(!Random_SanityCheck());
    const kernel::Context context{};
    const auto result{kernel::SanityChecks(context)};
    BOOST_REQUIRE(!result);
    BOOST_CHECK_EQUAL(util::ErrorString(result).original, "OS cryptographic RNG sanity check failure. Aborting.");

    Random_SetSanityCheckSourceForTesting(nullptr);
    BOOST_CHECK(Random_SanityCheck());
    BOOST_CHECK(kernel::SanityChecks(context));
}

// S0076-C-03: pin each chain's network magic and keep the three distinct. A changed main or publictest
// magic splits the node from the live network; test/functional/test_framework/messages.py repeats them.
BOOST_AUTO_TEST_CASE(network_magics_pinned_and_distinct)
{
    const MessageStartChars main{CChainParams::Main()->MessageStart()};
    const MessageStartChars publictest{CChainParams::PublicTest()->MessageStart()};
    const MessageStartChars sandbox{CChainParams::Sandbox({})->MessageStart()};
    BOOST_CHECK((main == MessageStartChars{0x48, 0x47, 0x51, 0x53}));
    BOOST_CHECK((publictest == MessageStartChars{0x48, 0x47, 0x51, 0x56}));
    BOOST_CHECK((sandbox == MessageStartChars{0x48, 0x47, 0x51, 0x52}));
    BOOST_CHECK(main != publictest);
    BOOST_CHECK(main != sandbox);
    BOOST_CHECK(publictest != sandbox);
}

// S0078-C-05: the seven removal-reason strings (they reach the relay-pool trace and the validation-interface log).
BOOST_AUTO_TEST_CASE(removal_reason_strings)
{
    BOOST_CHECK_EQUAL(RemovalReasonToString(RelayPoolRemovalReason::EXPIRY), "expiry");
    BOOST_CHECK_EQUAL(RemovalReasonToString(RelayPoolRemovalReason::SIZELIMIT), "sizelimit");
    BOOST_CHECK_EQUAL(RemovalReasonToString(RelayPoolRemovalReason::REORG), "reorg");
    BOOST_CHECK_EQUAL(RemovalReasonToString(RelayPoolRemovalReason::BLOCK), "block");
    BOOST_CHECK_EQUAL(RemovalReasonToString(RelayPoolRemovalReason::CONFLICT), "conflict");
    BOOST_CHECK_EQUAL(RemovalReasonToString(RelayPoolRemovalReason::REPLACED), "replaced");
    BOOST_CHECK_EQUAL(RemovalReasonToString(RelayPoolRemovalReason::STALE_ANCHOR), "stale anchor");
}

BOOST_AUTO_TEST_SUITE_END()
