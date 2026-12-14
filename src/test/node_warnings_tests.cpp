// Copyright (c) 2024-present The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//

#include <common/lockedmemory.h>
#include <node/warnings.h>
#include <support/lockedpool.h>
#include <tinyformat.h>
#include <util/translation.h>

#include <test/util/logging.h>
#include <test/util/setup_common.h>

#include <algorithm>
#include <cstddef>
#include <limits>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(node_warnings_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(warnings)
{
    node::Warnings warnings;
    // On unreleased builds, a warning is generated automatically
    warnings.Unset(node::Warning::UNRELEASED_BUILD);

    // For these tests, we don't care what the exact warnings are, so
    // just refer to them as warning_1 and warning_2
    const auto warning_1{node::Warning::CLOCK_OUT_OF_SYNC};
    const auto warning_2{node::Warning::FATAL_INTERNAL_ERROR};

    // Ensure we start without any warnings
    BOOST_CHECK(warnings.GetMessages().size() == 0);
    // Add two warnings
    BOOST_CHECK(warnings.Set(warning_1, _("warning 1")));
    BOOST_CHECK(warnings.Set(warning_2, _("warning 2")));
    // Unset the second one
    BOOST_CHECK(warnings.Unset(warning_2));
    // Since it's already been unset, this should return false
    BOOST_CHECK(!warnings.Unset(warning_2));
    // We should now be able to set w2 again
    BOOST_CHECK(warnings.Set(warning_2, _("warning 2 - revision 1")));
    // Setting w2 again should return false since it's already set
    BOOST_CHECK(!warnings.Set(warning_2, _("warning 2 - revision 2")));

    // Verify messages are correct
    const auto messages{warnings.GetMessages()};
    BOOST_CHECK(messages.size() == 2);
    BOOST_CHECK(messages[0].original == "warning 1");
    BOOST_CHECK(messages[1].original == "warning 2 - revision 1");

    // Clearing all warnings should also clear all messages
    BOOST_CHECK(warnings.Unset(warning_1));
    BOOST_CHECK(warnings.Unset(warning_2));
    BOOST_CHECK(warnings.GetMessages().size() == 0);
}

namespace {
//! Hands out arenas from a backing buffer and never locks them, as the OS does
//! under a locked-memory limit too small for the pool.
class NeverLockingAllocator : public LockedPageAllocator
{
    std::vector<std::byte> m_backing;
    size_t m_next{0};

public:
    explicit NeverLockingAllocator(size_t arenas) : m_backing(arenas * LockedPool::ARENA_SIZE) {}
    void* AllocateLocked(size_t len, bool* locking_success) override
    {
        *locking_success = false;
        if (m_next + len > m_backing.size()) return nullptr;
        void* addr{m_backing.data() + m_next};
        m_next += len;
        return addr;
    }
    void FreeLocked(void*, size_t) override {}
    size_t GetLimit() override { return std::numeric_limits<size_t>::max(); }
};
} // namespace

// F-622: the first arena the OS will not lock logs one warning line and raises
// the node warning that getnetworkinfo, getblockchaininfo and the GUI show.
BOOST_AUTO_TEST_CASE(locked_memory_failure_raises_the_warning_once)
{
    node::Warnings warnings;
    warnings.Unset(node::Warning::UNRELEASED_BUILD);
    LockedPool pool(std::make_unique<NeverLockingAllocator>(2));

    int log_lines{0};
    {
        DebugLogHelper count{"lockedpool lock=failed", [&log_lines](const std::string* line) {
            if (line) ++log_lines;
            return false; // keep counting; finding none is checked below
        }};
        node::WarnOnLockedMemoryFailure(pool, warnings);
        BOOST_CHECK(warnings.GetMessages().empty());

        void* a0 = pool.alloc(LockedPool::ARENA_SIZE);
        BOOST_REQUIRE(a0);
        void* a1 = pool.alloc(LockedPool::ARENA_SIZE);
        BOOST_REQUIRE(a1);
        pool.free(a0);
        pool.free(a1);
    }
    BOOST_CHECK_EQUAL(log_lines, 1);
    const auto messages{warnings.GetMessages()};
    BOOST_REQUIRE_EQUAL(messages.size(), 1U);
    BOOST_CHECK(messages[0].original.find("could not be locked") != std::string::npos);
    BOOST_CHECK(!warnings.Set(node::Warning::LOCKED_MEMORY_UNAVAILABLE, Untranslated("again")));
    pool.SetLockingFailedNotifier(nullptr);
}

// A failure before the node is up (the pool is used from the first key operation)
// is reported when the notifier is installed.
BOOST_AUTO_TEST_CASE(locked_memory_failure_before_startup_is_reported_at_install)
{
    node::Warnings warnings;
    warnings.Unset(node::Warning::UNRELEASED_BUILD);
    LockedPool pool(std::make_unique<NeverLockingAllocator>(1));
    void* a0 = pool.alloc(16);
    BOOST_REQUIRE(a0);
    BOOST_CHECK(warnings.GetMessages().empty());
    {
        ASSERT_DEBUG_LOG("lockedpool lock=failed");
        node::WarnOnLockedMemoryFailure(pool, warnings);
    }
    BOOST_CHECK_EQUAL(warnings.GetMessages().size(), 1U);
    pool.SetLockingFailedNotifier(nullptr);
    pool.free(a0);
}

// F-622: quicksilver-agent and quicksilver-vault have no node warnings and no
// default log, so they print the same log line and the same warning once.
BOOST_AUTO_TEST_CASE(locked_memory_failure_is_printed_once_by_the_tools)
{
    LockedPool pool(std::make_unique<NeverLockingAllocator>(2));
    std::ostringstream out;
    common::PrintLockedMemoryFailure(pool, out);
    BOOST_CHECK(out.str().empty());

    void* a0 = pool.alloc(LockedPool::ARENA_SIZE);
    BOOST_REQUIRE(a0);
    void* a1 = pool.alloc(LockedPool::ARENA_SIZE);
    BOOST_REQUIRE(a1);
    pool.free(a0);
    pool.free(a1);
    pool.SetLockingFailedNotifier(nullptr);

    // The node's warning, word for word.
    node::Warnings warnings;
    warnings.Unset(node::Warning::UNRELEASED_BUILD);
    node::WarnOnLockedMemoryFailure(pool, warnings);
    pool.SetLockingFailedNotifier(nullptr);
    BOOST_REQUIRE_EQUAL(warnings.GetMessages().size(), 1U);

    const std::string expected{strprintf("Warning: lockedpool lock=failed locked_bytes=0 pool_bytes=%u warn=keys-may-be-swapped\n"
                                         "Warning: %s\n",
                                         LockedPool::ARENA_SIZE, warnings.GetMessages()[0].original)};
    BOOST_CHECK_EQUAL(out.str(), expected);
}

// A failure before the tool installs the notifier (the first key operation can
// come first) is printed at install.
BOOST_AUTO_TEST_CASE(locked_memory_failure_before_the_tool_installs_is_printed_at_install)
{
    LockedPool pool(std::make_unique<NeverLockingAllocator>(1));
    void* a0 = pool.alloc(16);
    BOOST_REQUIRE(a0);
    std::ostringstream out;
    common::PrintLockedMemoryFailure(pool, out);
    pool.SetLockingFailedNotifier(nullptr);
    pool.free(a0);
    const std::string printed{out.str()};
    BOOST_CHECK_EQUAL(std::count(printed.begin(), printed.end(), '\n'), 2);
    BOOST_CHECK(printed.starts_with("Warning: lockedpool lock=failed locked_bytes=0 pool_bytes="));
    BOOST_CHECK(printed.find(common::LockedMemoryUnavailableWarning().original) != std::string::npos);
}

BOOST_AUTO_TEST_SUITE_END()
