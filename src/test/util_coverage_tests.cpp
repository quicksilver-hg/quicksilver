// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Direct tests for utility paths the source audit found covered only indirectly (F-674).

#include <quicksilver-build-config.h> // IWYU pragma: keep

#include <clientversion.h>
#include <streams.h>
#include <test/data/asmap.raw.h>
#include <test/util/logging.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>
#include <util/asmap.h>
#include <util/check.h>
#include <util/exception.h>
#include <util/fs.h>
#include <util/syserror.h>
#include <util/thread.h>
#include <util/threadinterrupt.h>

#include <boost/test/unit_test.hpp>

#include <cerrno>
#include <chrono>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#ifdef WIN32
#include <windows.h>
#endif

using namespace std::chrono_literals;

namespace {
void WriteBytes(const fs::path& path, Span<const std::byte> bytes)
{
    AutoFile file{fsbridge::fopen(path, "wb")};
    BOOST_REQUIRE(!file.IsNull());
    file.write(bytes);
    BOOST_REQUIRE_EQUAL(file.fclose(), 0);
}

//! Run util::TraceThread on a throwaway thread (it renames the calling thread) and report whether the
//! thread function's exception reached the caller.
template <typename Thrower>
bool TraceThreadRethrows(Thrower thrower)
{
    bool rethrown{false};
    std::thread t{[&] {
        try {
            util::TraceThread("tcoverage", thrower);
        } catch (...) {
            rethrown = true;
        }
    }};
    t.join();
    return rethrown;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(util_coverage_tests, BasicTestingSetup)

// S0083-C-06: DecodeAsmap on a valid file, a corrupt non-empty file, a missing file and a directory;
// SanityCheckASMap on an empty map.
BOOST_AUTO_TEST_CASE(asmap_decode_error_paths)
{
    const fs::path valid{m_path_root / "asmap_valid.raw"};
    WriteBytes(valid, test::data::asmap);
    const std::vector<bool> bits{DecodeAsmap(valid)};
    BOOST_CHECK_EQUAL(bits.size(), test::data::asmap.size() * 8);
    BOOST_CHECK(SanityCheckASMap(bits, 128));

    const fs::path truncated{m_path_root / "asmap_truncated.raw"};
    WriteBytes(truncated, Span{test::data::asmap}.first(test::data::asmap.size() / 2));
    {
        ASSERT_DEBUG_LOG("Sanity check of asmap file");
        BOOST_CHECK(DecodeAsmap(truncated).empty());
    }

    const fs::path one_byte{m_path_root / "asmap_one_byte.raw"};
    WriteBytes(one_byte, std::vector<std::byte>{std::byte{0xff}});
    BOOST_CHECK(DecodeAsmap(one_byte).empty());

    {
        ASSERT_DEBUG_LOG("Failed to open asmap file from disk");
        BOOST_CHECK(DecodeAsmap(m_path_root / "asmap_missing.raw").empty());
    }

    const fs::path directory{m_path_root / "asmap_dir"};
    fs::create_directories(directory);
    BOOST_CHECK(DecodeAsmap(directory).empty());

    BOOST_CHECK(!SanityCheckASMap(std::vector<bool>{}, 128));
}

// S0086-A-04: the internal-bug text names the failure, the source location, the client and where to report.
BOOST_AUTO_TEST_CASE(internal_bug_text)
{
    const std::string text{StrFormatInternalBug("widget broke", "src/widget.cpp", 42, "Spin")};
    BOOST_CHECK_EQUAL(text, strprintf("Internal bug detected: widget broke\nsrc/widget.cpp:42 (Spin)\n"
                                      "%s %s\nPlease report this issue here: %s\n",
                                      CLIENT_NAME, FormatFullVersion(), CLIENT_BUGREPORT));
    BOOST_CHECK(text.find(CLIENT_BUGREPORT) != std::string::npos);

    const NonFatalCheckError error{"widget broke", "src/widget.cpp", 42, "Spin"};
    BOOST_CHECK_EQUAL(std::string{error.what()}, text);
}

// S0086-C-05 and S0095-C-04: TraceThread logs a std:: exception and a non-std:: throw through
// PrintExceptionContinue before it rethrows each one to its caller.
BOOST_AUTO_TEST_CASE(trace_thread_logs_then_rethrows)
{
    {
        ASSERT_DEBUG_LOG("tcoverage thread start");
        ASSERT_DEBUG_LOG("coverage failure");
        ASSERT_DEBUG_LOG("EXCEPTION: ");
        ASSERT_DEBUG_LOG("in tcoverage");
        BOOST_CHECK(TraceThreadRethrows([] { throw std::runtime_error{"coverage failure"}; }));
    }
    {
        ASSERT_DEBUG_LOG("UNKNOWN EXCEPTION");
        ASSERT_DEBUG_LOG("in tcoverage");
        BOOST_CHECK(TraceThreadRethrows([] { throw 7; }));
    }
    {
        ASSERT_DEBUG_LOG("tcoverage thread exit");
        BOOST_CHECK(!TraceThreadRethrows([] {}));
    }
}

// S0095-A-03: SysErrorString appends the error number to the system's text, and falls back for an unknown one.
BOOST_AUTO_TEST_CASE(sys_error_string_format)
{
    // The system text for ENOENT is the same in glibc, musl and the MSVC CRT (tests run in the C locale).
    BOOST_CHECK_EQUAL(SysErrorString(ENOENT), "No such file or directory (2)");
    const std::string unknown{SysErrorString(123456)};
    BOOST_CHECK_MESSAGE(unknown.ends_with(" (123456)"), unknown);
    BOOST_CHECK_MESSAGE(unknown.starts_with("Unknown error"), unknown); // glibc adds the number, the MSVC CRT does not
}

#ifdef WIN32
// S0095-A-03: Win32ErrorString appends the error number to FormatMessageW's text, on one line, and falls
// back for a code the system has no message for. The text itself follows the system language.
BOOST_AUTO_TEST_CASE(win32_error_string_format)
{
    const std::string not_found{Win32ErrorString(ERROR_FILE_NOT_FOUND)};
    BOOST_CHECK_MESSAGE(not_found.ends_with(" (2)"), not_found);
    BOOST_CHECK_MESSAGE(not_found.size() > std::string{" (2)"}.size(), not_found);
    BOOST_CHECK_MESSAGE(not_found.find_first_of("\r\n") == std::string::npos, not_found);
    BOOST_CHECK_EQUAL(Win32ErrorString(123456), "Unknown error (123456)");
}
#endif

// S0096-A-03: CThreadInterrupt state, reset, and waking a sleeper on another thread.
BOOST_AUTO_TEST_CASE(thread_interrupt)
{
    CThreadInterrupt interrupt;
    BOOST_CHECK(!interrupt);
    BOOST_CHECK(interrupt.sleep_for(0ms)); // not interrupted: the full sleep elapsed
    interrupt();
    BOOST_CHECK(bool{interrupt});
    BOOST_CHECK(!interrupt.sleep_for(1h)); // already interrupted: returns at once
    interrupt.reset();
    BOOST_CHECK(!interrupt);

    const auto start{std::chrono::steady_clock::now()};
    bool slept_full{true};
    std::thread sleeper{[&] { slept_full = interrupt.sleep_for(10s); }};
    std::this_thread::sleep_for(50ms);
    interrupt();
    sleeper.join();
    BOOST_CHECK(!slept_full);
    BOOST_CHECK(std::chrono::steady_clock::now() - start < 5s);
}

BOOST_AUTO_TEST_SUITE_END()
