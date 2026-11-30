// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// Tests for the bundled-Tor subsystem. The pure half -- torrc generation,
// control-port parsing, binary search -- takes its platform facts as arguments,
// so the Windows shapes are exercised by the Linux gate. That is the rule the
// solver-bridge fix established: Windows-only string and path logic goes
// OUTSIDE the #ifdef, or it never runs anywhere it is tested.
#include <tor/bundled_tor.h>

#include <common/args.h>
#include <test/util/setup_common.h>
#include <util/fs_helpers.h>
#include <util/readwritefile.h>
#include <util/string.h>
#include <util/time.h>

#include <boost/test/unit_test.hpp>

#include <chrono>
#include <cstdlib>
#include <future>
#include <memory>
#include <set>
#include <string>
#include <system_error>
#include <thread>

#ifdef WIN32
#include <windows.h>  // GetCurrentProcessId
#else
#include <stdlib.h>   // setenv
#include <unistd.h>   // getpid
#endif

BOOST_FIXTURE_TEST_SUITE(bundled_tor_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(torrc_names_every_directive_the_design_requires)
{
    const tor::TorrcPaths paths{"/home/u/.quicksilver/tor/data",
                                "/home/u/.quicksilver/tor/control_port",
                                "/home/u/.quicksilver/tor/tor.log"};
    const std::string rc = tor::BuildTorrc(paths, 4242);

    BOOST_CHECK(rc.find("DataDirectory /home/u/.quicksilver/tor/data\n") != std::string::npos);
    BOOST_CHECK(rc.find("ControlPort auto\n") != std::string::npos);
    BOOST_CHECK(rc.find("ControlPortWriteToFile /home/u/.quicksilver/tor/control_port\n") != std::string::npos);
    BOOST_CHECK(rc.find("CookieAuthentication 1\n") != std::string::npos);
    BOOST_CHECK(rc.find("SocksPort auto\n") != std::string::npos);
    BOOST_CHECK(rc.find("Log notice file /home/u/.quicksilver/tor/tor.log\n") != std::string::npos);
    // Tor exits when this process does. On POSIX a process group does NOT die
    // with the process that created it, so without this an abruptly killed node
    // leaves a Tor running with our onion service still published.
    BOOST_CHECK(rc.find("__OwningControllerProcess 4242\n") != std::string::npos);
    // No fixed ports anywhere: a machine already running Tor must see no
    // conflict and need no diagnosis.
    BOOST_CHECK(rc.find("9050") == std::string::npos);
    BOOST_CHECK(rc.find("9051") == std::string::npos);
}

BOOST_AUTO_TEST_CASE(torrc_values_reject_what_tor_would_misread)
{
    // Tor takes an unquoted value literally to end of line, so a backslash in a
    // Windows path is fine -- but '#' starts a comment, '"' starts a quoted
    // value, and a line break ends the directive early and silently.
    BOOST_CHECK(tor::IsTorrcSafeValue("C:\\Users\\me\\AppData\\Roaming\\Quicksilver\\tor"));
    BOOST_CHECK(tor::IsTorrcSafeValue("/home/user with space/.quicksilver/tor"));
    BOOST_CHECK(!tor::IsTorrcSafeValue("/home/u/tor#1"));
    BOOST_CHECK(!tor::IsTorrcSafeValue("/home/u/\"tor\""));
    BOOST_CHECK(!tor::IsTorrcSafeValue("/home/u/tor\nDataDirectory /tmp"));
    BOOST_CHECK(!tor::IsTorrcSafeValue("/home/u/tor\r"));
    BOOST_CHECK(!tor::IsTorrcSafeValue("/home/u/tor "));   // Tor strips it; we would name a different directory
}

BOOST_AUTO_TEST_CASE(control_port_file_parsing_covers_absent_truncated_and_malformed)
{
    std::string endpoint;

    // Absent or empty: keep waiting. Tor has not written it yet.
    BOOST_CHECK(tor::ParseControlPortFile("", endpoint) == tor::ControlPortParse::kIncomplete);

    // Truncated: no terminating newline means we are reading a partial write.
    // Accepting this is how a supervisor connects to port 4 instead of 41234.
    BOOST_CHECK(tor::ParseControlPortFile("PORT=127.0.0.1:41234", endpoint) == tor::ControlPortParse::kIncomplete);

    // Complete and well formed.
    BOOST_CHECK(tor::ParseControlPortFile("PORT=127.0.0.1:41234\n", endpoint) == tor::ControlPortParse::kOk);
    BOOST_CHECK_EQUAL(endpoint, "127.0.0.1:41234");

    // Tor on Windows terminates with CRLF.
    endpoint.clear();
    BOOST_CHECK(tor::ParseControlPortFile("PORT=127.0.0.1:41234\r\n", endpoint) == tor::ControlPortParse::kOk);
    BOOST_CHECK_EQUAL(endpoint, "127.0.0.1:41234");

    // A complete line that is not a usable PORT= is a hard failure, not a wait:
    // Tor has written its answer and the answer is unusable.
    BOOST_CHECK(tor::ParseControlPortFile("PORT=127.0.0.1:0\n", endpoint) == tor::ControlPortParse::kMalformed);
    BOOST_CHECK(tor::ParseControlPortFile("PORT=nonsense\n", endpoint) == tor::ControlPortParse::kMalformed);
    BOOST_CHECK(tor::ParseControlPortFile("UNIX_PORT=/run/tor/control\n", endpoint) == tor::ControlPortParse::kMalformed);
}

BOOST_AUTO_TEST_CASE(binary_search_order_is_override_then_beside_us_then_path)
{
    // F-200: fs::path composes with the PLATFORM's separator, so a fixture that
    // matched the JOINED string asserts which separator the standard library
    // picked rather than which directory the search chose -- and passes here
    // while failing on Windows, where "/usr/local/lib/quicksilver" + "tor"
    // composes "/usr/local/lib/quicksilver\tor" and misses the set. It went
    // undetected until this suite's first Windows gate. Match
    // (parent, filename), as the Windows-shapes case below already does.
    const std::set<std::string> present_dirs{
        "/opt/custom",
        "/usr/local/lib/quicksilver",
        "/usr/bin",
    };
    const auto usable = [&present_dirs](const fs::path& p) {
        return fs::PathToString(p.filename()) == "tor" &&
               present_dirs.count(fs::PathToString(p.parent_path())) > 0;
    };

    // 1. The override wins over both.
    auto found = tor::FindTorBinary("/opt/custom/tor", "/usr/local/lib/quicksilver",
                                    "/usr/bin:/bin", ':', "tor", usable);
    BOOST_REQUIRE(found.has_value());
    BOOST_CHECK_EQUAL(fs::PathToString(found->parent_path()), "/opt/custom");
    BOOST_CHECK_EQUAL(fs::PathToString(found->filename()), "tor");

    // 2. An override that is not there is an error, NOT a silent fall-through to
    //    something else: the operator named a file and we did not use it.
    BOOST_CHECK(!tor::FindTorBinary("/opt/missing/tor", "/usr/local/lib/quicksilver",
                                    "/usr/bin:/bin", ':', "tor", usable).has_value());

    // 3. No override: beside our own binary beats PATH.
    found = tor::FindTorBinary("", "/usr/local/lib/quicksilver", "/usr/bin:/bin", ':', "tor", usable);
    BOOST_REQUIRE(found.has_value());
    BOOST_CHECK_EQUAL(fs::PathToString(found->parent_path()), "/usr/local/lib/quicksilver");
    BOOST_CHECK_EQUAL(fs::PathToString(found->filename()), "tor");

    // 4. Nothing beside us: the first PATH entry that has one.
    found = tor::FindTorBinary("", "/elsewhere", "/nowhere:/usr/bin:/bin", ':', "tor", usable);
    BOOST_REQUIRE(found.has_value());
    BOOST_CHECK_EQUAL(fs::PathToString(found->parent_path()), "/usr/bin");
    BOOST_CHECK_EQUAL(fs::PathToString(found->filename()), "tor");

    // 5. Nothing anywhere.
    BOOST_CHECK(!tor::FindTorBinary("", "/elsewhere", "/nowhere", ':', "tor", usable).has_value());
}

BOOST_AUTO_TEST_CASE(binary_search_handles_the_windows_shapes_on_every_platform)
{
    // fs::path composes with the PLATFORM's own separator -- '\\' on Windows,
    // '/' here -- so a fixture that matched the joined string would
    // be asserting which separator the standard library picked, not which
    // directory the search chose. The decision under test is the directory, so
    // the predicate and the assertions look at (parent, filename) and the
    // Windows shapes then run identically on both platforms.
    const std::set<std::string> present_dirs{
        "C:\\Program Files\\Quicksilver",
        "C:\\tools\\tor",
    };
    const auto usable = [&present_dirs](const fs::path& p) {
        return fs::PathToString(p.filename()) == "tor.exe" &&
               present_dirs.count(fs::PathToString(p.parent_path())) > 0;
    };

    // Beside our own executable wins over PATH, with a space in the directory.
    auto found = tor::FindTorBinary("", "C:\\Program Files\\Quicksilver",
                                    "C:\\Windows;C:\\tools\\tor", ';', "tor.exe", usable);
    BOOST_REQUIRE(found.has_value());
    BOOST_CHECK_EQUAL(fs::PathToString(found->parent_path()), "C:\\Program Files\\Quicksilver");
    BOOST_CHECK_EQUAL(fs::PathToString(found->filename()), "tor.exe");

    // Nothing beside us: ';' splits PATH and the second entry has one.
    found = tor::FindTorBinary("", "C:\\Elsewhere", "C:\\Windows;C:\\tools\\tor", ';', "tor.exe", usable);
    BOOST_REQUIRE(found.has_value());
    BOOST_CHECK_EQUAL(fs::PathToString(found->parent_path()), "C:\\tools\\tor");

    // An empty PATH element must not produce a bare "tor.exe" candidate that
    // resolves against the working directory.
    BOOST_CHECK(!tor::FindTorBinary("", "C:\\Elsewhere", ";;", ';', "tor.exe", usable).has_value());
}

namespace {
//! Point the supervisor at the stub and give the stub its directives. Returns
//! the path the stub will be invoked as, which is what -bundledtorpath receives.
fs::path arrange_stub(const fs::path& dir, const std::string& directives)
{
    // TryCreateDirectories returns false for a directory that already exists,
    // and the fixture's datadir always does.
    BOOST_REQUIRE(TryCreateDirectories(dir) || fs::is_directory(dir));
    const fs::path script = dir / "tor_stub_script";
    BOOST_REQUIRE(WriteBinaryFile(script, directives));
#ifdef WIN32
    _putenv_s("QS_TOR_STUB_SCRIPT", fs::PathToString(script).c_str());
#else
    setenv("QS_TOR_STUB_SCRIPT", fs::PathToString(script).c_str(), 1);
#endif
    return fs::PathFromString(TOR_STUB_PATH);
}

//! This process's pid, as the supervisor's SelfPid() reports it.
int64_t self_pid()
{
#ifdef WIN32
    return static_cast<int64_t>(GetCurrentProcessId());
#else
    return static_cast<int64_t>(getpid());
#endif
}

uintmax_t file_size_or_zero(const fs::path& p)
{
    std::error_code ec;
    const auto n = fs::file_size(p, ec);
    return ec ? 0 : n;
}
} // namespace

BOOST_AUTO_TEST_CASE(a_reported_control_port_is_returned_and_the_child_is_supervised)
{
    const fs::path stub = arrange_stub(m_args.GetDataDirNet(),
                                       "port PORT=127.0.0.1:41234\\n\nsleep 60000\n");
    const auto result = tor::StartBundledTor(m_args.GetDataDirNet(), stub);
    BOOST_REQUIRE_MESSAGE(result, util::ErrorString(result).original);
    BOOST_CHECK_EQUAL(*result, "127.0.0.1:41234");

    // The torrc we generated is on disk and is what the stub read back.
    const auto [ok, torrc] = ReadBinaryFile(m_args.GetDataDirNet() / "tor" / "torrc");
    BOOST_REQUIRE(ok);
    BOOST_CHECK(torrc.find("ControlPort auto\n") != std::string::npos);

    // A live Tor is not reported stopped, and none is once it has been stopped.
    BOOST_CHECK(!tor::BundledTorStopped());
    tor::StopBundledTor();
    BOOST_CHECK(!tor::BundledTorStopped());
}

BOOST_AUTO_TEST_CASE(the_started_tor_is_owned_by_this_process)
{
    // __OwningControllerProcess is what ends a Tor whose node died without
    // stopping it, so the torrc a real start writes must name this process. The
    // stub refuses a torrc without a live positive owner, and the owner directive
    // reports the pid it read.
    const fs::path owner_file = m_args.GetDataDirNet() / "tor-owner.pid";
    const fs::path stub = arrange_stub(
        m_args.GetDataDirNet(),
        "owner " + fs::PathToString(owner_file) + "\nport PORT=127.0.0.1:41234\\n\nsleep 60000\n");
    const auto result = tor::StartBundledTor(m_args.GetDataDirNet(), stub);
    BOOST_REQUIRE_MESSAGE(result, util::ErrorString(result).original);
    const auto [ok, owner] = ReadBinaryFile(owner_file);
    BOOST_REQUIRE(ok);
    BOOST_CHECK_EQUAL(owner, util::ToString(self_pid()));
    tor::StopBundledTor();
}

BOOST_AUTO_TEST_CASE(startup_reserves_the_bundled_tor_slot)
{
    using namespace std::chrono_literals;
    const fs::path datadir = m_args.GetDataDirNet();
    const fs::path spawned = datadir / "tor_spawned";
    const fs::path stub = arrange_stub(datadir,
                                       "append " + fs::PathToString(spawned) + "\nsleep 60000\n");
    // Boxed: MSVC's std::future move-assigns its stored value, and util::Result
    // deletes move assignment (libstdc++ constructs in place, so only MSVC fails).
    auto first = std::async(std::launch::async, [&] {
        return std::make_unique<util::Result<std::string>>(tor::StartBundledTor(datadir, stub));
    });
    const auto deadline = std::chrono::steady_clock::now() + 10s;
    while (file_size_or_zero(spawned) == 0 && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(10ms);
    }
    BOOST_CHECK_NE(file_size_or_zero(spawned), 0U);

    const auto second = tor::StartBundledTor(datadir, datadir / "no-such-tor");
    BOOST_CHECK(!second);
    BOOST_CHECK_EQUAL(util::ErrorString(second).original, "A bundled Tor is already running");

    BOOST_CHECK(WriteBinaryFile(datadir / "tor" / "control_port", "PORT=127.0.0.1:41234\n"));
    const auto result = first.get();
    tor::StopBundledTor();
    BOOST_REQUIRE(result);
    BOOST_CHECK_MESSAGE(*result, util::ErrorString(*result).original);
}

BOOST_AUTO_TEST_CASE(a_stale_control_port_file_is_never_believed)
{
    // The failure this rules out: a previous run's file names a port nothing is
    // listening on any more, and the supervisor reports success instantly while
    // the new Tor is still starting -- or never starts at all.
    const fs::path tor_dir = m_args.GetDataDirNet() / "tor";
    BOOST_REQUIRE(TryCreateDirectories(tor_dir) || fs::is_directory(tor_dir));
    BOOST_REQUIRE(WriteBinaryFile(tor_dir / "control_port", "PORT=127.0.0.1:9051\n"));

    const fs::path stub = arrange_stub(m_args.GetDataDirNet(), "sleep 2000\nexit 0\n");
    const auto result = tor::StartBundledTor(m_args.GetDataDirNet(), stub);
    BOOST_CHECK_MESSAGE(!result, "the stale port was accepted as this run's answer");
    tor::StopBundledTor();
}

BOOST_AUTO_TEST_CASE(a_tor_that_exits_before_reporting_fails_at_once)
{
    const fs::path stub = arrange_stub(m_args.GetDataDirNet(), "exit 1\n");
    const auto start = std::chrono::steady_clock::now();
    const auto result = tor::StartBundledTor(m_args.GetDataDirNet(), stub);
    const auto elapsed = std::chrono::steady_clock::now() - start;
    BOOST_CHECK(!result);
    // Fails on the child's exit, not on the 60s startup timeout: a user staring
    // at a stopped desktop for a minute is a defect even when the message is
    // eventually right.
    BOOST_CHECK(elapsed < std::chrono::seconds(10));
    BOOST_CHECK(util::ErrorString(result).original.find("exited") != std::string::npos);
    tor::StopBundledTor();
}

BOOST_AUTO_TEST_CASE(a_tor_that_reports_a_port_and_exits_is_not_running)
{
    // The port file alone is not proof of a live Tor: one that wrote it and died
    // must fail the start, not be registered as the supervised bundled Tor.
    // Start checks the child once, after reading the port file, so which way this
    // goes depends on whether the stub has exited by then (F-717). Both ways end
    // with the exit known: start refuses it, or the watcher reports it stopped.
    const fs::path stub = arrange_stub(m_args.GetDataDirNet(),
                                       "port PORT=127.0.0.1:41234\\n\nexit 0\n");
    const auto result = tor::StartBundledTor(m_args.GetDataDirNet(), stub);
    if (result) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{10};
        while (!tor::BundledTorStopped() && std::chrono::steady_clock::now() < deadline) {
            UninterruptibleSleep(std::chrono::milliseconds{20});
        }
        BOOST_CHECK_MESSAGE(tor::BundledTorStopped(), "a bundled Tor that exited was never reported stopped");
    } else {
        BOOST_CHECK(util::ErrorString(result).original.find("exited") != std::string::npos);
    }
    tor::StopBundledTor();
    BOOST_CHECK(!tor::BundledTorStopped());
}

BOOST_AUTO_TEST_CASE(a_tor_that_dies_after_start_is_reported_stopped)
{
    // Alive for two seconds after reporting: start registers it, then it dies.
    // The watcher in node startup asks this question every ten seconds (F-717).
    const fs::path stub = arrange_stub(m_args.GetDataDirNet(),
                                       "port PORT=127.0.0.1:41234\\n\nsleep 2000\nexit 0\n");
    const auto result = tor::StartBundledTor(m_args.GetDataDirNet(), stub);
    BOOST_REQUIRE_MESSAGE(result, util::ErrorString(result).original);
    BOOST_CHECK(!tor::BundledTorStopped());
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{15};
    while (!tor::BundledTorStopped() && std::chrono::steady_clock::now() < deadline) {
        UninterruptibleSleep(std::chrono::milliseconds{50});
    }
    BOOST_CHECK_MESSAGE(tor::BundledTorStopped(), "a bundled Tor that died after start was never reported stopped");
    tor::StopBundledTor();
    BOOST_CHECK(!tor::BundledTorStopped());
}

BOOST_AUTO_TEST_CASE(a_malformed_control_port_file_is_an_error_not_a_wait)
{
    const fs::path stub = arrange_stub(m_args.GetDataDirNet(),
                                       "port PORT=nonsense\\n\nsleep 60000\n");
    const auto start = std::chrono::steady_clock::now();
    const auto result = tor::StartBundledTor(m_args.GetDataDirNet(), stub);
    BOOST_CHECK(!result);
    BOOST_CHECK(std::chrono::steady_clock::now() - start < std::chrono::seconds(10));
    tor::StopBundledTor();
}

BOOST_AUTO_TEST_CASE(a_missing_tor_names_the_remedy)
{
    const auto result = tor::StartBundledTor(m_args.GetDataDirNet(),
                                             m_args.GetDataDirNet() / "no-such-tor");
    BOOST_REQUIRE(!result);
    const std::string message = util::ErrorString(result).original;
    BOOST_CHECK(message.find("-bundledtorpath") != std::string::npos);
    BOOST_CHECK(message.find("-bundledtor=0") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(would_start_mirrors_the_init_condition)
{
    // The desktop asks this before it starts a node, and init asks it before it
    // starts Tor. Both must give the same answer, or the desktop's preflight
    // passes a node that then dies on a missing Tor -- the F-441 exit.
    for (const bool bundled : {false, true}) {
        for (const bool onion : {false, true}) {
            ArgsManager args;
            args.AddArg("-bundledtor", "", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
            args.AddArg("-listenonion", "", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
            args.ForceSetArg("-bundledtor", bundled ? "1" : "0");
            args.ForceSetArg("-listenonion", onion ? "1" : "0");
            BOOST_CHECK_EQUAL(tor::BundledTorWouldStart(args), bundled && onion);
        }
    }
    // Neither set: the daemon default (off) decides, whatever -listenonion's is.
    ArgsManager unset;
    BOOST_CHECK_EQUAL(tor::BundledTorWouldStart(unset), DEFAULT_BUNDLED_TOR);
}

BOOST_AUTO_TEST_CASE(missing_tor_message_is_the_start_error)
{
    // One sentence, two callers: the node's InitError and the desktop's
    // Tor-missing screen. A second copy would drift.
    const auto result = tor::StartBundledTor(m_args.GetDataDirNet(),
                                             m_args.GetDataDirNet() / "no-such-tor");
    BOOST_REQUIRE(!result);
    BOOST_CHECK_EQUAL(util::ErrorString(result).original, tor::MissingTorMessage().original);
}

BOOST_AUTO_TEST_CASE(locate_honours_an_override_and_refuses_a_missing_one)
{
    const fs::path present = m_args.GetDataDirNet() / "my-tor";
    BOOST_REQUIRE(WriteBinaryFile(present, "#!/bin/sh\n"));
    // Executable where that matters (POSIX X_OK); harmless on Windows.
    fs::permissions(present, fs::perms::owner_all);
    const auto found = tor::LocateBundledTor(present);
    BOOST_REQUIRE(found.has_value());
    BOOST_CHECK(*found == present);
    BOOST_CHECK(!tor::LocateBundledTor(m_args.GetDataDirNet() / "no-such-tor").has_value());
}

BOOST_AUTO_TEST_CASE(stopping_leaves_no_orphan)
{
    // Asserted by RATE. The stub appends to a marker on every pass, so a size
    // that stops advancing is proof the process is gone; its ABSENCE would prove
    // nothing, because a parent returning cleanly looks identical whether the
    // child died or was orphaned holding an onion service open.
    const fs::path marker = m_args.GetDataDirNet() / "tor-alive.marker";
    const fs::path stub = arrange_stub(
        m_args.GetDataDirNet(),
        "port PORT=127.0.0.1:41234\\n\nappend " + fs::PathToString(marker) + "\nsleep 50\nloop\n");
    const auto result = tor::StartBundledTor(m_args.GetDataDirNet(), stub);
    BOOST_REQUIRE_MESSAGE(result, util::ErrorString(result).original);

    for (int i = 0; i < 100 && file_size_or_zero(marker) == 0; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    BOOST_REQUIRE_MESSAGE(file_size_or_zero(marker) > 0, "the stub never started");

    tor::StopBundledTor();
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    const uintmax_t settled = file_size_or_zero(marker);
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    BOOST_CHECK_MESSAGE(file_size_or_zero(marker) == settled,
                        "the marker is still growing: a Tor outlived StopBundledTor");
}

BOOST_AUTO_TEST_CASE(stopping_without_starting_is_safe)
{
    tor::StopBundledTor();
    tor::StopBundledTor();
}

BOOST_AUTO_TEST_SUITE_END()
