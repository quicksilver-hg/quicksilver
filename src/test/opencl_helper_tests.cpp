// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
#include <util/process/contained_child.h>
#include <boost/test/unit_test.hpp>
#include <string>
#include <utility>
#include <vector>

namespace {
struct Run { int exit_code; std::string out; };
Run RunHelper(const std::vector<std::string>& argv, std::string input = {})
{
    auto child = util::ContainedChild::Spawn(argv, util::ChildStdout::kPipe, util::SpawnFault::kNone, std::move(input));
    BOOST_REQUIRE(child);
    std::string out; char buf[4096];
    for (;;) {
        size_t got{0};
        const auto st = child->ReadStdout(buf, sizeof(buf), 30000, got);
        if (st == util::ContainedChild::ReadStatus::kClosed) break;
        if (st == util::ContainedChild::ReadStatus::kTimeout) { child->KillGroup(); break; }
        out.append(buf, got);
    }
    return {child->Wait(), out};
}
// The pre-image goes on stdin as hex (F-727).
const std::string kPre84(168, '0');
const std::string kPre84Input{kPre84 + "\n"};
boost::test_tools::assertion_result OpenClLoaderAvailable(boost::unit_test::test_unit_id)
{
    if (RunHelper({QSGPUSOLVE_OPENCL_E19_PATH, "--list-devices"}).exit_code == 0) return true;
    boost::test_tools::assertion_result skipped(false);
    skipped.message() << "OpenCL loader unavailable; device-selection test skipped";
    return skipped;
}
} // namespace

BOOST_AUTO_TEST_SUITE(opencl_helper_tests)
BOOST_AUTO_TEST_CASE(version_names_the_helper)
{
    for (const char* flag : {"--version", "-version"}) {
        const Run r = RunHelper({QSGPUSOLVE_OPENCL_PATH, flag});
        BOOST_CHECK_EQUAL(r.exit_code, 0);
        BOOST_CHECK(r.out.find("graphics helper version") != std::string::npos);
    }
}
BOOST_AUTO_TEST_CASE(edgebits_mismatch_exits_3)
{
    BOOST_CHECK_EQUAL(RunHelper({QSGPUSOLVE_OPENCL_E19_PATH, "28", "0", "1"}, kPre84Input).exit_code, 3);
    BOOST_CHECK_EQUAL(RunHelper({QSGPUSOLVE_OPENCL_E19_PATH, "--device", "pci:0000:04:00.0", "28", "0", "1"}, kPre84Input).exit_code, 3);
}
BOOST_AUTO_TEST_CASE(absent_device_exits_4, *boost::unit_test::precondition(OpenClLoaderAvailable))
{
    // An absent loader also exits 4; the precondition proves we reached selection.
    const Run r = RunHelper({QSGPUSOLVE_OPENCL_E19_PATH, "--device", "pci:ffff:ff:1f.7", "19", "0", "1"}, kPre84Input);
    BOOST_CHECK_EQUAL(r.exit_code, 4);
    BOOST_CHECK(r.out.find("nonce=") == std::string::npos);
}
// F-727: a pre-image past Windows' 32,767-character command line and Linux's
// 128 KiB argument is read whole from stdin. Exit 4 (no loader, or no such
// device) comes after the pre-image is parsed, so it proves the helper took
// it; a parse failure would be 2.
BOOST_AUTO_TEST_CASE(a_large_preimage_on_stdin_is_parsed)
{
    const std::string large(400000, 'a');
    BOOST_CHECK_EQUAL(RunHelper({QSGPUSOLVE_OPENCL_E19_PATH, "--device", "pci:ffff:ff:1f.7", "19", "0", "1"}, large + "\n").exit_code, 4);
    BOOST_CHECK_EQUAL(RunHelper({QSGPUSOLVE_OPENCL_E19_PATH, "--device", "pci:ffff:ff:1f.7", "19", "0", "1"}, large + "\r\n").exit_code, 4);
}
BOOST_AUTO_TEST_CASE(bad_hex_and_bad_arity_exit_2)
{
    BOOST_CHECK_EQUAL(RunHelper({QSGPUSOLVE_OPENCL_E19_PATH, "19", "0", "1"}, "zz\n").exit_code, 2);
    BOOST_CHECK_EQUAL(RunHelper({QSGPUSOLVE_OPENCL_E19_PATH, "19", "0", "1"}, std::string(169, '0')).exit_code, 2);  // odd length
    BOOST_CHECK_EQUAL(RunHelper({QSGPUSOLVE_OPENCL_E19_PATH, "19", "0"}, kPre84Input).exit_code, 2);
    // The old shape, with the pre-image as an argument, is no longer accepted.
    BOOST_CHECK_EQUAL(RunHelper({QSGPUSOLVE_OPENCL_E19_PATH, "19", kPre84, "0", "1"}, kPre84Input).exit_code, 2);
    BOOST_CHECK_EQUAL(RunHelper({QSGPUSOLVE_OPENCL_E19_PATH, "--device"}).exit_code, 2);
}
BOOST_AUTO_TEST_SUITE_END()
