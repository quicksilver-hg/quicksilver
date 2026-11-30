// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// F-265: the vendored lean solver's graph logs a links[] overflow and a compressor
// node overflow once per graph, with the data needed to replay the graph (owner
// ruling 2026-10-01), and refuses the edge and abandons the graph instead of
// writing past it (owner ruling 2026-10-03). The solver skips a graph with more
// edges left after trimming than it has room for.

#include <crypto/cuckatoo/cuckatoo.h>
#include <crypto/cuckatoo/vendor_prelude_solve.h>
#include <test/data/f265_nonce84_prepow.raw.h>

#define EDGEBITS 19
#define PROOFSIZE 42
#define NSIPHASH 1
#define ATOMIC
#define SQUASH_OUTPUT 1
namespace cuckatoo_f265_capture_e19 {
#include <crypto/cuckatoo/vendor/lean.cpp>
}
#undef EDGEBITS
#undef PROOFSIZE
#undef NSIPHASH
#undef ATOMIC
#undef SQUASH_OUTPUT
#undef MAXEDGES // lean.hpp's macro would otherwise rewrite graph::MAXEDGES below

#include <boost/test/unit_test.hpp>

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

namespace E = cuckatoo_f265_capture_e19;
using Graph = E::graph<E::word_t>;

//! Everything written to `f`, split into lines.
std::vector<std::string> Lines(FILE* f)
{
    std::vector<std::string> lines;
    std::string cur;
    std::rewind(f);
    for (int c; (c = std::fgetc(f)) != EOF;) {
        if (c == '\n') {
            lines.push_back(cur);
            cur.clear();
        } else {
            cur.push_back((char)c);
        }
    }
    if (!cur.empty()) lines.push_back(cur);
    return lines;
}

bool Has(const std::string& line, const std::string& part) { return line.find(part) != std::string::npos; }

const char HDR[] = {'\x0a', '\x0b', '\xfe'};

std::vector<std::string> g_sunk;
void Sink(const char* line) { g_sunk.emplace_back(line); }

void SetReplay(Graph& cg, FILE* out)
{
    cg.f265_hdr = HDR;
    cg.f265_len = sizeof(HDR);
    cg.f265_nonce = 7;
    cg.f265_nthreads = 4;
    cg.f265_out = out;
}

} // namespace

BOOST_AUTO_TEST_SUITE(cuckatoo_f265_capture_tests)

BOOST_AUTO_TEST_CASE(link_overflow_is_logged_once_per_graph_and_the_edge_is_refused)
{
    // Allocate room for 8 edges, then lower the bound to 2, so that a regression that
    // writes past the bound again still stays inside the real allocation.
    Graph cg(/*maxedges=*/8, /*maxnodes=*/64, /*maxsols=*/4, /*compressbits=*/0);
    cg.MAXEDGES = 2;
    cg.reset();
    FILE* out = std::tmpfile();
    BOOST_REQUIRE(out);
    SetReplay(cg, out);

    BOOST_CHECK(cg.add_edge(0, 1));
    BOOST_CHECK(cg.add_edge(2, 3));
    BOOST_CHECK(Lines(out).empty()); // 4 halfedges is exactly full, not over

    BOOST_CHECK(!cg.abandoned);
    BOOST_CHECK(!cg.add_edge(4, 5));
    BOOST_CHECK(!cg.add_edge(6, 7));
    BOOST_CHECK_EQUAL(cg.nlinks, 4U); // neither edge was written
    BOOST_CHECK(cg.abandoned);

    std::vector<std::string> lines = Lines(out);
    BOOST_REQUIRE_EQUAL(lines.size(), 1U);
    const std::string& l = lines[0];
    BOOST_CHECK_MESSAGE(l.rfind("F265-CAPTURE LINK OVERFLOW a=4 b=5 ", 0) == 0, l);
    BOOST_CHECK_MESSAGE(Has(l, " nlinks=4 MAXEDGES=2 MAXNODES=64 EDGEBITS=19 nthreads=4 nonce=7 len=3 hdr=0a0bfe"), l);
    BOOST_CHECK_MESSAGE(l.size() >= 6 && l.compare(l.size() - 6, 6, "0a0bfe") == 0, l);

    // A new graph starts whole and logs again.
    cg.reset();
    BOOST_CHECK(!cg.abandoned);
    cg.add_edge(0, 1);
    cg.add_edge(2, 3);
    cg.add_edge(4, 5);
    BOOST_CHECK_EQUAL(Lines(out).size(), 2U);
    std::fclose(out);
}

BOOST_AUTO_TEST_CASE(compressor_node_overflow_is_logged_once_per_graph)
{
    // compressbits 17 at EDGEBITS 19 leaves a 4-entry table: room for 2 node pairs.
    Graph cg(/*maxedges=*/8, /*maxnodes=*/8, /*maxsols=*/4, /*compressbits=*/17);
    cg.reset();
    FILE* out = std::tmpfile();
    BOOST_REQUIRE(out);
    SetReplay(cg, out);

    cg.add_compress_edge(2, 2);
    cg.add_compress_edge(4, 4);
    BOOST_CHECK(Lines(out).empty());
    BOOST_CHECK_EQUAL(cg.compressu->overflows, 0U);
    BOOST_CHECK(!cg.abandoned);

    BOOST_CHECK(!cg.add_compress_edge(6, 6)); // a third pair on each side: both tables overflow
    BOOST_CHECK(!cg.add_compress_edge(8, 8));
    BOOST_CHECK_EQUAL(cg.compressu->overflows, 2U);
    BOOST_CHECK_EQUAL(cg.nlinks, 4U); // neither edge was added
    BOOST_CHECK(cg.abandoned);

    std::vector<std::string> lines = Lines(out);
    BOOST_REQUIRE_EQUAL(lines.size(), 1U);
    BOOST_CHECK_MESSAGE(lines[0].rfind("F265-CAPTURE NODE OVERFLOW a=2 b=2 ", 0) == 0, lines[0]);
    BOOST_CHECK_MESSAGE(Has(lines[0], " nonce=7 len=3 hdr=0a0bfe"), lines[0]);

    cg.reset();
    BOOST_CHECK_EQUAL(cg.compressu->overflows, 0U);
    BOOST_CHECK(!cg.abandoned);
    std::fclose(out);
}

BOOST_AUTO_TEST_CASE(the_whole_header_is_logged_however_long)
{
    // F-413: a vault tx-PoW header runs to ~12 KB, and the line once stopped at 1,024
    // characters, so the first real capture printed 447 of 12,523 bytes and could not be
    // replayed. 4,096 bytes is past that old line by a margin.
    std::vector<char> hdr(4096);
    std::string hex;
    for (size_t i = 0; i < hdr.size(); i++) {
        hdr[i] = (char)(i * 7 + 3);
        hex += "0123456789abcdef"[(unsigned char)hdr[i] >> 4];
        hex += "0123456789abcdef"[(unsigned char)hdr[i] & 15];
    }

    Graph cg(/*maxedges=*/8, /*maxnodes=*/64, /*maxsols=*/4, /*compressbits=*/0);
    cg.MAXEDGES = 2;
    cg.reset();
    FILE* out = std::tmpfile();
    BOOST_REQUIRE(out);
    SetReplay(cg, out);
    cg.f265_hdr = hdr.data();
    cg.f265_len = hdr.size();

    cg.add_edge(0, 1);
    cg.add_edge(2, 3);
    cg.add_edge(4, 5);

    std::vector<std::string> lines = Lines(out);
    BOOST_REQUIRE_EQUAL(lines.size(), 1U);
    const std::string& l = lines[0];
    BOOST_CHECK(Has(l, " nonce=7 len=4096 hdr=" + hex));
    BOOST_CHECK(l.size() >= hex.size() && l.compare(l.size() - hex.size(), hex.size(), hex) == 0);
    BOOST_CHECK(!Has(l, "hdr_truncated"));
    std::fclose(out);
}

BOOST_AUTO_TEST_CASE(with_no_file_the_line_goes_to_the_installed_sink)
{
    // F-414: the node installs a sink that writes to debug.log, so a capture no longer
    // reaches stderr, which fails the functional test it happens in.
    Graph cg(/*maxedges=*/8, /*maxnodes=*/64, /*maxsols=*/4, /*compressbits=*/0);
    cg.MAXEDGES = 2;
    cg.reset();
    SetReplay(cg, /*out=*/nullptr);
    g_sunk.clear();
    cuckatoo::SetF265CaptureSink(Sink);

    cg.add_edge(0, 1);
    cg.add_edge(2, 3);
    cg.add_edge(4, 5);
    cuckatoo::SetF265CaptureSink(nullptr);

    BOOST_REQUIRE_EQUAL(g_sunk.size(), 1U);
    BOOST_CHECK_EQUAL(g_sunk[0], "F265-CAPTURE LINK OVERFLOW a=4 b=5 nlinks=4 MAXEDGES=2 MAXNODES=64 EDGEBITS=19 nthreads=4 nonce=7 len=3 hdr=0a0bfe");
}

//! Run the real e19 solver, as Solve19Bytes does, on the captured vault tx pre-image
//! (slice DD, vault_create_tx.py, tx 10c23844...; regtest) at `nonce`.
static E::SolverSolutions SolveCaptured(uint32_t nonce)
{
    const auto raw = test::data::f265_nonce84_prepow;
    std::vector<char> buf(raw.size());
    std::memcpy(buf.data(), raw.data(), raw.size());
    const size_t len = buf.size();
    for (int i = 0; i < 4; i++) buf[len - 4 + i] = (char)((nonce >> (8 * i)) & 0xff);
    E::SolverParams params;
    E::fill_default_params(&params);
    params.mutate_nonce = 0;
    params.nthreads = 4;
    E::SolverCtx* ctx = E::create_solver_ctx(&params);
    E::SolverSolutions sols{};
    E::run_solver(ctx, buf.data(), (E::u32)len, nonce, /*range=*/1, &sols);
    E::destroy_solver_ctx(ctx);
    return sols;
}

BOOST_AUTO_TEST_CASE(an_overfull_graph_is_skipped_and_logged)
{
    // The first real capture: at nonce 84 this pre-image keeps 2,239 edges after trimming
    // (at any ntrims from 96 to 1000 and any thread count), and the e19 graph has room for
    // 2,048. The solver used to add them all, write past links[] into the compressor tables
    // and return 4 cycles that do not verify.
    g_sunk.clear();
    cuckatoo::SetF265CaptureSink(Sink);
    const E::SolverSolutions sols = SolveCaptured(84);
    cuckatoo::SetF265CaptureSink(nullptr);

    BOOST_CHECK_EQUAL(sols.num_sols, 0U);
    BOOST_REQUIRE_EQUAL(g_sunk.size(), 1U);
    BOOST_CHECK_MESSAGE(g_sunk[0].rfind("F265-CAPTURE SKIP a=2239 b=2048 ", 0) == 0, g_sunk[0].substr(0, 200));
    BOOST_CHECK_MESSAGE(Has(g_sunk[0], " nonce=84 len=12523 hdr="), g_sunk[0].substr(0, 200));

    // The whole 12,523-byte header, as the solver saw it (nonce 84 in its last four
    // bytes), ends the line: a capture cut anywhere past the synthetic case's 4,096
    // bytes, but still claiming len=12523, would not replay.
    const auto raw = test::data::f265_nonce84_prepow;
    BOOST_REQUIRE_EQUAL(raw.size(), 12523U);
    std::vector<unsigned char> hdr(raw.size());
    std::memcpy(hdr.data(), raw.data(), raw.size());
    for (int i = 0; i < 4; i++) hdr[hdr.size() - 4 + i] = (unsigned char)((84u >> (8 * i)) & 0xff);
    std::string hex;
    for (const unsigned char c : hdr) {
        hex += "0123456789abcdef"[c >> 4];
        hex += "0123456789abcdef"[c & 15];
    }
    const std::string tail{" nonce=84 len=12523 hdr=" + hex};
    const size_t at{g_sunk[0].find(" nonce=84 ")};
    BOOST_REQUIRE(at != std::string::npos);
    BOOST_CHECK_EQUAL(g_sunk[0].size() - at, tail.size());
    BOOST_CHECK_MESSAGE(g_sunk[0].substr(at) == tail, "the line does not end with the full 25,046-digit header");
    BOOST_CHECK(!Has(g_sunk[0], "hdr_truncated"));
}

BOOST_AUTO_TEST_CASE(a_graph_that_fits_still_solves)
{
    // Nonce 173 is where the real sweep found this tx's proof.
    g_sunk.clear();
    cuckatoo::SetF265CaptureSink(Sink);
    const E::SolverSolutions sols = SolveCaptured(173);
    cuckatoo::SetF265CaptureSink(nullptr);

    BOOST_CHECK(g_sunk.empty());
    BOOST_REQUIRE_GE(sols.num_sols, 1U);
    cuckatoo::Cycle cyc;
    for (int j = 0; j < cuckatoo::PROOFSIZE; j++) cyc[j] = (uint32_t)sols.sols[0].proof[j];
    const auto raw = test::data::f265_nonce84_prepow;
    std::vector<unsigned char> buf(raw.size());
    std::memcpy(buf.data(), raw.data(), raw.size());
    for (int i = 0; i < 4; i++) buf[buf.size() - 4 + i] = (unsigned char)((173u >> (8 * i)) & 0xff);
    BOOST_CHECK(cuckatoo::CuckatooVerify(cyc, cuckatoo::CuckatooSetHeader(buf.data(), (uint32_t)buf.size()), 19));
}

BOOST_AUTO_TEST_SUITE_END()
