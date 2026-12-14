// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <policy/policy.h>
#include <util/result.h>
#include <vault/migration.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <numeric>
#include <vector>

namespace vault {
namespace {

MigrationSplitParams SplitParams(int64_t input_weight, int64_t fixed_weight, int64_t max_weight,
                            unsigned input_sigops = 0, unsigned max_sigops = 0)
{
    MigrationSplitParams p;
    p.input_weight = input_weight;
    p.fixed_weight = fixed_weight;
    p.max_weight = max_weight;
    p.input_sigops = input_sigops;
    p.max_sigops = max_sigops;
    return p;
}

std::vector<size_t> Split(size_t n, const MigrationSplitParams& p)
{
    auto res{SplitMigrationInputs(n, p)};
    BOOST_REQUIRE(res);
    BOOST_CHECK_EQUAL(std::accumulate(res->begin(), res->end(), size_t{0}), n);
    for (const size_t k : *res) BOOST_CHECK_LE(MigrationTxWeight(k, p), p.max_weight);
    return *res;
}

} // namespace

BOOST_AUTO_TEST_SUITE(migration_tests)

BOOST_AUTO_TEST_CASE(split_at_under_and_over_the_weight_limit)
{
    // 1000 + 4 * CompactSize(k) + 100 * k: nine inputs weigh exactly 1904.
    const auto p{SplitParams(/*input_weight=*/100, /*fixed_weight=*/1000, /*max_weight=*/1904)};
    BOOST_CHECK_EQUAL(MigrationTxWeight(9, p), 1904);
    BOOST_CHECK(Split(9, p) == std::vector<size_t>({9}));    // exactly at the limit: one transaction
    BOOST_CHECK(Split(8, p) == std::vector<size_t>({8}));    // under it
    BOOST_CHECK(Split(10, p) == std::vector<size_t>({5, 5})); // one over: two, evened out
    BOOST_CHECK(Split(19, p) == std::vector<size_t>({7, 6, 6}));
    // One weight unit less and nine no longer fit.
    const auto tighter{SplitParams(100, 1000, 1903)};
    BOOST_CHECK(Split(9, tighter) == std::vector<size_t>({5, 4}));
}

BOOST_AUTO_TEST_CASE(split_single_input)
{
    const auto p{SplitParams(592, 912, MAX_STANDARD_TX_WEIGHT)};
    BOOST_CHECK(Split(1, p) == std::vector<size_t>({1}));
    // An input that does not fit alone is refused, not put in a transaction of its own.
    const auto too_small{SplitParams(592, 912, 912 + 4 + 591)};
    BOOST_CHECK(!SplitMigrationInputs(1, too_small));
    BOOST_CHECK(Split(1, SplitParams(592, 912, 912 + 4 + 592)) == std::vector<size_t>({1}));
}

BOOST_AUTO_TEST_CASE(split_zero_inputs_is_refused)
{
    const auto res{SplitMigrationInputs(0, SplitParams(592, 912, MAX_STANDARD_TX_WEIGHT))};
    BOOST_CHECK(!res);
    BOOST_CHECK_EQUAL(util::ErrorString(res).original, "There are no coins to move.");
    // Nonsense sizing is refused too, rather than dividing by it.
    BOOST_CHECK(!SplitMigrationInputs(5, SplitParams(0, 912, MAX_STANDARD_TX_WEIGHT)));
}

BOOST_AUTO_TEST_CASE(split_counts_the_input_count_size)
{
    // 252 inputs take a one-byte count, 253 a three-byte one: 8 more weight.
    const auto p{SplitParams(/*input_weight=*/4, /*fixed_weight=*/0, /*max_weight=*/4 + 252 * 4)};
    BOOST_CHECK(Split(252, p) == std::vector<size_t>({252}));
    BOOST_CHECK(Split(253, p) == std::vector<size_t>({127, 126}));
}

BOOST_AUTO_TEST_CASE(split_respects_the_legacy_sigop_limit)
{
    const auto p{SplitParams(1, 0, MAX_STANDARD_TX_WEIGHT, /*input_sigops=*/1, /*max_sigops=*/4)};
    BOOST_CHECK(Split(4, p) == std::vector<size_t>({4}));
    BOOST_CHECK(Split(10, p) == std::vector<size_t>({4, 3, 3}));
    // A P2PKH input counts one sigop: MAX_TX_LEGACY_SIGOPS does not bind at the weight limit.
    const auto p2pkh{SplitParams(592, 912, MAX_STANDARD_TX_WEIGHT, 1, MAX_TX_LEGACY_SIGOPS)};
    BOOST_CHECK_EQUAL(Split(674, p2pkh).size(), 1U);
    BOOST_CHECK_EQUAL(Split(675, p2pkh).size(), 2U);
}

BOOST_AUTO_TEST_CASE(split_founding_address)
{
    // 16,276 P2PKH outputs: 592 weight each, 912 for the rest of a transaction paying one
    // slhdsa output. 674 fit under MAX_STANDARD_TX_WEIGHT, so 25 transactions of 651 or 652.
    const auto p{SplitParams(592, 912, MAX_STANDARD_TX_WEIGHT, 1, MAX_TX_LEGACY_SIGOPS)};
    BOOST_CHECK_LE(MigrationTxWeight(674, p), MAX_STANDARD_TX_WEIGHT);
    BOOST_CHECK_GT(MigrationTxWeight(675, p), MAX_STANDARD_TX_WEIGHT);
    const auto counts{Split(16276, p)};
    BOOST_CHECK_EQUAL(counts.size(), 25U);
    BOOST_CHECK_EQUAL(*std::max_element(counts.begin(), counts.end()), 652U);
    BOOST_CHECK_EQUAL(*std::min_element(counts.begin(), counts.end()), 651U);
}

BOOST_AUTO_TEST_SUITE_END()

} // namespace vault
