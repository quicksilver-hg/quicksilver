// Copyright (c) 2019-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bench/bench.h>
#include <key.h>
#include <script/descriptor.h>
#include <script/script.h>
#include <script/signingprovider.h>
#include <test/util/setup_common.h>

#include <cassert>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

static void ExpandDescriptor(benchmark::Bench& bench)
{
    // The extended key is decoded against the chain's parameters.
    const auto testing_setup{MakeNoLogFileContext<>(ChainType::MAIN)};

    // F-726 removed wsh() and multi(): expand a ranged wpkh() over an extended public key instead.
    const auto desc_str = "wpkh(qpub3pBWqhEkneoFJRhBhjSTHkF5sgGqS3WPfoZpPzdJkZc5mBGZzpKeTzbJkgX7A9XMMsd3fmQ4v69xR4H9jyE5eLg6TgENDL1tEPjbn951hUS/0/*)";
    const std::pair<int64_t, int64_t> range = {0, 1000};
    FlatSigningProvider provider;
    std::string error;
    auto descs = Parse(desc_str, provider, error);
    assert(descs.size() == 1);

    bench.run([&] {
        for (int i = range.first; i <= range.second; ++i) {
            std::vector<CScript> scripts;
            bool success = descs[0]->Expand(i, provider, scripts, provider);
            assert(success);
        }
    });
}

BENCHMARK(ExpandDescriptor, benchmark::PriorityLevel::HIGH);
