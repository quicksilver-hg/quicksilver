// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>

#include <chainparamsbase.h>
#include <common/args.h>
#include <consensus/params.h>
#include <tinyformat.h>
#include <util/chaintype.h>
#include <util/strencodings.h>

#include <cassert>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <vector>

void ReadSandboxArgs(const ArgsManager& args, CChainParams::SandboxOptions& options)
{
    if (auto value = args.GetBoolArg("-fastprune")) options.fastprune = *value;
    if (auto value = args.GetBoolArg("-txpownocycle")) options.tx_pow_no_cycle = *value;

    for (const std::string& arg : args.GetArgs("-testactivationheight")) {
        const auto found{arg.find('@')};
        if (found == std::string::npos) {
            throw std::runtime_error(strprintf("Invalid format (%s) for -testactivationheight=name@height.", arg));
        }

        const auto value{arg.substr(found + 1)};
        const auto deployment_name{arg.substr(0, found)};
        // F-726: pqfork@never turns the fork off, and with it the default sunset.
        if (deployment_name == "pqfork" && value == "never") {
            options.pq_fork_height = std::numeric_limits<int>::max();
            continue;
        }
        int32_t height;
        if (!ParseInt32(value, &height) || height < 0 || height >= std::numeric_limits<int>::max()) {
            throw std::runtime_error(strprintf("Invalid height value (%s) for -testactivationheight=name@height.", arg));
        }

        if (deployment_name == "pqfork") {
            options.pq_fork_height = height;
        } else if (deployment_name == "secpsunset") {
            options.secp_sunset_height = height;
        } else {
            throw std::runtime_error(strprintf("Invalid name (%s) for -testactivationheight=name@height.", arg));
        }
    }
    // The secp256k1 sunset (F-724) only makes sense after the post-quantum fork has activated.
    if (options.secp_sunset_height &&
        *options.secp_sunset_height <= options.pq_fork_height.value_or(std::numeric_limits<int>::max())) {
        throw std::runtime_error(strprintf("Invalid -testactivationheight=secpsunset@%d: the sunset height must be above the pqfork height.", *options.secp_sunset_height));
    }

}

static std::unique_ptr<const CChainParams> globalChainParams;

const CChainParams &Params() {
    assert(globalChainParams);
    return *globalChainParams;
}

std::unique_ptr<const CChainParams> CreateChainParams(const ArgsManager& args, const ChainType chain)
{
    switch (chain) {
    case ChainType::MAIN:
        return CChainParams::Main();
    case ChainType::PUBLIC_TEST:
        return CChainParams::PublicTest();
    case ChainType::SANDBOX: {
        auto opts = CChainParams::SandboxOptions{};
        ReadSandboxArgs(args, opts);
        return CChainParams::Sandbox(opts);
    }
    }
    assert(false);
}

void SelectParams(const ChainType chain)
{
    SelectBaseParams(chain);
    globalChainParams = CreateChainParams(gArgs, chain);
}
