// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_OUTPUTTYPE_H
#define QUICKSILVER_OUTPUTTYPE_H

#include <addresstype.h>
#include <script/signingprovider.h>

#include <array>
#include <optional>
#include <string>

/**
 * How an output's script is presented to a human as an address.
 *
 * **These numbers are a vault-database format, not an internal detail.** The
 * active-ScriptPubKeyMan records store this enum as a raw `uint8_t` key --
 * `DBKeys::ACTIVEEXTERNALSPK` and `ACTIVEINTERNALSPK`, written by
 * `VaultBatch::WriteActiveScriptPubKeyMan` and read straight back through
 * `static_cast<OutputType>` in `vault/vaultdb.cpp`. Renumbering a member re-files
 * every descriptor in every existing vault under a different type, and nothing
 * anywhere reports it: the vault opens, and then address generation either hands
 * back the wrong kind of address or fails deep inside the descriptor.
 *
 * Quicksilver establishes this compact mapping before launch. Give a new member
 * the next unused value and do not renumber the format after launch.
 *
 * The underlying type stays the default: several headers forward-declare this
 * enum opaquely, and an opaque declaration commits to `int`.
 */
enum class OutputType {
    BASE58 = 0,
    BECH32 = 1,
    // 2 was BECH32M (Taproot), removed by F-726. Not reused: pre-F-726 vaults hold it in
    // their active-ScriptPubKeyMan records, which the vault drops on load with their tr() descriptors.
    UNKNOWN = 3,
    SLHDSA = 4, //!< Witness v2: an SLH-DSA-SHA2-128s public key (F-724), bech32m-encoded
};

static constexpr auto OUTPUT_TYPES = std::array{
    OutputType::BASE58,
    OutputType::BECH32,
    OutputType::SLHDSA,
};

std::optional<OutputType> ParseOutputType(const std::string& str);
const std::string& FormatOutputType(OutputType type);

/**
 * Recover an address type from the ordinal a vault file stored.
 *
 * Returns nothing for a value this build has no member for. Callers reject such
 * records rather than casting an uncovered value into the enum.
 */
std::optional<OutputType> OutputTypeFromStored(uint8_t stored);

/** Get the OutputType for a CTxDestination */
std::optional<OutputType> OutputTypeFromDestination(const CTxDestination& dest);

#endif // QUICKSILVER_OUTPUTTYPE_H
