// Copyright (c) 2023 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_ADDRESSTYPE_H
#define QUICKSILVER_ADDRESSTYPE_H

#include <attributes.h>
#include <pubkey.h>
#include <script/script.h>
#include <uint256.h>
#include <util/check.h>
#include <util/hash_type.h>

#include <algorithm>
#include <variant>
#include <vector>

class CNoDestination
{
private:
    CScript m_script;

public:
    CNoDestination() = default;
    explicit CNoDestination(const CScript& script) : m_script(script) {}

    const CScript& GetScript() const LIFETIMEBOUND { return m_script; }

    friend bool operator==(const CNoDestination& a, const CNoDestination& b) { return a.GetScript() == b.GetScript(); }
    friend bool operator<(const CNoDestination& a, const CNoDestination& b) { return a.GetScript() < b.GetScript(); }
};

struct PKHash : public BaseHash<uint160>
{
    PKHash() : BaseHash() {}
    explicit PKHash(const uint160& hash) : BaseHash(hash) {}
    explicit PKHash(const CPubKey& pubkey);
    explicit PKHash(const CKeyID& pubkey_id);
};
CKeyID ToKeyID(const PKHash& key_hash);

struct WitnessV0KeyHash : public BaseHash<uint160>
{
    WitnessV0KeyHash() : BaseHash() {}
    explicit WitnessV0KeyHash(const uint160& hash) : BaseHash(hash) {}
    explicit WitnessV0KeyHash(const CPubKey& pubkey);
    explicit WitnessV0KeyHash(const PKHash& pubkey_hash);
};
CKeyID ToKeyID(const WitnessV0KeyHash& key_hash);

/** Witness v2 (F-724): the 32-byte program is the SLH-DSA-SHA2-128s public key itself, not a hash. */
struct WitnessV2SLHDSA : public BaseHash<uint256>
{
    WitnessV2SLHDSA() : BaseHash() {}
    explicit WitnessV2SLHDSA(const uint256& pubkey) : BaseHash(pubkey) {}
    //! The SLH-DSA public key: the program itself.
    const uint256& GetPubKey() const { return m_hash; }
};

/**
 * A txout script categorized into the templates that have an address (F-726).
 *  * CNoDestination: Optionally a script, no corresponding address.
 *  * PKHash: TxoutType::PUBKEYHASH destination (P2PKH address)
 *  * WitnessV0KeyHash: TxoutType::WITNESS_V0_KEYHASH destination (P2WPKH address)
 *  * WitnessV2SLHDSA: TxoutType::WITNESS_V2_SLHDSA destination (witness v2 SLH-DSA address)
 *  A CTxDestination is the internal data type encoded in a Quicksilver address
 */
using CTxDestination = std::variant<CNoDestination, PKHash, WitnessV0KeyHash, WitnessV2SLHDSA>;

/** Check whether a CTxDestination corresponds to one with an address. */
bool IsValidDestination(const CTxDestination& dest);

/**
 * Parse a scriptPubKey for the destination.
 *
 * For standard scripts that have addresses, a corresponding CTxDestination is assigned to addressRet.
 * For all other scripts, addressRet is assigned as a CNoDestination containing the scriptPubKey.
 *
 * Returns true for destinations with addresses - P2PKH, P2WPKH and witness v2 SLH-DSA.
 * Returns false for all other scripts (null data and nonstandard scripts, F-726).
 */
bool ExtractDestination(const CScript& scriptPubKey, CTxDestination& addressRet);

/**
 * Generate a scriptPubKey for the given destination type.
 * For CNoDestination, return its stored script, which may be empty.
 */
CScript GetScriptForDestination(const CTxDestination& dest);

#endif // QUICKSILVER_ADDRESSTYPE_H
