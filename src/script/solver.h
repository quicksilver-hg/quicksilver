// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// Classify output scripts for relay policy, signing, descriptors and RPC reporting.

#ifndef QUICKSILVER_SCRIPT_SOLVER_H
#define QUICKSILVER_SCRIPT_SOLVER_H

#include <attributes.h>
#include <script/script.h>
#include <span.h>

#include <string>
#include <optional>
#include <utility>
#include <vector>

class CPubKey;

enum class TxoutType {
    NONSTANDARD, //!< Every script that is none of the below; an output with it can never be spent (F-726)
    PUBKEYHASH,
    NULL_DATA, //!< unspendable OP_RETURN script that carries data
    WITNESS_V0_KEYHASH,
    WITNESS_V2_SLHDSA, //!< Witness v2, 32-byte program: an SLH-DSA-SHA2-128s public key (F-724)
};

/** Get the name of a TxoutType as a string */
std::string GetTxnOutputType(TxoutType t);

constexpr bool IsPushdataOp(opcodetype opcode)
{
    return opcode > OP_FALSE && opcode <= OP_PUSHDATA4;
}

/**
 * Parse a scriptPubKey and identify script type for standard scripts. If
 * successful, returns script type and parsed hashes or public key, depending on
 * the type: for P2PKH and P2WPKH vSolutionsRet holds the key hash, for witness v2
 * the 32-byte SLH-DSA public key.
 *
 * @param[in]   scriptPubKey   Script to parse
 * @param[out]  vSolutionsRet  Vector of parsed pubkeys and hashes
 * @return                     The script type. TxoutType::NONSTANDARD represents a failed solve.
 */
TxoutType Solver(const CScript& scriptPubKey, std::vector<std::vector<unsigned char>>& vSolutionsRet);

/**
 * D8 (F-724): whether a block at or above the post-quantum fork height may create an output with this
 * script. Only two kinds are allowed: a witness v2 32-byte program (an SLH-DSA public key) and a script
 * that begins with OP_RETURN (data only, provably unspendable: the coinbase witness commitment, a
 * zero-claim payout, data outputs). Consensus refuses every other output from the fork height.
 */
bool IsAllowedOutputFromPQFork(const CScript& script);

#endif // QUICKSILVER_SCRIPT_SOLVER_H
