// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2022 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

// NOTE: This file is intended to be customised by the end user, and includes only local node policy logic

#include <policy/policy.h>

#include <coins.h>
#include <consensus/consensus.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <script/solver.h>
#include <serialize.h>
#include <span.h>

#include <algorithm>
#include <cstddef>
#include <vector>

// Quicksilver has no dust threshold; relay policy allows standard outputs with a value of zero.

unsigned int GetStandardScriptVerifyFlags(int next_height, const Consensus::Params& params)
{
    unsigned int flags{STANDARD_SCRIPT_VERIFY_FLAGS};
    if (next_height >= params.nSecpSunsetHeight) flags |= SCRIPT_VERIFY_NO_SECP;
    return flags;
}

bool IsPQActiveAt(int next_height, const Consensus::Params& params)
{
    return next_height >= params.nPQForkHeight;
}

bool OutputsAllowedFromPQFork(const CTransaction& tx)
{
    return std::all_of(tx.vout.begin(), tx.vout.end(), [](const CTxOut& txout) { return IsAllowedOutputFromPQFork(txout.scriptPubKey); });
}

bool IsStandard(const CScript& scriptPubKey, const std::optional<unsigned>& max_datacarrier_bytes, TxoutType& whichType)
{
    std::vector<std::vector<unsigned char> > vSolutions;
    whichType = Solver(scriptPubKey, vSolutions);

    if (whichType == TxoutType::NONSTANDARD) {
        return false;
    } else if (whichType == TxoutType::NULL_DATA) {
        if (!max_datacarrier_bytes || scriptPubKey.size() > *max_datacarrier_bytes) {
            return false;
        }
    }

    return true;
}

bool IsStandardTx(const CTransaction& tx, const std::optional<unsigned>& max_datacarrier_bytes, std::string& reason)
{
    if (tx.version > TX_MAX_STANDARD_VERSION || tx.version < 1) {
        reason = "version";
        return false;
    }

    // Extremely large transactions with lots of inputs can cost the network
    // significant validation CPU, because computing signature hashes is
    // O(ninputs*txsize). Limiting transactions to MAX_STANDARD_TX_WEIGHT
    // mitigates CPU exhaustion attacks.
    unsigned int sz = GetTransactionWeight(tx);
    if (sz > MAX_STANDARD_TX_WEIGHT) {
        reason = "tx-size";
        return false;
    }

    for (const CTxIn& txin : tx.vin)
    {
        // The only non-empty scriptSig a spend can carry is P2PKH's (a signature and a public key,
        // at most 1+73+1+65 bytes). MAX_STANDARD_SCRIPTSIG_SIZE is larger: it was sized for P2SH
        // multisig, and P2SH outputs can no longer be spent (F-726).
        if (txin.scriptSig.size() > MAX_STANDARD_SCRIPTSIG_SIZE) {
            reason = "scriptsig-size";
            return false;
        }
        if (!txin.scriptSig.IsPushOnly()) {
            reason = "scriptsig-not-pushonly";
            return false;
        }
    }

    unsigned int nDataOut = 0;
    TxoutType whichType;
    for (const CTxOut& txout : tx.vout) {
        if (!::IsStandard(txout.scriptPubKey, max_datacarrier_bytes, whichType)) {
            reason = "scriptpubkey";
            return false;
        }

        if (whichType == TxoutType::NULL_DATA)
            nDataOut++;
    }

    // only one OP_RETURN txout is permitted
    if (nDataOut > 1) {
        reason = "multi-op-return";
        return false;
    }

    return true;
}

/**
 * Check the total number of non-witness sigops across the whole transaction, as per BIP54.
 */
static bool CheckSigopsBIP54(const CTransaction& tx, const CCoinsViewCache& inputs)
{
    Assert(!tx.IsCoinBase());

    unsigned int sigops{0};
    for (const auto& txin: tx.vin) {
        const auto& prev_txo{inputs.AccessCoin(txin.prevout).out};

        // Unlike the existing block wide sigop limit which counts sigops present in the block
        // itself (including the scriptPubKey which is not executed until spending later), BIP54
        // counts sigops in the block where they are potentially executed (only).
        // This means sigops in the spent scriptPubKey count toward the limit.
        // `fAccurate` means correctly accounting sigops for CHECKMULTISIGs(VERIFY) with 16 pubkeys
        // or fewer. This method of accounting was introduced by BIP16, and BIP54 reuses it.
        sigops += txin.scriptSig.GetSigOpCount(/*fAccurate=*/true);
        sigops += prev_txo.scriptPubKey.GetSigOpCount(/*fAccurate=*/true);

        if (sigops > MAX_TX_LEGACY_SIGOPS) {
            return false;
        }
    }

    return true;
}

/**
 * Check that every input spends a standard output type, and the total number of non-witness
 * sigops across the whole transaction, as per BIP54.
 *
 * Note that only the non-witness portion of the transaction is checked here.
 */
bool AreInputsStandard(const CTransaction& tx, const CCoinsViewCache& mapInputs)
{
    if (tx.IsCoinBase()) {
        return true; // Coinbases don't use vin normally
    }

    if (!CheckSigopsBIP54(tx, mapInputs)) {
        return false;
    }

    for (unsigned int i = 0; i < tx.vin.size(); i++) {
        const CTxOut& prev = mapInputs.AccessCoin(tx.vin[i].prevout).out;

        std::vector<std::vector<unsigned char> > vSolutions;
        TxoutType whichType = Solver(prev.scriptPubKey, vSolutions);
        if (whichType == TxoutType::NONSTANDARD) {
            // Consensus refuses these too (Consensus::CheckTxInputs), but it helps to catch
            // such a transaction early.
            return false;
        }
    }

    return true;
}

bool IsWitnessStandard(const CTransaction& tx, const CCoinsViewCache& mapInputs)
{
    if (tx.IsCoinBase())
        return true; // Coinbases are skipped

    for (unsigned int i = 0; i < tx.vin.size(); i++)
    {
        // We don't care if witness for this input is empty, since it must not be bloated.
        // If the script is invalid without witness, it would be caught sooner or later during validation.
        if (tx.vin[i].scriptWitness.IsNull())
            continue;

        const CTxOut &prev = mapInputs.AccessCoin(tx.vin[i].prevout).out;

        // get the scriptPubKey corresponding to this input:
        CScript prevScript = prev.scriptPubKey;

        int witnessversion = 0;
        std::vector<unsigned char> witnessprogram;

        // Non-witness program must not be associated with any witness
        if (!prevScript.IsWitnessProgram(witnessversion, witnessprogram))
            return false;

        // Witness v2 (SLH-DSA, F-724): exactly the signature, with an optional defined hash type
        // that is not SIGHASH_DEFAULT. The same form as consensus requires once active.
        if (witnessversion == 2 && witnessprogram.size() == WITNESS_V2_SLHDSA_SIZE) {
            const auto& stack{tx.vin[i].scriptWitness.stack};
            if (stack.size() != 1) return false;
            const auto& sig{stack.front()};
            if (sig.size() == SLHDSA_SIGNATURE_SIZE + 1) {
                const uint8_t hash_type{sig.back()};
                if (!(hash_type == SIGHASH_ALL || hash_type == SIGHASH_NONE || hash_type == SIGHASH_SINGLE ||
                      hash_type == (SIGHASH_ANYONECANPAY | SIGHASH_ALL) ||
                      hash_type == (SIGHASH_ANYONECANPAY | SIGHASH_NONE) ||
                      hash_type == (SIGHASH_ANYONECANPAY | SIGHASH_SINGLE))) {
                    return false;
                }
            } else if (sig.size() != SLHDSA_SIGNATURE_SIZE) {
                return false;
            }
        }
    }
    return true;
}

int64_t GetVirtualTransactionSize(int64_t nWeight)
{
    return (nWeight + WITNESS_SCALE_FACTOR - 1) / WITNESS_SCALE_FACTOR;
}

int64_t GetVirtualTransactionSize(const CTransaction& tx)
{
    return GetVirtualTransactionSize(GetTransactionWeight(tx));
}

int64_t GetVirtualTransactionInputSize(const CTxIn& txin)
{
    return GetVirtualTransactionSize(GetTransactionInputWeight(txin));
}
