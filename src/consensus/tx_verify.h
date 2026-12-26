// Copyright (c) 2017-2021 The Bitcoin Core developers
// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_CONSENSUS_TX_VERIFY_H
#define QUICKSILVER_CONSENSUS_TX_VERIFY_H

#include <stdint.h>
#include <vector>

class CBlockIndex;
class CCoinsViewCache;
class CScript;
class CTransaction;
class TxValidationState;

/** Transaction validation functions */

namespace Consensus {
/**
 * Whether an output with this script can be spent: P2PKH, witness v0 keyhash (P2WPKH) or witness v2
 * (SLH-DSA, 32-byte program). Every other output (P2SH, witness v0 script hash, Taproot, bare
 * multisig, P2PK, unknown witness versions, any other script) can never be spent, at any height
 * (F-726, fail-closed; owner 2026-12-23). These are the only types the main chain has ever spent.
 */
bool IsSpendableOutputScript(const CScript& script);

/**
 * Check whether all inputs of this transaction are valid and preserve value exactly.
 * This does not modify the UTXO set. This does not check scripts and sigs, but it does refuse
 * an input whose spent output is not of a spendable type (IsSpendableOutputScript).
 * It enforces Quicksilver's no-fee rule: total input value must equal total output
 * value for every non-coinbase transaction.
 * Preconditions: tx.IsCoinBase() is false.
 */
[[nodiscard]] bool CheckTxInputs(const CTransaction& tx, TxValidationState& state,
                                 const CCoinsViewCache& inputs, int nSpendHeight);
} // namespace Consensus

/** Auxiliary functions for transaction validation (ideally should not be exposed) */

/**
 * Count legacy ECDSA signature operations
 * @return number of sigops this transaction's outputs will produce when spent
 */
unsigned int GetLegacySigOpCount(const CTransaction& tx);

/**
 * Compute total signature operation cost of a transaction.
 * @param[in] tx     Transaction for which we are computing the cost
 * @param[in] inputs View of the prevouts spent by the transaction
 * @param[in] flags Script verification flags
 * @return Total signature operation cost of tx
 */
int64_t GetTransactionSigOpCost(const CTransaction& tx, const CCoinsViewCache& inputs, uint32_t flags);

/**
 * Check if transaction is final and can be included in a block with the
 * specified height and time. Consensus critical.
 */
bool IsFinalTx(const CTransaction &tx, int nBlockHeight, int64_t nBlockTime);

/**
 * Calculates the block height and previous block's median time past at
 * which the transaction will be considered final in the context of BIP 68.
 * For each input that is not sequence locked, the corresponding entries in
 * prevHeights are set to 0 as they do not affect the calculation.
 */
std::pair<int, int64_t> CalculateSequenceLocks(const CTransaction &tx, int flags, std::vector<int>& prevHeights, const CBlockIndex& block);

bool EvaluateSequenceLocks(const CBlockIndex& block, std::pair<int, int64_t> lockPair);
/**
 * Check if transaction is final per BIP 68 sequence numbers and can be included in a block.
 * Consensus critical. Takes as input a list of heights at which tx's inputs (in order) confirmed.
 */
bool SequenceLocks(const CTransaction &tx, int flags, std::vector<int>& prevHeights, const CBlockIndex& block);

#endif // QUICKSILVER_CONSENSUS_TX_VERIFY_H
