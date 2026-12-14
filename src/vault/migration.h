// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef QUICKSILVER_VAULT_MIGRATION_H
#define QUICKSILVER_VAULT_MIGRATION_H

#include <addresstype.h>
#include <consensus/amount.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <util/result.h>
#include <vault/vault.h>

#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <vector>

//! Moving a vault's secp256k1 coins to slhdsa addresses (F-724, ruling D4).
//!
//! One key covers every output at an address and a spend reveals it, so an address is
//! emptied completely and at once: every unspent output at it, in as few standard
//! transactions as fit, each paying one fresh slhdsa address of the same vault, with no
//! change. The transactions are signed, ground against one anchor and returned; nothing
//! is broadcast and nothing in the vault changes, so the caller decides where to submit
//! them. See doc/design/slhdsa-key-derivation.md.
namespace vault {

/** How a migration's inputs are split into transactions. Every input weighs the same:
 *  they all spend one address, so one script. A transaction of k inputs weighs
 *  fixed_weight + WITNESS_SCALE_FACTOR * CompactSize(k) + k * input_weight. */
struct MigrationSplitParams {
    int64_t input_weight{0};
    //! The weight of a transaction without its inputs and without the input count.
    int64_t fixed_weight{0};
    int64_t max_weight{0};
    //! Legacy sigops each input counts against max_sigops (BIP54 counting).
    unsigned input_sigops{0};
    unsigned max_sigops{0};
};

/** Split n_inputs into as few transactions as fit under max_weight and max_sigops,
 *  sized as evenly as possible (the counts differ by at most one, largest first).
 *  Refuses zero inputs, and an input that does not fit even alone. */
util::Result<std::vector<size_t>> SplitMigrationInputs(size_t n_inputs, const MigrationSplitParams& params);

//! The weight of a migration transaction of n_inputs under params.
int64_t MigrationTxWeight(size_t n_inputs, const MigrationSplitParams& params);

//! An unspent output at a migrating address.
struct MigrationCoin {
    COutPoint outpoint;
    CTxOut txout;
    int depth{0};
    //! Blocks until this coinbase output can be spent (0 when it can, or is not one).
    int blocks_to_maturity{0};
    bool locked{false};
};

//! A non-slhdsa address the vault holds coins at.
struct MigrationAddress {
    CTxDestination dest;
    CScript script;
    //! Unspent outputs, ordered by outpoint.
    std::vector<MigrationCoin> coins;
    CAmount amount{0};
    //! The key is already revealed: a transaction this vault knows has spent from it.
    bool exposed{false};
    //! A transaction from this address has not confirmed and has not expired.
    bool pending_spend{false};
    size_t immature{0};
    size_t locked{0};
    size_t unconfirmed{0};
    //! The tip height from which every coinbase output here can be spent.
    std::optional<int> mature_height;
};

/** Every non-slhdsa address this vault can spend from and holds unspent outputs at,
 *  keyed by output script. */
std::map<CScript, MigrationAddress> CollectMigrationAddresses(const CVault& vault) EXCLUSIVE_LOCKS_REQUIRED(vault.cs_vault);

//! The size and work of one planned migration transaction.
struct MigrationTxPlan {
    size_t inputs{0};
    int64_t weight{0};
    int64_t bytes{0};
    //! Expected cycles to grind it: the work the anchor requires for its size.
    uint64_t cycles{0};
};

/** Plan the transactions that would empty `address`, sized by the vault's estimator
 *  (maximum-size signatures) and priced at `anchor_height`. */
util::Result<std::vector<MigrationTxPlan>> PlanMigration(CVault& vault, const MigrationAddress& address, int anchor_height)
    EXCLUSIVE_LOCKS_REQUIRED(vault.cs_vault);

/** The per-transaction base work at the anchor: the cycles a transaction of the
 *  reference size (nTxWorkRefBytes) needs. At least one. */
uint64_t MigrationBaseWork(CVault& vault, int anchor_height);

//! What MigrateAddress made.
struct MigrationResult {
    CTxDestination destination;
    int anchor_height{0};
    //! The last block height that can include every transaction.
    int last_height{0};
    std::vector<CTransactionRef> txs;
    std::vector<uint64_t> cycles;
    CAmount amount{0};
    size_t inputs{0};
};

/** Build, sign and grind the transactions that empty `dest`, which must be a
 *  non-slhdsa address of this vault. Refused before the post-quantum fork and from
 *  the secp256k1 sunset, and when any output at the address is locked, immature,
 *  unconfirmed or already being spent. Nothing is broadcast or stored: a run that
 *  fails or is cancelled changes nothing in the vault. Signing happens first, with
 *  cs_vault held; the grind runs without it. */
util::Result<MigrationResult> MigrateAddress(CVault& vault, const CTxDestination& dest);

} // namespace vault

#endif // QUICKSILVER_VAULT_MIGRATION_H
