// Copyright (c) 2026 The Quicksilver developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <consensus/validation.h>
#include <core_io.h>
#include <key_io.h>
#include <outputtype.h>
#include <rpc/util.h>
#include <util/translation.h>
#include <vault/migration.h>
#include <vault/rpc/util.h>
#include <vault/spend.h>
#include <vault/vault.h>

#include <univalue.h>

#include <algorithm>
#include <limits>

namespace vault {

//! DEFAULT_GPU_SECONDS_PER_CYCLE and DEFAULT_CPU_SECONDS_PER_CYCLE (vault/spend.h) are the rates the
//! vault's own timed-unlock check uses too (F-623).

RPCHelpMan migrationplan()
{
    return RPCHelpMan{"migrationplan",
        "\nList every address of this vault that is not an slhdsa address and holds coins, and how moving each "
        "to an slhdsa address would go: every coin at an address moves at once, in as few standard transactions as fit.\n"
        "Changes nothing. Addresses whose key is already revealed come first.\n",
        {
            {"options", RPCArg::Type::OBJ_NAMED_PARAMS, RPCArg::Optional::OMITTED, "",
                {
                    {"gpu_seconds_per_cycle", RPCArg::Type::NUM, RPCArg::Default{DEFAULT_GPU_SECONDS_PER_CYCLE}, "Seconds one cycle takes on the graphics card, for the time estimates"},
                    {"cpu_seconds_per_cycle", RPCArg::Type::NUM, RPCArg::Default{DEFAULT_CPU_SECONDS_PER_CYCLE}, "Seconds one cycle takes on the CPU, for the time estimates"},
                },
                RPCArgOptions{.oneline_description="options"}},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::NUM, "height", "The vault's tip height"},
                {RPCResult::Type::NUM, "pq_fork_height", "The height from which slhdsa outputs can be made"},
                {RPCResult::Type::NUM, "secp_sunset_height", /*optional=*/true, "The height from which no coin at these addresses can move, if set"},
                {RPCResult::Type::BOOL, "can_migrate", "Whether migrateaddress can run now (between the two heights)"},
                {RPCResult::Type::NUM, "anchor_height", "The anchor the estimates use"},
                {RPCResult::Type::NUM, "base_work", "The cycles a transaction of the reference size needs at that anchor"},
                {RPCResult::Type::NUM, "max_anchor_age", "Blocks after its anchor that a transaction can still be included"},
                {RPCResult::Type::ARR, "addresses", "",
                {
                    {RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR, "address", "The address"},
                        {RPCResult::Type::STR, "type", "The address type"},
                        {RPCResult::Type::NUM, "outputs", "Unspent outputs at the address"},
                        {RPCResult::Type::STR_AMOUNT, "amount", "Their total value in " + CURRENCY_UNIT},
                        {RPCResult::Type::BOOL, "exposed", "Whether the key is already revealed: this vault has spent from the address before"},
                        {RPCResult::Type::BOOL, "pending", "Whether a transaction from the address has not confirmed yet"},
                        {RPCResult::Type::NUM, "immature", "Outputs that are immature coinbase outputs"},
                        {RPCResult::Type::NUM, "mature_height", /*optional=*/true, "The height from which every coinbase output here can move"},
                        {RPCResult::Type::NUM, "locked", "Outputs that are locked"},
                        {RPCResult::Type::NUM, "unconfirmed", "Outputs that are unconfirmed"},
                        {RPCResult::Type::ARR, "transactions", "The transactions that would move them",
                        {
                            {RPCResult::Type::OBJ, "", "",
                            {
                                {RPCResult::Type::NUM, "inputs", "Outputs it spends"},
                                {RPCResult::Type::NUM, "weight", "Estimated weight once signed"},
                                {RPCResult::Type::NUM, "bytes", "Estimated serialized size once signed"},
                                {RPCResult::Type::NUM, "cycles", "Expected cycles to grind its proof of work"},
                            }},
                        }},
                        {RPCResult::Type::NUM, "cycles", "Expected cycles for all of them"},
                        {RPCResult::Type::NUM, "gpu_seconds", "Expected seconds to grind them on the graphics card"},
                        {RPCResult::Type::NUM, "cpu_seconds", "Expected seconds to grind them on the CPU"},
                    }},
                }},
            }},
        RPCExamples{
            HelpExampleCli("migrationplan", "")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CVault> const pvault{GetVaultForJSONRPCRequest(request)};
            if (!pvault) return UniValue::VNULL;
            pvault->BlockUntilSyncedToCurrentChain();

            const UniValue options{request.params[0].isNull() ? UniValue::VOBJ : request.params[0]};
            RPCTypeCheckObj(options,
                {
                    {"gpu_seconds_per_cycle", UniValueType(UniValue::VNUM)},
                    {"cpu_seconds_per_cycle", UniValueType(UniValue::VNUM)},
                },
                true, true);
            const int64_t gpu_seconds{options.exists("gpu_seconds_per_cycle") ? options["gpu_seconds_per_cycle"].getInt<int64_t>() : DEFAULT_GPU_SECONDS_PER_CYCLE};
            const int64_t cpu_seconds{options.exists("cpu_seconds_per_cycle") ? options["cpu_seconds_per_cycle"].getInt<int64_t>() : DEFAULT_CPU_SECONDS_PER_CYCLE};
            if (gpu_seconds < 0 || cpu_seconds < 0) throw JSONRPCError(RPC_INVALID_PARAMETER, "Seconds per cycle cannot be negative");

            const Consensus::Params& consensus{Params().GetConsensus()};
            const bool pq_active{!pvault->RefuseSLHDSABeforeFork()};
            const bool sunset{pvault->IsSecpSunsetActive()};

            LOCK(pvault->cs_vault);
            EnsureVaultHasProcessedABlock(*pvault);
            const auto anchor{TxPowAnchorHeight(*pvault)};
            if (!anchor) throw JSONRPCError(RPC_VAULT_ERROR, util::ErrorString(anchor).original);

            UniValue result(UniValue::VOBJ);
            result.pushKV("height", pvault->GetLastBlockHeight());
            result.pushKV("pq_fork_height", consensus.nPQForkHeight);
            if (consensus.nSecpSunsetHeight != std::numeric_limits<int>::max()) {
                result.pushKV("secp_sunset_height", consensus.nSecpSunsetHeight);
            }
            result.pushKV("can_migrate", pq_active && !sunset);
            result.pushKV("anchor_height", *anchor);
            result.pushKV("base_work", MigrationBaseWork(*pvault, *anchor));
            result.pushKV("max_anchor_age", consensus.nMaxAnchorAge);

            std::vector<const MigrationAddress*> ordered;
            const auto addresses{CollectMigrationAddresses(*pvault)};
            for (const auto& [script, address] : addresses) ordered.push_back(&address);
            // Revealed keys first, then the most value.
            std::stable_sort(ordered.begin(), ordered.end(), [](const MigrationAddress* a, const MigrationAddress* b) {
                if (a->exposed != b->exposed) return a->exposed;
                return a->amount > b->amount;
            });

            UniValue entries(UniValue::VARR);
            for (const MigrationAddress* address : ordered) {
                UniValue entry(UniValue::VOBJ);
                entry.pushKV("address", EncodeDestination(address->dest));
                const auto type{OutputTypeFromDestination(address->dest)};
                entry.pushKV("type", type ? FormatOutputType(*type) : "unknown");
                entry.pushKV("outputs", address->coins.size());
                entry.pushKV("amount", ValueFromAmount(address->amount));
                entry.pushKV("exposed", address->exposed);
                entry.pushKV("pending", address->pending_spend);
                entry.pushKV("immature", address->immature);
                if (address->mature_height) entry.pushKV("mature_height", *address->mature_height);
                entry.pushKV("locked", address->locked);
                entry.pushKV("unconfirmed", address->unconfirmed);
                UniValue txs(UniValue::VARR);
                uint64_t cycles{0};
                if (!address->coins.empty()) {
                    const auto plans{PlanMigration(*pvault, *address, *anchor)};
                    if (!plans) throw JSONRPCError(RPC_VAULT_ERROR, util::ErrorString(plans).original);
                    for (const MigrationTxPlan& plan : *plans) {
                        UniValue tx(UniValue::VOBJ);
                        tx.pushKV("inputs", plan.inputs);
                        tx.pushKV("weight", plan.weight);
                        tx.pushKV("bytes", plan.bytes);
                        tx.pushKV("cycles", plan.cycles);
                        txs.push_back(std::move(tx));
                        cycles += plan.cycles;
                    }
                }
                entry.pushKV("transactions", std::move(txs));
                entry.pushKV("cycles", cycles);
                entry.pushKV("gpu_seconds", cycles * gpu_seconds);
                entry.pushKV("cpu_seconds", cycles * cpu_seconds);
                entries.push_back(std::move(entry));
            }
            result.pushKV("addresses", std::move(entries));
            return result;
        },
    };
}

RPCHelpMan migrateaddress()
{
    return RPCHelpMan{"migrateaddress",
        "\nMove every coin at one address of this vault to a new slhdsa address of the same vault, in as few standard "
        "transactions as fit. Each pays its whole value to that address: no change and no other output.\n"
        "Refused if any coin at the address is locked, immature, unconfirmed or already being spent: the whole address moves at once, or nothing does. "
        "Refused before the post-quantum fork height and from the secp256k1 sunset height.\n"
        "The transactions are signed and their proof of work ground against one anchor, then returned. Nothing is broadcast "
        "and nothing in the vault changes: submit them with sendrawtransaction. The call can take hours; "
        "run the client with -rpcclienttimeout=0. The vault must be unlocked when it starts.\n",
        {
            {"address", RPCArg::Type::STR, RPCArg::Optional::NO, "The address to empty"},
        },
        RPCResult{
            RPCResult::Type::OBJ, "", "",
            {
                {RPCResult::Type::STR, "address", "The address emptied"},
                {RPCResult::Type::STR, "destination", "The slhdsa address that receives the coins"},
                {RPCResult::Type::STR_AMOUNT, "amount", "The total value moved in " + CURRENCY_UNIT},
                {RPCResult::Type::NUM, "inputs", "The number of outputs spent"},
                {RPCResult::Type::NUM, "anchor_height", "The anchor every proof commits to"},
                {RPCResult::Type::NUM, "last_height", "The last block height that can include the transactions"},
                {RPCResult::Type::ARR, "transactions", "",
                {
                    {RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR_HEX, "txid", "The transaction id"},
                        {RPCResult::Type::STR_HEX, "hex", "The signed transaction"},
                        {RPCResult::Type::NUM, "inputs", "Outputs it spends"},
                        {RPCResult::Type::STR_AMOUNT, "amount", "The value it moves in " + CURRENCY_UNIT},
                        {RPCResult::Type::NUM, "weight", "Its weight"},
                        {RPCResult::Type::NUM, "bytes", "Its serialized size"},
                        {RPCResult::Type::NUM, "cycles", "The work its proof needed, in cycles"},
                    }},
                }},
            }},
        RPCExamples{
            HelpExampleCli("-rpcclienttimeout=0 migrateaddress", "\"" + EXAMPLE_ADDRESS[0] + "\"")
        },
        [&](const RPCHelpMan& self, const JSONRPCRequest& request) -> UniValue
        {
            std::shared_ptr<CVault> const pvault{GetVaultForJSONRPCRequest(request)};
            if (!pvault) return UniValue::VNULL;
            pvault->BlockUntilSyncedToCurrentChain();

            if (pvault->IsVaultFlagSet(VAULT_FLAG_DISABLE_PRIVATE_KEYS)) {
                throw JSONRPCError(RPC_VAULT_ERROR, "Error: Private keys are disabled for this vault");
            }
            EnsureVaultIsUnlocked(*pvault);

            const std::string address{request.params[0].get_str()};
            const CTxDestination dest{DecodeDestination(address)};
            if (!IsValidDestination(dest)) {
                throw JSONRPCError(RPC_INVALID_ADDRESS_OR_KEY, "Invalid address: " + address);
            }

            auto res{MigrateAddress(*pvault, dest)};
            if (!res) throw JSONRPCError(RPC_VAULT_ERROR, util::ErrorString(res).original);

            UniValue result(UniValue::VOBJ);
            result.pushKV("address", EncodeDestination(dest));
            result.pushKV("destination", EncodeDestination(res->destination));
            result.pushKV("amount", ValueFromAmount(res->amount));
            result.pushKV("inputs", res->inputs);
            result.pushKV("anchor_height", res->anchor_height);
            result.pushKV("last_height", res->last_height);
            UniValue txs(UniValue::VARR);
            for (size_t i = 0; i < res->txs.size(); ++i) {
                const CTransaction& tx{*res->txs[i]};
                UniValue entry(UniValue::VOBJ);
                entry.pushKV("txid", tx.GetHash().GetHex());
                entry.pushKV("hex", EncodeHexTx(tx));
                entry.pushKV("inputs", tx.vin.size());
                entry.pushKV("amount", ValueFromAmount(tx.GetValueOut()));
                entry.pushKV("weight", GetTransactionWeight(tx));
                entry.pushKV("bytes", ::GetSerializeSize(TX_WITH_WITNESS(tx)));
                entry.pushKV("cycles", res->cycles.at(i));
                txs.push_back(std::move(entry));
            }
            result.pushKV("transactions", std::move(txs));
            return result;
        },
    };
}

} // namespace vault
