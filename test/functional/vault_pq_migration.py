#!/usr/bin/env python3
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Moving a vault's secp256k1 coins to slhdsa addresses (F-724, ruling D4) on sandbox.

One key covers every output at an address and a spend reveals it, so migrateaddress
empties an address completely and at once, into one fresh slhdsa address of the same
vault, and migrationplan shows beforehand how that would go.

- Before the fork: migrationplan works and migrateaddress is refused.
- After the fork: the transactions migrateaddress returns change nothing in the vault
  (it runs with -vaultbroadcast=0); submitted on another node they are accepted and
  mined, the address is left empty, and its full value (no fee) is at slhdsa outputs.
- Transactions that expire unsubmitted are rebuilt, and the rebuild succeeds.
- One locked output refuses the whole address; so do immature coinbase outputs, until
  the last one matures; so does a transaction from the address still unconfirmed.
- From the sunset the call is refused.

--outputs=N sets how many P2PKH outputs the large address holds (default 2,000); the
scale measurement runs it with 16,276 and reads the timings from the vault's log.
"""

from decimal import Decimal
import os
import re
import time

from test_framework.address import address_to_scriptpubkey, program_to_witness
from test_framework import slhdsa
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.txpow import prove_tx_pow
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
)
from test_framework.vault import MiniVault

PQ_FORK = 400
SECP_SUNSET = 560
COINBASE_MATURITY = 100
MAX_ANCHOR_AGE = 20  # sandbox nMaxAnchorAge
VAULT_ANCHOR_DEPTH = 6
MAX_STANDARD_TX_WEIGHT = 400000
OUTPUTS_PER_FUNDING_TX = 2500


class VaultPQMigrationTest(QuicksilverTestFramework):
    def add_options(self, parser):
        self.add_vault_options(parser)
        parser.add_argument("--outputs", dest="outputs", type=int, default=2000,
                            help="P2PKH outputs at the large address (default 2000)")

    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        common = [
            "-txpownocycle=1",
            f"-testactivationheight=pqfork@{PQ_FORK}",
            f"-testactivationheight=secpsunset@{SECP_SUNSET}",
        ]
        # The vault node never submits: the transactions go to another node, as they would
        # to the fleet's miners.
        self.extra_args = [common + ["-vaultbroadcast=0"], common]
        self.rpc_timeout = 1200

    def skip_test_if_missing_module(self):
        self.skip_if_no_vault()

    # --- helpers ---

    def mine_to(self, height, address):
        need = height - self.nodes[1].getblockcount()
        assert need >= 0, (height, self.nodes[1].getblockcount())
        if need:
            self.generatetoaddress(self.nodes[1], need, address)
        assert_equal(self.nodes[0].getblockcount(), height)

    def fund(self, address, count):
        """Pay `address` with `count` separate outputs, from the MiniVault on node 1."""
        script = bytes(address_to_scriptpubkey(address))
        txids = []
        while count > 0:
            n = min(count, OUTPUTS_PER_FUNDING_TX)
            tx = self.mv.create_self_transfer_multi(utxos_to_spend=[self.mv.get_utxo()], num_outputs=n)["tx"]
            for out in tx.vout:
                out.scriptPubKey = script
            prove_tx_pow(tx, anchor_height=self.nodes[1].getblockcount())
            txids.append(self.nodes[1].sendrawtransaction(tx.serialize().hex()))
            count -= n
        return txids

    def coins_at(self, address, minconf=0):
        return [u for u in self.w.listunspent(minconf, 9999999, [address])]

    def plan_entry(self, address):
        entries = [e for e in self.w.migrationplan()["addresses"] if e["address"] == address]
        assert len(entries) <= 1
        return entries[0] if entries else None

    def is_v2(self, address):
        info = self.w.getaddressinfo(address)
        return info.get("witness_version") == 2 and info["ismine"]

    def check_returned(self, res, address, amount, n_inputs):
        """What migrateaddress returned: one fresh slhdsa destination of this vault, every
        output spent once, the whole value at it, nothing else."""
        assert_equal(res["address"], address)
        assert self.is_v2(res["destination"]), res["destination"]
        assert_equal(res["amount"], amount)
        assert_equal(res["inputs"], n_inputs)
        tip = self.nodes[0].getblockcount()
        assert_equal(res["anchor_height"], tip - VAULT_ANCHOR_DEPTH)
        assert_equal(res["last_height"], res["anchor_height"] + MAX_ANCHOR_AGE + 1)
        spent = set()
        total = Decimal(0)
        for entry in res["transactions"]:
            tx = self.nodes[0].decoderawtransaction(entry["hex"])
            assert_equal(tx["txid"], entry["txid"])
            assert_equal(len(tx["vout"]), 1)
            assert_equal(tx["vout"][0]["output_script"]["address"], res["destination"])
            assert_equal(tx["vout"][0]["value"], entry["amount"])
            assert_equal(len(tx["vin"]), entry["inputs"])
            assert_equal(tx["weight"], entry["weight"])
            assert entry["weight"] <= MAX_STANDARD_TX_WEIGHT
            assert_greater_than(entry["cycles"], 0)
            for vin in tx["vin"]:
                spent.add((vin["txid"], vin["vout"]))
            total += entry["amount"]
        assert_equal(total, amount)
        assert_equal(spent, {(u["txid"], u["vout"]) for u in self.coins_at(address)})

    def submit_and_mine(self, res):
        """Submit on node 1 (not the vault's node), mine it there, and check the vault saw it."""
        for entry in res["transactions"]:
            assert_equal(self.nodes[1].sendrawtransaction(entry["hex"]), entry["txid"])
        self.generatetoaddress(self.nodes[1], 1, self.foreign_v2)
        for entry in res["transactions"]:
            assert_equal(self.w.gettransaction(entry["txid"])["confirmations"], 1)

    def migrate_and_check(self, address):
        before = self.coins_at(address)
        amount = sum(u["amount"] for u in before)
        v2_before = sum(u["amount"] for u in self.w.listunspent(0) if self.is_v2(u["address"]))
        res = self.w.migrateaddress(address)
        self.check_returned(res, address, amount, len(before))
        self.submit_and_mine(res)
        assert_equal(self.coins_at(address), [])
        assert_equal(self.plan_entry(address), None)
        v2_after = sum(u["amount"] for u in self.w.listunspent(0) if self.is_v2(u["address"]))
        assert_equal(v2_after - v2_before, amount)
        assert_equal(sum(u["amount"] for u in self.coins_at(res["destination"])), amount)
        return res

    def rss_peak_kb(self, reset=False):
        """The node's peak resident memory, for the log only; Linux reports it, elsewhere None."""
        pid = self.nodes[0].process.pid
        if not os.path.exists(f"/proc/{pid}/status"):
            return None
        if reset:
            with open(f"/proc/{pid}/clear_refs", "w", encoding="utf8") as f:
                f.write("5")
        with open(f"/proc/{pid}/status", encoding="utf8") as f:
            return int(re.search(r"VmHWM:\s+(\d+) kB", f.read()).group(1))

    # --- test ---

    def run_test(self):
        node = self.nodes[0]
        self.w = node.get_vault_rpc(self.default_vault_name)
        pk, _ = slhdsa.keygen(bytes(range(48)))
        self.foreign_v2 = program_to_witness(2, pk)

        self.log.info("Fund a P2PKH address with many outputs and a few P2WPKH addresses")
        self.mv = MiniVault(self.nodes[1])
        self.generate(self.mv, 110)
        big = self.w.getnewaddress("", "base58")
        assert_equal(self.w.getaddressinfo(big)["iswitness"], False)
        small_a = self.w.getnewaddress("", "bech32")
        small_b = self.w.getnewaddress("", "bech32")
        exposed = self.w.getnewaddress("", "bech32")
        late = self.w.getnewaddress("", "bech32")
        miner = self.w.getnewaddress("", "bech32")
        self.fund(big, self.options.outputs)
        self.fund(small_a, 3)
        self.fund(small_b, 3)
        self.fund(exposed, 3)
        self.fund(late, 2)
        self.generate(self.mv, 1)
        assert_equal(len(self.coins_at(big)), self.options.outputs)

        self.log.info("A spend from an address reveals its key: the plan lists it first")
        coin = self.coins_at(exposed)[0]
        spend = self.w.sendall(recipients=[exposed], inputs=[{"txid": coin["txid"], "vout": coin["vout"]}], add_to_vault=False)
        node.sendrawtransaction(spend["hex"])
        self.generate(self.mv, 1)

        self.log.info("Before the fork: migrationplan works, migrateaddress is refused")
        plan = self.w.migrationplan()
        assert_equal(plan["pq_fork_height"], PQ_FORK)
        assert_equal(plan["secp_sunset_height"], SECP_SUNSET)
        assert_equal(plan["can_migrate"], False)
        assert_equal(plan["max_anchor_age"], MAX_ANCHOR_AGE)
        # Sandbox block work is far below K, so the clamped base is one.
        assert_equal(plan["base_work"], 1)
        assert_equal(plan["addresses"][0]["address"], exposed)
        assert_equal(plan["addresses"][0]["exposed"], True)
        assert_equal(plan["addresses"][0]["outputs"], 3)
        assert all(not e["exposed"] for e in plan["addresses"][1:])
        entry = self.plan_entry(big)
        assert_equal(entry["type"], "base58")
        assert_equal(entry["outputs"], self.options.outputs)
        assert_equal(entry["amount"], sum(u["amount"] for u in self.coins_at(big)))
        assert_equal(sum(t["inputs"] for t in entry["transactions"]), self.options.outputs)
        # A P2PKH input weighs 592 and the rest of a transaction 912, plus 12 for an input count
        # above 252: 673 inputs fit. As few standard transactions as that allows, evened out.
        per_tx = max(t["inputs"] for t in entry["transactions"])
        assert_equal(len(entry["transactions"]), -(-self.options.outputs // ((MAX_STANDARD_TX_WEIGHT - 912 - 12) // 592)))
        assert max(t["inputs"] for t in entry["transactions"]) - min(t["inputs"] for t in entry["transactions"]) <= 1
        for t in entry["transactions"]:
            assert t["weight"] <= MAX_STANDARD_TX_WEIGHT
            # Required work is ceil(base x bytes / 4739) with base 1 here: size counts even now.
            assert_equal(t["cycles"], -(-t["bytes"] // 4739))
        assert_greater_than(per_tx, 600)
        assert_equal(entry["cycles"], sum(t["cycles"] for t in entry["transactions"]))
        assert_equal(entry["gpu_seconds"], entry["cycles"] * 68)
        assert_equal(entry["cpu_seconds"], entry["cycles"] * 960)
        assert_equal(self.w.migrationplan({"gpu_seconds_per_cycle": 10})["addresses"][0]["gpu_seconds"],
                     plan["addresses"][0]["cycles"] * 10)
        assert_raises_rpc_error(-4, f"slhdsa addresses cannot be used before the post-quantum fork height ({PQ_FORK})",
                                self.w.migrateaddress, big)

        self.log.info("Mining payouts just before the fork mature only after it")
        self.mine_to(PQ_FORK - 3, self.mv.get_address())
        self.generatetoaddress(node, 2, miner)  # coinbase at PQ_FORK - 2 and PQ_FORK - 1
        assert_equal(node.getblockcount(), PQ_FORK - 1)
        plan = self.w.migrationplan()
        assert_equal(plan["can_migrate"], True)
        entry = self.plan_entry(miner)
        assert_equal(entry["immature"], 2)
        assert_equal(entry["mature_height"], PQ_FORK - 1 + COINBASE_MATURITY)
        assert_raises_rpc_error(-4, f"2 coins at this address are immature coinbase outputs. They can move from height {PQ_FORK - 1 + COINBASE_MATURITY}.",
                                self.w.migrateaddress, miner)

        self.log.info("A locked vault is refused: it must be unlocked when the run starts")
        # Encrypted, as a real vault is, so the signing measured below decrypts its keys.
        self.w.encryptvault("pass")
        assert_raises_rpc_error(-13, "Please enter the vault passphrase", self.w.migrateaddress, big)
        self.w.vaultpassphrase("pass", 100000)

        self.log.info("After the fork: the large address moves, nothing is broadcast by the vault")
        balances = self.w.getbalances()
        rss_before = self.rss_peak_kb(reset=True)
        start = time.time()
        res = self.w.migrateaddress(big)
        wall = time.time() - start
        peak = self.rss_peak_kb()
        self.log.info(f"migrateaddress: {res['inputs']} inputs, {len(res['transactions'])} txs, "
                      f"{sum(t['cycles'] for t in res['transactions'])} cycles, {wall:.1f} s wall, RSS {rss_before} kB before, peak {peak} kB")
        for line in node.debug_log_path.read_text().splitlines():
            if "migration:" in line:
                self.log.info(line[line.index("migration:"):])
        self.check_returned(res, big, sum(u["amount"] for u in self.coins_at(big)), self.options.outputs)
        assert_equal(self.w.getbalances(), balances)
        assert_equal(node.getrawrelaypool(), [])
        assert_equal(self.nodes[1].getrawrelaypool(), [])
        for entry in res["transactions"]:
            assert_raises_rpc_error(-5, "Invalid or non-vault transaction id", self.w.gettransaction, entry["txid"])

        self.log.info("Submitted on another node they are accepted and mined; the address is empty")
        amount = res["amount"]
        v2_before = sum(u["amount"] for u in self.w.listunspent(0) if self.is_v2(u["address"]))
        for entry in res["transactions"]:
            self.nodes[1].sendrawtransaction(entry["hex"])
        self.sync_relaypools()
        assert_raises_rpc_error(-4, "A transaction from this address has not confirmed yet. Wait until it confirms or expires.",
                                self.w.migrateaddress, big)
        assert_equal(self.plan_entry(big)["pending"], True)
        # A standard transaction is at most a tenth of a block: they fill consecutive blocks.
        blocks = -(-sum(t["weight"] for t in res["transactions"]) // 3_900_000)
        self.generatetoaddress(self.nodes[1], blocks, self.foreign_v2)
        assert_equal(self.nodes[1].getrawrelaypool(), [])
        heights = {self.w.gettransaction(t["txid"])["blockheight"] for t in res["transactions"]}
        assert_equal(heights, set(range(node.getblockcount() - blocks + 1, node.getblockcount() + 1)))
        assert_equal(self.coins_at(big), [])
        assert_equal(self.plan_entry(big), None)
        v2_after = sum(u["amount"] for u in self.w.listunspent(0) if self.is_v2(u["address"]))
        assert_equal(v2_after - v2_before, amount)
        assert_equal(sum(u["amount"] for u in self.coins_at(res["destination"])), amount)
        assert_equal(sum(t["amount"] for t in res["transactions"]), amount)
        if self.options.outputs != 2000:
            return  # the scale run measures the large address only

        self.log.info("Transactions that expire unsubmitted are rebuilt")
        stale = self.w.migrateaddress(small_a)
        self.mine_to(stale["last_height"], self.foreign_v2)
        for entry in stale["transactions"]:
            assert_raises_rpc_error(-26, "bad-txns-pow-anchor", self.nodes[1].sendrawtransaction, entry["hex"])
        fresh = self.migrate_and_check(small_a)
        assert fresh["anchor_height"] > stale["anchor_height"]

        self.log.info("One locked output refuses the whole address")
        coin = self.coins_at(small_b)[0]
        self.w.lockunspent(False, [{"txid": coin["txid"], "vout": coin["vout"]}])
        assert_equal(self.plan_entry(small_b)["locked"], 1)
        assert_raises_rpc_error(-4, "1 of the 3 coins at this address are locked. The whole address moves at once: unlock them first.",
                                self.w.migrateaddress, small_b)
        self.w.lockunspent(True, [{"txid": coin["txid"], "vout": coin["vout"]}])
        self.migrate_and_check(small_b)

        self.log.info("generateblock takes them without relaying: neither relay pool ever holds them")
        amount = sum(u["amount"] for u in self.coins_at(exposed))
        res_exposed = self.w.migrateaddress(exposed)
        self.check_returned(res_exposed, exposed, amount, 3)
        self.generateblock(self.nodes[1], self.foreign_v2, [t["hex"] for t in res_exposed["transactions"]])
        assert_equal(node.getrawrelaypool(), [])
        assert_equal(self.nodes[1].getrawrelaypool(), [])
        for t in res_exposed["transactions"]:
            assert_equal(self.w.gettransaction(t["txid"])["confirmations"], 1)
        assert_equal(self.coins_at(exposed), [])
        assert_equal(sum(u["amount"] for u in self.coins_at(res_exposed["destination"])), amount)

        self.log.info("The mining address moves once its last coinbase output matures")
        self.mine_to(PQ_FORK - 2 + COINBASE_MATURITY, self.foreign_v2)
        assert_equal(self.plan_entry(miner)["immature"], 1)
        assert_raises_rpc_error(-4, "1 coins at this address are immature coinbase outputs.", self.w.migrateaddress, miner)
        self.mine_to(PQ_FORK - 1 + COINBASE_MATURITY, self.foreign_v2)
        assert_equal(self.plan_entry(miner)["immature"], 0)
        self.migrate_and_check(miner)

        self.log.info("An slhdsa address, or one with nothing at it, is refused")
        assert_raises_rpc_error(-4, "This address is already an slhdsa address.", self.w.migrateaddress, res["destination"])
        assert_raises_rpc_error(-4, "There are no coins to move.", self.w.migrateaddress, big)

        self.log.info("From the sunset nothing at an old address can move")
        self.mine_to(SECP_SUNSET - 1, self.foreign_v2)
        assert_equal(self.w.migrationplan()["can_migrate"], False)
        assert_equal(self.plan_entry(late)["outputs"], 2)
        assert_raises_rpc_error(-4, "Insufficient funds: only slhdsa coins can be spent.", self.w.migrateaddress, late)


if __name__ == '__main__':
    VaultPQMigrationTest(__file__).main()
