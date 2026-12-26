#!/usr/bin/env python3
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Avoid-partial-spends groups of slhdsa coins fit in one transaction (F-735).

With avoid-partial-spends, coins paid to one address are grouped and a group is spent whole.
A group used to close at 100 coins only, and 100 witness v2 (SLH-DSA) inputs weigh about
800,000, twice the standard limit, so a vault could not spend from an slhdsa address holding
100 coins. A group now also closes when the next coin would not fit in one transaction with
change. Checked for a vault run with -avoidpartialspends and for one with the avoid_reuse flag,
and that splitting an address by weight does not make its leftover coins look unused.
"""
from decimal import Decimal

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.messages import tx_from_hex
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_greater_than_or_equal,
    assert_raises_rpc_error,
)

PQ_ARGS = [
    "-txpownocycle=1",
    "-testactivationheight=pqfork@1",
    "-testactivationheight=secpsunset@2",
]
MAX_STANDARD_TX_WEIGHT = 400000
NUM_COINS = 100
COIN_VALUE = Decimal("0.01")
SEND_VALUE = Decimal("0.4")


class VaultGroupsPQTest(QuicksilverTestFramework):
    def add_options(self, parser):
        self.add_vault_options(parser)

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.noban_tx_relay = True
        self.extra_args = [PQ_ARGS, PQ_ARGS + ["-avoidpartialspends"]]
        self.rpc_timeout = 480

    def skip_test_if_missing_module(self):
        self.skip_if_no_vault()

    def funder(self):
        return self.nodes[0].get_vault_rpc(self.default_vault_name)

    def mine(self, blocks=1):
        # From the fork a coinbase must pay an slhdsa address.
        self.generatetoaddress(self.nodes[0], blocks, self.mining_address)

    def fill_address(self, address):
        """Pay NUM_COINS outputs of COIN_VALUE to one address, in one transaction."""
        funder = self.funder()
        # A placeholder input, so that the raw transaction decodes; funding picks the real ones.
        raw_tx = funder.createrawtransaction([{"txid": "0" * 64, "vout": 0}], [{address: COIN_VALUE}])
        tx = tx_from_hex(raw_tx)
        tx.vin = []
        tx.vout = [tx.vout[0]] * NUM_COINS
        funded = funder.fundrawtransaction(tx.serialize().hex())
        signed = funder.signrawtransactionwithvault(funded["hex"])
        assert signed["complete"]
        self.nodes[0].sendrawtransaction(signed["hex"])
        self.mine()

    def spend_one_group(self, rpc, address):
        """Send SEND_VALUE out of a vault whose only coins are the NUM_COINS at address."""
        assert_equal(len(rpc.listunspent()), NUM_COINS)
        at_address = {(u["txid"], u["vout"]) for u in rpc.listunspent(0, 9999999, [address])}
        assert_equal(len(at_address), NUM_COINS)
        txid = rpc.sendtoaddress(self.funder().getnewaddress(), SEND_VALUE)
        tx = rpc.gettransaction(txid=txid, verbose=True)["decoded"]
        assert_greater_than_or_equal(MAX_STANDARD_TX_WEIGHT, tx["weight"])
        spent = {(vin["txid"], vin["vout"]) for vin in tx["vin"]}
        # Every input is one of the address's coins, and one group covers the send: enough
        # coins for SEND_VALUE, fewer than all of them.
        assert spent <= at_address
        assert_greater_than_or_equal(len(spent) * COIN_VALUE, SEND_VALUE)
        assert_greater_than(NUM_COINS, len(spent))
        self.mine()
        return len(spent)

    def run_test(self):
        self.log.info("Fund the miner's vault with mature slhdsa coinbases")
        self.mining_address = self.funder().getnewaddress()
        assert_equal(self.funder().getaddressinfo(self.mining_address)["witness_version"], 2)
        self.mine(COINBASE_MATURITY + 10)

        self.log.info("A -avoidpartialspends vault spends from an slhdsa address holding 100 coins")
        aps = self.nodes[1].get_vault_rpc(self.default_vault_name)
        aps_address = aps.getnewaddress()
        assert_equal(aps.getaddressinfo(aps_address)["witness_version"], 2)
        self.fill_address(aps_address)
        self.spend_one_group(aps, aps_address)

        self.log.info("An avoid_reuse vault spends from an slhdsa address holding 100 coins")
        self.nodes[0].createvault(vault_name="reuse", avoid_reuse=True)
        reuse = self.nodes[0].get_vault_rpc("reuse")
        reuse_address = reuse.getnewaddress()
        assert_equal(reuse.getaddressinfo(reuse_address)["witness_version"], 2)
        self.fill_address(reuse_address)
        spent = self.spend_one_group(reuse, reuse_address)

        self.log.info("The coins the weight split left at the address count as reused")
        left = (NUM_COINS - spent) * COIN_VALUE
        assert_greater_than(left, 0)
        assert_equal(reuse.getbalances()["mine"]["used"], left)
        assert all(u["reused"] for u in reuse.listunspent(0, 9999999, [reuse_address]))
        # Only the change is clean, and it does not cover another such send.
        assert_greater_than(SEND_VALUE, reuse.getbalance())
        assert_raises_rpc_error(-6, "Insufficient funds", reuse.sendtoaddress, self.funder().getnewaddress(), SEND_VALUE)


if __name__ == '__main__':
    VaultGroupsPQTest(__file__).main()
