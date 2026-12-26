#!/usr/bin/env python3
# Copyright (c) 2018-2022 The Bitcoin Core developers
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test vault group functionality."""

from decimal import Decimal

from test_framework.blocktools import (
    COINBASE_MATURITY,
    MAX_STANDARD_TX_WEIGHT,
)
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.messages import (
    tx_from_hex,
)
from test_framework.util import (
    assert_approx,
    assert_equal,
    assert_greater_than_or_equal,
)
from test_framework.vault_util import aps_group_max_slhdsa_coins


class VaultGroupTest(QuicksilverTestFramework):
    def add_options(self, parser):
        self.add_vault_options(parser)

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        # whitelist peers to speed up tx relay / relaypool sync
        self.noban_tx_relay = True
        # F-726: witness v2 spends of tens of inputs are ~100 kvB, and the 2,000-output fills are
        # large too; the transaction work they owe grows with size, so skip the real Cuckatoo
        # cycles (the proof-hash target is still checked).
        self.extra_args = [
            ["-txpownocycle=1"],
            ["-txpownocycle=1"],
            ["-txpownocycle=1", "-avoidpartialspends"],
        ]

        self.rpc_timeout = 480

    def skip_test_if_missing_module(self):
        self.skip_if_no_vault()

    def run_test(self):
        self.log.info("Setting up")
        # Mine some coins: twenty mature coinbases, as a Curve I coinbase is at most 5 Hg and the
        # test sends about 50 Hg (9 Hg here, then 5 x 8 Hg for the 10,000 outputs below).
        self.generate(self.nodes[0], COINBASE_MATURITY + 20)

        # Get some addresses from the two nodes
        addr1 = [self.nodes[1].getnewaddress() for _ in range(3)]
        addr2 = [self.nodes[2].getnewaddress() for _ in range(3)]
        addrs = addr1 + addr2

        # Send 1 + 0.5 coin to each address
        [self.nodes[0].sendtoaddress(addr, 1.0) for addr in addrs]
        [self.nodes[0].sendtoaddress(addr, 0.5) for addr in addrs]

        self.generate(self.nodes[0], 1)

        # For each node, send 0.2 coins back to 0;
        # - node[1] should pick one UTXO and leave the rest
        # - node[2] should pick one (1.0 + 0.5) UTXO group corresponding to a
        #   given address, and leave the rest
        self.log.info("Test sending transactions picks one UTXO group and leaves the rest")
        txid1 = self.nodes[1].sendtoaddress(self.nodes[0].getnewaddress(), 0.2)
        tx1 = self.nodes[1].getrawtransaction(txid1, 1)
        # txid1 should have 1 input and 2 outputs
        assert_equal(1, len(tx1["vin"]))
        assert_equal(2, len(tx1["vout"]))
        # one output should be 0.2, the other should be ~0.8
        v = [vout["value"] for vout in tx1["vout"]]
        v.sort()
        assert_approx(v[0], vexp=0.2, vspan=0.0001)
        assert_approx(v[1], vexp=0.8, vspan=0.0001)

        txid2 = self.nodes[2].sendtoaddress(self.nodes[0].getnewaddress(), 0.2)
        tx2 = self.nodes[2].getrawtransaction(txid2, 1)
        # txid2 should have 2 inputs and 2 outputs
        assert_equal(2, len(tx2["vin"]))
        assert_equal(2, len(tx2["vout"]))
        # one output should be 0.2, the other should be ~1.3
        v = [vout["value"] for vout in tx2["vout"]]
        v.sort()
        assert_approx(v[0], vexp=0.2, vspan=0.0001)
        assert_approx(v[1], vexp=1.3, vspan=0.0001)

        self.log.info("Confirm balances before explicit avoidpartialspends coverage continues")
        self.sync_all()
        self.generate(self.nodes[0], 1)
        # Nodes 1-2 now have confirmed UTXOs (letters denote destinations):
        # Node #1:      Node #2:
        # - A  1.0      - D0 1.0
        # - B0 1.0      - D1 0.5
        # - B1 0.5      - E0 1.0
        # - C0 1.0      - E1 0.5
        # - C1 0.5      - F  ~1.3
        # - D ~0.8
        assert_approx(self.nodes[1].getbalance(), vexp=4.3, vspan=0.0001)
        assert_approx(self.nodes[2].getbalance(), vexp=4.3, vspan=0.0001)
        # Node 2 enforces avoidpartialspends. The older auto-APS threshold for
        # disabled vaults was fee-cost based and is not meaningful on Quicksilver.

        # Empty out node2's vault
        self.nodes[2].sendall(recipients=[self.nodes[0].getnewaddress()])
        self.sync_all()
        self.generate(self.nodes[0], 1)

        self.log.info("Fill a vault with 10,000 outputs corresponding to the same scriptPubKey")
        for _ in range(5):
            raw_tx = self.nodes[0].createrawtransaction([{"txid":"0"*64, "vout":0}], [{addr2[0]: 0.004}])
            tx = tx_from_hex(raw_tx)
            tx.vin = []
            tx.vout = [tx.vout[0]] * 2000
            funded_tx = self.nodes[0].fundrawtransaction(tx.serialize().hex())
            signed_tx = self.nodes[0].signrawtransactionwithvault(funded_tx['hex'])
            self.nodes[0].sendrawtransaction(signed_tx['hex'])
            self.generate(self.nodes[0], 1)

        # Check that we can create a transaction that only requires one group of our
        # utxos, without pulling in all outputs and creating a transaction that
        # is way too big.
        # Changed by F-735: group closes on weight. A group of these witness v2 coins holds the
        # coins one transaction with change has room for (49), not OUTPUT_GROUP_MAX_ENTRIES (100),
        # so the send is one full group's value, 49 x 0.004, where it was 100 x 0.004 = 0.4.
        group_coins = aps_group_max_slhdsa_coins()
        self.log.info(f"Test creating txn that only requires {group_coins} of our UTXOs without pulling in all outputs")
        txid = self.nodes[2].sendtoaddress(address=addr2[0], amount=group_coins * Decimal("0.004"))
        tx = self.nodes[2].gettransaction(txid=txid, verbose=True)["decoded"]
        assert_equal(len(tx["vin"]), group_coins)
        assert_greater_than_or_equal(MAX_STANDARD_TX_WEIGHT, tx["weight"])


if __name__ == '__main__':
    VaultGroupTest(__file__).main()
