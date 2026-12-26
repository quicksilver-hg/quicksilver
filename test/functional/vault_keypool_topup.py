#!/usr/bin/env python3
# Copyright (c) 2017-2022 The Bitcoin Core developers
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test HD Vault keypool restore function.

Two nodes. Node1 is under test. Node0 is providing transactions and generating blocks.

- Start node1, shutdown and backup vault.
- Generate 30 keys (enough to drain the slhdsa look-ahead of 20). Store key 15 (in the initial look-ahead) and key 30 (beyond it). Send funds to key 15 and key 30.
- Stop node1, clear the datadir, move vault file back into the datadir and restart node1.
- connect node1 to node0. Verify that they sync and node1 receives its funds."""
import shutil
from decimal import Decimal

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.util import (
    assert_equal,
)


class KeypoolRestoreTest(QuicksilverTestFramework):
    def add_options(self, parser):
        self.add_vault_options(parser)

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.extra_args = [[]]
        for _ in range(self.num_nodes - 1):
            self.extra_args.append(['-keypool=100'])

    def skip_test_if_missing_module(self):
        self.skip_if_no_vault()

    def run_test(self):
        vault_path = self.nodes[1].vaults_path / self.default_vault_name / self.vault_data_filename
        vault_backup_path = self.nodes[1].datadir_path / "vault.bak"
        self.generate(self.nodes[0], COINBASE_MATURITY + 1)

        self.log.info("Make backup of vault")
        self.stop_node(1)
        shutil.copyfile(vault_path, vault_backup_path)
        self.start_node(1, self.extra_args[1])
        self.connect_nodes(0, 1)

        # From block 1 the vault hands out only slhdsa addresses (D8); the base58 and bech32 cases went
        # with getnewaddress's other address types. The slhdsa look-ahead is min(-keypool, 20) = 20 keys,
        # so key 15 is in the initial look-ahead and key 30 is beyond it.
        idx = 1
        self.log.info("Generate keys for vault with address type: slhdsa")
        for _ in range(15):
            addr_oldpool = self.nodes[idx].getnewaddress()
        for _ in range(15):
            addr_extpool = self.nodes[idx].getnewaddress()

        # Make sure we're creating the outputs we expect
        address_details = self.nodes[idx].validateaddress(addr_extpool)
        # F-726: the isscript field went with P2SH and P2WSH.
        assert "isscript" not in address_details and address_details["iswitness"]
        assert_equal(address_details["witness_version"], 2)

        self.log.info("Send funds to vault")
        self.nodes[0].sendtoaddress(addr_oldpool, 1)
        self.generate(self.nodes[0], 1)
        self.nodes[0].sendtoaddress(addr_extpool, Decimal("0.5"))
        self.generate(self.nodes[0], 1)

        self.log.info("Restart node with vault backup")
        self.stop_node(idx)
        shutil.copyfile(vault_backup_path, vault_path)
        self.start_node(idx, self.extra_args[idx])
        self.connect_nodes(0, idx)
        self.sync_all()

        self.log.info("Verify keypool is restored and balance is correct")
        assert_equal(self.nodes[idx].getbalance(), Decimal("1.5"))
        assert_equal(self.nodes[idx].listtransactions()[0]['category'], "receive")
        # Check that we have marked all keys up to the used keypool key as used
        assert_equal(self.nodes[idx].getaddressinfo(self.nodes[idx].getnewaddress())['hdkeypath'], "m/360h/1h/0h/0h/30h")

if __name__ == '__main__':
    KeypoolRestoreTest(__file__).main()
