#!/usr/bin/env python3
# Copyright (c) 2023 The Bitcoin Core developers
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test vault change address selection"""

import re

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.util import (
    assert_equal,
)


class VaultChangeAddressTest(QuicksilverTestFramework):
    def add_options(self, parser):
        self.add_vault_options(parser)

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.extra_args = [
            ["-txpownocycle=1"],
            ["-txpownocycle=1"],
            ["-avoidpartialspends", "-txpownocycle=1"]
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_vault()

    def assert_change_index(self, node, tx, index):
        change_index = None
        for vout in tx["vout"]:
            info = node.getaddressinfo(vout["output_script"]["address"])
            if (info["ismine"] and info["ischange"]):
                change_index = int(re.findall(r'\d+', info["hdkeypath"])[-1])
                break
        assert_equal(change_index, index)

    def assert_change_pos(self, vault, tx, pos):
        change_pos = None
        for index, output in enumerate(tx["vout"]):
            info = vault.getaddressinfo(output["output_script"]["address"])
            if (info["ismine"] and info["ischange"]):
                change_pos = index
                break
        assert_equal(change_pos, pos)

    def run_test(self):
        self.log.info("Setting up")
        # Mine some coins: six mature coinbases, as a Curve I coinbase is at most 5 Hg and node 0
        # pays about 20 Hg in this test
        self.generate(self.nodes[0], COINBASE_MATURITY + 6)

        # Get some addresses from the two nodes
        addr1 = [self.nodes[1].getnewaddress() for _ in range(3)]
        addr2 = [self.nodes[2].getnewaddress() for _ in range(3)]
        addrs = addr1 + addr2

        # Send 1 + 0.5 coin to each address
        [self.nodes[0].sendtoaddress(addr, 1.0) for addr in addrs]
        [self.nodes[0].sendtoaddress(addr, 0.5) for addr in addrs]
        self.generate(self.nodes[0], 1)

        # Use a non-round amount so the feeless vault does not eventually
        # select an exact self-change UTXO and produce no change output.
        send_amount = 0.19
        for i in range(20):
            for n in [1, 2]:
                self.log.debug(f"Send transaction from node {n}: expected change index {i}")
                txid = self.nodes[n].sendtoaddress(self.nodes[0].getnewaddress(), send_amount)
                tx = self.nodes[n].getrawtransaction(txid, 1)
                # find the change output and ensure that expected change index was used
                self.assert_change_index(self.nodes[n], tx, i)

        # Start next test with fresh vaults and new coins
        self.nodes[1].createvault("w1")
        self.nodes[2].createvault("w2")
        w1 = self.nodes[1].get_vault_rpc("w1")
        w2 = self.nodes[2].get_vault_rpc("w2")
        addr1 = w1.getnewaddress()
        addr2 = w2.getnewaddress()
        self.nodes[0].sendtoaddress(addr1, 3.0)
        self.nodes[0].sendtoaddress(addr1, 0.1)
        self.nodes[0].sendtoaddress(addr2, 3.0)
        self.nodes[0].sendtoaddress(addr2, 0.1)
        self.generate(self.nodes[0], 1)

        sendTo1 = self.nodes[0].getnewaddress()
        sendTo2 = self.nodes[0].getnewaddress()
        sendTo3 = self.nodes[0].getnewaddress()

        # The avoid partial spends vault will always create a change output
        node = self.nodes[2]
        res = w2.send([{sendTo1: "1.0"}, {sendTo2: "1.0"}, {sendTo3: "0.9999"}], options={"change_position": 0})
        tx = node.getrawtransaction(res["txid"], 1)
        self.assert_change_pos(w2, tx, 0)

        # The default vault will internally create a tx without change first,
        # then create a second candidate using APS that requires a change output.
        # Ensure that the user-configured change position is kept
        node = self.nodes[1]
        res = w1.send([{sendTo1: "1.0"}, {sendTo2: "1.0"}, {sendTo3: "0.9999"}], options={"change_position": 0})
        tx = node.getrawtransaction(res["txid"], 1)
        # If the vault ignores the user's change_position there is still a 25%
        # that the random change position passes the test
        self.assert_change_pos(w1, tx, 0)

        self.test_change_is_slhdsa()

    def change_type(self, vault, txid):
        tx = vault.gettransaction(txid, verbose=True)["decoded"]
        types = [out["output_script"]["type"] for out in tx["vout"]
                 if vault.getaddressinfo(out["output_script"]["address"])["ischange"]]
        assert_equal(len(types), 1)
        return types[0]

    def test_change_is_slhdsa(self):
        """D5: a new vault has no Taproot descriptor. From block 1 the vault pays and
        makes only slhdsa (D8), so change is an internal slhdsa address. (The bech32m,
        Taproot-recipient, P2WPKH/P2PKH-change and -addresstype/-changetype cases went
        with those types.)"""
        self.log.info("A new vault has no Taproot descriptor")
        self.nodes[1].createvault("d5")
        d5 = self.nodes[1].get_vault_rpc("d5")
        descs = [d["desc"] for d in d5.listdescriptors()["descriptors"]]
        # The slh() pair, receive and change: a new vault gets no other (F-726).
        assert_equal(len(descs), 2)
        assert_equal(len([d for d in descs if d.startswith("slh(")]), 2)
        assert not any(d.startswith("tr(") for d in descs)

        miner = self.nodes[0].get_vault_rpc(self.default_vault_name)
        miner.sendtoaddress(d5.getnewaddress(), 5.0)
        self.generate(self.nodes[0], 1)

        self.log.info("Change is an internal slhdsa address")
        txid = d5.sendtoaddress(self.nodes[0].getnewaddress(), 0.1)
        assert_equal(self.change_type(d5, txid), "witness_v2_slhdsa")

if __name__ == '__main__':
    VaultChangeAddressTest(__file__).main()
