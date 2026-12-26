#!/usr/bin/env python3
# Copyright (c) 2014-2022 The Bitcoin Core developers
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test that a full chain of unconfirmed transactions takes no further transaction,
   not even a small one with a single parent (there is no child carve-out, F-739), while
   the last transaction of the full chain can still be replaced by one carrying more work.
"""

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.messages import (
    DEFAULT_ANCESTOR_LIMIT,
)
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.vault import MiniVault


class RelayPoolPackagesTest(QuicksilverTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-txpownocycle=1"]]

    def chain_tx(self, utxos_to_spend, *, num_outputs=1):
        return self.vault.send_self_transfer_multi(
            from_node=self.nodes[0],
            utxos_to_spend=utxos_to_spend,
            num_outputs=num_outputs)['new_utxos']

    def run_test(self):
        self.vault = MiniVault(self.nodes[0])
        self.generate(self.vault, COINBASE_MATURITY + 2)

        # DEFAULT_ANCESTOR_LIMIT transactions off a confirmed tx should be fine
        chain = []
        utxo = self.vault.get_utxo()
        for _ in range(4):
            utxo, utxo2 = self.chain_tx([utxo], num_outputs=2)
            chain.append(utxo2)
        for _ in range(DEFAULT_ANCESTOR_LIMIT - 4):
            utxo, = self.chain_tx([utxo])
            chain.append(utxo)
        second_chain, = self.chain_tx([self.vault.get_utxo(confirmed_only=True)])

        # Check relaypool has DEFAULT_ANCESTOR_LIMIT + 1 transactions in it
        assert_equal(len(self.nodes[0].getrawrelaypool()), DEFAULT_ANCESTOR_LIMIT + 1)

        # Adding one more transaction on to the chain should fail.
        assert_raises_rpc_error(-26, "too-long-relaypool-chain, too many unconfirmed ancestors [limit: 25]", self.chain_tx, [utxo])
        # ... or if it chains on from some point in the middle of the chain.
        assert_raises_rpc_error(-26, "too-long-relaypool-chain, too many descendants", self.chain_tx, [chain[2]])
        assert_raises_rpc_error(-26, "too-long-relaypool-chain, too many descendants", self.chain_tx, [chain[1]])
        # ...even if it chains on to two parent transactions with one in the chain.
        assert_raises_rpc_error(-26, "too-long-relaypool-chain, too many descendants", self.chain_tx, [chain[0], second_chain])
        # ...even if it is a large one
        assert_raises_rpc_error(-26, "too-long-relaypool-chain, too many descendants", self.chain_tx, [chain[0]], num_outputs=350)
        # ...or a small one chaining directly off the first transaction: there is no carve-out
        # for a final small child with one parent.
        parent_tx = self.vault.create_self_transfer_multi(utxos_to_spend=[chain[0]])
        assert_equal(self.nodes[0].testrelaypoolaccept([parent_tx["hex"]])[0]["reject-reason"], "too-long-relaypool-chain")
        assert_raises_rpc_error(-26, "too-long-relaypool-chain, too many descendants", self.nodes[0].sendrawtransaction, parent_tx["hex"])
        assert_equal(len(self.nodes[0].getrawrelaypool()), DEFAULT_ANCESTOR_LIMIT + 1)

        # The last transaction of the full chain can still be replaced by one carrying more work.
        # chain[-2] is the output the last transaction spends, chain[-1] the output it creates.
        incumbent_txid = chain[-1]["txid"]
        replacement = self.vault.create_self_transfer_multi(utxos_to_spend=[chain[-2]])
        self.vault.bump_tx_work(replacement["tx"])
        replacement_txid = self.nodes[0].sendrawtransaction(replacement["tx"].serialize().hex())
        assert replacement_txid != incumbent_txid
        relaypool = self.nodes[0].getrawrelaypool()
        assert incumbent_txid not in relaypool
        assert replacement_txid in relaypool
        assert_equal(len(relaypool), DEFAULT_ANCESTOR_LIMIT + 1)

        # and the second chain should work just fine
        self.chain_tx([second_chain])

        # Finally, check that we added one transaction
        assert_equal(len(self.nodes[0].getrawrelaypool()), DEFAULT_ANCESTOR_LIMIT + 2)


if __name__ == '__main__':
    RelayPoolPackagesTest(__file__).main()
