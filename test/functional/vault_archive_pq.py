#!/usr/bin/env python3
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""A vault archive of a post-quantum vault restores into a vault without its keys (F-724, F-734).

An slh() range has no public derivation: its public form expands only at the indices whose
keys are in the descriptor cache. The archive therefore carries the derived public keys of
each slh() range, and the import writes them into the restored vault's cache, so that:

- the restored vault recognises every archived slhdsa address as its own and shows the history;
- the cache is on disk, so the restored vault loads again after a restart;
- a larger -keypool on the restored side does not ask a keyless range for keys it cannot derive.
"""
import os

from test_framework.test_framework import QuicksilverTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
)

PQ_ARGS = [
    "-txpownocycle=1",
    "-testactivationheight=pqfork@1",
    "-testactivationheight=secpsunset@2",
]


class VaultArchivePQTest(QuicksilverTestFramework):
    def add_options(self, parser):
        self.add_vault_options(parser)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [PQ_ARGS]

    def skip_test_if_missing_module(self):
        self.skip_if_no_vault()

    def history_txids(self, rpc):
        return sorted({entry["txid"] for entry in rpc.listtransactions("*", 100000)})

    def run_test(self):
        node = self.nodes[0]
        passphrase = "correct horse battery staple"
        archive_path = os.path.join(self.options.tmpdir, "pq-history.qsva")

        node.createvault(vault_name="source")
        source = node.get_vault_rpc("source")

        self.log.info("Build an slhdsa history: coinbases, a labelled payment and change")
        mining_address = source.getnewaddress()
        assert_equal(source.getaddressinfo(mining_address)["witness_version"], 2)
        self.generatetoaddress(node, 101, mining_address)
        labelled = source.getnewaddress("savings")
        payment_txid = source.sendtoaddress(labelled, 1)
        self.generatetoaddress(node, 1, mining_address, sync_fun=self.no_op)
        assert_equal(source.gettransaction(payment_txid)["confirmations"], 1)

        slh_ranges = [d for d in source.listdescriptors()["descriptors"] if d["desc"].startswith("slh(") and "range" in d]
        assert_equal(len(slh_ranges), 2)  # receive and change
        expected_txids = self.history_txids(source)
        assert_greater_than(len(expected_txids), 2)
        expected_balance = source.getbalances()["mine"]

        self.log.info("Export, then import into a vault that holds no keys")
        result = source.exportvaultarchive(archive_path, passphrase)
        assert_greater_than(result["descriptors"], 0)

        node.createvault(vault_name="restored", disable_private_keys=True, blank=True)
        restored = node.get_vault_rpc("restored")
        imported = restored.importvaultarchive(archive_path, passphrase)
        assert_equal(imported["descriptors_imported"], result["descriptors"])
        assert_equal(imported["transactions_imported"], result["transactions"])

        def check_restored(rpc):
            restored_descs = sorted(d["desc"] for d in rpc.listdescriptors()["descriptors"] if d["desc"].startswith("slh("))
            assert_equal(restored_descs, sorted(d["desc"] for d in slh_ranges))
            for address in (mining_address, labelled):
                info = rpc.getaddressinfo(address)
                assert info["ismine"], address
                assert_equal(info["witness_version"], 2)
            assert_equal(rpc.getaddressinfo(labelled)["labels"], ["savings"])
            assert_equal(self.history_txids(rpc), expected_txids)
            assert_equal(rpc.getbalances()["mine"], expected_balance)

        check_restored(restored)

        self.log.info("The derived keys are on disk: the restored vault loads again, with a larger -keypool")
        self.restart_node(0, extra_args=PQ_ARGS + ["-keypool=20", "-vault=restored"])
        check_restored(node.get_vault_rpc("restored"))

        self.log.info("Importing the same archive again changes nothing")
        again = node.get_vault_rpc("restored").importvaultarchive(archive_path, passphrase)
        assert_equal(again["transactions_imported"], 0)
        assert_equal(again["transactions_skipped"], result["transactions"])
        check_restored(node.get_vault_rpc("restored"))


if __name__ == '__main__':
    VaultArchivePQTest(__file__).main()
