#!/usr/bin/env python3
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""analyzepsqt on a witness v2 (SLH-DSA) input that lacks only its signature (F-736).

Once the input has its UTXO, the signer is next, and missing.signatures names the SLH-DSA public
key whose signature is missing: the witness program itself, as a P2WPKH input names its key ID
(its witness program). The public key is never missing: the program is the public key.
"""
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.util import assert_equal

PQ_ARGS = [
    "-txpownocycle=1",
    "-testactivationheight=pqfork@1",
    "-testactivationheight=secpsunset@2",
]


class PSQTSLHDSAAnalyzeTest(QuicksilverTestFramework):
    def add_options(self, parser):
        self.add_vault_options(parser)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [PQ_ARGS]

    def skip_test_if_missing_module(self):
        self.skip_if_no_vault()

    def run_test(self):
        node = self.nodes[0]
        node.createvault(vault_name="pq")
        vault = node.get_vault_rpc("pq")

        addr = vault.getnewaddress()
        addrinfo = vault.getaddressinfo(addr)
        assert_equal(addrinfo["witness_version"], 2)
        assert_equal(len(addrinfo["witness_program"]), 64)
        self.generatetoaddress(node, 101, addr)

        utxo = next(u for u in vault.listunspent() if u["address"] == addr)
        destination = vault.getnewaddress()
        psqt = node.createpsqt([{"txid": utxo["txid"], "vout": utxo["vout"]}], [{destination: utxo["amount"]}])

        self.log.info("Without its UTXO the input is the updater's")
        analyzed = node.analyzepsqt(psqt)
        assert not analyzed["inputs"][0]["has_utxo"]
        assert_equal(analyzed["inputs"][0]["next"], "updater")
        assert_equal(analyzed["next"], "updater")

        self.log.info("With its UTXO it needs only its signature: the signer is next and the key is named")
        updated = vault.vaultprocesspsqt(psqt, False, "ALL")["psqt"]
        analyzed = node.analyzepsqt(updated)
        inp = analyzed["inputs"][0]
        assert inp["has_utxo"]
        assert not inp["is_final"]
        assert_equal(inp["next"], "signer")
        assert_equal(analyzed["next"], "signer")
        assert_equal(inp["missing"], {"signatures": [addrinfo["witness_program"]]})


if __name__ == "__main__":
    PSQTSLHDSAAnalyzeTest(__file__).main()
