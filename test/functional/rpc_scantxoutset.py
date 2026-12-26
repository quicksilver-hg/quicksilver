#!/usr/bin/env python3
# Copyright (c) 2018-2022 The Bitcoin Core developers
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the scantxoutset rpc call."""
from test_framework.address import address_to_scriptpubkey
from test_framework.blocktools import COINBASE_MATURITY
from test_framework.descriptors import descsum_create
from test_framework.messages import COIN
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.vault import (
    MiniVault,
    getnewdestination,
)

from decimal import Decimal


def descriptors(out):
    return sorted(u['desc'] for u in out['unspents'])


class ScantxoutsetTest(QuicksilverTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.extra_args = [["-txpownocycle=1"]]

    def sendtodestination(self, destination, amount):
        # interpret strings as addresses, assume scriptPubKey otherwise
        if isinstance(destination, str):
            destination = address_to_scriptpubkey(destination)
        self.vault.send_to(from_node=self.nodes[0], scriptPubKey=destination, amount=int(COIN * amount))

    def run_test(self):
        self.vault = MiniVault(self.nodes[0])
        self.generate(self.vault, COINBASE_MATURITY + 1)

        self.log.info("Test if we find coinbase outputs.")
        coinbase_unspents = self.nodes[0].scantxoutset("start", [self.vault.get_descriptor()])["unspents"]
        assert all(u["coinbase"] for u in coinbase_unspents)
        assert len(coinbase_unspents) >= COINBASE_MATURITY + 1

        # F-726, owner ruling 2026-12-21 ("slh() only"): every scan is of slh() descriptors, or of addr()
        # and raw() of witness v2 outputs. From block 1 a block pays only witness v2 and OP_RETURN outputs
        # (D8), so no pkh(), wpkh() or combo() coin can exist: their scan cases (and the wrapped-witness parse
        # error) went. slh() derives hardened steps only, so the extended key's unhardened children
        # (m/0'/0'/0, 1, 1500 and m/1/1/0, 1, 1500, and the qpub scans of them) went with combo().
        self.log.info("Create UTXOs...")
        pubk1, spk_1, addr_1 = getnewdestination("slhdsa")
        pubk2, spk_2, addr_2 = getnewdestination("slhdsa")
        pubk3, _, _ = getnewdestination("slhdsa")
        self.sendtodestination(spk_1, 0.002)
        self.sendtodestination(spk_2, 0.004)

        # send to hardened child keys of sqrv1wkfAGt6m8urp6Nm81gjbw1uQBManWccxmKUim1PqG4DdonyjFj4qXgjMAzPSjgBb6U6x947ZNrPtfBiKZ8NTfCaLUSX3GJCMqDjHqz7mN7
        xprv = "sqrv1wkfAGt6m8urp6Nm81gjbw1uQBManWccxmKUim1PqG4DdonyjFj4qXgjMAzPSjgBb6U6x947ZNrPtfBiKZ8NTfCaLUSX3GJCMqDjHqz7mN7"
        self.child_addr = {}
        # (an slh() key ends in a hardened range, so a single child is the range [i, i])
        for parent, index, amount in [("0h/0h", 0, 0.000008), ("0h/0h", 1, 0.000016), ("0h/0h", 1500, 0.000032),
                                      ("1h/1h", 0, 0.000512), ("1h/1h", 1, 0.001024), ("1h/1h", 1500, 0.002048)]:
            address = self.nodes[0].deriveaddresses(descsum_create(f"slh({xprv}/{parent}/*h)"), [index, index])[0]
            self.child_addr[f"{parent}/{index}h"] = address
            self.sendtodestination(address, amount)

        self.generate(self.nodes[0], 1)

        scan = self.nodes[0].scantxoutset("start", [])
        info = self.nodes[0].gettxoutsetinfo()
        assert_equal(scan['success'], True)
        assert_equal(scan['height'], info['height'])
        assert_equal(scan['txouts'], info['txouts'])
        assert_equal(scan['bestblock'], info['bestblock'])

        self.log.info("Test if we have found the non HD unspent outputs.")
        assert_equal(self.nodes[0].scantxoutset("start", ["slh(" + pubk1.hex() + ")", "slh(" + pubk2.hex() + ")", "slh(" + pubk3.hex() + ")"])['total_amount'], Decimal("0.006"))
        assert_equal(self.nodes[0].scantxoutset("start", ["addr(" + addr_1 + ")", "addr(" + addr_2 + ")"])['total_amount'], Decimal("0.006"))
        assert_equal(self.nodes[0].scantxoutset("start", ["addr(" + addr_1 + ")", "slh(" + pubk2.hex() + ")"])['total_amount'], Decimal("0.006"))
        assert_equal(self.nodes[0].scantxoutset("start", ["raw(" + spk_1.hex() + ")"])['total_amount'], Decimal("0.002"))

        self.log.info("Test range validation.")
        assert_raises_rpc_error(-8, "End of range is too high", self.nodes[0].scantxoutset, "start", [{"desc": "desc", "range": -1}])
        assert_raises_rpc_error(-8, "Range should be greater or equal than 0", self.nodes[0].scantxoutset, "start", [{"desc": "desc", "range": [-1, 10]}])
        assert_raises_rpc_error(-8, "End of range is too high", self.nodes[0].scantxoutset, "start", [{"desc": "desc", "range": [(2 << 31 + 1) - 1000000, (2 << 31 + 1)]}])
        assert_raises_rpc_error(-8, "Range specified as [begin,end] must not have begin after end", self.nodes[0].scantxoutset, "start", [{"desc": "desc", "range": [2, 1]}])
        assert_raises_rpc_error(-8, "Range is too large", self.nodes[0].scantxoutset, "start", [{"desc": "desc", "range": [0, 1000001]}])

        self.log.info("Test extended key derivation.")
        # Run various scans, and verify that the sum of the amounts of the matches corresponds to the expected subset.
        # Note that all amounts in the UTXO set are powers of 2 multiplied by 0.000001 Hg, so each amounts uniquely identifies a subset.
        assert_equal(self.nodes[0].scantxoutset("start", [{"desc": f"slh({xprv}/0'/0h/*h)", "range": [0, 0]}])['total_amount'], Decimal("0.000008"))
        assert_equal(self.nodes[0].scantxoutset("start", [{"desc": f"slh({xprv}/0'/0'/*h)", "range": [1, 1]}])['total_amount'], Decimal("0.000016"))
        assert_equal(self.nodes[0].scantxoutset("start", [{"desc": f"slh({xprv}/0h/0'/*')", "range": [1500, 1500]}])['total_amount'], Decimal("0.000032"))
        assert_equal(self.nodes[0].scantxoutset("start", [{"desc": f"slh({xprv}/0'/0h/*h)", "range": 1499}])['total_amount'], Decimal("0.000024"))
        assert_equal(self.nodes[0].scantxoutset("start", [{"desc": f"slh({xprv}/0'/0'/*h)", "range": 1500}])['total_amount'], Decimal("0.000056"))
        assert_equal(self.nodes[0].scantxoutset("start", [{"desc": f"slh({xprv}/1h/1h/*')", "range": [0, 0]}])['total_amount'], Decimal("0.000512"))
        assert_equal(self.nodes[0].scantxoutset("start", [{"desc": f"slh({xprv}/1h/1h/*')", "range": [1, 1]}])['total_amount'], Decimal("0.001024"))
        assert_equal(self.nodes[0].scantxoutset("start", [{"desc": f"slh({xprv}/1h/1h/*h)", "range": [1500, 1500]}])['total_amount'], Decimal("0.002048"))
        assert_equal(self.nodes[0].scantxoutset("start", [{"desc": f"slh([abcdef88/1/2'/3/4h]{xprv}/1h/1h/*h)", "range": [1, 1]}])['total_amount'], Decimal("0.001024"))
        assert_equal(self.nodes[0].scantxoutset("start", [{"desc": f"slh({xprv}/1h/1h/*')", "range": 1499}])['total_amount'], Decimal("0.001536"))
        assert_equal(self.nodes[0].scantxoutset("start", [{"desc": f"slh({xprv}/1h/1h/*')", "range": 1500}])['total_amount'], Decimal("0.003584"))
        assert_equal(self.nodes[0].scantxoutset("start", [{"desc": f"slh({xprv}/1h/1h/*h)", "range": [1500, 1500]}])['total_amount'], Decimal("0.002048"))

        # Test the reported descriptors for a few matches. F-726: a witness v2 output's inferred
        # descriptor is slh() of its public key, with no key origin (the combo() scans reported
        # pkh()/wpkh() with the origin); values from a run, as the combo() ones were.
        assert_equal(descriptors(self.nodes[0].scantxoutset("start", [{"desc": f"slh({xprv}/0h/0h/*h)", "range": 1499}])),
                     ["slh(11b54131c18d2035c8de38eaccd34c8f1f70176c6a1f7d8cdd1cb0df4b49a63f)#rh727445",
                      "slh(ce6c73788d661e77ec73c467da5048da950d703e73e4acaa2016531165a5a6f9)#a2yl33pd"])
        assert_equal(descriptors(self.nodes[0].scantxoutset("start", [{"desc": f"slh({xprv}/1h/1h/*h)", "range": [0, 0]}])),
                     ["slh(e3fca0e3659d5156145e29f634339e5d789eeb640e3e505f81f2c87e7cbec8dd)#3y8c5jy5"])
        assert_equal(descriptors(self.nodes[0].scantxoutset("start", [{"desc": f"slh({xprv}/1h/1h/*h)", "range": 1500}])),
                     ["slh(c26c1ef6256ea42b6efb084ca880bc01bd3d2739f5576ff76912fec181465275)#mnlfmgyj",
                      "slh(cd18775115ce78f09f0502d0f95f53dde35a0c436b8eaae73e835fb5028368ec)#y4tv8l5n",
                      "slh(e3fca0e3659d5156145e29f634339e5d789eeb640e3e505f81f2c87e7cbec8dd)#3y8c5jy5"])

        # Check that status and abort don't need second arg
        assert_equal(self.nodes[0].scantxoutset("status"), None)
        assert_equal(self.nodes[0].scantxoutset("abort"), False)

        # Check that the blockhash and confirmations fields are correct
        self.generate(self.nodes[0], 2)
        unspent = self.nodes[0].scantxoutset("start", ["addr(" + self.child_addr["1h/1h/1500h"] + ")"])["unspents"][0]
        blockhash = self.nodes[0].getblockhash(info["height"])
        assert_equal(unspent["height"], info["height"])
        assert_equal(unspent["blockhash"], blockhash)
        assert_equal(unspent["confirmations"], 3)

        # Check that first arg is needed
        assert_raises_rpc_error(-1, "scantxoutset \"action\" ( [scanobjects,...] )", self.nodes[0].scantxoutset)

        # Check that second arg is needed for start
        assert_raises_rpc_error(-1, "scanobjects argument is required for the start action", self.nodes[0].scantxoutset, "start")

        # Check that invalid command give error
        assert_raises_rpc_error(-8, "Invalid action 'invalid_command'", self.nodes[0].scantxoutset, "invalid_command")


if __name__ == "__main__":
    ScantxoutsetTest(__file__).main()
