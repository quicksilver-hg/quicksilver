#!/usr/bin/env python3
# Copyright (c) 2019-2022 The Bitcoin Core developers
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test vault descriptor function."""

try:
    import sqlite3
except ImportError:
    pass

import concurrent.futures

from test_framework.blocktools import COINBASE_MATURITY
from test_framework.descriptors import descsum_create
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error
)
from test_framework.vault_util import VaultUnlock


class VaultDescriptorTest(QuicksilverTestFramework):
    def add_options(self, parser):
        self.add_vault_options(parser)

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [['-keypool=100']]
        self.vault_names = []

    def skip_test_if_missing_module(self):
        self.skip_if_no_vault()
        self.skip_if_no_sqlite()
        self.skip_if_no_py_sqlite3()

    def test_concurrent_writes(self):
        self.log.info("Test sqlite concurrent writes are in the correct order")
        self.restart_node(0, extra_args=["-unsafesqlitesync=0"])
        self.nodes[0].createvault(vault_name="concurrency", blank=True)
        vault = self.nodes[0].get_vault_rpc("concurrency")
        # First import a descriptor that uses hardened dervation so that topping up
        # Will require writing a ton to db
        vault.importdescriptors([{"desc":descsum_create("wpkh(sqrv1wkfAGt6m8urqtPoYosWYJRbu7T6gBggDuw6X8SfeFExrPqYe7UQioo1wAbHBrHeEKqDh9g1Uj3vvmNojFDi6MbZbXFzfRyHnjtajkPizny/0h/0h/*h)"), "timestamp": "now", "active": True}])
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as thread:
            topup = thread.submit(vault.keypoolrefill, newsize=1000)

            # Then while the topup is running, we need to do something that will call
            # ChainStateFlushed which will trigger a write to the db, hopefully at the
            # same time that the topup still has an open db transaction.
            self.nodes[0].cli.gettxoutsetinfo()
            assert_equal(topup.result(), None)

        vault.unloadvault()

        # Check that everything was written
        vault_db = self.nodes[0].vaults_path / "concurrency" / self.vault_data_filename
        conn = sqlite3.connect(vault_db)
        with conn:
            # Retrieve the bestblock record
            bestblock_rec = conn.execute("SELECT value FROM main WHERE hex(key) = '0962657374626C6F636B'").fetchone()[0]
            # Retrieve the number of descriptor cache records
            # Since we store binary data, sqlite's comparison operators don't work everywhere
            # so just retrieve all records and process them ourselves.
            db_keys = conn.execute("SELECT key FROM main").fetchall()
            cache_records = len([k[0] for k in db_keys if b"vaultdescriptorcache" in k[0]])
        conn.close()

        # CBlockLocator is a CompactSize vector length followed by the block hash.
        assert_equal(bestblock_rec[1:33][::-1].hex(), self.nodes[0].getbestblockhash())
        assert_equal(cache_records, 1000)

    def run_test(self):
        # Make a vault
        self.log.info("Making a vault")
        self.nodes[0].createvault(vault_name="desc1")

        # A new vault has the slh() pair only (F-726), with min(-keypool, 20) = 20 addresses each.
        self.log.info("Checking vault info")
        vault_info = self.nodes[0].getvaultinfo()
        assert 'format' not in vault_info
        assert 'descriptors' not in vault_info
        assert_equal(vault_info['keypoolsize'], 20)
        assert_equal(vault_info['keypoolsize_hd_internal'], 20)
        assert 'keypoololdest' not in vault_info

        # Check that getnewaddress works
        self.log.info("Test that getnewaddress and getrawchangeaddress work")

        # From block 1 the vault hands out only slhdsa addresses (D8): the base58, bech32 and bech32m
        # cases went with getnewaddress's other address types.
        addr = self.nodes[0].getnewaddress()
        addr_info = self.nodes[0].getaddressinfo(addr)
        assert addr_info['desc'].startswith('slh(')
        assert_equal(addr_info['hdkeypath'], 'm/360h/1h/0h/0h/0h')

        # Check that getrawchangeaddress works
        addr = self.nodes[0].getrawchangeaddress()
        addr_info = self.nodes[0].getaddressinfo(addr)
        assert addr_info['desc'].startswith('slh(')
        assert_equal(addr_info['hdkeypath'], 'm/360h/1h/0h/1h/0h')

        # The vault makes no Taproot address or descriptor (D5, F-677). F-726: "bech32m" is no
        # address type any more, so it is refused as an unknown type (-5; it was -12, refused as a
        # type the vault does not hand out), with the same slhdsa-only message.
        refused = "Error: Only slhdsa addresses are accepted."
        assert_raises_rpc_error(-5, refused, self.nodes[0].getnewaddress, "", "bech32m")
        assert_raises_rpc_error(-5, refused, self.nodes[0].getrawchangeaddress, "bech32m")
        assert_raises_rpc_error(-5, refused, self.nodes[0].createvaultdescriptor, "bech32m")

        # F-726 (owner ruling 2026-12-21): tr() is no descriptor any more. Its import is refused;
        # vault_tr_descriptor_drop.py covers a vault that still holds tr() records.
        self.log.info("A tr() descriptor is not imported")
        self.nodes[0].createvault(vault_name="desc_tr")
        tr_rpc = self.nodes[0].get_vault_rpc("desc_tr")
        tr_xprv = "sqrv1wkfAGt6m8urp6Nm81gjbw1uQBManWccxmKUim1PqG4DdonyjFj4qXgjMAzPSjgBb6U6x947ZNrPtfBiKZ8NTfCaLUSX3GJCMqDjHqz7mN7"
        tr_desc = descsum_create(f"tr({tr_xprv}/86h/1h/0h/0/*)")
        res = tr_rpc.importdescriptors([{"desc": tr_desc, "timestamp": "now", "active": True}])
        assert_equal(res[0]["success"], False)
        assert_equal(res[0]["error"]["code"], -5)
        assert_equal(res[0]["error"]["message"], f"'{tr_desc.split('#')[0]}' is not a valid descriptor function")
        assert not any(d["desc"].startswith("tr(") for d in tr_rpc.listdescriptors()["descriptors"])
        tr_rpc.unloadvault()

        # Make a vault to receive coins at
        self.nodes[0].createvault(vault_name="desc2")
        recv_wrpc = self.nodes[0].get_vault_rpc("desc2")
        send_wrpc = self.nodes[0].get_vault_rpc("desc1")

        # Generate some coins
        self.generatetoaddress(self.nodes[0], COINBASE_MATURITY + 1, send_wrpc.getnewaddress())

        # Make transactions
        self.log.info("Test sending and receiving")
        addr = recv_wrpc.getnewaddress()
        send_wrpc.sendtoaddress(addr, 1)  # Curve I: one mature coinbase is at most 5 Hg

        self.log.info("Test encryption")
        # Get the master fingerprint before encrypt
        info1 = send_wrpc.getaddressinfo(send_wrpc.getnewaddress())

        # Encrypt vault 0
        send_wrpc.encryptvault('pass')
        with VaultUnlock(send_wrpc, "pass"):
            addr = send_wrpc.getnewaddress()
            info2 = send_wrpc.getaddressinfo(addr)
            assert info1['hdmasterfingerprint'] != info2['hdmasterfingerprint']
        assert 'hdmasterfingerprint' in send_wrpc.getaddressinfo(send_wrpc.getnewaddress())
        info3 = send_wrpc.getaddressinfo(addr)
        assert_equal(info2['desc'], info3['desc'])

        self.log.info("Test that unlock is needed when deriving only hardened keys in an encrypted vault")
        with VaultUnlock(send_wrpc, "pass"):
            send_wrpc.importdescriptors([{
                "desc": descsum_create("slh(sqrv1wkfAGt6m8urp6Nm81gjbw1uQBManWccxmKUim1PqG4DdonyjFj4qXgjMAzPSjgBb6U6x947ZNrPtfBiKZ8NTfCaLUSX3GJCMqDjHqz7mN7/0h/*h)"),
                "timestamp": "now",
                "range": [0,10],
                "active": True
            }])
        # Exhaust the slhdsa keypool of min(-keypool, 20) = 20
        for _ in range(20):
            send_wrpc.getnewaddress()
        # This should now error
        assert_raises_rpc_error(-12, "Keypool ran out, please call keypoolrefill first", send_wrpc.getnewaddress)

        self.log.info("Test born encrypted vaults")
        self.nodes[0].createvault('desc_enc', False, False, 'pass', False, True)
        enc_rpc = self.nodes[0].get_vault_rpc('desc_enc')
        enc_rpc.getnewaddress() # Makes sure that we can get a new address from a born encrypted vault

        self.log.info("Test blank vaults")
        self.nodes[0].createvault(vault_name='desc_blank', blank=True)
        blank_rpc = self.nodes[0].get_vault_rpc('desc_blank')
        assert_raises_rpc_error(-4, 'This vault has no available keys', blank_rpc.getnewaddress)

        self.log.info("Test vault with disabled private keys")
        self.nodes[0].createvault(vault_name='desc_no_priv', disable_private_keys=True)
        nopriv_rpc = self.nodes[0].get_vault_rpc('desc_no_priv')
        assert_raises_rpc_error(-4, 'This vault has no available keys', nopriv_rpc.getnewaddress)

        self.log.info("Test that a never-shipped leftover key type does not prevent load")
        self.nodes[0].createvault(vault_name="crashme")
        self.nodes[0].unloadvault("crashme")
        vault_db = self.nodes[0].vaults_path / "crashme" / self.vault_data_filename
        conn = sqlite3.connect(vault_db)
        with conn:
            # add "cscript" entry: this tree never wrote legacy record prefixes
            conn.execute('INSERT INTO main VALUES(?, ?)', (b'\x07cscript' + b'\x00'*20, b'\x00'))
        conn.close()
        self.nodes[0].loadvault("crashme")
        assert_equal(self.nodes[0].get_vault_rpc("crashme").getvaultinfo()["vaultname"], "crashme")

        self.log.info("A wrongly typed field fails only its own importdescriptors request (S0200-A-04)")
        self.nodes[0].createvault(vault_name="badtype", disable_private_keys=True, blank=True)
        badtype = self.nodes[0].get_vault_rpc("badtype")
        good_desc = descsum_create("pkh(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)")
        results = badtype.importdescriptors([
            {"desc": good_desc, "timestamp": "now", "active": "yes"},
            {"desc": good_desc, "timestamp": "now"},
        ])
        assert_equal(len(results), 2)
        assert_equal(results[0]["success"], False)
        assert_equal(results[0]["error"]["code"], -3)
        assert_equal(results[1]["success"], True)

        self.test_concurrent_writes()


if __name__ == '__main__':
    VaultDescriptorTest(__file__).main()
