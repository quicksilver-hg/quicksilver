#!/usr/bin/env python3
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A vault with secp256k1 history keeps it across reload, restore and rescan (F-726).

The shape is the founding vault's: old pkh()/wpkh() descriptors whose coins were all moved
to slhdsa addresses, plus the slhdsa coins they moved to. The vault no longer makes secp256k1
addresses, so the old descriptors are imported, and the coins move by a spend signed here
(the consensus half of the migration), between the fork and the sunset.

- Below the fork height (as on a node still syncing mainnet) the vault already hands out
  slhdsa addresses and change, and refuses any other type.
- Balance, history and getaddressinfo are the same after a reload, after restoring a backup
  taken before the move, and after a rescan; and again after the sunset.
"""

from decimal import Decimal

from test_framework.descriptors import descsum_create
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut
from test_framework.script import SIGHASH_ALL, sign_input_segwitv0
from test_framework.script_util import key_to_p2pkh_script
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.address import address_to_scriptpubkey
from test_framework.txpow import prove_tx_pow
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.key import ECKey
from test_framework.vault_util import bytes_to_wif

PQ_FORK = 110
SECP_SUNSET = 130
ONLY_SLHDSA = "Error: Only slhdsa addresses are accepted."


class VaultPQHistoryTest(QuicksilverTestFramework):
    def add_options(self, parser):
        self.add_vault_options(parser)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[
            "-txpownocycle=1",
            f"-testactivationheight=pqfork@{PQ_FORK}",
            f"-testactivationheight=secpsunset@{SECP_SUNSET}",
        ]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_vault()

    def mine_to(self, height):
        node = self.nodes[0]
        self.generatetoaddress(node, height - node.getblockcount(), self.filler)
        assert_equal(node.getblockcount(), height)

    def coinbase(self, height):
        node = self.nodes[0]
        cb = node.getblock(node.getblockhash(height), 2)["tx"][0]
        return COutPoint(int(cb["txid"], 16), 0), int(Decimal(str(cb["vout"][0]["value"])) * COIN)

    def state(self, vault):
        """What must not change: balances, the transaction list and what the vault says of each address."""
        return {
            "balances": vault.getbalances()["mine"],
            "transactions": sorted((t["txid"], t["category"], t["amount"]) for t in vault.listtransactions("*", 1000)),
            "addresses": {a: vault.getaddressinfo(a) for a in self.addresses},
        }

    def run_test(self):
        node = self.nodes[0]
        w = node.get_vault_rpc(self.default_vault_name)
        node.createvault("miner")
        self.filler = node.get_vault_rpc("miner").getnewaddress()

        self.log.info("Below the fork height the vault hands out slhdsa addresses and change only")
        assert_equal(node.getblockcount(), 0)
        address = w.getnewaddress()
        assert_equal(w.getaddressinfo(address)["witness_version"], 2)
        assert_equal(w.getaddressinfo(w.getrawchangeaddress())["witness_version"], 2)
        assert_raises_rpc_error(-12, ONLY_SLHDSA, w.getnewaddress, "", "bech32")
        assert_raises_rpc_error(-12, ONLY_SLHDSA, w.getnewaddress, "", "base58")
        assert_raises_rpc_error(-12, ONLY_SLHDSA, w.getrawchangeaddress, "bech32")

        self.log.info("Old secp256k1 coins: two coinbase payouts to P2WPKH keys, before the fork")
        key_a, key_b, key_c = ECKey(), ECKey(), ECKey()
        for key in (key_a, key_b, key_c):
            key.generate()
        wif_a, wif_b, wif_c = (bytes_to_wif(key.get_bytes()) for key in (key_a, key_b, key_c))
        addr_a = node.deriveaddresses(descsum_create(f"wpkh({wif_a})"))[0]
        addr_b = node.deriveaddresses(descsum_create(f"wpkh({wif_b})"))[0]
        addr_c = node.deriveaddresses(descsum_create(f"pkh({wif_c})"))[0]
        self.generatetoaddress(node, 1, addr_a)
        self.generatetoaddress(node, 1, addr_b)
        self.mine_to(PQ_FORK - 5)
        result = w.importdescriptors([{"desc": descsum_create(f"wpkh({wif_a})"), "timestamp": 0},
                                      {"desc": descsum_create(f"wpkh({wif_b})"), "timestamp": 0},
                                      {"desc": descsum_create(f"pkh({wif_c})"), "timestamp": 0}])
        assert all(r["success"] for r in result), result
        (out_a, value_a), (out_b, value_b) = self.coinbase(1), self.coinbase(2)
        # A secp256k1 coin can never be spent through the vault, so it is in no balance; it is
        # still listed, as not spendable (D8, F-726 Task 9).
        assert_equal(w.getbalances()["mine"]["trusted"], 0)
        secp_listed = w.listunspent(1, 9999, [addr_a, addr_b])
        assert_equal(sorted((u["address"], u["spendable"]) for u in secp_listed), sorted([(addr_a, False), (addr_b, False)]))

        self.log.info("Back up before the move")
        backup = node.datadir_path / "before_move.bak"
        w.backupvault(backup)

        self.log.info("After the fork the coins move to two slhdsa addresses, in a spend signed here")
        self.mine_to(PQ_FORK + 2)
        v2_a, v2_b = w.getnewaddress(), w.getnewaddress()
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(out_a), CTxIn(out_b)]
        tx.vout = [CTxOut(value_a, address_to_scriptpubkey(v2_a)), CTxOut(value_b, address_to_scriptpubkey(v2_b))]
        tx.wit.vtxinwit = [CTxInWitness(), CTxInWitness()]
        for i, (key, value) in enumerate([(key_a, value_a), (key_b, value_b)]):
            pubkey = key.get_pubkey().get_bytes()
            tx.wit.vtxinwit[i].scriptWitness.stack = [pubkey]
            sign_input_segwitv0(tx, i, key_to_p2pkh_script(pubkey), value, key, SIGHASH_ALL)
        prove_tx_pow(tx, anchor_height=node.getblockcount())
        txid = node.sendrawtransaction(tx.serialize().hex())
        self.mine_to(PQ_FORK + 3)
        assert_equal(w.gettransaction(txid)["confirmations"], 1)
        assert_equal(w.listunspent(1, 9999, [addr_a, addr_b]), [])
        assert_equal(sorted(u["address"] for u in w.listunspent()), sorted([v2_a, v2_b]))
        self.addresses = [addr_a, addr_b, addr_c, v2_a, v2_b]
        expected = self.state(w)
        assert_equal(expected["balances"]["trusted"], Decimal(value_a + value_b) / COIN)

        self.log.info("Reload: unchanged")
        node.unloadvault(self.default_vault_name)
        node.loadvault(self.default_vault_name)
        assert_equal(self.state(w), expected)

        self.log.info("Restore the backup from before the move: unchanged once it has caught up")
        node.restorevault("restored", backup)
        assert_equal(self.state(node.get_vault_rpc("restored")), expected)

        self.log.info("Rescan: unchanged")
        w.rescanblockchain(0)
        assert_equal(self.state(w), expected)

        self.log.info("After the sunset: unchanged, and still after a reload")
        self.mine_to(SECP_SUNSET + 1)
        expected = self.state(w)
        assert_equal(expected["balances"]["trusted"], Decimal(value_a + value_b) / COIN)
        node.unloadvault(self.default_vault_name)
        node.loadvault(self.default_vault_name)
        assert_equal(self.state(w), expected)


if __name__ == "__main__":
    VaultPQHistoryTest(__file__).main()
