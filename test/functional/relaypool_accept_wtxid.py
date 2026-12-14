#!/usr/bin/env python3
# Copyright (c) 2021 The Bitcoin Core developers
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""
Test relaypool acceptance in case of an already known transaction
with identical non-witness data but different witness.
"""

from copy import deepcopy
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    sha256,
    tx_from_hex,
)
from test_framework.p2p import P2PTxInvStore
from test_framework.script import (
    CScript,
    OP_0,
    OP_ELSE,
    OP_ENDIF,
    OP_EQUAL,
    OP_HASH160,
    OP_IF,
    OP_TRUE,
    hash160,
)
from test_framework.script_util import key_to_p2wpkh_script
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.txpow import prove_raw_tx_pow, prove_tx_pow
from test_framework.vault_util import generate_keypair
from test_framework.util import (
    assert_equal,
)

class RelayPoolWtxidTest(QuicksilverTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-txpownocycle=1"]]

    def run_test(self):
        node = self.nodes[0]

        self.log.info('Start with empty relaypool and 101 blocks')
        # The last 100 coinbase transactions are premature
        blockhash = self.generate(node, 101)[0]
        coinbase_tx = node.getblock(blockhash=blockhash, verbosity=2)["tx"][0]
        txid = coinbase_tx["txid"]
        input_value = int(coinbase_tx["vout"][0]["value"] * COIN)
        assert_equal(node.getrelaypoolinfo()['size'], 0)

        self.log.info("Submit parent with multiple script branches to relaypool")
        hashlock = hash160(b'Preimage')
        witness_script = CScript([OP_IF, OP_HASH160, hashlock, OP_EQUAL, OP_ELSE, OP_TRUE, OP_ENDIF])
        witness_program = sha256(witness_script)
        script_pubkey = CScript([OP_0, witness_program])

        parent = CTransaction()
        parent.vin.append(CTxIn(COutPoint(int(txid, 16), 0), b""))
        parent.vout.append(CTxOut(input_value, script_pubkey))
        parent.rehash()

        privkeys = [node.get_deterministic_priv_key().key]
        raw_parent = prove_raw_tx_pow(node.signrawtransactionwithkey(hexstring=parent.serialize().hex(), privkeys=privkeys)['hex'], node)
        # The relay pool takes no P2WSH output (F-677): the parent is mined directly.
        parent_txid = tx_from_hex(raw_parent).rehash()
        self.generateblock(node, output="raw(51)", transactions=[raw_parent])

        peer_wtxid_relay = node.add_p2p_connection(P2PTxInvStore())

        # Create a new transaction with witness solving first branch. It pays a P2WPKH output:
        # the relay pool takes no P2WSH output (F-677).
        child_script_pubkey = key_to_p2wpkh_script(generate_keypair()[1])

        child_one = CTransaction()
        child_one.vin.append(CTxIn(COutPoint(int(parent_txid, 16), 0), b""))
        child_one.vout.append(CTxOut(input_value, child_script_pubkey))
        child_one.wit.vtxinwit.append(CTxInWitness())
        child_one.wit.vtxinwit[0].scriptWitness.stack = [b'Preimage', b'\x01', witness_script]
        prove_tx_pow(child_one, anchor_height=node.getblockcount())
        child_one_wtxid = child_one.getwtxid()
        child_one_txid = child_one.rehash()

        # Create another identical transaction with witness solving second branch
        child_two = deepcopy(child_one)
        child_two.wit.vtxinwit[0].scriptWitness.stack = [b'', witness_script]
        child_two_wtxid = child_two.getwtxid()
        child_two_txid = child_two.rehash()

        assert_equal(child_one_txid, child_two_txid)
        assert child_one_wtxid != child_two_wtxid

        self.log.info("Submit child_one to the relaypool")
        txid_submitted = node.sendrawtransaction(child_one.serialize().hex())
        assert_equal(node.getrelaypoolentry(txid_submitted)['wtxid'], child_one_wtxid)

        peer_wtxid_relay.wait_for_broadcast([child_one_wtxid])
        assert_equal(node.getrelaypoolinfo()["unbroadcastcount"], 0)

        # testrelaypoolaccept reports the "already in relaypool" error
        assert_equal(node.testrelaypoolaccept([child_one.serialize().hex()]), [{
            "txid": child_one_txid,
            "wtxid": child_one_wtxid,
            "allowed": False,
            "reject-reason": "txn-already-in-relaypool",
            "reject-details": "txn-already-in-relaypool"
        }])
        assert_equal(node.testrelaypoolaccept([child_two.serialize().hex()])[0], {
            "txid": child_two_txid,
            "wtxid": child_two_wtxid,
            "allowed": False,
            "reject-reason": "txn-same-nonwitness-data-in-relaypool",
            "reject-details": "txn-same-nonwitness-data-in-relaypool"
        })

        # sendrawtransaction will not throw but quits early when the exact same transaction is already in relaypool
        node.sendrawtransaction(child_one.serialize().hex())

        self.log.info("Connect another peer that hasn't seen child_one before")
        peer_wtxid_relay_2 = node.add_p2p_connection(P2PTxInvStore())

        self.log.info("Submit child_two to the relaypool")
        # sendrawtransaction will not throw but quits early when a transaction with the same non-witness data is already in relaypool
        node.sendrawtransaction(child_two.serialize().hex())

        # The node should rebroadcast the transaction using the wtxid of the correct transaction
        # (child_one, which is in its relaypool).
        peer_wtxid_relay_2.wait_for_broadcast([child_one_wtxid])
        assert_equal(node.getrelaypoolinfo()["unbroadcastcount"], 0)

if __name__ == '__main__':
    RelayPoolWtxidTest(__file__).main()
