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
from test_framework.address import ADDRESS_SHG1_V2_UNSPENDABLE, address_to_scriptpubkey, program_to_witness
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
)
from test_framework.p2p import P2PTxInvStore
from test_framework.script import (
    PQSignatureHash,
    SIGHASH_ALL,
    SIGHASH_ANYONECANPAY,
)
from test_framework import slhdsa
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.txpow import prove_tx_pow
from test_framework.util import (
    assert_equal,
)
from test_framework.vault import MiniVault

class RelayPoolWtxidTest(QuicksilverTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-txpownocycle=1"]]

    def run_test(self):
        node = self.nodes[0]
        minivault = MiniVault(node)

        self.log.info('Start with empty relaypool and 101 blocks')
        # The last 100 coinbase transactions are premature
        self.generate(minivault, 101)
        assert_equal(node.getrelaypoolinfo()['size'], 0)

        # F-726: from block 1 every output is witness v2 or OP_RETURN (D8) and no secp256k1 key
        # spends after the sunset, so the parent pays a witness v2 key (it paid a P2WSH script with
        # two branches) and the two children differ in their witness by the signature's hash type
        # (they solved the two branches): SIGHASH_ALL and SIGHASH_ALL|ANYONECANPAY. Both
        # signatures are the same size, so one proof serves both children.
        self.log.info("Submit parent paying a witness v2 key")
        pq_pk, pq_sk = slhdsa.keygen(bytes(range(slhdsa.SEED_SIZE)))
        script_pubkey = address_to_scriptpubkey(program_to_witness(2, pq_pk))
        input_value = 1 * COIN
        parent = minivault.create_to(scriptPubKey=script_pubkey, amount=input_value)
        parent_txid = parent["txid"]
        # Mined directly, as it was.
        self.generateblock(node, output=ADDRESS_SHG1_V2_UNSPENDABLE, transactions=[parent["hex"]])

        peer_wtxid_relay = node.add_p2p_connection(P2PTxInvStore())

        # Create a new transaction whose witness signs SIGHASH_ALL. It pays a witness v2 output (it
        # was P2WPKH): from block 1 no other is allowed (D8).
        child_script_pubkey = address_to_scriptpubkey(ADDRESS_SHG1_V2_UNSPENDABLE)

        child_one = CTransaction()
        child_one.vin.append(CTxIn(COutPoint(int(parent_txid, 16), parent["sent_vout"]), b""))
        child_one.vout.append(CTxOut(input_value, child_script_pubkey))
        child_one.wit.vtxinwit.append(CTxInWitness())
        # Proved first, then signed (F-623): a SIGHASH_ALL signature covers the PoW tail. The proof is
        # ground with a placeholder of the signature's exact size.
        child_one.wit.vtxinwit[0].scriptWitness.stack = [bytes(slhdsa.SIGNATURE_SIZE + 1)]
        prove_tx_pow(child_one, anchor_height=node.getblockcount())
        spent = [parent["tx"].vout[parent["sent_vout"]]]

        # Create another identical transaction whose witness signs SIGHASH_ALL|ANYONECANPAY
        child_two = deepcopy(child_one)
        for tx, hash_type in ((child_one, SIGHASH_ALL), (child_two, SIGHASH_ALL | SIGHASH_ANYONECANPAY)):
            msg = PQSignatureHash(tx, spent, hash_type, 0)
            tx.wit.vtxinwit[0].scriptWitness.stack = [slhdsa.sign(pq_sk, msg) + bytes([hash_type])]
        child_one_wtxid = child_one.getwtxid()
        child_one_txid = child_one.rehash()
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
