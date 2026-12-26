#!/usr/bin/env python3
# Copyright (c) 2015-2022 The Bitcoin Core developers
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test node responses to invalid transactions.

In this test we connect to one node over p2p, and test tx requests."""
from test_framework.blocktools import add_witness_commitment, create_block, create_coinbase, rederive_block_congestion
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxOut,
)
from test_framework.p2p import P2PDataStore
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.txpow import prove_tx_pow
from test_framework.util import (
    assert_equal,
)
from test_framework.vault import (
    MiniVault,
    MiniVaultMode,
)
from data import invalid_txs


class InvalidTxRequestTest(QuicksilverTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.extra_args = [[
            "-acceptnonstdtxn=1",
            "-txpownocycle=1",
        ]]
        self.setup_clean_chain = True

    def bootstrap_p2p(self, *, num_connections=1):
        """Add a P2P connection to the node.

        Helper to connect and wait for version handshake."""
        for _ in range(num_connections):
            self.nodes[0].add_p2p_connection(P2PDataStore())

    def reconnect_p2p(self, **kwargs):
        """Tear down and bootstrap the P2P connection to the node.

        The node gets disconnected several times in this test. This helper
        method reconnects the p2p and restarts the network thread."""
        self.nodes[0].disconnect_p2ps()
        self.bootstrap_p2p(**kwargs)

    def run_test(self):
        node = self.nodes[0]  # convenience reference to the node

        self.bootstrap_p2p()  # Add one p2p connection to the node

        # F-726: from block 1 every output is witness v2 or OP_RETURN (D8), so the coinbase and the
        # test's own outputs (they were anyone-can-spend scripts) pay one slhdsa key, and every
        # spend that must pass the script checks is signed by the node for it (SIGHASH
        # NONE|ANYONECANPAY, which leaves the outputs and the PoW tail out).
        self.signer = MiniVault(node, mode=MiniVaultMode.ADDRESS_SLHDSA, tag_name="p2p_invalid_tx")
        v2_spk = self.signer.get_output_script()

        def sign_and_prove(tx, spent_values):
            self.signer.sign_tx(tx, spend_values=spent_values)
            prove_tx_pow(tx, anchor_height=node.getblockcount())

        best_block = self.nodes[0].getbestblockhash()
        tip = int(best_block, 16)
        best_block_time = self.nodes[0].getblock(best_block)['time']
        block_time = best_block_time + 1

        self.log.info("Create a new block with a coinbase that pays the test's witness v2 key.")
        height = 1
        block = create_block(tip, create_coinbase(height, script_pubkey=v2_spk), block_time)
        block.solve()
        # Save the coinbase for later
        block1 = block
        node.p2ps[0].send_blocks_and_test([block], node, success=True)

        self.log.info("Mature the block.")
        self.generatetoaddress(self.nodes[0], 100, self.nodes[0].get_deterministic_payout_address())

        # Iterate through a list of known invalid transaction types, ensuring each is
        # rejected. Some are consensus invalid and some just violate policy.
        for BadTxTemplate in invalid_txs.iter_all_templates():
            self.log.info("Testing invalid transaction: %s", BadTxTemplate.__name__)
            template = BadTxTemplate(spend_block=block1)
            tx = template.get_tx()
            prove_tx_pow(tx, anchor_height=node.getblockcount())
            node.p2ps[0].send_txs_and_test(
                [tx], node, success=False,
                expect_disconnect=template.expect_disconnect,
                reject_reason=template.reject_reason,
            )

            if template.expect_disconnect:
                self.log.info("Reconnecting to peer")
                self.reconnect_p2p()

        # Make two p2p connections to provide the node with orphans
        # * p2ps[0] will send valid orphan txs
        # * p2ps[1] will send an invalid orphan tx (and is later disconnected for that)
        self.reconnect_p2p(num_connections=2)

        self.log.info('Test orphan transaction handling ... ')
        # Create a root transaction that we withhold until all dependent transactions
        # are sent out and in the orphan cache
        block1_value = block1.vtx[0].vout[0].nValue
        withhold_values = [block1_value // 2, block1_value - (block1_value // 2)]
        tx_withhold = CTransaction()
        tx_withhold.vin.append(CTxIn(outpoint=COutPoint(block1.vtx[0].sha256, 0)))
        tx_withhold.vout = [CTxOut(nValue=value, scriptPubKey=v2_spk) for value in withhold_values]
        sign_and_prove(tx_withhold, [block1_value])

        # Our first orphan tx with some outputs to create further orphan txs
        orphan_1_values = [withhold_values[0] // 3, withhold_values[0] // 3]
        orphan_1_values.append(withhold_values[0] - sum(orphan_1_values))
        tx_orphan_1 = CTransaction()
        tx_orphan_1.vin.append(CTxIn(outpoint=COutPoint(tx_withhold.sha256, 0)))
        tx_orphan_1.vout = [CTxOut(nValue=value, scriptPubKey=v2_spk) for value in orphan_1_values]
        sign_and_prove(tx_orphan_1, [withhold_values[0]])

        # A valid transaction
        tx_orphan_2_no_fee = CTransaction()
        tx_orphan_2_no_fee.vin.append(CTxIn(outpoint=COutPoint(tx_orphan_1.sha256, 0)))
        tx_orphan_2_no_fee.vout.append(CTxOut(nValue=orphan_1_values[0], scriptPubKey=v2_spk))
        sign_and_prove(tx_orphan_2_no_fee, [orphan_1_values[0]])

        # Another valid transaction
        tx_orphan_2_valid = CTransaction()
        tx_orphan_2_valid.vin.append(CTxIn(outpoint=COutPoint(tx_orphan_1.sha256, 1)))
        tx_orphan_2_valid.vout.append(CTxOut(nValue=orphan_1_values[1], scriptPubKey=v2_spk))
        sign_and_prove(tx_orphan_2_valid, [orphan_1_values[1]])

        # An invalid transaction that spends more than its input.
        tx_orphan_2_invalid = CTransaction()
        tx_orphan_2_invalid.vin.append(CTxIn(outpoint=COutPoint(tx_orphan_1.sha256, 2)))
        tx_orphan_2_invalid.vout.append(CTxOut(nValue=orphan_1_values[2] + 1, scriptPubKey=v2_spk))
        # F-726: left unsigned, as it was. It is refused for its value (bad-txns-in-belowout) before
        # any script check, and with no witness its txid is its wtxid, which the reject filter keeps:
        # the "rejected parents" case below looks its parent up by txid.
        prove_tx_pow(tx_orphan_2_invalid, anchor_height=node.getblockcount())

        self.log.info('Send the orphans ... ')
        # Send valid orphan txs from p2ps[0]
        node.p2ps[0].send_txs_and_test([tx_orphan_1, tx_orphan_2_no_fee, tx_orphan_2_valid], node, success=False)
        # Send invalid tx from p2ps[1]
        node.p2ps[1].send_txs_and_test([tx_orphan_2_invalid], node, success=False)

        assert_equal(0, node.getrelaypoolinfo()['size'])  # RelayPool should be empty
        assert_equal(2, len(node.getpeerinfo()))  # p2ps[1] is still connected

        self.log.info('Send the withhold tx ... ')
        with node.assert_debug_log(expected_msgs=["bad-txns-in-belowout"]):
            node.p2ps[0].send_txs_and_test([tx_withhold], node, success=True)

        # Transactions that should end up in the relaypool
        expected_relaypool = {
            t.hash
            for t in [
                tx_withhold,  # The transaction that is the root for all orphans
                tx_orphan_1,  # The orphan transaction that splits the coins
                tx_orphan_2_no_fee,  # A valid transaction
                tx_orphan_2_valid,  # Another valid transaction
            ]
        }
        # Transactions that do not end up in the relaypool:
        # tx_orphan_2_invalid, because it spends more than its input (p2ps[1] is disconnected for relaying that tx)

        self.wait_until(lambda: 1 == len(node.getpeerinfo()), timeout=12)  # p2ps[1] is no longer connected
        assert_equal(expected_relaypool, set(node.getrawrelaypool()))

        self.log.info('Test orphan pool overflow')
        orphan_tx_pool = [CTransaction() for _ in range(101)]
        for i in range(len(orphan_tx_pool)):
            orphan_tx_pool[i].vin.append(CTxIn(outpoint=COutPoint(i, 333)))
            orphan_tx_pool[i].vout.append(CTxOut(nValue=11 * COIN, scriptPubKey=v2_spk))
            prove_tx_pow(orphan_tx_pool[i], anchor_height=node.getblockcount())

        with node.assert_debug_log(['orphanage overflow, removed 1 tx']):
            node.p2ps[0].send_txs_and_test(orphan_tx_pool, node, success=False)

        self.log.info('Test orphan with rejected parents')
        rejected_parent = CTransaction()
        rejected_parent.vin.append(CTxIn(outpoint=COutPoint(tx_orphan_2_invalid.sha256, 0)))
        rejected_parent.vout.append(CTxOut(nValue=11 * COIN, scriptPubKey=v2_spk))
        sign_and_prove(rejected_parent, [orphan_1_values[2] + 1])
        with node.assert_debug_log(['not keeping orphan with rejected parents {}'.format(rejected_parent.hash)]):
            node.p2ps[0].send_txs_and_test([rejected_parent], node, success=False)

        self.log.info('Test that a peer disconnection causes erase its transactions from the orphan pool')
        with node.assert_debug_log(['Erased 100 orphan transaction(s) from peer=26']):
            self.reconnect_p2p(num_connections=1)

        self.log.info('Test that a transaction in the orphan pool is included in a new tip block causes erase this transaction from the orphan pool')
        block_a_values = [withhold_values[1] // 2, withhold_values[1] - (withhold_values[1] // 2)]
        tx_withhold_until_block_A = CTransaction()
        tx_withhold_until_block_A.vin.append(CTxIn(outpoint=COutPoint(tx_withhold.sha256, 1)))
        tx_withhold_until_block_A.vout = [CTxOut(nValue=value, scriptPubKey=v2_spk) for value in block_a_values]
        sign_and_prove(tx_withhold_until_block_A, [withhold_values[1]])

        tx_orphan_include_by_block_A = CTransaction()
        tx_orphan_include_by_block_A.vin.append(CTxIn(outpoint=COutPoint(tx_withhold_until_block_A.sha256, 0)))
        tx_orphan_include_by_block_A.vout.append(CTxOut(nValue=block_a_values[0], scriptPubKey=v2_spk))
        sign_and_prove(tx_orphan_include_by_block_A, [block_a_values[0]])

        self.log.info('Send the orphan ... ')
        node.p2ps[0].send_txs_and_test([tx_orphan_include_by_block_A], node, success=False)

        tip = int(node.getbestblockhash(), 16)
        height = node.getblockcount() + 1
        block_A = create_block(tip, create_coinbase(height))
        block_A.vtx.extend([tx_withhold, tx_withhold_until_block_A, tx_orphan_include_by_block_A])
        add_witness_commitment(block_A)  # F-726: its spends carry a witness
        rederive_block_congestion(block_A, node)  # F-726: its v2 spends weigh enough to move the multiplier
        block_A.solve()

        self.log.info('Send the block that includes the previous orphan ... ')
        with node.assert_debug_log(["Erased 1 orphan transaction(s) included or conflicted by block"]):
            node.p2ps[0].send_blocks_and_test([block_A], node, success=True)

        self.log.info('Test that a transaction in the orphan pool conflicts with a new tip block causes erase this transaction from the orphan pool')
        tx_withhold_until_block_B = CTransaction()
        tx_withhold_until_block_B.vin.append(CTxIn(outpoint=COutPoint(tx_withhold_until_block_A.sha256, 1)))
        tx_withhold_until_block_B.vout.append(CTxOut(nValue=block_a_values[1], scriptPubKey=v2_spk))
        sign_and_prove(tx_withhold_until_block_B, [block_a_values[1]])

        tx_orphan_include_by_block_B = CTransaction()
        tx_orphan_include_by_block_B.vin.append(CTxIn(outpoint=COutPoint(tx_withhold_until_block_B.sha256, 0)))
        tx_orphan_include_by_block_B.vout.append(CTxOut(nValue=block_a_values[1], scriptPubKey=v2_spk))
        sign_and_prove(tx_orphan_include_by_block_B, [block_a_values[1]])

        tx_orphan_conflict_by_block_B = CTransaction()
        tx_orphan_conflict_by_block_B.vin.append(CTxIn(outpoint=COutPoint(tx_withhold_until_block_B.sha256, 0)))
        tx_orphan_conflict_by_block_B.vout.append(CTxOut(nValue=block_a_values[1], scriptPubKey=v2_spk))
        sign_and_prove(tx_orphan_conflict_by_block_B, [block_a_values[1]])
        self.log.info('Send the orphan ... ')
        node.p2ps[0].send_txs_and_test([tx_orphan_conflict_by_block_B], node, success=False)

        tip = int(node.getbestblockhash(), 16)
        height = node.getblockcount() + 1
        block_B = create_block(tip, create_coinbase(height))
        block_B.vtx.extend([tx_withhold_until_block_B, tx_orphan_include_by_block_B])
        add_witness_commitment(block_B)  # F-726: its spends carry a witness
        rederive_block_congestion(block_B, node)  # F-726: its v2 spends weigh enough to move the multiplier
        block_B.solve()

        self.log.info('Send the block that includes a transaction which conflicts with the previous orphan ... ')
        with node.assert_debug_log(["Erased 1 orphan transaction(s) included or conflicted by block"]):
            node.p2ps[0].send_blocks_and_test([block_B], node, success=True)


if __name__ == '__main__':
    InvalidTxRequestTest(__file__).main()
