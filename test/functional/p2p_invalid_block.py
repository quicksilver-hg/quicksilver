#!/usr/bin/env python3
# Copyright (c) 2015-2021 The Bitcoin Core developers
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test node responses to invalid blocks.

In this test we connect to one node over p2p, and test block requests:
1) Valid blocks should be requested and become chain tip.
2) Invalid block with duplicated transaction should be re-requested.
3) Invalid block with bad coinbase value should be rejected and not
re-requested.
4) Invalid block due to future timestamp is later accepted when that timestamp
becomes valid.
"""
import copy
import time

from test_framework.blocktools import (
    MAX_FUTURE_BLOCK_TIME,
    add_witness_commitment,
    create_block,
    create_coinbase,
    create_tx_with_script,
    rederive_block_congestion,
)
from test_framework.messages import CTxInWitness
from test_framework.p2p import P2PDataStore
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.txpow import prove_tx_pow
from test_framework.util import assert_equal
from test_framework.vault import (
    MiniVault,
    MiniVaultMode,
)


class InvalidBlockRequestTest(QuicksilverTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        # whitelist peers to speed up tx relay / relaypool sync
        self.noban_tx_relay = True
        self.extra_args = [["-txpownocycle=1"]]

    def run_test(self):
        # Add p2p connection to node0
        node = self.nodes[0]  # convenience reference to the node
        peer = node.add_p2p_connection(P2PDataStore())

        # F-726: from block 1 every output is witness v2 or OP_RETURN (D8), so the coinbase and the
        # spends pay one slhdsa key (they were anyone-can-spend), and each spend is signed by the
        # node for it (SIGHASH NONE|ANYONECANPAY, which leaves the outputs and the PoW tail out).
        signer = MiniVault(node, mode=MiniVaultMode.ADDRESS_SLHDSA, tag_name="p2p_invalid_block")
        v2_spk = signer.get_output_script()

        def finish_block(block):
            # Its spends carry a witness, and their weight moves the congestion multiplier.
            add_witness_commitment(block)
            rederive_block_congestion(block, node)
            block.solve()

        best_block = node.getblock(node.getbestblockhash())
        tip = int(node.getbestblockhash(), 16)
        height = best_block["height"] + 1
        block_time = best_block["time"] + 1

        self.log.info("Create a new block with a coinbase that pays the test's witness v2 key")

        block = create_block(tip, create_coinbase(height, script_pubkey=v2_spk), block_time)
        block.solve()
        # Save the coinbase for later
        block1 = block
        peer.send_blocks_and_test([block1], node, success=True)

        self.log.info("Mature the block.")
        self.generatetoaddress(node, 100, node.get_deterministic_payout_address())

        best_block = node.getblock(node.getbestblockhash())
        tip = int(node.getbestblockhash(), 16)
        height = best_block["height"] + 1
        block_time = best_block["time"] + 1

        # Use merkle-root malleability to generate an invalid block with
        # same blockheader (CVE-2012-2459).
        # Manufacture a block with 3 transactions (coinbase, spend of prior
        # coinbase, spend of that spend).  Duplicate the 3rd transaction to
        # leave merkle root and blockheader unchanged but invalidate the block.
        # For more information on merkle-root malleability see src/consensus/merkle.cpp.
        self.log.info("Test merkle root malleability.")

        block1_value = block1.vtx[0].vout[0].nValue
        anchor_height = height - 1
        tx1 = create_tx_with_script(block1.vtx[0], 0, amount=block1_value, output_script=v2_spk)
        signer.sign_tx(tx1, spend_values=[block1_value])
        prove_tx_pow(tx1, anchor_height=anchor_height)
        tx2 = create_tx_with_script(tx1, 0, amount=block1_value, output_script=v2_spk)
        signer.sign_tx(tx2, spend_values=[block1_value])
        prove_tx_pow(tx2, anchor_height=anchor_height)
        block2 = create_block(tip, create_coinbase(height), block_time, txlist=[tx1, tx2])
        block_time += 1
        finish_block(block2)
        orig_hash = block2.sha256
        block2_orig = copy.deepcopy(block2)

        # Mutate block 2
        block2.vtx.append(tx2)
        assert_equal(block2.hashMerkleRoot, block2.calc_merkle_root())
        assert_equal(orig_hash, block2.rehash())
        assert block2_orig.vtx != block2.vtx

        peer.send_blocks_and_test([block2], node, success=False, reject_reason='bad-txns-duplicate')

        # Check transactions for duplicate inputs (CVE-2018-17144)
        self.log.info("Test duplicate input block.")

        block2_dup = copy.deepcopy(block2_orig)
        block2_dup.vtx[2].vin.append(block2_dup.vtx[2].vin[0])
        # F-726: the copy carries the same witness (a witness per input, as serialization needs)
        block2_dup.vtx[2].wit.vtxinwit.append(copy.deepcopy(block2_dup.vtx[2].wit.vtxinwit[0]))
        block2_dup.vtx[2].rehash()
        block2_dup.vtx[0].vout.pop()  # the witness commitment, re-derived for the new body
        finish_block(block2_dup)
        peer.send_blocks_and_test([block2_dup], node, success=False, reject_reason='bad-txns-inputs-duplicate')

        self.log.info("Test very broken block.")

        block3 = create_block(tip, create_coinbase(height, nValue=100), block_time)
        block_time += 1
        block3.solve()

        peer.send_blocks_and_test([block3], node, success=False, reject_reason='bad-cb-amount')


        # Complete testing of CVE-2012-2459 by sending the original block.
        # It should be accepted even though it has the same hash as the mutated one.

        self.log.info("Test accepting original block after rejecting its mutated version.")
        peer.send_blocks_and_test([block2_orig], node, success=True, timeout=5)

        # Update tip info
        height += 1
        block_time += 1
        tip = int(block2_orig.hash, 16)

        # Complete testing of CVE-2018-17144, by checking for the inflation bug.
        # Create a block that spends the output of a tx in a previous block.
        tx3 = create_tx_with_script(tx2, 0, amount=block1_value, output_script=v2_spk)
        signer.sign_tx(tx3, spend_values=[block1_value])
        tx3.vin.append(tx3.vin[0])  # Duplicates input
        tx3.wit.vtxinwit.append(CTxInWitness())
        tx3.wit.vtxinwit[1].scriptWitness.stack = list(tx3.wit.vtxinwit[0].scriptWitness.stack)
        prove_tx_pow(tx3, anchor_height=height - 1)
        block4 = create_block(tip, create_coinbase(height), block_time, txlist=[tx3])
        finish_block(block4)
        self.log.info("Test inflation by duplicating input")
        peer.send_blocks_and_test([block4], node, success=False,  reject_reason='bad-txns-inputs-duplicate')

        self.log.info("Test accepting identical block after rejecting it due to a future timestamp.")
        t = int(time.time())
        node.setmocktime(t)
        # Set block time +1 second past max future validity
        block = create_block(tip, create_coinbase(height), t + MAX_FUTURE_BLOCK_TIME + 1)
        block.solve()
        # Need force_send because the block will get rejected without a getdata otherwise
        peer.send_blocks_and_test([block], node, force_send=True, success=False, reject_reason='time-too-new')
        node.setmocktime(t + 1)
        peer.send_blocks_and_test([block], node, success=True)


if __name__ == '__main__':
    InvalidBlockRequestTest(__file__).main()
