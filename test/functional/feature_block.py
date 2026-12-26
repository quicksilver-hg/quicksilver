#!/usr/bin/env python3
# Copyright (c) 2015-2022 The Bitcoin Core developers
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test block processing."""
from concurrent.futures import ThreadPoolExecutor
import copy
import queue
import threading
import time

from test_framework.blocktools import (
    CONGESTION_ONE,
    WITNESS_COMMITMENT_HEADER,
    add_witness_commitment,
    create_block,
    create_coinbase,
    create_tx_with_script,
    next_congestion_multiplier,
    SANDBOX_N_BITS,
)
from test_framework.cuckatoo import proof_hash_int
from test_framework.messages import (
    CBlock,
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    MAX_BLOCK_WEIGHT,
    SEQUENCE_FINAL,
    uint256_from_compact,
    uint256_from_str,
)
from test_framework.p2p import P2PDataStore
from test_framework.script import (
    CScript,
    OP_RETURN,
    OP_TRUE,
)
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.txpow import prove_tx_pow
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    get_rpc_proxy,
)
from test_framework.vault import MiniVault, MiniVaultMode
from data import invalid_txs


#  Use this class for tests that require behavior other than normal p2p behavior.
#  For now, it is used to serialize a bloated varint (b64).
class CBrokenBlock(CBlock):
    def initialize(self, base_block):
        self.vtx = copy.deepcopy(base_block.vtx)
        self.hashMerkleRoot = self.calc_merkle_root()

    def serialize(self, with_witness=False):
        r = b""
        r += super(CBlock, self).serialize()
        r += (255).to_bytes(1, "little") + len(self.vtx).to_bytes(8, "little")
        for tx in self.vtx:
            if with_witness:
                r += tx.serialize_with_witness()
            else:
                r += tx.serialize_without_witness()
        return r

    def normal_serialize(self):
        return super().serialize()


SANDBOX_TX_POW_MINT = COIN
# F-726: every output is witness v2 or OP_RETURN from block 1, so every spend carries one SLH-DSA
# witness (7,857 bytes and its two length prefixes, plus the transaction's marker and flag: 7,863
# bytes, at one weight unit each), and a block's weight is congruent to its witness bytes mod 4.
# A block of a coinbase (its 36-byte witness nonce) and two such spends therefore cannot weigh
# exactly MAX_BLOCK_WEIGHT: its weight is 2 mod 4. The heaviest such block that fits weighs
# MAX_BLOCK_WEIGHT - 2 (it was exactly MAX_BLOCK_WEIGHT with no witnesses), and the lightest
# one over the limit MAX_BLOCK_WEIGHT + 2 (one more filler byte, 4 weight units).
FULL_BLOCK_WEIGHT_TWO_SPENDS = MAX_BLOCK_WEIGHT - 2
# One spend: 36 + 7,863 is 3 mod 4.
FULL_BLOCK_WEIGHT_ONE_SPEND = MAX_BLOCK_WEIGHT - 1
# Signing threads for the large re-org (each SLH-DSA signature takes the node about 0.7 s).
PRESIGN_THREADS = 3


def is_witness_commitment(txout):
    script = bytes(txout.scriptPubKey)
    return len(script) >= 38 and script[0] == OP_RETURN and script[1] == 0x24 and script[2:6] == WITNESS_COMMITMENT_HEADER


class FullBlockTest(QuicksilverTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[
            '-acceptnonstdtxn=1',  # This is a consensus block test, we don't care about tx policy
            '-txpownocycle=1',
        ]]

    def run_test(self):
        node = self.nodes[0]  # convenience reference to the node

        self.bootstrap_p2p()  # Add one p2p connection to the node

        self.block_heights = {}
        # Quicksilver header-field congestion pricing: nCongestion is a consensus-checked header field
        # derived from the parent's multiplier and this block's weight, so a block builder
        # has to track it per branch exactly as it tracks heights.
        self.block_congestion = {}
        # F-726: from block 1 every output is witness v2 or OP_RETURN, so the coinbases and the
        # test's own outputs (they were P2PK and anyone-can-spend OP_TRUE scripts) pay one
        # slhdsa key, and every spend is signed by the node for it (MiniVault, SIGHASH
        # NONE|ANYONECANPAY: the signature leaves the outputs and the PoW tail out, so a
        # transaction may still be changed and re-proved after it is signed).
        self.signer = MiniVault(node, mode=MiniVaultMode.ADDRESS_SLHDSA, tag_name="feature_block")
        self.v2_spk = self.signer.get_output_script()
        self.presigned = {}
        self.presign_pool = None
        self.spend_tag = 0
        self.tip = None
        self.blocks = {}
        self.genesis_hash = int(self.nodes[0].getbestblockhash(), 16)
        self.block_heights[self.genesis_hash] = 0
        self.block_congestion[self.genesis_hash] = CONGESTION_ONE
        self.spendable_outputs = []

        # Create a new block
        b_first = self.next_block('first')
        self.send_blocks([b_first])

        b0 = self.next_block(0)
        self.save_spendable_output()
        self.send_blocks([b0])

        # These constants chosen specifically to trigger an immature coinbase spend
        # at a certain time below.
        NUM_BUFFER_BLOCKS_TO_GENERATE = 99
        NUM_OUTPUTS_TO_COLLECT = 33

        # Allow the block to mature
        blocks = []
        for i in range(NUM_BUFFER_BLOCKS_TO_GENERATE):
            blocks.append(self.next_block(f"maturitybuffer.{i}"))
            self.save_spendable_output()
        self.send_blocks(blocks)

        # collect spendable outputs now to avoid cluttering the code later on
        out = []
        for _ in range(NUM_OUTPUTS_TO_COLLECT):
            out.append(self.get_spendable_output())

        # Start by building a couple of blocks on top (which output is spent is
        # in parentheses):
        #     genesis -> b1 (0) -> b2 (1)
        b1 = self.next_block(1, spend=out[0])
        self.save_spendable_output()

        b2 = self.next_block(2, spend=out[1])
        self.save_spendable_output()

        self.send_blocks([b1, b2], timeout=4)

        # Select a txn with an output eligible for spending. This won't actually be spent,
        # since we're testing submission of a series of blocks with invalid txns.
        attempt_spend_tx = out[2]

        # Submit blocks for rejection, each of which contains a single transaction
        # (aside from coinbase) which should be considered invalid.
        for TxTemplate in invalid_txs.iter_all_templates():
            template = TxTemplate(spend_tx=attempt_spend_tx)

            if template.valid_in_block:
                continue
            # F-726: TooManySigops pays MAX_BLOCK_SIGOPS checksigs to a bare output script, one
            # over the block limit with the P2PK coinbase's sigop. Bare output scripts (and P2PK
            # coinbases) are refused from block 1, so the case goes here, with the other
            # bare-script sigop cases (b15/b16, b31-b36, b73-b76).
            if TxTemplate is invalid_txs.TooManySigops:
                continue

            self.log.info(f"Reject block with invalid tx: {TxTemplate.__name__}")
            blockname = f"for_invalid.{TxTemplate.__name__}"
            self.next_block(blockname)
            badtx = template.get_tx()
            if TxTemplate != invalid_txs.InputMissing:
                self.sign_tx(badtx, attempt_spend_tx)
            badtx.rehash()
            badblock = self.update_block(blockname, [badtx])
            self.send_blocks(
                [badblock], success=False,
                reject_reason=(template.block_reject_reason or template.reject_reason),
                reconnect=True, timeout=2)

            self.move_tip(2)

        # Fork like this:
        #
        #     genesis -> b1 (0) -> b2 (1)
        #                      \-> b3 (1)
        #
        # Nothing should happen at this point. We saw b2 first so it takes priority.
        self.log.info("Don't reorg to a chain of the same length")
        self.move_tip(1)
        b3 = self.next_block(3, spend=out[1])
        txout_b3 = b3.vtx[1]
        self.send_blocks([b3], False)

        # Now we add another block to make the alternative chain longer.
        #
        #     genesis -> b1 (0) -> b2 (1)
        #                      \-> b3 (1) -> b4 (2)
        self.log.info("Reorg to a longer chain")
        b4 = self.next_block(4, spend=out[2])
        self.send_blocks([b4])

        # ... and back to the first chain.
        #     genesis -> b1 (0) -> b2 (1) -> b5 (2) -> b6 (3)
        #                      \-> b3 (1) -> b4 (2)
        self.move_tip(2)
        b5 = self.next_block(5, spend=out[2])
        self.save_spendable_output()
        self.send_blocks([b5], False)

        self.log.info("Reorg back to the original chain")
        b6 = self.next_block(6, spend=out[3])
        self.send_blocks([b6], True)

        # Try to create a fork that double-spends
        #     genesis -> b1 (0) -> b2 (1) -> b5 (2) -> b6 (3)
        #                                          \-> b7 (2) -> b8 (4)
        #                      \-> b3 (1) -> b4 (2)
        self.log.info("Reject a chain with a double spend, even if it is longer")
        self.move_tip(5)
        b7 = self.next_block(7, spend=out[2])
        self.send_blocks([b7], False)

        b8 = self.next_block(8, spend=out[4])
        self.send_blocks([b8], False, reconnect=True)

        # Try to create a block that pays too much coinbase reward
        #     genesis -> b1 (0) -> b2 (1) -> b5 (2) -> b6 (3)
        #                                                    \-> b9 (4)
        #                      \-> b3 (1) -> b4 (2)
        self.log.info("Reject a block where the miner creates too much coinbase reward")
        self.move_tip(6)
        b9 = self.next_block(9, spend=out[4], additional_coinbase_value=SANDBOX_TX_POW_MINT + 1)
        self.send_blocks([b9], success=False, reject_reason='bad-cb-amount', reconnect=True)

        # Create a fork that ends in a block with too much coinbase reward (the one that causes the reorg)
        #     genesis -> b1 (0) -> b2 (1) -> b5 (2) -> b6  (3)
        #                                          \-> b10 (3) -> b11 (4)
        #                      \-> b3 (1) -> b4 (2)
        self.log.info("Reject a chain where the miner creates too much coinbase reward, even if the chain is longer")
        self.move_tip(5)
        b10 = self.next_block(10, spend=out[3])
        self.send_blocks([b10], False)

        b11 = self.next_block(11, spend=out[4], additional_coinbase_value=SANDBOX_TX_POW_MINT + 1)
        self.send_blocks([b11], success=False, reject_reason='bad-cb-amount', reconnect=True)

        # Try again, but with a valid fork first
        #     genesis -> b1 (0) -> b2 (1) -> b5 (2) -> b6  (3)
        #                                          \-> b12 (3) -> b13 (4) -> b14 (5)
        #                      \-> b3 (1) -> b4 (2)
        self.log.info("Reject a chain where the miner creates too much coinbase reward, even if the chain is longer (on a forked chain)")
        self.move_tip(5)
        b12 = self.next_block(12, spend=out[3])
        self.save_spendable_output()
        b13 = self.next_block(13, spend=out[4])
        self.save_spendable_output()
        b14 = self.next_block(14, spend=out[5], additional_coinbase_value=SANDBOX_TX_POW_MINT + 1)
        self.send_blocks([b12, b13, b14], success=False, reject_reason='bad-cb-amount', reconnect=True)

        # New tip should be b13.
        assert_equal(node.getbestblockhash(), b13.hash)

        # Extend the chain
        #     genesis -> b1 (0) -> b2 (1) -> b5 (2) -> b6  (3)
        #                                          \-> b12 (3) -> b13 (4) -> b15 (5)
        #                      \-> b3 (1) -> b4 (2)
        # F-726: b15 paid MAX_BLOCK_SIGOPS - 1 checksigs to a bare output script, and b16 one more
        # (rejected, bad-blk-sigops). Bare output scripts are refused from block 1 (only witness
        # v2 and OP_RETURN), so the two sigop cases go; b15 stays as a plain block, as the chain
        # below builds on it.
        self.move_tip(13)
        b15 = self.next_block(15, spend=out[5])
        self.save_spendable_output()
        self.send_blocks([b15], True)

        # Attempt to spend a transaction created on a different fork
        #     genesis -> b1 (0) -> b2 (1) -> b5 (2) -> b6  (3)
        #                                          \-> b12 (3) -> b13 (4) -> b15 (5) -> b17 (b3.vtx[1])
        #                      \-> b3 (1) -> b4 (2)
        self.log.info("Reject a block with a spend from a re-org'ed out tx")
        self.move_tip(15)
        b17 = self.next_block(17, spend=txout_b3)
        self.send_blocks([b17], success=False, reject_reason='bad-txns-inputs-missingorspent', reconnect=True)

        # Attempt to spend a transaction created on a different fork (on a fork this time)
        #     genesis -> b1 (0) -> b2 (1) -> b5 (2) -> b6  (3)
        #                                          \-> b12 (3) -> b13 (4) -> b15 (5)
        #                                                                \-> b18 (b3.vtx[1]) -> b19 (6)
        #                      \-> b3 (1) -> b4 (2)
        self.log.info("Reject a block with a spend from a re-org'ed out tx (on a forked chain)")
        self.move_tip(13)
        b18 = self.next_block(18, spend=txout_b3)
        self.send_blocks([b18], False)

        b19 = self.next_block(19, spend=out[6])
        self.send_blocks([b19], success=False, reject_reason='bad-txns-inputs-missingorspent', reconnect=True)

        # Attempt to spend a coinbase at depth too low
        #     genesis -> b1 (0) -> b2 (1) -> b5 (2) -> b6  (3)
        #                                          \-> b12 (3) -> b13 (4) -> b15 (5) -> b20 (7)
        #                      \-> b3 (1) -> b4 (2)
        self.log.info("Reject a block spending an immature coinbase.")
        self.move_tip(15)
        b20 = self.next_block(20, spend=out[7])
        self.send_blocks([b20], success=False, reject_reason='bad-txns-premature-spend-of-coinbase', reconnect=True)

        # Attempt to spend a coinbase at depth too low (on a fork this time)
        #     genesis -> b1 (0) -> b2 (1) -> b5 (2) -> b6  (3)
        #                                          \-> b12 (3) -> b13 (4) -> b15 (5)
        #                                                                \-> b21 (6) -> b22 (5)
        #                      \-> b3 (1) -> b4 (2)
        self.log.info("Reject a block spending an immature coinbase (on a forked chain)")
        self.move_tip(13)
        b21 = self.next_block(21, spend=out[6])
        self.send_blocks([b21], False)

        b22 = self.next_block(22, spend=out[5])
        self.send_blocks([b22], success=False, reject_reason='bad-txns-premature-spend-of-coinbase', reconnect=True)

        # Create a block on either side of MAX_BLOCK_WEIGHT and make sure its accepted/rejected
        #     genesis -> b1 (0) -> b2 (1) -> b5 (2) -> b6  (3)
        #                                          \-> b12 (3) -> b13 (4) -> b15 (5) -> b23 (6)
        #                                                                           \-> b24 (6) -> b25 (7)
        #                      \-> b3 (1) -> b4 (2)
        # F-726: the heaviest such block that fits weighs MAX_BLOCK_WEIGHT - 2 (see
        # FULL_BLOCK_WEIGHT_TWO_SPENDS), and one more filler byte puts it 2 over the limit. The
        # stripped size of the heavier block stays under the limit, so it fails the weight check
        # (bad-blk-weight) rather than the stripped-size one (bad-blk-length) it failed with no
        # witnesses.
        self.log.info("Accept a block of the largest weight up to MAX_BLOCK_WEIGHT")
        self.move_tip(15)
        b23 = self.next_block(23, spend=out[6])
        tx = self.filler_tx(b23, b23.vtx[1], MAX_BLOCK_WEIGHT)
        b23 = self.update_block(23, [tx])
        # Make sure the math above worked out to produce a max-weighted block
        assert_equal(b23.get_weight(), FULL_BLOCK_WEIGHT_TWO_SPENDS)
        self.send_blocks([b23], True)
        self.save_spendable_output()

        self.log.info("Reject a block of weight MAX_BLOCK_WEIGHT + 2")
        self.move_tip(15)
        b24 = self.next_block(24, spend=out[6])
        tx = self.filler_tx(b24, b24.vtx[1], MAX_BLOCK_WEIGHT)
        tx.vout[0].scriptPubKey = CScript([OP_RETURN, b'\x00' * (len(tx.vout[0].scriptPubKey) - 6 + 1)])
        b24 = self.update_block(24, [tx])
        assert_equal(b24.get_weight(), FULL_BLOCK_WEIGHT_TWO_SPENDS + 1 * 4)
        self.send_blocks([b24], success=False, reject_reason='bad-blk-weight', reconnect=True)

        # F-726: b24 now fails the weight check in ContextualCheckBlock (bad-blk-weight), which
        # marks it invalid for good, where the stripped-size check in CheckBlock (bad-blk-length)
        # did not. So the node refuses b25's header (bad-prevblk) and never asks for the block:
        # send it unasked, and expect the refusal.
        b25 = self.next_block(25, spend=out[7])
        self.send_blocks([b25], success=False, force_send=True, reject_reason='bad-prevblk', reconnect=True)

        # Create blocks with a coinbase input script size out of range
        #     genesis -> b1 (0) -> b2 (1) -> b5 (2) -> b6  (3)
        #                                          \-> b12 (3) -> b13 (4) -> b15 (5) -> b23 (6) -> b30 (7)
        #                                                                           \-> ... (6) -> ... (7)
        #                      \-> b3 (1) -> b4 (2)
        self.log.info("Reject a block with coinbase input script size out of range")
        self.move_tip(15)
        b26 = self.next_block(26, spend=out[6])
        b26.vtx[0].vin[0].scriptSig = b'\x00'
        b26.vtx[0].rehash()
        # update_block causes the merkle root to get updated, even with no new
        # transactions, and updates the required state.
        b26 = self.update_block(26, [])
        self.send_blocks([b26], success=False, reject_reason='bad-cb-length', reconnect=True)

        # Extend the b26 chain to make sure quicksilver-daemon isn't accepting b26
        b27 = self.next_block(27, spend=out[7])
        self.send_blocks([b27], False)

        # Now try a too-large-coinbase script
        self.move_tip(15)
        b28 = self.next_block(28, spend=out[6])
        b28.vtx[0].vin[0].scriptSig = b'\x00' * 101
        b28.vtx[0].rehash()
        b28 = self.update_block(28, [])
        self.send_blocks([b28], success=False, reject_reason='bad-cb-length', reconnect=True)

        # Extend the b28 chain to make sure quicksilver-daemon isn't accepting b28
        b29 = self.next_block(29, spend=out[7])
        self.send_blocks([b29], False)

        # b30 has a max-sized coinbase scriptSig.
        self.move_tip(23)
        b30 = self.next_block(30)
        b30.vtx[0].vin[0].scriptSig = bytes(b30.vtx[0].vin[0].scriptSig)  # Convert CScript to raw bytes
        b30.vtx[0].vin[0].scriptSig += b'\x00' * (100 - len(b30.vtx[0].vin[0].scriptSig))  # Fill with 0s
        assert_equal(len(b30.vtx[0].vin[0].scriptSig), 100)
        b30.vtx[0].rehash()
        b30 = self.update_block(30, [])
        self.send_blocks([b30], True)
        self.save_spendable_output()

        # Extend the chain
        #
        #     genesis -> ... -> b30 (7) -> b31 (8) -> b33 (9) -> b35 (10)
        #
        # F-726: b31-b36 checked the sigop count of OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY and
        # OP_CHECKSIGVERIFY in bare output scripts (b32, b34, b36 rejected with one sigop too
        # many). Multisig and bare output scripts are refused from block 1, so those cases go;
        # b31, b33 and b35 stay as plain blocks, as the chain below builds on them.
        b31 = self.next_block(31, spend=out[8])
        self.send_blocks([b31], True)
        self.save_spendable_output()

        b33 = self.next_block(33, spend=out[9])
        self.send_blocks([b33], True)
        self.save_spendable_output()

        b35 = self.next_block(35, spend=out[10])
        self.send_blocks([b35], True)
        self.save_spendable_output()

        # Check spending of a transaction in a block which failed to connect
        #
        # b6  (3)
        # b12 (3) -> b13 (4) -> b15 (5) -> b23 (6) -> b30 (7) -> b31 (8) -> b33 (9) -> b35 (10)
        #                                                                                     \-> b37 (11)
        #                                                                                     \-> b38 (11/37)
        #

        # save 37's spendable output, but then double-spend out11 to invalidate the block
        self.log.info("Reject a block spending transaction from a block which failed to connect")
        self.move_tip(35)
        b37 = self.next_block(37, spend=out[11])
        txout_b37 = b37.vtx[1]
        tx = self.create_and_sign_transaction(out[11], 0)
        b37 = self.update_block(37, [tx])
        self.send_blocks([b37], success=False, reject_reason='bad-txns-inputs-missingorspent', reconnect=True)

        # attempt to spend b37's first non-coinbase tx, at which point b37 was still considered valid
        self.move_tip(35)
        b38 = self.next_block(38, spend=txout_b37)
        self.send_blocks([b38], success=False, reject_reason='bad-txns-inputs-missingorspent', reconnect=True)

        # Extend the chain
        #
        #   13 (4) -> b15 (5) -> b23 (6) -> b30 (7) -> b31 (8) -> b33 (9) -> b35 (10) -> b39 (11)
        #
        # F-726: b39-b41 counted the sigops of P2SH redeem scripts (b39 paid P2SH outputs, b40
        # spent too many of them, b41 the most allowed). P2SH is removed, so those cases go; b39
        # stays as a plain block spending out[11], as the chain below builds on it.
        self.move_tip(35)
        b39 = self.next_block(39, spend=out[11])
        self.send_blocks([b39], True)
        self.save_spendable_output()

        # Fork off of b39 to create a constant base again
        #
        # b23 (6) -> b30 (7) -> b31 (8) -> b33 (9) -> b35 (10) -> b39 (11) -> b42 (12) -> b43 (13)
        #
        self.move_tip(39)
        b42 = self.next_block(42, spend=out[12])
        self.save_spendable_output()

        b43 = self.next_block(43, spend=out[13])
        self.save_spendable_output()
        self.send_blocks([b42, b43], True)

        # Test a number of really invalid scenarios
        #
        #  -> b31 (8) -> b33 (9) -> b35 (10) -> b39 (11) -> b42 (12) -> b43 (13) -> b44 (14)
        #                                                                                   \-> ??? (15)

        # The next few blocks are going to be created "by hand" since they'll do funky things, such as having
        # the first transaction be non-coinbase, etc.  The purpose of b44 is to make sure this works.
        self.log.info("Build block 44 manually")
        height = self.block_heights[self.tip.sha256] + 1
        coinbase = create_coinbase(height, script_pubkey=self.v2_spk)
        b44 = CBlock()
        b44.nTime = self.tip.nTime + 1
        b44.hashPrevBlock = self.tip.sha256
        b44.nBits = SANDBOX_N_BITS
        b44.vtx.append(coinbase)
        tx = self.create_and_sign_transaction(out[14], 1)
        b44.vtx.append(tx)
        self.commit_witness(b44)
        # Hand-built blocks skip create_block, so the congestion multiplier has to be
        # derived here too — this one is meant to CONNECT, and a zero would be rejected
        # as bad-congestion instead of testing what it is here to test.
        b44.nCongestion = next_congestion_multiplier(
            self.block_congestion[b44.hashPrevBlock], b44.get_weight())
        b44.solve()
        self.tip = b44
        self.block_heights[b44.sha256] = height
        self.block_congestion[b44.sha256] = b44.nCongestion
        self.blocks[44] = b44
        self.send_blocks([b44], True)

        self.log.info("Reject a block with a non-coinbase as the first tx")
        non_coinbase = self.create_tx(out[15], 0, 1)
        b45 = CBlock()
        b45.nTime = self.tip.nTime + 1
        b45.hashPrevBlock = self.tip.sha256
        b45.nBits = SANDBOX_N_BITS
        b45.vtx.append(non_coinbase)
        b45.hashMerkleRoot = b45.calc_merkle_root()
        # nCongestion is left unset: this block is rejected by CheckBlock (bad-cb-missing)
        # before it ever reaches the ConnectBlock congestion check.
        b45.solve()
        self.block_heights[b45.sha256] = self.block_heights[self.tip.sha256] + 1
        self.tip = b45
        self.blocks[45] = b45
        self.send_blocks([b45], success=False, reject_reason='bad-cb-missing', reconnect=True)

        self.log.info("Reject a block with no transactions")
        self.move_tip(44)
        b46 = CBlock()
        b46.nTime = b44.nTime + 1
        b46.hashPrevBlock = b44.sha256
        b46.nBits = SANDBOX_N_BITS
        b46.vtx = []
        b46.hashMerkleRoot = 0
        # As with b45: rejected by CheckBlock (bad-blk-length) before the congestion check.
        b46.solve()
        self.block_heights[b46.sha256] = self.block_heights[b44.sha256] + 1
        self.tip = b46
        assert 46 not in self.blocks
        self.blocks[46] = b46
        self.send_blocks([b46], success=False, reject_reason='bad-blk-length', reconnect=True)

        self.log.info("Reject a block with invalid work")
        self.move_tip(44)
        b47 = self.next_block(47)
        target = uint256_from_compact(b47.nBits)
        while proof_hash_int(b47.nCycle) <= target:
            # Rehash cycles until the Cuckatoo proof hash exceeds the claimed target.
            b47.nCycle[0] = (b47.nCycle[0] + 42) & 0xffffffff
            b47.rehash()
        self.send_blocks([b47], False, force_send=True, reject_reason='high-hash', reconnect=True)

        self.log.info("Reject a block with a timestamp >2 hours in the future")
        self.move_tip(44)
        b48 = self.next_block(48)
        b48.nTime = int(time.time()) + 60 * 60 * 3
        # Header timestamp has changed. Re-solve the block.
        b48.solve()
        self.send_blocks([b48], False, force_send=True, reject_reason='time-too-new')

        self.log.info("Reject a block with invalid merkle hash")
        self.move_tip(44)
        b49 = self.next_block(49)
        b49.hashMerkleRoot += 1
        b49.solve()
        self.send_blocks([b49], success=False, reject_reason='bad-txnmrklroot', reconnect=True)

        self.log.info("Reject a block with incorrect POW limit")
        self.move_tip(44)
        b50 = self.next_block(50)
        b50.nBits = b50.nBits - 1
        b50.solve()
        self.send_blocks([b50], False, force_send=True, reject_reason='bad-diffbits', reconnect=True)

        self.log.info("Reject a block with two coinbase transactions")
        self.move_tip(44)
        self.next_block(51)
        cb2 = create_coinbase(51, script_pubkey=self.v2_spk)
        b51 = self.update_block(51, [cb2])
        self.send_blocks([b51], success=False, reject_reason='bad-cb-multiple', reconnect=True)

        self.log.info("Reject a block with duplicate transactions")
        # Note: txns have to be in the right position in the merkle tree to trigger this error
        self.move_tip(44)
        b52 = self.next_block(52, spend=out[15])
        tx = self.create_tx(b52.vtx[1], 0, 1)
        b52 = self.update_block(52, [tx, tx])
        self.send_blocks([b52], success=False, reject_reason='bad-txns-duplicate', reconnect=True)

        # Test block timestamps
        #  -> b31 (8) -> b33 (9) -> b35 (10) -> b39 (11) -> b42 (12) -> b43 (13) -> b53 (14) -> b55 (15)
        #                                                                                   \-> b54 (15)
        #                                                                        -> b44 (14)\-> b48 ()
        self.move_tip(43)
        b53 = self.next_block(53, spend=out[14])
        self.send_blocks([b53], False)
        self.save_spendable_output()

        self.log.info("Reject a block with timestamp before MedianTimePast")
        b54 = self.next_block(54, spend=out[15])
        b54.nTime = b35.nTime - 1
        b54.solve()
        self.send_blocks([b54], False, force_send=True, reject_reason='time-too-old', reconnect=True)

        # valid timestamp
        self.move_tip(53)
        b55 = self.next_block(55, spend=out[15])
        b55.nTime = b35.nTime
        self.update_block(55, [])
        self.send_blocks([b55], True)
        self.save_spendable_output()

        # The block which was previously rejected because of being "too far(3 hours)" must be accepted 2 hours later.
        # The new block is only 1 hour into future now and we must reorg onto to the new longer chain.
        # The new bestblock b48p is invalidated manually.
        #  -> b31 (8) -> b33 (9) -> b35 (10) -> b39 (11) -> b42 (12) -> b43 (13) -> b53 (14) -> b55 (15)
        #                                                                                   \-> b54 (15)
        #                                                                        -> b44 (14)\-> b48 () -> b48p ()
        self.log.info("Accept a previously rejected future block at a later time")
        node.setmocktime(int(time.time()) + 2*60*60)
        self.move_tip(48)
        self.block_heights[b48.sha256] = self.block_heights[b44.sha256] + 1 # b48 is a parent of b44
        # b48's nTime was rewritten after next_block(), so it re-keyed under a new hash and
        # its congestion record has to move with it — same reason as the height above. The
        # value itself is unchanged: only the header moved, not the body.
        self.block_congestion[b48.sha256] = b48.nCongestion
        b48p = self.next_block("48p")
        self.send_blocks([b48, b48p], success=True) # Reorg to the longer chain
        node.invalidateblock(b48p.hash) # mark b48p as invalid
        node.setmocktime(0)

        # Test Merkle tree malleability
        #
        # -> b42 (12) -> b43 (13) -> b53 (14) -> b55 (15) -> b57p2 (16)
        #                                                \-> b57   (16)
        #                                                \-> b56p2 (16)
        #                                                \-> b56   (16)
        #
        # Merkle tree malleability (CVE-2012-2459): repeating sequences of transactions in a block without
        #                           affecting the merkle root of a block, while still invalidating it.
        #                           See:  src/consensus/merkle.h
        #
        #  b57 has three txns:  coinbase, tx, tx1.  The merkle root computation will duplicate tx.
        #  Result:  OK
        #
        #  b56 copies b57 but duplicates tx1 and does not recalculate the block hash.  So it has a valid merkle
        #  root but duplicate transactions.
        #  Result:  Fails
        #
        #  b57p2 has six transactions in its merkle tree:
        #       - coinbase, tx, tx1, tx2, tx3, tx4
        #  Merkle root calculation will duplicate as necessary.
        #  Result:  OK.
        #
        #  b56p2 copies b57p2 but adds both tx3 and tx4.  The purpose of the test is to make sure the code catches
        #  duplicate txns that are not next to one another with the "bad-txns-duplicate" error (which indicates
        #  that the error was caught early, avoiding a DOS vulnerability.)

        # b57 - a good block with 2 txs, don't submit until end
        self.move_tip(55)
        self.next_block(57)
        tx = self.create_and_sign_transaction(out[16], 1)
        tx1 = self.create_tx(tx, 0, 1)
        b57 = self.update_block(57, [tx, tx1])

        # b56 - copy b57, add a duplicate tx
        self.log.info("Reject a block with a duplicate transaction in the Merkle Tree (but with a valid Merkle Root)")
        self.move_tip(55)
        b56 = copy.deepcopy(b57)
        self.blocks[56] = b56
        assert_equal(len(b56.vtx), 3)
        # Keep b57's header verbatim — see update_block's recompute_congestion note. An
        # attacker mounting CVE-2012-2459 reuses the victim's header; recomputing
        # nCongestion off the larger body would change the hash and dissolve the collision
        # this case exists to test.
        b56 = self.update_block(56, [tx1], recompute_congestion=False)
        assert_equal(b56.hash, b57.hash)
        self.send_blocks([b56], success=False, reject_reason='bad-txns-duplicate', reconnect=True)

        # b57p2 - a good block with 6 tx'es, don't submit until end
        self.move_tip(55)
        self.next_block("57p2")
        tx = self.create_and_sign_transaction(out[16], 1)
        tx1 = self.create_tx(tx, 0, 1)
        tx2 = self.create_tx(tx1, 0, 1)
        tx3 = self.create_tx(tx2, 0, 1)
        tx4 = self.create_tx(tx3, 0, 1)
        b57p2 = self.update_block("57p2", [tx, tx1, tx2, tx3, tx4])

        # b56p2 - copy b57p2, duplicate two non-consecutive tx's
        self.log.info("Reject a block with two duplicate transactions in the Merkle Tree (but with a valid Merkle Root)")
        self.move_tip(55)
        b56p2 = copy.deepcopy(b57p2)
        self.blocks["b56p2"] = b56p2
        assert_equal(b56p2.hash, b57p2.hash)
        assert_equal(len(b56p2.vtx), 6)
        b56p2 = self.update_block("b56p2", [tx3, tx4], recompute_congestion=False)
        self.send_blocks([b56p2], success=False, reject_reason='bad-txns-duplicate', reconnect=True)

        self.move_tip("57p2")
        self.send_blocks([b57p2], True)

        self.move_tip(57)
        self.send_blocks([b57], False)  # The tip is not updated because 57p2 seen first
        self.save_spendable_output()

        # Test a few invalid tx types
        #
        # -> b35 (10) -> b39 (11) -> b42 (12) -> b43 (13) -> b53 (14) -> b55 (15) -> b57 (16) -> b60 ()
        #                                                                                    \-> ??? (17)
        #

        # tx with prevout.n out of range
        self.log.info("Reject a block with a transaction with prevout.n out of range")
        self.move_tip(57)
        self.next_block(58, spend=out[17])
        tx = CTransaction()
        assert len(out[17].vout) < 42
        tx.vin.append(CTxIn(COutPoint(out[17].sha256, 42), CScript([OP_TRUE]), SEQUENCE_FINAL))
        # A witness v2 output (it was an empty script): from block 1 any other output is refused
        # (bad-txns-output-not-pq) before the inputs are looked up.
        tx.vout.append(CTxOut(0, self.v2_spk))
        tx.calc_sha256()
        b58 = self.update_block(58, [tx])
        self.send_blocks([b58], success=False, reject_reason='bad-txns-inputs-missingorspent', reconnect=True)

        # tx with output value > input value
        self.log.info("Reject a block with a transaction with outputs > inputs")
        self.move_tip(57)
        self.next_block(59)
        tx = self.create_and_sign_transaction(out[17], 51 * COIN)
        b59 = self.update_block(59, [tx])
        self.send_blocks([b59], success=False, reject_reason='bad-txns-in-belowout', reconnect=True)

        # reset to good chain
        self.move_tip(57)
        b60 = self.next_block(60)
        self.send_blocks([b60], True)
        self.save_spendable_output()

        # F-726: BIP34 applies to every block above genesis, so every coinbase begins with its own
        # height and no coinbase can duplicate an earlier one: the duplicate-coinbase
        # cases (CVE-2012-1909) are gone. A plain two-block re-org off b57 keeps the chain the later
        # cases build on.
        #
        # -> b57 (16) -> b60 ()
        #            \-> b_reorg_1 () -> b_reorg_2 ()
        #
        self.move_tip(57)
        b_reorg_1 = self.next_block('reorg_1')
        b_reorg_2 = self.next_block('reorg_2')
        self.send_blocks([b_reorg_1, b_reorg_2], success=True)
        # That re-org took b60 off the active chain. reorg_1's coinbase (same height, script and
        # value, no witness in either block) is the same transaction as b60's, so it stays a coin;
        # name it by the block that is now on the active chain.
        assert_equal(b_reorg_1.vtx[0].serialize(), b60.vtx[0].serialize())
        self.spendable_outputs[self.spendable_outputs.index(b60)] = b_reorg_1

        # Test tx.isFinal is properly rejected (not an exhaustive tx.isFinal test, that should be in data-driven transaction tests)
        #
        # -> b_reorg_1 () -> b_reorg_2 ()
        #                                           \-> b62 (18)
        #
        self.log.info("Reject a block with a transaction with a nonfinal locktime")
        self.move_tip('reorg_2')
        self.next_block(62)
        tx = CTransaction()
        tx.nLockTime = 0xffffffff  # this locktime is non-final
        tx.vin.append(CTxIn(COutPoint(out[18].sha256, 0)))  # don't set nSequence
        tx.vout.append(CTxOut(out[18].vout[0].nValue, self.v2_spk))
        assert_greater_than(SEQUENCE_FINAL, tx.vin[0].nSequence)
        self.sign_tx(tx, out[18])
        tx.calc_sha256()
        b62 = self.update_block(62, [tx])
        self.send_blocks([b62], success=False, reject_reason='bad-txns-nonfinal', reconnect=True)

        # Test a non-final coinbase is also rejected
        #
        # -> b_reorg_1 () -> b_reorg_2 ()
        #                                           \-> b63 (-)
        #
        self.log.info("Reject a block with a coinbase transaction with a nonfinal locktime")
        self.move_tip('reorg_2')
        b63 = self.next_block(63)
        b63.vtx[0].nLockTime = 0xffffffff
        b63.vtx[0].vin[0].nSequence = 0xDEADBEEF
        b63.vtx[0].rehash()
        b63 = self.update_block(63, [])
        self.send_blocks([b63], success=False, reject_reason='bad-txns-nonfinal', reconnect=True)

        #  This checks that a block with a bloated VARINT between the block_header and the array of tx such that
        #  the block is > MAX_BLOCK_WEIGHT with the bloated varint, but <= MAX_BLOCK_WEIGHT without the bloated varint,
        #  does not cause a subsequent, identical block with canonical encoding to be rejected.  The test does not
        #  care whether the bloated block is accepted or rejected; it only cares that the second block is accepted.
        #
        #  What matters is that the receiving node should not reject the bloated block, and then reject the canonical
        #  block on the basis that it's the same as an already-rejected block (which would be a consensus failure.)
        #
        #  -> b_reorg_1 () -> b_reorg_2 () -> b64 (18)
        #                                              \
        #                                               b64a (18)
        #  b64a is a bloated block (non-canonical varint)
        #  b64 is a good block (same as b64 but w/ canonical varint)
        #
        self.log.info("Accept a valid block even if a bloated version of the block has previously been sent")
        self.move_tip('reorg_2')
        regular_block = self.next_block("64a", spend=out[18])

        # make it a "broken_block," with non-canonical serialization
        b64a = CBrokenBlock(regular_block)
        b64a.initialize(regular_block)
        self.blocks["64a"] = b64a
        self.tip = b64a
        # use canonical serialization to calculate size. F-726: the canonical block weighs the most
        # a block of two witness v2 spends can without passing MAX_BLOCK_WEIGHT, that is
        # MAX_BLOCK_WEIGHT - 2 (see FULL_BLOCK_WEIGHT_TWO_SPENDS).
        tx = self.filler_tx(regular_block, b64a.vtx[1], MAX_BLOCK_WEIGHT)
        b64a = self.update_block("64a", [tx])
        assert_equal(b64a.get_weight(), FULL_BLOCK_WEIGHT_TWO_SPENDS + 8 * 4)
        self.send_blocks([b64a], success=False, reject_reason='non-canonical ReadCompactSize()')

        # quicksilver-daemon doesn't disconnect us for sending a bloated block, but if we subsequently
        # resend the header message, it won't send us the getdata message again. Just
        # disconnect and reconnect and then call sync_blocks.
        # TODO: improve this test to be less dependent on P2P DOS behaviour.
        node.disconnect_p2ps()
        self.reconnect_p2p()

        self.move_tip('reorg_2')
        b64 = CBlock(b64a)
        b64.vtx = copy.deepcopy(b64a.vtx)
        assert_equal(b64.hash, b64a.hash)
        assert_equal(b64.get_weight(), FULL_BLOCK_WEIGHT_TWO_SPENDS)
        self.blocks[64] = b64
        b64 = self.update_block(64, [])
        self.send_blocks([b64], True)
        self.save_spendable_output()

        # Spend an output created in the block itself
        #
        # -> b_reorg_2 () -> b64 (18) -> b65 (19)
        #
        self.log.info("Accept a block with a transaction spending an output created in the same block")
        self.move_tip(64)
        self.next_block(65)
        tx1 = self.create_and_sign_transaction(out[19], out[19].vout[0].nValue)
        tx2 = self.create_and_sign_transaction(tx1, 0)
        b65 = self.update_block(65, [tx1, tx2])
        self.send_blocks([b65], True)
        self.save_spendable_output()

        # Attempt to spend an output created later in the same block
        #
        # -> b64 (18) -> b65 (19)
        #                        \-> b66 (20)
        self.log.info("Reject a block with a transaction spending an output created later in the same block")
        self.move_tip(65)
        self.next_block(66)
        tx1 = self.create_and_sign_transaction(out[20], out[20].vout[0].nValue)
        tx2 = self.create_and_sign_transaction(tx1, 1)
        b66 = self.update_block(66, [tx2, tx1])
        self.send_blocks([b66], success=False, reject_reason='bad-txns-inputs-missingorspent', reconnect=True)

        # Attempt to double-spend a transaction created in a block
        #
        # -> b64 (18) -> b65 (19)
        #                        \-> b67 (20)
        #
        #
        self.log.info("Reject a block with a transaction double spending a transaction created in the same block")
        self.move_tip(65)
        self.next_block(67)
        tx1 = self.create_and_sign_transaction(out[20], out[20].vout[0].nValue)
        tx2 = self.create_and_sign_transaction(tx1, 1)
        tx3 = self.create_and_sign_transaction(tx1, 2)
        b67 = self.update_block(67, [tx1, tx2, tx3])
        self.send_blocks([b67], success=False, reject_reason='bad-txns-inputs-missingorspent', reconnect=True)

        # More tests of block subsidy
        #
        # -> b64 (18) -> b65 (19) -> b69 (20)
        #                        \-> b68 (20)
        #
        # b68 - coinbase claims one cinnabar above the single tx-PoW mint allowance
        #
        # b69 - coinbase claims the exact single tx-PoW mint allowance
        #       this succeeds.
        #
        self.log.info("Reject a block trying to claim too much subsidy in the coinbase transaction")
        self.move_tip(65)
        self.next_block(68, additional_coinbase_value=SANDBOX_TX_POW_MINT + 1)
        tx = self.create_and_sign_transaction(out[20], out[20].vout[0].nValue)
        b68 = self.update_block(68, [tx])
        self.send_blocks([b68], success=False, reject_reason='bad-cb-amount', reconnect=True)

        self.log.info("Accept a block claiming the correct subsidy in the coinbase transaction")
        self.move_tip(65)
        b69 = self.next_block(69, additional_coinbase_value=SANDBOX_TX_POW_MINT)
        tx = self.create_and_sign_transaction(out[20], out[20].vout[0].nValue)
        self.update_block(69, [tx])
        self.send_blocks([b69], True)
        self.save_spendable_output()

        # Test spending the outpoint of a non-existent transaction
        #
        # -> b65 (19) -> b69 (20)
        #                        \-> b70 (21)
        #
        self.log.info("Reject a block containing a transaction spending from a non-existent input")
        self.move_tip(69)
        self.next_block(70, spend=out[21])
        bogus_tx = CTransaction()
        bogus_tx.sha256 = uint256_from_str(b"23c70ed7c0506e9178fc1a987f40a33946d4ad4c962b5ae3a52546da53af0c5c")
        tx = CTransaction()
        tx.vin.append(CTxIn(COutPoint(bogus_tx.sha256, 0), b"", SEQUENCE_FINAL))
        # A witness v2 output (it was an empty script), as for b58.
        tx.vout.append(CTxOut(1, self.v2_spk))
        b70 = self.update_block(70, [tx])
        self.send_blocks([b70], success=False, reject_reason='bad-txns-inputs-missingorspent', reconnect=True)

        # Test accepting an invalid block which has the same hash as a valid one (via merkle tree tricks)
        #
        #  -> b65 (19) -> b69 (20) -> b72 (21)
        #                          \-> b71 (21)
        #
        # b72 is a good block.
        # b71 is a copy of 72, but re-adds one of its transactions.  However, it has the same hash as b72.
        self.log.info("Reject a block containing a duplicate transaction but with the same Merkle root (Merkle tree malleability")
        self.move_tip(69)
        self.next_block(72)
        tx1 = self.create_and_sign_transaction(out[21], 2)
        tx2 = self.create_and_sign_transaction(tx1, 1)
        b72 = self.update_block(72, [tx1, tx2])  # now tip is 72
        b71 = copy.deepcopy(b72)
        b71.vtx.append(tx2)   # add duplicate tx2
        self.block_heights[b71.sha256] = self.block_heights[b69.sha256] + 1  # b71 builds off b69
        self.blocks[71] = b71

        assert_equal(len(b71.vtx), 4)
        assert_equal(len(b72.vtx), 3)
        assert_equal(b72.sha256, b71.sha256)

        self.move_tip(71)
        self.send_blocks([b71], success=False, reject_reason='bad-txns-duplicate', reconnect=True)

        self.move_tip(72)
        self.send_blocks([b72], True)
        self.save_spendable_output()

        # Extend the chain
        #
        # -> b69 (20) -> b72 (21) -> b75 (22) -> b76 (23)
        #
        # F-726: b73-b76 checked that sigops after a large or invalid script element in a bare
        # output script are counted (b73, b74 rejected with bad-blk-sigops; b75, b76 accepted).
        # Bare output scripts are refused from block 1, so those cases go; b75 and b76 stay as
        # plain blocks spending out[22] and out[23], as the chain below builds on them.
        self.move_tip(72)
        b75 = self.next_block(75, spend=out[22])
        self.send_blocks([b75], True)
        self.save_spendable_output()

        b76 = self.next_block(76, spend=out[23])
        self.send_blocks([b76], True)
        self.save_spendable_output()

        # Test transaction resurrection
        #
        # -> b77 (24) -> b78 (25) -> b79 (26)
        #            \-> b80 (25) -> b81 (26) -> b82 (27)
        #
        #    b78 creates a tx, which is spent in b79. After b82, both should be in relaypool
        #
        #    The tx'es must pass the node's relaypool policy. F-726: they pay the test's witness v2
        #    script and are signed by the node (they were unsigned OP_TRUE spends), and they move
        #    1, 0.9 and 0.8 Hg (were 10, 9 and 8): a coinbase pays at most 5 Hg from block 1
        #    (Curve I).
        self.log.info("Test transaction resurrection during a re-org")
        # F-726: the spends of the blocks the earlier cases re-orged out pay witness v2 outputs
        # now, which relay policy takes (it refused the OP_TRUE ones), so they came back into
        # the relaypool and stay there (this test mines only its own blocks). The checks below
        # compare against that set (they compared against an empty relaypool).
        stale = set(self.nodes[0].getrawrelaypool())
        self.move_tip(76)
        self.next_block(77)
        tx77 = self.create_and_sign_transaction(out[24], 1 * COIN)
        b77 = self.update_block(77, [tx77])
        self.send_blocks([b77], True)
        self.save_spendable_output()

        self.next_block(78)
        tx78 = self.create_tx(tx77, 0, 9 * COIN // 10)
        b78 = self.update_block(78, [tx78])
        self.send_blocks([b78], True)

        self.next_block(79)
        tx79 = self.create_tx(tx78, 0, 8 * COIN // 10)
        b79 = self.update_block(79, [tx79])
        self.send_blocks([b79], True)

        # relaypool should be empty
        assert_equal(set(self.nodes[0].getrawrelaypool()), stale)

        self.move_tip(77)
        b80 = self.next_block(80, spend=out[25])
        self.send_blocks([b80], False, force_send=True)
        self.save_spendable_output()

        b81 = self.next_block(81, spend=out[26])
        self.send_blocks([b81], False, force_send=True)  # other chain is same length
        self.save_spendable_output()

        b82 = self.next_block(82, spend=out[27])
        self.send_blocks([b82], True)  # now this chain is longer, triggers re-org
        self.save_spendable_output()

        # now check that tx78 and tx79 have been put back into the peer's relaypool
        relaypool = self.nodes[0].getrawrelaypool()
        assert_equal(len(relaypool), len(stale) + 2)
        assert_equal(set(relaypool) - stale, {tx78.hash, tx79.hash})
        assert tx78.hash in relaypool
        assert tx79.hash in relaypool

        # Extend the chain
        #
        #  -> b81 (26) -> b82 (27) -> b83 (28)
        #
        # F-726: b83 paid a bare output script with an invalid opcode in a dead branch and spent
        # it. Bare output scripts are refused from block 1, so the case goes; b83 stays as a
        # plain block spending out[28], as the chain below builds on it.
        b83 = self.next_block(83, spend=out[28])
        self.send_blocks([b83], True)
        self.save_spendable_output()

        # Reorg on/off blocks that have OP_RETURN in them (and try to spend them)
        #
        #  -> b81 (26) -> b82 (27) -> b83 (28) -> b84 (29) -> b87 (30) -> b88 (31)
        #                                    \-> b85 (29) -> b86 (30)            \-> b89a (32)
        #
        self.log.info("Test re-orging blocks with OP_RETURN in them")
        self.next_block(84)
        tx1 = self.create_tx(out[29], 0, 0, CScript([OP_RETURN]))
        tx1.vout.append(CTxOut(0, self.v2_spk))
        tx1.vout.append(CTxOut(0, self.v2_spk))
        tx1.vout.append(CTxOut(0, self.v2_spk))
        tx1.vout.append(CTxOut(0, self.v2_spk))
        tx1.calc_sha256()
        prove_tx_pow(tx1, anchor_height=self.current_tx_anchor_height())  # create_tx signed; the outputs grew
        tx1.rehash()
        tx2 = self.create_tx(tx1, 1, 0, CScript([OP_RETURN]))
        tx2.vout.append(CTxOut(0, CScript([OP_RETURN])))
        tx3 = self.create_tx(tx1, 2, 0, CScript([OP_RETURN]))
        tx3.vout.append(CTxOut(0, self.v2_spk))
        tx4 = self.create_tx(tx1, 3, 0, self.v2_spk)
        tx4.vout.append(CTxOut(0, CScript([OP_RETURN])))
        tx5 = self.create_tx(tx1, 4, 0, CScript([OP_RETURN]))

        b84 = self.update_block(84, [tx1, tx2, tx3, tx4, tx5])
        self.send_blocks([b84], True)
        self.save_spendable_output()

        self.move_tip(83)
        b85 = self.next_block(85, spend=out[29])
        self.send_blocks([b85], False)  # other chain is same length

        b86 = self.next_block(86, spend=out[30])
        self.send_blocks([b86], True)

        self.move_tip(84)
        b87 = self.next_block(87, spend=out[30])
        self.send_blocks([b87], False)  # other chain is same length
        self.save_spendable_output()

        b88 = self.next_block(88, spend=out[31])
        self.send_blocks([b88], True)
        self.save_spendable_output()

        # trying to spend the OP_RETURN output is rejected
        self.next_block("89a", spend=out[32])
        tx = self.create_tx(tx1, 0, 0, self.v2_spk)
        b89a = self.update_block("89a", [tx])
        self.send_blocks([b89a], success=False, reject_reason='bad-txns-inputs-missingorspent', reconnect=True)

        # Don't use v2transport for the large reorg, which is too slow with the unoptimized python ChaCha20 implementation
        if self.options.v2transport:
            self.nodes[0].disconnect_p2ps()
            self.helper_peer = self.nodes[0].add_p2p_connection(P2PDataStore(), supports_v2_p2p=False)
        self.log.info("Test a re-org of one week's worth of blocks (1088 blocks)")

        # F-726: each block spends a mature coinbase, and that spend carries the OP_RETURN filler
        # as a second output (the filler was a second transaction spending the first one's
        # bare output; every spend now needs an SLH-DSA signature, about 0.7 s each on the
        # node, and 2,176 of them would add about 25 minutes). The spends are signed ahead on
        # PRESIGN_THREADS worker threads as their coinbases are saved: a NONE|ANYONECANPAY
        # signature covers only the coin and the input, not the outputs or the PoW tail.
        self.move_tip(88)
        LARGE_REORG_SIZE = 1088
        blocks = []
        spend = out[32]
        self.presign(spend)
        for saved in self.spendable_outputs:
            self.presign(saved.vtx[0])
        for i in range(89, LARGE_REORG_SIZE + 89):
            b = self.next_block(i, spend)
            tx = b.vtx[1]
            tx.vout.append(CTxOut(0, CScript([OP_RETURN, b'\x00' * 0x10000])))
            length = 0x10000 + (MAX_BLOCK_WEIGHT - b.get_weight()) // 4
            tx.vout[-1].scriptPubKey = CScript([OP_RETURN, b'\x00' * length])
            prove_tx_pow(tx, anchor_height=self.block_heights[b.hashPrevBlock])
            b = self.update_block(i, [])
            assert_equal(b.get_weight(), FULL_BLOCK_WEIGHT_ONE_SPEND)
            blocks.append(b)
            self.save_spendable_output()
            self.presign(b.vtx[0])
            spend = self.get_spendable_output()
        self.presign_pool.shutdown(cancel_futures=True)
        self.presign_pool = None
        self.presigned.clear()

        self.send_blocks(blocks, True, timeout=2440)
        chain1_tip = i

        # now create alt chain of same length
        self.move_tip(88)
        blocks2 = []
        for i in range(89, LARGE_REORG_SIZE + 89):
            blocks2.append(self.next_block("alt" + str(i)))
        self.send_blocks(blocks2, False, force_send=False)

        # extend alt chain to trigger re-org
        block = self.next_block("alt" + str(chain1_tip + 1))
        self.send_blocks([block], True, timeout=2440)

        # ... and re-org back to the first chain
        self.move_tip(chain1_tip)
        block = self.next_block(chain1_tip + 1)
        self.send_blocks([block], False, force_send=True)
        block = self.next_block(chain1_tip + 2)
        self.send_blocks([block], True, timeout=2440)

        self.log.info("Reject a block with an invalid block header version")
        b_v1 = self.next_block('b_v1', version=1)
        self.send_blocks([b_v1], success=False, force_send=True, reject_reason='bad-version(0x00000001)', reconnect=True)

        self.move_tip(chain1_tip + 2)
        b_cb34 = self.next_block('b_cb34')
        b_cb34.vtx[0].vin[0].scriptSig = b_cb34.vtx[0].vin[0].scriptSig[:-1]
        b_cb34.vtx[0].rehash()
        b_cb34.hashMerkleRoot = b_cb34.calc_merkle_root()
        b_cb34.solve()
        self.send_blocks([b_cb34], success=False, reject_reason='bad-cb-height', reconnect=True)

    # Helper methods
    ################

    def add_transactions_to_block(self, block, tx_list):
        [tx.rehash() for tx in tx_list]
        block.vtx.extend(tx_list)

    def is_coinbase_tx(self, tx):
        return len(tx.vin) == 1 and tx.vin[0].prevout.hash == 0 and tx.vin[0].prevout.n == 0xffffffff

    def current_tx_anchor_height(self):
        return self.block_heights[self.tip.hashPrevBlock]

    # this is a little handier to use than the version in blocktools.py
    # F-726: the output and the change pay the test's witness v2 script (they were bare OP_TRUE
    # scripts), and the input is signed, as every coin is witness v2.
    def create_tx(self, spend_tx, n, value, output_script=None):
        if output_script is None:
            output_script = self.v2_spk
        tx = create_tx_with_script(spend_tx, n, amount=value, output_script=output_script)
        change = spend_tx.vout[n].nValue - value
        if change > 0:
            tx.vout.append(CTxOut(change, self.v2_spk))
        self.sign_inputs(tx, spend_tx)
        prove_tx_pow(tx, anchor_height=self.current_tx_anchor_height())
        return tx

    def sign_inputs(self, tx, spend_tx):
        """Sign every input of tx that spends one of spend_tx's witness v2 outputs."""
        values = []
        for txin in tx.vin:
            n = txin.prevout.n
            ours = txin.prevout.hash == spend_tx.sha256 and n < len(spend_tx.vout) and spend_tx.vout[n].scriptPubKey == self.v2_spk
            values.append(spend_tx.vout[n].nValue if ours else None)
        while len(tx.wit.vtxinwit) < len(tx.vin):
            tx.wit.vtxinwit.append(CTxInWitness())
        todo = []
        for i, value in enumerate(values):
            if value is None:
                continue
            key = self.presign_key(tx, i, value)
            future = self.presigned.pop(key, None)
            if future is not None:
                tx.wit.vtxinwit[i].scriptWitness.stack = future.result()
            else:
                todo.append(i)
        if todo:
            self.signer.sign_tx(tx, spend_values=[values[i] if i in todo else None for i in range(len(tx.vin))])

    @staticmethod
    def presign_key(tx, i, value):
        txin = tx.vin[i]
        return (txin.prevout.hash, txin.prevout.n, txin.nSequence, tx.version, tx.nLockTime, value)

    def presign(self, spend_tx, n=0):
        """Sign, on a worker thread, a later create_tx spend of spend_tx's output n (its default
        nSequence, version and nLockTime): a NONE|ANYONECANPAY signature covers only those, the
        outpoint and the value."""
        if self.presign_pool is None:
            local = threading.local()
            node = self.nodes[0]
            # One signer, on its own RPC connection, per thread. Made here, one at a time: a
            # MiniVault scans the UTXO set when made, and the node runs one scan at a time.
            signers = queue.Queue()
            for _ in range(PRESIGN_THREADS):
                signers.put(MiniVault(get_rpc_proxy(node.url, node.index, timeout=node.rpc_timeout),
                                      mode=MiniVaultMode.ADDRESS_SLHDSA, tag_name="feature_block"))

            def init():
                local.signer = signers.get()

            def sign(skeleton, value):
                local.signer.sign_tx(skeleton, spend_values=[value])
                return list(skeleton.wit.vtxinwit[0].scriptWitness.stack)

            self.presign_pool = ThreadPoolExecutor(max_workers=PRESIGN_THREADS, initializer=init)
            self._presign_fn = sign
        skeleton = create_tx_with_script(spend_tx, n, amount=spend_tx.vout[n].nValue, output_script=self.v2_spk)
        key = self.presign_key(skeleton, 0, spend_tx.vout[n].nValue)
        if key not in self.presigned:
            self.presigned[key] = self.presign_pool.submit(self._presign_fn, skeleton, spend_tx.vout[n].nValue)

    # sign a transaction, using the key we know about
    # this signs the inputs of tx that spend spend_tx's (witness v2) outputs, then proves it
    def sign_tx(self, tx, spend_tx):
        self.sign_inputs(tx, spend_tx)
        prove_tx_pow(tx, anchor_height=self.current_tx_anchor_height())

    def create_and_sign_transaction(self, spend_tx, value, output_script=None):
        tx = self.create_tx(spend_tx, 0, value, output_script=output_script)
        tx.rehash()
        return tx

    def commit_witness(self, block):
        """Re-derive the coinbase's witness commitment: present when a transaction in the block
        carries a witness (every spend does from block 1, F-726), else absent."""
        coinbase = block.vtx[0]
        coinbase.vout = [o for o in coinbase.vout if not is_witness_commitment(o)]
        coinbase.wit.vtxinwit = []
        if any(not tx.wit.is_null() for tx in block.vtx[1:]):
            add_witness_commitment(block)
        else:
            coinbase.rehash()
            block.hashMerkleRoot = block.calc_merkle_root()
            block.rehash()

    def filler_tx(self, block, spend_tx, target_weight):
        """A transaction spending spend_tx's output 0 into one OP_RETURN output (it was a bare
        script) sized so that block plus it weighs as much as possible without passing
        target_weight. The block's weight is linear in the filler's length once its push is a
        PUSHDATA4 (over 65,535 bytes), so one trial block fixes the length."""
        def make(length):
            tx = CTransaction()
            tx.vin.append(CTxIn(COutPoint(spend_tx.sha256, 0)))
            tx.vout.append(CTxOut(spend_tx.vout[0].nValue, CScript([OP_RETURN, b'\x00' * length])))
            self.sign_inputs(tx, spend_tx)
            prove_tx_pow(tx, anchor_height=self.block_heights[block.hashPrevBlock])
            return tx

        trial_length = 0x10000
        tx = make(trial_length)
        trial = CBlock(block)
        trial.vtx = copy.deepcopy(block.vtx) + [tx]
        self.commit_witness(trial)
        length = trial_length + (target_weight - trial.get_weight()) // 4
        tx.vout[0].scriptPubKey = CScript([OP_RETURN, b'\x00' * length])
        prove_tx_pow(tx, anchor_height=self.block_heights[block.hashPrevBlock])
        return tx

    def next_block(self, number, spend=None, additional_coinbase_value=0, *, script=None, version=4):
        if script is None:
            script = self.v2_spk
        if self.tip is None:
            base_block_hash = self.genesis_hash
            block_time = int(time.time()) + 1
        else:
            base_block_hash = self.tip.sha256
            block_time = self.tip.nTime + 1
        # First create the coinbase
        height = self.block_heights[base_block_hash] + 1
        coinbase = create_coinbase(height, script_pubkey=self.v2_spk)
        coinbase.vout[0].nValue += additional_coinbase_value
        coinbase.rehash()
        prev_congestion = self.block_congestion[base_block_hash]
        if spend is None:
            block = create_block(base_block_hash, coinbase, block_time, version=version,
                                 prev_congestion=prev_congestion)
        else:
            tx = self.create_tx(spend, 0, spend.vout[0].nValue, output_script=script)
            # F-726: a zero-value OP_RETURN tag makes every spend built here a new transaction.
            # The txid leaves the (deterministic) SLH-DSA signature out, so two spends of one coin
            # were otherwise the same transaction: b3's spend of out[1] would be b2's, still on
            # the active chain, and b17/b18 (spends of "a re-org'ed out tx") would be valid. The
            # random legacy ECDSA signature in the txid used to tell them apart. create_tx has
            # signed (NONE|ANYONECANPAY leaves the outputs out); prove again with the tag.
            self.spend_tag += 1
            tx.vout.append(CTxOut(0, CScript([OP_RETURN, self.spend_tag.to_bytes(4, 'little')])))
            prove_tx_pow(tx, anchor_height=height - 1)
            block = create_block(base_block_hash, coinbase, block_time, version=version, txlist=[tx],
                                 prev_congestion=prev_congestion)
            # The spend carries a witness: commit to it, and re-derive the congestion multiplier
            # from the weight with the commitment.
            self.commit_witness(block)
            block.nCongestion = next_congestion_multiplier(prev_congestion, block.get_weight())
        # Block is created. Find a valid nonce.
        block.solve()
        # F-726: the node's SLH-DSA signatures are deterministic, and the txid leaves them out, so
        # two blocks built alike on one parent (b2 and b3, say: same coinbase, same spend, same
        # time) are now the same block; the random legacy ECDSA signature in the txid made them
        # differ. Move such a block's time on by a second until it is new.
        while block.sha256 in self.block_heights:
            block.nTime += 1
            block.solve()
        self.tip = block
        self.block_heights[block.sha256] = height
        self.block_congestion[block.sha256] = block.nCongestion
        assert number not in self.blocks
        self.blocks[number] = block
        return block

    # save the current tip so it can be spent by a later block
    def save_spendable_output(self):
        self.log.debug(f"saving spendable output {self.tip.vtx[0]}")
        self.spendable_outputs.append(self.tip)

    # get an output that we previously marked as spendable
    def get_spendable_output(self):
        self.log.debug(f"getting spendable output {self.spendable_outputs[0].vtx[0]}")
        return self.spendable_outputs.pop(0).vtx[0]

    # move the tip back to a previous block
    def move_tip(self, number):
        self.tip = self.blocks[number]

    # adds transactions to the block and updates state
    def update_block(self, block_number, new_transactions, *, recompute_congestion=True):
        """Add transactions to a block and re-derive the body-dependent header fields.

        recompute_congestion=False models an ATTACKER who reuses a victim block's header
        verbatim (the CVE-2012-2459 merkle-malleability shape): recomputing nCongestion
        would change the header, and the whole point of those cases is that the malleated
        block collides with a valid block's hash.
        """
        block = self.blocks[block_number]
        anchor_height = self.block_heights[block.hashPrevBlock]
        for tx in new_transactions:
            if not self.is_coinbase_tx(tx):
                prove_tx_pow(tx, anchor_height=anchor_height)
        self.add_transactions_to_block(block, new_transactions)
        old_sha256 = block.sha256
        self.commit_witness(block)
        block.hashMerkleRoot = block.calc_merkle_root()
        # The added transactions changed the weight, so the multiplier the parent implies
        # changed with it — the same re-derivation node::RegenerateCommitments does on the
        # C++ side. Must happen BEFORE solve(): nCongestion is inside the pre-pow.
        if recompute_congestion:
            block.nCongestion = next_congestion_multiplier(
                self.block_congestion[block.hashPrevBlock], block.get_weight())
        block.solve()
        # Update the internal state just like in next_block
        self.tip = block
        if block.sha256 != old_sha256:
            self.block_heights[block.sha256] = self.block_heights[old_sha256]
            del self.block_heights[old_sha256]
            self.block_congestion.pop(old_sha256, None)
        self.block_congestion[block.sha256] = block.nCongestion
        self.blocks[block_number] = block
        return block

    def bootstrap_p2p(self, timeout=10):
        """Add a P2P connection to the node.

        Helper to connect and wait for version handshake."""
        self.helper_peer = self.nodes[0].add_p2p_connection(P2PDataStore())
        # We need to wait for the initial getheaders from the peer before we
        # start populating our blockstore. If we don't, then we may run ahead
        # to the next subtest before we receive the getheaders. We'd then send
        # an INV for the next block and receive two getheaders - one for the
        # IBD and one for the INV. We'd respond to both and could get
        # unexpectedly disconnected if the DoS score for that error is 50.
        self.helper_peer.wait_for_getheaders(timeout=timeout)

    def reconnect_p2p(self, timeout=60):
        """Tear down and bootstrap the P2P connection to the node.

        The node gets disconnected several times in this test. This helper
        method reconnects the p2p and restarts the network thread."""
        self.nodes[0].disconnect_p2ps()
        self.bootstrap_p2p(timeout=timeout)

    def send_blocks(self, blocks, success=True, reject_reason=None, force_send=False, reconnect=False, timeout=960):
        """Sends blocks to test node. Syncs and verifies that tip has advanced to most recent block.

        Call with success = False if the tip shouldn't advance to the most recent block."""
        self.helper_peer.send_blocks_and_test(blocks, self.nodes[0], success=success, reject_reason=reject_reason, force_send=force_send, timeout=timeout, expect_disconnect=reconnect)

        if reconnect:
            self.reconnect_p2p(timeout=timeout)


if __name__ == '__main__':
    FullBlockTest(__file__).main()
