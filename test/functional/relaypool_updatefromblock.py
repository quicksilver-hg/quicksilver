#!/usr/bin/env python3
# Copyright (c) 2020-2022 The Bitcoin Core developers
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test relaypool descendants/ancestors information update.

Test relaypool update of transaction descendants/ancestors information (count, size)
when transactions have been re-added from a disconnected block to the relaypool.
"""
import time

from test_framework.blocktools import MAX_STANDARD_TX_WEIGHT
from test_framework.messages import WITNESS_SCALE_FACTOR, ser_compact_size
from test_framework.slhdsa import SIGNATURE_SIZE
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.util import assert_equal, assert_greater_than
from test_framework.vault import MiniVault

# The test's relay pool limits (its -limit* arguments): the ancestor size bounds the whole tournament,
# since a disconnected block's transactions are re-added only while each one's ancestors stay within
# the ancestor count and size limits; the default descendant count (25) bounds a batch in the pool.
LIMIT_ANCESTOR_COUNT = 100
LIMIT_ANCESTOR_SIZE_KVB = 1000
LIMIT_DESCENDANT_SIZE_KVB = 1000
DEFAULT_DESCENDANT_LIMIT = 25
# The order of the tournament before the post-quantum chain (owner ruling 2026-12-21: the largest one
# that fits the limits, computed from the sizes below).
MAX_TOURNAMENT_SIZE = 100

# F-726: the weight of a MiniVault transaction, every input a witness v2 spend and every output a
# witness v2 script. Not witness: version and locktime (8), the PoW tail (anchor height 4, nonce 4,
# 42 cycle edges 168), the input and output counts; per input an outpoint (36), an empty scriptSig (1)
# and nSequence (4); per output a value (8) and a 34-byte script with its length byte (35).
# Witness: the marker and flag (2), and per input a one-element stack holding the SLH-DSA signature
# and its hash-type byte.
INPUT_WITNESS_BYTES = 1 + len(ser_compact_size(SIGNATURE_SIZE + 1)) + SIGNATURE_SIZE + 1


def minivault_tx_vsize(n_in, n_out):
    base = 4 + 4 + 176 + len(ser_compact_size(n_in)) + len(ser_compact_size(n_out)) + 41 * n_in + 43 * n_out
    weight = base * WITNESS_SCALE_FACTOR + 2 + INPUT_WITNESS_BYTES * n_in
    return -(-weight // WITNESS_SCALE_FACTOR), weight


def tournament_shape(size):
    """(inputs, outputs) of each transaction of the tournament of order size (see transaction_graph_test)."""
    return [(max(k, 1), size - k - 1 if k + 1 < size else 1) for k in range(size)]


def tournament_fits(size):
    shape = [minivault_tx_vsize(n_in, n_out) for n_in, n_out in tournament_shape(size)]
    return (size <= LIMIT_ANCESTOR_COUNT and
            max(weight for _, weight in shape) <= MAX_STANDARD_TX_WEIGHT and
            sum(vsize for vsize, _ in shape) <= LIMIT_ANCESTOR_SIZE_KVB * 1000 and
            sum(vsize for vsize, _ in shape[:DEFAULT_DESCENDANT_LIMIT]) <= LIMIT_DESCENDANT_SIZE_KVB * 1000)


# The largest tournament that fits (31 with witness v2 spends of about 2,006 vB an input).
TOURNAMENT_SIZE = max(size for size in range(1, MAX_TOURNAMENT_SIZE + 1) if tournament_fits(size))


class RelayPoolUpdateFromBlockTest(QuicksilverTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.extra_args = [[f'-limitdescendantsize={LIMIT_DESCENDANT_SIZE_KVB}', f'-limitancestorsize={LIMIT_ANCESTOR_SIZE_KVB}',
                            f'-limitancestorcount={LIMIT_ANCESTOR_COUNT}', '-txpownocycle=1']]

    def transaction_graph_test(self, size, n_tx_to_mine=None):
        """Create an acyclic tournament (a type of directed graph) of transactions and use it for testing.

        Keyword arguments:
        size -- the order N of the tournament which is equal to the number of the created transactions
        n_tx_to_mine -- the number of transaction that should be mined into a block

        If all of the N created transactions tx[0]..tx[N-1] reside in the relaypool,
        the following holds:
            the tx[K] transaction:
            - has N-K descendants (including this one), and
            - has K+1 ancestors (including this one)

        More details: https://en.wikipedia.org/wiki/Tournament_(graph_theory)
        """
        vault = MiniVault(self.nodes[0])
        first_block_hash = ''
        tx_id = []
        tx_size = []
        self.log.info('Creating {} transactions...'.format(size))
        for i in range(0, size):
            self.log.debug('Preparing transaction #{}...'.format(i))
            # Prepare inputs.
            if i == 0:
                inputs = [vault.get_utxo()]  # let MiniVault provide a start UTXO
            else:
                inputs = []
                for j, tx in enumerate(tx_id[0:i]):
                    # Transaction tx[K] is a child of each of previous transactions tx[0]..tx[K-1] at their output K-1.
                    vout = i - j - 1
                    inputs.append(vault.get_utxo(txid=tx_id[j], vout=vout))

            # Prepare outputs.
            tx_count = i + 1
            if tx_count < size:
                # Transaction tx[K] is an ancestor of each of subsequent transactions tx[K+1]..tx[N-1].
                n_outputs = size - tx_count
            else:
                n_outputs = 1

            # Create a new transaction.
            new_tx = vault.send_self_transfer_multi(
                from_node=self.nodes[0],
                utxos_to_spend=inputs,
                num_outputs=n_outputs,
            )
            tx_id.append(new_tx['txid'])
            tx_size.append(new_tx['tx'].get_vsize())
            # The size computed for the tournament is the transaction's real size.
            assert_equal(tx_size[-1], minivault_tx_vsize(len(inputs), n_outputs)[0])

            if tx_count in n_tx_to_mine:
                # The created transactions are mined into blocks by batches.
                self.log.info('The batch of {} transactions has been accepted into the relaypool.'.format(len(self.nodes[0].getrawrelaypool())))
                block_hash = self.generate(self.nodes[0], 1)[0]
                if not first_block_hash:
                    first_block_hash = block_hash
                assert_equal(len(self.nodes[0].getrawrelaypool()), 0)
                self.log.info('All of the transactions from the current batch have been mined into a block.')
            elif tx_count == size:
                # At the end all of the mined blocks are invalidated, and all of the created
                # transactions should be re-added from disconnected blocks to the relaypool.
                self.log.info('The last batch of {} transactions has been accepted into the relaypool.'.format(len(self.nodes[0].getrawrelaypool())))
                start = time.time()
                self.nodes[0].invalidateblock(first_block_hash)
                end = time.time()
                assert_equal(len(self.nodes[0].getrawrelaypool()), size)
                self.log.info('All of the recently mined transactions have been re-added into the relaypool in {} seconds.'.format(end - start))

        self.log.info('Checking descendants/ancestors properties of all of the in-relaypool transactions...')
        for k, tx in enumerate(tx_id):
            self.log.debug('Check transaction #{}.'.format(k))
            entry = self.nodes[0].getrelaypoolentry(tx)
            assert_equal(entry['descendantcount'], size - k)
            assert_equal(entry['descendantsize'], sum(tx_size[k:size]))
            assert_equal(entry['ancestorcount'], k + 1)
            assert_equal(entry['ancestorsize'], sum(tx_size[0:(k + 1)]))

    def run_test(self):
        # F-726, owner ruling 2026-12-21: the tournament is the largest that fits the relay pool limits
        # (it was of order 100). A witness v2 input weighs about 2,006 vB (a P2WPKH-era one under
        # 100), so order 100 would make transactions over MAX_STANDARD_TX_WEIGHT and a tournament far
        # over the ancestor size limit.
        size = TOURNAMENT_SIZE
        self.log.info(f'Tournament of order {size}')
        assert tournament_fits(size)
        # Close to the limits: one order more no longer fits, and the whole tournament (the last
        # transaction's ancestor size once every block is disconnected) fills over 95% of the
        # ancestor size limit.
        assert not tournament_fits(size + 1)
        total = sum(minivault_tx_vsize(n_in, n_out)[0] for n_in, n_out in tournament_shape(size))
        assert_greater_than(total, LIMIT_ANCESTOR_SIZE_KVB * 1000 * 95 // 100)
        # Use batch size limited by DEFAULT_DESCENDANT_LIMIT = 25 to not fire "too many descendants" error.
        self.transaction_graph_test(size=size, n_tx_to_mine=list(range(DEFAULT_DESCENDANT_LIMIT, size, DEFAULT_DESCENDANT_LIMIT)))


if __name__ == '__main__':
    RelayPoolUpdateFromBlockTest(__file__).main()
