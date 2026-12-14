#!/usr/bin/env python3
# Copyright (c) 2017-2021 The Bitcoin Core developers
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Tests NODE_NETWORK_LIMITED.

Tests that a node configured with -prune=550 signals NODE_NETWORK_LIMITED correctly
and that it responds to getdata requests for blocks correctly:
    - send a block within 2016 + 2 of the tip
    - disconnect peers who request blocks older than that.

A requester asks a limited peer for blocks within the same 2016 of that peer's tip (F-703)."""
from test_framework.messages import (
    CInv,
    MSG_BLOCK,
    NODE_NETWORK_LIMITED,
    NODE_P2P_V2,
    NODE_WITNESS,
    msg_getdata,
)
from test_framework.p2p import P2PInterface
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
    try_rpc
)

# Depth a NODE_NETWORK_LIMITED node serves, and within which we request blocks from a limited
# peer (net_processing.cpp NODE_NETWORK_LIMITED_MIN_BLOCKS, F-703).
NODE_NETWORK_LIMITED_MIN_BLOCKS = 2016
# Both sides allow two blocks for races.
LIMIT_BUFFER = 2
# How far past its last block in common with a peer a node downloads (net_processing.cpp).
BLOCK_DOWNLOAD_WINDOW = 1024
# Most headers in one headers message (net_processing.h).
MAX_HEADERS_RESULTS = 2000

class P2PIgnoreInv(P2PInterface):
    firstAddrnServices = 0
    def on_inv(self, message):
        # The node will send us invs for other blocks. Ignore them.
        pass
    def on_addr(self, message):
        self.firstAddrnServices = message.addrs[0].nServices
    def wait_for_addr(self, timeout=5):
        test_function = lambda: self.last_message.get("addr")
        self.wait_until(test_function, timeout=timeout)
    def send_getdata_for_block(self, blockhash):
        getdata_request = msg_getdata()
        getdata_request.inv.append(CInv(MSG_BLOCK, int(blockhash, 16)))
        self.send_message(getdata_request)

class NodeNetworkLimitedTest(QuicksilverTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.extra_args = [['-prune=550'], [], []]

    def disconnect_all(self):
        self.disconnect_nodes(0, 1)
        self.disconnect_nodes(0, 2)
        self.disconnect_nodes(1, 2)

    def setup_network(self):
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_nodes()

    def test_avoid_requesting_historical_blocks(self):
        self.log.info("Test full node does not request blocks beyond the limited peer threshold")
        pruned_node = self.nodes[0]
        miner = self.nodes[1]
        full_node = self.nodes[2]

        # Connect and generate block to ensure IBD=false
        self.connect_nodes(1, 0)
        self.connect_nodes(1, 2)
        self.generate(miner, 1)

        # Verify peers are out of IBD
        for node in self.nodes:
            assert not node.getblockchaininfo()['initialblockdownload']

        # Isolate full_node (the node will remain out of IBD)
        full_node.setnetworkactive(False)
        self.wait_until(lambda: len(full_node.getpeerinfo()) == 0)

        # Mine blocks and sync the pruned node. Surpass the request threshold.
        # Blocks deeper than the threshold are considered "historical blocks".
        num_historial_blocks = 12
        self.generate(miner, NODE_NETWORK_LIMITED_MIN_BLOCKS + num_historial_blocks, sync_fun=self.no_op)
        self.sync_blocks([miner, pruned_node])

        # Give full_node every header first, as its other peers would. The case where it meets
        # the limited peer with no headers is test_far_behind_meets_limited_peer_cold.
        start_height_full_node = full_node.getblockcount()
        for height in range(start_height_full_node + 1, pruned_node.getblockcount() + 1):
            full_node.submitheader(pruned_node.getblockheader(pruned_node.getblockhash(height), False))

        # Connect full_node to prune_node and check peers don't disconnect right away.
        # (they would disconnect if full_node, which is chain-wise behind, requested blocks
        # older than NODE_NETWORK_LIMITED_MIN_BLOCKS)
        full_node.setnetworkactive(True)
        self.connect_nodes(2, 0)
        assert_equal(len(full_node.getpeerinfo()), 1)

        # Wait until the full_node is headers-wise sync
        best_block_hash = pruned_node.getbestblockhash()
        default_value = {'status': ''}  # No status
        self.wait_until(lambda: next(filter(lambda x: x['hash'] == best_block_hash, full_node.getchaintips()), default_value)['status'] == "headers-only")

        # Now, since the node aims to download a window of 1024 blocks,
        # ensure it requests the blocks below the threshold only (with a
        # 2-block buffer). And also, ensure it does not request any
        # historical block. The 2016-block request depth is deeper than the
        # download window, and the window cannot move past the historical
        # blocks it never gets, so it fetches only what lies in both: the
        # blocks above the threshold up to the window's end.
        tip_height = pruned_node.getblockcount()
        window_end = start_height_full_node + BLOCK_DOWNLOAD_WINDOW
        assert tip_height - (NODE_NETWORK_LIMITED_MIN_BLOCKS - LIMIT_BUFFER) < window_end < tip_height
        # Prevent races by waiting for the last block of the window to arrive first
        self.wait_until(lambda: not try_rpc(-1, "Block not available (not fully downloaded)", full_node.getblock, pruned_node.getblockhash(window_end)))
        for height in range(start_height_full_node + 1, tip_height + 1):
            if height <= tip_height - (NODE_NETWORK_LIMITED_MIN_BLOCKS - LIMIT_BUFFER) or height > window_end:
                assert_raises_rpc_error(-1, "Block not available (not fully downloaded)", full_node.getblock, pruned_node.getblockhash(height))
            else:
                full_node.getblock(pruned_node.getblockhash(height))  # just assert it does not throw an exception

        # The pruned node was never asked for a block it refuses, so it is still connected.
        assert_equal(len(full_node.getpeerinfo()), 1)

        # Lastly, ensure the full_node is not sync and verify it can get synced by
        # establishing a connection with another full node capable of providing them.
        assert_equal(full_node.getblockcount(), start_height_full_node)
        self.connect_nodes(2, 1)
        self.sync_blocks([miner, full_node])

    def test_far_behind_meets_limited_peer_cold(self):
        self.log.info("Test a node more than one headers message behind, meeting only a limited peer, is not disconnected")
        pruned_node = self.nodes[0]
        miner = self.nodes[1]
        full_node = self.nodes[2]

        # full_node is out of IBD and will stay so (the IBD latch).
        assert not full_node.getblockchaininfo()['initialblockdownload']
        full_node.setnetworkactive(False)
        self.wait_until(lambda: len(full_node.getpeerinfo()) == 0)

        # Put full_node further behind than one headers message (2000) carries, and further
        # than the depth the pruned node serves. No headers reach it beforehand: the pruned
        # node is the first and only peer it meets (F-703).
        gap = 2100
        start_height_full_node = full_node.getblockcount()
        self.generate(miner, gap, sync_fun=self.no_op)
        self.sync_blocks([miner, pruned_node])
        tip_height = pruned_node.getblockcount()
        assert_equal(tip_height, start_height_full_node + gap)
        # More headers than one message carries, and the first block it lacks is deeper than
        # the pruned node serves.
        assert gap > MAX_HEADERS_RESULTS
        assert tip_height - (start_height_full_node + 1) > NODE_NETWORK_LIMITED_MIN_BLOCKS + LIMIT_BUFFER

        full_node.setnetworkactive(True)
        self.connect_nodes(2, 0)
        assert_equal(len(full_node.getpeerinfo()), 1)

        # Wait for the whole header chain, or for the pruned node to drop us.
        best_block_hash = pruned_node.getbestblockhash()
        default_value = {'status': ''}  # No status
        self.wait_until(lambda: len(full_node.getpeerinfo()) == 0 or next(filter(lambda x: x['hash'] == best_block_hash, full_node.getchaintips()), default_value)['status'] == "headers-only")
        # The first headers message left full_node's view of the pruned node's tip 2000 blocks
        # high; asking for blocks from that view gets it disconnected.
        assert_equal(len(full_node.getpeerinfo()), 1)

        # Once the headers are complete, it fetches only blocks the pruned node serves.
        window_end = start_height_full_node + BLOCK_DOWNLOAD_WINDOW
        assert tip_height - (NODE_NETWORK_LIMITED_MIN_BLOCKS - LIMIT_BUFFER) < window_end < tip_height
        self.wait_until(lambda: not try_rpc(-1, "Block not available (not fully downloaded)", full_node.getblock, pruned_node.getblockhash(window_end)))
        for height in range(start_height_full_node + 1, tip_height + 1):
            if height <= tip_height - (NODE_NETWORK_LIMITED_MIN_BLOCKS - LIMIT_BUFFER) or height > window_end:
                assert_raises_rpc_error(-1, "Block not available (not fully downloaded)", full_node.getblock, pruned_node.getblockhash(height))
            else:
                full_node.getblock(pruned_node.getblockhash(height))

        # With only the limited peer it stalls, still connected, rather than being dropped.
        assert_equal(len(full_node.getpeerinfo()), 1)
        assert_equal(full_node.getblockcount(), start_height_full_node)

        # A full peer lets it finish.
        self.connect_nodes(2, 1)
        self.sync_blocks([miner, full_node])

    def run_test(self):
        node = self.nodes[0].add_p2p_connection(P2PIgnoreInv())

        expected_services = NODE_WITNESS | NODE_NETWORK_LIMITED
        if self.options.v2transport:
            expected_services |= NODE_P2P_V2

        self.log.info("Check that node has signalled expected services.")
        assert_equal(node.nServices, expected_services)

        self.log.info("Check that the localservices is as expected.")
        assert_equal(int(self.nodes[0].getnetworkinfo()['localservices'], 16), expected_services)

        self.log.info("Mine enough blocks to reach the NODE_NETWORK_LIMITED range.")
        self.connect_nodes(0, 1)
        # blocks[i] is at height i + 1; the tip is at height len(blocks).
        num_blocks = NODE_NETWORK_LIMITED_MIN_BLOCKS + LIMIT_BUFFER + 2
        blocks = self.generate(self.nodes[1], num_blocks, sync_fun=lambda: self.sync_blocks([self.nodes[0], self.nodes[1]]))
        tip_height = len(blocks)

        def block_at_depth(depth):
            return blocks[tip_height - depth - 1]

        self.log.info("A block 290 deep (the base-version serving limit, 288+2) is served.")
        node.send_getdata_for_block(block_at_depth(290))
        node.wait_for_block(int(block_at_depth(290), 16), timeout=3)

        self.log.info("A block 2016 deep is served.")
        node.send_getdata_for_block(block_at_depth(NODE_NETWORK_LIMITED_MIN_BLOCKS))
        node.wait_for_block(int(block_at_depth(NODE_NETWORK_LIMITED_MIN_BLOCKS), 16), timeout=3)

        self.log.info("Make sure we can max retrieve block at tip-2018 (2016+2).")
        node.send_getdata_for_block(blocks[1])  # last block in valid range
        assert_equal(blocks[1], block_at_depth(NODE_NETWORK_LIMITED_MIN_BLOCKS + LIMIT_BUFFER))
        node.wait_for_block(int(blocks[1], 16), timeout=3)

        self.log.info("Requesting block at height 1 (tip-2019) must fail (ignored).")
        node.send_getdata_for_block(blocks[0])  # first block outside of the 2016+2 limit
        node.wait_for_disconnect(timeout=5)
        self.nodes[0].disconnect_p2ps()

        # connect unsynced node 2 with pruned NODE_NETWORK_LIMITED peer
        # because node 2 is in IBD and node 0 is a NODE_NETWORK_LIMITED peer, sync must not be possible
        self.connect_nodes(0, 2)
        try:
            self.sync_blocks([self.nodes[0], self.nodes[2]], timeout=5)
        except Exception:
            pass
        # node2 must remain at height 0
        assert_equal(self.nodes[2].getblockheader(self.nodes[2].getbestblockhash())['height'], 0)

        # now connect also to node 1 (non pruned)
        self.connect_nodes(1, 2)

        # sync must be possible
        self.sync_blocks()

        # disconnect all peers
        self.disconnect_all()

        # mine 10 blocks on node 0 (pruned node)
        self.generate(self.nodes[0], 10, sync_fun=self.no_op)

        # connect node1 (non pruned) with node0 (pruned) and check if the can sync
        self.connect_nodes(0, 1)

        # sync must be possible, node 1 is no longer in IBD and should therefore connect to node 0 (NODE_NETWORK_LIMITED)
        self.sync_blocks([self.nodes[0], self.nodes[1]])

        self.test_avoid_requesting_historical_blocks()
        self.test_far_behind_meets_limited_peer_cold()

if __name__ == '__main__':
    NodeNetworkLimitedTest(__file__).main()
