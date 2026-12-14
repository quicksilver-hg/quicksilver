#!/usr/bin/env python3
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Curve I (F-724) on sandbox with -testactivationheight=pqfork@F.

Before F the subsidy is the bootstrap ramp; from F it is the lower of the ramp and a geometric
fall from 5 Hg at F to the 1 Hg tail at the end of bootstrap (height 150 on sandbox). Checks:
- every coinbase across F and the end of bootstrap claims exactly the reference subsidy;
- a coinbase claiming more than the new subsidy is rejected after F, while the same amount is
  accepted before F;
- the per-transaction mint is added on top of the new subsidy, unchanged.
"""
from decimal import Decimal

from test_framework.blocktools import (
    SANDBOX_BOOTSTRAP_BLOCKS,
    add_witness_commitment,
    create_coinbase,
    quicksilver_sandbox_subsidy_sats,
)
from test_framework.cuckatoo import proof_hash_int, solve_trivial
from test_framework.messages import COIN, CBlock
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.util import assert_equal

FORK_HEIGHT = 105


def subsidy(height):
    return quicksilver_sandbox_subsidy_sats(height, pq_fork_height=FORK_HEIGHT)


class QuicksilverCurveITest(QuicksilverTestFramework):
    def add_options(self, parser):
        self.add_vault_options(parser)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[f"-testactivationheight=pqfork@{FORK_HEIGHT}"]]

    def block_claiming(self, value):
        """A solved block on the current tip whose coinbase claims `value` cinnabar."""
        tmpl = self.nodes[0].getblocktemplate({"rules": ["segwit"]})
        assert_equal(tmpl["transactions"], [])
        block = CBlock()
        block.nVersion = tmpl["version"]
        block.hashPrevBlock = int(tmpl["previousblockhash"], 16)
        block.nTime = tmpl["curtime"]
        block.nBits = int(tmpl["bits"], 16)
        block.nCongestion = tmpl["congestion"]
        block.nNonce = 0
        # OP_RETURN: from the fork a coinbase may pay only witness v2 or OP_RETURN (D8).
        coinbase = create_coinbase(tmpl["height"], script_pubkey=bytes.fromhex("6a"))
        coinbase.vout[0].nValue = value
        coinbase.rehash()
        block.vtx = [coinbase]
        add_witness_commitment(block)
        block.hashMerkleRoot = block.calc_merkle_root()
        target = int(tmpl["pow"]["proofhashtarget"], 16)
        block.nCycle = solve_trivial(target)
        assert proof_hash_int(block.nCycle) <= target
        block.rehash()
        return block

    def coinbase_value(self, height):
        node = self.nodes[0]
        cb = node.getblock(node.getblockhash(height), 2)["tx"][0]
        return int(sum(Decimal(str(o["value"])) for o in cb["vout"]) * COIN)

    def run_test(self):
        node = self.nodes[0]
        node.createvault(vault_name="m")
        addr = node.getnewaddress(address_type="bech32")

        self.log.info("Mine to two blocks before the fork; the ramp applies")
        self.generatetoaddress(node, FORK_HEIGHT - 2, addr)
        for h in range(1, FORK_HEIGHT - 1):
            assert_equal(self.coinbase_value(h), quicksilver_sandbox_subsidy_sats(h))

        # An amount above the new subsidy just after the fork but below the ramp before it.
        too_much = quicksilver_sandbox_subsidy_sats(FORK_HEIGHT + 1)
        assert too_much > subsidy(FORK_HEIGHT + 1)
        assert too_much <= subsidy(FORK_HEIGHT - 1)

        self.log.info("Before the fork the amount is accepted")
        assert_equal(node.getblocktemplate({"rules": ["segwit"]})["subsidy"], subsidy(FORK_HEIGHT - 1))
        assert_equal(node.submitblock(self.block_claiming(too_much).serialize().hex()), None)
        assert_equal(node.getblockcount(), FORK_HEIGHT - 1)

        self.log.info("At the fork the subsidy is exactly 5 Hg")
        assert_equal(node.getblocktemplate({"rules": ["segwit"]})["subsidy"], 5 * COIN)
        # From the fork blocks pay witness v2 (D8); the vault's default is slhdsa now.
        addr = node.getnewaddress()
        assert_equal(node.getaddressinfo(addr)["witness_version"], 2)
        self.generatetoaddress(node, 1, addr)
        assert_equal(self.coinbase_value(FORK_HEIGHT), 5 * COIN)

        self.log.info("After the fork the same amount, or one cinnabar over the new subsidy, is rejected")
        new = subsidy(FORK_HEIGHT + 1)
        assert_equal(node.getblocktemplate({"rules": ["segwit"]})["subsidy"], new)
        assert_equal(node.submitblock(self.block_claiming(too_much).serialize().hex()), "bad-cb-amount")
        assert_equal(node.submitblock(self.block_claiming(new + 1).serialize().hex()), "bad-cb-amount")
        assert_equal(node.submitblock(self.block_claiming(new).serialize().hex()), None)
        assert_equal(node.getblockcount(), FORK_HEIGHT + 1)

        self.log.info("The per-transaction mint is added on top of the new subsidy, unchanged")
        txid = node.sendtoaddress(node.getnewaddress(), 1)
        tmpl = node.getblocktemplate({"rules": ["segwit"]})
        mint_height = tmpl["height"]
        assert_equal(tmpl["subsidy"], subsidy(mint_height))
        assert_equal(tmpl["mintvalue"], 1 * COIN)  # sandbox nTxPowMint
        assert_equal(tmpl["coinbasevalue"], subsidy(mint_height) + 1 * COIN)
        self.generatetoaddress(node, 1, addr)
        assert txid in node.getblock(node.getblockhash(mint_height))["tx"]
        assert_equal(self.coinbase_value(mint_height), subsidy(mint_height) + 1 * COIN)

        self.log.info("Mine past the end of bootstrap; every block claims the new curve, then the tail")
        tip = node.getblockcount()
        self.generatetoaddress(node, SANDBOX_BOOTSTRAP_BLOCKS + 2 - tip, addr)
        for h in range(mint_height + 1, SANDBOX_BOOTSTRAP_BLOCKS + 3):
            assert_equal(self.coinbase_value(h), subsidy(h))
            assert subsidy(h) <= subsidy(h - 1)
        assert_equal(self.coinbase_value(SANDBOX_BOOTSTRAP_BLOCKS), 1 * COIN)
        assert self.coinbase_value(SANDBOX_BOOTSTRAP_BLOCKS - 1) > 1 * COIN


if __name__ == '__main__':
    QuicksilverCurveITest(__file__).main()
