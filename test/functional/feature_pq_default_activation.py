#!/usr/bin/env python3
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Every sandbox node runs post-quantum from block 1 by default (F-726).

Sandbox's own default is the fork at 1 and the sunset at 2, and the test framework passes no
-testactivationheight=pqfork@ or secpsunset@ argument, so the chain default holds:
- the template at height 1 pays the Curve I subsidy, 5 Hg
- a block paying a witness v0 output is refused, bad-txns-output-not-pq (D8)
- the vault's new address is a witness v2 (slhdsa) address

With --never the test sets pq_activation = "never" (pqfork@never): the fork is off, the
template at height 1 pays the ramp value, and the same v0 block is accepted.
"""

from test_framework.blocktools import (
    add_witness_commitment,
    create_coinbase,
    next_congestion_multiplier,
    quicksilver_sandbox_subsidy,
)
from test_framework.messages import COIN, CBlock
from test_framework.cuckatoo import solve_trivial
from test_framework.script import CScript, OP_RETURN
from test_framework.script_util import key_to_p2wpkh_script
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.util import assert_equal
from test_framework.vault_util import generate_keypair


class PQDefaultActivationTest(QuicksilverTestFramework):
    def add_options(self, parser):
        self.add_vault_options(parser)
        parser.add_argument("--never", action="store_true", default=False,
                            help="run with pq_activation = \"never\" (the fork off)")

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        if self.options.never:
            self.pq_activation = "never"

    def skip_test_if_missing_module(self):
        self.skip_if_no_vault()

    def block_paying(self, script_pubkey):
        """A solved block on the tip whose coinbase pays the template's value to script_pubkey."""
        node = self.nodes[0]
        tmpl = node.getblocktemplate({})
        block = CBlock()
        block.nVersion = tmpl["version"]
        block.hashPrevBlock = int(tmpl["previousblockhash"], 16)
        block.nTime = tmpl["curtime"]
        block.nBits = int(tmpl["bits"], 16)
        block.nNonce = 0
        coinbase = create_coinbase(tmpl["height"], script_pubkey=script_pubkey)
        coinbase.vout[0].nValue = tmpl["coinbasevalue"]
        coinbase.rehash()
        block.vtx = [coinbase]
        add_witness_commitment(block)
        block.hashMerkleRoot = block.calc_merkle_root()
        parent_congestion = node.getblockheader(tmpl["previousblockhash"])["congestion"]
        block.nCongestion = next_congestion_multiplier(parent_congestion, block.get_weight())
        block.nCycle = solve_trivial(int(tmpl["pow"]["proofhashtarget"], 16))
        block.rehash()
        return block

    def run_test(self):
        node = self.nodes[0]
        assert_equal(node.getblockcount(), 0)
        coinbasevalue = node.getblocktemplate({})["coinbasevalue"]
        _, pubkey = generate_keypair()
        v0_block = self.block_paying(key_to_p2wpkh_script(pubkey))

        args_logged = node.debug_log_path.read_text()
        if self.options.never:
            self.log.info("pqfork@never: the node got the token, height 1 pays the ramp, and a v0 coinbase is accepted")
            assert 'testactivationheight="pqfork@never"' in args_logged
            assert "secpsunset@" not in args_logged
            assert_equal(coinbasevalue, int(quicksilver_sandbox_subsidy(1) * COIN))
            assert coinbasevalue != 5 * COIN
            assert_equal(node.submitblock(v0_block.serialize().hex()), None)
            assert_equal(node.getbestblockhash(), v0_block.hash)
            return

        self.log.info("Default: the node got no pqfork@ or secpsunset@; height 1 pays the Curve I subsidy, 5 Hg")
        assert "pqfork@" not in args_logged
        assert "secpsunset@" not in args_logged
        assert_equal(coinbasevalue, 5 * COIN)

        self.log.info("Default: a block paying a witness v0 output is refused")
        assert_equal(node.submitblock(v0_block.serialize().hex()), "bad-txns-output-not-pq")
        assert_equal(node.getblockcount(), 0)

        self.log.info("Default: an OP_RETURN coinbase is accepted at height 1")
        ok_block = self.block_paying(CScript([OP_RETURN]))
        assert_equal(node.submitblock(ok_block.serialize().hex()), None)
        assert_equal(node.getblockcount(), 1)

        self.log.info("Default: the vault's new address is witness v2")
        info = node.validateaddress(node.getnewaddress())
        assert_equal(info["isvalid"], True)
        assert_equal(info["iswitness"], True)
        assert_equal(info["witness_version"], 2)


if __name__ == '__main__':
    PQDefaultActivationTest(__file__).main()
