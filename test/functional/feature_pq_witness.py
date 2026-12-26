#!/usr/bin/env python3
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Witness v2 (SLH-DSA-SHA2-128s) and the secp256k1 sunset (F-724) on sandbox.

A 32-byte witness v2 program is an SLH-DSA public key at every height.
-testactivationheight=pqfork@N sets the fork at block N, and
-testactivationheight=secpsunset@M makes secp256k1 signatures invalid from block M.
Relay policy applies each rule from the block the next transaction would go into.
From the fork a block may create only witness v2 and OP_RETURN outputs (D8), so
blocks from then on are mined to a witness v2 address.
"""

from decimal import Decimal

from test_framework.blocktools import (
    add_witness_commitment,
    create_coinbase,
    next_congestion_multiplier,
    quicksilver_sandbox_subsidy_sats,
)
from test_framework.address import base58_to_byte, program_to_witness
from test_framework.cuckatoo import solve_trivial
from test_framework.key import ECKey
from test_framework.messages import (
    COIN,
    CBlock,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    msg_tx,
    tx_from_hex,
)
from test_framework.p2p import P2PInterface
from test_framework.script import (
    CScript,
    OP_2,
    OP_RETURN,
    PQSignatureHash,
    SIGHASH_ALL,
    SIGHASH_ANYONECANPAY,
    sign_input_legacy,
    sign_input_segwitv0,
)
from test_framework.script_util import key_to_p2pkh_script, key_to_p2wpkh_script
from test_framework import slhdsa
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.txpow import DEFAULT_TXPOW_TARGET, REPLACEMENT_TXPOW_TARGET, prove_raw_tx_pow, prove_tx_pow
from test_framework.util import assert_equal, assert_raises_rpc_error

PQ_FORK = 120
SECP_SUNSET = 135


class PQWitnessTest(QuicksilverTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[
            "-txpownocycle=1",
            f"-testactivationheight=pqfork@{PQ_FORK}",
            f"-testactivationheight=secpsunset@{SECP_SUNSET}",
        ]]

    # --- helpers ---

    def coinbase_outpoint(self, height):
        node = self.nodes[0]
        cb = node.getblock(node.getblockhash(height), 2)["tx"][0]
        return COutPoint(int(cb["txid"], 16), 0), int(Decimal(str(cb["vout"][0]["value"])) * COIN)

    def spend_coinbase(self, height, scripts):
        """Spend the coinbase of block `height` (paid to the node's deterministic P2PKH key) to `scripts`,
        splitting the value evenly; signed here with that key, then proved at the tip."""
        node = self.nodes[0]
        outpoint, value = self.coinbase_outpoint(height)
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(outpoint)]
        share = value // len(scripts)
        tx.vout = [CTxOut(share, spk) for spk in scripts]
        tx.vout[-1].nValue += value - share * len(scripts)
        secret, _ = base58_to_byte(node.get_deterministic_priv_key().key)
        key = ECKey()
        key.set(secret[:32], compressed=len(secret) == 33)
        pubkey = key.get_pubkey().get_bytes()
        tx.vin[0].scriptSig = CScript([pubkey])
        sign_input_legacy(tx, 0, key_to_p2pkh_script(pubkey), key)
        return tx_from_hex(prove_raw_tx_pow(tx.serialize().hex(), node))

    def v2_spend(self, prev, n, *, hash_type=0, sig=None, spk=None, anchor_height=None):
        """Spend prev:n (a witness v2 output of self.pq_pk) to spk, signed in Python. By default
        spk is witness v2: from the fork no other output is allowed (D8).

        Proved first, then signed (F-623): a DEFAULT or ALL signature commits to the PoW tail. The
        proof is ground with a placeholder witness of the signature's exact size, which the
        signature then replaces, so the proof still meets the size-priced target."""
        prev.rehash()
        tx = CTransaction()
        tx.version = 2
        tx.vin = [CTxIn(COutPoint(prev.sha256, n))]
        tx.vout = [CTxOut(prev.vout[n].nValue, self.v2 if spk is None else spk)]
        tx.wit.vtxinwit = [CTxInWitness()]
        if sig is not None:
            tx.wit.vtxinwit[0].scriptWitness.stack = [sig]
            return self.reprove(tx, anchor_height=anchor_height)
        tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(slhdsa.SIGNATURE_SIZE + (1 if hash_type else 0))]
        self.reprove(tx, anchor_height=anchor_height)
        msg = PQSignatureHash(tx, [prev.vout[n]], hash_type, 0)
        tx.wit.vtxinwit[0].scriptWitness.stack = [slhdsa.sign(self.pq_sk, msg) + (bytes([hash_type]) if hash_type else b"")]
        tx.rehash()
        return tx

    def reprove(self, tx, *, anchor_height=None, target_int=DEFAULT_TXPOW_TARGET):
        prove_tx_pow(tx, anchor_height=self.nodes[0].getblockcount() if anchor_height is None else anchor_height, target_int=target_int)
        return tx


    def block_with(self, txs, coinbase_spk=None):
        """A solved block on the tip with these transactions and a subsidy-only coinbase, paid by
        default to OP_RETURN, which is allowed on both sides of the fork (D8)."""
        node = self.nodes[0]
        tmpl = node.getblocktemplate({})
        height = tmpl["height"]
        block = CBlock()
        block.nVersion = tmpl["version"]
        block.hashPrevBlock = int(tmpl["previousblockhash"], 16)
        block.nTime = tmpl["curtime"]
        block.nBits = int(tmpl["bits"], 16)
        block.nNonce = 0
        coinbase = create_coinbase(height, script_pubkey=CScript([OP_RETURN]) if coinbase_spk is None else coinbase_spk)
        coinbase.vout[0].nValue = quicksilver_sandbox_subsidy_sats(height, pq_fork_height=PQ_FORK)
        coinbase.rehash()
        block.vtx = [coinbase] + txs
        add_witness_commitment(block)
        block.hashMerkleRoot = block.calc_merkle_root()
        parent_congestion = node.getblockheader(tmpl["previousblockhash"])["congestion"]
        block.nCongestion = next_congestion_multiplier(parent_congestion, block.get_weight())
        block.nCycle = solve_trivial(int(tmpl["pow"]["proofhashtarget"], 16))
        block.rehash()
        return block

    def accept_result(self, tx):
        return self.nodes[0].testrelaypoolaccept([tx.serialize().hex()])[0]

    def assert_rejected(self, tx, fragment):
        res = self.accept_result(tx)
        assert not res["allowed"], res
        assert fragment in res["reject-reason"], res

    def relay_from_peer(self, tx, fragment):
        """A peer relays tx, which the node refuses with `fragment`, and the peer is not punished:
        a node a block behind the boundary, or one without the rule, relays it in good faith."""
        node = self.nodes[0]
        peer = node.add_p2p_connection(P2PInterface())
        with node.assert_debug_log(expected_msgs=[fragment], unexpected_msgs=["Misbehaving"]):
            peer.send_and_ping(msg_tx(tx))
        assert peer.is_connected
        assert tx.rehash() not in node.getrawrelaypool()
        assert_equal(node.listbanned(), [])
        assert_equal(len(node.getpeerinfo()), 1)
        node.disconnect_p2ps()

    def relay_from_peer_punished(self, tx, fragment):
        """A peer relays tx, which fails consensus with `fragment`: the peer is disconnected."""
        node = self.nodes[0]
        peer = node.add_p2p_connection(P2PInterface())
        with node.assert_debug_log(expected_msgs=[fragment, "Misbehaving"]):
            peer.send_message(msg_tx(tx))
            peer.wait_for_disconnect()
        assert tx.rehash() not in node.getrawrelaypool()
        node.disconnect_p2ps()

    def mine(self, n):
        """Mine n blocks paying witness v2: from the fork no other coinbase output is allowed (D8)."""
        self.generatetoaddress(self.nodes[0], n, self.v2_addr)

    def generate_to(self, height):
        node = self.nodes[0]
        self.mine(height - node.getblockcount())
        assert_equal(node.getblockcount(), height)

    def in_tip(self, *txs):
        node = self.nodes[0]
        mined = set(node.getblock(node.getbestblockhash())["tx"])
        return all(tx.rehash() in mined for tx in txs)

    # --- test ---

    def run_test(self):
        node = self.nodes[0]
        self.pq_pk, self.pq_sk = slhdsa.keygen(bytes(range(slhdsa.SEED_SIZE)))
        v2 = CScript([OP_2, self.pq_pk])
        self.v2 = v2
        self.v2_addr = program_to_witness(2, self.pq_pk)
        ec_key = ECKey()
        ec_key.generate()
        self.p2wpkh = key_to_p2wpkh_script(ec_key.get_pubkey().get_bytes())
        assert_equal(node.decodescript(v2.hex())["type"], "witness_v2_slhdsa")

        self.generate(node, 110)

        self.log.info("Before the fork: a block may create a 32-byte witness v2 output")
        create = self.spend_coinbase(1, [v2, v2])
        assert_equal(node.submitblock(self.block_with([create]).serialize().hex()), None)
        assert_equal(node.getblockcount(), 111)

        self.log.info("Before the fork: an invalid witness v2 spend is refused by consensus, in the relay pool and in a block")
        # A witness of the right size, so relay policy's witness shape check passes and the script fails.
        bad_sig = self.v2_spend(create, 1, sig=bytes([1]) * slhdsa.SIGNATURE_SIZE, spk=self.p2wpkh)
        self.assert_rejected(bad_sig, "mandatory-script-verify-flag-failed (Invalid SLH-DSA signature)")
        self.relay_from_peer_punished(bad_sig, "Invalid SLH-DSA signature")
        assert_equal(node.submitblock(self.block_with([bad_sig]).serialize().hex()), "mandatory-script-verify-flag-failed (Invalid SLH-DSA signature)")
        junk = self.v2_spend(create, 1, sig=b"\x01", spk=self.p2wpkh)
        assert_equal(node.submitblock(self.block_with([junk]).serialize().hex()), "mandatory-script-verify-flag-failed (Invalid SLH-DSA signature size)")
        assert_equal(node.getblockcount(), 111)

        self.log.info("Fund a P2WPKH output for the sunset checks")
        p2wpkh_fund = self.spend_coinbase(2, [self.p2wpkh])
        node.sendrawtransaction(p2wpkh_fund.serialize().hex())

        self.generate_to(PQ_FORK - 2)

        self.log.info("Next block is the last before the fork: a P2WPKH output is accepted, and valid in a block")
        last_p2wpkh = self.spend_coinbase(4, [self.p2wpkh])
        res = self.accept_result(last_p2wpkh)
        assert res["allowed"], res
        assert_equal(node.submitblock(self.block_with([last_p2wpkh], coinbase_spk=self.p2wpkh).serialize().hex()), None)
        assert_equal(node.getblockcount(), PQ_FORK - 1)

        self.log.info("Next block is the fork: only witness v2 and OP_RETURN outputs (D8)")
        not_pq = self.spend_coinbase(5, [self.p2wpkh])
        self.assert_rejected(not_pq, "output-not-pq")
        self.relay_from_peer(not_pq, "output-not-pq")
        assert_equal(node.submitblock(self.block_with([not_pq]).serialize().hex()), "bad-txns-output-not-pq")
        assert_equal(node.submitblock(self.block_with([], coinbase_spk=self.p2wpkh).serialize().hex()), "bad-txns-output-not-pq")
        assert_equal(node.getblockcount(), PQ_FORK - 1)
        data = self.spend_coinbase(6, [CScript([OP_RETURN, b"QS"]), v2])
        res = self.accept_result(data)
        assert res["allowed"], res
        node.sendrawtransaction(data.serialize().hex(), maxburnamount=data.vout[0].nValue / COIN)

        self.log.info("Next block is the fork: the relay pool accepts the v2 spend and a new v2 output")
        good = self.v2_spend(create, 0)
        res = self.accept_result(good)
        assert res["allowed"], res
        node.sendrawtransaction(good.serialize().hex())
        create2 = self.spend_coinbase(3, [v2])
        node.sendrawtransaction(create2.serialize().hex())
        self.mine(1)
        assert_equal(node.getblockcount(), PQ_FORK)
        assert self.in_tip(good, create2, data), "the fork block holds the v2 spend, the v2 output and the data output"

        self.log.info("After the fork: an invalid witness v2 spend is refused, in the relay pool and in a block")
        # A genuine SLH-DSA signature, but over another transaction.
        stolen = self.v2_spend(create2, 0, sig=good.wit.vtxinwit[0].scriptWitness.stack[0])
        self.assert_rejected(stolen, "mandatory-script-verify-flag-failed (Invalid SLH-DSA signature)")
        self.relay_from_peer_punished(stolen, "Invalid SLH-DSA signature")
        result = node.submitblock(self.block_with([stolen]).serialize().hex())
        assert result is not None and "Invalid SLH-DSA signature" in result, result
        assert_equal(node.getblockcount(), PQ_FORK)

        self.log.info("After the fork: a re-ground v2 spend is invalid, its DEFAULT signature commits to the PoW tail (F-623)")
        signed = self.v2_spend(create2, 0)
        reground = CTransaction(signed)
        # Whoever holds the signed transaction grinds a new tail, at another anchor; the witness is unchanged.
        self.reprove(reground, anchor_height=node.getblockcount() - 1)
        reground.rehash()
        assert reground.hash != signed.hash
        assert_equal(reground.wit.vtxinwit[0].scriptWitness.stack, signed.wit.vtxinwit[0].scriptWitness.stack)
        self.assert_rejected(reground, "mandatory-script-verify-flag-failed (Invalid SLH-DSA signature)")
        result = node.submitblock(self.block_with([reground]).serialize().hex())
        assert result is not None and "Invalid SLH-DSA signature" in result, result
        res = self.accept_result(signed)
        assert res["allowed"], res
        assert_equal(node.getblockcount(), PQ_FORK)

        self.log.info("Before the sunset: a P2WPKH spend (into witness v2) is still valid")
        self.generate_to(SECP_SUNSET - 2)
        fund_value = p2wpkh_fund.vout[0].nValue
        p2wpkh_fund.rehash()
        secp_spend = CTransaction()
        secp_spend.version = 2
        secp_spend.vin = [CTxIn(COutPoint(p2wpkh_fund.sha256, 0))]
        secp_spend.vout = [CTxOut(fund_value, v2)]
        secp_spend.wit.vtxinwit = [CTxInWitness()]
        secp_spend.wit.vtxinwit[0].scriptWitness.stack = [ec_key.get_pubkey().get_bytes()]
        sign_input_segwitv0(secp_spend, 0, key_to_p2pkh_script(ec_key.get_pubkey().get_bytes()), fund_value, ec_key, SIGHASH_ALL)
        self.reprove(secp_spend)
        res = self.accept_result(secp_spend)
        assert res["allowed"], res

        self.generate_to(SECP_SUNSET - 1)
        self.log.info("Next block is the sunset: a P2WPKH spend is refused, in the relay pool and in a block")
        self.reprove(secp_spend)
        self.assert_rejected(secp_spend, "non-mandatory-script-verify-flag (secp256k1 signatures are not valid after the sunset height)")
        self.relay_from_peer(secp_spend, "secp256k1 signatures are not valid after the sunset height")
        result = node.submitblock(self.block_with([secp_spend]).serialize().hex())
        assert result is not None and "secp256k1 signatures are not valid after the sunset height" in result, result
        assert_equal(node.getblockcount(), SECP_SUNSET - 1)

        self.log.info("After the sunset: a witness v2 spend still works (SIGHASH_ALL|ANYONECANPAY)")
        late = self.v2_spend(create2, 0, hash_type=SIGHASH_ALL | SIGHASH_ANYONECANPAY)
        assert_equal(len(late.wit.vtxinwit[0].scriptWitness.stack[0]), slhdsa.SIGNATURE_SIZE + 1)
        node.sendrawtransaction(late.serialize().hex())

        self.log.info("Relay policy: a conflict that differs only in the PoW tail cannot replace it, even with more work (F-623)")
        # The ANYONECANPAY|ALL signature does not commit to the tail, so the variant is valid; only policy refuses it.
        variant = CTransaction(late)
        self.reprove(variant, target_int=REPLACEMENT_TXPOW_TARGET)
        variant.rehash()
        assert variant.hash != late.hash
        assert_raises_rpc_error(-26, "replacement-pow-tail-only", node.sendrawtransaction, variant.serialize().hex())
        late.rehash()
        assert_equal(node.getrawrelaypool(), [late.hash])
        self.mine(1)
        assert_equal(node.getblockcount(), SECP_SUNSET)
        assert self.in_tip(late)


if __name__ == '__main__':
    PQWitnessTest(__file__).main()
