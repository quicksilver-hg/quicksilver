#!/usr/bin/env python3
# Copyright (c) 2016-2022 The Bitcoin Core developers
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test segwit v0 transactions and blocks on the P2P network, on P2WPKH and P2PKH coins.

The chain runs with the post-quantum fork off (pqfork@never): mainnet's history holds P2PKH,
P2WPKH and OP_RETURN outputs only, and segwit is always active. What is tested here is what
that history still needs: witness serialization, wtxid against txid, the witness commitment and
the block malleability it guards against, block weight with witnesses, unexpected and
superfluous witness data, the BIP143 amount commitment, and witness and wtxid relay."""
from decimal import Decimal

from test_framework.blocktools import (
    WITNESS_COMMITMENT_HEADER,
    add_witness_commitment,
    create_block,
    create_coinbase,
    rederive_block_congestion,
)
from test_framework.messages import (
    CBlockHeader,
    CInv,
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    CTxWitness,
    MAX_BLOCK_WEIGHT,
    MSG_BLOCK,
    MSG_TX,
    MSG_WITNESS_FLAG,
    MSG_WITNESS_TX,
    MSG_WTX,
    NODE_NETWORK,
    NODE_WITNESS,
    msg_no_witness_block,
    msg_getdata,
    msg_headers,
    msg_inv,
    msg_tx,
    msg_block,
    msg_no_witness_tx,
    ser_uint256,
    ser_vector,
)
from test_framework.p2p import (
    P2PInterface,
    p2p_lock,
    P2P_SERVICES,
)
from test_framework.script import (
    CScript,
    CScriptNum,
    LegacySignatureHash,
    OP_0,
    OP_RETURN,
    OP_TRUE,
    SIGHASH_ALL,
    SIGHASH_ANYONECANPAY,
    SIGHASH_NONE,
    SIGHASH_SINGLE,
    SegwitV0SignatureHash,
    hash160,
    sign_input_legacy,
    sign_input_segwitv0,
)
from test_framework.script_util import (
    key_to_p2wpkh_script,
    keyhash_to_p2pkh_script,
)
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.txpow import prove_tx_pow
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
    ensure_for,
)
from test_framework.vault_util import generate_keypair



def _txid_from_uint256(txid):
    return ser_uint256(txid)[::-1].hex()


def _amount_to_sats(amount):
    return int(Decimal(str(amount)) * COIN)


BALANCE_BURN_SCRIPT = CScript([OP_0, hash160(b'balance_and_prove_tx burn')])


def balance_and_prove_tx(node, tx, *, anchor_height=None, available_outputs=None, target_int=(1 << 248) - 1):
    """Make hand-built tx fixtures feeless and attach cheap sandbox tx-PoW."""
    if not tx.vin:
        tx.rehash()
        return

    if available_outputs is None:
        available_outputs = {}

    total_in = 0
    for txin in tx.vin:
        key = (txin.prevout.hash, txin.prevout.n)
        if key in available_outputs:
            total_in += available_outputs[key]
            continue
        prevout = node.gettxout(_txid_from_uint256(txin.prevout.hash), txin.prevout.n, True)
        if prevout is None:
            tx.rehash()
            prove_tx_pow(tx, anchor_height=anchor_height if anchor_height is not None else node.getblockcount(), target_int=target_int)
            return
        total_in += _amount_to_sats(prevout["value"])

    total_out = sum(out.nValue for out in tx.vout)
    if total_in > total_out:
        # The leftover is burnt to a key-hash output nobody holds the key of: the relay pool
        # refuses every other output type (F-677), and the standard node must see only the
        # outputs a subtest builds on purpose.
        tx.vout.append(CTxOut(total_in - total_out, BALANCE_BURN_SCRIPT))
    tx.rehash()
    prove_tx_pow(tx, anchor_height=anchor_height if anchor_height is not None else node.getblockcount(), target_int=target_int)


class UTXO():
    """A P2WPKH or P2PKH coin of the test's key, for later subtests to spend."""
    def __init__(self, sha256, n, value, script_pubkey):
        self.sha256 = sha256
        self.n = n
        self.nValue = value
        self.script_pubkey = script_pubkey


def subtest(func):
    """Wraps the subtests for logging and state assertions."""
    def func_wrapper(self, *args, **kwargs):
        self.log.info("Subtest: {}".format(func.__name__))
        func(self, *args, **kwargs)
        # Each subtest should leave some utxos for the next subtest
        assert self.utxo
        self.sync_blocks()

    return func_wrapper

def test_transaction_acceptance(node, p2p, tx, with_witness, accepted, reason=None, available_outputs=None, target_int=(1 << 248) - 1):
    """Send a transaction to the node and check that it's accepted to the relaypool

    - Submit the transaction over the p2p interface
    - use the getrawrelaypool rpc to check for acceptance."""
    reason = [reason] if reason else []
    balance_and_prove_tx(node, tx, available_outputs=available_outputs, target_int=target_int)
    with node.assert_debug_log(expected_msgs=reason):
        p2p.send_and_ping(msg_tx(tx) if with_witness else msg_no_witness_tx(tx))
        assert_equal(tx.hash in node.getrawrelaypool(), accepted)


def test_witness_block(node, p2p, block, accepted, with_witness=True, reason=None):
    """Send a block to the node and check that it's accepted

    - Submit the block over the p2p interface
    - use the getbestblockhash rpc to check for acceptance."""
    reason = [reason] if reason else []
    with node.assert_debug_log(expected_msgs=reason):
        p2p.send_and_ping(msg_block(block) if with_witness else msg_no_witness_block(block))
        assert_equal(node.getbestblockhash() == block.hash, accepted)


class TestP2PConn(P2PInterface):
    def __init__(self, wtxidrelay=False):
        super().__init__(wtxidrelay=wtxidrelay)
        self.getdataset = set()
        self.last_wtxidrelay = []
        self.lastgetdata = []
        self.wtxidrelay = wtxidrelay

    # Don't send getdata message replies to invs automatically.
    # We'll send the getdata messages explicitly in the test logic.
    def on_inv(self, message):
        pass

    def on_getdata(self, message):
        self.lastgetdata = message.inv
        for inv in message.inv:
            self.getdataset.add(inv.hash)

    def on_wtxidrelay(self, message):
        self.last_wtxidrelay.append(message)

    def announce_tx_and_wait_for_getdata(self, tx, success=True, use_wtxid=False):
        if success:
            # sanity check
            assert (self.wtxidrelay and use_wtxid) or (not self.wtxidrelay and not use_wtxid)
        with p2p_lock:
            self.last_message.pop("getdata", None)
        if use_wtxid:
            wtxid = tx.calc_sha256(True)
            self.send_message(msg_inv(inv=[CInv(MSG_WTX, wtxid)]))
        else:
            self.send_message(msg_inv(inv=[CInv(MSG_TX, tx.sha256)]))

        if success:
            if use_wtxid:
                self.wait_for_getdata([wtxid])
            else:
                self.wait_for_getdata([tx.sha256])
        else:
            ensure_for(duration=5, f=lambda: not self.last_message.get("getdata"))

    def announce_block_and_wait_for_getdata(self, block, use_header, timeout=60):
        with p2p_lock:
            self.last_message.pop("getdata", None)
        msg = msg_headers()
        msg.headers = [CBlockHeader(block)]
        if use_header:
            self.send_message(msg)
        else:
            self.send_message(msg_inv(inv=[CInv(MSG_BLOCK, block.sha256)]))
            self.wait_for_getheaders(block_hash=block.hashPrevBlock, timeout=timeout)
            self.send_message(msg)
        self.wait_for_getdata([block.sha256], timeout=timeout)

    def request_block(self, blockhash, inv_type, timeout=60):
        with p2p_lock:
            self.last_message.pop("block", None)
        self.send_message(msg_getdata(inv=[CInv(inv_type, blockhash)]))
        self.wait_for_block(blockhash, timeout=timeout)
        return self.last_message["block"].block


class SegWitTest(QuicksilverTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        # The historic rules: P2PKH and P2WPKH coins, so the post-quantum fork is off.
        self.pq_activation = "never"
        # whitelist peers to speed up tx relay / relaypool sync
        self.noban_tx_relay = True
        self.extra_args = [
            # -par=1 should not affect validation outcome or logging/reported failures. It is kept
            # here to exercise the code path still (as it is distinct for multithread script
            # validation).
            ["-acceptnonstdtxn=1", "-par=1", "-txpownocycle=1"],
            ["-acceptnonstdtxn=0", "-txpownocycle=1"],
        ]
        self.supports_cli = False

    # Helper functions

    def build_next_block(self, *, script_pubkey=None):
        """Build a block on top of node0's tip. Its coinbase pays script_pubkey, or OP_RETURN."""
        tip = self.nodes[0].getbestblockhash()
        height = self.nodes[0].getblockcount() + 1
        tip_header = self.nodes[0].getblockheader(tip)
        block_time = tip_header["mediantime"] + 1
        # Seed the congestion recurrence from the real parent, not from the floor: this
        # test mines a MAX_BLOCK_WEIGHT block partway through, which drives the multiplier
        # well above CONGESTION_ONE for every block after it.
        block = create_block(int(tip, 16), create_coinbase(height, script_pubkey=script_pubkey), block_time,
                             prev_congestion=tip_header["congestion"])
        block.rehash()
        return block

    def update_witness_block_with_transactions(self, block, tx_list, nonce=0):
        """Add list of transactions to block, adds witness commitment, then solves."""
        available_outputs = {}
        anchor_height = self.nodes[0].getblockcount()
        for tx in tx_list:
            balance_and_prove_tx(self.nodes[0], tx, anchor_height=anchor_height, available_outputs=available_outputs)
            for n, txout in enumerate(tx.vout):
                available_outputs[(tx.sha256, n)] = txout.nValue
        block.vtx.extend(tx_list)
        add_witness_commitment(block, nonce)
        # Every block here is mutated after create_block -- witness commitments,
        # inflated witnesses, swapped coinbases -- and all of that moves the weight
        # that nCongestion folds in. Re-derive before the grind; it sits in the pre-pow.
        rederive_block_congestion(block, self.nodes[0])
        block.solve()

    def der_signature(self, sighash, length=None):
        """A deterministic DER signature of sighash by the test key, of length bytes if given."""
        counter = 0
        while True:
            sig = self.key.sign_ecdsa(sighash, rfc6979=True, extra_entropy=counter.to_bytes(4, 'little') if counter else b'')
            if length is None or len(sig) == length:
                return sig
            counter += 1

    def sign(self, tx, coins, *, hashtype=SIGHASH_ALL, values=None, sig_lengths=None):
        """Sign every input of tx, which spends coins (UTXOs of the test key) in order: a P2WPKH
        input gets the witness [sig, pubkey], a P2PKH input the scriptSig [sig, pubkey].
        values overrides the amount a P2WPKH signature commits to; sig_lengths fixes the DER
        length of each signature. Neither a legacy nor a v0 signature covers the PoW tail, so
        tx is proved after it is signed."""
        tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
        for i, coin in enumerate(coins):
            length = sig_lengths[i] if sig_lengths else None
            if coin.script_pubkey == self.p2wpkh:
                value = values[i] if values else coin.nValue
                sighash = SegwitV0SignatureHash(self.script_code, tx, i, hashtype, value)
                tx.wit.vtxinwit[i].scriptWitness.stack = [self.der_signature(sighash, length) + bytes([hashtype]), self.pubkey]
            else:
                assert_equal(coin.script_pubkey, self.p2pkh)
                sighash, err = LegacySignatureHash(self.p2pkh, tx, i, hashtype)
                assert err is None
                tx.vin[i].scriptSig = CScript([self.der_signature(sighash, length) + bytes([hashtype]), self.pubkey])
        tx.rehash()

    def spend(self, coins, outputs, **kwargs):
        """A signed and proved transaction spending coins to outputs, [(value, script_pubkey)].
        Its outputs must hold exactly what the coins hold: then balance_and_prove_tx adds no
        output, and the signatures over the outputs stay valid."""
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(coin.sha256, coin.n), b"") for coin in coins]
        tx.vout = [CTxOut(value, script) for value, script in outputs]
        assert_equal(sum(coin.nValue for coin in coins), sum(txout.nValue for txout in tx.vout))
        self.sign(tx, coins, **kwargs)
        balance_and_prove_tx(self.nodes[0], tx, available_outputs={(coin.sha256, coin.n): coin.nValue for coin in coins})
        return tx

    def take(self, script_pubkey):
        """Remove and return the first saved coin paying script_pubkey."""
        for i, coin in enumerate(self.utxo):
            if coin.script_pubkey == script_pubkey:
                return self.utxo.pop(i)
        assert False, "no coin left of that type"

    def save_outputs(self, tx, indexes=None):
        """Save outputs of tx (all, or the indexes given) for later subtests."""
        for n in (range(len(tx.vout)) if indexes is None else indexes):
            self.utxo.append(UTXO(tx.sha256, n, tx.vout[n].nValue, tx.vout[n].scriptPubKey))

    def run_test(self):
        # Setup the p2p connections
        # self.test_node sets P2P_SERVICES, i.e. NODE_WITNESS | NODE_NETWORK
        self.test_node = self.nodes[0].add_p2p_connection(TestP2PConn(), services=P2P_SERVICES)
        # self.old_node sets only NODE_NETWORK
        self.old_node = self.nodes[0].add_p2p_connection(TestP2PConn(), services=NODE_NETWORK)
        # self.std_node is for testing node1 (requires standard txs)
        self.std_node = self.nodes[1].add_p2p_connection(TestP2PConn(), services=P2P_SERVICES)
        # self.std_wtx_node is for testing node1 with wtxid relay
        self.std_wtx_node = self.nodes[1].add_p2p_connection(TestP2PConn(wtxidrelay=True), services=P2P_SERVICES)

        assert self.test_node.nServices & NODE_WITNESS != 0

        # The test's key and its two output types.
        self.key, self.pubkey = generate_keypair()
        self.p2wpkh = key_to_p2wpkh_script(self.pubkey)
        self.p2pkh = keyhash_to_p2pkh_script(hash160(self.pubkey))
        # The BIP143 scriptCode of a P2WPKH input.
        self.script_code = self.p2pkh

        # Keep a place to store utxo's that can be used in later tests
        self.utxo = []

        self.test_non_witness_transaction()
        self.test_block_relay()
        self.test_witness_commitments()
        self.test_block_malleability()
        self.test_witness_block_size()
        self.test_submit_block()
        self.test_extra_witness_data()
        self.test_witness_input_length()
        self.test_tx_relay()
        self.test_premature_coinbase_witness_spend()
        self.test_uncompressed_pubkey()
        self.test_signature_version_1()
        self.test_superfluous_witness()
        self.test_wtxid_relay()

    # Individual tests

    @subtest
    def test_non_witness_transaction(self):
        """See if sending a regular transaction works, and create the utxos later tests use."""
        # Mine a block whose coinbase pays the test key's P2PKH script,
        # let it mature, then try to spend it.

        block = self.build_next_block(script_pubkey=self.p2pkh)
        # Every block here is mutated after create_block -- witness commitments,
        # inflated witnesses, swapped coinbases -- and all of that moves the weight
        # that nCongestion folds in. Re-derive before the grind; it sits in the pre-pow.
        rederive_block_congestion(block, self.nodes[0])
        block.solve()
        self.test_node.send_and_ping(msg_no_witness_block(block))  # make sure the block was processed
        assert_equal(self.nodes[0].getbestblockhash(), block.hash)
        coinbase = UTXO(block.vtx[0].sha256, 0, block.vtx[0].vout[0].nValue, self.p2pkh)

        self.generate(self.nodes[0], 99)  # let the block mature

        # Create a transaction that spends the coinbase into six P2PKH and six P2WPKH coins.
        split = coinbase.nValue // 12
        outputs = [(split, self.p2pkh)] * 6 + [(split, self.p2wpkh)] * 6
        outputs[0] = (coinbase.nValue - 11 * split, self.p2pkh)
        tx = self.spend([coinbase], outputs)

        # Check that serializing it with or without witness is the same
        # This is a sanity check of our testing framework.
        assert_equal(msg_no_witness_tx(tx).serialize(), msg_tx(tx).serialize())

        self.test_node.send_and_ping(msg_tx(tx))  # make sure the block was processed
        assert tx.hash in self.nodes[0].getrawrelaypool()
        # Save this transaction for later
        self.save_outputs(tx)
        self.generate(self.nodes[0], 1)

    @subtest
    def test_block_relay(self):
        """Test that block requests to NODE_WITNESS peer are with MSG_WITNESS_FLAG.

        Also test that we don't ask for blocks from unupgraded peers."""

        blocktype = 2 | MSG_WITNESS_FLAG

        # test_node has set NODE_WITNESS, so all getdata requests should be for
        # witness blocks.
        # Test announcing a block via inv results in a getdata, and that
        # announcing a block with a header results in a getdata
        block1 = self.build_next_block()
        block1.solve()

        # Send an empty headers message, to clear out any prior getheaders
        # messages that our peer may be waiting for us on.
        self.test_node.send_message(msg_headers())

        self.test_node.announce_block_and_wait_for_getdata(block1, use_header=False)
        assert self.test_node.last_message["getdata"].inv[0].type == blocktype
        test_witness_block(self.nodes[0], self.test_node, block1, True)

        block2 = self.build_next_block()
        block2.solve()

        self.test_node.announce_block_and_wait_for_getdata(block2, use_header=True)
        assert self.test_node.last_message["getdata"].inv[0].type == blocktype
        test_witness_block(self.nodes[0], self.test_node, block2, True)

        # Witness blocks and non-witness blocks should be different. Verify rpc getblock()
        # returns witness blocks, while getdata respects the requested type.
        block = self.build_next_block()
        self.update_witness_block_with_transactions(block, [])
        # This gives us a witness commitment.
        assert len(block.vtx[0].wit.vtxinwit) == 1
        assert len(block.vtx[0].wit.vtxinwit[0].scriptWitness.stack) == 1
        test_witness_block(self.nodes[0], self.test_node, block, accepted=True)
        # Now try to retrieve it...
        rpc_block = self.nodes[0].getblock(block.hash, 0)
        non_wit_block = self.test_node.request_block(block.sha256, 2)
        wit_block = self.test_node.request_block(block.sha256, 2 | MSG_WITNESS_FLAG)
        assert_equal(wit_block.serialize(), bytes.fromhex(rpc_block))
        assert_equal(wit_block.serialize(False), non_wit_block.serialize())
        assert_equal(wit_block.serialize(), block.serialize())

        # Test size, vsize, weight
        rpc_details = self.nodes[0].getblock(block.hash, 1)
        assert_equal(rpc_details["size"], len(block.serialize()))
        assert_equal(rpc_details["strippedsize"], len(block.serialize(False)))
        assert_equal(rpc_details["weight"], block.get_weight())

        # Upgraded node should not ask for blocks from unupgraded
        block4 = self.build_next_block()
        block4.solve()
        self.old_node.getdataset = set()

        # Blocks can be requested via direct-fetch (immediately upon processing the announcement)
        # or via parallel download (with an indeterminate delay from processing the announcement)
        # so to test that a block is NOT requested, we could guess a time period to sleep for,
        # and then check. We can avoid the sleep() by taking advantage of transaction getdata's
        # being processed after block getdata's, and announce a transaction as well,
        # and then check to see if that particular getdata has been received.
        # Since 0.14, inv's will only be responded to with a getheaders, so send a header
        # to announce this block.
        msg = msg_headers()
        msg.headers = [CBlockHeader(block4)]
        self.old_node.send_message(msg)
        self.old_node.announce_tx_and_wait_for_getdata(block4.vtx[0])
        assert block4.sha256 not in self.old_node.getdataset

    @subtest
    def test_witness_commitments(self):
        """Test witness commitments."""

        # First try a correct witness commitment.
        block = self.build_next_block()
        add_witness_commitment(block)
        # Every block here is mutated after create_block -- witness commitments,
        # inflated witnesses, swapped coinbases -- and all of that moves the weight
        # that nCongestion folds in. Re-derive before the grind; it sits in the pre-pow.
        rederive_block_congestion(block, self.nodes[0])
        block.solve()

        # Test the test -- witness serialization should be different
        assert msg_block(block).serialize() != msg_no_witness_block(block).serialize()

        # This empty block should be valid.
        test_witness_block(self.nodes[0], self.test_node, block, accepted=True)

        # Try to tweak the nonce
        block_2 = self.build_next_block()
        add_witness_commitment(block_2, nonce=28)
        block_2.solve()

        # The commitment should have changed!
        assert block_2.vtx[0].vout[-1] != block.vtx[0].vout[-1]

        # This should also be valid.
        test_witness_block(self.nodes[0], self.test_node, block_2, accepted=True)

        # Now test commitments with actual transactions: tx pays a P2WPKH output, and
        # tx2 spends it, with a witness, back to a P2PKH output.
        coin = self.take(self.p2pkh)
        tx = self.spend([coin], [(coin.nValue, self.p2wpkh)])
        tx2 = self.spend([UTXO(tx.sha256, 0, tx.vout[0].nValue, self.p2wpkh)], [(tx.vout[0].nValue, self.p2pkh)])

        block_3 = self.build_next_block()
        self.update_witness_block_with_transactions(block_3, [tx, tx2], nonce=1)
        # Add an extra OP_RETURN output that matches the witness commitment template,
        # even though it has extra data after the incorrect commitment.
        # This block should fail.
        block_3.vtx[0].vout.append(CTxOut(0, CScript([OP_RETURN, WITNESS_COMMITMENT_HEADER + ser_uint256(2), 10])))
        block_3.vtx[0].rehash()
        block_3.hashMerkleRoot = block_3.calc_merkle_root()
        block_3.solve()

        test_witness_block(self.nodes[0], self.test_node, block_3, accepted=False, reason='bad-witness-merkle-match')

        # Add a different commitment with different nonce, but in the
        # right location, and with some funds burned(!).
        # This should succeed (nValue shouldn't affect finding the
        # witness commitment).
        add_witness_commitment(block_3, nonce=0)
        block_3.vtx[0].vout[0].nValue -= 1
        block_3.vtx[0].vout[-1].nValue += 1
        block_3.vtx[0].rehash()
        block_3.hashMerkleRoot = block_3.calc_merkle_root()
        assert len(block_3.vtx[0].vout) == 4  # 3 OP_returns
        block_3.solve()
        test_witness_block(self.nodes[0], self.test_node, block_3, accepted=True)

        # Finally test that a block with no witness transactions can
        # omit the commitment.
        block_4 = self.build_next_block()
        tx3 = self.spend([UTXO(tx2.sha256, 0, tx2.vout[0].nValue, self.p2pkh)], [(tx2.vout[0].nValue, self.p2pkh)])
        assert tx3.wit.is_null()
        block_4.vtx.append(tx3)
        block_4.hashMerkleRoot = block_4.calc_merkle_root()
        block_4.solve()
        test_witness_block(self.nodes[0], self.test_node, block_4, with_witness=False, accepted=True)

        # Update available utxo's for use in later test.
        self.save_outputs(tx3)

    @subtest
    def test_block_malleability(self):

        # Make sure that a block that has too big a virtual size
        # because of a too-large coinbase witness is not permanently
        # marked bad.
        block = self.build_next_block()
        add_witness_commitment(block)
        # Every block here is mutated after create_block -- witness commitments,
        # inflated witnesses, swapped coinbases -- and all of that moves the weight
        # that nCongestion folds in. Re-derive before the grind; it sits in the pre-pow.
        rederive_block_congestion(block, self.nodes[0])
        block.solve()

        block.vtx[0].wit.vtxinwit[0].scriptWitness.stack.append(b'a' * 5000000)
        assert block.get_weight() > MAX_BLOCK_WEIGHT

        # We can't send over the p2p network, because this is too big to relay
        # TODO: repeat this test with a block that can be relayed
        assert_equal('bad-witness-nonce-size', self.nodes[0].submitblock(block.serialize().hex()))

        assert self.nodes[0].getbestblockhash() != block.hash

        block.vtx[0].wit.vtxinwit[0].scriptWitness.stack.pop()
        assert block.get_weight() < MAX_BLOCK_WEIGHT
        assert_equal(None, self.nodes[0].submitblock(block.serialize().hex()))

        assert self.nodes[0].getbestblockhash() == block.hash

        # Now make sure that malleating the witness reserved value doesn't
        # result in a block permanently marked bad.
        block = self.build_next_block()
        add_witness_commitment(block)
        # Every block here is mutated after create_block -- witness commitments,
        # inflated witnesses, swapped coinbases -- and all of that moves the weight
        # that nCongestion folds in. Re-derive before the grind; it sits in the pre-pow.
        rederive_block_congestion(block, self.nodes[0])
        block.solve()

        # Change the nonce -- should not cause the block to be permanently
        # failed
        block.vtx[0].wit.vtxinwit[0].scriptWitness.stack = [ser_uint256(1)]
        test_witness_block(self.nodes[0], self.test_node, block, accepted=False, reason='bad-witness-merkle-match')

        # Changing the witness reserved value doesn't change the block hash
        block.vtx[0].wit.vtxinwit[0].scriptWitness.stack = [ser_uint256(0)]
        test_witness_block(self.nodes[0], self.test_node, block, accepted=True)

    @subtest
    def test_witness_block_size(self):
        """Test that witness-bearing blocks are limited at base * 3 + total <= MAX_BLOCK_WEIGHT.

        A P2WPKH input's witness is two items, so the block is filled to the limit with
        base bytes (an OP_RETURN output of the coinbase, 4 weight units a byte), and the
        last few units are set with the witness: each signature of the child transaction
        is made 70 or 71 bytes long, 1 weight unit apart."""
        NUM_INPUTS = 4

        # A parent splitting one P2WPKH coin into NUM_INPUTS, and a child spending them all.
        coin = self.take(self.p2wpkh)
        child_value = coin.nValue // NUM_INPUTS
        outputs = [(child_value, self.p2wpkh)] * NUM_INPUTS
        outputs[0] = (coin.nValue - (NUM_INPUTS - 1) * child_value, self.p2wpkh)
        parent_tx = self.spend([coin], outputs)
        child_coins = [UTXO(parent_tx.sha256, i, parent_tx.vout[i].nValue, self.p2wpkh) for i in range(NUM_INPUTS)]

        def build(pad_length, sig_lengths):
            block = self.build_next_block()
            block.vtx[0].vout.append(CTxOut(0, CScript([OP_RETURN, b'\x00' * pad_length])))
            block.vtx[0].rehash()
            child_tx = self.spend(child_coins, [(coin.nValue, self.p2wpkh)], sig_lengths=sig_lengths)
            self.update_witness_block_with_transactions(block, [parent_tx, child_tx])
            return block

        # A pad of this size is pushed with OP_PUSHDATA4 and its script length is a 5-byte
        # compact size, so each byte more or less of it moves the weight by exactly 4.
        pad_length = 900000
        block = build(pad_length, [70] * NUM_INPUTS)
        additional_weight = MAX_BLOCK_WEIGHT + 1 - block.get_weight()
        assert additional_weight > 0
        # Lengthen 1 to NUM_INPUTS signatures by a byte, and the pad by the rest / 4.
        longer_sigs = (additional_weight - 1) % 4 + 1
        pad_length += (additional_weight - longer_sigs) // 4
        sig_lengths = [71] * longer_sigs + [70] * (NUM_INPUTS - longer_sigs)
        block = build(pad_length, sig_lengths)
        assert_equal(block.get_weight(), MAX_BLOCK_WEIGHT + 1)
        assert len(block.vtx[-1].wit.vtxinwit[0].scriptWitness.stack) == 2

        test_witness_block(self.nodes[0], self.test_node, block, accepted=False, reason='bad-blk-weight')

        # Now shorten a signature of the second transaction by a byte to make the block fit.
        sig_lengths[0] = 70
        block = build(pad_length, sig_lengths)
        assert block.get_weight() == MAX_BLOCK_WEIGHT

        test_witness_block(self.nodes[0], self.test_node, block, accepted=True)

        # Update available utxo's
        self.save_outputs(block.vtx[-1])

    @subtest
    def test_submit_block(self):
        """Test that submitblock validates the block it was handed, nonce included."""
        block = self.build_next_block()

        # A commitment computed over a custom nonce, with the nonce then dropped.
        # The node must not repair the coinbase on the miner's behalf: it rejects the
        # block and names the missing reserved value, rather than a merkle mismatch
        # against a nonce it substituted itself.
        add_witness_commitment(block, nonce=1)
        block.vtx[0].wit = CTxWitness()  # drop the nonce
        # The node weighs exactly the bytes submitted, so the multiplier is derived
        # last, after every change to the body.
        rederive_block_congestion(block, self.nodes[0])
        block.solve()
        assert_equal('bad-witness-nonce-size', self.nodes[0].submitblock(block.serialize().hex()))
        assert self.nodes[0].getbestblockhash() != block.hash

        # The standard nonce, supplied by the miner rather than filled in by the node.
        # This is the one documented line an external miner owes, and it makes what is
        # weighed and ground identical to what is validated.
        add_witness_commitment(block, nonce=0)
        rederive_block_congestion(block, self.nodes[0])
        block.solve()
        assert_equal(None, self.nodes[0].submitblock(block.serialize().hex()))
        assert_equal(self.nodes[0].getbestblockhash(), block.hash)

        # This time, add a tx with non-empty witness, but don't supply
        # the commitment.
        block_2 = self.build_next_block()

        add_witness_commitment(block_2)

        block_2.solve()

        # Drop commitment and nonce -- submitblock should not fill in.
        block_2.vtx[0].vout.pop()
        block_2.vtx[0].wit = CTxWitness()

        assert_equal('bad-txnmrklroot', self.nodes[0].submitblock(block_2.serialize().hex()))
        # Tip should not advance!
        assert self.nodes[0].getbestblockhash() != block_2.hash

    @subtest
    def test_extra_witness_data(self):
        """Test extra witness data in a transaction."""

        # First try extra witness data on a tx that doesn't require a witness
        coin = self.take(self.p2pkh)
        half = coin.nValue // 2
        tx = self.spend([coin], [(coin.nValue - half, self.p2wpkh), (half, self.p2pkh)])  # witness and non-witness output
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [CScript([])]
        block = self.build_next_block()
        self.update_witness_block_with_transactions(block, [tx])

        # Extra witness data should not be allowed.
        test_witness_block(self.nodes[0], self.test_node, block, accepted=False,
                           reason='mandatory-script-verify-flag-failed (Witness provided for non-witness script)')

        # Try extra signature data.  Ok if we're not spending a witness output.
        tx.wit.vtxinwit = []
        tx.vin[0].scriptSig = CScript(bytes(CScript([OP_0])) + bytes(tx.vin[0].scriptSig))
        block = self.build_next_block()
        self.update_witness_block_with_transactions(block, [tx])

        test_witness_block(self.nodes[0], self.test_node, block, accepted=True)

        # Now try extra witness/signature data on an input that DOES require a
        # witness
        tx2 = CTransaction()
        tx2.vin.append(CTxIn(COutPoint(tx.sha256, 0), b""))  # witness output
        tx2.vin.append(CTxIn(COutPoint(tx.sha256, 1), b""))  # non-witness
        tx2.vout.append(CTxOut(coin.nValue, self.p2wpkh))
        self.sign(tx2, [UTXO(tx.sha256, 0, tx.vout[0].nValue, self.p2wpkh), UTXO(tx.sha256, 1, tx.vout[1].nValue, self.p2pkh)])
        witness_stack = tx2.wit.vtxinwit[0].scriptWitness.stack
        p2pkh_script_sig = tx2.vin[1].scriptSig
        tx2.wit.vtxinwit[0].scriptWitness.stack = [CScript([CScriptNum(1)])] + witness_stack
        tx2.wit.vtxinwit[1].scriptWitness.stack = []

        block = self.build_next_block()
        self.update_witness_block_with_transactions(block, [tx2])

        # This has extra witness data, so it should fail: a P2WPKH witness is exactly
        # [signature, pubkey].
        test_witness_block(self.nodes[0], self.test_node, block, accepted=False,
                           reason='mandatory-script-verify-flag-failed (Witness program hash mismatch)')

        # Now get rid of the extra witness, but add extra scriptSig data
        tx2.vin[0].scriptSig = CScript([OP_TRUE])
        tx2.vin[1].scriptSig = CScript(bytes(CScript([OP_TRUE])) + bytes(p2pkh_script_sig))
        tx2.wit.vtxinwit[0].scriptWitness.stack = witness_stack
        tx2.wit.vtxinwit[1].scriptWitness.stack = []
        block = self.build_next_block()
        self.update_witness_block_with_transactions(block, [tx2])

        # This has extra signature data for a witness input, so it should fail.
        test_witness_block(self.nodes[0], self.test_node, block, accepted=False,
                           reason='mandatory-script-verify-flag-failed (Witness requires empty scriptSig)')

        # Now get rid of the extra scriptsig on the witness input, and verify
        # success (even with extra scriptsig data in the non-witness input)
        tx2.vin[0].scriptSig = b""
        block = self.build_next_block()
        self.update_witness_block_with_transactions(block, [tx2])

        test_witness_block(self.nodes[0], self.test_node, block, accepted=True)

        # Update utxo for later tests
        self.save_outputs(tx2)

    @subtest
    def test_witness_input_length(self):
        """Test that vin length must match vtxinwit length."""

        # Create a transaction that splits our utxo into many outputs
        coin = self.take(self.p2wpkh)
        value = coin.nValue // 10
        outputs = [(value, self.p2wpkh)] * 10
        outputs[0] = (coin.nValue - 9 * value, self.p2wpkh)
        tx = self.spend([coin], outputs)

        block = self.build_next_block()
        self.update_witness_block_with_transactions(block, [tx])
        test_witness_block(self.nodes[0], self.test_node, block, accepted=True)

        # Try various ways to spend tx that should all break.
        # This "broken" transaction serializer will not normalize
        # the length of vtxinwit.
        class BrokenCTransaction(CTransaction):
            def serialize_with_witness(self):
                flags = 0
                if not self.wit.is_null():
                    flags |= 1
                r = b""
                r += self.version.to_bytes(4, "little")
                if flags:
                    dummy = []
                    r += ser_vector(dummy)
                    r += flags.to_bytes(1, "little")
                r += ser_vector(self.vin)
                r += ser_vector(self.vout)
                if flags & 1:
                    r += self.wit.serialize()
                r += self.nLockTime.to_bytes(4, "little")
                r += self._pow_tail()
                return r

        tx2 = BrokenCTransaction()
        for i in range(10):
            tx2.vin.append(CTxIn(COutPoint(tx.sha256, i), b""))
        tx2.vout.append(CTxOut(coin.nValue, self.p2wpkh))
        self.sign(tx2, [UTXO(tx.sha256, i, tx.vout[i].nValue, self.p2wpkh) for i in range(10)])
        witness_stacks = [w.scriptWitness.stack for w in tx2.wit.vtxinwit]

        # First try using a too long vtxinwit
        tx2.wit.vtxinwit.append(CTxInWitness())
        tx2.wit.vtxinwit[10].scriptWitness.stack = list(witness_stacks[9])

        block = self.build_next_block()
        self.update_witness_block_with_transactions(block, [tx2])
        test_witness_block(self.nodes[0], self.test_node, block, accepted=False)

        # Now try using a too short vtxinwit
        tx2.wit.vtxinwit.pop()
        tx2.wit.vtxinwit.pop()

        block.vtx = [block.vtx[0]]
        self.update_witness_block_with_transactions(block, [tx2])
        # This block doesn't result in a specific reject reason, but an iostream exception:
        # "Exception 'CDataStream::read(): end of data: unspecified iostream_category error' (...) caught"
        test_witness_block(self.nodes[0], self.test_node, block, accepted=False)

        # Now make one of the intermediate witnesses be incorrect: input 5 loses its
        # signature, and a P2WPKH witness is exactly [signature, pubkey].
        tx2.wit.vtxinwit.append(CTxInWitness())
        tx2.wit.vtxinwit[-1].scriptWitness.stack = witness_stacks[9]
        tx2.wit.vtxinwit[5].scriptWitness.stack = witness_stacks[5][1:]

        block.vtx = [block.vtx[0]]
        self.update_witness_block_with_transactions(block, [tx2])
        test_witness_block(self.nodes[0], self.test_node, block, accepted=False,
                           reason='mandatory-script-verify-flag-failed (Witness program hash mismatch)')

        # Fix the broken witness and the block should be accepted.
        tx2.wit.vtxinwit[5].scriptWitness.stack = witness_stacks[5]
        block.vtx = [block.vtx[0]]
        self.update_witness_block_with_transactions(block, [tx2])
        test_witness_block(self.nodes[0], self.test_node, block, accepted=True)

        self.save_outputs(tx2)

    @subtest
    def test_tx_relay(self):
        """Test transaction relay with segwit active.

        Verify that relaypool:
        - rejects transactions with unnecessary/extra witnesses
        - accepts transactions with valid witnesses
        and that witness transactions are relayed to non-upgraded peers."""

        # Generate a transaction that doesn't require a witness, but send it
        # with a witness.  Should be rejected because we can't use a witness
        # when spending a non-witness output.
        coin = self.take(self.p2pkh)
        tx = self.spend([coin], [(coin.nValue, self.p2wpkh)])
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [b'a']
        tx.rehash()

        # Verify that unnecessary witnesses are rejected.
        self.test_node.announce_tx_and_wait_for_getdata(tx)
        assert_equal(len(self.nodes[0].getrawrelaypool()), 0)
        test_transaction_acceptance(self.nodes[0], self.test_node, tx, with_witness=True, accepted=False)

        # Verify that removing the witness succeeds.
        test_transaction_acceptance(self.nodes[0], self.test_node, tx, with_witness=False, accepted=True)
        tx_hash = tx.sha256

        # Now try to add extra witness data to a valid witness tx.
        tx2 = self.spend([UTXO(tx_hash, 0, tx.vout[0].nValue, self.p2wpkh)], [(tx.vout[0].nValue, self.p2wpkh)])
        tx2_coin = UTXO(tx2.sha256, 0, tx2.vout[0].nValue, self.p2wpkh)

        tx3 = self.spend([tx2_coin], [(tx2.vout[0].nValue, self.p2wpkh)])
        witness_stack = tx3.wit.vtxinwit[0].scriptWitness.stack

        # Add too-large for IsStandard witness and check that it does not enter reject filter
        tx3.wit.vtxinwit[0].scriptWitness.stack = [b'a' * 400000]
        balance_and_prove_tx(self.nodes[0], tx3, available_outputs={(tx2.sha256, 0): tx2.vout[0].nValue})

        # Node will not be blinded to the transaction, requesting it any number of times
        # if it is being announced via txid relay.
        # Node will be blinded to the transaction via wtxid, however.
        self.std_node.announce_tx_and_wait_for_getdata(tx3)
        self.std_wtx_node.announce_tx_and_wait_for_getdata(tx3, use_wtxid=True)
        test_transaction_acceptance(self.nodes[1], self.std_node, tx3, True, False, 'tx-size')
        self.std_node.announce_tx_and_wait_for_getdata(tx3)
        self.std_wtx_node.announce_tx_and_wait_for_getdata(tx3, use_wtxid=True, success=False)

        # Remove witness stuffing, instead add extra witness push on stack
        tx3.wit.vtxinwit[0].scriptWitness.stack = [CScript([CScriptNum(1)])] + witness_stack
        balance_and_prove_tx(self.nodes[0], tx3, available_outputs={(tx2.sha256, 0): tx2.vout[0].nValue})

        test_transaction_acceptance(self.nodes[0], self.test_node, tx2, with_witness=True, accepted=True)
        test_transaction_acceptance(self.nodes[0], self.test_node, tx3, with_witness=True, accepted=False)

        # Get rid of the extra witness, and verify acceptance.
        tx3.wit.vtxinwit[0].scriptWitness.stack = witness_stack
        # Also check that old_node gets a tx announcement, even though this is
        # a witness transaction.
        self.old_node.wait_for_inv([CInv(MSG_TX, tx2.sha256)])  # wait until tx2 was inv'ed
        test_transaction_acceptance(self.nodes[0], self.test_node, tx3, with_witness=True, accepted=True)
        self.old_node.wait_for_inv([CInv(MSG_TX, tx3.sha256)])

        # Test that getrawtransaction returns correct witness information
        # hash, size, vsize
        raw_tx = self.nodes[0].getrawtransaction(tx3.hash, 1)
        assert_equal(int(raw_tx["hash"], 16), tx3.calc_sha256(True))
        assert_equal(raw_tx["size"], len(tx3.serialize_with_witness()))
        vsize = tx3.get_vsize()
        assert_equal(raw_tx["vsize"], vsize)
        assert_equal(raw_tx["weight"], tx3.get_weight())
        # A P2WPKH witness: [signature, pubkey].
        assert_equal(len(raw_tx["vin"][0]["txinwitness"]), 2)
        assert_equal(raw_tx["vin"][0]["txinwitness"][0], witness_stack[0].hex())
        assert_equal(raw_tx["vin"][0]["txinwitness"][1], self.pubkey.hex())
        assert vsize != raw_tx["size"]

        # Cleanup: mine the transactions and update utxo for next test
        self.generate(self.nodes[0], 1)
        assert_equal(len(self.nodes[0].getrawrelaypool()), 0)

        self.save_outputs(tx3)

    @subtest
    def test_premature_coinbase_witness_spend(self):

        # A block whose coinbase pays a witness output.
        block = self.build_next_block(script_pubkey=self.p2wpkh)
        # This next line will rehash the coinbase and update the merkle
        # root, and solve.
        self.update_witness_block_with_transactions(block, [])
        test_witness_block(self.nodes[0], self.test_node, block, accepted=True)

        coinbase = UTXO(block.vtx[0].sha256, 0, block.vtx[0].vout[0].nValue, self.p2wpkh)
        spend_tx = self.spend([coinbase], [(coinbase.nValue, self.p2wpkh)])

        # Now test a premature spend.
        self.generate(self.nodes[0], 98)
        block2 = self.build_next_block()
        self.update_witness_block_with_transactions(block2, [spend_tx])
        test_witness_block(self.nodes[0], self.test_node, block2, accepted=False, reason='bad-txns-premature-spend-of-coinbase')

        # Advancing one more block should allow the spend.
        self.generate(self.nodes[0], 1)
        block2 = self.build_next_block()
        self.update_witness_block_with_transactions(block2, [spend_tx])
        test_witness_block(self.nodes[0], self.test_node, block2, accepted=True)
        self.sync_blocks()

    @subtest
    def test_uncompressed_pubkey(self):
        """Test uncompressed pubkey validity in segwit transactions.

        Uncompressed pubkeys are no longer supported in default relay policy,
        but (for now) are still valid in blocks."""

        # Segwit transactions using uncompressed pubkeys are not accepted
        # under default policy, but should still pass consensus.
        key, pubkey = generate_keypair(compressed=False)
        assert_equal(len(pubkey), 65)  # This should be an uncompressed pubkey

        utxo = self.take(self.p2pkh)

        # Test 1: P2WPKH
        # First create a P2WPKH output that uses an uncompressed pubkey
        pubkeyhash = hash160(pubkey)
        script_pkh = key_to_p2wpkh_script(pubkey)
        tx = self.spend([utxo], [(utxo.nValue, script_pkh)])

        # Confirm it in a block.
        block = self.build_next_block()
        self.update_witness_block_with_transactions(block, [tx])
        test_witness_block(self.nodes[0], self.test_node, block, accepted=True)

        # Now try to spend it. Send it to a P2PKH output of the same key, which we'll
        # use in the next test.
        script_pubkey = keyhash_to_p2pkh_script(pubkeyhash)
        tx2 = CTransaction()
        tx2.vin.append(CTxIn(COutPoint(tx.sha256, 0), b""))
        tx2.vout.append(CTxOut(tx.vout[0].nValue, script_pubkey))
        tx2.wit.vtxinwit.append(CTxInWitness())
        tx2.wit.vtxinwit[0].scriptWitness.stack = [pubkey]
        sign_input_segwitv0(tx2, 0, script_pubkey, tx.vout[0].nValue, key)
        balance_and_prove_tx(self.nodes[0], tx2, available_outputs={(tx.sha256, 0): tx.vout[0].nValue})

        # Should fail policy test.
        test_transaction_acceptance(self.nodes[0], self.test_node, tx2, True, False, 'non-mandatory-script-verify-flag (Using non-compressed keys in segwit)')
        # But passes consensus.
        block = self.build_next_block()
        self.update_witness_block_with_transactions(block, [tx2])
        test_witness_block(self.nodes[0], self.test_node, block, accepted=True)

        # Test 2: Uncompressed pubkeys remain valid in non-witness transactions.
        tx4 = CTransaction()
        tx4.vin.append(CTxIn(COutPoint(tx2.sha256, 0), b""))
        tx4.vout.append(CTxOut(tx2.vout[0].nValue, self.p2wpkh))
        tx4.vin[0].scriptSig = CScript([pubkey])
        sign_input_legacy(tx4, 0, script_pubkey, key)
        balance_and_prove_tx(self.nodes[0], tx4, available_outputs={(tx2.sha256, 0): tx2.vout[0].nValue})
        test_transaction_acceptance(self.nodes[0], self.test_node, tx4, False, True)
        block = self.build_next_block()
        self.update_witness_block_with_transactions(block, [tx4])
        test_witness_block(self.nodes[0], self.test_node, block, accepted=True)
        self.save_outputs(tx4)

    @subtest
    def test_signature_version_1(self):
        """Test the BIP143 signature hash of P2WPKH inputs: it commits to the spent amount."""
        prev_utxo = self.take(self.p2wpkh)

        # Test each hashtype
        for sigflag in [0, SIGHASH_ANYONECANPAY]:
            for hashtype in [SIGHASH_ALL, SIGHASH_NONE, SIGHASH_SINGLE]:
                hashtype |= sigflag

                def signed_spend(input_value):
                    return self.spend([prev_utxo], [(prev_utxo.nValue, self.p2wpkh)], hashtype=hashtype, values=[input_value])

                # Too-large input value
                block = self.build_next_block()
                self.update_witness_block_with_transactions(block, [signed_spend(prev_utxo.nValue + 1)])
                test_witness_block(self.nodes[0], self.test_node, block, accepted=False,
                                   reason='mandatory-script-verify-flag-failed (Script evaluated without error '
                                          'but finished with a false/empty top stack element')

                # Too-small input value
                block = self.build_next_block()
                self.update_witness_block_with_transactions(block, [signed_spend(prev_utxo.nValue - 1)])
                test_witness_block(self.nodes[0], self.test_node, block, accepted=False,
                                   reason='mandatory-script-verify-flag-failed (Script evaluated without error '
                                          'but finished with a false/empty top stack element')

                # Now try correct value
                tx = signed_spend(prev_utxo.nValue)
                block = self.build_next_block()
                self.update_witness_block_with_transactions(block, [tx])
                test_witness_block(self.nodes[0], self.test_node, block, accepted=True)

                prev_utxo = UTXO(tx.sha256, 0, tx.vout[0].nValue, self.p2wpkh)

        # A P2WPKH input may not have a scriptSig.
        tx2 = self.spend([prev_utxo], [(prev_utxo.nValue, self.p2wpkh)])
        signature, pubkey = tx2.wit.vtxinwit[0].scriptWitness.stack

        # Check that we can't have a scriptSig
        tx2.vin[0].scriptSig = CScript([signature, pubkey])
        tx2.wit.vtxinwit = []
        tx2.rehash()
        block = self.build_next_block()
        self.update_witness_block_with_transactions(block, [tx2])
        test_witness_block(self.nodes[0], self.test_node, block, accepted=False,
                           reason='mandatory-script-verify-flag-failed (Witness requires empty scriptSig)')

        # Move the signature to the witness.
        tx2.wit.vtxinwit.append(CTxInWitness())
        tx2.wit.vtxinwit[0].scriptWitness.stack = [signature, pubkey]
        tx2.vin[0].scriptSig = b""
        tx2.rehash()

        block = self.build_next_block()
        self.update_witness_block_with_transactions(block, [tx2])
        test_witness_block(self.nodes[0], self.test_node, block, accepted=True)

        self.save_outputs(tx2)

    @subtest
    def test_superfluous_witness(self):
        # Serialization of tx that puts witness flag to 3 always
        def serialize_with_bogus_witness(tx):
            flags = 3
            r = b""
            r += tx.version.to_bytes(4, "little")
            if flags:
                dummy = []
                r += ser_vector(dummy)
                r += flags.to_bytes(1, "little")
            r += ser_vector(tx.vin)
            r += ser_vector(tx.vout)
            if flags & 1:
                if (len(tx.wit.vtxinwit) != len(tx.vin)):
                    # vtxinwit must have the same length as vin
                    tx.wit.vtxinwit = tx.wit.vtxinwit[:len(tx.vin)]
                    for _ in range(len(tx.wit.vtxinwit), len(tx.vin)):
                        tx.wit.vtxinwit.append(CTxInWitness())
                r += tx.wit.serialize()
            r += tx.nLockTime.to_bytes(4, "little")
            return r

        class msg_bogus_tx(msg_tx):
            def serialize(self):
                return serialize_with_bogus_witness(self.tx)

        # A P2WPKH spend, which is never sent as it is (the coin stays saved).
        coin = next(coin for coin in self.utxo if coin.script_pubkey == self.p2wpkh)
        tx = self.spend([coin], [(coin.nValue, self.p2wpkh)])
        assert_raises_rpc_error(-22, "TX decode failed", self.nodes[0].decoderawtransaction, hexstring=serialize_with_bogus_witness(tx).hex(), iswitness=True)
        with self.nodes[0].assert_debug_log(['Unknown transaction optional data']):
            self.test_node.send_and_ping(msg_bogus_tx(tx))
        tx.wit.vtxinwit = []  # drop witness
        assert_raises_rpc_error(-22, "TX decode failed", self.nodes[0].decoderawtransaction, hexstring=serialize_with_bogus_witness(tx).hex(), iswitness=True)
        with self.nodes[0].assert_debug_log(['Superfluous witness record']):
            self.test_node.send_and_ping(msg_bogus_tx(tx))

    @subtest
    def test_wtxid_relay(self):
        # Use brand new nodes to avoid contamination from earlier tests
        self.wtx_node = self.nodes[0].add_p2p_connection(TestP2PConn(wtxidrelay=True), services=P2P_SERVICES)
        self.tx_node = self.nodes[0].add_p2p_connection(TestP2PConn(wtxidrelay=False), services=P2P_SERVICES)

        # Check wtxidrelay feature negotiation message through connecting a new peer
        def received_wtxidrelay():
            return (len(self.wtx_node.last_wtxidrelay) > 0)
        self.wtx_node.wait_until(received_wtxidrelay)

        # Create a Segwit output from a P2PKH UTXO
        # and announce it to the network
        coin = self.take(self.p2pkh)
        tx = self.spend([coin], [(coin.nValue, self.p2wpkh)])

        # Create a Segwit transaction
        tx2 = self.spend([UTXO(tx.sha256, 0, tx.vout[0].nValue, self.p2wpkh)], [(tx.vout[0].nValue, self.p2wpkh)])

        # Announce Segwit transaction with wtxid
        # and wait for getdata
        self.wtx_node.announce_tx_and_wait_for_getdata(tx2, use_wtxid=True)
        with p2p_lock:
            lgd = self.wtx_node.lastgetdata[:]
        assert_equal(lgd, [CInv(MSG_WTX, tx2.calc_sha256(True))])

        # Announce Segwit transaction from non wtxidrelay peer
        # and wait for getdata
        self.tx_node.announce_tx_and_wait_for_getdata(tx2, use_wtxid=False)
        with p2p_lock:
            lgd = self.tx_node.lastgetdata[:]
        assert_equal(lgd, [CInv(MSG_TX|MSG_WITNESS_FLAG, tx2.sha256)])

        # Send tx2 through; it's an orphan so won't be accepted
        with p2p_lock:
            self.wtx_node.last_message.pop("getdata", None)
        test_transaction_acceptance(self.nodes[0], self.wtx_node, tx2, with_witness=True, accepted=False)

        # Disconnect tx_node to avoid the possibility of it being selected for orphan resolution.
        self.tx_node.peer_disconnect()

        # Expect a request for parent (tx) by txid despite use of WTX peer
        self.wtx_node.wait_for_getdata([tx.sha256], timeout=60)
        with p2p_lock:
            lgd = self.wtx_node.lastgetdata[:]
        assert_equal(lgd, [CInv(MSG_WITNESS_TX, tx.sha256)])

        # Send tx through
        test_transaction_acceptance(self.nodes[0], self.wtx_node, tx, with_witness=False, accepted=True)

        # Check tx2 is there now
        assert_equal(tx2.hash in self.nodes[0].getrawrelaypool(), True)


if __name__ == '__main__':
    SegWitTest(__file__).main()
