#!/usr/bin/env python3
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Blocks and the relay pool with witness v2 (SLH-DSA) spends, post-quantum from block 1 (F-726).

Every transaction is made and signed by a vault. A v2 input carries a 7856-byte signature, so
v2 spends are heavy, and the limits that were sized for small signatures are reached with few
inputs. This test checks them with v2 spends:

1. A compact block whose v2 spends the receiving node already holds is rebuilt from its relay
   pool, with no getblocktxn round trip; a v2 spend it does not hold is fetched with one.
2. The relay pool's limits: a v2 transaction of exactly the largest weight at or under
   MAX_STANDARD_TX_WEIGHT is accepted and one 4 weight units heavier is refused ("tx-size");
   a chain of v2 spends reaching exactly the 101,000 vbyte descendant or ancestor size is
   accepted and one vbyte more is refused ("too-long-relaypool-chain").
3. A block filled to the weight limit with v2 spends is mined, relayed to the second node as a
   compact block rebuilt from its relay pool, and accepted; the spend that did not fit stays in
   both relay pools.
4. A reorg that disconnects that block puts its v2 spends back in the relay pools and the vault
   balances back to what they were; reconnecting it restores the state after it.

Signing an SLH-DSA input takes the vault most of a second, and the full block needs about 500
of them, so the vaults that fill it sign in parallel, one transaction each.
"""
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
import hashlib
import time

from test_framework.authproxy import JSONRPCException
from test_framework.blocktools import COINBASE_MATURITY
from test_framework.messages import (
    BlockTransactions,
    CBlock,
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    HeaderAndShortIDs,
    from_hex,
    msg_blocktxn,
    msg_cmpctblock,
    msg_sendcmpct,
)
from test_framework.p2p import P2PInterface, p2p_lock
from test_framework.script import CScript, OP_2, OP_RETURN
from test_framework.slhdsa import SIGNATURE_SIZE as SLHDSA_SIGNATURE_SIZE
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.txpow import prove_then_sign
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_greater_than_or_equal,
    get_rpc_proxy,
)

MAX_STANDARD_TX_WEIGHT = 400000     # src/policy/policy.h
MAX_BLOCK_WEIGHT = 4000000          # src/consensus/consensus.h
DEFAULT_BLOCK_RESERVED_WEIGHT = 8000  # src/policy/policy.h
SIZE_LIMIT_VB = 101000              # DEFAULT_{ANCESTOR,DESCENDANT}_SIZE_LIMIT_KVB * 1000

# Outputs to a v2 program no vault holds, to give a transaction weight without signatures.
FILLER_SCRIPT = CScript([OP_2, hashlib.sha256(b"p2p_pq_blocks filler").digest()])
FILLER_VALUE = 1
MAX_DATA_LEN = 75  # one-byte push opcode: each data byte adds exactly 4 weight units

# The full block: NUM_FILL vaults each send all of COINS_PER_FILL coins in one transaction.
NUM_FILL = 20
COINS_PER_FILL = 25
FILL_COIN = Decimal("0.001")
SIGN_THREADS = 10

RECONSTRUCTED = ("Successfully reconstructed block {} with 1 txn prefilled, {} txn from the relay pool "
                 "(incl at least 0 from extra pool) and {} txn requested")


def assert_rpc_error_exact(code, message, fun, *args):
    """Like assert_raises_rpc_error, but the whole message must match, not a substring."""
    try:
        fun(*args)
    except JSONRPCException as e:
        assert_equal(e.error["code"], code)
        assert_equal(e.error["message"], message)
        return
    raise AssertionError("No exception raised")


def signed_weight(tx):
    """The weight tx has once each (v2) input carries its SLH-DSA signature."""
    tx = CTransaction(tx)
    tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
    for w in tx.wit.vtxinwit:
        w.scriptWitness.stack = [bytes(SLHDSA_SIGNATURE_SIZE)]
    return tx.get_weight()


class P2PPQBlocksTest(QuicksilverTestFramework):
    def add_options(self, parser):
        self.add_vault_options(parser)

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        self.noban_tx_relay = True
        self.extra_args = [["-txpownocycle=1"], ["-txpownocycle=1"]]
        # One vault RPC signs up to 25 SLH-DSA inputs.
        self.rpc_timeout = 600

    def skip_test_if_missing_module(self):
        self.skip_if_no_vault()

    # --- helpers ---

    def script_of(self, vault, address):
        return bytes.fromhex(vault.getaddressinfo(address)["output_script"])

    def take_coin(self):
        """A confirmed coin of node 0's vault of at least 3 Hg that no case has taken yet."""
        coin = next(u for u in self.vault0.listunspent(1) if u["amount"] >= 3 and (u["txid"], u["vout"]) not in self.taken)
        self.taken.add((coin["txid"], coin["vout"]))
        return coin["txid"], coin["vout"], int(coin["amount"] * COIN)

    def build(self, inputs, outputs, n_filler, data_len, *, change=None):
        """A transaction spending inputs [(txid, vout, value)], paying outputs [CTxOut], n_filler
        filler outputs, a data output of data_len bytes and, if change is a script, the rest to it."""
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(txid, 16), vout)) for txid, vout, _ in inputs]
        tx.vout = list(outputs) + [CTxOut(FILLER_VALUE, FILLER_SCRIPT)] * n_filler
        tx.vout.append(CTxOut(0, CScript([OP_RETURN, b"\x42" * data_len])))
        if change is not None:
            rest = sum(value for _, _, value in inputs) - sum(o.nValue for o in tx.vout)
            assert_greater_than(rest, 0)
            tx.vout.append(CTxOut(rest, change))
        return tx

    def tune(self, make, max_weight):
        """make(n_filler, data_len) -> tx. Returns (n, L) for which make(n, L) has the largest
        weight at or under max_weight and make(n, L + 1) weighs exactly 4 more."""
        n = max(0, (max_weight - signed_weight(make(0, 1))) // 172)
        while n > 0 and signed_weight(make(n, 1)) > max_weight:
            n -= 1
        data_len = 1 + (max_weight - signed_weight(make(n, 1))) // 4
        assert 1 <= data_len < MAX_DATA_LEN, data_len
        under, over = signed_weight(make(n, data_len)), signed_weight(make(n, data_len + 1))
        assert max_weight - 4 < under <= max_weight
        assert_equal(over, under + 4)
        return n, data_len

    def sign(self, vault, tx):
        """The vault signs tx (proved first, the witness v2 order). Returns the signed hex."""
        t0 = time.time()
        signed = prove_then_sign(vault, tx.serialize().hex(), node=self.nodes[0])
        assert signed["complete"], signed.get("errors")
        decoded = self.nodes[0].decoderawtransaction(signed["hex"])
        assert_equal(decoded["weight"], signed_weight(tx))
        for vin in decoded["vin"]:
            assert_equal(len(vin["txinwitness"]), 1)
            assert_equal(len(vin["txinwitness"][0]) // 2, SLHDSA_SIGNATURE_SIZE)
        self.log.debug(f"signed {len(tx.vin)} input(s), weight {decoded['weight']}, in {time.time() - t0:.2f}s")
        return signed["hex"], decoded

    def vault_balances(self):
        return {(i, name): node.get_vault_rpc(name).getbalances()["mine"]
                for i, node in enumerate(self.nodes) for name in node.listvaults()}

    def compact_block(self, blockhash):
        block = from_hex(CBlock(), self.nodes[0].getblock(blockhash, 0))
        block.rehash()
        for tx in block.vtx:
            tx.rehash()
        cmpct = HeaderAndShortIDs()
        cmpct.initialize_from_block(block, prefill_list=[0], use_witness=True)
        return block, msg_cmpctblock(cmpct.to_p2p())

    def assert_v2_spend(self, node, txid, blockhash=None):
        tx = node.getrawtransaction(txid, 1, blockhash)
        for vin in tx["vin"]:
            assert_equal(len(vin["txinwitness"][0]) // 2, SLHDSA_SIGNATURE_SIZE)
        for vout in tx["vout"]:
            assert vout["output_script"]["type"] in ("witness_v2_slhdsa", "nulldata")

    # --- cases ---

    def run_test(self):
        node0, node1 = self.nodes
        self.vault0 = node0.get_vault_rpc(self.default_vault_name)
        self.mining_address = self.vault0.getnewaddress()
        assert_equal(self.vault0.getaddressinfo(self.mining_address)["witness_version"], 2)
        self.generatetoaddress(node0, COINBASE_MATURITY + 30, self.mining_address)
        self.taken = set()

        self.test_compact_block_reconstruction()
        self.test_relaypool_limits()
        self.test_full_block()
        self.test_reorg()

    def test_compact_block_reconstruction(self):
        node0, node1 = self.nodes
        self.log.info("A compact block of v2 spends the node holds is rebuilt from its relay pool")
        peer = node1.add_p2p_connection(P2PInterface())
        peer.send_and_ping(msg_sendcmpct(announce=False, version=2))
        to_node1 = node1.getnewaddress()
        txids = [self.vault0.sendtoaddress(to_node1, 1) for _ in range(3)]
        self.sync_relaypools()
        assert_equal(set(node1.getrawrelaypool()), set(txids))

        self.disconnect_nodes(0, 1)
        blockhash = self.generatetoaddress(node0, 1, self.mining_address, sync_fun=self.no_op)[0]
        block, cmpct = self.compact_block(blockhash)
        assert_equal({tx.hash for tx in block.vtx[1:]}, set(txids))
        for txid in txids:
            self.assert_v2_spend(node0, txid, blockhash)
        with node1.assert_debug_log([RECONSTRUCTED.format(blockhash, 3, 0)]):
            peer.send_and_ping(cmpct)
        assert_equal(node1.getbestblockhash(), blockhash)
        with p2p_lock:
            assert "getblocktxn" not in peer.last_message
        assert_equal(node1.getrawrelaypool(), [])

        self.log.info("A v2 spend the node does not hold is fetched with getblocktxn")
        txid = self.vault0.sendtoaddress(to_node1, 1)
        assert txid not in node1.getrawrelaypool()
        blockhash = self.generatetoaddress(node0, 1, self.mining_address, sync_fun=self.no_op)[0]
        block, cmpct = self.compact_block(blockhash)
        assert_equal([tx.hash for tx in block.vtx[1:]], [txid])
        with node1.assert_debug_log([RECONSTRUCTED.format(blockhash, 0, 1)]):
            peer.send_and_ping(cmpct)
            with p2p_lock:
                assert_equal(peer.last_message["getblocktxn"].block_txn_request.to_absolute(), [1])
            response = msg_blocktxn()
            response.block_transactions = BlockTransactions(block.sha256, [block.vtx[1]])
            peer.send_and_ping(response)
        assert_equal(node1.getbestblockhash(), blockhash)
        node1.disconnect_p2ps()
        self.connect_nodes(0, 1)
        self.sync_all()

    def test_relaypool_limits(self):
        node0, node1 = self.nodes
        change = self.script_of(self.vault0, self.vault0.getrawchangeaddress())

        self.log.info("A v2 transaction at the standard weight limit is accepted; 4 weight units more is refused")
        # It also funds the full block: COINS_PER_FILL coins to each of NUM_FILL vaults.
        self.fill_vaults = []
        fill_outputs = []
        for i in range(NUM_FILL):
            node = self.nodes[i % 2]
            name = f"fill{i}"
            node.createvault(vault_name=name)
            vault = node.get_vault_rpc(name)
            self.fill_vaults.append((i % 2, name))
            spk = self.script_of(vault, vault.getnewaddress())
            fill_outputs += [CTxOut(int(FILL_COIN * COIN), spk)] * COINS_PER_FILL
        coin = [self.take_coin()]
        def make(n, data_len):
            return self.build(coin, fill_outputs, n, data_len, change=change)
        n, data_len = self.tune(make, MAX_STANDARD_TX_WEIGHT)
        over_hex, over = self.sign(self.vault0, make(n, data_len + 1))
        under_hex, under = self.sign(self.vault0, make(n, data_len))
        assert_greater_than(over["weight"], MAX_STANDARD_TX_WEIGHT)
        assert_greater_than_or_equal(MAX_STANDARD_TX_WEIGHT, under["weight"])
        self.log.info(f"weights: {under['weight']} accepted, {over['weight']} refused")
        assert_rpc_error_exact(-26, "tx-size", node0.sendrawtransaction, over_hex)
        assert_equal(node0.sendrawtransaction(under_hex), under["txid"])
        assert_equal(node0.getrelaypoolentry(under["txid"])["weight"], under["weight"])
        self.sync_relaypools()

        self.log.info("A chain of v2 spends reaches the 101,000 vbyte descendant size exactly; one vbyte more is refused")
        to_self = self.script_of(self.vault0, self.vault0.getnewaddress())
        parent_coin = int(Decimal("1") * COIN)
        coin = [self.take_coin()]
        def make_parent(n, data_len):
            return self.build(coin, [CTxOut(parent_coin, to_self)] * 2, n, data_len, change=change)
        n, data_len = self.tune(make_parent, 4 * 88000)
        parent_hex, parent = self.sign(self.vault0, make_parent(n, data_len))
        node0.sendrawtransaction(parent_hex)
        child1_hex, child1 = self.sign(self.vault0, self.build([(parent["txid"], 0, parent_coin)], [], 0, 1, change=to_self))
        node0.sendrawtransaction(child1_hex)
        room = SIZE_LIMIT_VB - parent["vsize"] - child1["vsize"]
        def make_child2(n, data_len):
            return self.build([(parent["txid"], 1, parent_coin)], [], n, data_len, change=to_self)
        n, data_len = self.tune(make_child2, 4 * room)
        over_hex, over = self.sign(self.vault0, make_child2(n, data_len + 1))
        exact_hex, exact = self.sign(self.vault0, make_child2(n, data_len))
        assert_equal(exact["vsize"], room)
        assert_equal(over["vsize"], room + 1)
        assert_rpc_error_exact(-26, f"too-long-relaypool-chain, exceeds descendant size limit for tx {parent['txid']} [limit: {SIZE_LIMIT_VB}]",
                               node0.sendrawtransaction, over_hex)
        node0.sendrawtransaction(exact_hex)
        assert_equal(node0.getrelaypoolentry(parent["txid"])["descendantsize"], SIZE_LIMIT_VB)
        assert_equal(node0.getrelaypoolentry(parent["txid"])["descendantcount"], 3)

        self.log.info("A v2 spend of two v2 parents reaches the 101,000 vbyte ancestor size exactly; one vbyte more is refused")
        parents = []
        for _ in range(2):
            coin = [self.take_coin()]
            def make_ancestor_parent(n, data_len, coin=coin):
                return self.build(coin, [CTxOut(parent_coin, to_self)], n, data_len, change=change)
            n, data_len = self.tune(make_ancestor_parent, 4 * 48000)
            parent_hex, parent = self.sign(self.vault0, make_ancestor_parent(n, data_len))
            node0.sendrawtransaction(parent_hex)
            parents.append(parent)
        room = SIZE_LIMIT_VB - parents[0]["vsize"] - parents[1]["vsize"]
        def make_child(n, data_len):
            return self.build([(p["txid"], 0, parent_coin) for p in parents], [], n, data_len, change=to_self)
        n, data_len = self.tune(make_child, 4 * room)
        over_hex, over = self.sign(self.vault0, make_child(n, data_len + 1))
        exact_hex, exact = self.sign(self.vault0, make_child(n, data_len))
        assert_equal(exact["vsize"], room)
        assert_equal(over["vsize"], room + 1)
        assert_rpc_error_exact(-26, f"too-long-relaypool-chain, exceeds ancestor size limit [limit: {SIZE_LIMIT_VB}]",
                               node0.sendrawtransaction, over_hex)
        node0.sendrawtransaction(exact_hex)
        assert_equal(node0.getrelaypoolentry(exact["txid"])["ancestorsize"], SIZE_LIMIT_VB)
        assert_equal(node0.getrelaypoolentry(exact["txid"])["ancestorcount"], 3)

        # Confirm them all, so the next case starts with an empty relay pool and confirmed coins.
        self.sync_relaypools()
        assert_equal(len(node1.getrawrelaypool()), 7)
        self.generatetoaddress(node0, 1, self.mining_address)
        assert_equal(node0.getrawrelaypool(), [])
        assert_equal(node1.getrawrelaypool(), [])
        for i, name in self.fill_vaults:
            assert_equal(len(self.nodes[i].get_vault_rpc(name).listunspent()), COINS_PER_FILL)

    def test_full_block(self):
        node0, node1 = self.nodes
        self.log.info(f"{NUM_FILL} vaults each send their {COINS_PER_FILL} v2 coins in one transaction")
        self.nodes[0].createvault(vault_name="recv")
        self.recv = node0.get_vault_rpc("recv")
        recv_address = self.recv.getnewaddress()

        def send_all(fill):
            i, name = fill
            rpc = get_rpc_proxy(f"{self.nodes[i].url}/vault/{name}", i, timeout=self.rpc_timeout)
            t0 = time.time()
            txid = rpc.sendall([recv_address])["txid"]
            return txid, time.time() - t0
        t0 = time.time()
        with ThreadPoolExecutor(SIGN_THREADS) as pool:
            sent = list(pool.map(send_all, self.fill_vaults))
        self.log.info(f"{NUM_FILL * COINS_PER_FILL} inputs signed in {time.time() - t0:.1f}s "
                      f"({max(s for _, s in sent):.1f}s the slowest transaction)")
        txids = {txid for txid, _ in sent}
        self.sync_relaypools()
        assert_equal(set(node1.getrawrelaypool()), txids)
        self.pool_before = txids
        entries = {txid: node0.getrelaypoolentry(txid) for txid in txids}
        assert_equal(len({e["weight"] for e in entries.values()}), 1)
        for txid in txids:
            self.assert_v2_spend(node0, txid)
        self.balances_before = self.vault_balances()
        assert_equal(self.recv.getbalances()["mine"]["untrusted_pending"], NUM_FILL * COINS_PER_FILL * FILL_COIN)

        self.log.info("They fill a block to the weight limit, relayed to node 1 as a compact block from its relay pool")
        log_start = node1.debug_log_size()
        self.block = self.generatetoaddress(node0, 1, self.mining_address)[0]
        block = node0.getblock(self.block)
        included = block["tx"][1:]
        left_out = txids - set(included)
        assert set(included) <= txids
        tx_weights = [entries[txid]["weight"] for txid in included]
        self.log.info(f"block weight {block['weight']}, size {block['size']}, {len(included)} transactions in, "
                      f"{len(left_out)} left out")
        assert_greater_than_or_equal(MAX_BLOCK_WEIGHT, block["weight"])
        # Full: the block is within one included transaction's weight of the limit, and each spend
        # left out is one the template could not take (BlockAssembler::TestPackage: the reserved
        # weight plus the included weight plus its own reaches the limit).
        assert_greater_than(block["weight"], MAX_BLOCK_WEIGHT - max(tx_weights))
        assert_greater_than(len(left_out), 0)
        for txid in left_out:
            assert_greater_than_or_equal(DEFAULT_BLOCK_RESERVED_WEIGHT + sum(tx_weights) + 4 * entries[txid]["vsize"],
                                         MAX_BLOCK_WEIGHT)
        assert_equal(len(included), 19)
        assert_equal(len(left_out), 1)

        assert_equal(node1.getbestblockhash(), self.block)
        with open(node1.debug_log_path, encoding="utf-8") as log:
            log.seek(log_start)
            assert RECONSTRUCTED.format(self.block, len(included), 0) in log.read()
        assert_equal(set(node0.getrawrelaypool()), left_out)
        assert_equal(set(node1.getrawrelaypool()), left_out)
        self.pool_after = left_out
        self.balances_after = self.vault_balances()
        recv = self.recv.getbalances()["mine"]
        assert_equal(recv["trusted"], len(included) * COINS_PER_FILL * FILL_COIN)
        assert_equal(recv["untrusted_pending"], len(left_out) * COINS_PER_FILL * FILL_COIN)

    def test_reorg(self):
        self.log.info("Disconnecting the full block puts its v2 spends back in the relay pools and the balances back")
        tip = self.nodes[0].getblockheader(self.block)["previousblockhash"]
        for node in self.nodes:
            node.invalidateblock(self.block)
        for node in self.nodes:
            assert_equal(node.getbestblockhash(), tip)
            assert_equal(set(node.getrawrelaypool()), self.pool_before)
        assert_equal(self.vault_balances(), self.balances_before)

        self.log.info("Reconnecting it confirms them again")
        for node in self.nodes:
            node.reconsiderblock(self.block)
        for node in self.nodes:
            assert_equal(node.getbestblockhash(), self.block)
            assert_equal(set(node.getrawrelaypool()), self.pool_after)
        assert_equal(self.vault_balances(), self.balances_after)


if __name__ == '__main__':
    P2PPQBlocksTest(__file__).main()
