#!/usr/bin/env python3
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The vault's post-quantum (witness v2, SLH-DSA) addresses (F-724) on sandbox.

-testactivationheight=pqfork@N starts the witness v2 rules with block N, and
-testactivationheight=secpsunset@M stops secp256k1 signatures from block M.

- Before N the default address is bech32 and the vault makes no v2 output.
- From N the default address and change type are slhdsa; the vault receives to,
  spends from and sends change to v2 addresses, and its coinbase payouts are v2.
- From N slhdsa is the only type (D8): other address types, payments to them and
  -addresstype/-changetype of another type are refused or ignored. A P2WPKH coin
  still moves into a v2 address until M: that is the migration path. A data
  (OP_RETURN) output stays allowed.
- From M only v2 coins can move: a spend of a P2WPKH or P2PKH coin is refused
  with a clear error.
- A vault restored from its seed (its pkh()/wpkh() descriptors) derives the same
  v2 keys and finds the v2 coins again.
"""

from decimal import Decimal

from test_framework.address import program_to_witness
from test_framework import slhdsa
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
)

PQ_FORK = 150
SECP_SUNSET = 240
SLHDSA_SIG_SIZE = 7856
SLHDSA_KEYPOOL = 20  # the slh() look-ahead (SLHDSA_KEYPOOL_SIZE)


class VaultPQTest(QuicksilverTestFramework):
    def add_options(self, parser):
        self.add_vault_options(parser)

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [[
            "-txpownocycle=1",
            # The restore below needs the real look-ahead: the framework's keypool=1 is a gap limit of one,
            # and an address handed out but never paid (getrawchangeaddress below) would end the search.
            f"-keypool={SLHDSA_KEYPOOL}",
            f"-testactivationheight=pqfork@{PQ_FORK}",
            f"-testactivationheight=secpsunset@{SECP_SUNSET}",
        ]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_vault()

    # --- helpers ---

    def mine_to_tip(self, height, address):
        node = self.nodes[0]
        need = height - node.getblockcount()
        assert need >= 0
        if need:
            self.generatetoaddress(node, need, address)
        assert_equal(node.getblockcount(), height)

    def coinbase_type(self, height):
        node = self.nodes[0]
        cb = node.getblock(node.getblockhash(height), 2)["tx"][0]
        return cb["vout"][0]["output_script"]["type"]

    def is_v2(self, vault, address):
        info = vault.getaddressinfo(address)
        return info.get("witness_version") == 2 and len(info.get("witness_program", "")) == 64

    def utxo(self, vault, txid, address):
        for u in vault.listunspent(0):
            if u["txid"] == txid and u["address"] == address:
                return u
        raise AssertionError(f"no output to {address} in {txid}")

    def decoded(self, txid):
        return self.nodes[0].get_vault_rpc(self.default_vault_name).gettransaction(txid, True)["decoded"]

    def witness_sizes(self, txid):
        tx = self.decoded(txid)
        return [len(bytes.fromhex(w)) for vin in tx["vin"] for w in vin.get("txinwitness", [])]

    def change_addresses(self, vault, txid):
        tx = self.decoded(txid)
        out = []
        for vout in tx["vout"]:
            address = vout["output_script"].get("address")
            if address and vault.getaddressinfo(address)["ischange"]:
                out.append(address)
        return out

    # --- test ---

    def run_test(self):
        node = self.nodes[0]
        w = node.get_vault_rpc(self.default_vault_name)

        self.log.info("Before the fork: bech32 by default, no v2 outputs")
        miner_addr = w.getnewaddress()
        assert miner_addr.startswith("shg1q"), miner_addr
        assert_equal(w.getaddressinfo(miner_addr)["witness_version"], 0)
        assert w.getrawchangeaddress().startswith("shg1q")
        self.mine_to_tip(120, miner_addr)
        assert_equal(self.coinbase_type(120), "witness_v0_keyhash")
        assert_raises_rpc_error(-12, f"slhdsa addresses cannot be used before the post-quantum fork height ({PQ_FORK})",
                                w.getnewaddress, "", "slhdsa")
        assert_raises_rpc_error(-12, "post-quantum fork height", w.getrawchangeaddress, "slhdsa")
        # A v2 address from elsewhere is refused as a recipient: anyone could take the coins before the fork.
        pk, _ = slhdsa.keygen(bytes(range(48)))
        foreign_v2 = program_to_witness(2, pk)
        assert_raises_rpc_error(None, "post-quantum fork height", w.sendtoaddress, foreign_v2, 1)
        assert_raises_rpc_error(None, "post-quantum fork height", w.sendall, [foreign_v2])
        assert_raises_rpc_error(None, "post-quantum fork height", w.send, outputs=[{miner_addr: 1}], options={"change_type": "slhdsa"})

        self.log.info("From the fork: slhdsa by default for addresses, change and the coinbase")
        self.mine_to_tip(PQ_FORK - 1, miner_addr)
        v2_addrs = [w.getnewaddress() for _ in range(3)]
        for address in v2_addrs:
            assert address.startswith("shg1z"), address
            assert self.is_v2(w, address)
            info = w.getaddressinfo(address)
            assert info["ismine"] and info["solvable"] and not info["ischange"]
            assert_equal(info["pubkey"], info["witness_program"])
        assert_equal(w.getaddressinfo(v2_addrs[0])["hdkeypath"], "m/360h/1h/0h/0h/0h")
        assert self.is_v2(w, w.getrawchangeaddress())
        # D8: no other type from the fork, whether asked for by name or set at startup.
        only_slhdsa = "Error: Only slhdsa addresses are accepted."
        assert_raises_rpc_error(-12, only_slhdsa, w.getnewaddress, "", "bech32")
        assert_raises_rpc_error(-12, only_slhdsa, w.getnewaddress, "", "base58")
        assert_raises_rpc_error(-12, only_slhdsa, w.getrawchangeaddress, "bech32")
        assert_raises_rpc_error(-5, only_slhdsa, w.createvaultdescriptor, "bech32m")

        self.log.info("Receive to v2 (with v2 change)")
        receive_txids = [w.sendtoaddress(a, amount) for a, amount in zip(v2_addrs, [10, 5, 5])]
        self.generatetoaddress(node, 1, w.getnewaddress())
        assert_equal(self.coinbase_type(PQ_FORK), "witness_v2_slhdsa")
        for txid in receive_txids:
            change = self.change_addresses(w, txid)
            assert_equal(len(change), 1)
            assert self.is_v2(w, change[0])

        self.log.info("From the fork: payments only to slhdsa addresses (D8)")
        node.createvault("recv")
        w2 = node.get_vault_rpc("recv")
        old_dest = miner_addr
        not_pq = f"Error: Only slhdsa addresses are accepted. {old_dest} is not one."
        assert_raises_rpc_error(-6, not_pq, w.sendtoaddress, old_dest, 1)
        assert_raises_rpc_error(-6, not_pq, w.sendmany, {old_dest: 1})
        assert_raises_rpc_error(-4, not_pq, w.send, outputs=[{old_dest: 1}])
        assert_raises_rpc_error(-5, not_pq, w.sendall, [old_dest])
        raw = node.createrawtransaction([], [{old_dest: 1}])
        assert_raises_rpc_error(-4, not_pq, w.fundrawtransaction, raw)
        assert_raises_rpc_error(-4, not_pq, w.vaultcreatefundedpsqt, [], [{old_dest: 1}])
        # Change: a non-slhdsa change address or change type asked for in the call is refused.
        assert_raises_rpc_error(-4, not_pq, w.send, outputs=[{v2_addrs[0]: 1}], options={"change_address": old_dest})
        assert_raises_rpc_error(-4, only_slhdsa, w.send, outputs=[{v2_addrs[0]: 1}], options={"change_type": "bech32"})
        # A data output is still allowed, beside a v2 payment.
        res = w.send(outputs=[{"data": "5153"}, {v2_addrs[0]: 1}])
        assert res["complete"]
        assert any(v["output_script"]["type"] == "nulldata" for v in self.decoded(res["txid"])["vout"])

        self.log.info("Send from v2: one input, then several, change to v2")
        dest = w2.getnewaddress()
        assert self.is_v2(w2, dest)
        one = self.utxo(w, receive_txids[0], v2_addrs[0])
        res = w.send(outputs=[{dest: 3}], options={"inputs": [{"txid": one["txid"], "vout": one["vout"]}], "add_inputs": False})
        assert res["complete"]
        assert_equal(self.witness_sizes(res["txid"]), [SLHDSA_SIG_SIZE])
        change = self.change_addresses(w, res["txid"])
        assert_equal(len(change), 1)
        assert self.is_v2(w, change[0])
        several = [self.utxo(w, receive_txids[i], v2_addrs[i]) for i in (1, 2)]
        res = w.send(outputs=[{dest: 9}], options={"inputs": [{"txid": u["txid"], "vout": u["vout"]} for u in several], "add_inputs": False})
        assert res["complete"]
        assert_equal(self.witness_sizes(res["txid"]), [SLHDSA_SIG_SIZE, SLHDSA_SIG_SIZE])
        self.generatetoaddress(node, 1, w.getnewaddress())
        assert_equal(w2.getreceivedbyaddress(dest), Decimal(12))
        assert_equal(w.gettransaction(res["txid"])["confirmations"], 1)

        self.log.info("PSQT and sendall from v2: proved first, then signed (F-623)")
        dest2 = w2.getnewaddress()
        v2_coins = [u for u in w.listunspent(1) if self.is_v2(w, u["address"])]
        assert_greater_than(len(v2_coins), 1)
        c0, c1 = v2_coins[:2]
        # A PSQT with no proof yet: a DEFAULT signature on a v2 input covers the proof, so the vault refuses.
        unproved = w.createpsqt([{"txid": c0["txid"], "vout": c0["vout"]}], [{dest2: c0["amount"]}])
        assert_raises_rpc_error(-25, "The transfer has no proof-of-work yet, and a slhdsa signature covers it. Prove the transfer, then sign it.",
                                w.vaultprocesspsqt, unproved)
        # A funded PSQT carries its proof, so the vault signs it and it relays.
        funded = w.vaultcreatefundedpsqt([{"txid": c0["txid"], "vout": c0["vout"]}], [{dest2: c0["amount"]}], 0, {"add_inputs": False})
        res = w.vaultprocesspsqt(funded["psqt"])
        assert res["complete"]
        txid = node.sendrawtransaction(res["hex"])
        assert_equal(self.witness_sizes(txid), [SLHDSA_SIG_SIZE])
        # sendall builds its own body, then proves it before signing.
        res = w.sendall(recipients=[dest2], inputs=[{"txid": c1["txid"], "vout": c1["vout"]}])
        assert res["complete"]
        assert_equal(self.witness_sizes(res["txid"]), [SLHDSA_SIG_SIZE])
        self.generatetoaddress(node, 1, w.getnewaddress())
        assert_equal(w2.getreceivedbyaddress(dest2), c0["amount"] + c1["amount"])

        self.log.info("Between the fork and the sunset a P2WPKH coin moves into a v2 address (the migration)")
        secp_coin = next(u for u in w.listunspent() if u["address"] == miner_addr)
        res = w.send(outputs=[{dest: 2}], options={"inputs": [{"txid": secp_coin["txid"], "vout": secp_coin["vout"]}], "add_inputs": False})
        assert res["complete"]
        tx = self.decoded(res["txid"])
        assert_equal(len(tx["vin"]), 1)
        assert all(self.is_v2(w, v["output_script"]["address"]) or self.is_v2(w2, v["output_script"]["address"]) for v in tx["vout"])
        assert_equal(len(self.change_addresses(w, res["txid"])), 1)
        self.generatetoaddress(node, 1, w.getnewaddress())
        assert_equal(w.gettransaction(res["txid"])["confirmations"], 1)
        assert_equal(w2.getreceivedbyaddress(dest), Decimal(14))

        self.log.info("-addresstype and -changetype of another type are ignored from the fork, with one warning")
        self.restart_node(0, extra_args=self.extra_args[0] + ["-addresstype=bech32", "-changetype=bech32"])
        w = node.get_vault_rpc(self.default_vault_name)
        with node.assert_debug_log(["Warning: -addresstype=bech32 is ignored: only slhdsa addresses are used."]):
            assert self.is_v2(w, w.getnewaddress())
        with node.assert_debug_log(["Warning: -changetype=bech32 is ignored: change is always slhdsa."]):
            assert self.is_v2(w, w.getrawchangeaddress())
        with node.assert_debug_log(expected_msgs=[], unexpected_msgs=["type=bech32 is ignored"]):
            assert self.is_v2(w, w.getnewaddress())
            # An amount no single coin matches, so the spend has change.
            txid = w.sendtoaddress(dest, Decimal("3.21"))
        change = self.change_addresses(w, txid)
        assert_equal(len(change), 1)
        assert self.is_v2(w, change[0])
        self.restart_node(0)
        w = node.get_vault_rpc(self.default_vault_name)
        w2 = node.get_vault_rpc("recv")

        self.log.info("After the sunset only v2 coins move")
        self.mine_to_tip(SECP_SUNSET - 1, w.getnewaddress())
        assert_equal(self.coinbase_type(SECP_SUNSET - 1), "witness_v2_slhdsa")
        secp_coin = next(u for u in w.listunspent() if u["address"] == miner_addr)
        assert_raises_rpc_error(-4, "Insufficient funds: only slhdsa coins can be spent.",
                                w.send, outputs=[{dest: 1}],
                                options={"inputs": [{"txid": secp_coin["txid"], "vout": secp_coin["vout"]}], "add_inputs": False})
        assert_raises_rpc_error(-6, "Insufficient funds: only slhdsa coins can be spent.", w.sendall, recipients=[dest], inputs=[{"txid": secp_coin["txid"], "vout": secp_coin["vout"]}])
        # Automatic selection uses the v2 coins only.
        v2_balance = sum(u["amount"] for u in w.listunspent() if self.is_v2(w, u["address"]))
        assert_greater_than(v2_balance, 5)
        txid = w.sendtoaddress(dest, 5)
        tx = self.decoded(txid)
        assert all(len(vin["txinwitness"]) == 1 and len(bytes.fromhex(vin["txinwitness"][0])) == SLHDSA_SIG_SIZE for vin in tx["vin"])
        # Asking for more than the v2 coins hold names the sunset.
        assert_raises_rpc_error(-6, "Insufficient funds: only slhdsa coins can be spent.", w.sendtoaddress, dest, v2_balance + 1)
        self.generatetoaddress(node, 1, w.getnewaddress())
        assert_equal(w.gettransaction(txid)["confirmations"], 1)
        assert_equal(self.coinbase_type(SECP_SUNSET), "witness_v2_slhdsa")

        self.log.info("A vault restored from its seed finds its v2 coins")
        v2_utxos = sorted((u["txid"], u["vout"], u["amount"]) for u in w.listunspent() if self.is_v2(w, u["address"]))
        assert_greater_than(len(v2_utxos), 2)
        seed_descs = [d for d in w.listdescriptors(True)["descriptors"]
                      if d["active"] and (d["desc"].startswith("pkh(") or d["desc"].startswith("wpkh("))]
        assert_equal(len(seed_descs), 4)
        node.createvault(vault_name="restored", blank=True)
        restored = node.get_vault_rpc("restored")
        result = restored.importdescriptors([{"desc": d["desc"], "active": True, "internal": d["internal"], "timestamp": "now"} for d in seed_descs])
        assert all(r["success"] for r in result)
        # The slh() descriptors come from the seed at the next load.
        assert not any(d["desc"].startswith("slh(") for d in restored.listdescriptors()["descriptors"])
        node.unloadvault("restored")
        node.loadvault("restored")
        slh_descs = [d for d in restored.listdescriptors()["descriptors"] if d["desc"].startswith("slh(")]
        assert_equal(len(slh_descs), 2)
        assert_equal(sorted(d["desc"] for d in slh_descs),
                     sorted(d["desc"] for d in w.listdescriptors()["descriptors"] if d["desc"].startswith("slh(")))
        restored.rescanblockchain(PQ_FORK)
        restored_v2 = sorted((u["txid"], u["vout"], u["amount"]) for u in restored.listunspent() if self.is_v2(restored, u["address"]))
        assert_equal(restored_v2, v2_utxos)


if __name__ == "__main__":
    VaultPQTest(__file__).main()
