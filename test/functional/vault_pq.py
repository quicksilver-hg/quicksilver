#!/usr/bin/env python3
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The vault's post-quantum (witness v2, SLH-DSA) addresses (F-724) on sandbox.

-testactivationheight=pqfork@N starts the witness v2 rules with block N, and
-testactivationheight=secpsunset@M stops secp256k1 signatures from block M.

- The vault makes only slhdsa addresses and change, at every height (D8, F-726). Its
  secp256k1 coin here is a P2WPKH key imported with importdescriptors, paid by
  coinbase before N.
- From N the vault receives to, spends from and sends change to v2 addresses, and
  its coinbase payouts are v2. Other address types and payments to them are refused.
  A data (OP_RETURN) output stays allowed.
- Only v2 coins can move, at every height (D8, F-726): a secp256k1 coin is listed
  with spendable=false, is in no balance, is never selected, and a hand-picked one is
  refused. The case is checked between N and M and again after M.
- A vault restored from its seed as an earlier release backed it up (pkh()/wpkh()
  descriptors) derives the same v2 keys and finds the v2 coins again.
"""

from decimal import Decimal

from test_framework.descriptors import descsum_create
from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_raises_rpc_error,
)
from test_framework.vault_util import generate_keypair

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

    def check_dead_secp_coin(self, w, secp_addr, dest):
        """Review Focus 5: a secp256k1 coin is listed with spendable=false, is in no balance,
        and neither a hand-picked spend, sendall nor sendtoaddress spends it."""
        node = self.nodes[0]
        listed = w.listunspent(0, 9999999, [], True, {"include_immature_coinbase": True})
        secp = [u for u in listed if u["address"] == secp_addr]
        assert_greater_than(len(secp), 0)
        assert all(u["spendable"] is False for u in secp)
        assert all(u["spendable"] is True for u in listed if self.is_v2(w, u["address"]))
        secp_outpoints = sorted((u["txid"], u["vout"]) for u in secp)
        # Balances: the v2 coins only, mature and immature (the Qt balances read the same figures).
        mature_v2 = sum(u["amount"] for u in w.listunspent(0) if u["spendable"])
        immature_v2 = sum(u["amount"] for u in listed if u["spendable"]) - mature_v2
        assert_greater_than(immature_v2, 0)
        mine = w.getbalances()["mine"]
        assert_equal(mine["trusted"], mature_v2)
        assert_equal(mine["immature"], immature_v2)
        assert_equal(mine["untrusted_pending"], 0)
        assert_equal(w.getbalance(), mature_v2)
        # A hand-picked secp coin is refused with D8.
        one = secp[0]
        only_slhdsa_coins = "This input is a secp256k1 coin, which cannot be spent: only slhdsa coins can be spent."
        assert_raises_rpc_error(-4, only_slhdsa_coins, w.send, outputs=[{dest: 1}],
                                options={"inputs": [{"txid": one["txid"], "vout": one["vout"]}], "add_inputs": False})
        assert_raises_rpc_error(-6, only_slhdsa_coins, w.sendall, recipients=[dest], inputs=[{"txid": one["txid"], "vout": one["vout"]}])
        # More than the v2 coins hold is a plain shortfall: the secp coins are not counted at all.
        try:
            w.sendtoaddress(dest, mature_v2 + 1)
            raise AssertionError("sendtoaddress above the v2 balance succeeded")
        except JSONRPCException as e:
            assert_equal(e.error["code"], -6)
            assert_equal(e.error["message"], "Insufficient funds")
        # sendall (to the vault itself, so later steps keep their coins) and sendtoaddress select v2 coins only.
        res = w.sendall(recipients=[w.getnewaddress()])
        assert res["complete"]
        assert all(len(vin["txinwitness"]) == 1 and len(bytes.fromhex(vin["txinwitness"][0])) == SLHDSA_SIG_SIZE for vin in self.decoded(res["txid"])["vin"])
        self.generatetoaddress(node, 1, w.getnewaddress())
        txid = w.sendtoaddress(dest, 1)
        assert all(len(vin["txinwitness"]) == 1 and len(bytes.fromhex(vin["txinwitness"][0])) == SLHDSA_SIG_SIZE for vin in self.decoded(txid)["vin"])
        self.generatetoaddress(node, 1, w.getnewaddress())
        still = sorted((u["txid"], u["vout"]) for u in w.listunspent(0, 9999999, [], True, {"include_immature_coinbase": True}) if u["address"] == secp_addr)
        assert_equal(still, secp_outpoints)

    def run_test(self):
        node = self.nodes[0]
        w = node.get_vault_rpc(self.default_vault_name)

        self.log.info("Before the fork: an imported P2WPKH key is paid by coinbase")
        wif, _ = generate_keypair(wif=True)
        secp_desc = descsum_create(f"wpkh({wif})")
        assert all(r["success"] for r in w.importdescriptors([{"desc": secp_desc, "timestamp": "now"}]))
        miner_addr = node.deriveaddresses(secp_desc)[0]
        assert_equal(w.getaddressinfo(miner_addr)["witness_version"], 0)
        assert w.getaddressinfo(miner_addr)["ismine"]
        self.mine_to_tip(20, miner_addr)
        assert_equal(self.coinbase_type(20), "witness_v0_keyhash")
        # The vault's spendable coins are witness v2 from the start: no secp256k1 coin can be spent,
        # at any height (D8, F-726), so none moves into a v2 address.
        # Forty coinbases are enough, and few enough that sendall below fits one transaction.
        first_v2 = w.getnewaddress()
        self.mine_to_tip(60, first_v2)
        assert_equal(self.coinbase_type(60), "witness_v2_slhdsa")
        self.mine_to_tip(PQ_FORK - 1, miner_addr)

        self.log.info("From the fork: slhdsa by default for addresses, change and the coinbase")
        v2_addrs = [w.getnewaddress() for _ in range(3)]
        for address in v2_addrs:
            assert address.startswith("shg1z"), address
            assert self.is_v2(w, address)
            info = w.getaddressinfo(address)
            assert info["ismine"] and info["solvable"] and not info["ischange"]
            assert_equal(info["pubkey"], info["witness_program"])
        assert_equal(w.getaddressinfo(first_v2)["hdkeypath"], "m/360h/1h/0h/0h/0h")
        assert self.is_v2(w, w.getrawchangeaddress())
        # D8: no other type, asked for by name.
        only_slhdsa = "Error: Only slhdsa addresses are accepted."
        assert_raises_rpc_error(-12, only_slhdsa, w.getnewaddress, "", "bech32")
        assert_raises_rpc_error(-12, only_slhdsa, w.getnewaddress, "", "base58")
        assert_raises_rpc_error(-12, only_slhdsa, w.getrawchangeaddress, "bech32")
        assert_raises_rpc_error(-5, only_slhdsa, w.createvaultdescriptor, "bech32m")
        # The secp256k1 migration RPCs are removed (F-726): no secp coin can be spent.
        assert_raises_rpc_error(-32601, "Method not found", w.migrationplan)
        assert_raises_rpc_error(-32601, "Method not found", w.migrateaddress, miner_addr)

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

        self.log.info("dead_secp_coin: between the fork and the sunset a secp256k1 coin is already dead (D8, no height test)")
        self.check_dead_secp_coin(w, miner_addr, dest)

        self.log.info("After the sunset only v2 coins move")
        self.mine_to_tip(SECP_SUNSET - 1, w.getnewaddress())
        assert_equal(self.coinbase_type(SECP_SUNSET - 1), "witness_v2_slhdsa")
        self.check_dead_secp_coin(w, miner_addr, dest)
        # Automatic selection uses the v2 coins only.
        v2_balance = sum(u["amount"] for u in w.listunspent() if self.is_v2(w, u["address"]))
        assert_greater_than(v2_balance, 5)
        txid = w.sendtoaddress(dest, 5)
        tx = self.decoded(txid)
        assert all(len(vin["txinwitness"]) == 1 and len(bytes.fromhex(vin["txinwitness"][0])) == SLHDSA_SIG_SIZE for vin in tx["vin"])
        self.generatetoaddress(node, 1, w.getnewaddress())
        assert_equal(w.gettransaction(txid)["confirmations"], 1)
        assert_equal(self.coinbase_type(SECP_SUNSET), "witness_v2_slhdsa")

        self.log.info("A vault restored from its seed finds its v2 coins")
        # sendall above gathered the v2 coins into one: pay the vault a few more, so the restore has several to find.
        assert w.send(outputs=[{w.getnewaddress(): amount} for amount in (1, 2, 3)])["complete"]
        self.generatetoaddress(node, 1, w.getnewaddress())
        v2_utxos = sorted((u["txid"], u["vout"], u["amount"]) for u in w.listunspent() if self.is_v2(w, u["address"]))
        assert_greater_than(len(v2_utxos), 2)
        # A new vault holds slh() descriptors only. An earlier release backed up the same seed as
        # pkh() and wpkh() descriptors: build those from the master key in the slh() descriptor.
        slh_receive = next(d["desc"] for d in w.listdescriptors(True)["descriptors"] if d["desc"].startswith("slh(") and not d["internal"])
        master = slh_receive[len("slh("):slh_receive.index("/")]
        seed_descs = [{"desc": descsum_create(f"{f}({master}/{purpose}h/1h/0h/{int(internal)}/*)"), "internal": internal}
                      for f, purpose in (("pkh", 44), ("wpkh", 84)) for internal in (False, True)]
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
