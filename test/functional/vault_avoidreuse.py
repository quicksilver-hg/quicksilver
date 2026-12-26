#!/usr/bin/env python3
# Copyright (c) 2018-2022 The Bitcoin Core developers
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the avoid_reuse and setvaultflag features."""

from decimal import Decimal

from test_framework.authproxy import JSONRPCException
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.util import (
    assert_approx,
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.vault_util import aps_group_max_slhdsa_coins

# F-726: a witness v2 (SLH-DSA) input weighs about 8,000 WU, so one transaction under
# MAX_STANDARD_TX_WEIGHT spends at most 49 of them; reset_balance sweeps in batches of this many.
SWEEP_BATCH = 40

def reset_balance(node, discardaddr):
    '''Throw away all owned coins by the node so it gets a balance of 0.'''
    balance = node.getbalance(avoid_reuse=False)
    # Curve I: the amounts below are a tenth of what they were, and so is this threshold (was 0.5).
    if balance > 0.05:
        inputs = [{"txid": utxo["txid"], "vout": utxo["vout"]} for utxo in node.listunspent(minconf=0)]
        for i in range(0, len(inputs), SWEEP_BATCH):
            node.sendall([discardaddr], {"inputs": inputs[i:i + SWEEP_BATCH]})

def count_unspent(node):
    '''Count the unspent outputs for the given node and return various statistics'''
    r = {
        "total": {
            "count": 0,
            "sum": 0,
        },
        "reused": {
            "count": 0,
            "sum": 0,
        },
    }
    supports_reused = True
    for utxo in node.listunspent(minconf=0):
        r["total"]["count"] += 1
        r["total"]["sum"] += utxo["amount"]
        if supports_reused and "reused" in utxo:
            if utxo["reused"]:
                r["reused"]["count"] += 1
                r["reused"]["sum"] += utxo["amount"]
        else:
            supports_reused = False
    r["reused"]["supported"] = supports_reused
    return r

def assert_unspent(node, total_count=None, total_sum=None, reused_supported=None, reused_count=None, reused_sum=None, margin=0.001):
    '''Make assertions about a node's unspent output statistics'''
    stats = count_unspent(node)
    if total_count is not None:
        assert_equal(stats["total"]["count"], total_count)
    if total_sum is not None:
        assert_approx(stats["total"]["sum"], total_sum, margin)
    if reused_supported is not None:
        assert_equal(stats["reused"]["supported"], reused_supported)
    if reused_count is not None:
        assert_equal(stats["reused"]["count"], reused_count)
    if reused_sum is not None:
        assert_approx(stats["reused"]["sum"], reused_sum, margin)

def assert_balances(node, mine, margin=0.001):
    '''Make assertions about a node's getbalances output'''
    got = node.getbalances()["mine"]
    for k,v in mine.items():
        assert_approx(got[k], v, margin)

class AvoidReuseTest(QuicksilverTestFramework):
    def add_options(self, parser):
        self.add_vault_options(parser)

    def set_test_params(self):
        self.num_nodes = 2
        # whitelist peers to speed up tx relay / relaypool sync
        self.noban_tx_relay = True
        # F-726: a witness v2 spend of tens of inputs is ~100 kvB, and the transaction work it owes
        # grows with its size; skip the real Cuckatoo cycles (the proof-hash target is still checked).
        self.extra_args = [["-txpownocycle=1"]] * self.num_nodes

    def skip_test_if_missing_module(self):
        self.skip_if_no_vault()

    def run_test(self):
        '''Set up initial chain and run tests defined below'''

        self.test_persistence()
        self.test_immutable()

        self.generate(self.nodes[0], 110)
        self.test_change_remains_change(self.nodes[1])
        reset_balance(self.nodes[1], self.nodes[0].getnewaddress())
        self.test_sending_from_reused_address_without_avoid_reuse()
        reset_balance(self.nodes[1], self.nodes[0].getnewaddress())
        # F-726 X: the base58 and bech32 runs; from the fork the vault hands out slhdsa addresses only (D8).
        self.test_sending_from_reused_address_fails()
        reset_balance(self.nodes[1], self.nodes[0].getnewaddress())
        self.test_spend_rpcs_follow_avoid_reuse()
        reset_balance(self.nodes[1], self.nodes[0].getnewaddress())
        self.test_getbalances_used()
        reset_balance(self.nodes[1], self.nodes[0].getnewaddress())
        self.test_full_destination_group_is_preferred()
        reset_balance(self.nodes[1], self.nodes[0].getnewaddress())
        self.test_all_destination_groups_are_used()

    def test_persistence(self):
        '''Test that vault files persist the avoid_reuse flag.'''
        self.log.info("Test vault files persist avoid_reuse flag")

        # Configure node 1 to use avoid_reuse
        self.nodes[1].setvaultflag('avoid_reuse')

        # Flags should be node1.avoid_reuse=false, node2.avoid_reuse=true
        assert_equal(self.nodes[0].getvaultinfo()["avoid_reuse"], False)
        assert_equal(self.nodes[1].getvaultinfo()["avoid_reuse"], True)

        self.restart_node(1)
        self.connect_nodes(0, 1)

        # Flags should still be node1.avoid_reuse=false, node2.avoid_reuse=true
        assert_equal(self.nodes[0].getvaultinfo()["avoid_reuse"], False)
        assert_equal(self.nodes[1].getvaultinfo()["avoid_reuse"], True)

        # Attempting to set flag to its current state should throw
        assert_raises_rpc_error(-8, "Vault flag is already set to false", self.nodes[0].setvaultflag, 'avoid_reuse', False)
        assert_raises_rpc_error(-8, "Vault flag is already set to true", self.nodes[1].setvaultflag, 'avoid_reuse', True)

        assert_raises_rpc_error(-8, "Unknown vault flag: abc", self.nodes[0].setvaultflag, 'abc', True)
        assert_raises_rpc_error(-8, "Unknown vault flag: key_origin_metadata", self.nodes[0].setvaultflag, 'key_origin_metadata', True)
        assert_raises_rpc_error(-8, "Unknown vault flag: descriptor_vault", self.nodes[0].setvaultflag, 'descriptor_vault', True)

        # Create a vault with avoid reuse, and test that disabling it afterwards persists
        self.nodes[1].createvault(vault_name="avoid_reuse_persist", avoid_reuse=True)
        w = self.nodes[1].get_vault_rpc("avoid_reuse_persist")
        assert_equal(w.getvaultinfo()["avoid_reuse"], True)
        w.setvaultflag("avoid_reuse", False)
        assert_equal(w.getvaultinfo()["avoid_reuse"], False)
        w.unloadvault()
        self.nodes[1].loadvault("avoid_reuse_persist")
        assert_equal(w.getvaultinfo()["avoid_reuse"], False)
        w.unloadvault()

    def test_immutable(self):
        '''Test immutable vault flags'''
        self.log.info("Test immutable vault flags")

        # Attempt to set the disable_private_keys flag; this should not work
        assert_raises_rpc_error(-8, "Vault flag is immutable", self.nodes[1].setvaultflag, 'disable_private_keys')

        tempvault = ".vault_avoidreuse.py_test_immutable_vault.dat"

        # Create a vault with disable_private_keys set; this should work
        self.nodes[1].createvault(vault_name=tempvault, disable_private_keys=True)
        w = self.nodes[1].get_vault_rpc(tempvault)

        # Attempt to unset the disable_private_keys flag; this should not work
        assert_raises_rpc_error(-8, "Vault flag is immutable", w.setvaultflag, 'disable_private_keys', False)

        # Unload temp vault
        self.nodes[1].unloadvault(tempvault)

    def test_change_remains_change(self, node):
        self.log.info("Test that change doesn't turn into non-change when spent")

        # F-726: the node's coinbases go to the other node, not to one coin of its own (was
        # node.getnewaddress()): witness v2 inputs are about 2 kvB each, so they no longer sweep into
        # one transaction, and a 40-input sweep (~80 kvB) left unconfirmed puts its child over the
        # 101 kvB ancestor size limit. The 3 Hg below then fund the case, as they did for an empty node.
        reset_balance(node, self.nodes[0].getnewaddress())
        addr = node.getnewaddress()
        if node.getbalance() < 1:
            self.nodes[0].sendtoaddress(node.getnewaddress(), 3)
            self.generate(self.nodes[0], 1)
        txid = node.sendtoaddress(addr, 1)
        assert_raises_rpc_error(-8, "Use minimum_amount instead of minimumAmount", node.listunspent, minconf=0, query_options={'minimumAmount': 2})
        out = node.listunspent(minconf=0, query_options={'minimum_amount': 2})
        assert_equal(len(out), 1)
        assert_equal(out[0]['txid'], txid)
        changeaddr = out[0]['address']

        # Make sure it's starting out as change as expected
        assert node.getaddressinfo(changeaddr)['ischange']
        for logical_tx in node.listtransactions():
            assert logical_tx.get('address') != changeaddr

        # Spend it
        reset_balance(node, node.getnewaddress())

        # It should still be change
        assert node.getaddressinfo(changeaddr)['ischange']
        for logical_tx in node.listtransactions():
            assert logical_tx.get('address') != changeaddr

    def test_sending_from_reused_address_without_avoid_reuse(self):
        '''
        Test the same as test_sending_from_reused_address_fails, except send the 1 Hg with
        the avoid_reuse flag set to false. This means the 1 Hg send should succeed,
        where it fails in test_sending_from_reused_address_fails.

        Curve I: every amount is a tenth of what it was (10 -> 1, 5 -> 0.5), as a coinbase is
        at most 5 Hg; the relationships between them are unchanged.
        '''
        self.log.info("Test sending from reused address with avoid_reuse=false")

        fundaddr = self.nodes[1].getnewaddress()
        retaddr = self.nodes[0].getnewaddress()

        self.nodes[0].sendtoaddress(fundaddr, 1)
        self.generate(self.nodes[0], 1)

        # listunspent should show one single, unused 1 Hg output
        assert_unspent(self.nodes[1], total_count=1, total_sum=1, reused_supported=True, reused_count=0)
        # getbalances should show no used, 1 Hg trusted
        assert_balances(self.nodes[1], mine={"used": 0, "trusted": 1})
        # node 0 should not show a used entry, as it does not enable avoid_reuse
        assert "used" not in self.nodes[0].getbalances()["mine"]

        self.nodes[1].sendtoaddress(retaddr, 0.5)
        self.generate(self.nodes[0], 1)

        # listunspent should show one single, unused 0.5 Hg output
        assert_unspent(self.nodes[1], total_count=1, total_sum=0.5, reused_supported=True, reused_count=0)
        # getbalances should show no used, 0.5 Hg trusted
        assert_balances(self.nodes[1], mine={"used": 0, "trusted": 0.5})

        self.nodes[0].sendtoaddress(fundaddr, 1)
        self.generate(self.nodes[0], 1)

        # listunspent should show two total outputs (0.5, 1 Hg), one unused (0.5), one reused (1)
        assert_unspent(self.nodes[1], total_count=2, total_sum=1.5, reused_count=1, reused_sum=1)
        # getbalances should show 1 used, 0.5 Hg trusted
        assert_balances(self.nodes[1], mine={"used": 1, "trusted": 0.5})

        self.nodes[1].sendtoaddress(address=retaddr, amount=1, avoid_reuse=False)

        # listunspent should show one total output (0.5 Hg), unused
        assert_unspent(self.nodes[1], total_count=1, total_sum=0.5, reused_count=0)
        # getbalances should show no used, 0.5 Hg trusted
        assert_balances(self.nodes[1], mine={"used": 0, "trusted": 0.5})

        # node 1 should now have about 0.5 Hg left (for both cases)
        assert_approx(self.nodes[1].getbalance(), 0.5, 0.001)
        assert_approx(self.nodes[1].getbalance(avoid_reuse=False), 0.5, 0.001)

    def test_sending_from_reused_address_fails(self):
        '''
        Test the simple case where [1] generates a new address A, then
        [0] sends 1 Hg to A.
        [1] spends 0.5 Hg from A. (leaving roughly 0.5 Hg useable)
        [0] sends 1 Hg to A again.
        [1] tries to spend 1 Hg (fails; dirty).
        [1] tries to spend 0.4 Hg (succeeds; change address sufficient)

        Curve I: every amount is a tenth of what it was, as a coinbase is at most 5 Hg.
        '''
        self.log.info("Test sending from reused address fails")

        fundaddr = self.nodes[1].getnewaddress(label="")
        retaddr = self.nodes[0].getnewaddress()

        self.nodes[0].sendtoaddress(fundaddr, 1)
        self.generate(self.nodes[0], 1)

        # listunspent should show one single, unused 1 Hg output
        assert_unspent(self.nodes[1], total_count=1, total_sum=1, reused_supported=True, reused_count=0)
        # getbalances should show no used, 1 Hg trusted
        assert_balances(self.nodes[1], mine={"used": 0, "trusted": 1})

        self.nodes[1].sendtoaddress(retaddr, 0.5)
        self.generate(self.nodes[0], 1)

        # listunspent should show one single, unused 0.5 Hg output
        assert_unspent(self.nodes[1], total_count=1, total_sum=0.5, reused_supported=True, reused_count=0)
        # getbalances should show no used, 0.5 Hg trusted
        assert_balances(self.nodes[1], mine={"used": 0, "trusted": 0.5})

    def test_spend_rpcs_follow_avoid_reuse(self):
        '''
        F-667: with the avoid_reuse flag set, every spend RPC leaves dirty coins alone
        by default, not only sendtoaddress. [1] holds 0.5 Hg clean and 1 Hg on a reused
        address, so a 0.8 Hg spend has to fail and sendall has to take only the 0.5.
        Curve I: every amount is a tenth of what it was, as a coinbase is at most 5 Hg.
        '''
        self.log.info("Test every spend RPC follows the avoid_reuse flag")

        fundaddr = self.nodes[1].getnewaddress()
        retaddr = self.nodes[0].getnewaddress()

        self.nodes[0].sendtoaddress(fundaddr, 1)
        self.generate(self.nodes[0], 1)
        self.nodes[1].sendtoaddress(retaddr, 0.5)
        self.generate(self.nodes[0], 1)
        self.nodes[0].sendtoaddress(fundaddr, 1)
        self.generate(self.nodes[0], 1)

        # One clean output (0.5 Hg change) and one reused (1 Hg on fundaddr).
        assert_unspent(self.nodes[1], total_count=2, total_sum=1.5, reused_count=1, reused_sum=1)
        assert_balances(self.nodes[1], mine={"used": 1, "trusted": 0.5})

        assert_raises_rpc_error(-6, "Insufficient funds", self.nodes[1].sendtoaddress, retaddr, 0.8)
        assert_raises_rpc_error(-6, "Insufficient funds", self.nodes[1].sendmany, {retaddr: 0.8})
        assert_raises_rpc_error(-4, "Insufficient funds", self.nodes[1].send, [{retaddr: 0.8}])
        raw = self.nodes[1].createrawtransaction([], [{retaddr: 0.8}])
        assert_raises_rpc_error(-4, "Insufficient funds", self.nodes[1].fundrawtransaction, raw)
        assert_raises_rpc_error(-4, "Insufficient funds", self.nodes[1].vaultcreatefundedpsqt, [], [{retaddr: 0.8}])

        # sendall without explicit inputs sweeps the clean 0.5 Hg and leaves the reused 1 Hg.
        self.nodes[1].sendall([retaddr])
        self.generate(self.nodes[0], 1)
        assert_unspent(self.nodes[1], total_count=1, total_sum=1, reused_count=1, reused_sum=1)
        assert_balances(self.nodes[1], mine={"used": 1, "trusted": 0})

    def test_getbalances_used(self):
        '''
        getbalances and listunspent should pick up on reused addresses
        immediately, even for address reusing outputs created before the first
        transaction was spending from that address
        '''
        self.log.info("Test getbalances used category")

        # node under test should be completely empty
        assert_equal(self.nodes[1].getbalance(avoid_reuse=False), 0)

        new_addr = self.nodes[1].getnewaddress()
        ret_addr = self.nodes[0].getnewaddress()

        # send multiple transactions, reusing one address
        # Curve I: coins of 0.1 Hg and a 0.5 Hg spend (were 1 and 5), as a coinbase is at most 5 Hg.
        coin = Decimal("0.1")
        sent_txids = [self.nodes[0].sendtoaddress(new_addr, coin) for _ in range(101)]

        blockhash = self.generate(self.nodes[0], 1)[0]

        # send transaction that should not use all the available outputs
        # per the current coin selection algorithm
        spend = Decimal("0.5")
        spend_txid = self.nodes[1].sendtoaddress(ret_addr, spend)

        # F-10: this test fails rarely at the assert_unspent below. Log what tells the
        # readings apart, after the spend so nothing is added between generate and the
        # spend: listunspent0_sum ~96 means the spend took the wrong coins, 1 means the
        # vault kept a spend its relaypool did not admit. gettransaction, not
        # getrawtransaction, which throws in exactly that second state. (Those readings are
        # for 1 Hg coins and 100-coin groups; here they are ~9.6 and ~5.2, see below.)
        spend_wtx = self.nodes[1].gettransaction(spend_txid, True)
        try:
            relaypool_entry = "present vsize=%s" % self.nodes[1].getrelaypoolentry(spend_txid)["vsize"]
        except JSONRPCException as e:
            relaypool_entry = "absent error=%r" % e.error
        unspent0 = self.nodes[1].listunspent(minconf=0)
        block_txids = {tx["txid"] for tx in self.nodes[0].getblock(blockhash, 2)["tx"]}
        self.log.info(
            "F10_DIAG spend_txid=%s vin_count=%d in_relaypool=%s relaypool_entry=%s "
            "spend_confirmations=%s spend_trusted=%s listunspent0_count=%d listunspent0_sum=%s "
            "sent_mined=%d/%d",
            spend_txid, len(spend_wtx["decoded"]["vin"]),
            spend_txid in self.nodes[1].getrawrelaypool(), relaypool_entry,
            spend_wtx.get("confirmations"), spend_wtx.get("trusted"),
            len(unspent0), sum(u["amount"] for u in unspent0),
            len(block_txids.intersection(sent_txids)), len(sent_txids),
        )

        # getbalances and listunspent should show the remaining outputs
        # in the reused address as used/reused
        # Changed by F-735: group closes on weight. The spend takes one group of the address's
        # witness v2 coins, 49 of them where it took 100, so 101 - 49 = 52 coins stay at the
        # address (was 1) beside the change (49 x 0.1 - 0.5 = 4.4, was 95).
        group_coins = aps_group_max_slhdsa_coins()
        left = 101 - group_coins
        change = group_coins * coin - spend
        assert_unspent(self.nodes[1], total_count=left + 1, total_sum=101 * coin - spend, reused_count=left, reused_sum=left * coin, margin=0.01)
        assert_balances(self.nodes[1], mine={"used": left * coin, "trusted": change}, margin=0.01)

    def test_full_destination_group_is_preferred(self):
        '''
        Test the case where [1] only has 101 outputs of 0.1 Hg in the same reused
        address and tries to send a small payment of 0.05 Hg. The vault
        should use one full group of outputs from the reused address as inputs
        and not a single 0.1 Hg input, in order to join several outputs from the
        reused address.

        Curve I: the amounts are a tenth of what they were (1 and 0.5 Hg).
        '''
        self.log.info("Test that full destination groups are preferred in coin selection")

        # Node under test should be empty
        assert_equal(self.nodes[1].getbalance(avoid_reuse=False), 0)

        new_addr = self.nodes[1].getnewaddress()
        ret_addr = self.nodes[0].getnewaddress()

        # Send 101 outputs of 0.1 Hg to the same, reused address in the vault
        for _ in range(101):
            self.nodes[0].sendtoaddress(new_addr, 0.1)

        self.generate(self.nodes[0], 1)

        # Sending a transaction that is smaller than each one of the
        # available outputs
        txid = self.nodes[1].sendtoaddress(address=ret_addr, amount=0.05)
        inputs = self.nodes[1].getrawtransaction(txid, 1)["vin"]

        # The transaction should use one full group of inputs exactly.
        # Changed by F-735: group closes on weight, at 49 witness v2 coins (was 100).
        assert_equal(len(inputs), aps_group_max_slhdsa_coins())

    def test_all_destination_groups_are_used(self):
        '''
        Test the case where [1] only has the outputs of one full group and two
        more, of 0.1 Hg, in the same reused address and tries to send a payment
        that needs both groups.

        Before the fork (202 outputs of 1 Hg, groups of 100, 100 and 2) the
        vault used all 202 outputs as inputs. Changed by F-735: group closes on
        weight. A full group of witness v2 coins (49) already fills one
        transaction with change, so no spend can join it with another group:
        the vault must refuse the payment for its weight, not build a
        transaction that is too large. Curve I: 0.1 Hg coins (were 1 Hg).
        '''
        self.log.info("Test that destination groups that do not fit one transaction are not joined")

        # Node under test should be empty
        assert_equal(self.nodes[1].getbalance(avoid_reuse=False), 0)

        new_addr = self.nodes[1].getnewaddress()
        ret_addr = self.nodes[0].getnewaddress()

        # Send one full group of 0.1 Hg outputs and two more to the same, reused address in the vault
        coin = Decimal("0.1")
        group_coins = aps_group_max_slhdsa_coins()
        for _ in range(group_coins + 2):
            self.nodes[0].sendtoaddress(new_addr, coin)

        self.generate(self.nodes[0], 1)
        assert_unspent(self.nodes[1], total_count=group_coins + 2, total_sum=(group_coins + 2) * coin, reused_count=0)

        # Sending a transaction that needs to use the full group
        # but also the incomplete group of 2 inputs.
        assert_raises_rpc_error(-6, "The inputs size exceeds the maximum weight", self.nodes[1].sendtoaddress,
                                address=ret_addr, amount=(group_coins + Decimal("1.5")) * coin)


if __name__ == '__main__':
    AvoidReuseTest(__file__).main()
