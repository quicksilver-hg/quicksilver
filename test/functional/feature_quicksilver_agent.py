#!/usr/bin/env python3
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""End-to-end coverage for quicksilver-agent.

F-150: the agent binary had no functional test at all. This case starts the
agent, then does two sequential spend calls without -spenttoday — the
shape that F-145 (spent-output reuse / unsummed daily limit) actually takes.

F-662: spend only reserves what it spends. The spend is recorded as spent,
and its change becomes spendable, once checkpending finds it in a block with 6
confirmations, so a reorg shallower than that leaves it pending;
checkpending releases it once its proof has expired unmined, and cancelpending
releases it on the operator's word.

F-724 (D7): an allotment is a single-key post-quantum address, slh(A). Before the
fork nothing can be paid to it. From the fork the agent signs and proves a spend
alone and relays it with sendtxpeer, refuses a spend over its daily limit, and the
vault reclaims the rest with a coin-control send signed by its copy of A.
"""

from __future__ import annotations

import json
import os
import subprocess
from typing import Sequence

from test_framework import slhdsa
from test_framework.address import key_to_p2wpkh, program_to_witness
from test_framework.descriptors import descsum_create
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.util import assert_equal, assert_raises_process_error, assert_raises_rpc_error, p2p_port
from test_framework.vault_util import generate_keypair


COIN = 100_000_000
ORIGINAL_TXID = "11" * 32
SECOND_TXID = "22" * 32
SPEND_AMOUNT = COIN // 4
PQ_FORK = 110
SLHDSA_SIG_SIZE = 7856


def parse_agent_kv(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in text.splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        parsed[key] = value
    return parsed


class QuicksilverAgentTest(QuicksilverTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.extra_args = [["-txpownocycle=1", "-txindex=1", f"-testactivationheight=pqfork@{PQ_FORK}"]]

    def add_options(self, parser):
        self.add_vault_options(parser)

    def skip_test_if_missing_module(self):
        self.skip_if_no_agent()
        self.skip_if_no_vault()

    def agent_process(self, datadir: str, args: Sequence[str], *, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
        # The agent learns the fork height from its chain parameters, as a node does (D8).
        cmd = [self.options.quicksilveragent, f"-datadir={datadir}", f"-chain={self.chain}", f"-testactivationheight=pqfork@{PQ_FORK}", "-prove=0", *args]
        completed = subprocess.run(cmd, capture_output=True, text=True, input=input_text)
        if check and completed.returncode != 0:
            raise subprocess.CalledProcessError(
                completed.returncode, cmd, output=completed.stdout + completed.stderr
            )
        return completed

    def agent_output(self, datadir: str, args: Sequence[str]) -> dict[str, str]:
        completed = self.agent_process(datadir, args)
        assert_equal(completed.stderr, "")
        return parse_agent_kv(completed.stdout)

    def make_bundle(self, *, funding_address: str, seed: str, genesis: str, daily_limit: int, amount: int) -> str:
        policy_request = {
            "type": "quicksilver.agent_allotment_policy_request",
            "version": 2,
            "chain": self.chain,
            "genesis_hash": genesis,
            "id": "agent-1",
            "label": "functional-agent",
            "funding_address": funding_address,
            "funding_limit_cinnabar": str(2 * COIN),
            "funding_available_cinnabar": str(amount),
            "daily_limit_cinnabar": str(daily_limit),
            "risk_accepted_time": "123",
            "request_created_time": "456",
            "funding_descriptor": self.funding_descriptor,
        }
        return json.dumps({
            "type": "quicksilver.agent_allotment_bundle",
            "version": 1,
            "policy_request": policy_request,
            "funding_address": funding_address,
            "agent_secret_seed": seed,
            "funding_descriptor": self.funding_descriptor,
            "funding_outputs": [{
                "txid": ORIGINAL_TXID,
                "vout": 0,
                "amount_cinnabar": str(amount),
            }],
        })

    def make_receipt(self, *, funding_address: str, genesis: str, amount: int, txid: str = ORIGINAL_TXID) -> str:
        return json.dumps({
            "type": "quicksilver.agent_payment_receipt",
            "version": 1,
            "chain": self.chain,
            "genesis_hash": genesis,
            "funding_address": funding_address,
            "txid": txid,
            "vout": 0,
            "amount_cinnabar": str(amount),
            "received_time": "789",
        })

    def prepare_agent_datadir(self, name: str, receipt: str) -> str:
        datadir = os.path.join(self.options.tmpdir, name)
        os.makedirs(datadir, exist_ok=True)
        status = self.agent_output(datadir, ["status"])
        assert_equal(status["network"], self.chain)
        assert_equal(status["header_height"], "0")
        self.agent_output(datadir, ["initheaders"])
        imported = self.agent_output(datadir, [f"-paymentreceipt={receipt}", "importreceipt"])
        assert_equal(imported["imported_receipts"], "1")
        return datadir

    def spend_args(self, bundle: str, destination: str, spend_amount: int) -> list[str]:
        return [
            f"-policybundle={bundle}",
            f"-destination={destination}",
            f"-spendamount={spend_amount}",
            "spend",
        ]

    def run_test(self):
        node = self.nodes[0]
        self.funder = node.get_vault_rpc(self.default_vault_name)
        # Key A, made as the vault makes it: 48 random bytes fed to SLH-DSA key generation.
        seed = os.urandom(slhdsa.SEED_SIZE)
        self.agent_pubkey, _ = slhdsa.keygen(seed)
        seed = seed.hex()
        _, dest_pubkey = generate_keypair()
        self.funding_descriptor = descsum_create(f"slh({self.agent_pubkey.hex()})")
        # The vault's copy of A: the private form of the same descriptor.
        self.private_descriptor = descsum_create(f"slh({seed})")
        funding_address = node.deriveaddresses(self.funding_descriptor)[0]
        destination = key_to_p2wpkh(dest_pubkey)
        # From the fork a spend may pay only an slhdsa address (D8).
        pq_destination = program_to_witness(2, slhdsa.keygen(os.urandom(slhdsa.SEED_SIZE))[0])
        genesis = node.getblockhash(0)

        self._test_sequential_spend_uses_change(funding_address, destination, seed, genesis)
        self._test_spent_today_is_summed_from_ledger(funding_address, destination, seed, genesis)
        self.generatetoaddress(node, 101, self.funder.getnewaddress())
        self._test_allotment_unpayable_before_fork(funding_address)
        self.generatetoaddress(node, PQ_FORK - 1 - node.getblockcount(), self.funder.getnewaddress())
        self.funded_request("agent_unrelayed", funding_address, pq_destination, seed, genesis)
        reclaim = self._test_agent_spends_alone(funding_address, pq_destination, destination, seed, genesis)
        self._test_checkpending_releases_an_expired_spend()
        self._test_vault_reclaims_by_coin_control(reclaim)
        recovery_scan = self._test_importrecovery_finds_allotment(funding_address)
        self._test_importrecovery_refuses_foreign_outputs(funding_address, recovery_scan)
        self._test_processheaders_creates_the_store_directory()
        self._test_peer_store_requires_its_schema()
        self._test_peer_store_refuses_more_than_it_can_load()

    def _test_sequential_spend_uses_change(self, funding_address: str, destination: str, seed: str, genesis: str) -> None:
        bundle = self.make_bundle(
            funding_address=funding_address,
            seed=seed,
            genesis=genesis,
            daily_limit=COIN,
            amount=COIN,
        )
        receipt = self.make_receipt(funding_address=funding_address, genesis=genesis, amount=COIN)
        datadir = self.prepare_agent_datadir("agent_reuse", receipt)

        first = self.agent_output(datadir, self.spend_args(bundle, destination, SPEND_AMOUNT))
        assert_equal(first["selected_input_count"], "1")
        assert_equal(first["selected_input_0"], f"{ORIGINAL_TXID}:0")
        assert_equal(first["receipt_store_saved"], "true")
        assert "transaction_hex" in first
        assert "psqt" not in first
        assert_equal(first["next_step"], "relay the transaction with sendtxpeer -message=<transaction_hex>, then run checkpending")
        assert "change_paymentreceipt" not in first
        first_txid = first["txid"]
        assert_equal(first["pending_spend"], first_txid)

        # F-662: the spend was never relayed, so nothing is spent and
        # its change does not exist. The input is reserved, not consumed: a second
        # request finds nothing it may spend (without the reservation it would select
        # ORIGINAL_TXID again; before F-662 it selected the unbroadcast change).
        assert_raises_process_error(
            1,
            "every known funding output is reserved by a pending spend",
            self.agent_process,
            datadir,
            self.spend_args(bundle, destination, SPEND_AMOUNT),
        )
        listed = self.agent_output(datadir, ["listreceipts"])
        assert_equal(listed["stored_receipt_count"], "1")
        assert_equal(listed["receipt_0_output"], f"{ORIGINAL_TXID}:0")
        assert_equal(listed["pending_spend_count"], "1")
        assert_equal(listed["pending_spend_0_txid"], first_txid)
        assert_equal(listed["pending_spend_0_input_0"], f"{ORIGINAL_TXID}:0")
        assert_equal(listed["pending_spend_0_change_amount_cinnabar"], str(COIN - SPEND_AMOUNT))
        activity = self.agent_output(datadir, ["listreceiptactivity"])
        assert_equal(activity["receipt_activity_count"], "1")
        assert_equal(activity["activity_0_type"], "imported")

        # It will never be relayed: cancelling releases the input, and the next request
        # spends the original output again.
        assert_raises_process_error(1, "is pending", self.agent_process, datadir, ["-spendtxid=" + "33" * 32, "cancelpending"])
        cancelled = self.agent_output(datadir, [f"-spendtxid={first_txid}", "cancelpending"])
        assert_equal(cancelled["cancelled_spend"], first_txid)
        assert_equal(cancelled["pending_spend_count"], "0")
        second = self.agent_output(datadir, self.spend_args(bundle, destination, SPEND_AMOUNT))
        assert_equal(second["selected_input_count"], "1")
        assert_equal(second["selected_input_0"], f"{ORIGINAL_TXID}:0")

    def _test_spent_today_is_summed_from_ledger(self, funding_address: str, destination: str, seed: str, genesis: str) -> None:
        bundle = self.make_bundle(
            funding_address=funding_address,
            seed=seed,
            genesis=genesis,
            daily_limit=SPEND_AMOUNT,
            amount=COIN,
        )
        receipt = self.make_receipt(funding_address=funding_address, genesis=genesis, amount=COIN)
        datadir = self.prepare_agent_datadir("agent_daily", receipt)
        # A second funding output, so the next request is refused for the daily limit
        # and not because the first output is reserved by the pending spend (F-662).
        second_receipt = self.make_receipt(funding_address=funding_address, genesis=genesis, amount=COIN // 2, txid=SECOND_TXID)
        assert_equal(self.agent_output(datadir, [f"-paymentreceipt={second_receipt}", "importreceipt"])["imported_receipts"], "1")

        first = self.agent_output(datadir, self.spend_args(bundle, destination, SPEND_AMOUNT))
        assert_equal(first["selected_input_0"], f"{ORIGINAL_TXID}:0")

        # The agent enforces the daily limit itself: the pending spend counts against today.
        assert_raises_process_error(
            1,
            "daily-limit-exceeded",
            self.agent_process,
            datadir,
            self.spend_args(bundle, destination, SPEND_AMOUNT),
        )

    def mine(self, n):
        """From the fork a block may pay only witness v2 or OP_RETURN (D8): mine to the funder's slhdsa address."""
        return self.generatetoaddress(self.nodes[0], n, self.funder.getnewaddress())

    def checkpending(self, datadir: str) -> dict[str, str]:
        return self.agent_output(datadir, [f"-peer=127.0.0.1:{p2p_port(0)}", "checkpending"])

    def funded_request(self, name, funding_address, destination, seed, genesis, daily_limit=COIN):
        node = self.nodes[0]
        txid = self.funder.sendtoaddress(funding_address, 1)
        self.mine(1)
        outputs = node.getrawtransaction(txid, 1)["vout"]
        vout = next(output["n"] for output in outputs if output["output_script"].get("address") == funding_address)
        bundle = json.loads(self.make_bundle(funding_address=funding_address, seed=seed, genesis=genesis, daily_limit=daily_limit, amount=COIN))
        bundle["funding_outputs"][0].update(txid=txid, vout=vout)
        datadir = os.path.join(self.options.tmpdir, name)
        os.makedirs(datadir)
        self.agent_output(datadir, ["initheaders"])
        synced = self.agent_output(datadir, [f"-peer=127.0.0.1:{p2p_port(node.index)}", "syncheaderspeer"])
        assert_equal(int(synced["header_peer_0_header_height"]), node.getblockcount())
        # Use a current validated header; sandbox anchors expire after 20 blocks.
        result = self.agent_output(datadir, ["-prove=1", *self.spend_args(json.dumps(bundle), destination, SPEND_AMOUNT)])
        assert_equal(result["proved"], "true")
        # Complete: one SLH-DSA signature by A, the whole witness of a v2 spend.
        decoded = node.decoderawtransaction(result["transaction_hex"])
        assert_equal(decoded["txid"], result["txid"])
        assert_equal([(vin["txid"], vin["vout"]) for vin in decoded["vin"]], [(txid, vout)])
        witness = decoded["vin"][0]["txinwitness"]
        assert_equal(len(witness), 1)
        assert_equal(len(witness[0]), 2 * SLHDSA_SIG_SIZE)
        return result, json.dumps(bundle)

    def _test_allotment_unpayable_before_fork(self, funding_address):
        # Witness v2 outputs are non-standard before the fork and anyone could take them,
        # which is why the vault refuses to create an allotment before it; nothing can pay one.
        node = self.nodes[0]
        assert node.getblockcount() < PQ_FORK - 1
        assert_equal(node.getaddressinfo(funding_address)["witness_version"], 2)
        assert_raises_rpc_error(None, f"post-quantum fork height ({PQ_FORK})", self.funder.sendtoaddress, funding_address, 1)

    def _test_agent_spends_alone(self, funding_address, destination, non_pq_destination, seed, genesis):
        node = self.nodes[0]
        result, bundle = self.funded_request("agent_e2e", funding_address, destination, seed, genesis, daily_limit=COIN // 2)
        datadir = os.path.join(self.options.tmpdir, "agent_e2e")
        txid = self._test_sendtxpeer_waits_for_the_peer(result["transaction_hex"])
        assert_equal(txid, result["txid"])
        # In the relay pool but in no block yet: still pending, change not spendable.
        checked = self.checkpending(datadir)
        assert_equal(checked["pending_spend_0_txid"], txid)
        assert_equal(checked["pending_spend_0_result"], "pending")
        assert_equal(checked["pending_spend_count"], "1")
        assert_equal(self.agent_output(datadir, ["listreceipts"])["stored_receipt_count"], "0")
        mined_block = self.mine(1)[0]
        assert_equal(node.getrawtransaction(txid, 1)["confirmations"], 1)
        first_mined = self.checkpending(datadir)
        assert_equal(first_mined["pending_spend_0_mined_height"], str(node.getblockcount()))
        # Its block is reorged out and the replacement chain does not hold it: the
        # spend is pending again and its change is not spendable.
        node.invalidateblock(mined_block)
        self.generateblock(node, self.funder.getnewaddress(), [])
        self.generateblock(node, self.funder.getnewaddress(), [])
        assert txid in node.getrawrelaypool()
        reorged = self.checkpending(datadir)
        assert_equal(reorged["checked_spend_count"], "1")
        assert_equal(reorged["pending_spend_0_txid"], txid)
        assert_equal(reorged["pending_spend_0_result"], "pending")
        assert_equal(reorged["pending_spend_count"], "1")
        assert_equal(reorged["mined_spend_count"], "0")
        listed = self.agent_output(datadir, ["listreceipts"])
        assert_equal(listed["stored_receipt_count"], "0")
        assert_equal(listed["pending_spend_count"], "1")
        assert_equal(self.agent_output(datadir, ["listreceiptactivity"])["receipt_activity_count"], "0")
        # Found in a block with fewer than 6 confirmations it is confirming, not
        # settled: a reorg that deep cannot leave the agent spending its change.
        assert_equal(first_mined["pending_spend_0_result"], "confirming")
        assert_equal(first_mined["pending_spend_0_settle_height"], str(int(first_mined["pending_spend_0_mined_height"]) + 5))
        assert_equal(first_mined["mined_spend_count"], "0")
        assert_equal(first_mined["pending_spend_count"], "1")
        # Mined again on the new chain; it settles at its 6th confirmation.
        self.mine(1)
        assert_equal(node.getrawtransaction(txid, 1)["confirmations"], 1)
        self.mine(4)
        checked = self.checkpending(datadir)
        assert_equal(checked["pending_spend_0_result"], "confirming")
        assert_equal(checked["pending_spend_0_settle_height"], str(node.getblockcount() + 1))
        assert_equal(self.agent_output(datadir, ["listreceipts"])["stored_receipt_count"], "0")
        self.mine(1)
        assert_equal(node.getrawtransaction(txid, 1)["confirmations"], 6)
        # Settled: recorded as spent, and the change becomes spendable.
        checked = self.checkpending(datadir)
        assert_equal(checked["pending_spend_0_result"], "mined")
        assert_equal(checked["pending_spend_0_mined_height"], str(node.getblockcount() - 5))
        assert_equal(checked["mined_spend_count"], "1")
        assert_equal(checked["pending_spend_count"], "0")
        change = json.loads(checked["pending_spend_0_change_paymentreceipt"])
        assert_equal((change["txid"], change["vout"], change["amount_cinnabar"]), (txid, 1, str(COIN - SPEND_AMOUNT)))
        listed = self.agent_output(datadir, ["listreceipts"])
        assert_equal(listed["stored_receipt_count"], "1")
        assert_equal(listed["receipt_0_output"], f"{txid}:1")
        activity = self.agent_output(datadir, ["listreceiptactivity"])
        assert_equal([activity["activity_0_type"], activity["activity_1_type"]], ["spent", "change"])
        assert_equal(activity["activity_0_related_txid"], txid)
        # Nothing left to check.
        assert_equal(self.checkpending(datadir)["checked_spend_count"], "0")

        # From the fork the agent refuses a destination that is not slhdsa (D8): it knows the height
        # from its header store. Nothing is reserved.
        assert_raises_process_error(
            1,
            f"Only slhdsa addresses are accepted. {non_pq_destination} is not one.",
            self.agent_process,
            datadir,
            self.spend_args(bundle, non_pq_destination, COIN // 2),
        )
        assert_equal(self.agent_output(datadir, ["listreceipts"])["pending_spend_count"], "0")

        # The agent enforces the daily limit itself: what it spent today counts, so a spend
        # from the change that would take today past the limit is refused, and nothing is reserved.
        assert_raises_process_error(
            1,
            "daily-limit-exceeded",
            self.agent_process,
            datadir,
            self.spend_args(bundle, destination, COIN // 2),
        )
        assert_equal(self.agent_output(datadir, ["listreceipts"])["pending_spend_count"], "0")
        return txid, 1, COIN - SPEND_AMOUNT

    def _test_checkpending_releases_an_expired_spend(self):
        # agent_unrelayed's spend was never relayed. Its proof expires when the tip
        # passes its anchor by nMaxAnchorAge; checkpending keeps it until every block
        # that could hold it is known and the tip is a few blocks past them.
        node = self.nodes[0]
        datadir = os.path.join(self.options.tmpdir, "agent_unrelayed")
        pending = self.agent_output(datadir, ["listreceipts"])
        assert_equal(pending["pending_spend_count"], "1")
        release_height = int(self.checkpending(datadir)["pending_spend_0_release_height"])
        assert_equal(release_height, int(pending["pending_spend_0_anchor_height"]) + 20 + 1 + 6)
        assert node.getblockcount() < release_height
        self.mine(release_height - 1 - node.getblockcount())
        checked = self.checkpending(datadir)
        assert_equal(checked["pending_spend_0_result"], "pending")
        self.mine(1)
        checked = self.checkpending(datadir)
        assert_equal(checked["pending_spend_0_result"], "expired")
        assert_equal(checked["expired_spend_count"], "1")
        assert_equal(checked["pending_spend_count"], "0")
        assert_equal(self.agent_output(datadir, ["listreceipts"])["pending_spend_count"], "0")
        assert_equal(self.agent_output(datadir, ["listreceiptactivity"])["receipt_activity_count"], "0")

    def _test_sendtxpeer_waits_for_the_peer(self, raw_tx: str) -> str:
        node = self.nodes[0]
        datadir = os.path.join(self.options.tmpdir, "agent_relay")
        os.makedirs(datadir)
        result = self.agent_process(datadir, [f"-peer=127.0.0.1:{p2p_port(0)}", f"-message={raw_tx}", "sendtxpeer"])
        output = parse_agent_kv(result.stdout)
        assert_equal(output["peer_acknowledged"], "true")
        assert_equal(output["sent_tx"], "true")
        txid = output["txid"]
        self.wait_until(lambda: txid in node.getrawrelaypool())
        return txid

    def _test_processheaders_creates_the_store_directory(self):
        # The offline pipeline in a fresh data directory: nothing has created
        # <datadir>/<chain>/agent yet. An empty headers reply ("00") syncs the peer
        # and saves the store.
        datadir = os.path.join(self.options.tmpdir, "agent_fresh_headers")
        os.makedirs(datadir)
        output = self.agent_output(datadir, ["-message=00", "processheaders"])
        assert_equal(output["header_height"], "0")
        status = self.agent_output(datadir, ["status"])
        assert os.path.isfile(status["header_store"]), status

    def _peer_store_path(self, datadir: str) -> str:
        return self.agent_output(datadir, ["listpeers"])["peer_store"]

    def _test_peer_store_requires_its_schema(self):
        datadir = os.path.join(self.options.tmpdir, "agent_peer_schema")
        os.makedirs(datadir)
        self.agent_output(datadir, ["-peer=127.0.0.1:19556", "addpeer"])
        path = self._peer_store_path(datadir)
        with open(path, encoding="utf8") as f:
            saved = json.load(f)
        assert_equal(sorted(saved), ["chain", "genesis_hash", "peers", "type", "version"])

        # What the agent itself wrote still loads.
        assert_equal(self.agent_output(datadir, ["listpeers"])["stored_peer_count"], "1")

        cases = {
            "type": "is not a relay peer store",
            "version": "has an unsupported version",
            "chain": "does not name its chain and genesis hash",
            "genesis_hash": "does not name its chain and genesis hash",
        }
        for field, message in cases.items():
            broken = {k: v for k, v in saved.items() if k != field}
            with open(path, "w", encoding="utf8") as f:
                json.dump(broken, f)
            result = self.agent_process(datadir, ["listpeers"], check=False)
            assert result.returncode != 0, field
            assert message in result.stderr, (field, result.stderr)
        with open(path, "w", encoding="utf8") as f:
            json.dump(dict(saved, version=2), f)
        assert "has an unsupported version" in self.agent_process(datadir, ["listpeers"], check=False).stderr

    def _test_peer_store_refuses_more_than_it_can_load(self):
        # Each import is capped at 1000 peers, but imports add up. Three batches of
        # long IPv6 addresses would write a store past the loader's 100,000-byte
        # read window, after which every peer command fails.
        datadir = os.path.join(self.options.tmpdir, "agent_peer_bound")
        os.makedirs(datadir)

        def batch(n):
            return json.dumps([{"address": f"2a01:4f8:{n:x}:{i:x}::1", "port": 9555} for i in range(1000)])

        imported = 0
        refused = None
        for n in range(4):
            # Through standard input: a 1000-peer batch is ~48 KB, past Windows' 32,767-character
            # command line, so the inline form never starts the agent there.
            result = self.agent_process(datadir, ["-peeraddresses=-", "importnodeaddresses"], check=False, input_text=batch(n))
            if result.returncode != 0:
                refused = result
                break
            imported += 1000
        assert refused is not None, "no import was refused"
        assert "nothing was saved" in refused.stderr, refused.stderr
        path = self._peer_store_path(datadir)
        assert os.path.getsize(path) <= 100_000
        # The store still loads and still holds every earlier batch.
        assert_equal(self.agent_output(datadir, ["listpeers"])["stored_peer_count"], str(imported))

    def _test_vault_reclaims_by_coin_control(self, reclaim):
        # The vault keeps a copy of A, so the user reclaims what the agent has not spent
        # without the agent: a coin-control send of the allotment's change.
        node = self.nodes[0]
        txid, vout, amount = reclaim
        node.createvault("allotment_vault", blank=True)
        vault = node.get_vault_rpc("allotment_vault")
        assert_equal(vault.importdescriptors([{"desc": self.private_descriptor, "timestamp": 0}])[0]["success"], True)
        utxo = next(u for u in vault.listunspent() if (u["txid"], u["vout"]) == (txid, vout))
        assert_equal(int(round(utxo["amount"] * COIN)), amount)
        payee = self.funder.getnewaddress()
        result = vault.send(outputs=[{payee: utxo["amount"]}], inputs=[{"txid": txid, "vout": vout}], add_inputs=False)
        decoded = node.getrawtransaction(result["txid"], 1)
        assert_equal([(vin["txid"], vin["vout"]) for vin in decoded["vin"]], [(txid, vout)])
        witness = decoded["vin"][0]["txinwitness"]
        assert_equal(len(witness), 1)
        assert_equal(len(witness[0]), 2 * SLHDSA_SIG_SIZE)
        self.mine(1)
        assert_equal(node.getrawtransaction(result["txid"], 1)["confirmations"], 1)
        assert node.gettxout(txid, vout) is None

    def _test_importrecovery_finds_allotment(self, funding_address):
        node = self.nodes[0]
        txid = self.funder.sendtoaddress(funding_address, 1)
        self.mine(1)
        scan = node.scantxoutset("start", [f"addr({funding_address})"])
        # Include just the newly funded output, rather than earlier change outputs.
        scan["unspents"] = [u for u in scan["unspents"] if u["txid"] == txid]
        assert_equal(len(scan["unspents"]), 1)
        datadir = os.path.join(self.options.tmpdir, "agent_recovery")
        os.makedirs(datadir)
        result = self.agent_process(datadir, [f"-fundingaddress={funding_address}", "-scantxoutset=-", "importrecovery"], input_text=json.dumps(scan, default=str))
        assert_equal(parse_agent_kv(result.stdout)["imported_receipts"], "1")
        listed = self.agent_output(datadir, ["listreceipts"])
        assert_equal(listed["receipt_0_output"], f"{txid}:{scan['unspents'][0]['vout']}")
        return scan

    def _test_importrecovery_refuses_foreign_outputs(self, funding_address, scan):
        datadir = os.path.join(self.options.tmpdir, "agent_recovery_rejected")
        os.makedirs(datadir)
        args = [f"-fundingaddress={funding_address}", "-scantxoutset=-", "importrecovery"]
        foreign_script = self.funder.getaddressinfo(self.funder.getnewaddress())["output_script"]
        foreign_scan = json.loads(json.dumps(scan, default=str))
        foreign_scan["unspents"][0]["output_script"] = foreign_script
        rejected = self.agent_process(datadir, args, check=False, input_text=json.dumps(foreign_scan))
        assert rejected.returncode != 0
        assert "does not pay the funding address" in rejected.stderr
        assert_equal(self.agent_output(datadir, ["listreceipts"])["stored_receipt_count"], "0")

        for bad_script in (None, "zz"):
            malformed_scan = json.loads(json.dumps(scan, default=str))
            malformed_scan["unspents"][0]["output_script"] = bad_script
            rejected = self.agent_process(datadir, args, check=False, input_text=json.dumps(malformed_scan))
            assert rejected.returncode != 0
            assert "field 'output_script' must be a hex script" in rejected.stderr
            assert_equal(self.agent_output(datadir, ["listreceipts"])["stored_receipt_count"], "0")

        missing_success = json.loads(json.dumps(scan, default=str))
        del missing_success["success"]
        rejected = self.agent_process(datadir, args, check=False, input_text=json.dumps(missing_success))
        assert rejected.returncode != 0
        assert "scantxoutset result must report success." in rejected.stderr
        assert_equal(self.agent_output(datadir, ["listreceipts"])["stored_receipt_count"], "0")


if __name__ == '__main__':
    QuicksilverAgentTest(__file__).main()
