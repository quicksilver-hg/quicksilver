#!/usr/bin/env python3
# Copyright (c) 2021-2022 The Bitcoin Core developers
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test a basic M-of-N multisig setup between multiple people using vaults and PSQTs, as well as a signing flow.

This is meant to be documentation as much as functional tests, so it is kept as simple and readable as possible.

F-677: the vault pays no P2WSH address and the relay pool takes no P2WSH output, so a multisig vault only
spends coins it already holds (mined directly here, as coins made by an earlier release would be), and it
spends each one whole, with no change.
"""

from test_framework.address import address_to_scriptpubkey
from test_framework.messages import COIN
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.util import (
    assert_approx,
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.vault import MiniVault


class VaultMultisigDescriptorPSQTTest(QuicksilverTestFramework):
    def add_options(self, parser):
        self.add_vault_options(parser)

    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.vault_names = []
        # MiniVault mines the multisig coins with the trivial sandbox proof.
        self.extra_args = [["-keypool=100", "-txpownocycle=1"]] * self.num_nodes

    def skip_test_if_missing_module(self):
        self.skip_if_no_vault()
        self.skip_if_no_sqlite()

    @staticmethod
    def _get_qpub(vault, internal):
        """Extract the vault's qpubs using `listdescriptors` and pick the one from the `pkh` descriptor since it's least likely to be accidentally reused (Base58 addresses)."""
        pkh_descriptor = next(filter(lambda d: d["desc"].startswith("pkh(") and d["internal"] == internal, vault.listdescriptors()["descriptors"]))
        # Keep all key origin information (master key fingerprint and all derivation steps) for proper support of hardware devices
        # See section 'Key origin identification' in 'doc/descriptors.md' for more details...
        return pkh_descriptor["desc"].split("pkh(")[1].split(")")[0]

    @staticmethod
    def _check_psqt(psqt, to, value, multisig):
        """Helper function for any of the N participants to check the psqt with decodepsqt and verify it is OK before signing."""
        tx = multisig.decodepsqt(psqt)["tx"]
        amount = 0
        for vout in tx["vout"]:
            address = vout["output_script"]["address"]
            assert_equal(multisig.getaddressinfo(address)["ischange"], address != to)
            if address == to:
                amount += vout["value"]
        assert_approx(amount, float(value), vspan=0.001)

    @staticmethod
    def _derive(multisig, *, internal):
        """The first 10 addresses of the multisig's active receiving (or change) descriptor."""
        desc = next(d["desc"] for d in multisig.listdescriptors()["descriptors"] if d["active"] and d["internal"] == internal)
        return multisig.deriveaddresses(desc, [0, 9])

    def participants_create_multisigs(self, external_qpubs, internal_qpubs):
        """The multisig is created by importing the following descriptors. The resulting vault only tracks the scripts, and every participant can do this."""
        for i, node in enumerate(self.nodes):
            node.createvault(vault_name=f"{self.name}_{i}", blank=True, disable_private_keys=True)
            multisig = node.get_vault_rpc(f"{self.name}_{i}")
            external = multisig.getdescriptorinfo(f"wsh(sortedmulti({self.M},{','.join(external_qpubs)}))")
            internal = multisig.getdescriptorinfo(f"wsh(sortedmulti({self.M},{','.join(internal_qpubs)}))")
            result = multisig.importdescriptors([
                {  # receiving addresses (internal: False)
                    "desc": external["descriptor"],
                    "active": True,
                    "internal": False,
                    "timestamp": "now",
                },
                {  # change addresses (internal: True)
                    "desc": internal["descriptor"],
                    "active": True,
                    "internal": True,
                    "timestamp": "now",
                },
            ])
            assert all(r["success"] for r in result)
            yield multisig

    def run_test(self):
        self.M = 2
        self.N = self.num_nodes
        self.name = f"{self.M}_of_{self.N}_multisig"
        self.log.info(f"Testing {self.name}...")

        participants = {
            # Every participant generates a qpub. The most straightforward way is to create a new vault.
            # This vault will be the participant's `signer` for the resulting multisig. Avoid reusing this vault for any other purpose (for privacy reasons).
            "signers": [node.get_vault_rpc(node.createvault(vault_name=f"participant_{self.nodes.index(node)}")["name"]) for node in self.nodes],
            # After participants generate and exchange their qpubs they will each create their own tracking-only multisig.
            # Note: these multisigs are all the same, this just highlights that each participant can independently verify everything on their own node.
            "multisigs": []
        }

        self.log.info("Generate and exchange qpubs...")
        external_qpubs, internal_qpubs = [[self._get_qpub(signer, internal) for signer in participants["signers"]] for internal in [False, True]]

        self.log.info("Every participant imports the following descriptors to create the tracking-only multisig...")
        participants["multisigs"] = list(self.participants_create_multisigs(external_qpubs, internal_qpubs))

        self.log.info("Check that every participant's multisig derives the same addresses...")
        # F-677: a vault hands out no address or change from a P2WSH descriptor, so the addresses are derived.
        # we check that the first 10 addresses are the same for all participant's multisigs
        receive_addresses = [self._derive(multisig, internal=False) for multisig in participants["multisigs"]]
        assert all(addresses == receive_addresses[0] for addresses in receive_addresses)
        change_addresses = [self._derive(multisig, internal=True) for multisig in participants["multisigs"]]
        assert all(addresses == change_addresses[0] for addresses in change_addresses)

        self.log.info("The multisig hands out no receiving or change address (F-677)...")
        for multisig in participants["multisigs"]:
            assert_raises_rpc_error(-12, f"Error: Only base58, bech32 and slhdsa addresses are accepted. {receive_addresses[0][0]} is not one.", multisig.getnewaddress)
            assert_raises_rpc_error(-12, f"Error: Only base58, bech32 and slhdsa addresses are accepted. {change_addresses[0][0]} is not one.", multisig.getrawchangeaddress)

        self.log.info("Get mature coins...")
        coordinator_vault = participants["signers"][0]
        minivault = MiniVault(self.nodes[0])
        self.generate(minivault, 101)

        value = 1
        deposit_amount = 2 * value
        multisig_receiving_address = receive_addresses[0][0]
        self.log.info("The vault refuses to pay the multisig receiving address (F-677)...")
        assert_raises_rpc_error(-6, f"Error: Only base58, bech32 and slhdsa addresses are accepted. {multisig_receiving_address} is not one.",
                                coordinator_vault.sendtoaddress, multisig_receiving_address, deposit_amount)
        self.log.info("Mine two coins to the multisig receiving address...")
        coins = []
        for _ in range(2):
            funding = minivault.create_to(scriptPubKey=address_to_scriptpubkey(multisig_receiving_address), amount=value * COIN)
            self.generateblock(self.nodes[0], coordinator_vault.getnewaddress(), [funding["hex"]])
            coins.append({"txid": funding["txid"], "vout": funding["sent_vout"]})
        for participant in participants["multisigs"]:
            assert_approx(participant.getbalance(), deposit_amount, vspan=0.001)

        self.log.info("Send a transaction from the multisig!")
        to = participants["signers"][self.N - 1].getnewaddress()
        self.log.info("First, make a sending transaction, created using `vaultcreatefundedpsqt` (anyone can initiate this)...")
        # One whole coin, so the transaction has no change output.
        psqt = participants["multisigs"][0].vaultcreatefundedpsqt(inputs=[coins[0]], outputs=[{to: value}], options={"add_inputs": False})

        psqts = []
        self.log.info("Now at least M users check the psqt with decodepsqt and (if OK) signs it with vaultprocesspsqt...")
        for m in range(self.M):
            signers_multisig = participants["multisigs"][m]
            self._check_psqt(psqt["psqt"], to, value, signers_multisig)
            signing_vault = participants["signers"][m]
            partially_signed_psqt = signing_vault.vaultprocesspsqt(psqt["psqt"])
            psqts.append(partially_signed_psqt["psqt"])

        self.log.info("Finally, collect the signed PSQTs with combinepsqt, finalizepsqt, then broadcast the resulting transaction...")
        combined = coordinator_vault.combinepsqt(psqts)
        finalized = coordinator_vault.finalizepsqt(combined)
        coordinator_vault.sendrawtransaction(finalized["hex"])

        self.log.info("Check that balances are correct after the transaction has been included in a block.")
        self.generate(self.nodes[0], 1)
        assert_approx(participants["multisigs"][0].getbalance(), deposit_amount - value, vspan=0.001)
        assert_equal(participants["signers"][self.N - 1].getbalance(), value)

        self.log.info("Send another transaction from the multisig, this time with a daisy chained signing flow (one after another in series)!")
        psqt = participants["multisigs"][0].vaultcreatefundedpsqt(inputs=[coins[1]], outputs=[{to: value}], options={"add_inputs": False})
        for m in range(self.M):
            signers_multisig = participants["multisigs"][m]
            self._check_psqt(psqt["psqt"], to, value, signers_multisig)
            signing_vault = participants["signers"][m]
            psqt = signing_vault.vaultprocesspsqt(psqt["psqt"])
            assert_equal(psqt["complete"], m == self.M - 1)
        coordinator_vault.sendrawtransaction(psqt["hex"])

        self.log.info("Check that balances are correct after the transaction has been included in a block.")
        self.generate(self.nodes[0], 1)
        assert_approx(participants["multisigs"][0].getbalance(), deposit_amount - (value * 2), vspan=0.001)
        assert_equal(participants["signers"][self.N - 1].getbalance(), value * 2)


if __name__ == "__main__":
    VaultMultisigDescriptorPSQTTest(__file__).main()
