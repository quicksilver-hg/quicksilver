#!/usr/bin/env python3
# Copyright (c) 2018-2022 The Bitcoin Core developers
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the Partially Signed Quicksilver Transaction RPCs.
"""
import base64
from decimal import Decimal
from io import BytesIO

from test_framework.blocktools import (
    MAX_STANDARD_TX_WEIGHT,
)
from test_framework.address import address_to_scriptpubkey
from test_framework.descriptors import descsum_create
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    deser_compact_size,
    SEQUENCE_NONFINAL,
    ser_compact_size,
    tx_from_hex,
    WITNESS_SCALE_FACTOR,
)
from test_framework import slhdsa
from test_framework.slhdsa import SIGNATURE_SIZE as SLHDSA_SIGNATURE_SIZE
from test_framework.txpow import prove_tx_pow
from test_framework.psqt import (
    PSQT,
    PSQTMap,
    PSQT_GLOBAL_UNSIGNED_TX,
    PSQT_IN_SLHDSA_SIG,
    PSQT_IN_WITNESS_UTXO,
)
from test_framework.script import CScript, OP_TRUE
from test_framework.script_util import MIN_STANDARD_TX_NONWITNESS_SIZE
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.util import (
    assert_equal,
    assert_greater_than,
    assert_greater_than_or_equal,
    assert_raises_rpc_error,
)
from test_framework.vault import MiniVault
from test_framework.vault_util import (
    calculate_input_weight,
    generate_keypair,
)

import json
import os


class PSQTTest(QuicksilverTestFramework):
    def add_options(self, parser):
        self.add_vault_options(parser)

    def set_test_params(self):
        self.num_nodes = 3
        # F-726: no -addresstype/-changetype (were bech32/bech32 on node 0 and base58 change on node 1):
        # from the fork the vault accepts only slhdsa addresses, so the default type is used.
        self.extra_args = [[], [], []]
        # whitelist peers to speed up tx relay / relaypool sync
        # MiniVault mines its coins with the trivial sandbox proof.
        for args in self.extra_args:
            args.append("-whitelist=noban@127.0.0.1")
            args.append("-txpownocycle=1")
        self.supports_cli = False

    def skip_test_if_missing_module(self):
        self.skip_if_no_vault()

    def test_psqt_incomplete_after_invalid_modification(self):
        self.log.info("Check that PSQT is correctly marked as incomplete after invalid modification")
        node = self.nodes[2]
        vault = node.get_vault_rpc(self.default_vault_name)
        address = vault.getnewaddress()
        vault.sendtoaddress(address=address, amount=1.0)
        self.generate(node, nblocks=1)

        utxos = vault.listunspent(addresses=[address])
        psqt = vault.createpsqt([{"txid": utxos[0]["txid"], "vout": utxos[0]["vout"]}], [{vault.getnewaddress(): 0.9999}])
        # F-726: proved before it is signed, and the substitute below too (F-623: the vault signs a
        # witness v2 input only once the transaction has its proof of work)
        signed_psqt = vault.vaultprocesspsqt(self.prove_psqt(psqt))["psqt"]

        # Modify the raw transaction by changing the output address, so the signature is no longer valid
        signed_psqt_obj = PSQT.from_base64(signed_psqt)
        substitute_addr = vault.getnewaddress()
        raw = vault.createrawtransaction([{"txid": utxos[0]["txid"], "vout": utxos[0]["vout"]}], [{substitute_addr: 0.9999}])
        signed_psqt_obj.g.map[PSQT_GLOBAL_UNSIGNED_TX] = bytes.fromhex(raw)

        # Check that the vaultprocesspsqt call succeeds but also recognizes that the transaction is not complete
        signed_psqt_incomplete = vault.vaultprocesspsqt(self.prove_psqt(signed_psqt_obj.to_base64()), finalize=False)
        assert signed_psqt_incomplete["complete"] is False

    def test_secp_key_fields_are_unknown(self):
        self.log.info("Check that secp partial signatures and pubkey derivation paths are kept as unknown fields")
        # F-726: PSQT no longer reads the input partial signature (0x02), the input BIP32
        # derivation (0x06) or the output BIP32 derivation (0x02). A PSQT that carries them
        # decodes, and the records are passed through like any other unknown field.
        node = self.nodes[0]
        _, pubkey = generate_keypair()
        psqt = PSQT.from_base64(node.createpsqt([{"txid": "11" * 32, "vout": 0}], [{"data": "00"}]))
        partial_sig = (bytes([0x02]) + pubkey, bytes(range(71)))
        in_derivation = (bytes([0x06]) + pubkey, bytes(range(12)))
        out_derivation = (bytes([0x02]) + pubkey, bytes(range(12)))
        psqt.i[0].map.update([partial_sig, in_derivation])
        psqt.o[0].map.update([out_derivation])
        expected_in = {k.hex(): v.hex() for k, v in (partial_sig, in_derivation)}
        expected_out = {out_derivation[0].hex(): out_derivation[1].hex()}

        decoded = node.decodepsqt(psqt.to_base64())
        assert_equal(decoded["inputs"][0]["unknown"], expected_in)
        assert_equal(decoded["outputs"][0]["unknown"], expected_out)
        combined = node.decodepsqt(node.combinepsqt([psqt.to_base64()]))
        assert_equal(combined["inputs"][0]["unknown"], expected_in)
        assert_equal(combined["outputs"][0]["unknown"], expected_out)

    def test_script_and_taproot_fields_are_unknown(self):
        self.log.info("Check that script, preimage and Taproot fields are kept as unknown fields")
        # F-726: PSQT no longer reads the input redeemScript (0x04) or witnessScript (0x05), the four
        # hash preimages (0x0a-0x0d), the input Taproot fields (0x13-0x18), or the output redeemScript
        # (0x00), witnessScript (0x01) and Taproot fields (0x05-0x07). A PSQT that carries them
        # decodes, and the records are passed through like any other unknown field. Several values
        # here were refused when the fields were read (a 10-byte Taproot key signature, an empty
        # Taproot tree, keys of the wrong length), so they also show that nothing parses them now.
        node = self.nodes[0]
        psqt = PSQT.from_base64(node.createpsqt([{"txid": "11" * 32, "vout": 0}], [{"data": "00"}]))
        in_records = [
            (bytes([0x04]), bytes([0x51])),  # redeemScript
            (bytes([0x05]), bytes([0x51])),  # witnessScript
            (bytes([0x0a]) + bytes(20), bytes(range(5))),  # ripemd160 preimage
            (bytes([0x0b]) + bytes(32), bytes(range(5))),  # sha256 preimage
            (bytes([0x0c]) + bytes(20), bytes(range(5))),  # hash160 preimage
            (bytes([0x0d]) + bytes(32), bytes(range(5))),  # hash256 preimage
            (bytes([0x13]), bytes(range(10))),  # Taproot key path signature
            (bytes([0x14]) + bytes(64), bytes(range(10))),  # Taproot script path signature
            (bytes([0x15]) + bytes(3), bytes(range(10))),  # Taproot leaf script
            (bytes([0x16]) + bytes(31), bytes(range(10))),  # Taproot BIP32 derivation
            (bytes([0x17]), bytes(range(10))),  # Taproot internal key
            (bytes([0x18]), bytes(range(10))),  # Taproot merkle root
        ]
        out_records = [
            (bytes([0x00]), bytes([0x51])),  # redeemScript
            (bytes([0x01]), bytes([0x51])),  # witnessScript
            (bytes([0x05]), bytes(range(10))),  # Taproot internal key
            (bytes([0x06]), b""),  # Taproot tree
            (bytes([0x07]) + bytes(31), bytes(range(10))),  # Taproot BIP32 derivation
        ]
        psqt.i[0].map.update(in_records)
        psqt.o[0].map.update(out_records)
        expected_in = {k.hex(): v.hex() for k, v in in_records}
        expected_out = {k.hex(): v.hex() for k, v in out_records}

        decoded = node.decodepsqt(psqt.to_base64())
        assert_equal(decoded["inputs"][0], {"unknown": expected_in})
        assert_equal(decoded["outputs"][0], {"unknown": expected_out})
        combined = node.decodepsqt(node.combinepsqt([psqt.to_base64()]))
        assert_equal(combined["inputs"][0], {"unknown": expected_in})
        assert_equal(combined["outputs"][0], {"unknown": expected_out})

    def test_stored_slhdsa_signature(self, psqt_b64):
        self.log.info("Check the stored PSQT with an SLH-DSA signature")
        # F-726: the vector was made once by descriptorprocesspsqt (finalize=False) with an slh()
        # key. It carries the input's witness UTXO and its signature, and nothing else.
        node = self.nodes[0]
        decoded = node.decodepsqt(psqt_b64)
        assert_equal(sorted(decoded["inputs"][0].keys()), ["slhdsa_sig", "witness_utxo"])
        assert_equal(len(bytes.fromhex(decoded["inputs"][0]["slhdsa_sig"])), SLHDSA_SIGNATURE_SIZE + 1)
        assert_equal(decoded["outputs"], [{}])
        # The stored signature verifies, so the PSQT finalizes; with one bit of it flipped it does not.
        assert_equal(node.analyzepsqt(psqt_b64)["next"], "finalizer")
        assert_equal(node.finalizepsqt(psqt_b64)["complete"], True)
        psqt = PSQT.from_base64(psqt_b64)
        sig = bytearray(psqt.i[0].map[PSQT_IN_SLHDSA_SIG])
        sig[0] ^= 1
        psqt.i[0].map[PSQT_IN_SLHDSA_SIG] = bytes(sig)
        assert_equal(node.finalizepsqt(psqt.to_base64())["complete"], False)

    def mine_to(self, address, amount):
        """Mine a coin of amount (in Hg) at address. The vault pays no P2WSH or Taproot address and the
        relay pool takes no such output (F-677), so such a coin is mined directly. Returns its outpoint."""
        funding = self.minivault.create_to(scriptPubKey=address_to_scriptpubkey(address), amount=int(amount * COIN))
        self.generateblock(self.nodes[0], self.nodes[0].getnewaddress(), [funding["hex"]])
        return {"txid": funding["txid"], "vout": funding["sent_vout"]}

    def prove_psqt(self, psqt_b64, sig_size=SLHDSA_SIGNATURE_SIZE):
        """Prove a PSQT's unsigned transaction, all of whose inputs are witness v2 (F-726, F-623): a
        DEFAULT slhdsa signature covers the PoW tail, so the vault signs only a proved transaction. The
        proof is ground with a placeholder of a DEFAULT signature's exact size on each input, so the
        signed transaction still meets its size-priced target. A signature with an explicit sighash
        type (e.g. ALL) is one byte longer: pass sig_size=SLHDSA_SIGNATURE_SIZE + 1."""
        psqt = PSQT.from_base64(psqt_b64)
        tx = tx_from_hex(psqt.g.map[PSQT_GLOBAL_UNSIGNED_TX].hex())
        tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
        for wit in tx.wit.vtxinwit:
            wit.scriptWitness.stack = [bytes(sig_size)]
        prove_tx_pow(tx, anchor_height=self.nodes[0].getblockcount())
        psqt.g.map[PSQT_GLOBAL_UNSIGNED_TX] = tx.serialize_without_witness()
        return psqt.to_base64()

    def assert_change_type(self, psqtx, expected_type):
        """Assert that the given PSQT has a change output with the given type."""

        # The decodepsqt RPC is stateless and independent of any settings, we can always just call it on the first node
        decoded_psqt = self.nodes[0].decodepsqt(psqtx["psqt"])
        changepos = psqtx["changepos"]
        assert_equal(decoded_psqt["tx"]["vout"][changepos]["output_script"]["type"], expected_type)

    def run_test(self):
        self.minivault = MiniVault(self.nodes[0])
        # Create and fund a raw tx for sending 10 Hg
        psqtx1 = self.nodes[0].vaultcreatefundedpsqt([], [{self.nodes[2].getnewaddress():10}])['psqt']
        decoded_psqt = self.nodes[0].decodepsqt(psqtx1)
        assert "psqt_version" in decoded_psqt
        assert "global_qpubs" in decoded_psqt
        assert "global_xpubs" not in decoded_psqt

        self.log.info("Test for invalid maximum transaction weights")
        dest_arg = [{self.nodes[0].getnewaddress(): 1}]
        min_tx_weight = MIN_STANDARD_TX_NONWITNESS_SIZE * WITNESS_SCALE_FACTOR
        assert_raises_rpc_error(-4, f"Maximum transaction weight must be between {min_tx_weight} and {MAX_STANDARD_TX_WEIGHT}", self.nodes[0].vaultcreatefundedpsqt, [], dest_arg, 0, {"max_tx_weight": -1})
        assert_raises_rpc_error(-4, f"Maximum transaction weight must be between {min_tx_weight} and {MAX_STANDARD_TX_WEIGHT}", self.nodes[0].vaultcreatefundedpsqt, [], dest_arg, 0, {"max_tx_weight": 0})
        assert_raises_rpc_error(-4, f"Maximum transaction weight must be between {min_tx_weight} and {MAX_STANDARD_TX_WEIGHT}", self.nodes[0].vaultcreatefundedpsqt, [], dest_arg, 0, {"max_tx_weight": MAX_STANDARD_TX_WEIGHT + 1})

        # Base transaction vsize: version (4) + locktime (4) + input count (1) = 9 vbytes, plus the per-transaction
        # PoW tail every Quicksilver transaction carries: nAnchorHeight (4) + nPowNonce (4) + 42 nCycle edges (168)
        # = 176 vbytes, none of it witness (F-714). The witness marker and flag are not here: selection counts them
        # with the inputs, and only when an input spends a witness program.
        base_tx_vsize = 9 + 176
        # One witness v2 output vsize: value (8) + script length (1) + OP_2 and a 32-byte push (34) = 43 vbytes.
        # F-726: the vault pays only witness v2 outputs from the fork (it was a 31-vbyte P2WPKH output).
        v2_output_vsize = 43
        # 1 vbyte for output count
        output_count = 1
        tx_weight_without_inputs = (base_tx_vsize + output_count + v2_output_vsize) * WITNESS_SCALE_FACTOR
        # The PoW tail puts every transaction's weight without inputs above min_tx_weight, the policy floor
        # the option is range-checked against (F-714).
        assert_greater_than(tx_weight_without_inputs, min_tx_weight)

        # In order to test for when the passed max weight is less than the transaction weight without inputs
        # Define destination with two outputs.
        dest_arg_large = [{self.nodes[0].getnewaddress(): 1}, {self.nodes[0].getnewaddress(): 1}]
        large_tx_vsize_without_inputs = base_tx_vsize + output_count + (v2_output_vsize * 2)
        large_tx_weight_without_inputs = large_tx_vsize_without_inputs * WITNESS_SCALE_FACTOR
        assert_greater_than(large_tx_weight_without_inputs, min_tx_weight)
        # Test for max_tx_weight less than Transaction weight without inputs
        assert_raises_rpc_error(-4, "Maximum transaction weight is less than transaction weight without inputs", self.nodes[0].vaultcreatefundedpsqt, [], dest_arg_large, 0, {"max_tx_weight": min_tx_weight})
        assert_raises_rpc_error(-4, "Maximum transaction weight is less than transaction weight without inputs", self.nodes[0].vaultcreatefundedpsqt, [], dest_arg_large, 0, {"max_tx_weight": large_tx_weight_without_inputs})

        # Test for max_tx_weight high enough for the bare transaction, but not selected inputs.
        assert_raises_rpc_error(-4, "The inputs size exceeds the maximum weight", self.nodes[0].vaultcreatefundedpsqt, [], dest_arg_large, 0, {"max_tx_weight": (large_tx_vsize_without_inputs + 1) * WITNESS_SCALE_FACTOR})
        self.log.info("Test that a funded PSQT is always faithful to max_tx_weight option")
        large_tx_vsize_with_change = large_tx_vsize_without_inputs + v2_output_vsize
        # It's enough but won't accommodate selected input size
        assert_raises_rpc_error(-4, "The inputs size exceeds the maximum weight", self.nodes[0].vaultcreatefundedpsqt, [], dest_arg_large, 0, {"max_tx_weight": (large_tx_vsize_with_change) * WITNESS_SCALE_FACTOR})

        # F-726: 10000 (was 2000): one witness v2 input weighs about 8,000 WU, its SLH-DSA signature
        # alone 7,857 witness bytes.
        max_tx_weight_sufficient = 10000
        psqt = self.nodes[0].vaultcreatefundedpsqt(outputs=dest_arg,locktime=0, options={"max_tx_weight": max_tx_weight_sufficient})["psqt"]
        weight = self.nodes[0].decodepsqt(psqt)["tx"]["weight"]
        # ensure the transaction's weight is below the specified max_tx_weight.
        assert_greater_than_or_equal(max_tx_weight_sufficient, weight)

        # If inputs are specified, do not automatically add more:
        utxo1 = self.nodes[0].listunspent()[0]
        assert_raises_rpc_error(-4, "The preselected coins total amount does not cover the transaction target. "
                                    "Please allow other inputs to be automatically selected or include more coins manually",
                                self.nodes[0].vaultcreatefundedpsqt, [{"txid": utxo1['txid'], "vout": utxo1['vout']}], [{self.nodes[2].getnewaddress():90}])

        psqtx1 = self.nodes[0].vaultcreatefundedpsqt([{"txid": utxo1['txid'], "vout": utxo1['vout']}], [{self.nodes[2].getnewaddress():90}], 0, {"add_inputs": True})['psqt']
        assert_greater_than_or_equal(len(self.nodes[0].decodepsqt(psqtx1)['tx']['vin']), 2)

        # Inputs argument can be null
        self.nodes[0].vaultcreatefundedpsqt(None, [{self.nodes[2].getnewaddress():10}])

        # Node 1 should not be able to add anything to it but still return the psqtx same as before
        psqtx = self.nodes[1].vaultprocesspsqt(psqtx1)['psqt']
        assert_equal(psqtx1, psqtx)

        # Node 0 should not be able to sign the transaction with the vault is locked
        self.nodes[0].encryptvault("password")
        assert_raises_rpc_error(-13, "Please enter the vault passphrase with vaultpassphrase first", self.nodes[0].vaultprocesspsqt, psqtx)

        # Node 0 should be able to process without signing though
        unsigned_tx = self.nodes[0].vaultprocesspsqt(psqtx, False)
        assert_equal(unsigned_tx['complete'], False)

        self.nodes[0].vaultpassphrase(passphrase="password", timeout=1000000)

        # Sign the transaction but don't finalize
        processed_psqt = self.nodes[0].vaultprocesspsqt(psqt=psqtx, finalize=False)
        assert "hex" not in processed_psqt
        signed_psqt = processed_psqt['psqt']

        # Finalize and send
        finalized_hex = self.nodes[0].finalizepsqt(signed_psqt)['hex']
        self.nodes[0].sendrawtransaction(finalized_hex)

        # Alternative method: sign AND finalize in one command
        processed_finalized_psqt = self.nodes[0].vaultprocesspsqt(psqt=psqtx, finalize=True)
        finalized_psqt = processed_finalized_psqt['psqt']
        finalized_psqt_hex = processed_finalized_psqt['hex']
        assert signed_psqt != finalized_psqt
        assert finalized_psqt_hex == finalized_hex

        # Manually selected inputs can be locked:
        assert_equal(len(self.nodes[0].listlockunspent()), 0)
        utxo1 = self.nodes[0].listunspent()[0]
        psqtx1 = self.nodes[0].vaultcreatefundedpsqt([{"txid": utxo1['txid'], "vout": utxo1['vout']}], [{self.nodes[2].getnewaddress():1}], 0,{"lock_unspents": True})["psqt"]
        assert_equal(len(self.nodes[0].listlockunspent()), 1)

        # Locks are ignored for manually selected inputs
        self.nodes[0].vaultcreatefundedpsqt([{"txid": utxo1['txid'], "vout": utxo1['vout']}], [{self.nodes[2].getnewaddress():1}], 0)

        # F-726: the 2-of-3 wsh(multi()) coin and its tracking vault went: the plan removes multisig,
        # P2WSH and the wsh()/multi() descriptors, and from block 1 a block pays only witness v2 and
        # OP_RETURN outputs (D8). The single-key coin pays the vault's default (slhdsa) address (it
        # was bech32).
        p2wpkh = self.nodes[1].getnewaddress()

        # fund those addresses
        rawtx = self.nodes[0].createrawtransaction([], [{p2wpkh:10}])
        rawtx = self.nodes[0].fundrawtransaction(rawtx, {"change_position":1})
        signed_tx = self.nodes[0].signrawtransactionwithvault(rawtx['hex'])['hex']
        txid = self.nodes[0].sendrawtransaction(signed_tx)
        self.generate(self.nodes[0], 6)

        # Find the output pos
        p2wpkh_pos = -1
        decoded = self.nodes[0].decoderawtransaction(signed_tx)
        for out in decoded['vout']:
            if out['output_script']['address'] == p2wpkh:
                p2wpkh_pos = out['n']

        inputs = [{"txid": txid, "vout": p2wpkh_pos}]
        outputs = [{self.nodes[1].getnewaddress(): 9.99}]

        # spend single key from node 1
        created_psqt = self.nodes[1].vaultcreatefundedpsqt(inputs, outputs)
        vaultprocesspsqt_out = self.nodes[1].vaultprocesspsqt(created_psqt['psqt'])
        # F-726: the input is witness v2 (it was P2WPKH, for which the updater kept both UTXO
        # representations). A witness v2 signature commits to every spent amount and script, so with
        # no non-segwit or v0 input the signer drops the full previous transaction
        # (RemoveUnnecessaryTransactions) and keeps the witness UTXO.
        decoded = self.nodes[1].decodepsqt(vaultprocesspsqt_out['psqt'])
        assert 'non_witness_utxo' not in decoded['inputs'][0]
        assert 'witness_utxo' in decoded['inputs'][0]
        assert 'fee' not in decoded
        assert 'fee' not in created_psqt
        assert_equal(vaultprocesspsqt_out['complete'], True)
        self.nodes[1].sendrawtransaction(vaultprocesspsqt_out['hex'])

        self.log.info("Test vaultcreatefundedpsqt omits fee fields")
        for bool_add, outputs_array in {True: outputs, False: [{self.nodes[1].getnewaddress(): 1}]}.items():
            psqt = self.nodes[1].vaultcreatefundedpsqt(inputs, outputs_array, 0, {"add_inputs": bool_add})
            assert "fee" not in psqt

        self.log.info("Test various PSQT operations")
        # check that vaultprocesspsqt fails to decode a non-psqt
        rawtx = self.nodes[1].createrawtransaction([{"txid":txid,"vout":p2wpkh_pos}], [{self.nodes[1].getnewaddress():9.99}])
        assert_raises_rpc_error(-22, "TX decode failed", self.nodes[1].vaultprocesspsqt, rawtx)

        # Convert a non-psqt to psqt and make sure we can decode it
        rawtx = self.nodes[0].createrawtransaction([], [{self.nodes[1].getnewaddress():10}])
        rawtx = self.nodes[0].fundrawtransaction(rawtx)
        new_psqt = self.nodes[0].converttopsqt(rawtx['hex'])
        self.nodes[0].decodepsqt(new_psqt)

        # Make sure that a non-psqt with signatures cannot be converted
        signedtx = self.nodes[0].signrawtransactionwithvault(rawtx['hex'])
        assert_raises_rpc_error(-22, "Inputs must not have scriptSigs and scriptWitnesses",
                                self.nodes[0].converttopsqt, hexstring=signedtx['hex'])  # permitsigdata=False by default
        assert_raises_rpc_error(-22, "Inputs must not have scriptSigs and scriptWitnesses",
                                self.nodes[0].converttopsqt, hexstring=signedtx['hex'], permitsigdata=False)
        assert_raises_rpc_error(-22, "Inputs must not have scriptSigs and scriptWitnesses",
                                self.nodes[0].converttopsqt, hexstring=signedtx['hex'], permitsigdata=False, iswitness=True)
        # Unless we allow it to convert and strip signatures
        self.nodes[0].converttopsqt(hexstring=signedtx['hex'], permitsigdata=True)

        # Create outputs to nodes 1 and 2
        # (note that we intentionally create two different txs here, as we want
        #  to check that each node is missing prevout data for one of the two
        #  utxos, see "should only have data for one input" test below)
        node1_addr = self.nodes[1].getnewaddress()
        node2_addr = self.nodes[2].getnewaddress()
        # F-726: 3 Hg each, spent as 6 (were 13 and 25.999): with the Curve I subsidy from block 1
        # node 0's coinbases hold at most 5 Hg (they held up to 50), and it paid 100 Hg above. The spend
        # pays out exactly what it takes in: a transaction is feeless (bad-txns-not-feeless otherwise).
        utxo1 = self.create_outpoints(self.nodes[0], outputs=[{node1_addr: 3}])[0]
        utxo2 = self.create_outpoints(self.nodes[0], outputs=[{node2_addr: 3}])[0]
        self.generate(self.nodes[0], 6)[0]

        # Create a psqt spending outputs from nodes 1 and 2
        psqt_orig = self.nodes[0].createpsqt([utxo1, utxo2], [{self.nodes[0].getnewaddress():6}])
        # F-726: proved before it is signed (F-623: the vault signs a witness v2 input only once the
        # transaction has its proof of work)
        psqt_orig = self.prove_psqt(psqt_orig)

        # Update psqts, should only have data for one input and not the other
        psqt1 = self.nodes[1].vaultprocesspsqt(psqt_orig, False, "ALL")['psqt']
        psqt1_decoded = self.nodes[0].decodepsqt(psqt1)
        assert psqt1_decoded['inputs'][0] and not psqt1_decoded['inputs'][1]
        psqt2 = self.nodes[2].vaultprocesspsqt(psqt_orig, False, "ALL")['psqt']
        psqt2_decoded = self.nodes[0].decodepsqt(psqt2)
        assert not psqt2_decoded['inputs'][0] and psqt2_decoded['inputs'][1]

        # Sign PSQTs (workaround issue #18039). F-726: a witness v2 (SLH-DSA) signature commits to every
        # spent output, as a Taproot one does, so a node holding only its own input's UTXO cannot sign;
        # each node signs the PSQT that combines both nodes' updates above.
        psqt_updated = self.nodes[0].combinepsqt([psqt1, psqt2])
        psqt1 = self.nodes[1].vaultprocesspsqt(psqt_updated)['psqt']
        psqt2 = self.nodes[2].vaultprocesspsqt(psqt_updated)['psqt']

        # Combine and finalize the psqts. F-726: the PSQT was proved before it was signed (it had no
        # Quicksilver per-transaction PoW anchor and was refused bad-txns-pow-anchor), so the
        # finalized transaction is broadcast.
        combined = self.nodes[0].combinepsqt([psqt1, psqt2])
        finalized = self.nodes[0].finalizepsqt(combined)['hex']
        assert_equal(self.nodes[0].sendrawtransaction(finalized), tx_from_hex(finalized).rehash())

        # Test additional args in vaultcreatepsqt. Every input -- pre-included or
        # funded -- now comes back at the single non-final sequence; there is no
        # longer an argument that varies it.
        block_height = self.nodes[0].getblockcount()
        unspent = self.nodes[0].listunspent()[0]
        psqtx_info = self.nodes[0].vaultcreatefundedpsqt([{"txid":unspent["txid"], "vout":unspent["vout"]}], [{self.nodes[2].getnewaddress():unspent["amount"]+1}], block_height+2, {"add_inputs": True})
        decoded_psqt = self.nodes[0].decodepsqt(psqtx_info["psqt"])
        for tx_in, psqt_in in zip(decoded_psqt["tx"]["vin"], decoded_psqt["inputs"]):
            assert_equal(tx_in["sequence"], SEQUENCE_NONFINAL)
        assert_equal(decoded_psqt["tx"]["locktime"], block_height+2)

        # Same construction with only locktime set
        psqtx_info = self.nodes[0].vaultcreatefundedpsqt([{"txid":unspent["txid"], "vout":unspent["vout"]}], [{self.nodes[2].getnewaddress():unspent["amount"]+1}], block_height, {"add_inputs": True})
        decoded_psqt = self.nodes[0].decodepsqt(psqtx_info["psqt"])
        for tx_in, psqt_in in zip(decoded_psqt["tx"]["vin"], decoded_psqt["inputs"]):
            assert_equal(tx_in["sequence"], SEQUENCE_NONFINAL)
        assert_equal(decoded_psqt["tx"]["locktime"], block_height)

        # Same construction without optional arguments
        psqtx_info = self.nodes[0].vaultcreatefundedpsqt([], [{self.nodes[2].getnewaddress():unspent["amount"]+1}])
        decoded_psqt = self.nodes[0].decodepsqt(psqtx_info["psqt"])
        for tx_in, psqt_in in zip(decoded_psqt["tx"]["vin"], decoded_psqt["inputs"]):
            assert_equal(tx_in["sequence"], SEQUENCE_NONFINAL)
        assert_equal(decoded_psqt["tx"]["locktime"], 0)

        # Same construction without optional arguments, on the second node
        unspent1 = self.nodes[1].listunspent()[0]
        psqtx_info = self.nodes[1].vaultcreatefundedpsqt([{"txid":unspent1["txid"], "vout":unspent1["vout"]}], [{self.nodes[2].getnewaddress():unspent1["amount"]+1}], block_height, {"add_inputs": True})
        decoded_psqt = self.nodes[1].decodepsqt(psqtx_info["psqt"])
        for tx_in, psqt_in in zip(decoded_psqt["tx"]["vin"], decoded_psqt["inputs"]):
            assert_equal(tx_in["sequence"], SEQUENCE_NONFINAL)

        # Make sure a change address from a vault without P2SH innerscript access still succeeds
        # when automatic coin selection adds inputs.
        self.nodes[0].vaultcreatefundedpsqt([], [{self.nodes[2].getnewaddress():unspent["amount"]+1}], block_height+2, {"change_address":self.nodes[1].getnewaddress()})

        # Make sure the vault's change type is respected by default. F-726: from the fork a spend pays
        # only witness v2 (D8), so every vault's change is slhdsa (it was bech32 on node 0 and base58
        # on node 1, set by -changetype, which went with the address types).
        small_output = {self.nodes[0].getnewaddress():0.1}
        psqtx_native = self.nodes[0].vaultcreatefundedpsqt([], [small_output])
        self.assert_change_type(psqtx_native, "witness_v2_slhdsa")
        psqtx_p2sh = self.nodes[1].vaultcreatefundedpsqt([], [small_output])
        self.assert_change_type(psqtx_p2sh, "witness_v2_slhdsa")

        # The change type asked for in the call is used; F-726: only slhdsa may be asked for (D8),
        # and a base58 change type is refused (it was taken and gave pubkeyhash change).
        psqtx_slhdsa = self.nodes[1].vaultcreatefundedpsqt([], [small_output], 0, {"change_type":"slhdsa"})
        self.assert_change_type(psqtx_slhdsa, "witness_v2_slhdsa")
        assert_raises_rpc_error(-4, "Error: Only slhdsa addresses are accepted.", self.nodes[1].vaultcreatefundedpsqt, [], [small_output], 0, {"change_type":"base58"})

        # Make sure the change type cannot be specified if a change address is given
        invalid_options = {"change_type":"slhdsa","change_address":self.nodes[0].getnewaddress()}
        assert_raises_rpc_error(-8, "both change address and address type options", self.nodes[0].vaultcreatefundedpsqt, [], [small_output], 0, invalid_options)

        # Regression test for 14473 (mishandling of already-signed witness transaction):
        psqtx_info = self.nodes[0].vaultcreatefundedpsqt([{"txid":unspent["txid"], "vout":unspent["vout"]}], [{self.nodes[2].getnewaddress():unspent["amount"]+1}], 0, {"add_inputs": True})
        complete_psqt = self.nodes[0].vaultprocesspsqt(psqtx_info["psqt"])
        double_processed_psqt = self.nodes[0].vaultprocesspsqt(complete_psqt["psqt"])
        assert_equal(complete_psqt, double_processed_psqt)
        # We don't care about the decode result, but decoding must succeed.
        self.nodes[0].decodepsqt(double_processed_psqt["psqt"])

        # Make sure unsafe inputs are included if specified
        self.nodes[2].createvault(vault_name="unsafe")
        wunsafe = self.nodes[2].get_vault_rpc("unsafe")
        self.nodes[0].sendtoaddress(wunsafe.getnewaddress(), 2)
        self.sync_relaypools()
        assert_raises_rpc_error(-4, "Insufficient funds", wunsafe.vaultcreatefundedpsqt, [], [{self.nodes[0].getnewaddress(): 1}])
        wunsafe.vaultcreatefundedpsqt([], [{self.nodes[0].getnewaddress(): 1}], 0, {"include_unsafe": True})

        # BIP 174 Test Vectors

        # Check that unknown values are just passed through
        def global_map_end(raw_psqt):
            stream = BytesIO(raw_psqt)
            assert_equal(stream.read(5), b"psqt\xff")
            while True:
                record_start = stream.tell()
                key_len = deser_compact_size(stream)
                if key_len == 0:
                    return record_start
                stream.seek(key_len, 1)
                value_len = deser_compact_size(stream)
                stream.seek(value_len, 1)

        unknown_key = b"\x0f"
        unknown_value = bytes(range(1, 16))
        unknown_record = ser_compact_size(len(unknown_key)) + unknown_key + ser_compact_size(len(unknown_value)) + unknown_value
        base_psqt = base64.b64decode(self.nodes[0].createpsqt([], [{"data": "00"}]))
        insert_pos = global_map_end(base_psqt)
        unknown_psqt = base64.b64encode(base_psqt[:insert_pos] + unknown_record + base_psqt[insert_pos:]).decode("utf8")
        unknown_out = base64.b64decode(self.nodes[0].vaultprocesspsqt(unknown_psqt)['psqt'])
        assert unknown_record in unknown_out[:global_map_end(unknown_out)]

        # Open the data file
        with open(os.path.join(os.path.dirname(os.path.realpath(__file__)), 'data/rpc_psqt.json'), encoding='utf-8') as f:
            d = json.load(f)
            invalid_with_msgs = d["invalid_with_msg"]
            valids = d["valid"]

        # Invalid PSQTs: each fails at the defect its message names. F-726: every vector is built on a
        # Quicksilver unsigned transaction, which carries its proof-of-work tail, so that decoding
        # reaches the defect.
        for psqt, msg, description in invalid_with_msgs:
            self.log.debug(f"Invalid PSQT: {description}")
            assert_raises_rpc_error(-22, f"TX decode failed {msg}", self.nodes[0].decodepsqt, psqt)

        # Valid PSQTs decode, and combinepsqt re-encodes each byte for byte.
        for psqt, description in valids:
            self.log.debug(f"Valid PSQT: {description}")
            self.nodes[0].decodepsqt(psqt)
            assert_equal(self.nodes[0].combinepsqt([psqt]), psqt)
        self.test_stored_slhdsa_signature(valids[0][0])

        # Empty combiner test
        assert_raises_rpc_error(-8, "Parameter 'txs' cannot be empty", self.nodes[0].combinepsqt, [])

        self.test_psqt_incomplete_after_invalid_modification()
        self.test_secp_key_fields_are_unknown()
        self.test_script_and_taproot_fields_are_unknown()

        # Test decoding error: invalid base64
        assert_raises_rpc_error(-22, "TX decode failed invalid base64", self.nodes[0].decodepsqt, ";definitely not base64;")

        # Send to two of node 1's addresses. F-726: both are slhdsa (D8); the plan removes the
        # address types, so the native witness and Base58 pair (bech32, base58) went.
        addr1 = self.nodes[1].getnewaddress()
        addr2 = self.nodes[1].getnewaddress()
        utxo1, utxo2 = self.create_outpoints(self.nodes[1], outputs=[{addr1: 11}, {addr2: 11}])
        self.sync_all()

        def test_psqt_input_keys(psqt_input, keys):
            """Check that the psqt input has only the expected keys."""
            assert_equal(set(keys), set(psqt_input.keys()))

        # Create a PSQT. None of the inputs are filled initially
        psqt = self.nodes[1].createpsqt([utxo1, utxo2], [{self.nodes[0].getnewaddress():21.999}])
        decoded = self.nodes[1].decodepsqt(psqt)
        test_psqt_input_keys(decoded['inputs'][0], [])
        test_psqt_input_keys(decoded['inputs'][1], [])

        # Update a PSQT with UTXOs from the node
        # Witness inputs should be filled with witness UTXO. F-726: both inputs are witness v2 now (the
        # second was base58, non-witness, and got only non_witness_utxo), and with no input below
        # witness v1 the updater drops every non_witness_utxo (RemoveUnnecessaryTransactions), so each
        # input holds only its witness UTXO (the first also held non_witness_utxo).
        updated = self.nodes[1].utxoupdatepsqt(psqt)
        decoded = self.nodes[1].decodepsqt(updated)
        test_psqt_input_keys(decoded['inputs'][0], ['witness_utxo'])
        test_psqt_input_keys(decoded['inputs'][1], ['witness_utxo'])

        # Try again with descriptors so key derivation data is filled in (F-726: a PSQT has no
        # SLH-DSA key derivation field, so none is).
        descs = [self.nodes[1].getaddressinfo(addr)['desc'] for addr in [addr1, addr2]]
        updated = self.nodes[1].utxoupdatepsqt(psqt=psqt, descriptors=descs)
        decoded = self.nodes[1].decodepsqt(updated)
        test_psqt_input_keys(decoded['inputs'][0], ['witness_utxo'])
        test_psqt_input_keys(decoded['inputs'][1], ['witness_utxo'])

        # Two PSQTs with a common input should not be joinable
        psqt1 = self.nodes[1].createpsqt([utxo1], [{self.nodes[0].getnewaddress():Decimal('10.999')}])
        assert_raises_rpc_error(-8, "exists in multiple PSQTs", self.nodes[1].joinpsqts, [psqt1, updated])

        # Join two distinct PSQTs
        addr4 = self.nodes[1].getnewaddress()
        utxo4 = self.create_outpoints(self.nodes[0], outputs=[{addr4: 5}])[0]
        self.generate(self.nodes[0], 6)
        psqt2 = self.nodes[1].createpsqt([utxo4], [{self.nodes[0].getnewaddress():Decimal('4.999')}])
        # F-726: proved before it is signed (F-623)
        psqt2 = self.nodes[1].vaultprocesspsqt(self.prove_psqt(psqt2))['psqt']
        psqt2_decoded = self.nodes[0].decodepsqt(psqt2)
        assert "final_scriptwitness" in psqt2_decoded['inputs'][0] and "final_scriptSig" not in psqt2_decoded['inputs'][0]
        joined = self.nodes[0].joinpsqts([psqt, psqt2])
        joined_decoded = self.nodes[0].decodepsqt(joined)
        assert len(joined_decoded['inputs']) == 3 and len(joined_decoded['outputs']) == 2 and "final_scriptwitness" not in joined_decoded['inputs'][2] and "final_scriptSig" not in joined_decoded['inputs'][2]

        # Check that joining shuffles the inputs and outputs
        # 10 attempts should be enough to get a shuffled join
        shuffled = False
        for _ in range(10):
            shuffled_joined = self.nodes[0].joinpsqts([psqt, psqt2])
            shuffled |= joined != shuffled_joined
            if shuffled:
                break
        assert shuffled

        # Newly created PSQT needs UTXOs and updating
        addr = self.nodes[1].getnewaddress()
        utxo = self.create_outpoints(self.nodes[0], outputs=[{addr: 7}])[0]
        addrinfo = self.nodes[1].getaddressinfo(addr)
        self.generate(self.nodes[0], 6)[0]
        destination = self.nodes[0].getnewaddress()
        invalid_amount_psqt = self.nodes[1].createpsqt([utxo], [{destination: Decimal('6.999')}])
        invalid_amount_psqt = self.nodes[1].vaultprocesspsqt(invalid_amount_psqt, False, 'ALL')['psqt']
        assert_equal(self.nodes[0].analyzepsqt(invalid_amount_psqt)['error'],
                     'PSQT is not valid. Input and output amounts differ')
        # F-726: proved, so that it can be signed below (F-623)
        psqt = self.prove_psqt(self.nodes[1].createpsqt([utxo], [{destination: Decimal('7')}]))
        analyzed = self.nodes[0].analyzepsqt(psqt)
        assert not analyzed['inputs'][0]['has_utxo'] and not analyzed['inputs'][0]['is_final'] and analyzed['inputs'][0]['next'] == 'updater' and analyzed['next'] == 'updater'

        # After update with vault, only needs signing
        updated = self.nodes[1].vaultprocesspsqt(psqt, False, 'ALL')['psqt']
        analyzed = self.nodes[0].analyzepsqt(updated)
        assert analyzed['inputs'][0]['has_utxo'] and not analyzed['inputs'][0]['is_final'] and analyzed['inputs'][0]['next'] == 'signer' and analyzed['next'] == 'signer' and analyzed['inputs'][0]['missing']['signatures'][0] == addrinfo['witness_program']

        # Check size things
        assert 'fee' not in analyzed
        assert_greater_than(analyzed['estimated_vsize'], 0)

        # After signing and finalizing, needs extracting
        signed = self.nodes[1].vaultprocesspsqt(updated)['psqt']
        analyzed = self.nodes[0].analyzepsqt(signed)
        assert analyzed['inputs'][0]['has_utxo'] and analyzed['inputs'][0]['is_final'] and analyzed['next'] == 'extractor'

        self.log.info("PSQT with signed, but not finalized, inputs should have Finalizer as next")
        signed_unfinalized = self.nodes[1].vaultprocesspsqt(updated, True, 'ALL', False)['psqt']
        analysis = self.nodes[0].analyzepsqt(signed_unfinalized)
        assert_equal(analysis['next'], 'finalizer')

        self.log.info("Skip static invalid-value analyzepsqt vectors that embed stock transaction serialization")

        assert_raises_rpc_error(-22, "TX decode failed", self.nodes[0].analyzepsqt, "cHNidP8BAJoCAAAAAkvEW8NnDtdNtDpsmze+Ht2LH35IJcKv00jKAlUs21RrAwAAAAD/////S8Rbw2cO1020OmybN74e3Ysffkglwq/TSMoCVSzbVGsBAAAAAP7///8CwLYClQAAAAAWABSNJKzjaUb3uOxixsvh1GGE3fW7zQD5ApUAAAAAFgAUKNw0x8HRctAgmvoevm4u1SbN7XIAAAAAAAEAnQIAAAACczMa321tVHuN4GKWKRncycI22aX3uXgwSFUKM2orjRsBAAAAAP7///9zMxrfbW1Ue43gYpYpGdzJwjbZpfe5eDBIVQozaiuNGwAAAAAA/v///wIA+QKVAAAAABl2qRT9zXUVA8Ls5iVqynLHe5/vSe1XyYisQM0ClQAAAAAWABRmWQUcjSjghQ8/uH4Bn/zkakwLtAAAAAAAAQEfQM0ClQAAAAAWABRmWQUcjSjghQ8/uH4Bn/zkakwLtAAAAA==")

        assert_raises_rpc_error(-22, "TX decode failed", self.nodes[0].vaultprocesspsqt, "cHNidP8BAJoCAAAAAkvEW8NnDtdNtDpsmze+Ht2LH35IJcKv00jKAlUs21RrAwAAAAD/////S8Rbw2cO1020OmybN74e3Ysffkglwq/TSMoCVSzbVGsBAAAAAP7///8CwLYClQAAAAAWABSNJKzjaUb3uOxixsvh1GGE3fW7zQD5ApUAAAAAFgAUKNw0x8HRctAgmvoevm4u1SbN7XIAAAAAAAEAnQIAAAACczMa321tVHuN4GKWKRncycI22aX3uXgwSFUKM2orjRsBAAAAAP7///9zMxrfbW1Ue43gYpYpGdzJwjbZpfe5eDBIVQozaiuNGwAAAAAA/v///wIA+QKVAAAAABl2qRT9zXUVA8Ls5iVqynLHe5/vSe1XyYisQM0ClQAAAAAWABRmWQUcjSjghQ8/uH4Bn/zkakwLtAAAAAAAAQEfQM0ClQAAAAAWABRmWQUcjSjghQ8/uH4Bn/zkakwLtAAAAA==")

        self.log.info("Test that we can fund psqts with external inputs specified")

        # F-726: the external coin is a single-key slh() address (D8; it was a P2WSH wsh(pkh()) script,
        # which the plan removes). Node 0 holds the key; the extfund vault has only its public form.
        ext_seed = bytes(range(slhdsa.SEED_SIZE))
        ext_pubkey, _ = slhdsa.keygen(ext_seed)
        priv_desc = descsum_create(f"slh({ext_seed.hex()})")
        desc = descsum_create(f"slh({ext_pubkey.hex()})")

        self.nodes[1].createvault("extfund")
        vault = self.nodes[1].get_vault_rpc("extfund")

        res = self.nodes[0].importdescriptors([{"desc": priv_desc, "timestamp": "now"}])
        assert res[0]["success"]
        addr = self.nodes[0].deriveaddresses(desc)[0]

        # F-726: 2 Hg each and 3 Hg out (were 10, 10 and 15): with the Curve I subsidy from block 1 a
        # MiniVault coin holds at most about 2.2 Hg. The output still needs the vault's coin as well.
        self.mine_to(addr, 2)
        self.nodes[0].sendtoaddress(vault.getnewaddress(), 2)
        self.generate(self.nodes[0], 6)
        ext_utxo = self.nodes[0].listunspent(addresses=[addr])[0]

        # F-726: the check that an external input without solving data is refused ("Not solvable
        # pre-selected input") went with the P2WSH script: a witness v2 program is the SLH-DSA public
        # key itself, so an slh() coin is solvable from its output script alone, and funding works.
        vault.vaultcreatefundedpsqt([ext_utxo], [{self.nodes[0].getnewaddress(): 3}], 0, {"add_inputs": True})

        # But funding should work when the solving data is provided. F-726: as a descriptor; the
        # pubkeys-and-scripts form went with the P2WSH script (solving data for an slh() coin is its
        # descriptor).
        psqt = vault.vaultcreatefundedpsqt([ext_utxo], [{self.nodes[0].getnewaddress(): 3}], 0, {"add_inputs": True, "solving_data":{"descriptors": [desc]}})
        signed = vault.vaultprocesspsqt(psqt['psqt'])
        assert not signed['complete']
        signed = self.nodes[0].vaultprocesspsqt(signed['psqt'])
        # F-726: node 0 adds the external input's UTXO and signs that input; the vault signs its own
        # input only now, as a witness v2 signature commits to every spent output (it signed first,
        # when the PSQT lacked the external input's UTXO).
        assert not signed['complete']
        signed = vault.vaultprocesspsqt(signed['psqt'])
        assert signed['complete']
        final = signed['hex']

        dec = self.nodes[0].decodepsqt(signed["psqt"])
        for i, txin in enumerate(dec["tx"]["vin"]):
            if txin["txid"] == ext_utxo["txid"] and txin["vout"] == ext_utxo["vout"]:
                input_idx = i
                break
        psqt_in = dec["inputs"][input_idx]
        scriptsig_hex = psqt_in["final_scriptSig"]["hex"] if "final_scriptSig" in psqt_in else ""
        witness_stack_hex = psqt_in["final_scriptwitness"] if "final_scriptwitness" in psqt_in else None
        input_weight = calculate_input_weight(scriptsig_hex, witness_stack_hex)
        low_input_weight = max(165, input_weight - 1)
        high_input_weight = input_weight * 2

        # Input weight error conditions
        assert_raises_rpc_error(
            -8,
            "Input weights should be specified in inputs rather than in options.",
            vault.vaultcreatefundedpsqt,
            inputs=[ext_utxo],
            outputs=[{self.nodes[0].getnewaddress(): 3}],
            options={"input_weights": [{"txid": ext_utxo["txid"], "vout": ext_utxo["vout"], "weight": 1000}]}
        )

        # Funding should also work if the input weight is provided
        psqt = vault.vaultcreatefundedpsqt(
            inputs=[{"txid": ext_utxo["txid"], "vout": ext_utxo["vout"], "weight": input_weight}],
            outputs=[{self.nodes[0].getnewaddress(): 3}],
            add_inputs=True,
        )
        signed = vault.vaultprocesspsqt(psqt["psqt"])
        signed = self.nodes[0].vaultprocesspsqt(signed["psqt"])
        signed = vault.vaultprocesspsqt(signed["psqt"])  # F-726: as above, the vault signs once every spent output is in
        final = signed["hex"]
        assert self.nodes[0].testrelaypoolaccept([final])[0]["allowed"]
        assert "fee" not in psqt
        # Different provided weights are accepted but do not create fee fields.
        psqt2 = vault.vaultcreatefundedpsqt(
            inputs=[{"txid": ext_utxo["txid"], "vout": ext_utxo["vout"], "weight": low_input_weight}],
            outputs=[{self.nodes[0].getnewaddress(): 3}],
            add_inputs=True,
        )
        assert "fee" not in psqt2
        psqt2 = vault.vaultcreatefundedpsqt(
            inputs=[{"txid": ext_utxo["txid"], "vout": ext_utxo["vout"], "weight": high_input_weight}],
            outputs=[{self.nodes[0].getnewaddress(): 3}],
            add_inputs=True,
        )
        assert "fee" not in psqt2
        # The provided weight should override the calculated weight when solving data is provided
        psqt3 = vault.vaultcreatefundedpsqt(
            inputs=[{"txid": ext_utxo["txid"], "vout": ext_utxo["vout"], "weight": high_input_weight}],
            outputs=[{self.nodes[0].getnewaddress(): 3}],
            add_inputs=True, solving_data={"descriptors": [desc]},
        )
        assert "fee" not in psqt3

        # Import the external utxo descriptor so that we can sign for it from the test vault
        res = vault.importdescriptors([{"desc": priv_desc, "timestamp": "now"}])
        assert res[0]["success"]
        # The provided weight should override the calculated weight for a vault input
        psqt3 = vault.vaultcreatefundedpsqt(
            inputs=[{"txid": ext_utxo["txid"], "vout": ext_utxo["vout"], "weight": high_input_weight}],
            outputs=[{self.nodes[0].getnewaddress(): 3}],
            add_inputs=True,
        )
        assert "fee" not in psqt3

        # F-726: the checks that a vault signs inputs whose scripts it does not watch (a WIF key from
        # importprivkey for a wsh(pkh()) coin, then a tr() coin), that sendall leaves a Taproot address
        # unpaid, that the tap tree is kept in a PSQT output, and that vaultprocesspsqt updates and signs
        # a Taproot input all went: the plan removes secp WIF signing, P2WSH and Taproot.

        self.log.info("Test vaultprocesspsqt raises if an invalid sighashtype is passed")
        psqt = self.nodes[0].createpsqt([], [{"data": "00"}])
        assert_raises_rpc_error(-8, "'all' is not a valid sighash parameter.", self.nodes[0].vaultprocesspsqt, psqt, sighashtype="all")

        self.log.info("Test that combining PSQTs with different transactions fails")
        tx = CTransaction()
        tx.vin = [CTxIn(outpoint=COutPoint(hash=int('aa' * 32, 16), n=0), scriptSig=b"")]
        tx.vout = [CTxOut(nValue=0, scriptPubKey=b"")]
        psqt1 = PSQT(g=PSQTMap({PSQT_GLOBAL_UNSIGNED_TX: tx.serialize()}), i=[PSQTMap()], o=[PSQTMap()]).to_base64()
        tx.vout[0].nValue += 1  # slightly modify tx
        psqt2 = PSQT(g=PSQTMap({PSQT_GLOBAL_UNSIGNED_TX: tx.serialize()}), i=[PSQTMap()], o=[PSQTMap()]).to_base64()
        assert_raises_rpc_error(-8, "PSQTs not compatible (different transactions)", self.nodes[0].combinepsqt, [psqt1, psqt2])
        assert_equal(self.nodes[0].combinepsqt([psqt1, psqt1]), psqt1)

        self.log.info("Test that PSQT inputs are being checked via script execution")
        acs_prevout = CTxOut(nValue=0, scriptPubKey=CScript([OP_TRUE]))
        tx = CTransaction()
        tx.vin = [CTxIn(outpoint=COutPoint(hash=int('dd' * 32, 16), n=0), scriptSig=b"")]
        tx.vout = [CTxOut(nValue=0, scriptPubKey=b"")]
        psqt = PSQT()
        psqt.g = PSQTMap({PSQT_GLOBAL_UNSIGNED_TX: tx.serialize()})
        psqt.i = [PSQTMap({bytes([PSQT_IN_WITNESS_UTXO]) : acs_prevout.serialize()})]
        psqt.o = [PSQTMap()]
        finalized = self.nodes[0].finalizepsqt(psqt.to_base64())
        expected_hex_prefix = '0200000001dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd0000000000000000000100000000000000000000000000'
        assert finalized['complete']
        assert finalized['hex'].startswith(expected_hex_prefix)

        self.log.info("Test we don't crash when making a 0-value funded transaction without forcing an input selection")
        assert_raises_rpc_error(-4, "Transaction requires one destination of non-0 value or a pre-selected input", self.nodes[0].vaultcreatefundedpsqt, [], [{"data": "deadbeef"}])

        self.log.info("Test descriptorprocesspsqt updates and signs a psqt with descriptors")

        self.generate(self.nodes[2], 1)

        # Disable the vault for node 2 since `descriptorprocesspsqt` does not use the vault
        self.restart_node(2, extra_args=["-disablevault", "-txpownocycle=1"])  # the chain holds MiniVault blocks
        self.connect_nodes(0, 2)
        self.connect_nodes(1, 2)

        # F-726: the key is an slh() key (D8; it was a wpkh() key, and secp signing went), and the
        # spend pays out exactly its 1 Hg input (was 0.99999): a transaction is feeless.
        seed = bytes(range(1, slhdsa.SEED_SIZE + 1))
        descriptor = descsum_create(f"slh({seed.hex()})")
        address = self.nodes[2].deriveaddresses(descriptor)[0]

        utxo = self.create_outpoints(self.nodes[0], outputs=[{address: 1}])[0]
        self.sync_all()

        psqt = self.nodes[2].createpsqt([utxo], [{self.nodes[0].getnewaddress(): 1}])
        decoded = self.nodes[2].decodepsqt(psqt)
        test_psqt_input_keys(decoded['inputs'][0], [])

        # Test that even if the wrong descriptor is given, `witness_utxo` and `non_witness_utxo`
        # are still added to the psqt. F-726: the input is witness v2, so the updater then drops
        # `non_witness_utxo` again (RemoveUnnecessaryTransactions); only `witness_utxo` stays, here
        # and below.
        alt_descriptor = descsum_create(f"slh({bytes(range(2, slhdsa.SEED_SIZE + 2)).hex()})")
        alt_psqt = self.nodes[2].descriptorprocesspsqt(psqt=psqt, descriptors=[alt_descriptor], sighashtype="ALL")["psqt"]
        decoded = self.nodes[2].decodepsqt(alt_psqt)
        test_psqt_input_keys(decoded['inputs'][0], ['witness_utxo'])

        # Test that the psqt is not finalized unless specified. F-726: the PSQT is proved first (F-623:
        # an ALL slhdsa signature covers the PoW tail), with an ALL signature's size.
        psqt = self.prove_psqt(psqt, sig_size=SLHDSA_SIGNATURE_SIZE + 1)
        processed_psqt = self.nodes[2].descriptorprocesspsqt(psqt=psqt, descriptors=[descriptor], sighashtype="ALL", finalize=False)
        decoded = self.nodes[2].decodepsqt(processed_psqt['psqt'])
        test_psqt_input_keys(decoded['inputs'][0], ['witness_utxo', 'slhdsa_sig'])  # F-726: an SLH-DSA signature (was a secp partial_signatures)

        # If psqt not finalized, test that result does not have hex
        assert "hex" not in processed_psqt

        processed_psqt = self.nodes[2].descriptorprocesspsqt(psqt=psqt, descriptors=[descriptor], sighashtype="ALL", finalize=True)
        decoded = self.nodes[2].decodepsqt(processed_psqt['psqt'])
        test_psqt_input_keys(decoded['inputs'][0], ['witness_utxo', 'final_scriptwitness'])

        # Test psqt is complete
        assert_equal(processed_psqt['complete'], True)

        # F-726: proved, so the transaction is broadcast (it had no proof and was refused bad-txns-pow-anchor)
        assert_equal(self.nodes[2].sendrawtransaction(processed_psqt['hex']), tx_from_hex(processed_psqt['hex']).rehash())

        self.log.info("Test descriptorprocesspsqt raises if an invalid sighashtype is passed")
        assert_raises_rpc_error(-8, "'all' is not a valid sighash parameter.", self.nodes[2].descriptorprocesspsqt, psqt, [descriptor], sighashtype="all")


if __name__ == '__main__':
    PSQTTest(__file__).main()
