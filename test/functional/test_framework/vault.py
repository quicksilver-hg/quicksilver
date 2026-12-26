#!/usr/bin/env python3
# Copyright (c) 2020-2022 The Bitcoin Core developers
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A limited-functionality vault, which may replace a real vault in tests"""

from copy import deepcopy
from decimal import Decimal
from enum import Enum
from functools import lru_cache
import hashlib
import random
import unittest
from typing import (
    Any,
    Optional,
)
from test_framework.address import (
    address_to_scriptpubkey,
    create_deterministic_address_shg1_p2wpkh,
    key_to_p2pkh,
    key_to_p2wpkh,
    program_to_witness,
)
from test_framework.blocktools import COINBASE_MATURITY
from test_framework.descriptors import descsum_create
from test_framework.messages import (
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    ser_compact_size,
    tx_from_hex,
)
from test_framework.psqt import (
    PSQT,
    PSQTMap,
    PSQT_GLOBAL_UNSIGNED_TX,
    PSQT_IN_WITNESS_UTXO,
)
from test_framework.script import (
    CScript,
    OP_1,
    OP_RETURN,
    SIGHASH_ANYONECANPAY,
    SIGHASH_NONE,
    SegwitV0SignatureHash,
)
from test_framework import slhdsa
from test_framework.script_util import (
    key_to_p2pkh_script,
    key_to_p2wpkh_script,
)
from test_framework.txpow import (
    DEFAULT_TXPOW_TARGET,
    REPLACEMENT_TXPOW_TARGET,
    prove_tx_pow,
)
from test_framework.util import (
    assert_equal,
    assert_greater_than_or_equal,
)
from test_framework.vault_util import generate_keypair


class MiniVaultMode(Enum):
    """Determines the transaction type the MiniVault is creating and spending.

    From the post-quantum fork a block and the relay pool take only witness v2 (slhdsa) and
    OP_RETURN outputs (D8, F-726), so on a chain post-quantum from block 1 (the harness default)
    the default is ADDRESS_SLHDSA: a fixed witness v2 address of a public test key. Before the
    fork the relay pool takes only P2PKH, P2WPKH and OP_RETURN outputs (F-677), so with the fork
    off (pq_activation = "never") or at a later height the default is ADDRESS_P2WPKH: a fixed
    bech32 P2WPKH address of a public test key.

    Both sign each input SIGHASH_NONE|SIGHASH_ANYONECANPAY, so a caller may change the outputs or
    add inputs after creating a transaction, and re-prove it; a change to the input's nSequence,
    to nLockTime or to the version needs sign_tx again. A witness v2 NONE|ANYONECANPAY signature
    leaves the proof-of-work tail out (only DEFAULT and ALL cover it, F-623), so it may be made
    before the proof. The signature has a fixed size, so the weight, the required work and the
    txid stay stable. ADDRESS_SLHDSA signs through the node (descriptorprocesspsqt, about 0.7 s
    an input): no vault is needed.

    In order to avoid mixing of UTXOs between different MiniVault instances, a tag name can be
    passed, to create different output scripts. Note that the UTXOs from the pre-generated test
    chain can only be spent if no tag is passed. Summary of modes:

                    |      output       |              |  tx is   |  needs
         mode       |    description    |   address    | standard | signing
    ----------------+-------------------+--------------+----------+----------
    ADDRESS_SLHDSA  | public test key   | witness v2   |   yes    |  node
    ADDRESS_P2WPKH  | public test key   |   bech32     |   yes    |  python
    """
    ADDRESS_P2WPKH = 1
    ADDRESS_SLHDSA = 4


# F-726: the seed of the default ADDRESS_SLHDSA key (SHA384(b"quicksilver minivault key")) and its
# witness v2 address, which the pre-mined test chain pays in blocks 76-100 and 176-199.
MINIVAULT_SLHDSA_SEED = '6257554593207cc78f7eb97bf1f5be31209a7c7de2aa15b87c5b208d7392188c6b9a45789e0a90cb9d23d1058d5c0aa1'
MINIVAULT_SLHDSA_ADDRESS = 'shg1zdwdy27y7p2gvh8fr6yzc6hq25xqajnrlxu9g6a024av5h946z2rq0asetc'
# The witness of an ADDRESS_SLHDSA input: one SLH-DSA signature plus its hash-type byte.
MINIVAULT_SLHDSA_HASH_TYPE = SIGHASH_NONE | SIGHASH_ANYONECANPAY


@lru_cache(maxsize=None)
def create_deterministic_address_shg1_slhdsa(tag_name=None):
    """The ADDRESS_SLHDSA key of a tag: (address, slh() private descriptor). The default key's
    address is a constant; a tagged key is generated in Python (about half a second)."""
    if tag_name is None:
        seed_hex = MINIVAULT_SLHDSA_SEED
        address = MINIVAULT_SLHDSA_ADDRESS
    else:
        seed_hex = hashlib.sha384(b"quicksilver minivault key" + tag_name.encode()).hexdigest()
        pk, _ = slhdsa.keygen(bytes.fromhex(seed_hex))
        address = program_to_witness(2, pk)
    return address, descsum_create(f"slh({seed_hex})")


class MiniVault:
    def __init__(self, test_node, *, mode=None, tag_name=None):
        self._test_node = test_node
        self._utxos = []
        if mode is None:
            # F-726: witness v2 on a chain post-quantum from block 1. P2WPKH with the fork off, and on a
            # chain whose fork is later (its coins are mined and spent before the fork; a test that
            # crosses the fork passes the mode it needs).
            fork = test_node.pq_fork_height
            mode = MiniVaultMode.ADDRESS_SLHDSA if fork is not None and fork <= 1 else MiniVaultMode.ADDRESS_P2WPKH
        self._mode = mode
        # Value (in Hg) of every coin seen, by outpoint: a P2WPKH or slhdsa signature commits to it.
        self._values = {}

        assert isinstance(mode, MiniVaultMode)
        if mode == MiniVaultMode.ADDRESS_P2WPKH:
            self._address, self._priv_key = create_deterministic_address_shg1_p2wpkh(tag_name)
            self._scriptPubKey = address_to_scriptpubkey(self._address)
            self._script_code = key_to_p2pkh_script(self._priv_key.get_pubkey().get_bytes())
        elif mode == MiniVaultMode.ADDRESS_SLHDSA:
            self._address, self._priv_descriptor = create_deterministic_address_shg1_slhdsa(tag_name)
            self._scriptPubKey = address_to_scriptpubkey(self._address)

        # When the pre-mined test framework chain is used, it contains coinbase
        # outputs to the MiniVault's default address in blocks 76-100
        # (see method QuicksilverTestFramework._initialize_chain())
        # The MiniVault needs to rescan_utxos() in order to account
        # for those mature UTXOs, so that all txs spend confirmed coins
        self.rescan_utxos()

    def _create_utxo(self, *, txid, vout, value, height, coinbase, confirmations):
        self._values[(txid, vout)] = value
        return {"txid": txid, "vout": vout, "value": value, "height": height, "coinbase": coinbase, "confirmations": confirmations}

    def _bulk_tx(self, tx, target_vsize):
        """Pad a transaction with extra outputs until it reaches a target vsize.
        returns the tx
        """
        if target_vsize < tx.get_vsize():
            raise RuntimeError(f"target_vsize {target_vsize} is less than transaction virtual size {tx.get_vsize()}")

        tx.vout.append(CTxOut(nValue=0, scriptPubKey=CScript([OP_RETURN])))
        # determine number of needed padding bytes
        dummy_vbytes = target_vsize - tx.get_vsize()
        # compensate for the increase of the compact-size encoded script length
        # (note that the length encoding of the unpadded output script needs one byte)
        dummy_vbytes -= len(ser_compact_size(dummy_vbytes)) - 1
        tx.vout[-1].scriptPubKey = CScript([OP_RETURN] + [OP_1] * dummy_vbytes)
        assert_equal(tx.get_vsize(), target_vsize)

    def _prove_tx_pow(self, tx, *, target_int=DEFAULT_TXPOW_TARGET):
        """Attach a fresh sandbox anchor and cheap proof-hash-clearing cycle."""
        prove_tx_pow(tx, anchor_height=self._test_node.getblockcount(), target_int=target_int)

    def bump_tx_work(self, tx, *, target_int=REPLACEMENT_TXPOW_TARGET):
        """Turn `tx` into a conflicting replacement that carries strictly more surplus work.

        A conflicting transaction replaces an incumbent by out-ranking it in surplus
        per-tx PoW work (#6 replace-by-surplus-work). Relay refuses a replacement that
        differs from the incumbent only in its PoW tail (F-623, `replacement-pow-tail-only`),
        so the bump first appends a zero-value OP_RETURN output, then re-proves at a tighter
        target.

        Needs signatures that leave the outputs out: both modes sign
        SIGHASH_NONE|SIGHASH_ANYONECANPAY, which also leaves the PoW tail out, so the signature
        does not break. Mutates `tx` in place and returns it.
        """
        self._bumps = getattr(self, "_bumps", 0) + 1
        tx.vout.append(CTxOut(nValue=0, scriptPubKey=CScript([OP_RETURN, self._bumps.to_bytes(4, "little")])))
        self._prove_tx_pow(tx, target_int=target_int)
        return tx

    def get_balance(self):
        return sum(u['value'] for u in self._utxos)

    def rescan_utxos(self, *, include_relaypool=True):
        """Drop all utxos and rescan the utxo set"""
        self._utxos = []
        res = self._test_node.scantxoutset(action="start", scanobjects=[self.get_descriptor()])
        assert_equal(True, res['success'])
        for utxo in res['unspents']:
            self._utxos.append(
                self._create_utxo(txid=utxo["txid"],
                                  vout=utxo["vout"],
                                  value=utxo["amount"],
                                  height=utxo["height"],
                                  coinbase=utxo["coinbase"],
                                  confirmations=res["height"] - utxo["height"] + 1))
        if include_relaypool:
            relaypool = self._test_node.getrawrelaypool(verbose=True)
            # Sort tx by ancestor count. See BlockAssembler::SortForBlock in src/node/miner.cpp
            sorted_relaypool = sorted(relaypool.items(), key=lambda item: (item[1]["ancestorcount"], int(item[0], 16)))
            for txid, _ in sorted_relaypool:
                self.scan_tx(self._test_node.getrawtransaction(txid=txid, verbosity=1))

    def scan_tx(self, tx):
        """Scan the tx and adjust the internal list of owned utxos"""
        for spent in tx["vin"]:
            # Mark spent. This may happen when the caller has ownership of a
            # utxo that remained in this vault. For example, by passing
            # mark_as_spent=False to get_utxo or by using an utxo returned by a
            # create_self_transfer* call.
            try:
                self.get_utxo(txid=spent["txid"], vout=spent["vout"])
            except StopIteration:
                pass
        for out in tx['vout']:
            if out['output_script']['hex'] == self._scriptPubKey.hex():
                self._utxos.append(self._create_utxo(txid=tx["txid"], vout=out["n"], value=out["value"], height=0, coinbase=False, confirmations=0))

    def scan_txs(self, txs):
        for tx in txs:
            self.scan_tx(tx)

    def _spend_value(self, txin, index, spend_values):
        """The value in cinnabar of the coin tx input index spends, or None if it is not ours."""
        if spend_values is not None:
            return spend_values[index]
        value = self._values.get((f"{txin.prevout.hash:064x}", txin.prevout.n))
        return None if value is None else int(COIN * value)

    def _sign_slhdsa(self, tx, spend_values):
        """Sign our inputs SIGHASH_NONE|SIGHASH_ANYONECANPAY through the node (F-726).

        Such a signature covers only its own input (outpoint, value, script, nSequence), the
        version and nLockTime: no outputs, no other inputs, no input index and no PoW tail. So
        the node signs a copy of tx that has only our inputs, whose coins the PSQT carries, and
        the signatures are put into tx. Foreign inputs keep their witness."""
        ours = []
        for index, txin in enumerate(tx.vin):
            amount = self._spend_value(txin, index, spend_values)
            if amount is not None:
                ours.append((index, amount))
        while len(tx.wit.vtxinwit) < len(tx.vin):
            tx.wit.vtxinwit.append(CTxInWitness())
        if not ours:
            return
        unsigned = CTransaction()
        unsigned.version = tx.version
        unsigned.nLockTime = tx.nLockTime
        unsigned.vin = [CTxIn(tx.vin[i].prevout, nSequence=tx.vin[i].nSequence) for i, _ in ours]
        unsigned.vout = [CTxOut(0, CScript([OP_RETURN]))]
        psqt = PSQT()
        psqt.g = PSQTMap(map={PSQT_GLOBAL_UNSIGNED_TX: unsigned.serialize_without_witness()})
        psqt.i = [PSQTMap(map={PSQT_IN_WITNESS_UTXO: CTxOut(amount, self._scriptPubKey).serialize()}) for _, amount in ours]
        psqt.o = [PSQTMap()]
        res = self._test_node.descriptorprocesspsqt(psqt.to_base64(), [self._priv_descriptor], "NONE|ANYONECANPAY", True)
        assert res["complete"], res
        signed = tx_from_hex(res["hex"])
        for (index, _), wit in zip(ours, signed.wit.vtxinwit):
            stack = wit.scriptWitness.stack
            assert_equal([len(e) for e in stack], [slhdsa.SIGNATURE_SIZE + 1])
            assert_equal(stack[0][-1], MINIVAULT_SLHDSA_HASH_TYPE)
            tx.wit.vtxinwit[index].scriptWitness.stack = list(stack)

    def sign_tx(self, tx, fixed_length=True, *, spend_values=None):
        """Sign tx's inputs. spend_values, a list of the spent amounts in cinnabar (one per
        input), signs inputs whose coins this MiniVault never scanned, such as outputs of a
        transaction that was built but not sent. Inputs that are not ours keep their witness."""
        if self._mode == MiniVaultMode.ADDRESS_SLHDSA:
            self._sign_slhdsa(tx, spend_values)
        elif self._mode == MiniVaultMode.ADDRESS_P2WPKH:
            # SIGHASH_NONE|SIGHASH_ANYONECANPAY: the signature covers only its own input, so callers
            # may still change the outputs and add inputs. The DER signature is kept at 70 bytes (a
            # low-R and low-S one, about half of all), so the weight and the txid are stable.
            hash_type = SIGHASH_NONE | SIGHASH_ANYONECANPAY
            pubkey = self._priv_key.get_pubkey().get_bytes()
            while len(tx.wit.vtxinwit) < len(tx.vin):
                tx.wit.vtxinwit.append(CTxInWitness())
            for index, txin in enumerate(tx.vin):
                amount = self._spend_value(txin, index, spend_values)
                if amount is None:
                    # Not one of our coins (e.g. a foreign input the caller signs): leave its witness alone.
                    continue
                sighash = SegwitV0SignatureHash(self._script_code, tx, index, hash_type, amount)
                # Deterministic nonces keep the wtxid, and so a block's witness commitment, the same
                # from run to run.
                counter = 0
                while True:
                    der_sig = self._priv_key.sign_ecdsa(sighash, rfc6979=True, extra_entropy=counter.to_bytes(4, 'little') if counter else b'')
                    if not fixed_length or len(der_sig) == 70:
                        break
                    counter += 1
                tx.wit.vtxinwit[index].scriptWitness.stack = [der_sig + bytes([hash_type]), pubkey]
        else:
            assert False

    def generate(self, num_blocks, **kwargs):
        """Generate blocks with coinbase outputs to the internal address, and call rescan_utxos"""
        kwargs.setdefault("called_by_framework", True)
        blocks = self._test_node.generatetodescriptor(
            num_blocks,
            self.get_descriptor(),
            **kwargs,
        )
        # Calling rescan_utxos here makes sure that after a generate the utxo
        # set is in a clean state. For example, the vault will update
        # - if the caller consumed utxos, but never used them
        # - if the caller sent a transaction that is not mined or got replaced
        # - after block re-orgs
        # - the utxo height for mined relaypool txs
        # - However, the vault will not consider remaining relaypool txs
        self.rescan_utxos()
        return blocks

    def get_output_script(self):
        return self._scriptPubKey

    def get_descriptor(self):
        return descsum_create(f'raw({self._scriptPubKey.hex()})')

    def get_address(self):
        return self._address

    def get_utxo(self, *, txid: str = '', vout: Optional[int] = None, mark_as_spent=True, confirmed_only=False) -> dict:
        """
        Returns a utxo and marks it as spent (pops it from the internal list)

        Default pick (no txid / vout) among mature coins: largest value; among
        equal values, confirmations > 0 before confirmations == 0; among those,
        oldest (lowest height). Feeless self-transfers keep the input value, so
        a just-sent height-0 output must not outrank a remaining confirmed
        sibling.

        Args:
        txid: get the first utxo we find from a specific transaction
        """
        self._utxos = sorted(self._utxos, key=lambda k: (k['value'], k['confirmations'] > 0, -k['height']))
        blocks_height = self._test_node.getblockchaininfo()['blocks']
        mature_coins = list(filter(lambda utxo: not utxo['coinbase'] or COINBASE_MATURITY - 1 <= blocks_height - utxo['height'], self._utxos))
        if txid:
            utxo_filter: Any = filter(lambda utxo: txid == utxo['txid'], self._utxos)
        else:
            utxo_filter = reversed(mature_coins)  # By default the largest utxo
        if vout is not None:
            utxo_filter = filter(lambda utxo: vout == utxo['vout'], utxo_filter)
        if confirmed_only:
            utxo_filter = filter(lambda utxo: utxo['confirmations'] > 0, utxo_filter)
        index = self._utxos.index(next(utxo_filter))
        if mark_as_spent:
            return self._utxos.pop(index)
        else:
            return self._utxos[index]

    def get_utxos(self, *, include_immature_coinbase=False, mark_as_spent=True, confirmed_only=False):
        """Returns the list of all utxos and optionally mark them as spent"""
        if not include_immature_coinbase:
            blocks_height = self._test_node.getblockchaininfo()['blocks']
            utxo_filter = filter(lambda utxo: not utxo['coinbase'] or COINBASE_MATURITY - 1 <= blocks_height - utxo['height'], self._utxos)
        else:
            utxo_filter = self._utxos
        if confirmed_only:
            utxo_filter = filter(lambda utxo: utxo['confirmations'] > 0, utxo_filter)
        utxos = deepcopy(list(utxo_filter))
        if mark_as_spent:
            self._utxos = []
        return utxos

    def send_self_transfer(self, *, from_node, **kwargs):
        """Call create_self_transfer and send the transaction."""
        tx = self.create_self_transfer(**kwargs)
        self.sendrawtransaction(from_node=from_node, tx_hex=tx['hex'])
        return tx

    def create_to(self, *, scriptPubKey, amount):
        """
        Create a tx with an output to a given scriptPubKey/amount, plus a change
        output to our internal address. The relay pool takes only P2PKH, P2WPKH and
        OP_RETURN outputs before the fork (F-677), and only witness v2 and OP_RETURN
        outputs from it (D8); a test that needs a coin of another kind before the
        fork mines this tx with generateblock and then calls scan_tx.

        Note that this method fails if there is no single internal utxo
        available that can cover the amount (the utxo with the largest value
        is taken).
        """
        tx = self.create_self_transfer()["tx"]
        assert_greater_than_or_equal(tx.vout[0].nValue, amount)
        tx.vout[0].nValue -= amount                   # change output -> MiniVault
        tx.vout.append(CTxOut(amount, scriptPubKey))  # arbitrary output -> to be returned
        self._prove_tx_pow(tx)
        return {
            "sent_vout": 1,
            "txid": tx.rehash(),
            "wtxid": tx.getwtxid(),
            "hex": tx.serialize().hex(),
            "tx": tx,
        }

    def mine_to(self, *, scriptPubKey, amount):
        """Mine a coin of amount (in cinnabar) at scriptPubKey in a new block on this
        MiniVault's node, for an output type the relay pool no longer takes (F-677).
        The node needs -txpownocycle=1. Returns the coin's outpoint as {"txid", "vout"}."""
        tx = self.create_to(scriptPubKey=scriptPubKey, amount=amount)
        self._test_node.generateblock(self._test_node.get_deterministic_payout_address(), [tx["hex"]], called_by_framework=True)
        self.scan_tx(self._test_node.decoderawtransaction(tx["hex"]))
        return {"txid": tx["txid"], "vout": tx["sent_vout"]}

    def send_to(self, *, from_node, scriptPubKey, amount):
        """Call create_to and send the transaction."""
        tx = self.create_to(scriptPubKey=scriptPubKey, amount=amount)
        self.sendrawtransaction(from_node=from_node, tx_hex=tx["hex"])
        return tx

    def send_self_transfer_multi(self, *, from_node, **kwargs):
        """Call create_self_transfer_multi and send the transaction."""
        tx = self.create_self_transfer_multi(**kwargs)
        self.sendrawtransaction(from_node=from_node, tx_hex=tx["hex"])
        return tx

    def create_self_transfer_multi(
        self,
        *,
        utxos_to_spend: Optional[list[dict]] = None,
        num_outputs=1,
        amount_per_output=0,
        version=2,
        locktime=0,
        sequence=0,
        target_vsize=0,
        confirmed_only=False,
    ):
        """
        Create and return a transaction that spends the given UTXOs and creates a
        certain number of outputs with equal amounts. The output amounts can be set
        by amount_per_output; otherwise the whole input value is distributed evenly
        across the outputs, since Quicksilver transactions are feeless (in == out).
        """
        utxos_to_spend = utxos_to_spend or [self.get_utxo(confirmed_only=confirmed_only)]
        sequence = [sequence] * len(utxos_to_spend) if type(sequence) is int else sequence
        assert_equal(len(utxos_to_spend), len(sequence))

        # calculate output amount
        inputs_value_total = sum([int(COIN * utxo['value']) for utxo in utxos_to_spend])
        if amount_per_output:
            output_values = [amount_per_output] * num_outputs
        else:
            amount_per_output = inputs_value_total // num_outputs
            output_values = [amount_per_output] * num_outputs
            output_values[0] += inputs_value_total % num_outputs
        assert amount_per_output > 0

        # create tx
        tx = CTransaction()
        tx.vin = [CTxIn(COutPoint(int(utxo_to_spend['txid'], 16), utxo_to_spend['vout']), nSequence=seq) for utxo_to_spend, seq in zip(utxos_to_spend, sequence)]
        tx.vout = [CTxOut(output_value, bytearray(self._scriptPubKey)) for output_value in output_values]
        tx.version = version
        tx.nLockTime = locktime

        # The values come with the utxos: a utxo the caller built (a child of an unsent
        # transaction, say) is not in self._values.
        self.sign_tx(tx, spend_values=[int(COIN * utxo['value']) for utxo in utxos_to_spend])

        if target_vsize:
            self._bulk_tx(tx, target_vsize)

        self._prove_tx_pow(tx)
        txid = tx.rehash()
        return {
            "new_utxos": [self._create_utxo(
                txid=txid,
                vout=i,
                value=Decimal(tx.vout[i].nValue) / COIN,
                height=0,
                coinbase=False,
                confirmations=0,
            ) for i in range(len(tx.vout))],
            "txid": txid,
            "wtxid": tx.getwtxid(),
            "hex": tx.serialize().hex(),
            "tx": tx,
        }

    def create_self_transfer(
            self,
            *,
            surplus=Decimal("0"),
            utxo_to_spend=None,
            target_vsize=0,
            confirmed_only=False,
            **kwargs,
    ):
        """Create and return a self-transfer.

        Quicksilver is feeless, so the transaction is in == out by default. Pass a
        non-zero surplus (in Hg) to deliberately leave input value unspent, i.e. to
        build a transaction the node must reject with bad-txns-not-feeless.
        """
        utxo_to_spend = utxo_to_spend or self.get_utxo(confirmed_only=confirmed_only)
        assert surplus >= 0
        if self._mode == MiniVaultMode.ADDRESS_P2WPKH:
            vsize = Decimal(286)  # P2WPKH + Quicksilver tx-pow tail
        elif self._mode == MiniVaultMode.ADDRESS_SLHDSA:
            vsize = Decimal(2236)  # witness v2 (a 7,857-byte witness) + Quicksilver tx-pow tail
        else:
            assert False
        send_value = utxo_to_spend["value"] - surplus
        if send_value <= 0:
            raise RuntimeError(f"UTXO value {utxo_to_spend['value']} is too small to cover a surplus of {surplus}")
        # create tx
        tx = self.create_self_transfer_multi(
            utxos_to_spend=[utxo_to_spend],
            amount_per_output=int(COIN * send_value),
            target_vsize=target_vsize,
            **kwargs,
        )
        if not target_vsize:
            assert_equal(tx["tx"].get_vsize(), vsize)
        tx["new_utxo"] = tx.pop("new_utxos")[0]

        return tx

    def sendrawtransaction(self, *, from_node, tx_hex, **kwargs):
        txid = from_node.sendrawtransaction(hexstring=tx_hex, **kwargs)
        self.scan_tx(from_node.decoderawtransaction(tx_hex))
        return txid

    def create_self_transfer_chain(self, *, chain_length, utxo_to_spend=None):
        """
        Create a "chain" of chain_length transactions. The nth transaction in
        the chain is a child of the n-1th transaction and parent of the n+1th transaction.
        """
        chaintip_utxo = utxo_to_spend or self.get_utxo()
        chain = []

        for _ in range(chain_length):
            tx = self.create_self_transfer(utxo_to_spend=chaintip_utxo)
            chaintip_utxo = tx["new_utxo"]
            chain.append(tx)

        return chain

    def send_self_transfer_chain(self, *, from_node, **kwargs):
        """Create and send a "chain" of chain_length transactions. The nth transaction in
        the chain is a child of the n-1th transaction and parent of the n+1th transaction.

        Returns a list of objects for each tx (see create_self_transfer_multi).
        """
        chain = self.create_self_transfer_chain(**kwargs)
        for t in chain:
            self.sendrawtransaction(from_node=from_node, tx_hex=t["hex"])
        return chain


def getnewdestination(address_type='bech32'):
    """Generate a random destination of the specified type and return the
       corresponding public key, scriptPubKey and address. Supported types are
       'base58', 'bech32' and 'slhdsa'. Can be used when a random destination is needed,
       but no compiled vault is available (e.g. as
       replacement to the getnewaddress/getaddressinfo RPCs).

       'slhdsa' is a witness v2 output of a fresh SLH-DSA key (keygen takes about half a second):
       from the post-quantum fork a block and the relay pool take only witness v2 and OP_RETURN
       outputs (D8, F-726)."""
    if address_type == 'slhdsa':
        pubkey, _ = slhdsa.keygen(random.randbytes(slhdsa.SEED_SIZE))
        address = program_to_witness(2, pubkey)
        return pubkey, address_to_scriptpubkey(address), address
    _, pubkey = generate_keypair()
    if address_type == 'base58':
        scriptpubkey = key_to_p2pkh_script(pubkey)
        address = key_to_p2pkh(pubkey)
    elif address_type == 'bech32':
        scriptpubkey = key_to_p2wpkh_script(pubkey)
        address = key_to_p2wpkh(pubkey)
    else:
        assert False
    return pubkey, scriptpubkey, address


class TestFrameworkMiniVault(unittest.TestCase):
    def test_default_slhdsa_key(self):
        """F-726: the default ADDRESS_SLHDSA key's seed is the documented hash, and its address is
        the SLH-DSA public key of that seed as a witness v2 program (keygen takes about half a second)."""
        self.assertEqual(MINIVAULT_SLHDSA_SEED, hashlib.sha384(b"quicksilver minivault key").hexdigest())
        pk, _ = slhdsa.keygen(bytes.fromhex(MINIVAULT_SLHDSA_SEED))
        self.assertEqual(program_to_witness(2, pk), MINIVAULT_SLHDSA_ADDRESS)
