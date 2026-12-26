#!/usr/bin/env python3
# Copyright (c) 2018-2021 The Bitcoin Core developers
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Useful util functions for testing the vault"""
from collections import namedtuple
import unittest

from test_framework.address import (
    QCKS_SECRET_KEY,
    byte_to_base58,
    key_to_p2pkh,
    key_to_p2wpkh,
)
from test_framework import slhdsa
from test_framework.blocktools import MAX_STANDARD_TX_WEIGHT
from test_framework.key import ECKey
from test_framework.messages import (
    CTxIn,
    CTxInWitness,
    WITNESS_SCALE_FACTOR,
)
from test_framework.script_util import (
    key_to_p2pkh_script,
    key_to_p2wpkh_script,
)

Key = namedtuple('Key', ['privkey',
                         'pubkey',
                         'p2pkh_script',
                         'p2pkh_addr',
                         'p2wpkh_script',
                         'p2wpkh_addr'])

def get_key(node):
    """Generate a fresh key

    Returns a named tuple of privkey, pubkey and all address and scripts."""
    return get_generate_key()

def get_generate_key():
    """Generate a fresh key

    Returns a named tuple of privkey, pubkey and all address and scripts."""
    privkey, pubkey = generate_keypair(wif=True)
    return Key(privkey=privkey,
               pubkey=pubkey.hex(),
               p2pkh_script=key_to_p2pkh_script(pubkey).hex(),
               p2pkh_addr=key_to_p2pkh(pubkey),
               p2wpkh_script=key_to_p2wpkh_script(pubkey).hex(),
               p2wpkh_addr=key_to_p2wpkh(pubkey))

def test_address(node, address, **kwargs):
    """Get address info for `address` and test whether the returned values are as expected."""
    addr_info = node.getaddressinfo(address)
    for key, value in kwargs.items():
        if value is None:
            if key in addr_info.keys():
                raise AssertionError("key {} unexpectedly returned in getaddressinfo.".format(key))
        elif addr_info[key] != value:
            raise AssertionError("key {} value {} did not match expected value {}".format(key, addr_info[key], value))

def bytes_to_wif(b, compressed=True):
    if compressed:
        b += b'\x01'
    return byte_to_base58(b, QCKS_SECRET_KEY)

def generate_keypair(compressed=True, wif=False):
    """Generate a new random keypair and return the corresponding ECKey /
    bytes objects. The private key can also be provided as WIF (vault
    import format) string instead, which is often useful for vault RPC
    interaction."""
    privkey = ECKey()
    privkey.generate(compressed)
    pubkey = privkey.get_pubkey().get_bytes()
    if wif:
        privkey = bytes_to_wif(privkey.get_bytes(), compressed)
    return privkey, pubkey

def calculate_input_weight(scriptsig_hex, witness_stack_hex=None):
    """Given a scriptSig and a list of witness stack items for an input in hex format,
       calculate the total input weight. If the input has no witness data,
       `witness_stack_hex` can be set to None."""
    tx_in = CTxIn(scriptSig=bytes.fromhex(scriptsig_hex))
    witness_size = 0
    if witness_stack_hex is not None:
        tx_inwit = CTxInWitness()
        for witness_item_hex in witness_stack_hex:
            tx_inwit.scriptWitness.stack.append(bytes.fromhex(witness_item_hex))
        witness_size = len(tx_inwit.serialize())
    return len(tx_in.serialize()) * WITNESS_SCALE_FACTOR + witness_size

# F-735: with avoid-partial-spends (-avoidpartialspends, or the avoid_reuse flag) the coins at one
# address are grouped and a group is spent whole. A group closes at OUTPUT_GROUP_MAX_ENTRIES coins,
# or before the next coin would take its inputs past the weight one transaction with change has
# room for (MaxSelectionWeightWithChange, src/vault/spend.cpp).
OUTPUT_GROUP_MAX_ENTRIES = 100
TX_POW_TAIL_SIZE = 176  # nAnchorHeight, nPowNonce and the proof every transaction carries
SLHDSA_OUTPUT_SIZE = 8 + 1 + 34  # value, script length, OP_2 <32-byte program>
WITNESS_MARKER_FLAG_WEIGHT = 2


def aps_group_max_slhdsa_coins(num_recipients=1):
    """How many witness v2 (SLH-DSA) coins of one address an avoid-partial-spends group holds,
    for a send to num_recipients slhdsa outputs with slhdsa change."""
    # The coin's input as coin selection sizes it: one SIGHASH_DEFAULT signature, rounded up to a vbyte.
    input_weight = calculate_input_weight("", ["00" * slhdsa.SIGNATURE_SIZE])
    input_weight = -(-input_weight // WITNESS_SCALE_FACTOR) * WITNESS_SCALE_FACTOR
    # 4 nVersion, 4 nLocktime, 1 input count, the PoW tail, the output count and the outputs.
    tx_noinputs_size = 9 + TX_POW_TAIL_SIZE + 1 + num_recipients * SLHDSA_OUTPUT_SIZE
    max_with_change = MAX_STANDARD_TX_WEIGHT - (tx_noinputs_size + SLHDSA_OUTPUT_SIZE) * WITNESS_SCALE_FACTOR
    return min(OUTPUT_GROUP_MAX_ENTRIES, (max_with_change - WITNESS_MARKER_FLAG_WEIGHT) // input_weight)


class VaultUnlock():
    """
    A context manager for unlocking a vault with a passphrase and automatically locking it afterward.
    """

    MAXIMUM_TIMEOUT = 999000

    def __init__(self, vault, passphrase, timeout=MAXIMUM_TIMEOUT):
        self.vault = vault
        self.passphrase = passphrase
        self.timeout = timeout

    def __enter__(self):
        self.vault.vaultpassphrase(self.passphrase, self.timeout)

    def __exit__(self, *args):
        _ = args
        self.vault.vaultlock()


class TestFrameworkVaultUtil(unittest.TestCase):
    def test_calculate_input_weight(self):
        SKELETON_BYTES = 32 + 4 + 4  # prevout-txid, prevout-index, sequence
        SMALL_LEN_BYTES = 1  # bytes needed for encoding scriptSig / witness item lengths < 253
        LARGE_LEN_BYTES = 3  # bytes needed for encoding scriptSig / witness item lengths >= 253

        # empty scriptSig, no witness
        self.assertEqual(calculate_input_weight(""),
                         (SKELETON_BYTES + SMALL_LEN_BYTES) * WITNESS_SCALE_FACTOR)
        self.assertEqual(calculate_input_weight("", None),
                         (SKELETON_BYTES + SMALL_LEN_BYTES) * WITNESS_SCALE_FACTOR)
        # small scriptSig, no witness
        scriptSig_small = "00"*252
        self.assertEqual(calculate_input_weight(scriptSig_small, None),
                         (SKELETON_BYTES + SMALL_LEN_BYTES + 252) * WITNESS_SCALE_FACTOR)
        # small scriptSig, empty witness stack
        self.assertEqual(calculate_input_weight(scriptSig_small, []),
                         (SKELETON_BYTES + SMALL_LEN_BYTES + 252) * WITNESS_SCALE_FACTOR + SMALL_LEN_BYTES)
        # large scriptSig, no witness
        scriptSig_large = "00"*253
        self.assertEqual(calculate_input_weight(scriptSig_large, None),
                         (SKELETON_BYTES + LARGE_LEN_BYTES + 253) * WITNESS_SCALE_FACTOR)
        # large scriptSig, empty witness stack
        self.assertEqual(calculate_input_weight(scriptSig_large, []),
                         (SKELETON_BYTES + LARGE_LEN_BYTES + 253) * WITNESS_SCALE_FACTOR + SMALL_LEN_BYTES)
        # empty scriptSig, 5 small witness stack items
        self.assertEqual(calculate_input_weight("", ["00", "11", "22", "33", "44"]),
                         ((SKELETON_BYTES + SMALL_LEN_BYTES) * WITNESS_SCALE_FACTOR) + SMALL_LEN_BYTES + 5 * SMALL_LEN_BYTES + 5)
        # empty scriptSig, 253 small witness stack items
        self.assertEqual(calculate_input_weight("", ["00"]*253),
                         ((SKELETON_BYTES + SMALL_LEN_BYTES) * WITNESS_SCALE_FACTOR) + LARGE_LEN_BYTES + 253 * SMALL_LEN_BYTES + 253)
        # small scriptSig, 3 large witness stack items
        self.assertEqual(calculate_input_weight(scriptSig_small, ["00"*253]*3),
                         ((SKELETON_BYTES + SMALL_LEN_BYTES + 252) * WITNESS_SCALE_FACTOR) + SMALL_LEN_BYTES + 3 * LARGE_LEN_BYTES + 3*253)
        # large scriptSig, 3 large witness stack items
        self.assertEqual(calculate_input_weight(scriptSig_large, ["00"*253]*3),
                         ((SKELETON_BYTES + LARGE_LEN_BYTES + 253) * WITNESS_SCALE_FACTOR) + SMALL_LEN_BYTES + 3 * LARGE_LEN_BYTES + 3*253)
