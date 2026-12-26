#!/usr/bin/env python3
# Copyright (c) 2016-2022 The Bitcoin Core developers
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Encode and decode Quicksilver addresses.

- base58 P2PKH addresses.
- bech32 segwit v0 P2WPKH addresses.
- bech32m witness v2 (SLH-DSA) addresses.

P2SH, P2WSH and P2TR have no address form (F-726)."""

import enum
import unittest

from .script import (
    hash160,
    hash256,
)
from .key import ECKey
from .util import assert_equal
from test_framework.script_util import (
    keyhash_to_p2pkh_script,
    program_to_witness_script,
)
from test_framework.segwit_addr import (
    decode_segwit_address,
    encode_segwit_address,
)


# A P2WPKH address of the all-zero key hash: no known key spends it. It was the all-zero P2WSH
# address, which the vault no longer pays and the relay pool no longer takes (F-677).
ADDRESS_SHG1_UNSPENDABLE = 'shg1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqtsgs9d'
ADDRESS_SHG1_UNSPENDABLE_DESCRIPTOR = 'addr(shg1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqtsgs9d)#fdg35ja4'
# F-726: the witness v2 address of the all-zero 32-byte program. No SLH-DSA key is known for it, so
# coins paid to it can't be spent; it is the post-fork counterpart of the one above.
ADDRESS_SHG1_V2_UNSPENDABLE = 'shg1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqk73dm0'
ADDRESS_SHG1_V2_UNSPENDABLE_DESCRIPTOR = 'addr(shg1zqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqk73dm0)#wdpqumwm'
# The MiniVault's default address (create_deterministic_address_shg1_p2wpkh)
DETERMINISTIC_P2WPKH_ADDRESS = 'shg1q8g7nydwvxhjs7r3y6c2t5g46geud9yjk80zlxd'


class AddressType(enum.Enum):
    bech32 = 'bech32'
    base58 = 'base58'  # P2PKH


b58chars = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'

QCKS_PUBKEY_ADDRESS = 63
QCKS_SECRET_KEY = 170
QCKS_BECH32_HRP = "shg"
QCKS_MAIN_BECH32_HRP = "hg"
QCKS_PUBLICTEST_BECH32_HRP = "phg"
# kernel/chainparams.cpp bech32_hrp of main, publictest and sandbox.
QCKS_BECH32_HRPS = (QCKS_MAIN_BECH32_HRP, QCKS_PUBLICTEST_BECH32_HRP, QCKS_BECH32_HRP)


def create_deterministic_address_shg1_p2wpkh(tag_name=None):
    """
    Generates a deterministic bech32 P2WPKH address of a fixed test key, the
    MiniVault's default address. Before the post-quantum fork the relay pool takes
    only P2PKH, P2WPKH and OP_RETURN outputs (F-677), so the test framework's own
    coins are P2WPKH; the key is public, so anyone can spend them.

    Returns a tuple with the generated address and the ECKey.
    """
    key = ECKey()
    key.set(hash256(b"MiniVault" + (tag_name or "").encode()), True)
    address = key_to_p2wpkh(key.get_pubkey().get_bytes())
    if tag_name is None:
        assert_equal(address, DETERMINISTIC_P2WPKH_ADDRESS)
    return (address, key)


def byte_to_base58(b, version):
    result = ''
    b = bytes([version]) + b  # prepend version
    b += hash256(b)[:4]       # append checksum
    value = int.from_bytes(b, 'big')
    while value > 0:
        result = b58chars[value % 58] + result
        value //= 58
    while b[0] == 0:
        result = b58chars[0] + result
        b = b[1:]
    return result


def base58_to_byte(s):
    """Converts a base58-encoded string to its data and version.

    Throws if the base58 checksum is invalid."""
    if not s:
        return b''
    n = 0
    for c in s:
        n *= 58
        assert c in b58chars
        digit = b58chars.index(c)
        n += digit
    h = '%x' % n
    if len(h) % 2:
        h = '0' + h
    res = n.to_bytes((n.bit_length() + 7) // 8, 'big')
    pad = 0
    for c in s:
        if c == b58chars[0]:
            pad += 1
        else:
            break
    res = b'\x00' * pad + res

    if hash256(res[:-4])[:4] != res[-4:]:
        raise ValueError('Invalid Base58Check checksum')

    return res[1:-4], int(res[0])


def keyhash_to_p2pkh(hash, main=False):
    assert len(hash) == 20
    return byte_to_base58(hash, QCKS_PUBKEY_ADDRESS)

def key_to_p2pkh(key, main=False):
    key = check_key(key)
    return keyhash_to_p2pkh(hash160(key), main)

def program_to_witness(version, program, main=False):
    if (type(program) is str):
        program = bytes.fromhex(program)
    assert 0 <= version <= 16
    assert 2 <= len(program) <= 40
    assert version > 0 or len(program) in [20, 32]
    return encode_segwit_address(QCKS_MAIN_BECH32_HRP if main else QCKS_BECH32_HRP, version, program)

def key_to_p2wpkh(key, main=False):
    key = check_key(key)
    return program_to_witness(0, hash160(key), main)


def check_key(key):
    if (type(key) is str):
        key = bytes.fromhex(key)  # Assuming this is hex string
    if (type(key) is bytes and (len(key) == 33 or len(key) == 65)):
        return key
    assert False


def bech32_to_bytes(address):
    hrp = address.split('1')[0]
    if hrp not in QCKS_BECH32_HRPS:
        return (None, None)
    version, payload = decode_segwit_address(hrp, address)
    if version is None:
        return (None, None)
    return version, bytearray(payload)


def address_to_scriptpubkey(address):
    """Converts a given address to the corresponding output script (scriptPubKey)."""
    version, payload = bech32_to_bytes(address)
    if version is not None:
        return program_to_witness_script(version, payload) # witness scriptPubKey
    payload, version = base58_to_byte(address)
    if version == QCKS_PUBKEY_ADDRESS:
        return keyhash_to_p2pkh_script(payload)
    else:
        assert False


class TestFrameworkScript(unittest.TestCase):
    def test_base58encodedecode(self):
        def check_base58(data, version):
            self.assertEqual(base58_to_byte(byte_to_base58(data, version)), (data, version))

        check_base58(bytes.fromhex('1f8ea1702a7bd4941bca0941b852c4bbfedb2e05'), 111)
        check_base58(bytes.fromhex('3a0b05f4d7f66c3ba7009f453530296c845cc9cf'), 111)
        check_base58(bytes.fromhex('41c1eaf111802559bad61b60d62b1f897c63928a'), 111)
        check_base58(bytes.fromhex('0041c1eaf111802559bad61b60d62b1f897c63928a'), 111)
        check_base58(bytes.fromhex('000041c1eaf111802559bad61b60d62b1f897c63928a'), 111)
        check_base58(bytes.fromhex('00000041c1eaf111802559bad61b60d62b1f897c63928a'), 111)
        check_base58(bytes.fromhex('1f8ea1702a7bd4941bca0941b852c4bbfedb2e05'), 0)
        check_base58(bytes.fromhex('3a0b05f4d7f66c3ba7009f453530296c845cc9cf'), 0)
        check_base58(bytes.fromhex('41c1eaf111802559bad61b60d62b1f897c63928a'), 0)
        check_base58(bytes.fromhex('0041c1eaf111802559bad61b60d62b1f897c63928a'), 0)
        check_base58(bytes.fromhex('000041c1eaf111802559bad61b60d62b1f897c63928a'), 0)
        check_base58(bytes.fromhex('00000041c1eaf111802559bad61b60d62b1f897c63928a'), 0)


    def test_v2_unspendable(self):
        """F-726: the v2 constants are the all-zero witness v2 program and its checksummed descriptor."""
        from .descriptors import descsum_create
        self.assertEqual(program_to_witness(2, bytes(32)), ADDRESS_SHG1_V2_UNSPENDABLE)
        self.assertEqual(descsum_create(f"addr({ADDRESS_SHG1_V2_UNSPENDABLE})"), ADDRESS_SHG1_V2_UNSPENDABLE_DESCRIPTOR)

    def test_bech32_decode(self):
        def check_bech32_decode(payload, version):
            for hrp in QCKS_BECH32_HRPS:
                self.assertEqual(bech32_to_bytes(encode_segwit_address(hrp, version, payload)), (version, payload))
            # Another network's human-readable part is not an address here.
            for hrp in ("bc", "tb", "bcrt"):
                self.assertEqual(bech32_to_bytes(encode_segwit_address(hrp, version, payload)), (None, None))

        check_bech32_decode(bytes.fromhex('36e3e2a33f328de12e4b43c515a75fba2632ecc3'), 0)
        check_bech32_decode(bytes.fromhex('823e9790fc1d1782321140d4f4aa61aabd5e045b'), 0)
        check_bech32_decode(bytes.fromhex('79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'), 1)
        check_bech32_decode(bytes.fromhex('39cf8ebd95134f431c39db0220770bd127f5dd3cc103c988b7dcd577ae34e354'), 1)
        check_bech32_decode(bytes.fromhex('708244006d27c757f6f1fc6f853b6ec26268b727866f7ce632886e34eb5839a3'), 1)
        check_bech32_decode(bytes.fromhex('616211ab00dffe0adcb6ce258d6d3fd8cbd901e2'), 0)
        check_bech32_decode(bytes.fromhex('b6a7c98b482d7fb21c9fa8e65692a0890410ff22'), 0)
        check_bech32_decode(bytes.fromhex('f0c2109cb1008cfa7b5a09cc56f7267cd8e50929'), 0)
