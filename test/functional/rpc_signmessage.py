#!/usr/bin/env python3
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""Exercise message verification (verifymessage).

Message signing was removed (F-726): verifymessage stays so that a signature made
earlier can still be checked. The signatures below are fixed vectors, made with
the removed signmessagewithprivkey from the keys named next to them.
"""

from test_framework.address import ADDRESS_SHG1_V2_UNSPENDABLE, byte_to_base58
from test_framework.script import hash160
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.util import assert_raises_rpc_error

# Private key 0x11 * 32 (compressed). Sandbox WIF SA9NNP1rWLweesX7428LrjVN8EAfyNKEHXoqJ7vSAuuSpTuaJcPh.
SIGNER_P2PKH = "SkJpFvhXzbRZMjPwxnaxjDGcgKKpq7ad5d"
SIGNER_P2WPKH = "shg1ql3e9pgs3mmwuwrh95fecme0s0qtn28803e65tf"
# Private key 0x22 * 32 (compressed).
OTHER_P2PKH = "SUsF8fKg3adjFq5HG4s6ozxKHGrch3JoWb"

SIGNATURES = {
    "": "H/fZWkXRqoWxo67xABYP0Ixga9E7vUxU2bL/3Uug4IPKcYNqrzEW24V2zKpmEWWpPv0H6OeHGnhJizeHmACYTd4=",
    "Quicksilver message": "IEX9ECjFjxJDJmUmSlXAW3QDCmBSDrcYglC1sWVLKE+UPMCKE5I6R5aQUmxAGTKy1CgUqqvhcNWRAurIi1MhPZA=",
    "proof of work \u26cf": "H9DVK1d6B3IZ4qGwkltwFC2M6+zr6XGgpvvJqiyhaZO4YwXKWmTlM1xH5R1qJF4LFf+xMmucSNTVP34nHGw2PVo=",
}


class SignMessageTest(QuicksilverTestFramework):
    def add_options(self, parser):
        # The removed vault RPC is checked with and without a vault build.
        self.add_vault_options(parser)

    def set_test_params(self):
        self.num_nodes = 1

    def run_test(self):
        node = self.nodes[0]

        for message, signature in SIGNATURES.items():
            assert node.verifymessage(SIGNER_P2PKH, signature, message)
            assert not node.verifymessage(OTHER_P2PKH, signature, message)
            assert not node.verifymessage(SIGNER_P2PKH, signature, message + " altered")

        assert_raises_rpc_error(-5, "Invalid address", node.verifymessage, "not-an-address", "AAAA", "message")
        # G1 7c: a Bech32 address is not a key-hash address; the error names the letter
        # key-hash addresses start with (sandbox: S).
        not_key_hash = "Message signatures can only be checked against Base58 key-hash addresses, which start with S."
        assert SIGNER_P2PKH.startswith("S")
        for address in [SIGNER_P2WPKH, ADDRESS_SHG1_V2_UNSPENDABLE]:
            assert_raises_rpc_error(-3, not_key_hash, node.verifymessage, address, "AAAA", "message")
        # F-726: the Base58 script-hash form (sandbox prefix 125) is no address any more.
        former_script_hash = byte_to_base58(hash160(b"\x51"), 125)
        assert_raises_rpc_error(-5, "Invalid address", node.verifymessage, former_script_hash, "AAAA", "message")
        assert_raises_rpc_error(-3, "Malformed base64 encoding", node.verifymessage, SIGNER_P2PKH, "not-base64!", "message")

        self.log.info("Message signing is removed (F-726)")
        assert_raises_rpc_error(-32601, "Method not found", node.signmessagewithprivkey, "privkey", "message")
        assert_raises_rpc_error(-32601, "Method not found", node.signmessage, SIGNER_P2PKH, "message")


if __name__ == "__main__":
    SignMessageTest(__file__).main()
