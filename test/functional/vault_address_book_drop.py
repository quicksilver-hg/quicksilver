#!/usr/bin/env python3
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A vault drops the address book entries whose address no longer decodes (F-726, owner ruling 8b).

An earlier version could label a P2TR (hg1p...), P2WSH or other witness address. This build has no
such address, so on load the vault erases every record of that address (its name, purpose and
destination-data records) and logs one line for it. Entries whose address decodes are untouched.

The records are written into the vault file with sqlite3, as an earlier version wrote them, since
this build cannot label an address it cannot decode.
"""

try:
    import sqlite3
except ImportError:
    pass

from test_framework.messages import ser_string
from test_framework.segwit_addr import encode_segwit_address
from test_framework.address import QCKS_BECH32_HRP
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.util import assert_equal

REMOVED_LINE = "Removed address book entry {}: the address no longer decodes"


def db_key(record_type, *parts):
    return ser_string(record_type.encode()) + b"".join(ser_string(p.encode()) for p in parts)


class VaultAddressBookDropTest(QuicksilverTestFramework):
    def add_options(self, parser):
        self.add_vault_options(parser)

    def set_test_params(self):
        self.num_nodes = 1

    def skip_test_if_missing_module(self):
        self.skip_if_no_vault()
        self.skip_if_no_py_sqlite3()

    def vault_file(self, name):
        return self.nodes[0].vaults_path / name / self.vault_data_filename

    def records_of(self, path, addresses):
        conn = sqlite3.connect(path)
        with conn:
            keys = [k for (k,) in conn.execute("SELECT key FROM main").fetchall()]
        conn.close()
        return [k for k in keys if any(ser_string(a.encode()) in k for a in addresses)]

    def count_in_log(self, text):
        with open(self.nodes[0].debug_log_path, encoding="utf-8") as log:
            return log.read().count(text)

    def labels(self, vault):
        return {label: sorted(vault.getaddressesbylabel(label)) for label in vault.listlabels()}

    def run_test(self):
        node = self.nodes[0]
        node.createvault(vault_name="old_book")
        vault = node.get_vault_rpc("old_book")
        mine = vault.getnewaddress(label="mine")
        payee = node.get_vault_rpc(self.default_vault_name).getnewaddress()
        vault.setlabel(payee, "payee")
        before = self.labels(vault)
        assert_equal(before, {"mine": [mine], "payee": [payee]})
        vault.unloadvault()

        self.log.info("Add address book entries whose address no longer decodes")
        stale = [
            encode_segwit_address(QCKS_BECH32_HRP, 1, bytes(range(32))),   # P2TR
            encode_segwit_address(QCKS_BECH32_HRP, 0, bytes(range(32))),   # P2WSH
            encode_segwit_address(QCKS_BECH32_HRP, 3, bytes(range(20))),   # unknown witness
            "not an address",
        ]
        assert all(stale)
        path = self.vault_file("old_book")
        conn = sqlite3.connect(path)
        with conn:
            for i, address in enumerate(stale):
                conn.execute("INSERT INTO main VALUES (?, ?)", (db_key("name", address), ser_string(f"old{i}".encode())))
                conn.execute("INSERT INTO main VALUES (?, ?)", (db_key("purpose", address), ser_string(b"send")))
            conn.execute("INSERT INTO main VALUES (?, ?)", (db_key("destdata", stale[0], "used"), ser_string(b"p")))
            conn.execute("INSERT INTO main VALUES (?, ?)", (db_key("destdata", stale[0], "rr1"), ser_string(b"x")))
        conn.close()
        assert_equal(len(self.records_of(path, stale)), 2 * len(stale) + 2)

        self.log.info("The vault loads; each entry is removed, with one log line")
        with node.assert_debug_log([REMOVED_LINE.format(a) for a in stale]):
            node.loadvault("old_book")
        for address in stale:
            assert_equal(self.count_in_log(REMOVED_LINE.format(address)), 1)
        assert_equal(self.labels(vault), before)
        vault.unloadvault()
        assert_equal(self.records_of(path, stale), [])

        self.log.info("They are gone after a reload: the next load finds nothing to remove")
        with node.assert_debug_log([], unexpected_msgs=["Removed address book entry"]):
            node.loadvault("old_book")
        assert_equal(self.labels(vault), before)
        assert_equal(vault.getaddressinfo(mine)["labels"], ["mine"])
        assert_equal(vault.getaddressinfo(payee)["labels"], ["payee"])


if __name__ == '__main__':
    VaultAddressBookDropTest(__file__).main()
