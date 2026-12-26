#!/usr/bin/env python3
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A vault made before D5 loads, and its tr() descriptors are dropped (F-726).

Owner ruling 2026-12-21: such a vault holds pkh(), wpkh() and tr() descriptors, and no Taproot
output was ever created. This build has no tr(), so on load the vault erases each tr() descriptor
record (found by its text, not parsed), its cache records and the active-manager records naming it,
and logs one line for each. The vault's balance and history are unchanged, and survive a backup,
a restore (of a backup taken after the drop, and of one taken before it) and a rescan.

The tr() records are written into the vault file with sqlite3, as an earlier version wrote them,
since this build cannot import a tr() descriptor.
"""

import hashlib
import shutil

try:
    import sqlite3
except ImportError:
    pass

from test_framework.address import base58_to_byte
from test_framework.descriptors import descsum_create
from test_framework.messages import ser_compact_size, ser_string
from test_framework.test_framework import QuicksilverTestFramework
from test_framework.util import assert_equal

# A sandbox xprv for the vault's pkh() and wpkh() descriptors.
XPRV = "sqrv1wkfAGt6m8urp6Nm81gjbw1uQBManWccxmKUim1PqG4DdonyjFj4qXgjMAzPSjgBb6U6x947ZNrPtfBiKZ8NTfCaLUSX3GJCMqDjHqz7mN7"
# The tr() descriptors' key: a sandbox xpub, derived without hardened steps.
XPUB = "squb6UShJgvLuWbXhZQZ1fML1Lg1yCsWwqoXY4vG1H3hFXrcUJ3kMeYf22JbXHi8iWoZQ8d1QbA5SBPxQw68h2mUNLdXNVQ4F5kgSzf8F3ox7o6"
# The stored OutputType of the removed BECH32M, which named the active tr() managers.
STORED_BECH32M = 2
REMOVED_LINE = "Removed tr() descriptor {}: tr() descriptors are no longer supported"


def db_key(record_type, *parts):
    return ser_string(record_type.encode()) + b"".join(parts)


class VaultTrDescriptorDropTest(QuicksilverTestFramework):
    def add_options(self, parser):
        self.add_vault_options(parser)

    def set_test_params(self):
        self.num_nodes = 1

    def skip_test_if_missing_module(self):
        self.skip_if_no_vault()
        self.skip_if_no_py_sqlite3()

    def vault_file(self, name):
        return self.nodes[0].vaults_path / name / self.vault_data_filename

    def state(self, vault):
        history = sorted((t["txid"], t["category"], str(t["amount"]), t.get("vout", -1))
                         for t in vault.listtransactions(count=1000))
        return vault.getbalances()["mine"], history

    def descriptors(self, vault):
        return [d["desc"] for d in vault.listdescriptors()["descriptors"]]

    def write_tr_records(self, path):
        """Write what an earlier version wrote for an active tr() pair: the descriptor records, a
        parent xpub cache record for each, and the active-manager records (stored type 2)."""
        # base58_to_byte strips one version byte; an extended key has four.
        xpub_body = base58_to_byte(XPUB)[0][3:]
        assert_equal(len(xpub_body), 74)
        texts = []
        conn = sqlite3.connect(path)
        with conn:
            for internal in (False, True):
                text = descsum_create(f"tr({XPUB}/{int(internal)}/*)")
                desc_id = hashlib.sha256(text.encode()).digest()
                value = (ser_string(text.encode()) + (1).to_bytes(8, "little") +
                         (0).to_bytes(4, "little") + (0).to_bytes(4, "little") + (3).to_bytes(4, "little"))
                conn.execute("INSERT INTO main VALUES (?, ?)", (db_key("vaultdescriptor", desc_id), value))
                conn.execute("INSERT INTO main VALUES (?, ?)",
                             (db_key("vaultdescriptorcache", desc_id, (0).to_bytes(4, "little")),
                              ser_compact_size(len(xpub_body)) + xpub_body))
                active = "activeinternalspk" if internal else "activeexternalspk"
                conn.execute("INSERT INTO main VALUES (?, ?)",
                             (db_key(active, bytes([STORED_BECH32M])), desc_id))
                texts.append((text, desc_id))
        conn.close()
        return texts

    def records_naming(self, path, desc_ids):
        conn = sqlite3.connect(path)
        with conn:
            rows = conn.execute("SELECT key, value FROM main").fetchall()
        conn.close()
        return [k for k, v in rows if any(i in k or i == v for i in desc_ids)]

    def run_test(self):
        node = self.nodes[0]
        default = node.get_vault_rpc(self.default_vault_name)

        self.log.info("Make a vault with pkh() and wpkh() descriptors, and history")
        node.createvault(vault_name="pre_d5")
        vault = node.get_vault_rpc("pre_d5")
        res = vault.importdescriptors([
            {"desc": descsum_create(f"{func}({XPRV}/{purpose}h/1h/0h/{int(internal)}/*)"),
             "timestamp": "now", "active": True, "internal": internal}
            for func, purpose in (("pkh", 44), ("wpkh", 84)) for internal in (False, True)
        ])
        assert all(r["success"] for r in res), res
        default.sendtoaddress(vault.getnewaddress(), 5)
        self.generate(node, 1)
        vault.sendtoaddress(default.getnewaddress(), 1)
        self.generate(node, 1)
        before = self.state(vault)
        descs_before = self.descriptors(vault)
        assert any(d.startswith("pkh(") for d in descs_before)
        assert any(d.startswith("wpkh(") for d in descs_before)
        vault.unloadvault()

        self.log.info("Add the tr() records a vault made before D5 holds")
        path = self.vault_file("pre_d5")
        texts = self.write_tr_records(path)
        desc_ids = [i for _, i in texts]
        assert self.records_naming(path, desc_ids)
        old_backup = node.datadir_path / "pre_d5_before_the_drop.dat"
        shutil.copyfile(path, old_backup)

        self.log.info("The vault loads; each tr() descriptor is removed, with one log line")
        with node.assert_debug_log([REMOVED_LINE.format(t) for t, _ in texts]):
            node.loadvault("pre_d5")
        assert_equal(self.descriptors(vault), descs_before)
        assert_equal(self.state(vault), before)
        vault.unloadvault()
        assert_equal(self.records_naming(path, desc_ids), [])

        self.log.info("It is gone after a reload: the next load finds nothing to remove")
        with node.assert_debug_log([], unexpected_msgs=["Removed tr() descriptor"]):
            node.loadvault("pre_d5")
        assert_equal(self.descriptors(vault), descs_before)
        assert_equal(self.state(vault), before)

        self.log.info("Balance and history survive a backup and its restore")
        backup = node.datadir_path / "pre_d5_after_the_drop.dat"
        vault.backupvault(str(backup))
        node.restorevault("restored", str(backup))
        restored = node.get_vault_rpc("restored")
        assert_equal(self.descriptors(restored), descs_before)
        assert_equal(self.state(restored), before)

        self.log.info("A backup taken before the drop restores, and drops its tr() descriptors")
        with node.assert_debug_log([REMOVED_LINE.format(t) for t, _ in texts]):
            node.restorevault("restored_old", str(old_backup))
        restored_old = node.get_vault_rpc("restored_old")
        assert_equal(self.descriptors(restored_old), descs_before)
        assert_equal(self.state(restored_old), before)

        self.log.info("Balance and history survive a rescan")
        vault.rescanblockchain()
        assert_equal(self.state(vault), before)


if __name__ == '__main__':
    VaultTrDescriptorDropTest(__file__).main()
