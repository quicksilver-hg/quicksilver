#!/usr/bin/env python3
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or https://opensource.org/license/mit/.
"""The REST interface is removed (F-643), and so is its -rest tombstone (F-726).

A configuration that still says rest=1 must start (the option is an unknown
configuration value, as feature_config_args checks with the other removed options)
and serve no /rest/ path. Every path below answered 200 while REST existed. On
the command line -rest is refused like any other unknown option.
"""
import http.client
import urllib.parse

from test_framework.test_framework import QuicksilverTestFramework
from test_framework.util import assert_equal

REST_PATHS = [
    "/rest/chaininfo.json",
    "/rest/deploymentinfo.json",
    "/rest/relaypool/info.json",
    "/rest/relaypool/contents.json",
]


class RestRemovedTest(QuicksilverTestFramework):
    def set_test_params(self):
        self.num_nodes = 1

    def get_status(self, path):
        url = urllib.parse.urlparse(self.nodes[0].url)
        conn = http.client.HTTPConnection(url.hostname, url.port)
        conn.request("GET", path)
        resp = conn.getresponse()
        resp.read()
        conn.close()
        return resp.status

    def run_test(self):
        node = self.nodes[0]
        self.log.info("No /rest/ path is served")
        for path in REST_PATHS:
            assert_equal(self.get_status(path), 404)
        # The RPC equivalent of /rest/chaininfo.json still answers.
        assert_equal(node.getblockchaininfo()["chain"], self.chain)

        self.log.info("rest=1 in the configuration file: the node starts and serves nothing")
        self.stop_node(0)
        conf_file = node.datadir_path / "quicksilver.conf"
        conf = conf_file.read_text(encoding="utf8")
        # Before the chain section, so the line is read as a plain rest=1.
        conf_file.write_text("rest=1\n" + conf, encoding="utf8")
        with node.assert_debug_log(["Ignoring unknown configuration value rest"]):
            self.start_node(0)
        for path in REST_PATHS:
            assert_equal(self.get_status(path), 404)
        self.stop_node(0)
        conf_file.write_text(conf, encoding="utf8")

        self.log.info("-rest on the command line is refused")
        node.assert_start_raises_init_error(["-rest"], "Error: Error parsing command line arguments: Invalid parameter -rest")


if __name__ == '__main__':
    RestRemovedTest(__file__).main()
