#!/usr/bin/env python3
# Copyright (c) 2014-present The Bitcoin Core developers
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Base class for RPC testing."""

import configparser
from enum import Enum
import argparse
import logging
import os
import platform
import pdb
import random
import shutil
import subprocess
import sys
import tempfile
import time

from .authproxy import JSONRPCException
from . import coverage
from .address import create_deterministic_address_shg1_p2wpkh
from .vault import MINIVAULT_SLHDSA_ADDRESS
from .p2p import NetworkThread
from . import blocktools
from .test_node import (
    PQ_PAYOUT_KEYS,
    TestNode,
    pq_fork_height_from_args,
    sets_pq_activation,
)
from .util import (
    resolve_binary_path,
    MAX_NODES,
    PortSeed,
    assert_equal,
    check_json_precision,
    find_vout_for_address,
    get_datadir_path,
    initialize_datadir,
    p2p_port,
    wait_until_helper_internal,
)


class TestStatus(Enum):
    PASSED = 1
    FAILED = 2
    SKIPPED = 3

TEST_EXIT_PASSED = 0
TEST_EXIT_FAILED = 1
TEST_EXIT_SKIPPED = 77

TMPDIR_PREFIX = "quicksilver_func_test_"
# F-726: the layout of the pre-mined cache. 2: blocks 76-100 and 176-199 pay the MiniVault's
# witness v2 address on a post-quantum chain (1 paid node 3's payout key).
CACHE_LAYOUT = 2


class SkipTest(Exception):
    """This exception is raised to skip a test"""

    def __init__(self, message):
        self.message = message


class QuicksilverTestMetaClass(type):
    """Metaclass for QuicksilverTestFramework.

    Ensures that any attempt to register a subclass of `QuicksilverTestFramework`
    adheres to a standard whereby the subclass overrides `set_test_params` and
    `run_test` but DOES NOT override either `__init__` or `main`. If any of
    those standards are violated, a ``TypeError`` is raised."""

    def __new__(cls, clsname, bases, dct):
        if not clsname == 'QuicksilverTestFramework':
            if not ('run_test' in dct and 'set_test_params' in dct):
                raise TypeError("QuicksilverTestFramework subclasses must override "
                                "'run_test' and 'set_test_params'")
            if '__init__' in dct or 'main' in dct:
                raise TypeError("QuicksilverTestFramework subclasses may not override "
                                "'__init__' or 'main'")

        return super().__new__(cls, clsname, bases, dct)


class QuicksilverTestFramework(metaclass=QuicksilverTestMetaClass):
    """Base class for a Quicksilver test script.

    Individual Quicksilver test scripts should subclass this class and override the set_test_params() and run_test() methods.

    Individual tests can also override the following methods to customize the test setup:

    - add_options()
    - setup_chain()
    - setup_network()
    - setup_nodes()

    The __init__() and main() methods should not be overridden.

    This class also contains various public and private helper methods."""

    def __init__(self, test_file) -> None:
        """Sets test framework defaults. Do not override this method. Instead, override the set_test_params() method"""
        self.chain: str = 'sandbox'
        self.setup_clean_chain: bool = False
        self.noban_tx_relay: bool = False
        self.nodes: list[TestNode] = []
        self.extra_args = None
        self.network_thread = None
        self.rpc_timeout = 60  # Wait for up to 60 seconds for the RPC server to respond
        self.supports_cli = True
        self.bind_to_localhost_only = True
        self.parse_args(test_file)
        self.default_vault_name = "default_vault"
        self.vault_data_filename = "vault.dat"
        # Optional list of vault names that can be set in set_test_params to
        # create and import keys to. If unset, default is len(nodes) *
        # [default_vault_name]. If vault names are None, vault creation is
        # skipped. If list is truncated, vault creation is skipped and keys
        # are not imported.
        self.vault_names = None
        # By default the vault is not required. Set to true by skip_if_no_vault().
        # When False, we ignore vault_names regardless of what it is.
        self._requires_vault = False
        # Disable ThreadOpenConnections by default, so that adding entries to
        # addrman will not result in automatic connections to them.
        self.disable_autoconnect = True
        # F-726: the sandbox post-quantum fork and secp256k1 sunset heights every node starts with,
        # passed as -testactivationheight=pqfork@<fork> and secpsunset@<sunset>. "never" passes
        # pqfork@never (the fork off). None, the default, passes nothing, so the chain default
        # holds (fork at 1, sunset at 2). A node whose extra_args set pqfork@ or secpsunset@ itself
        # is left alone.
        self.pq_activation = None
        self.set_test_params()
        self._check_pq_activation()
        assert self.vault_names is None or len(self.vault_names) <= self.num_nodes
        self.rpc_timeout = int(self.rpc_timeout * self.options.timeout_factor) # optionally, increase timeout by a factor

    def main(self):
        """Main function. This should not be overridden by the subclass test scripts."""

        assert hasattr(self, "num_nodes"), "Test must set self.num_nodes in set_test_params()"

        try:
            self.setup()
            if self.options.test_methods:
                self.run_test_methods()
            else:
                self.run_test()

        except SkipTest as e:
            self.log.warning("Test Skipped: %s" % e.message)
            self.success = TestStatus.SKIPPED
        except subprocess.CalledProcessError as e:
            self.log.exception(f"Called Process failed with stdout='{e.stdout}'; stderr='{e.stderr}';")
            self.success = TestStatus.FAILED
        except BaseException:
            self.log.exception("Unexpected exception")
            self.success = TestStatus.FAILED
        finally:
            exit_code = self.shutdown()
            sys.exit(exit_code)

    def run_test_methods(self):
        for method_name in self.options.test_methods:
            self.log.info(f"Attempting to execute method: {method_name}")
            method = getattr(self, method_name)
            method()
            self.log.info(f"Method '{method_name}' executed successfully.")

    def parse_args(self, test_file):
        parser = argparse.ArgumentParser(usage="%(prog)s [options]")
        parser.add_argument("--nocleanup", dest="nocleanup", default=False, action="store_true",
                            help="Leave quicksilver-daemons and test.* datadir on exit or error")
        parser.add_argument("--cachedir", dest="cachedir", default=os.path.abspath(os.path.dirname(test_file) + "/../cache"),
                            help="Directory for caching pregenerated datadirs (default: %(default)s)")
        parser.add_argument("--tmpdir", dest="tmpdir", help="Root directory for datadirs (must not exist)")
        parser.add_argument("-l", "--loglevel", dest="loglevel", default="INFO",
                            help="log events at this level and higher to the console. Can be set to DEBUG, INFO, WARNING, ERROR or CRITICAL. Passing --loglevel DEBUG will output all logs to console. Note that logs at all levels are always written to the test_framework.log file in the temporary test directory.")
        parser.add_argument("--tracerpc", dest="trace_rpc", default=False, action="store_true",
                            help="Print out all RPC calls as they are made")
        parser.add_argument("--portseed", dest="port_seed", default=os.getpid(), type=int,
                            help="The seed to use for assigning port numbers (default: current process id)")
        parser.add_argument("--coveragedir", dest="coveragedir",
                            help="Write tested RPC commands into this directory")
        parser.add_argument("--configfile", dest="configfile",
                            default=os.path.abspath(os.path.dirname(test_file) + "/../config.ini"),
                            help="Location of the test framework config file (default: %(default)s)")
        parser.add_argument("--pdbonfailure", dest="pdbonfailure", default=False, action="store_true",
                            help="Attach a python debugger if test fails")
        parser.add_argument("--usecli", dest="usecli", default=False, action="store_true",
                            help="use quicksilver-cli instead of RPC for all commands")
        parser.add_argument("--perf", dest="perf", default=False, action="store_true",
                            help="profile running nodes with perf for the duration of the test")
        parser.add_argument("--valgrind", dest="valgrind", default=False, action="store_true",
                            help="run nodes under the valgrind memory error detector: expect at least a ~10x slowdown. valgrind 3.14 or later required.")
        parser.add_argument("--randomseed", type=int,
                            help="set a random seed for deterministically reproducing a previous test run")
        parser.add_argument("--timeout-factor", dest="timeout_factor", type=float, help="adjust test timeouts by a factor. Setting it to 0 disables all timeouts")
        parser.add_argument("--v2transport", dest="v2transport", default=False, action="store_true",
                            help="use BIP324 v2 connections between all nodes by default")
        parser.add_argument("--v1transport", dest="v1transport", default=False, action="store_true",
                            help="Explicitly use v1 transport (can be used to overwrite global --v2transport option)")
        parser.add_argument("--test_methods", dest="test_methods", nargs='*',
                            help="Run specified test methods sequentially instead of the full test. Use only for methods that do not depend on any context set up in run_test or other methods.")

        self.add_options(parser)
        # Running TestShell in a Jupyter notebook causes an additional -f argument
        # To keep TestShell from failing with an "unrecognized argument" error, we add a dummy "-f" argument
        # source: https://stackoverflow.com/questions/48796169/how-to-fix-ipykernel-launcher-py-error-unrecognized-arguments-in-jupyter/56349168#56349168
        parser.add_argument("-f", "--fff", help="a dummy argument to fool ipython", default="1")
        self.options = parser.parse_args()
        if self.options.timeout_factor == 0:
            self.options.timeout_factor = 99999
        # Quicksilver: every spend grinds a per-tx proof of work, and since the per-transaction work pricing
        # flag day the work required scales with the transaction's serialized bytes. A
        # heavy script building large transactions can hold a core for minutes, so under
        # -j8 whichever script loses the CPU race exceeds the RPC timeout and fails --
        # a different one each run, which reads as flakiness rather than as the timeout
        # being wrong. Upstream's default of 1 assumes transactions are cheap to build.
        #
        # 12 is measured, not guessed: at 4, vault_send and vault_fundrawtransaction
        # fail even at -j2; at 12 they pass, vault_send in 99s against the 360s the
        # factor allows. Raising it costs nothing on a passing run, because the factor
        # scales limits rather than waits.
        self.options.timeout_factor = self.options.timeout_factor or (48 if self.options.valgrind else 12)

        config = configparser.ConfigParser()
        config.read_file(open(self.options.configfile))
        self.config = config
        if self.options.v1transport:
            self.options.v2transport=False

        if not getattr(self.options, "enable_vault", False):
            # Vault is not required by the test. Start nodes with -disablevault.
            self.options.enable_vault = False
        elif not self.is_sqlite_compiled():
            self.options.enable_vault = False

        PortSeed.n = self.options.port_seed

    def set_binary_paths(self):
        """Update self.options with the paths of all binaries from environment variables or their default values"""

        binaries = {
            "quicksilver-daemon": ("quicksilverdaemon", "QUICKSILVERDAEMON"),
            "quicksilver-cli": ("quicksilvercli", "QUICKSILVERCLI"),
            "quicksilver-vault": ("quicksilvervault", "QUICKSILVERVAULT"),
            "quicksilver-agent": ("quicksilveragent", "QUICKSILVERAGENT"),
        }
        for binary, [attribute_name, env_variable_name] in binaries.items():
            default_filename = resolve_binary_path(
                self.config["environment"]["BUILDDIR"],
                binary,
                self.config["environment"]["EXEEXT"],
            )
            setattr(self.options, attribute_name, os.getenv(env_variable_name, default=default_filename))

    def _check_pq_activation(self):
        pq = self.pq_activation
        if pq is None or pq == "never":
            return
        assert isinstance(pq, tuple) and len(pq) == 2 and isinstance(pq[0], int) and (pq[1] is None or isinstance(pq[1], int)), \
            f"pq_activation must be (fork, sunset), \"never\" or None, not {pq!r}"

    def pq_activation_args(self):
        """The -testactivationheight arguments self.pq_activation adds to each sandbox node (F-726)."""
        if self.chain != "sandbox" or self.pq_activation is None:
            return []
        if self.pq_activation == "never":
            return ["-testactivationheight=pqfork@never"]
        fork, sunset = self.pq_activation
        args = [f"-testactivationheight=pqfork@{fork}"]
        if sunset is not None:
            args.append(f"-testactivationheight=secpsunset@{sunset}")
        return args

    def harness_pq_fork_height(self):
        """The post-quantum fork height of this test's chain (None: off): node 0's own pqfork@ if its
        extra_args set one, else the harness's. blocktools uses it for the default subsidy."""
        if self.extra_args and self.extra_args[0] and sets_pq_activation(self.extra_args[0]):
            return pq_fork_height_from_args(self.extra_args[0], self.chain)
        return pq_fork_height_from_args(self.pq_activation_args(), self.chain)

    def setup(self):
        """Call this method to start up the test framework object with options set."""

        check_json_precision()
        blocktools.HARNESS_PQ_FORK_HEIGHT = self.harness_pq_fork_height()

        self.options.cachedir = os.path.abspath(self.options.cachedir)

        config = self.config

        self.set_binary_paths()

        os.environ['PATH'] = os.pathsep.join([
            os.path.join(config['environment']['BUILDDIR'], 'bin'),
            os.environ['PATH']
        ])

        # Set up temp directory and start logging
        if self.options.tmpdir:
            self.options.tmpdir = os.path.abspath(self.options.tmpdir)
            os.makedirs(self.options.tmpdir, exist_ok=False)
        else:
            self.options.tmpdir = tempfile.mkdtemp(prefix=TMPDIR_PREFIX)
        self._start_logging()

        # Seed the PRNG. Note that test runs are reproducible if and only if
        # a single thread accesses the PRNG. For more information, see
        # https://docs.python.org/3/library/random.html#notes-on-reproducibility.
        # The network thread shouldn't access random. If we need to change the
        # network thread to access randomness, it should instantiate its own
        # random.Random object.
        seed = self.options.randomseed

        if seed is None:
            seed = random.randrange(sys.maxsize)
        else:
            self.log.info("User supplied random seed {}".format(seed))

        random.seed(seed)
        self.log.info("PRNG seed is: {}".format(seed))

        self.log.debug('Setting up network thread')
        self.network_thread = NetworkThread()
        self.network_thread.start()

        if self.options.usecli:
            if not self.supports_cli:
                raise SkipTest("--usecli specified but test does not support using CLI")
            self.skip_if_no_cli()
        self.skip_test_if_missing_module()
        self.setup_chain()
        self.setup_network()

        self.success = TestStatus.PASSED

    def shutdown(self):
        """Call this method to shut down the test framework object."""

        if self.success == TestStatus.FAILED and self.options.pdbonfailure:
            print("Testcase failed. Attaching python debugger. Enter ? for help")
            pdb.set_trace()

        self.log.debug('Closing down network thread')
        self.network_thread.close()
        if self.success == TestStatus.FAILED:
            self.log.info("Not stopping nodes as test failed. The dangling processes will be cleaned up later.")
        else:
            self.log.info("Stopping nodes")
            if self.nodes:
                self.stop_nodes()

        # F-414: an F-265 capture goes to the node's debug.log and leaves the verdict alone.
        # Report it, and keep the datadir: it holds what the capture's line points into.
        f265_captures = self._f265_captures()
        for path, line in f265_captures:
            self.log.warning("F265-CAPTURE in %s: %s", path, line[:300])
        should_clean_up = (
            not self.options.nocleanup and
            self.success != TestStatus.FAILED and
            not self.options.perf and
            not f265_captures
        )
        if should_clean_up:
            self.log.info("Cleaning up {} on exit".format(self.options.tmpdir))
            cleanup_tree_on_exit = True
        elif self.options.perf:
            self.log.warning("Not cleaning up dir {} due to perf data".format(self.options.tmpdir))
            cleanup_tree_on_exit = False
        elif f265_captures and self.success != TestStatus.FAILED:
            self.log.warning("Not cleaning up dir {} due to an F-265 capture".format(self.options.tmpdir))
            cleanup_tree_on_exit = False
        else:
            self.log.warning("Not cleaning up dir {}".format(self.options.tmpdir))
            cleanup_tree_on_exit = False

        if self.success == TestStatus.PASSED:
            self.log.info("Tests successful")
            exit_code = TEST_EXIT_PASSED
        elif self.success == TestStatus.SKIPPED:
            self.log.info("Test skipped")
            exit_code = TEST_EXIT_SKIPPED
        else:
            self.log.error("Test failed. Test logging available at %s/test_framework.log", self.options.tmpdir)
            self.log.error("")
            self.log.error("Hint: Call {} '{}' to consolidate all logs".format(os.path.normpath(os.path.dirname(os.path.realpath(__file__)) + "/../combine_logs.py"), self.options.tmpdir))
            self.log.error("")
            self.log.error("If this failure happened unexpectedly or intermittently, please file a bug and provide a link or upload of the combined log.")
            self.log.error(self.config['environment']['CLIENT_BUGREPORT'])
            self.log.error("")
            exit_code = TEST_EXIT_FAILED
        # Logging.shutdown will not remove stream- and filehandlers, so we must
        # do it explicitly. Handlers are removed so the next test run can apply
        # different log handler settings.
        # See: https://docs.python.org/3/library/logging.html#logging.shutdown
        for h in list(self.log.handlers):
            h.flush()
            h.close()
            self.log.removeHandler(h)
        rpc_logger = logging.getLogger("QuicksilverRPC")
        for h in list(rpc_logger.handlers):
            h.flush()
            rpc_logger.removeHandler(h)
        if cleanup_tree_on_exit:
            shutil.rmtree(self.options.tmpdir)

        self.nodes.clear()
        return exit_code

    def _f265_captures(self):
        """Every F265-CAPTURE line in a node's debug.log, as (path, line)."""
        captures = []
        for node in self.nodes:
            try:
                with open(node.debug_log_path, encoding="utf-8", errors="replace") as f:
                    captures.extend((str(node.debug_log_path), line.rstrip("\n")) for line in f if "F265-CAPTURE" in line)
            except OSError:
                pass
        return captures

    # Methods to override in subclass test scripts.
    def set_test_params(self):
        """Tests must override this method to change default values for number of nodes, topology, etc"""
        raise NotImplementedError

    def add_options(self, parser):
        """Override this method to add command-line options to the test"""
        pass

    def skip_test_if_missing_module(self):
        """Override this method to skip a test if a module is not compiled"""
        pass

    def setup_chain(self):
        """Override this method to customize blockchain setup"""
        self.log.info("Initializing test directory " + self.options.tmpdir)
        if self.setup_clean_chain:
            self._initialize_chain_clean()
        else:
            self._initialize_chain()

    def setup_network(self):
        """Override this method to customize test network topology"""
        self.setup_nodes()

        # Connect the nodes as a "chain".  This allows us
        # to split the network between nodes 1 and 2 to get
        # two halves that can work on competing chains.
        #
        # Topology looks like this:
        # node0 <-- node1 <-- node2 <-- node3
        #
        # If all nodes are in IBD (clean chain from genesis), node0 is assumed to be the source of blocks (miner). To
        # ensure block propagation, all nodes will establish outgoing connections toward node0.
        # See fPreferredDownload in net_processing.
        #
        # If further outbound connections are needed, they can be added at the beginning of the test with e.g.
        # self.connect_nodes(1, 2)
        for i in range(self.num_nodes - 1):
            self.connect_nodes(i + 1, i)
        self.sync_all()

    def setup_nodes(self):
        """Override this method to customize test node setup"""
        self.add_nodes(self.num_nodes, self.extra_args)
        self.start_nodes()
        if self._requires_vault:
            self.import_deterministic_coinbase_privkeys()
        if not self.setup_clean_chain:
            for n in self.nodes:
                assert_equal(n.getblockchaininfo()["blocks"], 199)
            # To ensure that all nodes are out of IBD, the most recent block
            # must have a timestamp not too old (see IsInitialBlockDownload()).
            self.log.debug('Generate a block with current time')
            block_hash = self.generate(self.nodes[0], 1, sync_fun=self.no_op)[0]
            block = self.nodes[0].getblock(blockhash=block_hash, verbosity=0)
            for n in self.nodes:
                n.submitblock(block)
                chain_info = n.getblockchaininfo()
                assert_equal(chain_info["blocks"], 200)
                assert_equal(chain_info["initialblockdownload"], False)

    def import_deterministic_coinbase_privkeys(self):
        for i in range(self.num_nodes):
            self.init_vault(node=i)

    def init_vault(self, *, node):
        vault_name = self.default_vault_name if self.vault_names is None else self.vault_names[node] if node < len(self.vault_names) else False
        if vault_name is not False:
            n = self.nodes[node]
            if vault_name is not None:
                n.createvault(vault_name=vault_name, load_on_startup=True)
            # F-726: the coinbase key generate() pays. On a chain post-quantum from block 1 the slhdsa
            # payout key; with the fork off, or at a later height, the legacy key alone. A test with a
            # later fork mines its own addresses across it, and counts the vault's descriptors as
            # they were before the fork, so the payout descriptor is not imported there.
            fork = n.pq_fork_height
            if fork is None or fork > 1:
                n.importprivkey(privkey=n.get_deterministic_priv_key().key, label='coinbase', rescan=True)
            else:
                res = n.importdescriptors([{'desc': n.get_deterministic_pq_key().descriptor, 'timestamp': 0, 'label': 'coinbase'}])
                if not res[0]['success']:
                    raise JSONRPCException(res[0]['error'])

    # Only enables vault support when the module is available
    def enable_vault_if_possible(self):
        self._requires_vault = self.is_vault_compiled()

    def run_test(self):
        """Tests must override this method to define test logic"""
        raise NotImplementedError

    # Public helper methods. These can be accessed by the subclass test scripts.

    def add_vault_options(self, parser):
        parser.set_defaults(enable_vault=True)

    def add_nodes(self, num_nodes: int, extra_args=None, *, rpchost=None, binary=None, binary_cli=None):
        """Instantiate TestNode objects.

        Should only be called once after the nodes have been specified in
        set_test_params()."""
        if self.bind_to_localhost_only:
            extra_confs = [["bind=127.0.0.1"]] * num_nodes
        else:
            extra_confs = [[]] * num_nodes
        if extra_args is None:
            extra_args = [[]] * num_nodes
        # Whitelist peers to speed up tx relay / relaypool sync. Don't use it if testing tx relay or timing.
        if self.noban_tx_relay:
            for i in range(len(extra_args)):
                extra_args[i] = extra_args[i] + ["-whitelist=noban,in,out@127.0.0.1"]
        if binary is None:
            binary = [self.options.quicksilverdaemon] * num_nodes
        if binary_cli is None:
            binary_cli = [self.options.quicksilvercli] * num_nodes
        assert_equal(len(extra_confs), num_nodes)
        assert_equal(len(extra_args), num_nodes)
        assert_equal(len(binary), num_nodes)
        assert_equal(len(binary_cli), num_nodes)
        for i in range(num_nodes):
            args = list(extra_args[i])
            test_node_i = TestNode(
                i,
                get_datadir_path(self.options.tmpdir, i),
                chain=self.chain,
                rpchost=rpchost,
                timewait=self.rpc_timeout,
                timeout_factor=self.options.timeout_factor,
                quicksilverdaemon=binary[i],
                quicksilver_cli=binary_cli[i],
                coverage_dir=self.options.coveragedir,
                cwd=self.options.tmpdir,
                extra_conf=extra_confs[i],
                extra_args=args,
                use_cli=self.options.usecli,
                start_perf=self.options.perf,
                use_valgrind=self.options.valgrind,
                enable_vault=self.options.enable_vault,
                v2transport=self.options.v2transport,
                pq_activation_args=self.pq_activation_args(),
            )
            self.nodes.append(test_node_i)

    def start_node(self, i, *args, **kwargs):
        """Start a quicksilver-daemon"""

        node = self.nodes[i]

        node.start(*args, **kwargs)
        node.wait_for_rpc_connection()

        if self.options.coveragedir is not None:
            coverage.write_all_rpc_commands(self.options.coveragedir, node.rpc)

    def start_nodes(self, extra_args=None, *args, **kwargs):
        """Start multiple quicksilver-daemons"""

        if extra_args is None:
            extra_args = [None] * self.num_nodes
        assert_equal(len(extra_args), self.num_nodes)
        for i, node in enumerate(self.nodes):
            node.start(extra_args[i], *args, **kwargs)
        for node in self.nodes:
            node.wait_for_rpc_connection()

        if self.options.coveragedir is not None:
            for node in self.nodes:
                coverage.write_all_rpc_commands(self.options.coveragedir, node.rpc)

    def stop_node(self, i, expected_stderr='', wait=0):
        """Stop a quicksilver-daemon test node"""
        self.nodes[i].stop_node(expected_stderr, wait=wait)

    def stop_nodes(self, wait=0):
        """Stop multiple quicksilver-daemon test nodes"""
        for node in self.nodes:
            # Issue RPC to stop nodes
            node.stop_node(wait=wait, wait_until_stopped=False)

        for node in self.nodes:
            # Wait for nodes to stop
            node.wait_until_stopped()

    def restart_node(self, i, extra_args=None, clear_addrman=False):
        """Stop and start a test node"""
        self.stop_node(i)
        if clear_addrman:
            peers_dat = self.nodes[i].chain_path / "peers.dat"
            os.remove(peers_dat)
            with self.nodes[i].assert_debug_log(expected_msgs=[f'Creating peers.dat because the file was not found ("{peers_dat}")']):
                self.start_node(i, extra_args)
        else:
            self.start_node(i, extra_args)

    def wait_for_node_exit(self, i, timeout):
        self.nodes[i].process.wait(timeout)

    def connect_nodes(self, a, b, *, peer_advertises_v2=None, wait_for_connect: bool = True):
        """
        Kwargs:
            wait_for_connect: if True, block until the nodes are verified as connected. You might
                want to disable this when using -stopatheight with one of the connected nodes,
                since there will be a race between the actual connection and performing
                the assertions before one node shuts down.
        """
        from_connection = self.nodes[a]
        to_connection = self.nodes[b]
        ip_port = "127.0.0.1:" + str(p2p_port(b))

        if peer_advertises_v2 is None:
            peer_advertises_v2 = from_connection.use_v2transport

        from_connection.addnode(node=ip_port, command="onetry", v2transport=peer_advertises_v2)

        if not wait_for_connect:
            return

        # Use subversion as peer id. Test nodes have their node number appended to the user agent string
        from_connection_subver = from_connection.getnetworkinfo()['subversion']
        to_connection_subver = to_connection.getnetworkinfo()['subversion']

        def find_conn(node, peer_subversion, inbound):
            return next(filter(lambda peer: peer['subver'] == peer_subversion and peer['inbound'] == inbound, node.getpeerinfo()), None)

        self.wait_until(lambda: find_conn(from_connection, to_connection_subver, inbound=False) is not None)
        self.wait_until(lambda: find_conn(to_connection, from_connection_subver, inbound=True) is not None)

        def check_bytesrecv(peer, msg_type, min_bytes_recv):
            assert peer is not None, "Error: peer disconnected"
            return peer['bytesrecv_per_msg'].pop(msg_type, 0) >= min_bytes_recv

        # Poll until version handshake (fSuccessfullyConnected) is complete to
        # avoid race conditions, because some message types are blocked from
        # being sent or received before fSuccessfullyConnected.
        #
        # As the flag fSuccessfullyConnected is not exposed, check it by
        # waiting for a pong, which can only happen after the flag was set.
        self.wait_until(lambda: check_bytesrecv(find_conn(from_connection, to_connection_subver, inbound=False), 'pong', 29))
        self.wait_until(lambda: check_bytesrecv(find_conn(to_connection, from_connection_subver, inbound=True), 'pong', 29))

    def disconnect_nodes(self, a, b):
        def disconnect_nodes_helper(node_a, node_b):
            def get_peer_ids(from_connection, node_num):
                result = []
                for peer in from_connection.getpeerinfo():
                    if "testnode{}".format(node_num) in peer['subver']:
                        result.append(peer['id'])
                return result

            peer_ids = get_peer_ids(node_a, node_b.index)
            if not peer_ids:
                self.log.warning("disconnect_nodes: {} and {} were not connected".format(
                    node_a.index,
                    node_b.index,
                ))
                return
            for peer_id in peer_ids:
                try:
                    node_a.disconnectnode(nodeid=peer_id)
                except JSONRPCException as e:
                    # If this node is disconnected between calculating the peer id
                    # and issuing the disconnect, don't worry about it.
                    # This avoids a race condition if we're mass-disconnecting peers.
                    if e.error['code'] != -29:  # RPC_CLIENT_NODE_NOT_CONNECTED
                        raise

            # wait to disconnect
            self.wait_until(lambda: not get_peer_ids(node_a, node_b.index), timeout=5)
            self.wait_until(lambda: not get_peer_ids(node_b, node_a.index), timeout=5)

        disconnect_nodes_helper(self.nodes[a], self.nodes[b])

    def split_network(self):
        """
        Split the network of four nodes into nodes 0/1 and 2/3.
        """
        self.disconnect_nodes(1, 2)
        self.sync_all(self.nodes[:2])
        self.sync_all(self.nodes[2:])

    def join_network(self):
        """
        Join the (previously split) network halves together.
        """
        self.connect_nodes(1, 2)
        self.sync_all()

    def no_op(self):
        pass

    def generate(self, generator, *args, sync_fun=None, **kwargs):
        blocks = generator.generate(*args, called_by_framework=True, **kwargs)
        sync_fun() if sync_fun else self.sync_all()
        return blocks

    def generateblock(self, generator, *args, sync_fun=None, **kwargs):
        blocks = generator.generateblock(*args, called_by_framework=True, **kwargs)
        sync_fun() if sync_fun else self.sync_all()
        return blocks

    def generatetoaddress(self, generator, *args, sync_fun=None, **kwargs):
        blocks = generator.generatetoaddress(*args, called_by_framework=True, **kwargs)
        sync_fun() if sync_fun else self.sync_all()
        return blocks

    def generatetodescriptor(self, generator, *args, sync_fun=None, **kwargs):
        blocks = generator.generatetodescriptor(*args, called_by_framework=True, **kwargs)
        sync_fun() if sync_fun else self.sync_all()
        return blocks

    def mine_outpoints(self, node, *, outputs, vault=None, sync_fun=None):
        """Like create_outpoints, for targets the vault no longer pays and the relay pool no longer
        takes (P2SH, P2WSH, Taproot and the like, F-677): the transaction is built from one of the
        node vault's (or the given vault's) confirmed coins, signed, and mined directly in a new block.
        The node needs -txpownocycle=1. Returns the outpoints as create_outpoints does."""
        from decimal import Decimal
        from .txpow import prove_raw_tx_pow
        assert all(len(output.keys()) == 1 for output in outputs)
        total = sum(Decimal(str(list(output.values())[0])) for output in outputs)
        vault = vault or node
        coin = max(vault.listunspent(), key=lambda u: u["amount"])
        assert coin["amount"] > total
        change = vault.getrawchangeaddress()
        raw = node.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}],
                                        outputs + [{change: coin["amount"] - total}])
        signed = vault.signrawtransactionwithvault(raw)
        assert signed["complete"]
        tx_hex = prove_raw_tx_pow(signed["hex"], node)
        txid = node.decoderawtransaction(tx_hex)["txid"]
        self.generateblock(node, output=change, transactions=[tx_hex], sync_fun=sync_fun)
        return [{"txid": txid, "vout": vout} for vout in range(len(outputs))]  # createrawtransaction keeps the order

    def create_outpoints(self, node, *, outputs):
        """Send funds to a given list of `{address: amount}` targets using the quicksilver-daemon
        vault and return the corresponding outpoints as a list of dictionaries
        `[{"txid": txid, "vout": vout1}, {"txid": txid, "vout": vout2}, ...]`.
        The result can be used to specify inputs for RPCs like `createrawtransaction`,
        `createpsqt`, `lockunspent` etc."""
        assert all(len(output.keys()) == 1 for output in outputs)
        send_res = node.send(outputs)
        assert send_res["complete"]
        utxos = []
        for output in outputs:
            address = list(output.keys())[0]
            vout = find_vout_for_address(node, send_res["txid"], address)
            utxos.append({"txid": send_res["txid"], "vout": vout})
        return utxos

    def sync_blocks(self, nodes=None, wait=1, timeout=60):
        """
        Wait until everybody has the same tip.
        sync_blocks needs to be called with an rpc_connections set that has least
        one node already synced to the latest, stable tip, otherwise there's a
        chance it might return before all nodes are stably synced.
        """
        rpc_connections = nodes or self.nodes
        timeout = int(timeout * self.options.timeout_factor)
        stop_time = time.time() + timeout
        while time.time() <= stop_time:
            best_hash = [x.getbestblockhash() for x in rpc_connections]
            if best_hash.count(best_hash[0]) == len(rpc_connections):
                return
            # Check that each peer has at least one connection
            assert (all([len(x.getpeerinfo()) for x in rpc_connections]))
            time.sleep(wait)
        raise AssertionError("Block sync timed out after {}s:{}".format(
            timeout,
            "".join("\n  {!r}".format(b) for b in best_hash),
        ))

    def sync_relaypools(self, nodes=None, wait=1, timeout=60, flush_scheduler=True):
        """
        Wait until everybody has the same transactions in their memory
        pools
        """
        rpc_connections = nodes or self.nodes
        timeout = int(timeout * self.options.timeout_factor)
        stop_time = time.time() + timeout
        while time.time() <= stop_time:
            pool = [set(r.getrawrelaypool()) for r in rpc_connections]
            if pool.count(pool[0]) == len(rpc_connections):
                if flush_scheduler:
                    for r in rpc_connections:
                        r.syncwithvalidationinterfacequeue()
                return
            # Check that each peer has at least one connection
            assert (all([len(x.getpeerinfo()) for x in rpc_connections]))
            time.sleep(wait)
        raise AssertionError("RelayPool sync timed out after {}s:{}".format(
            timeout,
            "".join("\n  {!r}".format(m) for m in pool),
        ))

    def sync_all(self, nodes=None):
        self.sync_blocks(nodes)
        self.sync_relaypools(nodes)

    def wait_until(self, test_function, timeout=60, check_interval=0.05):
        return wait_until_helper_internal(test_function, timeout=timeout, timeout_factor=self.options.timeout_factor, check_interval=check_interval)

    # Private helper methods. These should not be accessed by the subclass test scripts.

    def _start_logging(self):
        # Add logger and logging handlers
        self.log = logging.getLogger('TestFramework')
        self.log.setLevel(logging.DEBUG)
        # Create file handler to log all messages
        fh = logging.FileHandler(self.options.tmpdir + '/test_framework.log', encoding='utf-8')
        fh.setLevel(logging.DEBUG)
        # Create console handler to log messages to stderr. By default this logs only error messages, but can be configured with --loglevel.
        ch = logging.StreamHandler(sys.stdout)
        # User can provide log level as a number or string (eg DEBUG). loglevel was caught as a string, so try to convert it to an int
        ll = int(self.options.loglevel) if self.options.loglevel.isdigit() else self.options.loglevel.upper()
        ch.setLevel(ll)
        # Format logs the same as quicksilver-daemon's debug.log with microprecision (so log files can be concatenated and sorted)
        formatter = logging.Formatter(fmt='%(asctime)s.%(msecs)03d000Z %(name)s (%(levelname)s): %(message)s', datefmt='%Y-%m-%dT%H:%M:%S')
        formatter.converter = time.gmtime
        fh.setFormatter(formatter)
        ch.setFormatter(formatter)
        # add the handlers to the logger
        self.log.addHandler(fh)
        self.log.addHandler(ch)

        if self.options.trace_rpc:
            rpc_logger = logging.getLogger("QuicksilverRPC")
            rpc_logger.setLevel(logging.DEBUG)
            rpc_handler = logging.StreamHandler(sys.stdout)
            rpc_handler.setLevel(logging.DEBUG)
            rpc_logger.addHandler(rpc_handler)

    def _cache_key(self):
        """The cache directory of this test's post-quantum heights (F-726): chains with other
        heights differ from block 1, so each gets its own 199-block cache. CACHE_LAYOUT names what
        the cache pays, so a cache built by an older framework is not reused."""
        if self.chain != "sandbox" or self.pq_activation is None:
            key = "pq-chain-default"
        elif self.pq_activation == "never":
            key = "pq-never"
        else:
            fork, sunset = self.pq_activation
            key = f"pq-{fork}-{sunset}"
        return f"{key}-l{CACHE_LAYOUT}"

    def _initialize_chain(self):
        """Initialize a pre-mined blockchain for use by the test.

        Create a cache of a 199-block-long chain
        Afterward, create num_nodes copies from the cache."""

        CACHE_NODE_ID = 0  # Use node 0 to create the cache for all other nodes
        cache_dir = os.path.join(self.options.cachedir, self._cache_key())
        cache_node_dir = get_datadir_path(cache_dir, CACHE_NODE_ID)
        assert self.num_nodes <= MAX_NODES

        if not os.path.isdir(cache_node_dir):
            # Build in a private directory and move it into place, so that tests running in
            # parallel which need the same cache never see a half-built one.
            os.makedirs(self.options.cachedir, exist_ok=True)
            build_dir = tempfile.mkdtemp(prefix=self._cache_key() + ".building-", dir=self.options.cachedir)
            build_node_dir = get_datadir_path(build_dir, CACHE_NODE_ID)
            self.log.debug("Creating cache directory {}".format(cache_dir))

            initialize_datadir(build_dir, CACHE_NODE_ID, self.chain, self.disable_autoconnect)
            self.nodes.append(
                TestNode(
                    CACHE_NODE_ID,
                    build_node_dir,
                    chain=self.chain,
                    extra_conf=["bind=127.0.0.1"],
                    extra_args=['-disablevault'],
                    rpchost=None,
                    timewait=self.rpc_timeout,
                    timeout_factor=self.options.timeout_factor,
                    quicksilverdaemon=self.options.quicksilverdaemon,
                    quicksilver_cli=self.options.quicksilvercli,
                    coverage_dir=None,
                    cwd=self.options.tmpdir,
                    enable_vault=self.options.enable_vault,
                    pq_activation_args=self.pq_activation_args(),
                ))
            self.start_node(CACHE_NODE_ID)
            cache_node = self.nodes[CACHE_NODE_ID]

            # Wait for RPC connections to be ready
            cache_node.wait_for_rpc_connection()

            # Set a time in the past, so that blocks don't end up in the future
            cache_node.setmocktime(cache_node.getblockheader(cache_node.getbestblockhash())['time'])

            # Create a 199-block-long chain; each of the 3 first nodes
            # gets 25 mature blocks and 25 immature.
            # The 4th address gets 25 mature and only 24 immature blocks so that the very last
            # block in the cache does not age too much (have an old tip age).
            # This is needed so that we are out of IBD when the test starts,
            # see the tip age check in IsInitialBlockDownload().
            # F-726: from the post-quantum fork a coinbase may pay only witness v2 (D8), so those
            # blocks pay the first four slhdsa payout keys; blocks before it pay the legacy keys.
            # The fourth address is the MiniVault's default one, of the mode it takes on that chain.
            legacy_addresses = [k.address for k in TestNode.PRIV_KEYS][:3] + [create_deterministic_address_shg1_p2wpkh()[0]]
            pq_addresses = [k.address for k in PQ_PAYOUT_KEYS][:3] + [MINIVAULT_SLHDSA_ADDRESS]
            assert_equal(len(legacy_addresses), 4)
            for i in range(8):
                nblocks = 25 if i != 7 else 24
                addresses = pq_addresses if cache_node.pq_payout_due(nblocks) else legacy_addresses
                self.generatetoaddress(
                    cache_node,
                    nblocks=nblocks,
                    address=addresses[i % len(addresses)],
                )

            assert_equal(cache_node.getblockchaininfo()["blocks"], 199)

            # Shut it down, and clean up cache directories:
            self.stop_nodes()
            self.nodes = []

            def cache_path(*paths):
                return os.path.join(build_node_dir, self.chain, *paths)

            os.rmdir(cache_path('vaults'))  # Remove empty vaults dir
            for entry in os.listdir(cache_path()):
                if entry not in ['chainstate', 'blocks', 'indexes']:  # Only indexes, chainstate and blocks folders
                    os.remove(cache_path(entry))
            try:
                os.rename(build_dir, cache_dir)
            except OSError:
                # Another test built the same cache first: use that one.
                assert os.path.isdir(cache_node_dir), f"cache {cache_dir} could not be moved into place"
                shutil.rmtree(build_dir)

        for i in range(self.num_nodes):
            self.log.debug("Copy cache directory {} to node {}".format(cache_node_dir, i))
            to_dir = get_datadir_path(self.options.tmpdir, i)
            shutil.copytree(cache_node_dir, to_dir)
            initialize_datadir(self.options.tmpdir, i, self.chain, self.disable_autoconnect)  # Overwrite port/rpcport in quicksilver.conf

    def _initialize_chain_clean(self):
        """Initialize empty blockchain for use by the test.

        Create an empty blockchain and num_nodes vaults.
        Useful if a test case wants complete control over initialization."""
        for i in range(self.num_nodes):
            initialize_datadir(self.options.tmpdir, i, self.chain, self.disable_autoconnect)

    def skip_if_no_py3_zmq(self):
        """Attempt to import the zmq package and skip the test if the import fails."""
        try:
            import zmq  # noqa
        except ImportError:
            raise SkipTest("python3-zmq module not available.")

    def skip_if_no_py_sqlite3(self):
        """Attempt to import the sqlite3 package and skip the test if the import fails."""
        try:
            import sqlite3  # noqa
        except ImportError:
            raise SkipTest("sqlite3 module not available.")

    def skip_if_no_python_bcc(self):
        """Attempt to import the bcc package and skip the tests if the import fails."""
        try:
            import bcc  # type: ignore[import] # noqa: F401
        except ImportError:
            raise SkipTest("bcc python module not available")

    def skip_if_no_quicksilverdaemon_tracepoints(self):
        """Skip the running test if quicksilver-daemon has not been compiled with USDT tracepoint support."""
        if not self.is_usdt_compiled():
            raise SkipTest("quicksilver-daemon has not been built with USDT tracepoints enabled.")

    def skip_if_no_bpf_permissions(self):
        """Skip the running test if we don't have permissions to do BPF syscalls and load BPF maps."""
        # check for 'root' permissions
        if os.geteuid() != 0:
            raise SkipTest("no permissions to use BPF (please review the tests carefully before running them with higher privileges)")

    def skip_if_platform_not_linux(self):
        """Skip the running test if we are not on a Linux platform"""
        if platform.system() != "Linux":
            raise SkipTest("not on a Linux system")

    def skip_if_platform_not_posix(self):
        """Skip the running test if we are not on a POSIX platform"""
        if os.name != 'posix':
            raise SkipTest("not on a POSIX system")

    def skip_if_no_quicksilverdaemon_zmq(self):
        """Skip the running test if quicksilver-daemon has not been compiled with zmq support."""
        if not self.is_zmq_compiled():
            # Name the option: WITH_ZMQ defaults to OFF, so this script silently did
            # not run for a long time, and four real bugs sat behind that silence.
            # A gate record should say why a stage produced nothing.
            raise SkipTest("quicksilver-daemon was built without ZMQ; configure with -DWITH_ZMQ=ON to run this test.")

    def skip_if_no_vault(self):
        """Skip the running test if vault has not been compiled."""
        self._requires_vault = True
        if not self.is_vault_compiled():
            raise SkipTest("vault has not been compiled.")
        self.skip_if_no_sqlite()

    def skip_if_no_sqlite(self):
        """Skip the running test if sqlite has not been compiled."""
        if not self.is_sqlite_compiled():
            raise SkipTest("sqlite has not been compiled.")

    def skip_if_no_vault_tool(self):
        """Skip the running test if quicksilver-vault has not been compiled."""
        if not self.is_vault_tool_compiled():
            raise SkipTest("quicksilver-vault has not been compiled")

    def skip_if_no_cli(self):
        """Skip the running test if quicksilver-cli has not been compiled."""
        if not self.is_cli_compiled():
            raise SkipTest("quicksilver-cli has not been compiled.")

    def skip_if_no_agent(self):
        """Skip the running test if quicksilver-agent has not been compiled."""
        if not self.is_agent_compiled():
            raise SkipTest("quicksilver-agent has not been compiled.")

    def is_cli_compiled(self):
        """Checks whether quicksilver-cli was compiled."""
        return self.config["components"].getboolean("ENABLE_CLI")

    def is_agent_compiled(self):
        """Checks whether quicksilver-agent was compiled."""
        return self.config["components"].getboolean("ENABLE_AGENT")

    def is_vault_compiled(self):
        """Checks whether the vault module was compiled."""
        return self.config["components"].getboolean("ENABLE_VAULT")

    def is_specified_vault_compiled(self):
        """Checks whether vault support was compiled."""
        return self.is_sqlite_compiled()

    def is_vault_tool_compiled(self):
        """Checks whether quicksilver-vault was compiled."""
        return self.config["components"].getboolean("ENABLE_VAULT_TOOL")

    def is_zmq_compiled(self):
        """Checks whether the zmq module was compiled."""
        return self.config["components"].getboolean("ENABLE_ZMQ")

    def is_usdt_compiled(self):
        """Checks whether the USDT tracepoints were compiled."""
        return self.config["components"].getboolean("ENABLE_USDT_TRACEPOINTS")

    def is_sqlite_compiled(self):
        """Checks whether the vault module was compiled with Sqlite support."""
        return self.config["components"].getboolean("USE_SQLITE")

    def has_blockfile(self, node, filenum: str):
        return (node.blocks_path/ f"blk{filenum}.dat").is_file()
