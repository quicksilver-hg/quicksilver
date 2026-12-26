#!/usr/bin/env python3
# Copyright (c) 2017-2022 The Bitcoin Core developers
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Class for quicksilver-daemon node under test"""

import contextlib
import decimal
import errno
from enum import Enum
import http.client
import json
import logging
import os
import platform
import re
import subprocess
import tempfile
import time
import unittest
import urllib.parse
import collections
import shlex
import sys
from pathlib import Path

from .authproxy import (
    JSONRPCException,
    serialization_fallback,
)
from .descriptors import descsum_create
from .messages import NODE_P2P_V2
from .p2p import P2P_SERVICES, P2P_SUBVERSION
from .util import (
    MAX_NODES,
    assert_equal,
    append_config,
    delete_cookie_file,
    get_auth_cookie,
    get_rpc_proxy,
    rpc_url,
    wait_until_helper_internal,
    p2p_port,
    tor_port,
)

QUICKSILVERDAEMON_PROC_WAIT_TIMEOUT = 60
# The size of the blocks xor key
# from InitBlocksdirXorKey::xor_key.size()
NUM_XOR_BYTES = 8
# The null blocks key (all 0s)
NULL_BLK_XOR_KEY = bytes([0] * NUM_XOR_BYTES)
QUICKSILVER_PID_FILENAME_DEFAULT = "quicksilver.pid"


class FailedToStartError(Exception):
    """Raised when a node fails to start correctly."""


class ErrorMatch(Enum):
    FULL_TEXT = 1
    FULL_REGEX = 2
    PARTIAL_REGEX = 3


# F-726: the post-quantum fork heights the harness passes, and how to read them back from arguments.
# Chain defaults: sandbox and publictest fork at 1 (sunset at 2); main forks at 27,000.
CHAIN_DEFAULT_PQ_FORK_HEIGHT = {"sandbox": 1, "publictest": 1, "main": 27000}
PQ_ACTIVATION_PREFIXES = ("-testactivationheight=pqfork@", "-testactivationheight=secpsunset@")


def sets_pq_activation(args):
    """True if args set the post-quantum fork or the secp256k1 sunset (only those two names count)."""
    return any(str(a).startswith(PQ_ACTIVATION_PREFIXES) for a in args)


def pq_fork_height_from_args(args, chain):
    """The post-quantum fork height a node started with args has: None when the fork is off."""
    fork = CHAIN_DEFAULT_PQ_FORK_HEIGHT.get(chain)
    if chain != "sandbox":
        return fork  # publictest and main ignore -testactivationheight
    for a in args:
        a = str(a)
        if a.startswith(PQ_ACTIVATION_PREFIXES[0]):
            value = a[len(PQ_ACTIVATION_PREFIXES[0]):]
            fork = None if value == "never" else int(value)
    return fork


PQKey = collections.namedtuple('PQKey', ['seed48', 'address', 'descriptor'])


def _make_pq_key(seed48, address):
    return PQKey(seed48, address, descsum_create(f"slh({seed48})"))


# F-726: deterministic SLH-DSA payout keys, one per node, for chains past the post-quantum fork.
# seed48 is the 48-byte key-generation seed in hex: seed i is SHA384(b"quicksilver test payout key %d" % i).
# address is the witness v2 address of its public key; descriptor is the private slh(seed48) descriptor.
PQ_PAYOUT_KEYS = [
    _make_pq_key('5244232e091846f90d7e9d00859a3400ae3bb5b150197ed1cc56dcb8c8ff7f457043f579164bdd206f935ea656f48be3', 'shg1zwppl27gkf0wjqmunt6n9daytuvcj94rnndfqgc86y905urfyx52sh6epp0'),
    _make_pq_key('2fd11481f13b6389a7ce4d5990868b1f636fe82bfb204ee5f409c9c031219e98aa194aa5795fdaa1aa9a7c8de549c1df', 'shg1z4gv54ftetld2r2560jx72jwpm7zhw4nv4x3a0t9535uygn9cum6salyq77'),
    _make_pq_key('350feef3b741f3c197310ef3195c5e6117e436799d913c3ba79ab04c21f26c3084018ad0342d0d1cd23515630ebc4ae4', 'shg1zssqc45p595x3e534z43sa0z2ujjdxfyevmzqntygsfmw53aq7unq7ag4j5'),
    _make_pq_key('b03eb1e296ce72518e4ad80884a4f05397b1fd8c6d9c31b8c74c90eb63b6c67cc69401aee0e27f9a0122f2e746a785ee', 'shg1zc62qrthqufle5qfz7tn5dfu9amt56n8gcga0pr3ffqhn7dq38gpq989fwk'),
    _make_pq_key('b918bd2ae28b76f745c3d3ef3302be35b5547ccd9805fc9b809a291378d7b1a4d8e96527ccff0d3b468b9be94bd77b84', 'shg1zmr5k2f7vluxnk35tn055h4mms3k63xghgtfe5d7geernzl0qc7lqc8x2jt'),
    _make_pq_key('ad7a2e72c0410fc0c27570617c373832d950c404c45da0efd364571a6c214b36fb992d8b5ba2c5c62776c120fbae56e8', 'shg1zlwvjmz6m5tzuvfmkcys0htjkaqpgtkkt4t6ksnvdug69aue0ljnsqau6fv'),
    _make_pq_key('d6d1b868989bc2459da07dea4f8bafcb661e0f6e688dee5f4beb188ea1cf33d0e90af12a4e6240ab06e2bc8760a14bfc', 'shg1zay90z2jwvfq2kphzhjrkpg2tlnc63vst77p8c9agyjvyhcr453hs5mcr5l'),
    _make_pq_key('425669019ea4237989cb7fea715481691018cd1bb88afa1aeb0e44472edc90f00833eb9bb11e73093825f20cc2a68648', 'shg1zpqe7hxa3reesjwp97gxv9f5xfqvef3jma6d0kmp5pg9g0vld3fdql7q065'),
    _make_pq_key('fc0085a5cfdd13595569198fd03cc6a9eaf592635c8907751919d1e6754a1e177fb5cdbc8499ffc80eebb71c22a505d2', 'shg1z076um0yyn8lusrhtkuwz9fg96gge0nyelrsl3ymhuan3fm6rnw4qfxycd0'),
    _make_pq_key('dd96afbbfb2686016b1bba4c111acc35cca5e6a056899f3b4eed3cad21527df55790ed269b193e62859a58abb8f73690', 'shg1z27gw6f5mrylx9pv6tz4m3aekjzntynm06vv2yehtk8t4ps3lcr7swtffnh'),
    _make_pq_key('eed7827e66fef0671d6deb502e1f6bc189c577297a3a65cab6d9a44d9b386e32d237ad826525065ab8ef79d3404bf3c7', 'shg1z6gm6mqn9y5r94w8008f5qjlncu5zlqsl23xd6z4kdyywm657vh6qrm8u7m'),
    _make_pq_key('98fddef38d18a33e93279bcfcf0062df0d8b1b86e3d791e454edff729027ae0b1421a96f11c45cb5dd64a4593e4ce507', 'shg1zzss6jmc3c3wtthty53vnun89quep894ld448dm82tdcf5k966rls3zhkqa'),
]


class TestNode():
    """A class for representing a quicksilver-daemon node under test.

    This class contains:

    - state about the node (whether it's running, etc)
    - a Python subprocess.Popen object representing the running process
    - an RPC connection to the node
    - one or more P2P connections to the node


    To make things easier for the test writer, any unrecognised messages will
    be dispatched to the RPC connection."""

    def __init__(self, i, datadir_path, *, chain, rpchost, timewait, timeout_factor, quicksilverdaemon, quicksilver_cli, coverage_dir, cwd, extra_conf=None, extra_args=None, use_cli=False, start_perf=False, use_valgrind=False, enable_vault=False, v2transport=False, pq_activation_args=None):
        """
        Kwargs:
            start_perf (bool): If True, begin profiling the node with `perf` as soon as
                the node starts.
        """

        self.index = i
        self.p2p_conn_index = 1
        self.datadir_path = datadir_path
        self.quicksilverconf = self.datadir_path / "quicksilver.conf"
        self.stdout_dir = self.datadir_path / "stdout"
        self.stderr_dir = self.datadir_path / "stderr"
        self.chain = chain
        self.rpchost = rpchost
        self.rpc_timeout = timewait
        self.binary = quicksilverdaemon
        self.coverage_dir = coverage_dir
        self.cwd = cwd
        self.enable_vault = enable_vault
        self.has_explicit_bind = False
        if extra_conf is not None:
            append_config(self.datadir_path, extra_conf)
            # Remember if there is bind=... in the config file.
            self.has_explicit_bind = any(e.startswith("bind=") for e in extra_conf)
        # Most callers will just need to add extra args to the standard list below.
        # For those callers that need more flexibility, they can just set the args property directly.
        # Note that common args are set in the config file (see initialize_datadir)
        self.extra_args = extra_args
        # F-726: the -testactivationheight=pqfork@/secpsunset@ arguments the framework adds at every start.
        # A node whose own extra_args set either one is left alone.
        self.pq_activation_args = [] if pq_activation_args is None or sets_pq_activation(extra_args or []) else list(pq_activation_args)
        # The post-quantum fork height of the running node (None: off), known from its arguments at start.
        self.pq_fork_height = pq_fork_height_from_args(self.pq_activation_args + list(extra_args or []), chain)
        # Configuration for logging is set as command-line args rather than in the quicksilver.conf file.
        # This means that starting a quicksilver-daemon using the temp dir to debug a failed test won't
        # spam debug.log.
        self.args = [
            self.binary,
            f"-datadir={self.datadir_path}",
            "-logtimemicros",
            "-debug",
            "-debugexclude=libevent",
            "-debugexclude=leveldb",
            "-debugexclude=rand",
            "-uacomment=testnode%d" % i,  # required for subversion uniqueness across peers
        ]
        if not self.enable_vault:
            self.args.append("-disablevault")

        # Run under valgrind when requested.
        if use_valgrind:
            default_suppressions_file = Path(__file__).parents[3] / "contrib" / "valgrind.supp"
            suppressions_file = os.getenv("VALGRIND_SUPPRESSIONS_FILE",
                                          default_suppressions_file)
            self.args = ["valgrind", "--suppressions={}".format(suppressions_file),
                         "--gen-suppressions=all", "--exit-on-first-error=yes",
                         "--error-exitcode=1", "--quiet"] + self.args

        self.args.extend([
            "-logthreadnames",
            "-logsourcelocations",
            "-loglevel=trace",
            "-nologratelimit",
        ])

        # Default behavior from global -v2transport flag is added to args to persist it over restarts.
        # May be overwritten in individual tests, using extra_args.
        self.default_to_v2 = v2transport
        self.args.append(f"-v2transport={int(v2transport)}")

        self.cli = TestNodeCLI(quicksilver_cli, self.datadir_path)
        self.use_cli = use_cli
        self.start_perf = start_perf

        self.running = False
        self.process = None
        self.rpc_connected = False
        self.rpc = None
        self.url = None
        self.log = logging.getLogger('TestFramework.node%d' % i)
        # Cache perf subprocesses here by their data output filename.
        self.perf_subprocesses = {}

        self.p2ps = []
        self.timeout_factor = timeout_factor

        self.mocktime = None

    AddressKeyPair = collections.namedtuple('AddressKeyPair', ['address', 'key'])
    PRIV_KEYS = [
            # address , privkey
            AddressKeyPair('SREoEpuucKKZVFdSYHvaHrmhUNBBrF1yiJ', 'SHojgtCAoDACtcpYiSU4c8aAbz4SVLyUHEUYkYTD2L6xGTvMzF7U'),
            AddressKeyPair('SZJ9UCE6t48ehEhvrFLM4NnwedC8Vx6gUU', 'SGxN4qTuUY8gAkfAYFAtNkezGwRMLa4kgbAL5cVxEnZJ3CaeZXrr'),
            AddressKeyPair('SUapw9fT4oX7ce2tAw9vbaDN4sgBviy1dT', 'SFrBfVtA6368rt8MGHuydJc3FnWptKe7orTV8t96ZEDsZth459qd'),
            AddressKeyPair('SX5xZNZJ9DnrQ5CF3nVj6FyfFvYHWokuZy', 'SHtosSFcX3UkBDapwmt5cc4cyEymEEc4wqrX5Ax1JZ25tVC9iqJV'),
            AddressKeyPair('SZKdLu86YRjtWJ85bckgggXS17UEof1Ja8', 'SCCgjmTYeyaLHWuCgMNkWj24nfYiXPP2wQJ1cXqWjWyiuXV5KmsD'),
            AddressKeyPair('SidqeGV7G2HnQM4arckdDk4eryC2wT6fVS', 'SCaFKXXNFqcq4GSF7hwDPH9uJjwehKsXFniiZiQfhhnUDMknMe5Z'),
            AddressKeyPair('Sfmx8k87nzosfUJ5jrQN38JtpDJfPhXomy', 'SCMJmCSs5WzhQSTcFNQBWaUaXnPwtro3rCSzEzeg1ou8iiyEpDNK'),
            AddressKeyPair('SbYzCN44XHzLE5FcA3C4muHPb44cBUEQ5E', 'SEXFyBfRYCbRTfTVfP8hKfSGHtbnwD7kwfEWFurLMzEGUwoBSwge'),
            AddressKeyPair('SWGAK48sH649JsuLw77RHfoAhAvTX9eTgP', 'SEo2Ry2gyDdUpLZMRNJUiTwAF4nRsfYiwYjNnsN9i2VNMbB9GgR8'),
            AddressKeyPair('SWqhvAKnfcesHE5ZZVAHV69ffP3tsvsKK9', 'SA4aBSnwDCgSwTmAAHG4HcHDencMd1hHS78XjZyvTdAa4mKsS5n5'),
            AddressKeyPair('SW2D21Rh2fcbRYMhKfuLFyM1YPacS4Jt4J', 'SF7Kryows9Kk8DQonPnwvWUcugEHoEkBna7V4VgfqxF1Kj37Ds9N'),
            AddressKeyPair('SgCgsCFXacU1sXHM2jejNwtU3ebkjpkX5p', 'SBhv46GFH8Ewia6MMXA2vh9C7Gv57QgMFq6anVpyFMxfD6tMbBpe'),
    ]

    PQ_PAYOUT_KEYS = PQ_PAYOUT_KEYS

    def get_deterministic_priv_key(self):
        """Return a deterministic priv key in base58, that only depends on the node's index"""
        assert len(self.PRIV_KEYS) == MAX_NODES
        return self.PRIV_KEYS[self.index]

    def get_deterministic_pq_key(self):
        """Return the deterministic SLH-DSA payout key of this node's index (F-726)"""
        assert len(self.PQ_PAYOUT_KEYS) == MAX_NODES
        return self.PQ_PAYOUT_KEYS[self.index]

    def pq_payout_due(self, nblocks=1):
        """True when the last of the next nblocks blocks is at or past this node's post-quantum fork,
        so a coinbase must pay a witness v2 address (D8). Earlier blocks of the same call pay it too,
        which a coinbase may do before the fork."""
        fork = self.pq_fork_height
        if fork is None:
            return False
        if fork <= 1:
            return True
        return self.getblockcount() + nblocks >= fork

    def get_deterministic_payout_address(self, nblocks=1):
        """The address generate() pays: the node's slhdsa payout key from the fork, its legacy key before it."""
        if self.pq_payout_due(nblocks):
            return self.get_deterministic_pq_key().address
        return self.get_deterministic_priv_key().address

    def _node_msg(self, msg: str) -> str:
        """Return a modified msg that identifies this node by its index as a debugging aid."""
        return "[node %d] %s" % (self.index, msg)

    def _raise_assertion_error(self, msg: str):
        """Raise an AssertionError with msg modified to identify this node."""
        raise AssertionError(self._node_msg(msg))

    def __del__(self):
        # Ensure that we don't leave any quicksilver-daemon processes lying around after
        # the test ends
        if self.process:
            # Should only happen on test failure
            # Avoid using logger, as that may have already been shutdown when
            # this destructor is called.
            print(self._node_msg("Cleaning up leftover process"), file=sys.stderr)
            self.process.kill()

    def __getattr__(self, name):
        """Dispatches any unrecognised messages to the RPC connection or a CLI instance."""
        if self.use_cli:
            return getattr(RPCOverloadWrapper(self.cli, True), name)
        else:
            assert self.rpc_connected and self.rpc is not None, self._node_msg("Error: no RPC connection")
            return getattr(RPCOverloadWrapper(self.rpc), name)

    def start(self, extra_args=None, *, cwd=None, stdout=None, stderr=None, env=None, **kwargs):
        """Start the node."""
        if extra_args is None:
            extra_args = self.extra_args

        # If listening and no -bind is given, then quicksilver-daemon would bind P2P ports on
        # 0.0.0.0:P and 127.0.0.1:P+1 (for incoming Tor connections), where P is
        # a unique port chosen by the test framework and configured as port=P in
        # quicksilver.conf. To avoid collisions, change it to 127.0.0.1:tor_port().
        will_listen = all(e != "-nolisten" and e != "-listen=0" for e in extra_args)
        has_explicit_bind = self.has_explicit_bind or any(e.startswith("-bind=") for e in extra_args)
        if will_listen and not has_explicit_bind:
            extra_args.append(f"-bind=0.0.0.0:{p2p_port(self.index)}")
            extra_args.append(f"-bind=127.0.0.1:{tor_port(self.index)}=onion")

        self.use_v2transport = "-v2transport=1" in extra_args or (self.default_to_v2 and "-v2transport=0" not in extra_args)

        # Add a new stdout and stderr file each time quicksilver-daemon is started
        if stderr is None:
            stderr = tempfile.NamedTemporaryFile(dir=self.stderr_dir, delete=False)
        if stdout is None:
            stdout = tempfile.NamedTemporaryFile(dir=self.stdout_dir, delete=False)
        self.stderr = stderr
        self.stdout = stdout

        if cwd is None:
            cwd = self.cwd

        # Delete any existing cookie file -- if such a file exists (eg due to
        # unclean shutdown), it will get overwritten anyway by quicksilver-daemon, and
        # potentially interfere with our attempt to authenticate
        delete_cookie_file(self.datadir_path, self.chain)

        # add environment variable LIBC_FATAL_STDERR_=1 so that libc errors are written to stderr and not the terminal
        subp_env = dict(os.environ, LIBC_FATAL_STDERR_="1")
        if env is not None:
            subp_env.update(env)

        # The harness's post-quantum heights, unless these arguments set their own (F-726).
        pq_args = [] if sets_pq_activation(self.args + extra_args) else self.pq_activation_args
        self.pq_fork_height = pq_fork_height_from_args(self.args + pq_args + extra_args, self.chain)
        self.process = subprocess.Popen(self.args + pq_args + extra_args, env=subp_env, stdout=stdout, stderr=stderr, cwd=cwd, **kwargs)

        self.running = True
        self.log.debug("quicksilver-daemon started, waiting for RPC to come up")

        if self.start_perf:
            self._start_perf()

    def wait_for_rpc_connection(self, *, wait_for_import=True):
        """Sets up an RPC connection to the quicksilver-daemon process. Returns False if unable to connect."""
        # Poll at a rate of four times per second
        poll_per_s = 4
        for _ in range(poll_per_s * self.rpc_timeout):
            if self.process.poll() is not None:
                # Attach abrupt shutdown error/s to the exception message
                self.stderr.seek(0)
                str_error = ''.join(line.decode('utf-8') for line in self.stderr)
                str_error += "************************\n" if str_error else ''

                raise FailedToStartError(self._node_msg(
                    f'quicksilver-daemon exited with status {self.process.returncode} during initialization. {str_error}'))
            try:
                rpc = get_rpc_proxy(
                    rpc_url(self.datadir_path, self.index, self.chain, self.rpchost),
                    self.index,
                    timeout=self.rpc_timeout // 2,  # Shorter timeout to allow for one retry in case of ETIMEDOUT
                    coveragedir=self.coverage_dir,
                )
                rpc.getblockcount()
                # If the call to getblockcount() succeeds then the RPC connection is up
                if wait_for_import:
                    self.wait_until(lambda: rpc.getrelaypoolinfo()['loaded'])
                    # Wait for the node to finish reindex, block import, and
                    # loading the relaypool. Usually importing happens fast or
                    # even "immediate" when the node is started. However, there
                    # is no guarantee and sometimes ImportBlocks might finish
                    # later. This is going to cause intermittent test failures,
                    # because generally the tests assume the node is fully
                    # ready after being started.
                    #
                    # For example, the node will reject block messages from p2p
                    # when it is still importing with the error "Unexpected
                    # block message received"
                    #
                    # The wait is done here to make tests as robust as possible
                    # and prevent racy tests and intermittent failures as much
                    # as possible. Some tests might not need this, but the
                    # overhead is trivial, and the added guarantees are worth
                    # the minimal performance cost.
                self.log.debug("RPC successfully started")
                if self.use_cli:
                    return
                self.rpc = rpc
                self.rpc_connected = True
                self.url = self.rpc.rpc_url
                return
            except JSONRPCException as e:  # Initialization phase
                # -28 RPC in warmup
                # -342 Service unavailable, RPC server started but is shutting down due to error
                if e.error['code'] != -28 and e.error['code'] != -342:
                    raise  # unknown JSON RPC exception
            except ConnectionResetError:
                # This might happen when the RPC server is in warmup, but shut down before the call to getblockcount
                # succeeds. Try again to properly raise the FailedToStartError
                pass
            except OSError as e:
                if e.errno == errno.ETIMEDOUT:
                    pass  # Treat identical to ConnectionResetError
                elif e.errno == errno.ECONNREFUSED:
                    pass  # Port not yet open?
                else:
                    raise  # unknown OS error
            except ValueError as e:  # cookie file not found and no rpcuser or rpcpassword; quicksilver-daemon is still starting
                if "No RPC credentials" not in str(e):
                    raise
            time.sleep(1.0 / poll_per_s)
        self._raise_assertion_error("Unable to connect to quicksilver-daemon after {}s".format(self.rpc_timeout))

    def wait_for_cookie_credentials(self):
        """Ensures auth cookie credentials can be read, e.g. for testing CLI with -rpcwait before RPC connection is up."""
        self.log.debug("Waiting for cookie credentials")
        # Poll at a rate of four times per second.
        poll_per_s = 4
        for _ in range(poll_per_s * self.rpc_timeout):
            try:
                get_auth_cookie(self.datadir_path, self.chain)
                self.log.debug("Cookie credentials successfully retrieved")
                return
            except ValueError:  # cookie file not found and no rpcuser or rpcpassword; quicksilver-daemon is still starting
                pass            # so we continue polling until RPC credentials are retrieved
            time.sleep(1.0 / poll_per_s)
        self._raise_assertion_error("Unable to retrieve cookie credentials after {}s".format(self.rpc_timeout))

    def generate(self, nblocks, maxtries=1000000, **kwargs):
        self.log.debug("TestNode.generate() dispatches `generate` call to `generatetoaddress`")
        return self.generatetoaddress(nblocks=nblocks, address=self.get_deterministic_payout_address(nblocks), maxtries=maxtries, **kwargs)

    def generateblock(self, *args, called_by_framework, **kwargs):
        assert called_by_framework, "Direct call of this mining RPC is discouraged. Please use one of the self.generate* methods on the test framework, which sync the nodes to avoid intermittent test issues. You may use sync_fun=self.no_op to disable the sync explicitly."
        return self.__getattr__('generateblock')(*args, **kwargs)

    def generatetoaddress(self, *args, called_by_framework, **kwargs):
        assert called_by_framework, "Direct call of this mining RPC is discouraged. Please use one of the self.generate* methods on the test framework, which sync the nodes to avoid intermittent test issues. You may use sync_fun=self.no_op to disable the sync explicitly."
        return self.__getattr__('generatetoaddress')(*args, **kwargs)

    def generatetodescriptor(self, *args, called_by_framework, **kwargs):
        assert called_by_framework, "Direct call of this mining RPC is discouraged. Please use one of the self.generate* methods on the test framework, which sync the nodes to avoid intermittent test issues. You may use sync_fun=self.no_op to disable the sync explicitly."
        return self.__getattr__('generatetodescriptor')(*args, **kwargs)

    def setmocktime(self, timestamp):
        """Wrapper for setmocktime RPC, sets self.mocktime"""
        if timestamp == 0:
            # setmocktime(0) resets to system time.
            self.mocktime = None
        else:
            self.mocktime = timestamp
        return self.__getattr__('setmocktime')(timestamp)

    def get_vault_rpc(self, vault_name):
        if self.use_cli:
            return RPCOverloadWrapper(self.cli("-rpcvault={}".format(vault_name)), True)
        else:
            assert self.rpc_connected and self.rpc, self._node_msg("RPC not connected")
            vault_path = "vault/{}".format(urllib.parse.quote(vault_name))
            return RPCOverloadWrapper(self.rpc / vault_path)

    def stop_node(self, expected_stderr='', *, wait=0, wait_until_stopped=True):
        """Stop the node."""
        if not self.running:
            return
        self.log.debug("Stopping node")
        try:
            self.stop(wait=wait)
        except http.client.CannotSendRequest:
            self.log.exception("Unable to stop node.")

        # If there are any running perf processes, stop them.
        for profile_name in tuple(self.perf_subprocesses.keys()):
            self._stop_perf(profile_name)

        del self.p2ps[:]

        assert (not expected_stderr) or wait_until_stopped  # Must wait to check stderr
        if wait_until_stopped:
            self.wait_until_stopped(expected_stderr=expected_stderr)

    def is_node_stopped(self, *, expected_stderr="", expected_ret_code=0):
        """Checks whether the node has stopped.

        Returns True if the node has stopped. False otherwise.
        This method is responsible for freeing resources (self.process)."""
        if not self.running:
            return True
        return_code = self.process.poll()
        if return_code is None:
            return False

        # process has stopped. Assert that it didn't return an error code.
        assert return_code == expected_ret_code, self._node_msg(
            f"Node returned unexpected exit code ({return_code}) vs ({expected_ret_code}) when stopping")
        # Check that stderr is as expected
        self.stderr.seek(0)
        stderr = self.stderr.read().decode('utf-8').strip()
        if stderr != expected_stderr:
            raise AssertionError("Unexpected stderr {} != {}".format(stderr, expected_stderr))

        self.stdout.close()
        self.stderr.close()

        self.running = False
        self.process = None
        self.rpc_connected = False
        self.rpc = None
        self.log.debug("Node stopped")
        return True

    def wait_until_stopped(self, *, timeout=QUICKSILVERDAEMON_PROC_WAIT_TIMEOUT, expect_error=False, **kwargs):
        if "expected_ret_code" not in kwargs:
            kwargs["expected_ret_code"] = 1 if expect_error else 0  # Whether node shutdown return EXIT_FAILURE or EXIT_SUCCESS
        self.wait_until(lambda: self.is_node_stopped(**kwargs), timeout=timeout)

    def kill_process(self):
        self.process.kill()
        self.wait_until_stopped(expected_ret_code=1 if platform.system() == "Windows" else -9)
        assert self.is_node_stopped()

    def replace_in_config(self, replacements):
        """
        Perform replacements in the configuration file.
        The substitutions are passed as a list of search-replace-tuples, e.g.
            [("old", "new"), ("foo", "bar"), ...]
        """
        with open(self.quicksilverconf, 'r', encoding='utf8') as conf:
            conf_data = conf.read()
        for replacement in replacements:
            assert_equal(len(replacement), 2)
            old, new = replacement[0], replacement[1]
            conf_data = conf_data.replace(old, new)
        with open(self.quicksilverconf, 'w', encoding='utf8') as conf:
            conf.write(conf_data)

    @property
    def chain_path(self) -> Path:
        return self.datadir_path / self.chain

    @property
    def debug_log_path(self) -> Path:
        return self.chain_path / 'debug.log'

    @property
    def blocks_path(self) -> Path:
        return self.chain_path / "blocks"

    @property
    def blocks_key_path(self) -> Path:
        return self.blocks_path / "xor.dat"

    def read_xor_key(self) -> bytes:
        with open(self.blocks_key_path, "rb") as xor_f:
            return xor_f.read(NUM_XOR_BYTES)

    @property
    def vaults_path(self) -> Path:
        return self.chain_path / "vaults"

    def debug_log_size(self, **kwargs) -> int:
        with open(self.debug_log_path, **kwargs) as dl:
            dl.seek(0, 2)
            return dl.tell()

    @contextlib.contextmanager
    def assert_debug_log(self, expected_msgs, unexpected_msgs=None, timeout=2):
        if unexpected_msgs is None:
            unexpected_msgs = []
        assert_equal(type(expected_msgs), list)
        assert_equal(type(unexpected_msgs), list)

        time_end = time.time() + timeout * self.timeout_factor
        prev_size = self.debug_log_size(encoding="utf-8")  # Must use same encoding that is used to read() below

        yield

        while True:
            found = True
            with open(self.debug_log_path, encoding="utf-8", errors="replace") as dl:
                dl.seek(prev_size)
                log = dl.read()
            print_log = " - " + "\n - ".join(log.splitlines())
            for unexpected_msg in unexpected_msgs:
                if re.search(re.escape(unexpected_msg), log, flags=re.MULTILINE):
                    self._raise_assertion_error('Unexpected message "{}" partially matches log:\n\n{}\n\n'.format(unexpected_msg, print_log))
            for expected_msg in expected_msgs:
                if re.search(re.escape(expected_msg), log, flags=re.MULTILINE) is None:
                    found = False
            if found:
                return
            if time.time() >= time_end:
                break
            time.sleep(0.05)
        self._raise_assertion_error('Expected messages "{}" does not partially match log:\n\n{}\n\n'.format(str(expected_msgs), print_log))

    @contextlib.contextmanager
    def busy_wait_for_debug_log(self, expected_msgs, timeout=60):
        """
        Block until we see a particular debug log message fragment or until we exceed the timeout.
        Return:
            the number of log lines we encountered when matching
        """
        time_end = time.time() + timeout * self.timeout_factor
        prev_size = self.debug_log_size(mode="rb")  # Must use same mode that is used to read() below

        yield

        while True:
            found = True
            with open(self.debug_log_path, "rb") as dl:
                dl.seek(prev_size)
                log = dl.read()

            for expected_msg in expected_msgs:
                if expected_msg not in log:
                    found = False

            if found:
                return

            if time.time() >= time_end:
                print_log = " - " + "\n - ".join(log.decode("utf8", errors="replace").splitlines())
                break

            # No sleep here because we want to detect the message fragment as fast as
            # possible.

        self._raise_assertion_error(
            'Expected messages "{}" does not partially match log:\n\n{}\n\n'.format(
                str(expected_msgs), print_log))

    @contextlib.contextmanager
    def wait_for_new_peer(self, timeout=5):
        """
        Wait until the node is connected to at least one new peer. We detect this
        by watching for an increased highest peer id, using the `getpeerinfo` RPC call.
        Note that the simpler approach of only accounting for the number of peers
        suffers from race conditions, as disconnects from unrelated previous peers
        could happen anytime in-between.
        """
        def get_highest_peer_id():
            peer_info = self.getpeerinfo()
            return peer_info[-1]["id"] if peer_info else -1

        initial_peer_id = get_highest_peer_id()
        yield
        self.wait_until(lambda: get_highest_peer_id() > initial_peer_id, timeout=timeout)

    @contextlib.contextmanager
    def profile_with_perf(self, profile_name: str):
        """
        Context manager that allows easy profiling of node activity using `perf`.

        See `test/functional/README.md` for details on perf usage.

        Args:
            profile_name: This string will be appended to the
                profile data filename generated by perf.
        """
        subp = self._start_perf(profile_name)

        yield

        if subp:
            self._stop_perf(profile_name)

    def _start_perf(self, profile_name=None):
        """Start a perf process to profile this node.

        Returns the subprocess running perf."""
        subp = None

        def test_success(cmd):
            return subprocess.call(
                # shell=True required for pipe use below
                cmd, shell=True,
                stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL) == 0

        if platform.system() != 'Linux':
            self.log.warning("Can't profile with perf; only available on Linux platforms")
            return None

        if not test_success('which perf'):
            self.log.warning("Can't profile with perf; must install perf-tools")
            return None

        if not test_success('readelf -S {} | grep .debug_str'.format(shlex.quote(self.binary))):
            self.log.warning(
                "perf output won't be very useful without debug symbols compiled into quicksilver-daemon")

        output_path = tempfile.NamedTemporaryFile(
            dir=self.datadir_path,
            prefix="{}.perf.data.".format(profile_name or 'test'),
            delete=False,
        ).name

        cmd = [
            'perf', 'record',
            '-g',                     # Record the callgraph.
            '--call-graph', 'dwarf',  # Compatibility for gcc's --fomit-frame-pointer.
            '-F', '101',              # Sampling frequency in Hz.
            '-p', str(self.process.pid),
            '-o', output_path,
        ]
        subp = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.perf_subprocesses[profile_name] = subp

        return subp

    def _stop_perf(self, profile_name):
        """Stop (and pop) a perf subprocess."""
        subp = self.perf_subprocesses.pop(profile_name)
        output_path = subp.args[subp.args.index('-o') + 1]

        subp.terminate()
        subp.wait(timeout=10)

        stderr = subp.stderr.read().decode()
        if 'Consider tweaking /proc/sys/kernel/perf_event_paranoid' in stderr:
            self.log.warning(
                "perf couldn't collect data! Try "
                "'sudo sysctl -w kernel.perf_event_paranoid=-1'")
        else:
            report_cmd = "perf report -i {}".format(output_path)
            self.log.info("See perf output by running '{}'".format(report_cmd))

    def assert_start_raises_init_error(self, extra_args=None, expected_msg=None, match=ErrorMatch.FULL_TEXT, *args, **kwargs):
        """Attempt to start the node and expect it to raise an error.

        extra_args: extra arguments to pass through to quicksilver-daemon
        expected_msg: regex that stderr should match when quicksilver-daemon fails

        Will throw if quicksilver-daemon starts without an error.
        Will throw if an expected_msg is provided and it does not match quicksilver-daemon's stdout."""
        assert not self.running
        with tempfile.NamedTemporaryFile(dir=self.stderr_dir, delete=False) as log_stderr, \
             tempfile.NamedTemporaryFile(dir=self.stdout_dir, delete=False) as log_stdout:
            try:
                self.start(extra_args, stdout=log_stdout, stderr=log_stderr, *args, **kwargs)
                ret = self.process.wait(timeout=self.rpc_timeout)
                self.log.debug(self._node_msg(f'quicksilver-daemon exited with status {ret} during initialization'))
                assert ret != 0  # Exit code must indicate failure
                self.running = False
                self.process = None
                # Check stderr for expected message
                if expected_msg is not None:
                    log_stderr.seek(0)
                    stderr = log_stderr.read().decode('utf-8').strip()
                    if match == ErrorMatch.PARTIAL_REGEX:
                        if re.search(expected_msg, stderr, flags=re.MULTILINE) is None:
                            self._raise_assertion_error(
                                'Expected message "{}" does not partially match stderr:\n"{}"'.format(expected_msg, stderr))
                    elif match == ErrorMatch.FULL_REGEX:
                        if re.fullmatch(expected_msg, stderr) is None:
                            self._raise_assertion_error(
                                'Expected message "{}" does not fully match stderr:\n"{}"'.format(expected_msg, stderr))
                    elif match == ErrorMatch.FULL_TEXT:
                        if expected_msg != stderr:
                            self._raise_assertion_error(
                                'Expected message "{}" does not fully match stderr:\n"{}"'.format(expected_msg, stderr))
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.running = False
                self.process = None
                assert_msg = f'quicksilver-daemon should have exited within {self.rpc_timeout}s '
                if expected_msg is None:
                    assert_msg += "with an error"
                else:
                    assert_msg += "with expected error " + expected_msg
                self._raise_assertion_error(assert_msg)

    def add_p2p_connection(self, p2p_conn, *, wait_for_verack=True, send_version=True, supports_v2_p2p=None, wait_for_v2_handshake=True, expect_success=True, **kwargs):
        """Add an inbound p2p connection to the node.

        This method adds the p2p connection to the self.p2ps list and also
        returns the connection to the caller.

        When self.use_v2transport is True, TestNode advertises NODE_P2P_V2 service flag

        An inbound connection is made from TestNode <------ P2PConnection
        - if TestNode doesn't advertise NODE_P2P_V2 service, P2PConnection sends version message and v1 P2P is followed
        - if TestNode advertises NODE_P2P_V2 service, (and if P2PConnections supports v2 P2P)
                P2PConnection sends ellswift bytes and v2 P2P is followed
        """
        if 'dstport' not in kwargs:
            kwargs['dstport'] = p2p_port(self.index)
        if 'dstaddr' not in kwargs:
            kwargs['dstaddr'] = '127.0.0.1'
        if supports_v2_p2p is None:
            supports_v2_p2p = self.use_v2transport

        if self.use_v2transport:
            kwargs['services'] = kwargs.get('services', P2P_SERVICES) | NODE_P2P_V2
        supports_v2_p2p = self.use_v2transport and supports_v2_p2p
        p2p_conn.peer_connect(**kwargs, send_version=send_version, net=self.chain, timeout_factor=self.timeout_factor, supports_v2_p2p=supports_v2_p2p)()

        self.p2ps.append(p2p_conn)
        if not expect_success:
            return p2p_conn
        p2p_conn.wait_until(lambda: p2p_conn.is_connected, check_connected=False)
        if supports_v2_p2p and wait_for_v2_handshake:
            p2p_conn.wait_until(lambda: p2p_conn.v2_state.tried_v2_handshake)
        if send_version:
            p2p_conn.wait_until(lambda: not p2p_conn.on_connection_send_msg)
        if wait_for_verack:
            # Wait for the node to send us the version and verack
            p2p_conn.wait_for_verack()
            # At this point we have sent our version message and received the version and verack, however the full node
            # has not yet received the verack from us (in reply to their version). So, the connection is not yet fully
            # established (fSuccessfullyConnected).
            #
            # This shouldn't lead to any issues when sending messages, since the verack will be in-flight before the
            # message we send. However, it might lead to races where we are expecting to receive a message. E.g. a
            # transaction that will be added to the relaypool as soon as we return here.
            #
            # So syncing here is redundant when we only want to send a message, but the cost is low (a few milliseconds)
            # in comparison to the upside of making tests less fragile and unexpected intermittent errors less likely.
            p2p_conn.sync_with_ping()

            # Consistency check that the node received our user agent string.
            # Find our connection in getpeerinfo by our address:port and theirs, as this combination is unique.
            sockname = p2p_conn._transport.get_extra_info("socket").getsockname()
            our_addr_and_port = f"{sockname[0]}:{sockname[1]}"
            dst_addr_and_port = f"{p2p_conn.dstaddr}:{p2p_conn.dstport}"
            info = [peer for peer in self.getpeerinfo() if peer["addr"] == our_addr_and_port and peer["addrbind"] == dst_addr_and_port]
            assert_equal(len(info), 1)
            assert_equal(info[0]["subver"], P2P_SUBVERSION)

        return p2p_conn

    def add_outbound_p2p_connection(self, p2p_conn, *, wait_for_verack=True, wait_for_disconnect=False, p2p_idx, connection_type="outbound-full-relay", supports_v2_p2p=None, advertise_v2_p2p=None, **kwargs):
        """Add an outbound p2p connection from node. Must be an
        "outbound-full-relay", "block-relay-only", "addr-fetch" or "feeler" connection.

        This method adds the p2p connection to the self.p2ps list and returns
        the connection to the caller.

        p2p_idx must be different for simultaneously connected peers. When reusing it for the next peer
        after disconnecting the previous one, it is necessary to wait for the disconnect to finish to avoid
        a race condition.

        Parameters:
            supports_v2_p2p: whether p2p_conn supports v2 P2P or not
            advertise_v2_p2p: whether p2p_conn is advertised to support v2 P2P or not

        An outbound connection is made from TestNode -------> P2PConnection
            - if P2PConnection doesn't advertise_v2_p2p, TestNode sends version message and v1 P2P is followed
            - if P2PConnection both supports_v2_p2p and advertise_v2_p2p, TestNode sends ellswift bytes and v2 P2P is followed
            - if P2PConnection doesn't supports_v2_p2p but advertise_v2_p2p,
                TestNode sends ellswift bytes and P2PConnection disconnects,
                TestNode reconnects by sending version message and v1 P2P is followed
        """

        def addconnection_callback(address, port):
            self.log.debug("Connecting to %s:%d %s" % (address, port, connection_type))
            self.addconnection('%s:%d' % (address, port), connection_type, advertise_v2_p2p)

        if supports_v2_p2p is None:
            supports_v2_p2p = self.use_v2transport
        if advertise_v2_p2p is None:
            advertise_v2_p2p = self.use_v2transport

        if advertise_v2_p2p:
            kwargs['services'] = kwargs.get('services', P2P_SERVICES) | NODE_P2P_V2
            assert self.use_v2transport  # only a v2 TestNode could make a v2 outbound connection

        # if P2PConnection is advertised to support v2 P2P when it doesn't actually support v2 P2P,
        # reconnection needs to be attempted using v1 P2P by sending version message
        reconnect = advertise_v2_p2p and not supports_v2_p2p
        # P2PConnection needs to be advertised to support v2 P2P so that ellswift bytes are sent instead of msg_version
        supports_v2_p2p = supports_v2_p2p and advertise_v2_p2p
        p2p_conn.peer_accept_connection(connect_cb=addconnection_callback, connect_id=p2p_idx + 1, net=self.chain, timeout_factor=self.timeout_factor, supports_v2_p2p=supports_v2_p2p, reconnect=reconnect, **kwargs)()

        if reconnect:
            p2p_conn.wait_for_reconnect()

        if connection_type == "feeler" or wait_for_disconnect:
            # feeler connections are closed as soon as the node receives a `version` message
            p2p_conn.wait_until(lambda: p2p_conn.message_count["version"] == 1, check_connected=False)
            p2p_conn.wait_until(lambda: not p2p_conn.is_connected, check_connected=False)
        else:
            p2p_conn.wait_for_connect()
            self.p2ps.append(p2p_conn)

            if supports_v2_p2p:
                p2p_conn.wait_until(lambda: p2p_conn.v2_state.tried_v2_handshake)
            p2p_conn.wait_until(lambda: not p2p_conn.on_connection_send_msg)
            if wait_for_verack:
                p2p_conn.wait_for_verack()
                p2p_conn.sync_with_ping()

        return p2p_conn

    def num_test_p2p_connections(self):
        """Return number of test framework p2p connections to the node."""
        return len([peer for peer in self.getpeerinfo() if peer['subver'] == P2P_SUBVERSION])

    def disconnect_p2ps(self):
        """Close all p2p connections to the node.
        Use only after each p2p has sent a version message to ensure the wait works."""
        for p in self.p2ps:
            p.peer_disconnect()
        del self.p2ps[:]

        self.wait_until(lambda: self.num_test_p2p_connections() == 0)

    def bumpmocktime(self, seconds):
        """Fast forward using setmocktime to self.mocktime + seconds. Requires setmocktime to have
        been called at some point in the past."""
        assert self.mocktime
        self.mocktime += seconds
        self.setmocktime(self.mocktime)

    def wait_until(self, test_function, timeout=60, check_interval=0.05):
        return wait_until_helper_internal(test_function, timeout=timeout, timeout_factor=self.timeout_factor, check_interval=check_interval)


class TestNodeCLIAttr:
    def __init__(self, cli, command):
        self.cli = cli
        self.command = command

    def __call__(self, *args, **kwargs):
        return self.cli.send_cli(self.command, *args, **kwargs)

    def get_request(self, *args, **kwargs):
        return lambda: self(*args, **kwargs)


def arg_to_cli(arg):
    if isinstance(arg, bool):
        return str(arg).lower()
    elif arg is None:
        return 'null'
    elif isinstance(arg, dict) or isinstance(arg, list):
        return json.dumps(arg, default=serialization_fallback)
    else:
        return str(arg)


class TestNodeCLI():
    """Interface to quicksilver-cli for an individual node"""
    def __init__(self, binary, datadir):
        self.options = []
        self.binary = binary
        self.datadir = datadir
        self.input = None
        self.log = logging.getLogger('TestFramework.quicksilvercli')

    def __call__(self, *options, input=None):
        # TestNodeCLI is callable with quicksilver-cli command-line options
        cli = TestNodeCLI(self.binary, self.datadir)
        cli.options = [str(o) for o in options]
        cli.input = input
        return cli

    def __getattr__(self, command):
        return TestNodeCLIAttr(self, command)

    def batch(self, requests):
        results = []
        for request in requests:
            try:
                results.append(dict(result=request()))
            except JSONRPCException as e:
                results.append(dict(error=e))
        return results

    def send_cli(self, clicommand=None, *args, **kwargs):
        """Run quicksilver-cli command. Deserializes returned string as python object."""
        pos_args = [arg_to_cli(arg) for arg in args]
        named_args = [str(key) + "=" + arg_to_cli(value) for (key, value) in kwargs.items()]
        p_args = [self.binary, f"-datadir={self.datadir}"] + self.options
        if named_args:
            p_args += ["-named"]
        if clicommand is not None:
            p_args += [clicommand]
        p_args += pos_args + named_args
        self.log.debug("Running quicksilver-cli {}".format(p_args[2:]))
        process = subprocess.Popen(p_args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        cli_stdout, cli_stderr = process.communicate(input=self.input)
        returncode = process.poll()
        if returncode:
            match = re.match(r'error code: ([-0-9]+)\nerror message:\n(.*)', cli_stderr)
            if match:
                code, message = match.groups()
                raise JSONRPCException(dict(code=int(code), message=message))
            # Ignore cli_stdout, raise with cli_stderr
            raise subprocess.CalledProcessError(returncode, self.binary, output=cli_stderr)
        try:
            if not cli_stdout.strip():
                return None
            return json.loads(cli_stdout, parse_float=decimal.Decimal)
        except (json.JSONDecodeError, decimal.InvalidOperation):
            return cli_stdout.rstrip("\n")

class RPCOverloadWrapper():
    def __init__(self, rpc, cli=False):
        self.rpc = rpc
        self.is_cli = cli

    def __getattr__(self, name):
        return getattr(self.rpc, name)

    def createvault(self, vault_name, disable_private_keys=None, blank=None, passphrase='', avoid_reuse=None, load_on_startup=None):
        return self.__getattr__('createvault')(vault_name, disable_private_keys, blank, passphrase, avoid_reuse, load_on_startup)

    def _import_key(self, key, label, rescan):
        # F-726: combo() is gone; a key's P2PKH and P2WPKH outputs are two descriptors.
        req = [{
            'desc': descsum_create(f'{func}({key})'),
            'timestamp': 0 if rescan else 'now',
            'label': label if label else ''
        } for func in ('pkh', 'wpkh')]
        for res in self.importdescriptors(req):
            if not res['success']:
                raise JSONRPCException(res['error'])

    def importprivkey(self, privkey, label=None, rescan=None):
        self._import_key(privkey, label, rescan)

    def importpubkey(self, pubkey, label=None, rescan=None):
        self._import_key(pubkey, label, rescan)

    def importaddress(self, address, label=None, rescan=None):
        try:
            int(address ,16)
            desc = descsum_create('raw(' + address + ')')
        except Exception:
            desc = descsum_create('addr(' + address + ')')
        reqs = [{
            'desc': desc,
            'timestamp': 0 if rescan else 'now',
            'label': label if label else ''
        }]
        import_res = self.importdescriptors(reqs)
        for res in import_res:
            if not res['success']:
                raise JSONRPCException(res['error'])


class TestFrameworkTestNode(unittest.TestCase):
    def test_pq_payout_keys(self):
        """F-726: each payout key's seed is the documented hash, and the first key's address is its
        SLH-DSA public key as a witness v2 program (key generation takes about a second each)."""
        import hashlib
        from .address import program_to_witness
        from . import slhdsa
        self.assertEqual(len(PQ_PAYOUT_KEYS), MAX_NODES)
        for i, key in enumerate(PQ_PAYOUT_KEYS):
            self.assertEqual(key.seed48, hashlib.sha384(b"quicksilver test payout key %d" % i).hexdigest())
            self.assertEqual(key.descriptor, descsum_create(f"slh({key.seed48})"))
        pk, _ = slhdsa.keygen(bytes.fromhex(PQ_PAYOUT_KEYS[0].seed48))
        self.assertEqual(program_to_witness(2, pk), PQ_PAYOUT_KEYS[0].address)

    def test_pq_activation_args(self):
        """F-726: only pqfork@ and secpsunset@ count as a node's own heights; never is the fork off."""
        self.assertTrue(sets_pq_activation(["-testactivationheight=pqfork@5"]))
        self.assertTrue(sets_pq_activation(["-testactivationheight=secpsunset@5"]))
        self.assertFalse(sets_pq_activation(["-txindex"]))
        self.assertEqual(pq_fork_height_from_args(["-testactivationheight=pqfork@7"], "sandbox"), 7)
        self.assertIsNone(pq_fork_height_from_args(["-testactivationheight=pqfork@never"], "sandbox"))
        self.assertEqual(pq_fork_height_from_args([], "sandbox"), 1)
        self.assertEqual(pq_fork_height_from_args(["-txindex"], "sandbox"), 1)
        self.assertEqual(pq_fork_height_from_args([], "publictest"), 1)
        self.assertEqual(pq_fork_height_from_args(["-testactivationheight=pqfork@7"], "main"), 27000)
