#!/usr/bin/env python3
# Copyright (c) 2015-present The Bitcoin Core developers
# Copyright (c) 2026 The Quicksilver developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Utilities for manipulating blocks and transactions."""

import struct
import time
import unittest
from decimal import Decimal, ROUND_FLOOR, localcontext

from .messages import (
    CBlock,
    COIN,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    SEQUENCE_FINAL,
    hash256,
    ser_uint256,
    MAX_BLOCK_WEIGHT,
    tx_from_hex,
    uint256_from_compact,
    uint256_from_str,
    WITNESS_SCALE_FACTOR,
)
from .script import (
    CScript,
    CScriptNum,
    CScriptOp,
    OP_0,
    OP_RETURN,
)
from .script_util import (
    key_to_p2pk_script,
)
from .util import assert_equal

MAX_BLOCK_SIGOPS = 20000

# Quicksilver header-field congestion pricing: the EIP-1559 congestion multiplier, mirrored from
# src/pow.h and NextCongestionMultiplier() in src/pow.cpp. It is a header field
# (CBlockHeader.nCongestion), so a block built here must carry the exact value
# consensus recomputes at ConnectBlock or it is rejected as "bad-congestion".
CONGESTION_ONE = 65536  # fixed-point scale: this value is multiplier 1.0
# Sandbox (regtest) values from src/kernel/chainparams.cpp.
SANDBOX_CONGESTION_TARGET_PERMILLE = 5
SANDBOX_CONGESTION_STEP_DENOM = 8
SANDBOX_CONGESTION_MAX_MULTIPLIER = 64


def next_congestion_multiplier(prev_m, block_weight,
                               target_permille=SANDBOX_CONGESTION_TARGET_PERMILLE,
                               step_denom=SANDBOX_CONGESTION_STEP_DENOM,
                               max_multiplier=SANDBOX_CONGESTION_MAX_MULTIPLIER):
    """One step of the congestion recurrence. Mirrors NextCongestionMultiplier().

    Integer arithmetic throughout, matching the C++ exactly — floating point here
    would round differently from consensus and produce blocks rejected as
    'bad-congestion' only sometimes, which is the worst possible failure mode.
    """
    floor_m = CONGESTION_ONE
    cap_m = max_multiplier * CONGESTION_ONE
    target_weight = MAX_BLOCK_WEIGHT * target_permille // 1000
    if target_weight <= 0:
        return min(max(prev_m, floor_m), cap_m)
    diff = abs(block_weight - target_weight)
    delta = prev_m * diff // target_weight // step_denom
    if block_weight > target_weight:
        next_m = prev_m + delta
    else:
        next_m = prev_m - min(prev_m, delta)
    return min(max(next_m, floor_m), cap_m)
MAX_BLOCK_SIGOPS_WEIGHT = MAX_BLOCK_SIGOPS * WITNESS_SCALE_FACTOR
MAX_STANDARD_TX_WEIGHT = 400000

# Genesis block time (sandbox)
TIME_GENESIS_BLOCK = 1750000000

MAX_FUTURE_BLOCK_TIME = 2 * 60 * 60

# Coinbase transaction outputs can only be spent after this number of new blocks (network rule)
COINBASE_MATURITY = 100
SANDBOX_INITIAL_SUBSIDY = 50 * COIN
SANDBOX_TAIL_SUBSIDY = 1 * COIN
SANDBOX_BOOTSTRAP_BLOCKS = 150


SANDBOX_FORK_SUBSIDY = 5 * COIN


def quicksilver_sandbox_subsidy_sats(height, pq_fork_height=None):
    """Sandbox block subsidy. pq_fork_height is the -testactivationheight=pqfork@ height, if set:
    from there the subsidy is the lower of the ramp and curve I (F-724), a geometric fall from
    5 Hg at the fork height to the tail at the end of bootstrap, rounded down to whole cinnabar
    (exact reference: contrib/devtools/curve-i-vectors.py)."""
    if height < 0:
        return 0
    if height >= SANDBOX_BOOTSTRAP_BLOCKS:
        return SANDBOX_TAIL_SUBSIDY
    ramp = SANDBOX_INITIAL_SUBSIDY - ((SANDBOX_INITIAL_SUBSIDY - SANDBOX_TAIL_SUBSIDY) * height) // SANDBOX_BOOTSTRAP_BLOCKS
    if pq_fork_height is None or height < pq_fork_height:
        return ramp
    with localcontext() as ctx:
        ctx.prec = 80
        x = Decimal(SANDBOX_BOOTSTRAP_BLOCKS - height) / Decimal(SANDBOX_BOOTSTRAP_BLOCKS - pq_fork_height)
        curve_i = Decimal(SANDBOX_TAIL_SUBSIDY) * (Decimal(SANDBOX_FORK_SUBSIDY) / Decimal(SANDBOX_TAIL_SUBSIDY)) ** x
        curve_i = int(curve_i.to_integral_value(rounding=ROUND_FLOOR))
    return min(ramp, curve_i)


# F-726: the post-quantum fork height of the running test's chain (None: off). The test framework sets
# it from pq_activation (or node 0's own pqfork@) at setup; 1 is the framework's default.
HARNESS_PQ_FORK_HEIGHT = 1
# The default of the fork arguments below: the harness's fork height. Pass fork=None for the ramp alone.
HARNESS_FORK = object()


def _resolve_fork(fork):
    return HARNESS_PQ_FORK_HEIGHT if fork is HARNESS_FORK else fork


def quicksilver_sandbox_subsidy(height, fork=HARNESS_FORK):
    """Sandbox block subsidy in Hg at height, on a chain whose post-quantum fork is at fork
    (default: the running test's chain; None: no fork, the ramp alone)."""
    return Decimal(quicksilver_sandbox_subsidy_sats(height, pq_fork_height=_resolve_fork(fork))) / COIN

# From BIP141
WITNESS_COMMITMENT_HEADER = b"\xaa\x21\xa9\xed"

NORMAL_GBT_REQUEST_PARAMS: dict[str, str] = {}
MIN_BLOCK_VERSION = 4  # lowest version accepted above genesis
# validation.h: the blocks a pruned node always keeps, one week at 300 s spacing (F-703).
MIN_BLOCKS_TO_KEEP = 2016
# Upstream's value, two days at 600 s. Tests whose chain lengths were sized for it grow their
# chains by the difference wherever a prune request must reach below the tip, so their prune
# heights and expected results stay as they were.
UPSTREAM_MIN_BLOCKS_TO_KEEP = 288
KEEP_WINDOW_GROWTH = MIN_BLOCKS_TO_KEEP - UPSTREAM_MIN_BLOCKS_TO_KEEP
# validation.h MIN_DISK_SPACE_FOR_BLOCK_FILES: the lowest -prune target (MiB) main and publictest accept
# without a startup warning. A lower target is raised to it and warned about on stderr. Sandbox keeps 550.
PRUNE_FLOOR_MIB = 2956

SANDBOX_RETARGET_PERIOD = 150

SANDBOX_N_BITS = 0x207fffff  # difficulty retargeting is disabled in SANDBOX chainparams"
SANDBOX_TARGET = 0x7fffff0000000000000000000000000000000000000000000000000000000000
assert_equal(uint256_from_compact(SANDBOX_N_BITS), SANDBOX_TARGET)

def nbits_str(nbits):
    return f"{nbits:08x}"

def target_str(target):
    return f"{target:064x}"

def rederive_block_congestion(block, node):
    """Re-derive block.nCongestion after the body changed, reading the parent's exact
    multiplier from the node.

    Any test that mutates a block after create_block() -- adds transactions, inflates a
    witness, swaps the coinbase -- has changed its weight and must call this before
    solve(). nCongestion lives inside the pre-pow, so a stale value is both a
    'bad-congestion' rejection and an invalidated proof.

    Reads the exact integer 'congestion' field, never 'congestion_multiplier': the
    recurrence is integer math and the ratio form is lossy.
    """
    prev = node.getblockheader(f"{block.hashPrevBlock:064x}")["congestion"]
    block.nCongestion = next_congestion_multiplier(prev, block.get_weight())
    return block.nCongestion


def create_block(hashprev=None, coinbase=None, ntime=None, *, version=None, tmpl=None, txlist=None,
                 prev_congestion=CONGESTION_ONE):
    """Create a block (with sandbox difficulty).

    prev_congestion is the PARENT block's nCongestion; this block's is derived from
    it and from this block's own weight, exactly as consensus does at ConnectBlock.
    The default is the floor (CONGESTION_ONE), which is the steady state of any
    sandbox chain whose blocks stay under the fullness target — that covers almost
    every functional test. A test that deliberately drives the multiplier up must
    pass the real parent value, or its block will be rejected as 'bad-congestion'.
    """
    block = CBlock()
    if tmpl is None:
        tmpl = {}
    block.nVersion = version or tmpl.get('version') or MIN_BLOCK_VERSION
    block.nTime = ntime or tmpl.get('curtime') or int(time.time() + 600)
    block.hashPrevBlock = hashprev or int(tmpl['previousblockhash'], 0x10)
    if tmpl and tmpl.get('bits') is not None:
        block.nBits = struct.unpack('>I', bytes.fromhex(tmpl['bits']))[0]
    else:
        block.nBits = SANDBOX_N_BITS
    if coinbase is None:
        coinbase = create_coinbase(height=tmpl['height'])
    block.vtx.append(coinbase)
    if txlist:
        for tx in txlist:
            if not hasattr(tx, 'calc_sha256'):
                tx = tx_from_hex(tx)
            block.vtx.append(tx)
    block.hashMerkleRoot = block.calc_merkle_root()
    # After the body is final: the multiplier folds in this block's own weight.
    # nCongestion is a fixed 4 bytes whatever its value, so weight does not depend
    # on it and there is no fixpoint to solve here.
    block.nCongestion = next_congestion_multiplier(prev_congestion, block.get_weight())
    block.calc_sha256()
    return block

def get_witness_script(witness_root, witness_nonce):
    witness_commitment = uint256_from_str(hash256(ser_uint256(witness_root) + ser_uint256(witness_nonce)))
    output_data = WITNESS_COMMITMENT_HEADER + ser_uint256(witness_commitment)
    return CScript([OP_RETURN, output_data])

def add_witness_commitment(block, nonce=0):
    """Add a witness commitment to the block's coinbase transaction.

    According to BIP141, blocks with witness rules active must commit to the
    hash of all in-block transactions including witness."""
    # First calculate the merkle root of the block's
    # transactions, with witnesses.
    witness_nonce = nonce
    witness_root = block.calc_witness_merkle_root()
    # witness_nonce should go to coinbase witness.
    block.vtx[0].wit.vtxinwit = [CTxInWitness()]
    block.vtx[0].wit.vtxinwit[0].scriptWitness.stack = [ser_uint256(witness_nonce)]

    # witness commitment is the last OP_RETURN output in coinbase
    block.vtx[0].vout.append(CTxOut(0, get_witness_script(witness_root, witness_nonce)))
    block.vtx[0].rehash()
    block.hashMerkleRoot = block.calc_merkle_root()
    block.rehash()


def script_BIP34_coinbase_height(height):
    if height <= 16:
        res = CScriptOp.encode_op_n(height)
        # Append dummy to increase scriptSig size to 2 (see bad-cb-length consensus rule)
        return CScript([res, OP_0])
    return CScript([CScriptNum(height)])


def create_coinbase(height, pubkey=None, *, script_pubkey=None, extra_output_script=None, nValue=None, fork=HARNESS_FORK):
    """Create a coinbase transaction.

    If pubkey is passed in, the coinbase output will be a P2PK output;
    otherwise an OP_RETURN output, which a block may pay on both sides of the
    post-quantum fork (D8, F-726). Its value is the subsidy at height on a chain
    whose fork is at fork (default: the running test's chain), unless nValue is given.

    If extra_output_script is given, make a 0-value output to that
    script. This is useful to pad block weight/sigops as needed. """
    coinbase = CTransaction()
    coinbase.vin.append(CTxIn(COutPoint(0, 0xffffffff), script_BIP34_coinbase_height(height), SEQUENCE_FINAL))
    coinbaseoutput = CTxOut()
    if nValue is None:
        coinbaseoutput.nValue = quicksilver_sandbox_subsidy_sats(height, pq_fork_height=_resolve_fork(fork))
    else:
        coinbaseoutput.nValue = nValue * COIN
    if pubkey is not None:
        coinbaseoutput.scriptPubKey = key_to_p2pk_script(pubkey)
    elif script_pubkey is not None:
        coinbaseoutput.scriptPubKey = script_pubkey
    else:
        coinbaseoutput.scriptPubKey = CScript([OP_RETURN])
    coinbase.vout = [coinbaseoutput]
    if extra_output_script is not None:
        coinbaseoutput2 = CTxOut()
        coinbaseoutput2.nValue = 0
        coinbaseoutput2.scriptPubKey = extra_output_script
        coinbase.vout.append(coinbaseoutput2)
    coinbase.calc_sha256()
    return coinbase

def create_tx_with_script(prevtx, n, script_sig=b"", *, amount, output_script=None):
    """Return one-input, one-output transaction object
       spending the prevtx's n-th output with the given amount.

       Can optionally pass scriptPubKey and scriptSig, default is anyone-can-spend output.
    """
    if output_script is None:
        output_script = CScript()
    tx = CTransaction()
    assert n < len(prevtx.vout)
    tx.vin.append(CTxIn(COutPoint(prevtx.sha256, n), script_sig, SEQUENCE_FINAL))
    tx.vout.append(CTxOut(amount, output_script))
    tx.calc_sha256()
    return tx

def get_legacy_sigopcount_block(block, accurate=True):
    count = 0
    for tx in block.vtx:
        count += get_legacy_sigopcount_tx(tx, accurate)
    return count

def get_legacy_sigopcount_tx(tx, accurate=True):
    count = 0
    for i in tx.vout:
        count += i.scriptPubKey.GetSigOpCount(accurate)
    for j in tx.vin:
        # scriptSig might be of type bytes, so convert to CScript for the moment
        count += CScript(j.scriptSig).GetSigOpCount(accurate)
    return count

class TestFrameworkBlockTools(unittest.TestCase):
    def test_create_coinbase(self):
        height = 20
        coinbase_tx = create_coinbase(height=height)
        assert_equal(CScriptNum.decode(coinbase_tx.vin[0].scriptSig), height)
        # F-726: by default the harness's chain forks at block 1, so Curve I and an OP_RETURN output.
        assert_equal(coinbase_tx.vout[0].nValue, quicksilver_sandbox_subsidy_sats(height, pq_fork_height=1))
        assert_equal(coinbase_tx.vout[0].scriptPubKey, CScript([OP_RETURN]))
        assert_equal(create_coinbase(height=height, fork=None).vout[0].nValue, quicksilver_sandbox_subsidy_sats(height))
