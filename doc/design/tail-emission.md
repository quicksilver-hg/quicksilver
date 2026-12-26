# Tail Emission

Quicksilver's base subsidy is a deterministic height function with a bootstrap
ramp and a perpetual tail.

## Curve

The subsidy starts at an initial value, decreases linearly across the bootstrap
window, and then remains at the tail value forever:

```
if height >= bootstrap_blocks:
    subsidy = tail_subsidy
else:
    subsidy = initial_subsidy
              - ((initial_subsidy - tail_subsidy) * height) / bootstrap_blocks
```

The implementation uses integer arithmetic, splitting the multiplication with an
exact floor identity, so every node computes identical values without overflow.

## Curve I, from the fork height

From the fork height `F` (`nPQForkHeight`) to the end of bootstrap `N`, the
subsidy is the lower of the ramp above and curve I, which falls geometrically
from `nForkSubsidy` at `F` to the tail at `N`:

```
if F <= height < N:
    I = tail_subsidy * (fork_subsidy / tail_subsidy) ^ ((N - height) / (N - F))
    subsidy = min(ramp(height), floor(I))
```

Before `F` the ramp alone applies; from `N` on, the tail. If `F >= N` nothing
changes. The subsidy is exactly `nForkSubsidy` at `F` (unless the ramp is
already lower) and exactly the tail at `N`, and it never rises from one height
to the next.

Because it never exceeds the ramp, curve I is a soft fork: nodes that only know
the ramp accept every block that follows curve I.

Consensus computes curve I with integers only, identical on every platform: the
power is written as a power of two, its exponent to 62 fractional bits (a
binary logarithm by repeated squaring, then a Taylor series for the fractional
power), and the result rounded down to whole cinnabar. The work per height is
fixed. Measured against exact arithmetic it is within 1 cinnabar of the exact
value rounded down; `contrib/devtools/curve-i-vectors.py` produces the
reference values the unit tests check.

On main and publictest `nForkSubsidy` is 5 COIN, so from `F` the subsidy falls
from 5 COIN to 1 COIN by height 1,051,920 with no step (about 15 % a year).
Main's fork height is 27,000. On publictest and sandbox it is block 1, so curve
I applies from the first block; sandbox tests move it with
`-testactivationheight=pqfork@<height>`.

## Parameters

The curve is parameterized by:

- `nInitialSubsidy`;
- `nTailSubsidy`;
- `nBootstrapBlocks`;
- `nPQForkHeight` and `nForkSubsidy` (curve I).

The finalized public-network values are an initial subsidy of 50 COIN, a
perpetual tail subsidy of 1 COIN, and a bootstrap window of 1,051,920 blocks
(ten years at the five-minute target spacing). Sandbox uses a 150-block window
so tests cross the tail boundary quickly while exercising the same curve.

## A ceiling, not a schedule

The curve gives the most a block may claim, not what it must claim. Consensus
rejects a coinbase that pays more than the block's subsidy plus its
per-transaction mint allowance, and accepts one that pays less. The difference
is never created. A node started with `-minezeroclaim` mines blocks that claim
nothing.

So the curve, summed over heights, is an upper bound on supply. The coins that
exist are the ones the chain's blocks actually claimed.

## Properties

- height 0 pays the initial subsidy;
- the final bootstrap blocks approach the tail;
- every height at or after the bootstrap boundary pays exactly the tail subsidy;
- the sequence is monotonic non-increasing;
- each per-block subsidy must stay within `MoneyRange`.

The tail means Quicksilver keeps issuing indefinitely. Over time, issuance remains
bounded per block while the total supply can keep growing, so the most the
percentage issuance rate can be trends downward.
