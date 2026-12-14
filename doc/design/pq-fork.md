# The post-quantum fork (F-724)

Quicksilver 1.0 adds a post-quantum output type and then retires secp256k1
signatures. Both happen by soft fork at two fixed heights:

| height | name | what starts |
|---|---|---|
| `F` (`nPQForkHeight`) | fork | witness v2 (SLH-DSA) rules; new outputs must be witness v2 or `OP_RETURN`; issuance curve I |
| `S` (`nSecpSunsetHeight`) | sunset | no ECDSA or Schnorr signature verifies any more |

`S − F` is 288 blocks, one day at the five-minute block target. On main the 1.0
release fixes `F` at block 27,000 and `S` at block 27,288, as its release notes
state. On publictest and sandbox both are "never"; sandbox tests set them with
`-testactivationheight=pqfork@<height>` and `secpsunset@<height>`.

## Why

Every Quicksilver coin before the fork is locked by a secp256k1 key. If that
curve falls, every coin whose public key has been revealed can be taken by
whoever breaks it first, and spending a coin reveals its key. A new output type
protects only the coins that move into it, so the fork comes in two steps: open
a safe place to move to, then close the old door.

## The scheme: SLH-DSA-SHA2-128s

Witness v2 outputs use SLH-DSA-SHA2-128s (FIPS 205), alone, with no hybrid and
no fallback.

- **Its only assumption is SHA-256,** which the chain already relies on for
  txids, merkle roots and addresses. Lattice schemes (ML-DSA, Falcon) were
  ruled out: they add a second hardness assumption that would need revisiting
  if lattices are the next thing to fall.
- **Its public key is 32 bytes,** so the key is the witness program itself. A
  witness v2 address is an ordinary bech32m address (`hg1…` on main) whose
  program is the key, not a hash of it. Revealing an SLH-DSA public key is
  harmless.
- **Its signature is 7,856 bytes,** or 7,857 with an explicit sighash byte. Verification is fast and
  signing is slower than Schnorr.
- The implementation is vendored under `src/crypto/slhdsa/`, uses the tree's own
  SHA-256 and SHA-512, and is pinned to the FIPS 205 known-answer tests. It adds
  no dependency.

The vault derives these keys from the seed it already holds, so a backup made
before the fork restores them. See [SLH-DSA key derivation](slhdsa-key-derivation.md).

## Rules from the fork height `F`

### Witness v2

A witness v2 output with a 32-byte program is spent by a witness of exactly one
element: the signature. There is no script path and no annex. The signature is
checked against a message built like BIP341's key-path message, under the tag
`QSPQ/SigHash`.

For `SIGHASH_DEFAULT` and `SIGHASH_ALL` (no `ANYONECANPAY`), the message also
commits to the transaction's proof-of-work tail: its anchor height, nonce and
42 cycle edges. So nobody but the key holder can re-grind a signed transaction
into one with a different txid, and a witness v2 signer proves first and signs
second. The other sighash types leave the tail out, so transactions built
together with `ANYONECANPAY` stay possible but can be re-ground.
[Transaction PoW](transaction-pow.md) has the byte layout.

A witness v2 input counts as one signature operation, like P2WPKH.

Before `F`, witness v2 is unencumbered by consensus and refused by relay policy,
like every other unused witness version. Giving it rules only restricts
what was valid, which is why this is a soft fork.

### Outputs

From `F`, every output of every transaction in a block, the coinbase included,
must be a witness v2 SLH-DSA program or begin with `OP_RETURN`. Otherwise the
block is invalid (`bad-txns-output-not-pq`). Coins already locked by secp256k1
keys stay spendable until the sunset, but they can only be paid into witness v2.

### Issuance

From `F` the block subsidy follows curve I: it starts at 5 Hg and falls
geometrically to the 1 Hg tail at height 1,051,920, then stays at 1 Hg. It never
exceeds the earlier schedule, so it is also a soft fork. See
[Tail emission](tail-emission.md).

## Rule from the sunset height `S`

From `S`, any attempt to verify a non-empty ECDSA or Schnorr signature fails the
script. A coin still locked only by a secp256k1 key at `S` can never move again:
it is frozen, not stolen. Nothing else changes at `S`.

## Moving coins

From `F` the vault and the desktop application create witness v2 addresses by
default, for receiving and for change.

Spending from an address reveals its key, and one key covers every coin at the
address, so each old address has to be emptied all at once:

- `migrationplan` lists every address of the vault that is not yet witness v2
  and holds coins, and how moving each would go. It changes nothing.
- `migrateaddress` moves every coin at one address to a new witness v2 address
  of the same vault. It signs and grinds the transactions and returns them
  without broadcasting. It is refused before `F` and from `S`.

Large transactions need more proof of work, and a witness v2 spend is about 8 KB
per input. A big migration can grind for hours. The vault must stay unlocked
for the whole grind, because it signs after the grind.

## Relay

Relay refuses a replacement transaction that differs from one already in the
relay pool only in its proof-of-work tail (`replacement-pow-tail-only`). This
covers the transactions that the sighash does not protect: secp256k1 spends
before `S`, and witness v2 spends signed with `ANYONECANPAY`.

## What the fork does not change

- **Block proof of work** stays Cuckatoo, and the per-transaction work rule is
  unchanged. Witness v2 bytes get no discount.
- **P2P encryption** (BIP324) still uses secp256k1 key exchange. Recording
  traffic today and breaking it later would reveal only who relayed which
  public transaction. A post-quantum key exchange can follow 1.0.
- **There is no chain restart.** Every block before `F` stays valid and nodes that
  do not upgrade follow the chain, but they do not enforce the new rules.

## Review

Review is welcome on the witness v2 verification path
(`src/script/interpreter.cpp`), the sighash and its proof-of-work tail, the
vendored SLH-DSA code, the output rule and the sunset. Open an issue on the
repository. Security findings go to the maintainers' address in `SECURITY.md`,
not to a public issue.
