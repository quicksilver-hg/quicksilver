# Transaction PoW

Every non-coinbase Quicksilver transaction carries a Cuckatoo proof. Nodes verify
that proof during relay pool admission and again during block connection.

Transaction PoW is an admission and anti-spam rule. It does not directly mint
coins; Frame-B minting consumes the same validated work at the block reward
ceiling.

## Carriage

Transaction PoW is serialized in the base transaction data so it is part of the
transaction id:

```
nAnchorHeight
nPowNonce
nCycle[42]
```

Coinbase transactions are exempt. All other transactions must carry a proof that
validates under the transaction PoW parameters for the relevant chain context.

## Preimage

The proof preimage binds to transaction intent:

- version;
- inputs by previous output and sequence;
- outputs;
- lock time;
- anchor height;
- PoW nonce.

It excludes script signatures, witness data, and the cycle itself. That lets a
vault grind the proof on the unsigned transaction body and then sign without
invalidating the proof.

## Signatures over the proof (F-623)

The txid covers the proof, so a signature that leaves the proof out leaves the
txid open: anyone holding the signed transaction can grind a new anchor, nonce
and cycle and get a new txid, with every signature still valid. That orphans the
unconfirmed descendants that spend the old txid.

Witness v2 (SLH-DSA, from the post-quantum fork height) closes this for its
`SIGHASH_DEFAULT` and `SIGHASH_ALL` signatures. Their message is BIP341's
key-path message under the `QSPQ/SigHash` tag, followed by `sha_powtail`: the
SHA256 of the 176 bytes the txid serialization ends with, `nAnchorHeight`,
`nPowNonce` and `nCycle[0..41]`, each a little-endian uint32. With one such
signature on a transaction, only a holder of its key can change its txid.
`ANYONECANPAY`, `NONE` and `SINGLE` signatures leave the tail out, since adding
inputs or outputs changes the preimage and needs a new proof. Taproot,
segwit v0 and legacy signatures never cover it.

So a witness v2 signer proves first and signs second. Nothing is circular: the
preimage excludes the witness. A signed witness v2 transaction lives as long as
its anchor; a new proof needs a new signature. The vault refuses to make a
`SIGHASH_DEFAULT` or `SIGHASH_ALL` signature for a witness v2 input of an
unproved transaction.

Relay policy adds one rule for every transaction, whatever its signatures: a
replacement that differs from its conflict only in the proof is refused (see
[work-based-relay.md](work-based-relay.md)). That is policy, not consensus: a
miner can still mine a re-ground transaction where its signatures stay valid,
which is every transaction before the fork, and secp256k1 spends until the
sunset.

## Anchors

Transaction PoW is anchored to recent chain context. The anchor prevents old
proofs from remaining mineable indefinitely and lets the required work floor
track chain conditions. A transaction whose anchor ages out is no longer mineable
and should be evicted from the relay pool with its descendants.

## Validation

For non-coinbase transactions, validation checks:

```
CuckatooVerify(nCycle, keys_from_tx_pow_preimage, nTxEdgeBits)
CuckatooProofHash(nCycle) <= GetTxPowTarget(anchor_context)
```

The same predicate gates relay pool admission, block connection, and Frame-B mint
eligibility.
