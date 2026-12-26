# Support for Output Descriptors in Quicksilver
This is a simple language which can be used to describe collections of output scripts.
Supporting RPCs are:
- `scantxoutset` takes as input descriptors to scan for, and also reports
  specialized descriptors for the matching UTXOs.
- `getdescriptorinfo` analyzes a descriptor, and reports a canonicalized version
  with checksum added.
- `deriveaddresses` takes as input a descriptor and computes the corresponding
  addresses.
- `listunspent` outputs a specialized descriptor for the reported unspent outputs.
- `getaddressinfo` outputs a descriptor for solvable addresses.
- `generatetodescriptor` takes as input a descriptor and generates coins to it
  (`sandbox` only).
- `utxoupdatepsqt` takes as input descriptors to add information to the psqt.
- `importdescriptors` takes as input descriptors to import into a vault.
- `listdescriptors` outputs descriptors imported into a vault.
- `scanblocks` takes as input descriptors to scan for in blocks and returns the
   relevant blockhashes.
- `getdescriptoractivity` takes as input descriptors and blockhashes (as output
  by `scanblocks`) and returns rich event data related to spends or receives associated
  with the given descriptors.

This document describes the language. For the specifics on usage, see the RPC
documentation for the functions mentioned above.

## Features

Which outputs a transaction may create is narrower than what descriptors can
describe. Before the post-quantum fork height (block 27,000 on main), relay
accepts only P2PKH, P2WPKH and witness v2 outputs and data (`OP_RETURN`)
outputs. From the fork height a block may create only witness v2 (`slh`)
outputs and data outputs. The vault makes only `slh` outputs. `pkh` and `wpkh`
remain so that coins already at P2PKH and P2WPKH outputs can be found and
imported.

Output descriptors currently support:
- Witness v2 outputs (SLH-DSA, post-quantum), through the `slh` function.
- Pay-to-pubkey-hash scripts (P2PKH), through the `pkh` function.
- Pay-to-witness-pubkey-hash scripts (P2WPKH), through the `wpkh` function.
- Any type of supported address through the `addr` function.
- Raw hex scripts through the `raw` function.
- Public keys (compressed and uncompressed) in hex notation, or BIP32 extended pubkeys with derivation paths.

## Examples

- `slh(qprv.../360h/9556h/0h/0h/*h)` describes the witness v2 receiving
  addresses a mainnet vault derives (`/1h/*h` for change); the vault writes
  this descriptor itself. See [SLH-DSA key derivation](design/slhdsa-key-derivation.md).
- `pkh(02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5)` describes a P2PKH output with the specified public key.
- `wpkh(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9)` describes a P2WPKH output with the specified public key.
- `pkh(qpub3rSvqQYDsuvETRKZoLEoiadRxJgm8VjafqCz59GbkNgVqUYZEu5oAEn8BqzqCD4vTXfpdLHLFeinffX4Zp3JaK8soNqAJ9RSRxC3orGZq7t/1/2)` describes a P2PKH output with child key *1/2* of the specified qpub.
- `pkh([d34db33f/44'/9556'/0']qpub3xbKgzsXRc4LP8QQ46n6ALxasearqfi8fGcTryvGdMr82d96b9YkFKhdQz3khDMcuL8wpyQNJ84CyKzazox5gmxN8z7SFEwu2FsPqaZo3YZ/1/*)` describes a set of P2PKH outputs, but additionally specifies that the specified qpub is a child of a master with fingerprint `d34db33f`, and derived using Quicksilver path `44'/9556'/0'`.

## Reference

Descriptors consist of several types of expressions. The top level expression is either a `SCRIPT`, or `SCRIPT#CHECKSUM` where `CHECKSUM` is an 8-character alphanumeric descriptor checksum.

`SCRIPT` expressions:
- `slh(KEY)` (top level only): witness v2 output locked by an SLH-DSA-SHA2-128s
  public key. `KEY` is a 32-byte public key in hex (one watch-only output), a
  48-byte seed in hex (one output with its private key), or an extended key
  whose every derivation step is hardened and that ends in a hardened range
  (`/*h`). A range is derived only from the private extended key.
- `pkh(KEY)` (top level only): P2PKH output for the given public key (use `addr` if you only know the pubkey hash).
- `wpkh(KEY)` (top level only): P2WPKH output for the given compressed pubkey.
- `addr(ADDR)` (top level only): the script which ADDR expands to.
- `raw(HEX)` (top level only): the script whose hex encoding is HEX.

`KEY` expressions:
- Optionally, key origin information, consisting of:
  - An open bracket `[`
  - Exactly 8 hex characters for the fingerprint of the key where the derivation starts (see BIP32 for details)
  - Followed by zero or more `/NUM` or `/NUM'` path elements to indicate unhardened or hardened derivation steps between the fingerprint and the key or qpub/qprv root that follows
  - A closing bracket `]`
- Followed by the actual key, which is either:
  - Hex encoded public keys (either 66 characters starting with `02` or `03` for a compressed pubkey, or 130 characters starting with `04` for an uncompressed pubkey).
    - Inside `wpkh`, only compressed public keys are permitted.
  - [WIF] encoded private keys may be specified instead of the corresponding public key, with the same meaning.
  - `qpub` encoded extended public key or `qprv` encoded extended private key.
    - Followed by zero or more `/NUM` unhardened and `/NUM'` hardened BIP32 derivation steps.
      - No more than one of these derivation steps may be of the form `<NUM;NUM;...;NUM>` (including hardened indicators with either or both `NUM`). If such specifiers are included, the descriptor will be parsed as multiple descriptors where the first descriptor uses all of the first `NUM` in the pair, and the second descriptor uses the second `NUM` in the pair for all `KEY` expressions, and so on.
    - Optionally followed by a single `/*` or `/*'` final step to denote all (direct) unhardened or hardened children.
    - The usage of hardened derivation steps requires providing the private key.

(Anywhere a `'` suffix is permitted to denote hardened derivation, the suffix `h` can be used instead.)

`ADDR` expressions are any type of supported address:
- P2PKH addresses (base58, using the prefixes defined by the selected network).
- P2WPKH (bech32) and witness v2 (`slh`, bech32m) addresses, of the form `hg1...` for mainnet, `phg1...` for publictest, or `shg1...` for sandbox.

## Explanation

### Single-key scripts

Descriptors describe P2PKH, P2WPKH and witness v2 (`slh`) outputs; see
[Features](#features) for which of them a transaction may create.

To describe these, we model these as functions. The functions `pkh` (P2PKH),
`wpkh` (P2WPKH) and `slh` (witness v2) take as input a `KEY` expression, and
return the corresponding *scriptPubKey*. The names of the functions do not
contain "p2" for brevity.

### BIP32 derived keys and chains

Most modern vault software and hardware uses keys that are derived using
BIP32 ("HD keys"). We support these directly by permitting strings
consisting of an extended public key (commonly referred to as an *qpub*)
plus derivation path anywhere a public key is expected. The derivation
path consists of a sequence of 0 or more integers (in the range
*0..2<sup>31</sup>-1*) each optionally followed by `'` or `h`, and
separated by `/` characters. The string may optionally end with the
literal `/*` or `/*'` (or `/*h`) to refer to all unhardened or hardened
child keys in a configurable range (by default `0-1000`, inclusive).

Whenever a public key is described using a hardened derivation step, the
script cannot be computed without access to the corresponding private
key.

### Key origin identification

In order to describe scripts whose signing keys reside on another device,
it may be necessary to identify the master key and derivation path an
qpub was derived with.

For example, when following BIP44, it would be useful to describe a
change chain directly as `qpub.../44'/<coin>'/0'/1/*` where `qpub...`
corresponds with the master key `m`. Unfortunately, since there are
hardened derivation steps that follow the qpub, this descriptor does not
let you compute scripts without access to the corresponding private keys.
Instead, it should be written as `qpub.../1/*`, where qpub corresponds to
`m/44'/<coin>'/0'`. Quicksilver default descriptors use SLIP-44 coin type
 9556 on mainnet and 1 on test chains, rather than type 0.

When interacting with a hardware device, it may be necessary to include
the entire path from the master down. Standardized by
providing the master key *fingerprint* (first 32 bit of the Hash160 of
the master pubkey), plus all derivation steps. To support constructing
these, we permit providing this key origin information inside the
descriptor language, even though it does not affect the actual
scriptPubKeys it refers to.

Every public key can be prefixed by an 8-character hexadecimal
fingerprint plus optional derivation steps (hardened and unhardened)
surrounded by brackets, identifying the master and derivation path the key or qpub
that follows was derived with.

Note that the fingerprint of the parent only serves as a fast way to detect
parent and child nodes in software, and software must be willing to deal with
collisions.

### Including private keys

Often it is useful to communicate a description of scripts along with the
necessary private keys. For this reason, anywhere a public key or qpub is
supported, a private key in WIF format or qprv may be provided instead.
This is useful when private keys are necessary for hardened derivation
steps, for signing transactions, or for dumping vault descriptors
including private key material.

For example, the following descriptor carries the private key for its
output, as a qprv with a specific derivation path:
```
wpkh(qprv.../84'/9556'/0'/0/0)
```


### Specifying receiving and change descriptors in one descriptor

Since receiving and change addresses are frequently derived from the same
extended key(s) but with a single derivation index changed, it is convenient
to be able to specify a descriptor that can derive at the two different
indexes. Thus a single tuple of indexes is allowed in each derivation path
following the extended key. When this descriptor is parsed, multiple descriptors
will be produced, the first one will use the first index in the tuple for all
key expressions, the second will use the second index, the third will use the
third index, and so on.

For example, a descriptor of the form:

    wpkh(qpub.../<0;1;2>/*)

will expand to the three descriptors

    wpkh(qpub.../0/*)
    wpkh(qpub.../1/*)
    wpkh(qpub.../2/*)

When this tuple contains only two elements, vault implementations can use the
first descriptor for receiving addresses and the second descriptor for change addresses.

### Checksums

Descriptors can optionally be suffixed with a checksum to protect against
typos or copy-paste errors.

These checksums consist of 8 alphanumeric characters. As long as errors are
restricted to substituting characters in `0123456789()[],'/*abcdefgh@:$%{}`
for others in that set and changes in letter case, up to 4 errors will always
be detected in descriptors up to 501 characters, and up to 3 errors in longer
ones. For larger numbers of errors, or other types of errors, there is a
roughly 1 in a trillion chance of not detecting the errors.

All RPCs in Quicksilver will include the checksum in their output. Only
certain RPCs require checksums on input, including `deriveaddresses` and
`importdescriptors`. The checksum for a descriptor without one can be computed
using the `getdescriptorinfo` RPC.
