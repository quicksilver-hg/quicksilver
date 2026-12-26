# SLH-DSA key derivation in the vault (F-724)

Witness version 2 outputs are locked by an SLH-DSA-SHA2-128s public key (FIPS 205): the 32-byte witness
program is the key itself. The vault derives these keys from the HD seed it already holds, so a vault
backup made before witness v2 existed restores the same SLH-DSA keys. No new backup is needed.

## Derivation

1. **BIP32 path, every step hardened:** `m/360h/<coin>h/<account>h/<chain>h/<index>h`
   - `<coin>` is the vault's SLIP-44 coin type, the one its other descriptors use (9556 on main, 1 on
     publictest and sandbox);
   - `<account>` is 0;
   - `<chain>` is 0 for receiving addresses and 1 for change.

   SLH-DSA has no public derivation, so nothing would be gained by an unhardened step; hardening them all
   keeps a leaked child key from exposing its siblings.
2. **Seed:** with `k` the child's 32-byte private key and `c` its 32-byte chain code,
   `seed = HMAC-SHA512(key = "Quicksilver SLH-DSA seed", data = k || c)[0..48]`.
   The key is the 24 ASCII bytes of that string, without a terminator.
3. **Key pair:** FIPS 205 `slh_keygen_internal` with `SK.seed || SK.prf || PK.seed = seed`
   (bytes 0–15, 16–31 and 32–47). The public key is `PK.seed || PK.root` (32 bytes).

Signing uses pure FIPS 205 `slh_sign` in its deterministic variant (no added randomness) with an
**empty context**. The empty context is reserved for witness v2 spends: any other signature made with these
keys must use a distinct, non-empty context, so it can never be valid as a spend.

## Descriptor

`slh(KEY)` is a top-level descriptor; it cannot appear inside `sh()`, `wsh()` or `tr()`. `KEY` is either

- a 32-byte public key in hex: one watch-only output, or
- an extended key whose every step is hardened and that ends in a hardened range, as the vault writes it:
  `slh(<xprv or xpub>/360h/<coin>h/0h/<chain>h/*h)`.

Because each key needs the child's private key, a range is derived only with the private extended key.
The vault stores every derived public key in its descriptor cache (vault record `vaultdescriptorslhcache`),
the way it caches hardened derivation for its other descriptors. The public form of a range (what
`listdescriptors` prints without private keys) can therefore be watched only at the indices already in
that cache.

## Look-ahead

Each key takes about 94 ms to generate. A `slh()` descriptor keeps a look-ahead of 20 keys, or `-keypool` if
that is smaller, instead of `-keypool`'s 1,000 (which would take over a minute and a half per chain).
Twenty is the usual gap limit, so a restore from seed finds payments as long as no more than twenty
consecutive addresses went unused. From the fork height `keypoolrefill <n>` still derives `n` keys when asked; before it a `slh()` descriptor
derives none, as nothing can be paid to it yet.

## From the fork height: post-quantum addresses only (D8)

From the post-quantum fork height every output that a block creates must be a witness v2 output or a data
output (a script that starts with `OP_RETURN`). A block with any other output, the coinbase included, is
invalid (`bad-txns-output-not-pq`). Once the next block is at the fork height, a node refuses such a
transaction from its relay pool (`output-not-pq`) and does not penalise the peer that relayed it.

At every height the vault makes only slhdsa addresses and change, refuses to pay any other address, and
spends only slhdsa coins. There is no `-addresstype` or `-changetype` option: in `quicksilver.conf` either is
logged as unknown and ignored, and on the command line it is refused. The desktop application shows no address
type choice and refuses other addresses on the send page. The agent pays only slhdsa addresses.

Coins at secp256k1 addresses could be spent by consensus, into slhdsa addresses, only until the secp256k1
sunset height. The vault leaves them out of every balance and never selects them; `listunspent` lists them
with `spendable` false.

## Test vector

BIP32 seed `000102030405060708090a0b0c0d0e0f`, path `m/360h/1h/0h/0h/0h`:

| | |
|---|---|
| child private key `k` | `5e84766b80dd02240d34ec6694476af7c56e63727c17d7ab84968d333fada90e` |
| child chain code `c` | `018f7882cbaad26ade32fff658fe1cca1da12c0b8090aebe4dde42a55295b19b` |
| 48-byte seed | `302289f94a6b32073f32ada1337aecebcf387de3b8ebb50e37c5979c2b07628465707f672498194c14aaa0f0b5e0043d` |
| public key (witness v2 program) | `65707f672498194c14aaa0f0b5e0043dc6711f84f1d1c6b104278300302e5a74` |

The unit test `slhdsakey_tests/derivation_vector` checks these values; they were computed independently
with the Python test framework's SLH-DSA implementation.
