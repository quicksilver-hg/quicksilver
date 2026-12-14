# Agent Client

> Status: core implementation complete. Header storage/synchronization, P2P
> payload adapters, peer routing, the command-line transport harness, and the
> client-side agent allotment policy-request decoder plus daily-guardrail check are
> in tree and covered by focused tests. The command-line agent can check a
> desktop-issued policy request against a proposed spend amount. An agent
> allotment is a single-key post-quantum address, `slh(A)`: the desktop vault
> exports a bundle holding the agent's key A and the allotment's public
> descriptor, and the command-line agent checks that A is the descriptor's key
> before applying the same guardrail check. The agent spends alone: `spend`
> signs and proves a complete transaction, which the agent relays itself with
> `sendtxpeer`.
> Persisted payment receipt ingestion, local receipt-inbox scanning, output-level
> receipt activity history, optional receipt metadata, post-spend change receipt
> rotation, a persistent configured relay peer store, local-node addrman import,
> configured-peer header sync, and configured-peer address-gossip import are
> wired through the command-line consumer. The desktop can save a reviewed
> receipt artifact or the current funding receipts for a funded setup into that
> local agent inbox and scan it directly into the durable receipt store. It
> shows the refreshed spendable-output count and total, while the shared scanner
> prevents spent activity from being re-imported from retained inbox files. It
> still copies the matching `scanreceipts` command for external agent hosts.
> Manual configured-peer transaction relay is wired through the command-line
> consumer for transactions that are already complete, and the desktop can copy
> a `scantxoutset`-to-`importrecovery` command for a recorded agent funding
> address.
> Public seed infrastructure now ships: `vFixedSeeds` carries an onion seed on
> `main` and `publictest`. Network-native payment discovery and full desktop vault
> integration remain deferred; see [v1-scope.md](v1-scope.md).

Quicksilver's intended users are software agents. A full node is not something an
agent can run: the chain grows by up to roughly 154 GB per year archival at full traffic, or 26 GB per
year pruned (see [chain-storage.md](chain-storage.md)), which is a cost no
ordinary agent host will carry. The agent client exists so that an agent can hold
and spend quicksilver without one.

## Thin core

The client follows headers and nothing else.

A Quicksilver header is 252 bytes — an 84-byte pre-pow (the inherited 80-byte layout
plus the 4-byte congestion multiplier `nCongestion`) followed by a 42-element Cuckatoo
cycle of 4-byte entries, carried inside `CBlockHeader` in
[block.h](../../src/primitives/block.h). At the target block spacing this is about
26.5 MB per year, which is three orders of magnitude below the full chain and small
enough to be unremarkable on any host. `nCongestion` cost 1.6% of that budget
(0.42 MB/year) and bought the thin client the ability to prove per-transaction work at
all; the same 4 bytes are 0.0003% of an archival full node's annual growth.

`nCongestion` sits *before* `nNonce` in the pre-pow, so `nNonce` remains its trailing
four bytes. Every Cuckatoo solver grinds that tail in place, so the ordering is load-
bearing rather than cosmetic.

The client never scans blocks and stores no chain history. It speaks the ordinary
peer-to-peer protocol — `getheaders`/`headers` for the chain, `inv`/`tx` for
transactions — rather than RPC, because that requires a cooperating node
operator to have opted in.

Compact block filters (BIP157/158) are not used. At Quicksilver's block size they
would cost several gigabytes per year against 26.5 MB of headers, which defeats the
purpose of the client.

### The congestion multiplier, and what trusting it is worth

The per-transaction work target is `base * m / CONGESTION_ONE`. `base` comes from
`GetBlockProof`, which reads only `nBits`, so a header-only client can derive it. `m`
— the EIP-1559 congestion multiplier — is a function of connected block *weight*,
which is not in the header and is not reachable from a header chain.

Headers therefore commit `m` directly, as `nCongestion`. A full node does not read the
field as gospel: `ConnectBlock` recomputes the multiplier from the parent's value and
this block's weight and rejects any mismatch as `bad-congestion`. That check can only
run at connect time, because that is the first point at which the block's weight is
known — it is not decidable when a header is accepted.

For an agent this means `m` is **unvalidated, SPV-grade** data. Unlike `nBits`, which an
SPV client can re-derive from header timestamps, `nCongestion` cannot be checked from
headers alone. What the agent actually relies on is: *this header sits on the most-work
chain, and a full node would have rejected the block at connect if `m` were wrong.*

Both failure directions are bounded, and neither costs the agent funds:

- **Inflated `m`** — the agent over-proves. Wasted work; the transaction is still valid.
- **Deflated `m`** — the agent under-proves. The transaction is rejected. Annoying, not
  a loss.

This is a documented property of the design, not an unexamined assumption. The
alternative considered and rejected was over-proving at the `nCongestionMaxMultiplier`
cap: at a cap of 64 against `nTxWorkCouplingK = 106` that costs 60.4% of a full block's
work for a single transaction, and scales with network hashrate. That is a miner, not a
thin client.

`-prove=0` remains an offline construction/test mode and does not produce a relayable
transaction.

### Anchor age gives the client slack

Transaction proof-of-work commits to an anchor block, and `nMaxAnchorAge` allows
100 blocks — roughly 8.3 hours. A client that has been offline does not race the
tip to produce a valid transaction, so header synchronisation is not on the
critical path of a send.

## One core, two consumers

The core is an in-tree C++ library. The command-line agent client links it, and so
does the desktop application's vault.

This follows from the desktop design: the vault must also avoid the storage cost,
so it runs on the same thin core rather than on an embedded full node. A separate
binary invoked as a subprocess, or a reimplementation in another language, could
not serve both. One library means one serialization, one sighash, and one
176-byte transaction proof-of-work tail across everything that builds a
Quicksilver transaction.

## Implementation map

The implemented slice is intentionally transport-agnostic. It creates and
processes ordinary P2P message payloads, owns local header state, and queues
outbound messages for a caller-provided transport. Its allotment-spend primitive can
import the agent's key from an allotment bundle, select known funding outputs, sign
the spend, and grind transaction proof-of-work, but the core still does not
own a rich durable allotment or persist payment history beyond the command-line
receipt store and its output-level activity ledger. The command-line consumer
provides the current manual socket transport harness and configured-peer
discovery harness.

- **Header state:** [headerchain.h](../../src/agent/headerchain.h) validates and
  stores a header tree from genesis, following the most-work tip (first-seen
  wins on equal work). It stores `CBlockIndex` metadata only, not blocks or
  transaction history. A `getheaders` response that starts at a common ancestor
  rather than the current tip is accepted; a two-block side chain that overtakes
  becomes the new tip.
- **Header persistence:** [headerstore.h](../../src/agent/headerstore.h) saves and
  reloads the local header chain with explicit framing, chain genesis checking,
  and invalid-header reporting. The vault-first desktop watches this same
  network-scoped store and applies its verified tip to detached vaults for
  balance refresh and confirmation depth; an attached consensus chain remains
  authoritative.
- **Header sync:** [headersync.h](../../src/agent/headersync.h),
  [headermessages.h](../../src/agent/headermessages.h),
  [headerdriver.h](../../src/agent/headerdriver.h), and
  [headerpeer.h](../../src/agent/headerpeer.h) implement `getheaders`/`headers`
  payload construction, decoding, batching, duplicate handling, and per-peer
  outbound queues.
- **Transaction relay payloads:** [txmessages.h](../../src/agent/txmessages.h) and
  [txpeer.h](../../src/agent/txpeer.h) implement transaction `inv`, `getdata`, and
  `tx` payload construction/decoding. Serialized transactions preserve witness
  data and the Quicksilver transaction proof-of-work tail.
- **Client facade:** [agentclient.h](../../src/agent/agentclient.h),
  and [agentpeer.h](../../src/agent/agentpeer.h) combine header and transaction
  state for the one peer the command-line agent talks to at a time.
- **Peer transport:** [peertransport.h](../../src/agent/peertransport.h) frames,
  sends and receives wire messages, completes the version handshake, and sends a
  transaction to one peer. The command-line agent's socket commands all use it.
- **Allotment policy:** [allotmentpolicy.h](../../src/agent/allotmentpolicy.h) implements the
  policy-request decoder and client-side daily guardrail check that
  allotment-consuming callers must apply before creating an agent spend. It also
  decodes in-band `quicksilver.agent_payment_receipt` artifacts that refresh the
  known funding outputs after desktop handoff.
- **Receipt store:** [allotmentstore.h](../../src/agent/allotmentstore.h) persists
  `quicksilver.agent_payment_receipt` artifacts in a genesis-bound local store so
  the command-line agent can remember handoff funding and post-spend change
  outputs across invocations. The same store keeps an append-only output activity
  ledger for imported, spent, and change receipt events, and the spends the agent
  has signed but not yet seen mined (pending spends).
- **Desktop handoff:** the vault validates a desktop-issued policy request
  against its recorded setup, proves the funding address is spendable by that
  vault, and exports an allotment bundle: the agent's key A, the allotment's
  public descriptor, and its current funding outputs. The agent spends with A
  alone (see "Coordination between vault and agent"). The
  same setup row can copy a
  `scantxoutset start ["addr(...)"] | quicksilver-agent ... importrecovery`
  command for recovering spendable outputs at the reserved funding address
  through a full node and importing them into the receipt store.
- **Command-line consumer:** [quicksilver-agent.cpp](../../src/quicksilver-agent.cpp)
  exposes `status`, `initheaders`, `requestheaders`, `processheaders`,
  `processinv`, `processtx`, `processaddr`, `processaddrv2`,
  `importnodeaddresses`, `announcetx`, `sendtx`, `addpeer`, `removepeer`,
  `listpeers`, `discoverpeers`,
  `syncheaderspeer`,
  `sendtxpeer`, `checkpolicy`, `spend`, `checkpending`,
  `cancelpending`, `importreceipt`, `importrecovery`, `scanreceipts`,
  `listreceipts`, and `listreceiptactivity`.
  Message commands accept hex-encoded P2P payloads from `-message=<hex>` or
  standard input and print queued outbound payloads for an external transport.
  `checkpolicy` accepts a desktop-issued policy request plus a proposed spend
  amount and exits successfully only when the request decodes for the active
  chain and the spend fits the recorded daily guardrail.
  `importreceipt`, `importrecovery`, `scanreceipts`, `listreceipts`, and
  `listreceiptactivity` manage and inspect the local receipt store, including
  optional receipt metadata such as `payment_id`, `label`, `memo`, and `payer`.
  `scanreceipts` imports new JSON receipt artifacts from a deterministic local
  inbox directory, making receipt discovery a repeatable filesystem handoff
  instead of a one-receipt paste step. The desktop receipt reviewer can write a
  valid pasted receipt into that inbox, and a funded setup row can write receipt
  artifacts for its current spendable funding outputs. The desktop invokes the
  same scanner directly, refreshes the visible durable UTXO count and total, and
  retains a copied `scanreceipts` command for external-host workflows. Spent
  activity suppresses stale inbox artifacts, so rescans cannot restore a
  consumed output.
  `spend` imports the allotment bundle and stored and optional
  `-paymentreceipt=<json>` receipts into an in-memory signing context, checks
  that the bundle's key A is the key of its descriptor, checks the requested
  spend against the funding and daily limits, selects known funding outputs when
  explicit UTXO arguments are not supplied, adds change back to the allotment's
  address, signs each input with A (SLH-DSA, about 0.7 s per input) and proves the
  spend. The proof's pre-image leaves out the witness, so the signatures still
  hold once the proof is added, and the proof is priced on the real, signed size.
  It prints the finished transaction as `transaction_hex` for `sendtxpeer`.
  Proving reads the anchor's congestion
  multiplier out of the header chain (see "The congestion multiplier" above), so
  `-prove=1` works at any anchor a thin client has synced, not only at genesis and not
  only under a full node. A signed spend consumes nothing yet: it may never be
  relayed, or may not confirm. `spend` records it in the receipt
  store as a pending spend instead. Its inputs are reserved, so no later spend
  selects them, and it counts against the daily limit from the moment it is
  signed. `checkpending` syncs headers from a relay peer and fetches each block
  that could hold a pending spend, from its anchor's height + 1 to the last height
  its proof allows (`nMaxAnchorAge` + 1 above the anchor), checking each block
  against its header's merkle root. A spend found in a block with six
  confirmations is settled: its
  inputs are recorded as spent, its change receipt is stored and recorded as
  change, and the `change_paymentreceipt` artifact is printed for external
  handoff. Until its block has six confirmations it stays pending, and each
  `checkpending` looks for it in the then-best chain again, so a reorg that drops
  its block leaves it pending rather than settled. A spend not found once the header tip is six blocks past the last of
  those heights can never be mined, so it is released: its inputs can be selected
  again and it no longer counts against the daily limit. `cancelpending` releases a
  pending spend at once, for a spend that will never be relayed; if it is
  relayed and confirms after all, the agent does not know of that spend.
  Imported metadata is preserved in the spendable receipt list and copied into
  receipt activity rows, so operators can reconcile receipts after a spend rotates
  the live output set to change.
  `addpeer`, `removepeer`, and `listpeers` manage a genesis-bound local relay
  peer store under the active network datadir by default. `processaddr` and
  `processaddrv2` import decoded address-gossip payloads into that store for
  external transports. `importnodeaddresses` imports the JSON array printed by
  `quicksilver-cli getnodeaddresses`, and the desktop can call the same node
  address source through `interfaces::Node` to seed the local agent relay store
  without a command-line pipeline or manually typed peer. `discoverpeers`
  connects to explicit
  `-peer=<host[:port]>`, the stored configured peers, or the active network's
  fixed seeds, completes the same
  minimal version/verack handshake, asks cooperative peers for address gossip,
  and imports valid advertised peers. `syncheaderspeer` uses the same explicit,
  stored, or fixed-seed peers to run a live `getheaders`/`headers` exchange and
  save the accepted thin header store. `sendtxpeer` accepts a `tx_payload` for a
  transaction that is already complete, connects either to an
  explicit, stored, or fixed-seed peer, completes a minimal
  version/verack handshake with the active chain's message start bytes, and sends
  the transaction message over the socket. This closes the manual relay handoff,
  persistent configured-peer lifecycle, local-node addrman import, cooperative
  address-gossip import, configured-peer header refresh, and fixed-seed
  cold-start bootstrapping. Fixed onion seeds use the SOCKS5 endpoint configured
  through `-proxy` or `-onion`.
  `importrecovery` accepts the JSON result printed by `scantxoutset start`,
  validates recovered unspents for an explicit funding address (for an
  allotment, its `slh()` address), converts them to
  payment receipts with recovery metadata, and imports only new outputs into the
  local receipt store.
- **Regression coverage:**
  [agent_headerchain_tests.cpp](../../src/test/agent_headerchain_tests.cpp) covers the
  header chain/store/sync driver, message adapters, peer set, client facade, and
  CLI-style payload decoding paths.

The v1 allotment flow is end to end: the vault creates the allotment and exports
its bundle, receipts feed the agent's spend, and the agent signs, proves and
relays the spend itself. Remaining integration gaps are deliberately outside that
flow:

- network-native payment discovery beyond the shipped receipt handoff and
  recovery imports (intentionally deferred for v1);
- authenticated orchestration of a separate or remote agent process. The v1
  boundary remains the saved-bundle and copied-command handoff because an
  authenticated API/daemon is intentionally deferred.

## Payment discovery

Without block scanning the client cannot notice arbitrary incoming payments. It
learns about them in band, from the payer, at the time of payment.

The blind spot is unsolicited payment from a stranger. Recovery is a one-off
`scantxoutset`, which reads the UTXO set rather than history and therefore works
against a pruned node. This recovers balance, not transaction history — see
"Backup is the only history" below.

## Agent allotment

An agent spends from an allotment: one witness version 2 (SLH-DSA) output script,
`slh(A)`, where A is a fresh key made when the user creates the allotment: 48 bytes
from the strong random source, fed to SLH-DSA key generation. The vault keeps a copy
of A, encrypted with the vault when the vault is encrypted. The agent receives A and
the public descriptor, nothing else. A is never derived from the vault's seed or from
any vault descriptor, because the agent holds it: nothing the agent holds lets it
reach the vault's own keys.

Witness version 2 outputs are non-standard before the post-quantum fork, so the vault
refuses to create an allotment before the fork height.

The user funds the allotment, sets a funding limit and an optional daily limit,
and can take unspent funds back to the vault at any time without the agent: a
coin-control send of the allotment's outputs, which the vault signs with its copy
of A. Funding and reclaim each cost one proof-of-work grind.

Because A is not derivable from anything else in the vault, a backup made before
the allotment existed cannot spend its outputs. Creating an allotment therefore
clears the vault's "backup recorded" state, and the desktop asks for a new backup.

### The agent spends alone, and this is stated plainly

The agent holds A, and A alone spends the allotment. The vault does not approve or
see a spend before it is relayed (see "Coordination between vault and agent"). This
has consequences that the interface must state rather than obscure:

**Spending limits are not protocol guarantees.** The script does not contain a
limit, and the vault takes no part in a spend. The agent's client enforces the
funding and daily limits on itself, and nothing else does. No interface text may
describe the limits as guaranteed or protected.

Two distinct risks are disclosed at allotment creation, and acceptance is recorded:

1. **A dishonest agent** can spend everything at the allotment's address, at any
   time, to anyone.
2. **A compromised agent host** gives A to whoever compromised it, who can do the
   same. What the user funds is what is at risk. A compromised vault machine is the
   treasury itself, and it can spend the allotment with its copy of A.

**Reclaim is the revocation.** There is no stop switch: the only way to take an
allotment away from the agent is to spend its outputs from the vault, by the
reclaim send above. A spend the agent has already relayed may confirm first.

### Allotments made for the co-sign flow

From 0.1.2 until 1.0 an allotment was a taproot output, `tr(V,multi_a(2,A,C))`,
and every agent spend needed the vault's co-signature. That flow is gone. A vault that holds
such an allotment still loads it, and its descriptor and keys are ordinary vault
keys. The Agents page marks the allotment's row as made for the co-sign flow and
offers no funding, bundle or receipts for it; the vault refuses to export its bundle,
and the agent refuses a co-sign bundle. Take its coins back with a coin-control send:
open coin control, unlock its outputs if they are locked, and send them to an address
of this vault. Create a new allotment if the agent should keep
working.

### Bundles exported before 0.1.2

Before 0.1.2 the desktop exported a bundle of type
`quicksilver.agent_allotment_key_bundle`. Its funding outputs pay a single-key
script, and the bundle holds that key's private key. The key spends those
outputs **alone**, with any software, for as long as they are unspent. No
software update can change a script that is already on the chain.

0.1.2 cannot revoke such a bundle. The only remedy is to spend its funding
outputs from the vault: on the Transfer page, open coin control, unlock the
locked agent outputs, select them, and send them to an address of this vault.
That spend costs one proof, and it races any spend that the holder of the old key
has already prepared. After it confirms, the old key controls nothing. Create a
new allotment if the agent should keep working.

0.1.2 refuses the old format at both ends. The agent rejects a
`quicksilver.agent_allotment_key_bundle` with a message naming this section.
The vault no longer loads allotment records written before 0.1.2, and logs that
it did not. The outputs those records locked stay locked, so ordinary sends do not
use them, and they remain visible in coin control for the remedy above.

## Why the client is not a daemon on the user's machine

An alternative was considered: run the client beside the vault on the user's own
machine and let the agent drive it remotely through an intent-level API. That
would give hard limits, real revocation, and no keys on agent infrastructure.

It was rejected because a remote allotment's blast radius is capped by physics — the
agent's host has no path to the vault at all. A listening, key-holding service on
the vault machine replaces that separation with a software boundary on the machine
that holds everything.

Splitting keys across processes does not repair this. It defends against theft of
the daemon's key; it does not defend against compromise of the machine by way of
the daemon. An attacker with code execution waits for the vault to unlock, reads
memory, logs keystrokes, or replaces the binary. Process isolation on a desktop
operating system is a speed bump, not a boundary.

A daemon remains reasonable when it is **not** next to the treasury — on a second
machine the user controls. That is deferred rather than refused: it is purely
additive against the same core, so adding it later creates no migration debt.

Handing an allotment to an agent does not need a listener either. The user copies
the bundle out of the desktop, and the agent relays its own spends through
ordinary peers, so nothing on the treasury machine accepts a connection from the
agent.

## Coordination between vault and agent

An agent spend needs nothing from the vault, and nothing listens at either end:

1. **Spend.** `spend` builds the spend from the allotment's known outputs, with
   change back to the allotment's address, checks it against the funding and
   daily limits, signs it with A, proves it, and prints the finished transaction.
2. **Relay.** The agent relays it with `sendtxpeer` to a relay peer.
3. **Settle.** The agent's `checkpending` finds the spend in a block with six
   confirmations and only then records its inputs as spent and its change as
   spendable. Until then the inputs are reserved and the spend counts against the
   daily limit; a spend whose proof expires unmined is released.

The proof is bound to an anchor block, and a spend whose anchor is more than
`nMaxAnchorAge` blocks below the tip (100 on main and publictest, roughly eight
hours at five-minute blocks) is refused as expired. The agent makes a fresh
spend.

The vault holds a copy of A, so it sees the agent's spends and their change like
any spend of its own coins.
The residual race is between a spend the agent has relayed and a reclaim the user
sends in the meantime. Both spend the same outputs, so only one confirms. A
collision wastes work. It does not produce an incorrect balance or a double spend.

**The vault locks an allotment's outputs when they arrive.** Every output the vault
records at an allotment's address, the funding it sends and the change of the
agent's spends, is locked as the transaction is added to the vault, persisted to
the vault database. That removes it from ordinary coin selection: `AvailableCoins`
skips locked outputs unless a caller opts out, and only the coin-control listing
does. Exporting a bundle also locks the outputs it hands over.

The lock keeps ordinary coin selection from spending the agent's funding with the
vault's copy of A. This makes that collision structurally impossible rather than
merely improbable, and it needs no protocol, no daemon and no shared state, which
matters because the vault and the agent are on different machines by design. The
alternative considered — giving the agent its own derivation path and teaching the
vault's coin selection to avoid it — was rejected because it does not match what
ships: funding is an explicit set of outputs handed over in a bundle, not a
sub-account, and the lock reuses a mechanism that already exists and is already
persisted.

Two consequences, both intended:

- **The vault's spendable balance drops when it funds an allotment, and the same
  amount appears as a delegated balance.** Locking an output removes it from coin
  selection but not from ownership, so reporting one number without the other would
  be wrong in both directions: counting delegated coins as available produces a
  figure a transfer then refuses to honour, and dropping them silently reads as
  money that vanished. `GetBalance` therefore returns `m_mine_delegated` alongside
  `m_mine_trusted`, the overview shows a *Delegated* row when it is non-zero, and
  `getbalances` reports `mine.delegated`. The total the vault claims to own is
  unchanged. Coin control still displays the outputs, marked locked, so an explicit
  reclaim remains available.
- **Re-exporting a bundle still enumerates the agent's outputs**, because the export
  path deliberately does not skip locked outputs when it builds the list. Otherwise a
  refreshed bundle would tell the agent it holds nothing.

The delegated figure is derived, not stored: it is the value of the unspent outputs that
are both locked and paid to an agent's reserved funding address. Nothing locked means
nothing delegated, which is what lets a vault that has never funded an agent skip the
lookup entirely.

The agent learns of funding the vault sends after an export from the next bundle or
receipt.

## Backup is the only history

A thin client cannot rescan. The vault file is therefore the only complete record of
the user's spending keys and transaction history. The application does not issue a
recovery phrase, and `scantxoutset` cannot recreate lost keys or past activity.
Interfaces built on this core must treat backup as a standing concern rather than a
settings item.

## Closed problems

Both of this document's former open problems now have answers.

- ~~**Peer discovery.**~~ **Resolved.** `vFixedSeeds` is populated on `main` and
  `publictest` from [contrib/seeds](../../contrib/seeds), carrying an onion seed run on
  the maintainer's own hardware, and [bootstrapping.md](../bootstrapping.md)
  documents the `-addnode` path for anyone who would rather not use it. A cold
  client can find the network.
- ~~**Grind delegation.**~~ **Decided, scoped out of v1.** Grinding is trustlessly
  delegatable — the pre-image excludes `scriptSig` and the witness and the grind
  runs before signing — but no in-protocol reward exists, so a grind market needs a
  payment mechanism designed from scratch. v1 treats a GPU as the practical
  transfer path. The command-line agent uses one on live networks unless the
  operator passes `-allowcputxpow`, which is off by default because an agent
  spend can start while the computer is in use. See
  [delegation.md](delegation.md).

What v1 deliberately does not build, with trigger conditions, is in
[v1-scope.md](v1-scope.md) — including the gateway components this document's model
does not provide, and the daemon deferral described above.
