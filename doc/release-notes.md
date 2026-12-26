Quicksilver release notes
=========================

These notes describe each Quicksilver release, newest first.

Release status
==============

- 1.0 is the first release that is not a test release. The 0.1.x releases
  before it were test releases.
- Tagged releases are published as signed binaries (Ubuntu
  packages and a Windows installer) on the repository's Releases page. Verify
  them as described in [release-verification.md](release-verification.md),
  which also gives the release signing key. There is no update-notification
  channel.
- Report ordinary bugs through this repository's issue tracker.
- Report security-sensitive issues using the process in [../SECURITY.md](../SECURITY.md).

How to upgrade
==============

Run 1.0 before block 27,000, the post-quantum fork height. A node older than
1.0 does not check the post-quantum rules, and the blocks an older miner makes
from that height are invalid. To upgrade, stop Quicksilver cleanly, back up
your vaults, then install 1.0 over the earlier release. Vaults, configuration
and the data directory carry over; no reindex is needed.

Compatibility
=============

GitHub Actions workflows run for repository pushes and pull requests. Source
builds are expected to follow the platform build notes in `doc/build-*.md`.
Release binaries are built for Ubuntu 22.04 and 24.04 and for 64-bit Windows.
macOS is not supported.

Notable changes
===============

- Fresh Quicksilver mainnet, publictest, and sandbox chain parameters.
- Feeless transaction policy with per-transaction proof-of-work.
- Cuckatoo block proof-of-work and mining interfaces for external solvers.
- CoinStats index reward accounting includes Frame-B mint allowances. A local
  CoinStats index created by an earlier development snapshot must be rebuilt
  once with `-reindex`; the node rejects the old semantic index version rather
  than reporting incorrect negative unclaimed rewards.
- Quicksilver vault, RPC, GUI, package, and desktop identity.
- An onion fixed seed on `main` and `publictest`, and no DNS seeds at all. A
  node that cannot reach Tor needs an explicit peer configured with `-addnode`,
  `-connect`, or `-seednode`; see `doc/bootstrapping.md`.

Changes in 1.1.0
================

- The vault makes, pays and spends only slhdsa addresses, at every height.
  The `-addresstype` and `-changetype` options are removed: in
  `quicksilver.conf` either is logged as unknown and ignored, and on the
  command line it is refused. A new vault gets only its two slhdsa
  descriptors, and the desktop's receive page no longer offers an address
  type.
- A coin at a base58 or bech32 address, which cannot move since the secp256k1
  sunset (block 27,288), is now left out of every balance and is never
  selected. `listunspent` lists it with the new field `spendable` set to
  false. Picking such a coin by hand gives "Insufficient funds: only slhdsa
  coins can be spent."
- Removed RPCs: `migrationplan` and `migrateaddress` (their window closed at
  the sunset), `signmessage`, `signmessagewithprivkey`,
  `signrawtransactionwithkey` and `combinerawtransaction` (`combinepsqt`
  remains). `verifymessage` remains for base58 addresses, and the desktop's
  Signatures dialog now only verifies.
- Output descriptors are limited to `slh`, `pkh`, `wpkh`, `addr` and `raw`.
  P2SH, P2WSH and Taproot addresses no longer decode. When a vault loads, it
  drops its `tr()` descriptors (no Taproot output was ever created on main),
  any address book entry whose address no longer decodes, and any agent
  allotment whose funding descriptor is not `slh()`, and the vault log names
  each one. Restoring a `.qsva` archive drops the same records, and an
  archive holding an address of another network is refused.
- At every height a transaction may spend only P2PKH, P2WPKH and witness v2
  outputs (`bad-txns-spent-output-type`), and witness v2 is SLH-DSA. P2SH,
  P2WSH, Taproot, bare multisig, `OP_CHECKLOCKTIMEVERIFY`,
  `OP_CHECKSEQUENCEVERIFY` and `OP_SHA1` are no longer evaluated. No block on
  main ever created or spent any of these, so every block on main still
  validates. The BIP 34, BIP 66, BIP 68, BIP 113 and segwit rules apply from
  block 1.
- A peer that relays an invalid witness v2 spend is now disconnected, as for
  any other invalid signature.
- A PSQT keeps only Quicksilver's own fields: Taproot fields, redeem and
  witness scripts, hash preimages, partial signatures and BIP 32 derivation
  paths are now unknown records. The `bip32derivs` argument of
  `vaultprocesspsqt`, `descriptorprocesspsqt` and `vaultcreatefundedpsqt` is
  removed, and the arguments after it move up one place (`finalize` is now
  the fourth argument of `vaultprocesspsqt` and `descriptorprocesspsqt`).
- `quicksilver-tx` loses `sign=`, `load=` and `set=`.
- Removed options: `-bytespersigop` (a transaction's virtual size is now its
  weight divided by 4), and the `-permitbaremultisig` and `-rest` notices.
- Version-bits (BIP 9) deployment signalling, which no deployment used, is
  removed: the `getdeploymentinfo` RPC, the `-vbparams` option, the `rules`
  and `vbavailable` fields of `getblocktemplate`, and the "Unknown new rules
  activated" warning. `getblocktemplate` no longer needs a `rules` list; a
  request that still sends `{"rules": ["segwit"]}` gets the same template.
  Blocks keep version `0x20000000`.
- `getblocktemplate` can be called with no argument.
- Publictest and sandbox now reach the post-quantum fork at block 1 and the
  secp256k1 sunset at block 2. On sandbox, `-testactivationheight` takes only
  `pqfork` and `secpsunset`, and `pqfork@never` turns both off.
- Package relay is removed. The `submitpackage` RPC is gone, a node no longer
  fetches a missing parent to validate it together with its child, and
  `testrelaypoolaccept` takes an array of exactly one transaction. A
  transaction that would take a relay pool chain past its limits is refused,
  with no exemption for a small child; replacing the last transaction of a
  full chain by more work is still accepted. `txpackages` is no longer a
  logging category: a node started with `-debug=txpackages` or
  `-debugexclude=txpackages` refuses to start until the option is removed.
- The offline signing tutorial is removed: it relied on a vault without keys
  watching another vault's descriptors, which a public `slh()` range does not
  allow.
- Restoring a `.qsva` archive into a vault without private keys no longer
  fails at the vault's slhdsa descriptors. An archive made by 1.1.0 carries the
  public keys of each `slh()` range, so the restored vault watches those
  addresses, but it cannot derive further ones. An archive made by 1.0
  restores its slhdsa descriptors only into a vault that already holds them;
  any other import of it is refused before anything is written.
- With `-avoidpartialspends` or `avoid_reuse`, the vault now spends an
  address's coins in groups small enough for one standard transaction (about
  49 slhdsa coins). Before, a transfer from an address holding many coins
  failed.
- `analyzepsqt` now names `signer` as the next role for an slhdsa input that
  lacks only its signature, and lists that input under `missing.signatures`.
  Before, it said `updater`.

Changes in 1.0
==============

- From the post-quantum fork height (block 27,000), new addresses and change
  are `slhdsa` addresses: witness version 2, signed with SLH-DSA-SHA2-128s
  (FIPS 205), a post-quantum signature scheme. The keys derive from the
  vault's existing seed, so a backup made before 1.0 restores them and no new
  backup is needed. A transfer from an slhdsa address is larger (a 7,856-byte
  signature per input) and signing takes about 0.7 seconds per input on a
  2012-era desktop processor. Before the fork height, slhdsa addresses are
  refused.
- From the secp256k1 sunset height (block 27,288), a coin whose spend needs a
  secp256k1 signature can no longer move: this covers every base58, bech32 and
  bech32m address. Move such coins to an slhdsa address between the fork
  height and the sunset height. Run `migrationplan` to see which addresses
  still hold such coins and how long moving each would take, then
  `migrateaddress` once per address; it returns signed transactions to submit
  with `sendrawtransaction`.
- New RPCs `migrationplan` and `migrateaddress` move coins from secp256k1
  addresses to slhdsa addresses between the fork height and the sunset height,
  one whole address at a time.
- From the fork height the miner pays the block reward only to an slhdsa
  address, or to a data output for a miner who claims no reward. A block that
  pays anything else is invalid. The desktop picks an slhdsa payout address on
  its own.
- From the post-quantum fork height a block may create only slhdsa outputs and
  data (`OP_RETURN`) outputs. The vault, the desktop and the agent make and pay
  only slhdsa addresses, and the address-type settings are ignored. Coins at
  older addresses can still be spent, into slhdsa addresses, until the
  secp256k1 sunset height.
- From the fork height the block subsidy follows curve I: it falls smoothly
  from 5 Hg at the fork to the 1 Hg tail at block 1,051,920, and is never
  above the earlier linear schedule.
- A new vault no longer gets a Taproot (`tr()`) descriptor, and change no
  longer becomes Taproot to match a Taproot recipient. Existing vaults keep
  their Taproot descriptors, and one can still be added explicitly. Taproot
  puts the public key on the chain.
- A vault whose only receiving descriptor is Taproot (`tr()`) can no longer
  make change, so it cannot send. Add an slhdsa descriptor first with
  `importdescriptors`. (A vault that also has the standard bech32 descriptor
  gets one on its own when it is loaded or unlocked.)
- The pre-1.0 releases (0.1.1 to 0.1.11) were test releases. Their release
  pages are removed; their tags remain, and `doc/release-notes.md` keeps their
  notes.
- An agent allotment is now a single-key post-quantum address, `slh(A)`. The
  vault makes A from fresh random bytes, keeps a copy, and gives A to the
  agent, which spends alone. The vault takes unspent funds back with a
  coin-control send. The agent enforces the funding and daily limits itself;
  nothing on the chain or in the vault does, so what you fund is what is at
  risk if the agent's computer is compromised. An allotment can be created
  only from the post-quantum fork height. Outputs paid to an allotment are
  locked when they arrive.
- The co-sign flow is removed: the Agents page's spend request panel (Review,
  Co-sign and broadcast, Refuse), the Stop button, and the `quicksilver-agent`
  commands `signbundle` and `checkbundle`. `spend` replaces `signbundle`: it
  prints the signed, proved transaction as `transaction_hex` for `sendtxpeer`.
  The agent refuses a co-sign bundle.
- A `tr(V,multi_a(2,A,C))` allotment made by 0.1.2 to 0.1.11 still loads, and
  the Agents page marks it as made for the co-sign flow. Take its coins back
  with a coin-control send.
- Vault passphrases are now protected by a key derivation about ten times
  stronger. A vault you already have keeps its current strength until you
  change its passphrase; change it (Settings → Change Passphrase, or
  `vaultpassphrasechange`) to upgrade.
- A node now asks pruned peers for blocks up to 2016 deep and seeks them while
  it is within 1008 blocks of the tip; pruned peers older than 0.1.10
  disconnect a node that asks for more than 288.
- Value you hand to an agent no longer shows as pending. It shows as delegated
  once the transfer that funds the agent is accepted, and under neither figure
  before that.
- The *Mask values* menu item is now *Hide balance*, matching the Home button.
  While it is on, the ledger also hides each transaction's sign and type,
  actions that would copy an amount or a payment request are turned off, and
  the new-transaction notification hides the amount and direction.
- Copying an amount now copies its unit too (for example `1.50000000 Hg`), and
  the amount field accepts it pasted back. "Hg" is shown in a muted colour so
  it stands apart from the number.
- The agent tracks the spends it signs until they settle.
  `quicksilver-agent checkpending` records a spend once it has 6 confirmations
  and releases one whose proof expired unmined; `cancelpending` releases a
  spend that will never be relayed.
- Only its signer can change a post-quantum transaction's txid: default and
  ALL signatures cover its proof of work, so the vault proves a transfer before
  signing it. Relay refuses a replacement that differs from a pooled
  transaction only in its proof of work. A transfer is refused before it starts
  if the vault's timed unlock would end before the proof is expected to finish.
- With more than one vault loaded, the vault selector sits in the page header,
  in place of the vault name.
- Before the post-quantum fork height, relay accepts only transactions whose
  outputs pay base58 or bech32 key-hash addresses, or data (`OP_RETURN`)
  outputs. The vault, the RPCs and `quicksilver-tx` no longer make Taproot,
  P2SH, P2WSH, multisig or pay-to-anchor outputs. Removed: `createmultisig`,
  `-permitbaremultisig`, `-addresstype=bech32m` and `-changetype=bech32m` (now
  ignored with a warning), and `doc/multisig-tutorial.md`. Coins already at
  such outputs can still be spent.
- The Network page opens with the node's status. The Tor setup steps moved to
  Settings → Options → Network; while no Tor proxy is set, the Network page
  points there. The Network page and the Options dialog fit a 1200×800 screen
  at default text size.
- The console sends commands to the vault open in the main window and names
  it.
- On Windows, memory that holds vault keys is now locked on an ordinary
  desktop, so the locked-memory warning no longer shows there.

Changes in 0.1.11
=================

- The first-run screen now offers an **Enable Consensus** box beside the
  storage choices. It starts unticked: leave it and no node starts, as
  before. Tick it and the node starts as soon as the desktop opens. The
  screen now gives the storage cost once, as first-year growth: "If you
  enable Consensus, it also keeps a copy of the Quicksilver blockchain
  there: about 2 GB in the first year (1 GB of block data and 1 GB of chain
  state), growing after that."
- Each network now asks its own question. The first visit to the public
  test network or the sandbox, from Network or with `-chain`, shows the
  first-run screen for that network. The data folder is shown locked there:
  "This folder is shared by all networks and can only be changed on first
  run." Once a network's choice is made, switching to it no longer asks.
- With Consensus off, Home's Node panel is now one line, "Consensus is off.
  The vault keeps your keys and addresses but can't see incoming payments or
  send.", and a **Turn on Consensus…** button that opens the Consensus page.
  That page is shorter and is now the only place the full cost is given.
- A block mined on a graphics card now carries a time within about a minute
  of when it was found. Before, the miner set the time once per search
  window of 4096 graphs, which on a card lasts one to two and a half hours,
  so a block could carry a time long before it was found. The miner now
  sizes each window to about one minute from its measured rate and refreshes
  the time before each one. With several cards, each window is split evenly
  between them.
- Version 3 transactions are no longer standard. Version 3 carried Bitcoin's
  TRUC relay rules, which exist for fee bumping; Quicksilver has no fees and
  the vault builds only version 2. A version 3 transaction is now refused
  for relay with the reason `version`, and `quicksilver-tx nversion=3` is
  refused. Consensus is unchanged: a block may still contain one.
- On the Sign / Verify message page, Alt+A now opens the address book. It
  did nothing before, because "Clear All" used the same key. "Clear All" no
  longer has a shortcut, as on the Transfer page.

Changes in 0.1.10
=================

- A new desktop now keeps the full chain. The storage limit on the first-run
  screen starts unticked, and the launch and consensus pages now say the
  full chain is kept by default. A data directory that already chose pruning
  keeps its choice. A `-prune` given on the command line at first run now
  applies to that run only and is no longer saved into the desktop settings.
- Pruning keeps more. A pruned node now keeps the last 2016 blocks (about a
  week) and serves them to peers, instead of 288. On main and publictest,
  `-prune` targets below 2956 MiB are raised to 2956 MiB with a warning
  (`Configured -prune target %u MiB is below the minimum for this chain;
  using %u MiB.`); sandbox keeps a 550 MiB floor. The desktop's prune target
  and the smallest size in Settings are now 4 GB, and a smaller size saved by
  an earlier version, such as the old 2 GB default, is raised to 4 GB once.
- On main, the node now carries trust anchors: block heights with the hash
  each must have. It refuses a header at an anchor's height that has another
  hash, and a fork from below the newest anchor it already holds; neither
  check can be turned off. The newest anchor, at height 21000, also sets
  main's default minimum chain work and default assumed-valid block
  (`-assumevalid=0` still checks every block). Publictest and sandbox carry no
  anchors.
- On main, the miner now waits until a peer has sent this node block headers
  and the node has caught up with them, so it no longer mines on a tip the
  network has already passed. While it waits, `getminingstatus` reports
  `waiting_for_sync`, the Mine page shows Waiting, and with no peers it reads
  `Network connection has not been made, awaiting peers. Mining is paused
  until this node has synchronized with the network.` The "Mine with no
  peers?" question no longer appears on main. On sandbox and publictest a
  node may still mine alone: the new `-minewithoutpeers` option is on by
  default there and is not available on main.
- Quitting Quicksilver, or unloading a vault with `unloadvault`, while a
  transfer's proof of work is running now stops that proof of work and waits
  for it to end before the vault is closed. Cancelling now reaches only the
  transfer it was meant for: a cancel no longer carries over to the next
  transfer, and closing one vault no longer cancels another vault's transfer.
- Home's Backup row now goes back to `Needed` as soon as an RPC or console
  command changes what a backup must hold (`importdescriptors`,
  `importvaultarchive`, deactivating a descriptor, `vaultpassphrasechange`).
  Before, it showed the old state until the vault was selected again.
- When the bundled Tor stops after the node has started, the node now
  notices within about ten seconds and warns: `The bundled Tor has stopped,
  so this node cannot reach onion peers. Restart Quicksilver to start it
  again.`
- A desktop started without consensus now writes `debug.log`. Before, it kept
  its log lines in memory until consensus was turned on.
- On Windows, a vault backup and a PSQT file can now be saved to, and a PSQT
  file loaded from, a folder or file name with characters outside the
  system's code page, such as `☿`.
- The vault now refuses to co-sign an agent allotment spend that would take
  the allotment over its daily limit in the current UTC day: `This spend
  would take the agent allotment over its daily limit. The limit resets at
  00:00 UTC.` The limit is still not a protocol guarantee.
- Coin control is always available on the Transfer page; the "Enable coin
  control" setting is gone.
- On the Transfer page, Alt+A opens the address book and Alt+P pastes an
  address, for the recipient row that has, or last had, the focus. "Clear
  All" no longer has a shortcut. A payment link or agent funding request
  that arrives while a transfer is being prepared now says `A transfer is
  already being prepared, so this recipient was not added. Finish or cancel
  that transfer, then try again.` If the available balance cannot be read,
  "Use available balance" says so instead of entering 0.
- Automatic coin selection, in the desktop's Send and in `sendmany`, `send`,
  `sendall`, `fundrawtransaction` and `vaultcreatefundedpsqt`, now follows
  the vault's `avoid_reuse` flag, as `sendtoaddress` did. Coins picked by
  hand are still spent as picked.
- The desktop's connection icon is now four signal bars: all shaded with no
  peers, one more lit at each level, and a cross over them when networking is
  off. The Mine / Mint icon is a Cuckatoo cycle around the Quicksilver mark,
  and the other icons the desktop still uses are redrawn in the same outline
  style.
- `backupvault` now refuses a destination that already exists unless its new
  `overwrite` argument is true, and returns the backup's absolute path. A
  replaced file, from the RPC or the desktop, is replaced only after the new
  copy passes its check. Save dialogs now ask before replacing a file whose
  name the dialog completes with its extension.
- Vault archives are now version 2 and keep each transaction's abandoned,
  conflicted or pending state, so a cancelled transfer is not rebroadcast
  after a restore. Archives of any size now restore. Version 1 archives still
  import; 0.1.9 and earlier cannot read a version 2 archive.
- The vault now overwrites deleted records on disk (SQLite secure delete)
  and reports a failed write while encrypting or changing the passphrase.
  Managing Vaults now says that encrypting an existing vault does not
  guarantee its unencrypted keys are gone from the disk.
- After a block reorganisation, a vault's pending balance no longer counts
  coins twice: only the transactions of the most recently disconnected block
  count, and a kept spend counts only if its own inputs were counted.
- Secrets are kept out of logs: sensitive values read from `settings.json`,
  I2P private keys in error messages and SOCKS5 credentials are no longer
  written to `debug.log`. The console no longer keeps in its history commands
  that can carry keys or descriptors, such as `createvault`,
  `importdescriptors` and `exportvaultarchive`. A failed write of
  `settings.json` is now reported, and Tor and I2P key files are replaced
  only once the new file is complete.
- RPC output: `getblockstats` `subsidy` now includes the block's transaction
  mint allowance; with `-coinstatsindex`, `gettxoutsetinfo` adds
  `total_subsidy` and `total_mint_allowance`; `getblockheader` reports the
  block's own `target`; `decodepsqt` shows `"sighash": "DEFAULT"` instead of
  `""`; transaction results gain `agent_allotment` on a spend co-signed for an
  allotment; `lastprocessedblock` is left out until the vault has processed a
  block, instead of stopping the node during `-reindex`.
- Startup now refuses options it used to accept or misread: `-mocktime` other
  than 0 outside sandbox, `-cuckatoosolvertimeout` outside 1 to 86400 seconds
  (default 30), out-of-range `-maxsendbuffer`, `-maxreceivebuffer`,
  `-bytespersigop` and `-zmqpub*hwm`, `-port=65535` with an onion service,
  invalid mining options (now before the node reports ready), and ZMQ that was
  asked for but could not start.
- Tor: the node now uses a Unix-socket SOCKS listener that Tor reports
  instead of guessing 127.0.0.1:9050, and recovers its Tor control
  connection after it drops.
- Mining with a graphics card: the miner now pauses after a window with no
  solver or a failed solve instead of retrying at once; a card with a blank
  name is no longer dropped; a saved card choice is found again by its
  OpenCL id; a helper that closes its output but keeps running is stopped
  after 5 seconds; and the desktop's mining status no longer waits behind a
  card listing.
- `-maxuploadtarget` now reserves room for one block every 5 minutes, the
  chain's spacing, instead of every 10.
- Command-line tools: `quicksilver-cli -generate` now passes on the node's
  error; `quicksilver-vault create` exits 1 and leaves nothing behind when it
  fails, and warns that it makes only unencrypted test vaults;
  `quicksilver-tx sign` signs native P2WSH inputs from `witness_script`;
  `combinepsqt` keeps proprietary records and sighash types that only a later
  PSQT carries; `submitblock` refuses hex with trailing bytes.
- `quicksilver-agent` now counts a peer as sent only after it acknowledges
  the transaction, refuses outdated header versions, checks its allotment
  ledger and recovery outputs, names `-allowcputxpow` when it has no solver,
  and no longer prints `peer_count=` in `status`.
- Desktop fixes: `0,001` and signed amounts are refused instead of misread;
  a damaged receive request is skipped instead of closing the app; the
  receive page offers only address types the vault can hand out; Mask values
  now covers Home's transfer details and survives a launch without consensus;
  a transfer note is capped at 4096 bytes as typed; a payment link's label
  and message lose control and text-direction characters; deleting an
  address asks first; exported CSV cells that could run as formulas are
  quoted; Settings accepts a proxy host name and no longer warns of a restart
  that is not needed; a vault that fails to open at startup, or a refused
  header store, is now reported; the Linux autostart entry quotes its path.
- Documentation: the tail-emission page explains that the emission curve is
  a ceiling, not a schedule; the founding vault page gives its reading at
  height 20100. Height 20000 was the last block on which the project's
  miners claimed the block reward; every block they have mined since claims
  nothing, and a reward that is not claimed is never created. The Frame-B
  page says where the name comes from; `COPYING` now carries the full
  Apache-2.0 and OFL-1.1 texts.
- The REST interface is removed. Every REST answer had an authenticated RPC
  equivalent, and no Quicksilver component used it. The `-rest` option is still
  accepted so that existing configurations start, but it is ignored: the node
  logs that once and serves no `/rest/` path (each answers 404). Use these RPCs
  instead:

  | Removed REST endpoint | RPC |
  |---|---|
  | `/rest/tx/<txid>` | `getrawtransaction` |
  | `/rest/block/<hash>`, `/rest/block/notxdetails/<hash>` | `getblock` (verbosity 0, 1 or 2) |
  | `/rest/headers/<hash>?count=N` | `getblockheader`, then `getblockhash` for each following height |
  | `/rest/blockfilter/<type>/<hash>` | `getblockfilter` |
  | `/rest/blockfilterheaders/<type>/<hash>` | `getblockfilter` (its `header` field) |
  | `/rest/blockhashbyheight/<height>` | `getblockhash` |
  | `/rest/chaininfo.json` | `getblockchaininfo` |
  | `/rest/deploymentinfo.json`, `/rest/deploymentinfo/<hash>.json` | `getdeploymentinfo` |
  | `/rest/getutxos/...` | `gettxout`, one output per call (`include_relaypool` for the `checkrelaypool` form) |
  | `/rest/relaypool/info.json` | `getrelaypoolinfo` |
  | `/rest/relaypool/contents.json` | `getrawrelaypool` |

- Also removed: the `abandontransaction` RPC and the Ledger's "Abandon
  transaction" action (a transfer whose anchor expires is still abandoned by
  the vault); coin control's Bytes row; the HD and private-key status icons;
  the create-vault dialog's "Disable Private Keys" and "Make Blank Vault"
  boxes (`createvault` keeps both arguments); the `selectinputs` debug
  category (`-debug=selectinputs` now stops startup); and, for source builds,
  macOS support. Building now needs Qt 5.15 or later, and a GUI build without
  the vault is refused.

Changes in 0.1.9
================

- On Linux, logging out with Quicksilver running now completes on the first
  try. The node shuts down cleanly, and the desktop session ends instead of
  being cancelled, including when minimize-on-close is set.
- When a desktop session tries to restore Quicksilver from a saved session,
  that copy now exits quietly, without opening a window or starting a node.
  The autostart entry starts the only running copy, so a session saved by an
  older version no longer causes a "Quicksilver is probably already running"
  error.
- On Linux, starting the desktop with no display now reads `No display was
  detected. For a headless environment, install the quicksilver-devtools
  package and use quicksilver-daemon.` when `quicksilver-daemon` is not
  installed. If it is installed, the 0.1.8 message is unchanged.
- After `Enable consensus` on the Mine page, the sidebar and title now follow
  the page to Network.
- After saving a vault backup, Quicksilver now reopens the saved file and
  checks that it is a readable copy of this vault, with the keys and
  encryption the vault uses now. For an encrypted vault, the desktop then
  offers to check that your passphrase opens the backup; you can skip that
  step. `backupvault` runs the same check, never the passphrase test, and
  returns `Error: The backup was saved, but checking it failed: …` if the
  check fails.
- Home's Backup row now reads `Needed`, `Saved, not checked`, `Done` or
  `Done (passphrase checked)`. It goes back to `Needed` when the vault changes
  in a way an earlier backup does not hold, such as encrypting the vault or
  changing its passphrase. A backup made by an earlier version shows as
  `Saved, not checked` until you back up again, and a restored vault starts
  at `Needed`.
- An incoming transfer to an address you have labelled now reads
  `Received at ‹label›` on Home, in the Ledger and in the transaction
  details, so the label is not taken for the sender's name.
- With debug logging on, the transaction details' Inputs list no longer
  shows the other party's address for an input this vault does not own. It
  shows the outpoint the coins came from and the amount.
- A vault that receives a payment at an address far beyond the last one it
  used no longer stalls for minutes while it records the addresses it
  skipped.
- Quitting Quicksilver while a graphics card listing is hung now stops the
  helper process doing the listing, instead of leaving it running.
- The storage figures on the first-run screen, the launch and consensus pages
  and the low-disk warning are now an estimate from the measured chain (about
  1 GB of block data and 1 GB of chain state a year) instead of the
  full-traffic capacity of 128 GB and 26 GB. The startup warning still waits
  for OK.
- The consensus screens now say what the vault cannot do without consensus:
  it keeps keys and addresses but does not see incoming payments or send.
  `Enable consensus` is now the highlighted choice.
- Quicksilver now recommends waiting for 20 confirmations (about 100 minutes)
  before treating a payment as received. Getting Started says so, and the
  Ledger counts a payment as Confirming until it has 20 confirmations,
  instead of 6.
- A new page, `doc/founding-vault-and-developer-vault.md`, lists the
  developer addresses and says what changes at height 20000.

Changes in 0.1.8
================

- `quicksilver-cli -stdinvaultpassphrase` now works for `vaultpassphrasechange`:
  it reads the current passphrase on the first line and the new one on the
  second. It still accepts only `vaultpassphrase` and `vaultpassphrasechange`.
- On Linux, `quicksilver -version` and `-help` no longer need a display. A bad
  command-line option prints its error and exits with code 1. Starting the
  desktop with no display prints `No display was detected, please use
  quicksilver-daemon for a headless environment.` and exits with code 1,
  instead of aborting.
- The Mine page's `Open graphics settings` button opens the Hardware settings
  even when no vault is open.
- Ending a desktop session (logging out) now closes the application through
  its normal quit path, and restoring a session no longer fails with an error
  about command-line arguments.
- The Hardware page advises when the Linux amdgpu driver limits GPU compute
  jobs to under 10000 ms, which can reset the card during a Cuckatoo solve.
  When the limit is blank the module default is read from `modinfo`. See
  `doc/gpu-solver.md`.

Changes in 0.1.7
================

- A transfer this node kept but did not accept now says so. The desktop shows
  `Transfer saved, not sent yet`, gives the node's reason, and says the vault
  will offer it again automatically. The Agents page says the same for a
  spend. Until the transfer is accepted, its change counts as pending instead
  of leaving the balance.
- A send whose locktime is further ahead than its proof of work lasts is
  refused before any work starts. The error gives the furthest locktime that
  can be accepted.
- A kept transfer whose proof of work expired before this node accepted it is
  abandoned, and its coins return to the vault. The desktop and the vault log
  say `Transfer failed: its proof of work expired before this node accepted
  it. Nothing was spent; please try again.`
- `gettransaction`, `listtransactions` and `listsinceblock` add two fields.
  `not_accepted` is present while this node has not accepted the transaction,
  and says why; it is absent once the transfer is abandoned.
  `unconfirmed_change` is present while the transaction spends change from an
  earlier transfer that has not confirmed. Sending such a transfer also warns
  that if the earlier one is dropped, this one fails too.
- Behaviour change: connection counts now mean peers. `getconnectioncount` and
  the `connections`, `connections_in` and `connections_out` fields of
  `getnetworkinfo` count only peers that have completed the connection
  handshake, and so does the desktop. Connections still being set up are
  reported as `connection_attempts` in `getnetworkinfo`.
- When connections to other nodes keep failing before the handshake, the node
  warns that those nodes may run a different network or an older release.
- Opening or restoring a vault made on another network names that network,
  and says the file is not damaged, instead of calling the file unrecognized.
- The Mine page offers `Use last` for the address this node last mined to.
  With no vault open, its Start hint names `Use last`.
- A custom mining script can be set under `Show developer options` on the Mine
  page. A script that anyone can spend is marked with a warning.
- Home's last block age keeps counting between blocks.
- Message signing and verifying say that only Base58 addresses can sign, and
  how to get one.
- `startmining` with no payout target says that `quicksilver.conf` is read only
  at startup.

Changes in 0.1.6
================

- Behaviour change: the mining payout address is yours to set. Opening a vault
  no longer creates a mining address. The address you enter is kept across
  sessions, and the first time you mine you choose `Use new` or type your own.
  On a vault that can mine, `Use new` is available instead of staying dead.
- Mining no longer keeps a processor core busy when no graphics card can solve.
  In 0.1.5 a box with no usable card retried a window at a time; it now backs
  off, and reports that it has no usable card without starting the graphics
  helper a second time.
- Settings shows a measured rate for each chosen card. A card that has faulted
  shows its fault in place of a rate. 0.1.5 showed one combined rate and said a
  rate for each card would come later.
- Card listing: a card whose driver reports no slot address is listed by its
  render node's PCI address, so its id holds when the other card is absent; a
  card whose render-node id would collide with another's is no longer named in
  place of the wrong card; a listing that failed or timed out is retried rather
  than cached until restart.
- The Hardware and Mine pages say more about what they found. Start explains
  why it cannot start, cards with the same name are told apart, a chosen card
  reads `Chosen` until mining is running, and a graphics helper set on the
  command line — or missing — is named.
- The transfer screen names the address each label belongs to, and a note you
  add stays in your vault instead of going out with the transfer. Network
  offers `Review consensus` while consensus is running, not only while it is
  off.
- A node that has never seen a block says its last block is `None yet`,
  instead of a date a year old.
- Where no storage estimate is published, turning consensus on is described as
  recording up to 2 GB, rather than about 0 GB per year.
- Home handles a burst of new rows with much less delay. A hidden Ledger now
  waits until it is shown to fit its columns, so a burst is fitted once rather
  than once per row.
- Quicksilver now says that its ledger is public. The receive page carries one
  sentence where an address is prepared, and Getting Started explains that
  anyone can look up an address and read the amounts it has sent and received,
  that a transfer does not carry your name, and that a different receiving
  address per person keeps those people from seeing each other's payments. The
  Tor section says plainly that Tor hides the network path and not the ledger.
- Getting Started's card-id paragraph is corrected: it still described the
  listing behaviour that this release changed, and contradicted the example
  beneath it.

Changes in 0.1.5
================

- Transfers work from an encrypted vault in the desktop. In 0.1.4 and earlier
  the vault locked again before the transfer was signed, so every transfer
  failed with "Signing transaction failed". If signing does fail now, the
  message says why.
- Consensus can be turned on or off for each network in Settings > Options >
  Network. Turning it off takes effect when the client restarts; turning it on
  opens the consensus review first.
- With consensus off, the Network page says the computer is not connected to
  any network.
- GPU mining: when several cards are chosen, they now all solve at the same
  time, and the first accepted proof stops the others. A card that fails is set
  aside and the others carry on. Settings still shows one mining rate; a rate
  for each card comes in a later release.

Changes in 0.1.4
================

- 0.1.3 was tagged but not released as binaries. 0.1.4 is the first release
  with the changes listed under 0.1.3.
- On Linux, the desktop no longer reads uninitialized memory when it sends its
  first notification to the desktop's notification service.

Changes in 0.1.3
================

- Transfers and mining now use a graphics card on their own, through a
  graphics helper that comes with Quicksilver and runs on AMD, NVIDIA and
  Intel cards with an OpenCL driver. This release solves on one card at a
  time. On Ubuntu the helper is the new `quicksilver-gpu` package, which the
  desktop and the developer tools recommend. Settings > Options > Hardware has
  a Graphics cards section; built-in graphics are opt-in. `-cuckatoodevice`
  chooses cards for the daemon and the agent. The CUDA helper is now
  `qsgpusolve-cuda` and remains a build-it-yourself option.
- On Ubuntu 22.04, AMD cards are listed by their order, not their slot, so
  two cards of the same model look alike. See "Prepare to send" in
  `doc/getting-started.md`.
- Amounts show thousands separated by commas, and cinnabar (HgS) is the
  default display unit, with the cinnabar sign beside the amount.
- The status bar and the Node card show the sync state: "Connecting" until a
  peer answers, then "Catching up", and "Consensus off" when consensus is off.
  Sync progress is based on block height.
- Settings > Options has a Hardware tab, and its Window and Display tabs are
  now one. Options and the Network page open, and networks can be switched,
  with consensus off.
- When many transactions arrive at once, the desktop shows the first one and
  then, every 10 seconds while they keep arriving, one summary ("83 more
  transactions. See Ledger for details.") instead of a notification for each.
- Mine: Start looks disabled while mining, AMD cards are named by their board
  name, and the graphics settings button sits beside Stop.
- Transfer and Request: text buttons have no icons, the recipient area grows
  to fit its row, and the summary after Clear All counts the empty recipient.
  Home's ledger keeps a readable label column in narrow windows.
- Transaction details say "1 confirmation" or "N confirmations" instead of
  "1/unconfirmed" for a transaction that is in a block. The coin control
  setting is now "Enable coin control".
- A bundled font that fails to load no longer stops the desktop; it uses the
  system font instead.
- The header time of a block being mined, by the desktop or by RPC
  `generate*`, is refreshed every solve window.

Changes in 0.1.2
================

- The desktop is redesigned. Pages sit on a rail at the left, a top bar holds the
  total balance and the Request and Transfer actions, and Home shows the ten most
  recent ledger rows with a link to the full Ledger page. The menus are now
  Vault, Settings, Window and Help.
- The Windows installer ships the Tor Project's `tor.exe` (Tor Expert Bundle
  15.0.24, tor 0.4.9.13) beside `quicksilver.exe`, with its licenses in
  `LICENSE-tor.txt`. In 0.1.1 it shipped none, so a desktop installed from it
  exited as soon as Consensus was enabled unless the user had placed Tor there.
- A desktop that cannot find the Tor it needs no longer exits. It does not start
  the node, opens vault-only, and the Network page says Tor is missing. A `tor`
  placed beside `quicksilver.exe` is found when Consensus is enabled again; a
  change to `PATH` or `quicksilver.conf` needs a restart first.
- The installer no longer adds a separate "Quicksilver (publictest)" Start-menu
  entry; switch networks on the Network page. Uninstalling removes the entry an
  earlier installer added.
- An agent allotment is now co-signed. Creating one imports a taproot output,
  `tr(V,multi_a(2,A,C))`, whose keys are all new: the agent receives only A,
  which cannot spend alone, and the vault keeps C to co-sign and V to take the
  coins back without the agent. `quicksilver-agent signbundle` prints its signed,
  proved half of a spend as `psqt=`; paste it into the Agents page's Agent spend
  request panel, and the desktop co-signs it and broadcasts it through its own
  node, so co-signing needs Consensus on. **Stop** makes the vault refuse every
  later request from that allotment. Creating an allotment clears "backup
  recorded", because no earlier backup holds its keys.
- Bundles exported before 0.1.2 (`quicksilver.agent_allotment_key_bundle`) hold a
  key that spends their funding outputs alone and cannot be revoked. The 0.1.2
  agent refuses them, and the 0.1.2 vault no longer loads the allotment records
  that issued them; the outputs stay locked. To take those outputs back, send
  them from the vault with coin control. See "Bundles exported before 0.1.2" in
  `doc/design/agent-client.md`.
- The desktop no longer signs, proves or relays as the agent. Its local agent
  signing, signed-spend relay and agent peer import panels are gone, and so is
  the Options setting that allowed this computer's processor to prove agent
  spends. `quicksilver-agent -allowcputxpow` is unchanged.

The compatibility boundary
==========================

Quicksilver reads its own formats and speaks its own RPC dialect. It does not
upgrade, translate, or fall back to anything written by another chain's software
or by a pre-remint Quicksilver build. There is no deprecation period, because
there is nothing in the field to deprecate: the launch remint invalidated every
data directory that had ever been written, and no binaries had been published.
Stating the boundary once, at the only moment it costs nothing, is preferred to
carrying compatibility branches that no user can ever exercise.

**On-disk formats fail loudly rather than upgrading.** Each reader supports one
version and rejects anything else with an explicit pre-Quicksilver message:

| File | What is supported |
|---|---|
| `peers.dat` | format 4 only; addresses always read as `CAddress::V2_DISK`. A lower format is rejected with an explicit pre-Quicksilver message rather than misparsed |
| chainstate | the current key layout only. The `DB_COINS` probe, `CCoinsViewDB::NeedsUpgrade`, and the startup check that asked for `-reindex-chainstate` are all gone |
| `vault.dat` | file version 100, and `AgentAllotmentRecord` version 2 — any other record version throws `Unsupported agent allotment record version`, so the records written before 0.1.2 are not loaded |

A data directory from any earlier build must be removed, not migrated.

Vaults are descriptor-only from creation, so the ten legacy record prefixes
(`ckey`, `cscript`, `defaultkey`, `hdchain`, `keymeta`, `key`, `wkey`, `pool`,
`watchmeta`, `watchs`) are no longer declared at all. The loader reads named
prefixes and never enumerates the database, so a row of one of those types is
simply not read. The guard that still matters is untouched: an unrecognised
*descriptor* record aborts the load with `UNKNOWN_DESCRIPTOR`, because that is a
type this tree does write and a newer one can genuinely be unreadable.

**JSON-RPC 2.0 is mandatory.** Every request must carry `"jsonrpc": "2.0"`. A
missing marker, a non-string marker, and any other version — including the
`"1.0"` spelling, which appeared in inherited documentation but in no
specification — are rejected as invalid requests. There is no `"version"`
escape hatch and no 1.1 mode.

**Four request forms are errors, not aliases.**

| Removed form | Replacement |
|---|---|
| boolean `verbosity` on `getblock` / `getrawtransaction` | the integer `verbosity` |
| dictionary-form `outputs` on `send` and related calls | the array form |
| `changeAddress`, `changePosition`, `lockUnspents` | `change_address`, `change_position`, `lock_unspents` |
| `decodepsqt` `global_xpubs` | `global_qpubs`, matching the `qpub` encoding emitted |

The camelCase fund options route through the outdated-option check, so a stale
caller is told `Use change_address instead of changeAddress` rather than getting
an unknown-option error.

Logging and rejection reasons
=============================

Log categories are renamed to Quicksilver's own vocabulary: `net` is now `mesh`,
`mempool` is `relaypool`, `mempoolrej` is `relaypoolrej`, `validation` is
`ledger`, `addrman` is `peerbook`, `selectcoins` is `selectinputs`, and
`blockstorage` is `blockstore`. Four categories are new: `forge` (mining and the
GPU solver bridge), `txpow` (per-transaction proof of work), `vault`, and
`init`. Update any `-debug=<category>` argument accordingly.

Every log line now carries a `[category:level]` prefix by default. Pass
`-loglevelalways=0` for the previous, terser output.

Five rejection reasons are renamed to match:

| Old | New |
|---|---|
| `no-mempool` | `no-relaypool` |
| `too-long-mempool-chain` | `too-long-relaypool-chain` |
| `txn-already-in-mempool` | `txn-already-in-relaypool` |
| `txn-same-nonwitness-data-in-mempool` | `txn-same-nonwitness-data-in-relaypool` |
| `package-mempool-limits` | `package-relaypool-limits` |

These values are returned in the `reject-reason` field of `testrelaypoolaccept`,
so tooling that matches on them needs updating.

Command-line help, RPC help, and RPC error messages adopt the same vocabulary:
the transaction pool is the *relay pool*, and the block index the *ledger
index*. Tooling that matches on RPC error text — `Transaction not in mempool` is
now `Transaction not in the relay pool` — needs updating.

Internal naming
===============

The transaction relay pool's internal C++ identifiers, source filenames, tests,
and documentation say `relaypool` rather than `mempool`, matching the log
category and rejection reasons renamed above.

The relay pool rename
=====================

Every externally observable name for the transaction pool is `relaypool`. There
are no aliases and no deprecation period: an old RPC method returns
method-not-found, an old command-line flag stops the node from starting, and an
old REST path returns 404. This is the only opportunity to make that change
without coordinating across node operators, so it is made in full, at once.

**P2P wire command.** `mempool` is `relaypool`. This is a network-protocol
change: an unrecognised command is ignored rather than rejected, so peers on
mixed builds stop honouring each other's pool requests quietly. Upgrade every
node in a network together.

**Datadir file.** `mempool.dat` is `relaypool.dat`. There is no fallback read —
an existing `mempool.dat` is ignored and left in place. The pool is ephemeral,
so the cost is one repopulation cycle.

**RPC methods.**

| Old | New |
|---|---|
| `getrawmempool` | `getrawrelaypool` |
| `getmempoolinfo` | `getrelaypoolinfo` |
| `getmempoolentry` | `getrelaypoolentry` |
| `getmempoolancestors` | `getrelaypoolancestors` |
| `getmempooldescendants` | `getrelaypooldescendants` |
| `testmempoolaccept` | `testrelaypoolaccept` |
| `savemempool` | `saverelaypool` |
| `importmempool` | `importrelaypool` |

**Command-line flags.** `-maxmempool` is `-maxrelaypool`, `-mempoolexpiry` is
`-relaypoolexpiry`, `-persistmempool` is `-persistrelaypool`, and `-checkmempool` is
`-checkrelaypool`.

**JSON fields and request parameters.** `maxmempool` is `maxrelaypool`,
`mempool_sequence` is `relaypool_sequence`, `mempoolconflicts` is
`relaypoolconflicts`, and the `include_mempool` argument to `gettxout` and
`getdescriptoractivity` is `include_relaypool`.

**Network permission.** `-whitelist=mempool@…` is `-whitelist=relaypool@…`. The
permission's whole meaning is "may send the wire command renamed above", so it
renames with it.

**USDT tracepoints.** The provider is `relaypool`, not `mempool`:
`relaypool:added`, `relaypool:removed`, `relaypool:replaced` and
`relaypool:rejected`. Attaching by the old provider name matches nothing —
`bpftrace` and `bcc` report no such probe rather than silently reading zero
events. The argument lists are unchanged; only the names moved. See
[`doc/tracing.md`](tracing.md) for the full definitions and for why the
interface was renamed with everything else rather than kept for
recognisability.

## Credits

Credits are maintained in the source history and project documentation.
