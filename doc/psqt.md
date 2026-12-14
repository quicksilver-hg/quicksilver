# PSQT Howto for Quicksilver

Quicksilver uses a Quicksilver-specific Partially Signed Quicksilver
Transaction (PSQT) identity for partially signed transaction workflows.

PSQT uses Quicksilver-specific `psqt\xff` magic and Quicksilver RPC/API names.

This document describes the overall workflow for producing signed transactions
through the use of PSQT, and the specific RPC commands used in typical
scenarios.

## PSQT in general

PSQT is an interchange format for Quicksilver transactions that are not fully signed
yet, together with relevant metadata to help entities work towards signing it.
It is intended to simplify workflows where multiple parties need to cooperate to
produce a transaction, such as signing on an offline computer (see the
[offline signing tutorial](offline-signing-tutorial.md)).

### Overall workflow

Overall, the construction of a fully signed Quicksilver transaction goes through the
following steps:

- A **Creator** proposes a particular transaction to be created. They construct
  a PSQT that contains certain inputs and outputs, but no additional metadata.
- For each input, an **Updater** adds information about the UTXOs being spent by
  the transaction to the PSQT. They also add information about the scripts and
  public keys involved in each of the inputs (and possibly outputs) of the PSQT.
- **Signers** inspect the transaction and its metadata to decide whether they
  agree with the transaction. They can use amount information from the UTXOs
  to assess the values involved. Quicksilver transactions are feeless. If they
  agree, they produce a
  partial signature for the inputs for which they have relevant key(s).
- A **Finalizer** is run for each input to convert the partial signatures and
  possibly script information into a final `scriptSig` and/or `scriptWitness`.
- An **Extractor** produces a valid Quicksilver transaction (in network format)
  from a PSQT for which all inputs are finalized.

Generally, each of the above (excluding Creator and Extractor) will simply
add more and more data to a particular PSQT, until all inputs are fully signed.
In a naive workflow, they all have to operate sequentially, passing the PSQT
from one to the next, until the Extractor can convert it to a real transaction.
In order to permit parallel operation, **Combiners** can be employed which merge
metadata from different PSQTs for the same unsigned transaction.

The names above in bold are the names of the roles defined in BIP-174. They're
useful in understanding the underlying steps, but in practice, software and
hardware implementations will typically implement multiple roles simultaneously.

## PSQT in Quicksilver

### Proof of work

Every Quicksilver transaction carries its own proof of work. A PSQT made by
the vault (`vaultcreatefundedpsqt`, or `send` and `sendall` with the `psqt`
option) already carries it, ground against an estimate of the signed size, so
signers add signatures without grinding. From the post-quantum fork height a
witness v2 (`slh`) signature with the default or `ALL` signature hash covers the
proof of work too, and the vault refuses to make one over a transaction that
does not carry its proof yet. Changing a PSQT's inputs or outputs makes it a
different transaction: the proof it carries no longer applies.

### RPCs

- **`converttopsqt` (Creator)** is a utility RPC that converts an
  unsigned raw transaction to PSQT format. It ignores existing signatures.
- **`createpsqt` (Creator)** is a utility RPC that takes a list of inputs and
  outputs and converts them to a PSQT with no additional information. It is
  equivalent to calling `createrawtransaction` followed by `converttopsqt`.
- **`vaultcreatefundedpsqt` (Creator, Updater)** is a vault RPC that creates a
  PSQT with the specified inputs and outputs, adds additional inputs and change
  to it to balance it out, and adds relevant metadata. In particular, for inputs
  that the vault knows about (counting towards its balance), UTXO
  information will be added. For outputs and inputs with UTXO
  information present, key and script information will be added which the vault
  knows about. It is equivalent to running `createrawtransaction`, followed by
  `fundrawtransaction`, and `converttopsqt`.
- **`vaultprocesspsqt` (Updater, Signer, Finalizer)** is a vault RPC that takes as
  input a PSQT, adds UTXO, key, and script data to inputs and outputs that miss
  it, and optionally signs inputs. Where possible it also finalizes the partial
  signatures.
- **`descriptorprocesspsqt` (Updater, Signer, Finalizer)** is a node RPC that takes
  as input a PSQT and a list of descriptors. It updates witness inputs with
  information available from the UTXO set and the relay pool and signs the inputs using
  the provided descriptors. Where possible it also finalizes the partial signatures.
- **`utxoupdatepsqt` (Updater)** is a node RPC that takes a PSQT and updates it
  to include information available from the UTXO set (works only for witness
  inputs).
- **`finalizepsqt` (Finalizer, Extractor)** is a utility RPC that finalizes any
  partial signatures, and if all inputs are finalized, converts the result to a
  fully signed transaction which can be broadcast with `sendrawtransaction`.
- **`combinepsqt` (Combiner)** is a utility RPC that implements a Combiner. It
  can be used at any point in the workflow to merge information added to
  different versions of the same PSQT. In particular it is useful to combine the
  output of multiple Updaters or Signers.
- **`joinpsqts`** (Creator) is a utility RPC that joins multiple PSQTs together,
  concatenating the inputs and outputs. The joined transaction is a different
  transaction, so the proof of work of the PSQTs it joins does not apply to it.
- **`decodepsqt`** is a diagnostic utility RPC which will show all information in
  a PSQT in human-readable form.
- **`analyzepsqt`** is a utility RPC that examines a PSQT and reports the
  current status of its inputs, the next step in the workflow if known, and if
  possible, estimates the final virtual size.

Stock HWI tools use a different partially-signed transaction magic and derivation interface. Quicksilver's PSQT magic and qpub/squb derivation intentionally make that interoperability out of scope.
