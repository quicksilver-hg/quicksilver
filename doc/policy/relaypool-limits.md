# Relay Pool Limits

## Definitions

Given any two transactions Tx0 and Tx1 where Tx1 spends an output of Tx0,
Tx0 is a *parent* of Tx1 and Tx1 is a *child* of Tx0.

A transaction's *ancestors* include, recursively, its parents, the parents of its parents, etc.
A transaction's *descendants* include, recursively, its children, the children of its children, etc.

A relay pool entry's *ancestor count* is the total number of unconfirmed transactions in the relay
pool in its ancestor set, including itself.
A relay pool entry's *descendant count* is the total number of unconfirmed transactions in the relay
pool in its descendant set, including itself.

A relay pool entry's *ancestor size* is the aggregated virtual size of the unconfirmed transactions
in the relay pool in its ancestor set, including itself.
A relay pool entry's *descendant size* is the aggregated virtual size of the unconfirmed
transactions in the relay pool in its descendant set, including itself.

Transactions submitted to the relay pool must not exceed the ancestor and descendant limits set by
the node (see `-limitancestorcount`, `-limitancestorsize`, `-limitdescendantcount`,
`-limitdescendantsize`).

## Exemptions

### Single-Conflict Replacement

When a candidate transaction for submission to the relay pool would replace relay pool entries, it
may also decrease the descendant count of other relay pool entries. Since ancestor/descendant limits
are calculated prior to removing the would-be-replaced transactions, they may be overestimated.

An exemption is given for a candidate transaction that would replace transactions in the relay pool
and meets all of the following conditions:

1. The candidate transaction has exactly 1 directly conflicting transaction.

2. The candidate transaction does not spend any unconfirmed inputs that are not also spent by the
   directly conflicting transaction.

The following discounts are given to account for the would-be-replaced transaction(s):

1. The descendant count limit is temporarily increased by 1.

2. The descendant size limit is temporarily increased by the virtual size of the directly
   conflicting transaction and its descendants.

*Rationale*: replacement by surplus work must still work when the transaction it replaces is the
last of a chain that is at the limits.
