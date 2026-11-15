----------------------------- MODULE SingleUse -----------------------------
\* SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
\*
\* SPDX-License-Identifier: MIT OR Apache-2.0

EXTENDS Naturals, FiniteSets

CONSTANTS Namespaces, Consumers, WallLimit, MonoLimit, Deadline
VARIABLES wall, mono, entries, consumed, attempts

vars == <<wall, mono, entries, consumed, attempts>>

\* Each partition starts with one issuance of the same opaque value.
\* A consume and its initial expiration sweep share the store's lock.
Live == IF wall < Deadline /\ mono < Deadline THEN entries ELSE {}

TypeOK ==
    /\ wall \in 0..WallLimit
    /\ mono \in 0..MonoLimit
    /\ entries \subseteq Namespaces
    /\ consumed \subseteq Consumers \X Namespaces
    /\ attempts \subseteq Consumers

Init ==
    /\ wall = 0
    /\ mono = 0
    /\ entries = Namespaces
    /\ consumed = {}
    /\ attempts = {}

\* The wall clock can move backward. The monotonic clock can only advance.
ReadjustWall ==
    /\ \E t \in 0..WallLimit : wall' = t
    /\ UNCHANGED <<mono, entries, consumed, attempts>>

TickMonotonic ==
    /\ mono < MonoLimit
    /\ mono' = mono + 1
    /\ UNCHANGED <<wall, entries, consumed, attempts>>

Prune ==
    /\ entries' = Live
    /\ UNCHANGED <<wall, mono, consumed, attempts>>

Consume(c, ns) ==
    /\ c \notin attempts
    /\ attempts' = attempts \cup {c}
    /\ entries' = Live \ {ns}
    /\ consumed' =
       IF ns \in Live THEN consumed \cup {<<c, ns>>} ELSE consumed
    /\ UNCHANGED <<wall, mono>>

Next ==
    \/ ReadjustWall
    \/ TickMonotonic
    \/ Prune
    \/ \E c \in Consumers, ns \in Namespaces : Consume(c, ns)

Spec == Init /\ [][Next]_vars

AtMostOneSuccessPerIssuance ==
    \A ns \in Namespaces : Cardinality({c \in Consumers : <<c, ns>> \in consumed}) <= 1

ConsumedEntriesStayAbsent ==
    \A c \in Consumers, ns \in Namespaces : <<c, ns>> \in consumed => ns \notin entries

\* Check transitions as well as states so that a new success must use an
\* unexpired entry and cannot consume a different namespace's live entry.
SuccessfulConsumptionIsLocalAndLive ==
    [][\A c \in Consumers, ns \in Namespaces :
        (<<c, ns>> \in consumed' \ consumed)
        => (ns \in Live /\ entries' = Live \ {ns})]_vars

PrunedEntriesStayAbsent == [][entries' \subseteq entries]_vars
=============================================================================
