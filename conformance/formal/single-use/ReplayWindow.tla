---------------------------- MODULE ReplayWindow ----------------------------
\* SPDX-FileCopyrightText: Copyright © 2026 ReallyMe Technologies Limited. All rights reserved
\*
\* SPDX-License-Identifier: MIT OR Apache-2.0

EXTENDS Naturals, FiniteSets

CONSTANTS Namespaces, ClockLimit, RecordTtl
VARIABLES wall, mono, records

vars == <<wall, mono, records>>

Absent == [wallDue |-> 0, monoDue |-> 0, originalWall |-> 0, originalMono |-> 0]
NewRecord == [wallDue |-> wall + RecordTtl, monoDue |-> mono + RecordTtl,
              originalWall |-> wall + RecordTtl, originalMono |-> mono + RecordTtl]

\* The store visits the monotonic index first. A clock reaching its deadline
\* early moves that deadline by the remaining time on the other clock.
SweepMonotonic(r) ==
    IF r = Absent \/ mono < r.monoDue THEN r
    ELSE IF wall >= r.wallDue THEN Absent
    ELSE [r EXCEPT !.monoDue = mono + (r.wallDue - wall)]

SweepAbsolute(r) ==
    IF r = Absent \/ wall < r.wallDue THEN r
    ELSE IF mono >= r.monoDue THEN Absent
    ELSE [r EXCEPT !.wallDue = wall + (r.monoDue - mono)]

Swept == [ns \in Namespaces |-> SweepAbsolute(SweepMonotonic(records[ns]))]

Init ==
    /\ wall = 0
    /\ mono = 0
    /\ records = [ns \in Namespaces |-> Absent]

ReadjustWall ==
    /\ wall' \in 0..ClockLimit
    /\ UNCHANGED <<mono, records>>

TickMonotonic ==
    /\ mono < ClockLimit
    /\ mono' = mono + 1
    /\ UNCHANGED <<wall, records>>

Prune ==
    /\ records' = Swept
    /\ UNCHANGED <<wall, mono>>

\* Pruning and the check-and-insert happen under one lock. Any caller may
\* attempt the same key again, including after its old record has expired.
Record(ns) ==
    /\ records' = IF Swept[ns] = Absent THEN [Swept EXCEPT ![ns] = NewRecord] ELSE Swept
    /\ UNCHANGED <<wall, mono>>

Next == ReadjustWall \/ TickMonotonic \/ Prune \/ \E ns \in Namespaces : Record(ns)

Spec == Init /\ [][Next]_vars

DeadlineFloors ==
    \A ns \in Namespaces :
        LET r == records[ns] IN
        r = Absent \/ (/\ r.originalWall > 0 /\ r.originalMono > 0
                       /\ r.wallDue >= r.originalWall /\ r.monoDue >= r.originalMono)

BothDeadlinesPermitPruning ==
    \A ns \in Namespaces :
        LET r == records[ns] IN
        (Swept[ns] = Absent) <=> (r = Absent \/ (wall >= r.wallDue /\ mono >= r.monoDue))

\* Rejecting an attempt may still defer deadlines, but it must keep the
\* same recording until both clocks have reached their current deadlines.
LiveRecordingRetained ==
    [][\A ns \in Namespaces :
        LET before == records[ns]
            after == records'[ns]
        IN
        (before # Absent /\ (wall < before.wallDue \/ mono < before.monoDue))
          => (/\ after.originalWall = before.originalWall
              /\ after.originalMono = before.originalMono
              /\ after.wallDue >= before.wallDue /\ after.monoDue >= before.monoDue)]_vars

Inserted == {ns \in Namespaces : records'[ns] # Absent
                   /\ records'[ns].originalMono # records[ns].originalMono}

AtMostOneInsertionAndOnlyAfterExpiry ==
    [][/\ Cardinality(Inserted) <= 1
       /\ \A ns \in Inserted : Swept[ns] = Absent /\ records'[ns] = NewRecord
       /\ Inserted # {} => \A ns \in Namespaces \ Inserted : records'[ns] = Swept[ns]]_vars
=============================================================================
