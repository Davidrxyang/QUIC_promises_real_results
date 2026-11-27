2770 probes, 277 targets, rounds [1, 2]

Success rate per variant (all rounds)

| Group | Targets | Q0 | Q1 | Q2 | A0 | A1 |
|---|---|---|---|---|---|---|
| G1 | 177 | 253/354 | 241/354 | 243/354 | 248/354 | 245/354 |
| G2 | 50 | 34/100 | 35/100 | 39/100 | 35/100 | 33/100 |
| G3 | 50 | 100/100 | 100/100 | 98/100 | 100/100 | 100/100 |

Per-target pattern (+ every round, ~ some rounds, - never)

G1: other / mixed 104, all work now (transient) 64, all fail now 8, packets or key share 1
      64  Q0+ Q1+ Q2+ A0+ A1+
      15  Q0~ Q1~ Q2~ A0~ A1~
       8  Q0- Q1- Q2- A0- A1-
       4  Q0+ Q1~ Q2~ A0~ A1~
       4  Q0~ Q1+ Q2+ A0~ A1+
       3  Q0~ Q1+ Q2+ A0+ A1~
       3  Q0~ Q1- Q2- A0~ A1~
       3  Q0+ Q1+ Q2+ A0~ A1+
G2: all fail now 25, other / mixed 12, all work now (transient) 11, packets or key share 2
      25  Q0- Q1- Q2- A0- A1-
      11  Q0+ Q1+ Q2+ A0+ A1+
       2  Q0- Q1- Q2+ A0- A1-
       1  Q0~ Q1~ Q2- A0~ A1~
       1  Q0- Q1- Q2~ A0~ A1-
       1  Q0+ Q1- Q2~ A0~ A1~
       1  Q0- Q1~ Q2~ A0- A1-
       1  Q0~ Q1~ Q2+ A0~ A1~
G3: all work now (transient) 49, other / mixed 1
      49  Q0+ Q1+ Q2+ A0+ A1+
       1  Q0+ Q1+ Q2- A0+ A1+

G1 failures by variant and error (top 12)

     113  Q1 http: context deadline exceeded
     111  Q2 http: context deadline exceeded
     109  A1 handshake: timeout
     106  A0 handshake: timeout
     101  Q0 http: context deadline exceeded
