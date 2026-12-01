# -*- coding: utf-8 -*-
"""Compare the independent implementation (hmr.py) with scii-adversarial results/analysis.json
and print every number that the paper takes from the ArduPilot case study."""
import json
import random
import sys
from fractions import Fraction as Fr

from hmr import (ADMIT, DEPS, GOALS, IDX, OUTCOME_OK, P, N, F, REJECT, REQUEST, REVIEW, Rules, S, SYM, all_sets,
                 best_record, binary, blocking, box_min_max, additive, minimal, rmin_rmax, roles_of, units, R)

A = json.load(open(sys.argv[1]))
G_MAP = {"G%d" % i: "Ц%d" % i for i in range(1, 7)}
R_MAP = {"R%d" % i: "П%d" % i for i in range(1, 12)}
DEC_MAP = {"допуск": ADMIT, "ручное рассмотрение": REVIEW, "запрос свидетельств": REQUEST, "отказ": REJECT}

mismatch = 0
FAM = {}
for dc, d in DEPS.items():
    rs = Rules(d)
    for grouping in ("separate", "org"):
        for g in GOALS:
            rows = []
            for U in all_sets(d, grouping, g):
                x = best_record(d, g, roles_of(d, grouping, U))
                rows.append((U, x, {c: rs.decide(c, x) for c in rs.CODES}))
            for c in rs.CODES:
                for oc in ("admit", "reach"):
                    fam = [U for U, x, dec in rows if dec[c] in OUTCOME_OK[oc]]
                    FAM[(dc, grouping, g, c, oc)] = fam
                    mins = minimal(fam)
                    k = min((len(m) for m in mins), default=None)
                    ref = A["deployments"][dc][grouping]["families"][G_MAP[g]][R_MAP[c]][oc]
                    mine = sorted(sorted(m) for m in mins)
                    theirs = sorted(sorted(m) for m in ref["minimal"])
                    if k != ref["k"] or len(fam) != ref["count"] or mine != theirs:
                        mismatch += 1
                        print("MISMATCH", dc, grouping, g, c, oc, k, ref["k"], len(fam), ref["count"])
            # distinct records
            if grouping == "separate":
                nd = len({x for _, x, _ in rows})
                if nd != A["deployments"][dc][grouping]["distinct_records"][G_MAP[g]]:
                    mismatch += 1
                    print("MISMATCH distinct", dc, g)
print("families compared, mismatches:", mismatch)

# thresholds
for dc, d in DEPS.items():
    rs = Rules(d)
    print(dc, "ref R =", float(R(d.ref)), "Rmin,Rmax =", [float(v) for v in rmin_rmax(d.ref)],
          "theta =", rs.theta, float(rs.theta), "theta_box =", float(rs.theta_box), "box ref =",
          [float(v) for v in box_min_max(d.ref)], "theta_add =", rs.theta_add)

# dominance in D1 and D3
for dc in ("D1", "D3"):
    for grouping in ("separate",):
        line = []
        for c in Rules.CODES:
            sub = all(set(FAM[(dc, grouping, g, "R10", "admit")]) <= set(FAM[(dc, grouping, g, c, "admit")]) for g in GOALS)
            strict = sub and any(set(FAM[(dc, grouping, g, "R10", "admit")]) < set(FAM[(dc, grouping, g, c, "admit")]) for g in GOALS)
            line.append("%s:%s%s" % (c, "≥" if sub else "–", ">" if strict else ""))
        print(dc, "R10 vs:", " ".join(line))

# counts for Proposition 1 (D1) and D3 G1
print("D1 R7..R11 admit counts:", {g: [len(FAM[("D1", "separate", g, c, "admit")]) for c in ("R7", "R8", "R9", "R10", "R11")] for g in GOALS})
print("D3 G1 R10 / R7 admit counts:", len(FAM[("D3", "separate", "G1", "R10", "admit")]), len(FAM[("D3", "separate", "G1", "R7", "admit")]),
      "of", sum(1 for _ in all_sets(DEPS["D3"], "separate", "G1")))
print("D1 binary admit vs R10 reach (G1..G6):",
      [(len(FAM[("D1", "separate", g, "R5", "admit")]), len(FAM[("D1", "separate", g, "R10", "reach")]),
        set(FAM[("D1", "separate", g, "R5", "admit")]) == set(FAM[("D1", "separate", g, "R10", "reach")])) for g in GOALS])

# random cost (replicates adv.analysis ordering)
d = DEPS["D1"]
unit_names = list(units(d, "separate"))
mins = {g: {c: [tuple(sorted(m)) for m in minimal(FAM[("D1", "separate", g, c, "admit")])] for c in Rules.CODES} for g in GOALS}
rng = random.Random(20240628)
gt = {c: 0 for c in Rules.CODES}
ge = {c: 0 for c in Rules.CODES}
inf = float("inf")
for _ in range(10000):
    cost = {u: rng.uniform(1.0, 10.0) for u in unit_names}
    best = {c: min(min((sum(cost[u] for u in s) for s in mins[g][c]), default=inf) for g in GOALS) for c in Rules.CODES}
    for c in Rules.CODES:
        ge[c] += best["R10"] >= best[c]
        gt[c] += best["R10"] > best[c]
print("random cost, any goal: R10 not cheaper", {c: ge[c] / 10000 for c in Rules.CODES})
print("random cost, any goal: R10 strictly dearer", {c: gt[c] / 10000 for c in Rules.CODES})
ref_rc = A["deployments"]["D1"]["separate"]["random_cost"]["share_strictly_dearer"]["любая"]
print("repo strictly dearer:", ref_rc)

# genuine incomplete records (Table 4)
for dc in ("D1", "D2"):
    d = DEPS[dc]
    rs = Rules(d)
    sup = [s for s in S if d.ref[IDX[s]] == P and s not in ("s52", "s53")]
    counts = {c: {ADMIT: 0, REVIEW: 0, REQUEST: 0, REJECT: 0} for c in rs.CODES}
    for mask in range(1, 1 << len(sup)):
        x = list(d.ref)
        for i, s in enumerate(sup):
            if mask >> i & 1:
                x[IDX[s]] = N
        x = tuple(x)
        for c in rs.CODES:
            counts[c][rs.decide(c, x)] += 1
    print(dc, "genuine incomplete:", (1 << len(sup)) - 1, "supplied", sup)
    for c in rs.CODES:
        mine = counts[c]
        theirs = {DEC_MAP[k]: v for k, v in A["availability"][dc]["incomplete"][R_MAP[c]].items()}
        flag = "" if mine == theirs else "  MISMATCH %s" % theirs
        print("  ", c, mine[ADMIT], mine[REVIEW], mine[REQUEST], mine[REJECT], flag)

# compensation attack in D3
d3 = DEPS["D3"]
rs3 = Rules(d3)
x = best_record(d3, "G1", frozenset({"BLD", "CH", "REV"}))
print("D3 G1 {BLD,CH,REV}:", "".join(SYM[v] for v in x), [float(v) for v in rmin_rmax(x)], rs3.decide("R10", x), rs3.decide("R7", x))
for g in GOALS:
    f10 = set(FAM[("D3", "separate", g, "R10", "admit")])
    f7 = set(FAM[("D3", "separate", g, "R7", "admit")])
    print("  D3", g, "R10-R7:", len(f10 - f7), "R7-R10:", len(f7 - f10), "minimal extra:", [sorted(m) for m in minimal(f10 - f7)])

# threshold sweep point theta = 0.465 for R10 in D1
d1 = DEPS["D1"]
rs465 = Rules(d1, theta=Fr(465, 1000))
sup = [s for s in S if d1.ref[IDX[s]] == P and s not in ("s52", "s53")]
adm = []
for mask in range(1, 1 << len(sup)):
    x = list(d1.ref)
    for i, s in enumerate(sup):
        if mask >> i & 1:
            x[IDX[s]] = N
    if rs465.decide("R10", tuple(x)) == ADMIT:
        adm.append([s for i, s in enumerate(sup) if mask >> i & 1])
print("theta=0.465: admitted incomplete genuine records:", adm)
for g in GOALS:
    fam = [U for U in all_sets(d1, "separate", g) if rs465.decide("R10", best_record(d1, g, roles_of(d1, "separate", U))) == ADMIT]
    m = minimal(fam)
    print("  theta=0.465", g, "k =", min((len(s) for s in m), default=None), [sorted(s) for s in m])
