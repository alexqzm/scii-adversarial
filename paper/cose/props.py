# -*- coding: utf-8 -*-
"""Checks for Lemma 2 (monotonicity), Proposition 1 conditions (a)-(c) and the premise of Proposition 2."""
import itertools
import random
from fractions import Fraction as Fr

from hmr import (ADMIT, REVIEW, DEPS, GOALS, ENTRY, IDX, ISSUER, P, N, F, Rules, S, best_record, rmin_rmax,
                 box_min_max, additive, all_sets, roles_of, SYM)

SUPPLIED = ["s13", "s14", "s21", "s22", "s23", "s24", "s31", "s32", "s41", "s42", "s43", "s51"]


def ind(dec):
    return (dec == ADMIT, dec in (ADMIT, REVIEW))


def monotonicity_exhaustive(rs):
    base = {s: N for s in ("s11", "s12", "s54")}
    base.update({"s52": P, "s53": P})
    n = 3 ** len(SUPPLIED)
    table = []
    for code in range(n):
        x = [None] * len(S)
        for s, v in base.items():
            x[IDX[s]] = v
        c = code
        for s in SUPPLIED:
            x[IDX[s]] = c % 3          # 0=F,1=N,2=P
            c //= 3
        x = tuple(x)
        table.append(tuple(ind(rs.decide(r, x)) for r in rs.CODES))
    viol, raises = 0, 0
    for code in range(n):
        c, pw = code, 1
        for _ in SUPPLIED:
            if c % 3 < 2:
                raises += 1
                up = code + pw
                for j in range(len(rs.CODES)):
                    a0, r0 = table[code][j]
                    a1, r1 = table[up][j]
                    viol += (a0 and not a1) + (r0 and not r1)
            c //= 3
            pw *= 3
    return n, raises, viol


def monotonicity_sample(rs, m=100000, seed=7):
    rng = random.Random(seed)
    viol = raises = 0
    for _ in range(m):
        x = [rng.randrange(3) for _ in S]
        d0 = [ind(rs.decide(r, tuple(x))) for r in rs.CODES]
        for i in range(len(S)):
            if x[i] < 2:
                y = list(x)
                y[i] += 1
                raises += 1
                d1 = [ind(rs.decide(r, tuple(y))) for r in rs.CODES]
                viol += sum((a0 and not a1) + (r0 and not r1) for (a0, r0), (a1, r1) in zip(d0, d1))
    return m, raises, viol


def prop1_conditions(dc):
    d = DEPS[dc]
    rs = Rules(d)
    out = {}
    lowered = []
    for s in S:
        if d.ref[IDX[s]] > F:
            y = list(d.ref)
            y[IDX[s]] -= 1
            lowered.append((s, tuple(y)))
    for c in ("R7", "R8", "R9", "R10", "R11"):
        a = rs.decide(c, d.ref) == ADMIT
        b = all(rs.decide(c, y) != ADMIT for _, y in lowered)
        out[c] = (a, b)
    # margins: largest score among one-step lowerings vs threshold
    best_rmin = max(rmin_rmax(y)[0] for _, y in lowered)
    best_box = max(box_min_max(y)[0] for _, y in lowered)
    best_add = max(additive(y) for _, y in lowered)
    arg = max(lowered, key=lambda t: rmin_rmax(t[1])[0])[0]
    # condition (c): no reachable record exceeds the reference in any type
    viol = []
    for g in GOALS:
        for U in all_sets(d, "separate", g):
            x = best_record(d, g, roles_of(d, "separate", U))
            ex = [s for s in S if x[IDX[s]] > d.ref[IDX[s]]]
            if ex:
                viol.append((g, sorted(U), ex))
    return out, (rs.ref_rmin, rs.theta, best_rmin, arg), (box_min_max(d.ref)[0], rs.theta_box, best_box), (additive(d.ref), rs.theta_add, best_add), viol


def closure(d, g):
    """Proposition 2: entry plus issuers of every type whose honest state is below the reference;
    None if such a type has no issuer with an anchor."""
    C = {ENTRY[g]}
    for s in S:
        if d.honest(g, s) < d.ref[IDX[s]]:
            if ISSUER.get(s) in d.roles and s in d.anchors:
                C.add(ISSUER[s])
            else:
                return None, s
    return sorted(C), None


if __name__ == "__main__":
    for dc in ("D1", "D2"):
        rs = Rules(DEPS[dc])
        print(dc, "exhaustive monotonicity (records, single raises, violations):", monotonicity_exhaustive(rs))
        print(dc, "random sample over 17 types:", monotonicity_sample(rs))
    for dc in DEPS:
        conds, m_idx, m_box, m_add, viol = prop1_conditions(dc)
        print(dc, "(a),(b) per rule:", conds)
        print("   R^min(ref) = %s, theta = %s, max R^min over one-step lowerings = %s (lowered %s)" % (float(m_idx[0]), float(m_idx[1]), float(m_idx[2]), m_idx[3]))
        print("   box min(ref) = %s, theta_box = %s, max over lowerings = %s" % tuple(float(v) for v in m_box))
        print("   additive(ref) = %s, theta_add = %s, max over lowerings = %s" % tuple(str(v) for v in m_add))
        print("   condition (c) violations:", len(viol), viol[:2])
        for g in GOALS:
            print("   closure", g, closure(DEPS[dc], g))
