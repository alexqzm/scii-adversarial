# -*- coding: utf-8 -*-
"""Algorithms for minimal compromise sets without full enumeration, checked against enumeration.

  * relevant(): roles whose compromise can change the best record of a goal (Lemma 3);
  * closed_form(): requirement rules (admit iff required types confirmed and listed types not refuted),
    minimal sets as minimal transversals of a clause family with at most two roles per clause (Theorem 1);
  * joint_generation(): minimal successful sets and maximal unsuccessful sets of any monotone rule via
    duality, with an oracle-call counter (Algorithm 1);
  * levelwise_k(): k by search over set sizes on the relevant roles.
"""
from __future__ import annotations

import itertools
from typing import Callable, Dict, FrozenSet, Iterable, List, Set, Tuple

from hmr import (ADMIT, DEPS, GOALS, ENTRY, IDX, ISSUER, OUTCOME_OK, P, N, F, REPLAY, Rules, S, all_sets, best_record,
                 minimal, roles_of, units, entry_unit, SEMANTICS)


def minimal_transversals(H: List[FrozenSet[str]]) -> List[FrozenSet[str]]:
    """Berge multiplication; adequate for the small hypergraphs here."""
    T: List[FrozenSet[str]] = [frozenset()]
    for e in H:
        new = []
        for t in T:
            if t & e:
                new.append(t)
            else:
                for v in e:
                    new.append(t | {v})
        T = minimal(new)
    return T


def relevant_units(d, grouping, g, sem="0.1.5") -> List[str]:
    """Units that contain a role able to change the best record for goal g (entry unit excluded)."""
    um = units(d, grouping)
    e = entry_unit(d, grouping, g)
    rel_roles: Set[str] = set()
    for s in S:
        h = d.honest(g, s)
        if ISSUER.get(s) in d.roles and s in d.anchors and h < P:
            rel_roles.add(ISSUER[s])
        if "CH" in d.roles:
            ch_best = max([h] + ([N] if s not in SEMANTICS[sem] else []) + ([REPLAY[s]] if s in REPLAY else []))
            if ch_best > h:
                rel_roles.add("CH")
    return [u for u, mem in um.items() if u != e and set(mem) & rel_roles]


def joint_generation(oracle: Callable[[FrozenSet[str]], bool], ground: List[str], entry: str):
    """Minimal true sets (each containing entry) and maximal false sets of a monotone oracle over
    {entry} + subsets of ground. Returns (minimal_true, maximal_false, calls)."""
    calls = 0
    cache: Dict[FrozenSet[str], bool] = {}

    def f(X):
        nonlocal calls
        X = frozenset(X) | {entry}
        if X not in cache:
            calls += 1
            cache[X] = oracle(X)
        return cache[X]

    U = frozenset(ground)
    M: List[FrozenSet[str]] = []        # minimal true sets, without the entry
    Fbar: Set[FrozenSet[str]] = set()   # maximal false sets, without the entry
    while True:
        found = False
        for t in minimal_transversals(M):
            X = U - t
            if X in Fbar:
                continue
            if f(X):
                m = set(X)
                for v in sorted(X):          # greedy minimisation
                    if f(m - {v}):
                        m.discard(v)
                M.append(frozenset(m))
                found = True
                break
            Fbar.add(X)
        if not found:
            break
    return [m | {entry} for m in M], [x | {entry} for x in Fbar], calls


def levelwise_k(oracle, ground: List[str], entry: str):
    calls = 0
    for i in range(len(ground) + 1):
        for comb in itertools.combinations(ground, i):
            calls += 1
            if oracle(frozenset(comb) | {entry}):
                return i + 1, calls
    return None, calls


def closed_form(d, g, Q: Iterable[str], Z: Iterable[str], sem="0.1.5"):
    """Requirement rule: admit iff every type in Q is P and no type in Z is F (roles, separate grouping).
    Returns minimal sets (or [] if unreachable)."""
    Q, Z = set(Q), set(Z)
    eps = ENTRY[g]
    clauses: List[FrozenSet[str]] = []
    for s in S:
        h = d.honest(g, s)
        need = P if s in Q else (N if s in Z else F)
        if h >= need:
            continue
        A = set()
        if ISSUER.get(s) in d.roles and s in d.anchors:
            A.add(ISSUER[s])                                    # forge gives P
        if "CH" in d.roles:
            ch = [N] if s not in SEMANTICS[sem] else []
            if s in REPLAY:
                ch.append(REPLAY[s])
            if ch and max(ch) >= need:
                A.add("CH")
        if not A:
            return []                                           # unsatisfiable clause: k = infinity
        if eps in A:
            continue
        clauses.append(frozenset(A))
    return sorted((frozenset({eps}) | t for t in minimal_transversals(clauses)), key=lambda s: (len(s), sorted(s)))


REQ = {  # rules R1-R7 in requirement form (Q, Z); R7 uses the reference of the deployment
    "R1": (["s42", "s51"], []),
    "R2": (["s42", "s51", "s52", "s53"], []),
    "R3": (["s42", "s51", "s52", "s53", "s22"], []),
    "R4": (["s42", "s51", "s52", "s53", "s22", "s24"], []),
    "R5": (["s22", "s42"], S),
    "R6": (["s22", "s42", "s24"], S),
}


if __name__ == "__main__":
    total_calls_jg, total_calls_lw, total_enum = 0, 0, 0
    bad = 0
    rows = []
    for sem in ("0.1.5", "0.1.7"):
        for dc, d in DEPS.items():
            rs = Rules(d)
            req = dict(REQ)
            req["R7"] = ([s for s in S if d.ref[IDX[s]] == P], S)
            for grouping in ("separate", "org"):
                for g in GOALS:
                    e = entry_unit(d, grouping, g)
                    rel = relevant_units(d, grouping, g, sem)
                    sets = list(all_sets(d, grouping, g))
                    for c in rs.CODES:
                        for oc in ("admit", "reach"):
                            ok = OUTCOME_OK[oc]
                            oracle = lambda U, c=c, ok=ok: rs.decide(c, best_record(d, g, roles_of(d, grouping, U), sem)) in ok
                            enum = minimal([U for U in sets if oracle(U)])
                            jg, fb, calls = joint_generation(oracle, rel, e)
                            k_lw, calls_lw = levelwise_k(oracle, rel, e)
                            k_en = min((len(m) for m in enum), default=None)
                            same = sorted(map(sorted, enum)) == sorted(map(sorted, jg)) and k_lw == k_en
                            if not same:
                                bad += 1
                                print("DIFF", sem, dc, grouping, g, c, oc, enum, jg, k_lw, k_en)
                            if grouping == "separate" and c in req and oc == "admit":
                                cf = closed_form(d, g, *req[c], sem=sem)
                                if sorted(map(sorted, cf)) != sorted(map(sorted, enum)):
                                    bad += 1
                                    print("CLOSED-FORM DIFF", sem, dc, g, c, cf, enum)
                            if sem == "0.1.5":
                                total_calls_jg += calls
                                total_calls_lw += calls_lw
                                total_enum += len(sets)
                                rows.append((dc, grouping, g, c, oc, len(rel), len(sets), calls, calls_lw))
    print("disagreements:", bad)
    print("oracle calls (semantics 0.1.5, 3 deployments x 2 groupings x 6 goals x 11 rules x 2 outcomes):")
    print("  enumeration:", total_enum, " joint generation:", total_calls_jg, " level-wise k:", total_calls_lw)
    # per-goal relevant units, D1 separate
    for g in GOALS:
        d = DEPS["D1"]
        print("D1 separate", g, "entry", ENTRY[g], "relevant", relevant_units(d, "separate", g))
    mx = max(r[7] for r in rows)
    print("max calls of joint generation for one family:", mx, [r for r in rows if r[7] == mx][:3])
    d1 = [r for r in rows if r[0] == "D1" and r[1] == "separate"]
    print("D1 separate: enumeration", sum(r[6] for r in d1), "joint generation", sum(r[7] for r in d1), "level-wise", sum(r[8] for r in d1))
