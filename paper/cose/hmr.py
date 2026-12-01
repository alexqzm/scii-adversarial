# -*- coding: utf-8 -*-
"""Independent re-implementation of the role-based attacker model of
"How Many Roles Must an Attacker Compromise?" (journal version).

Written from the definitions in the paper and the experiment protocol of
scii-adversarial 1.1.1 (docs/PROTOCOL.md), without importing code from scii-gate
or scii-adversarial. All index arithmetic is exact (fractions), so thresholds are
compared without floating-point tolerance.
"""
from __future__ import annotations

import itertools
import math
import random
from fractions import Fraction as Fr
from functools import lru_cache
from typing import Callable, Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple

F, N, P = 0, 1, 2                       # refuted < absent < confirmed
SYM = {F: "F", N: "N", P: "P"}
ADMIT, REVIEW, REQUEST, REJECT = "admit", "review", "request", "reject"

# ----------------------------------------------------------------------------- profile
VERTICES = ["v1", "v2", "v3", "v4", "v5"]            # source, build, repository, package, device
MANDATORY_V = {"v2", "v4"}
EDGES = [("v1", "v2"), ("v2", "v3"), ("v3", "v4"), ("v4", "v5")]
CLASS_SCALE = [Fr(2, 10), Fr(5, 10), Fr(8, 10), Fr(1)]   # weak, medium, strong, critical
EDGE_CLASS = {("v1", "v2"): 2, ("v2", "v3"): 3, ("v3", "v4"): 2, ("v4", "v5"): 2}
# evidence: id -> (vertex, alpha, mandatory)
CATALOG = {
    "s11": ("v1", Fr(4, 10), False), "s12": ("v1", Fr(3, 10), False),
    "s13": ("v1", Fr(2, 10), False), "s14": ("v1", Fr(1, 10), False),
    "s21": ("v2", Fr(3, 10), False), "s22": ("v2", Fr(3, 10), True),
    "s23": ("v2", Fr(3, 10), False), "s24": ("v2", Fr(1, 10), False),
    "s31": ("v3", Fr(5, 10), False), "s32": ("v3", Fr(5, 10), False),
    "s41": ("v4", Fr(3, 10), False), "s42": ("v4", Fr(4, 10), True),
    "s43": ("v4", Fr(3, 10), False),
    "s51": ("v5", Fr(4, 10), False), "s52": ("v5", Fr(3, 10), False),
    "s53": ("v5", Fr(2, 10), False), "s54": ("v5", Fr(1, 10), False),
}
S = list(CATALOG)
IDX = {s: i for i, s in enumerate(S)}
BY_V = {v: [s for s in S if CATALOG[s][0] == v] for v in VERTICES}
MANDATORY_E = [s for s in S if CATALOG[s][2]]


def weights_base():
    return {e: CLASS_SCALE[c] for e, c in EDGE_CLASS.items()}


def neighbourhood():
    """N(w): w and every function with one edge moved to an adjacent class."""
    out = [weights_base()]
    for e, c in EDGE_CLASS.items():
        for d in (-1, 1):
            if 0 <= c + d < len(CLASS_SCALE):
                w = weights_base()
                w[e] = CLASS_SCALE[c + d]
                out.append(w)
    return out


def box_corners():
    up, down = {}, {}
    for e, c in EDGE_CLASS.items():
        up[e] = CLASS_SCALE[min(c + 1, len(CLASS_SCALE) - 1)]
        down[e] = CLASS_SCALE[max(c - 1, 0)]
    return up, down


NW = neighbourhood()
UP, DOWN = box_corners()


def labels(x: Tuple[int, ...]) -> Tuple[Fr, ...]:
    out = []
    for v in VERTICES:
        c, refuted = Fr(0), False
        for s in BY_V[v]:
            st = x[IDX[s]]
            if st == P:
                c += CATALOG[s][1]
            elif st == F:
                refuted = True
        out.append(Fr(0) if refuted else c)
    return tuple(out)


@lru_cache(maxsize=None)
def index_from_labels(lab: Tuple[Fr, ...], w_key: int) -> Fr:
    w = W_LIST[w_key]
    r = {}
    for i, v in enumerate(VERTICES):            # VERTICES is a topological order of the path
        val = lab[i]
        for (u, t) in EDGES:
            if t == v:
                val *= 1 - w[(u, t)] * (1 - r[u])
        r[v] = val
    return r[VERTICES[-1]]


W_LIST = NW + [UP, DOWN]
W_BASE_KEY = 0
W_UP_KEY, W_DOWN_KEY = len(NW), len(NW) + 1


def R(x) -> Fr:
    return index_from_labels(labels(x), W_BASE_KEY)


def rmin_rmax(x) -> Tuple[Fr, Fr]:
    lab = labels(x)
    vals = [index_from_labels(lab, k) for k in range(len(NW))]
    return min(vals), max(vals)


def box_min_max(x) -> Tuple[Fr, Fr]:
    lab = labels(x)
    return index_from_labels(lab, W_UP_KEY), index_from_labels(lab, W_DOWN_KEY)


def additive(x) -> Fr:
    lab = labels(x)
    return sum(lab, Fr(0)) / len(lab)


def blocking(x):
    """G: 0 if evidence at a mandatory stage is refuted, None (undefined) if mandatory evidence is absent, else 1."""
    for v in VERTICES:
        if v in MANDATORY_V and any(x[IDX[s]] == F for s in BY_V[v]):
            return 0
    if any(x[IDX[s]] == N for s in MANDATORY_E):
        return None
    return 1


def binary(x) -> bool:
    return blocking(x) == 1 and all(st != F for st in x)


def floor3(q: Fr) -> Fr:
    return Fr(math.floor(q * 1000), 1000)


# ----------------------------------------------------------------------------- attacker model
ROLES = ["ARC", "DEP", "TAG", "SAST", "TEST", "BLD", "IND", "REPO", "PKG", "SB", "CH", "REV"]
ISSUER = {"s12": "REV", "s13": "SAST", "s14": "TAG", "s21": "BLD", "s22": "BLD", "s23": "BLD", "s24": "IND",
          "s31": "REPO", "s32": "REPO", "s41": "BLD", "s42": "PKG", "s43": "TEST", "s51": "SB"}
REPLAY = {"s11": N, "s13": P, "s14": P, "s43": P}       # commit-bound evidence; image-bound replay gives F
GOALS = ["G1", "G2", "G3", "G4", "G5", "G6"]
ENTRY = {"G1": "BLD", "G2": "ARC", "G3": "DEP", "G4": "REPO", "G5": "CH", "G6": "CH"}
_H = {  # honest states, order of S
    "G1": "N N P P F F F F P P F P P P P P N",
    "G2": "N N P P F F F F P P P P P P P P N",
    "G3": "N N P P P P P F P P F P P P P P N",
    "G4": "N N P P F F F F F P F P P P P P N",
    "G5": "N N P P F F F F F P F F P F P P N",
    "G6": "F N N F F F N N P P F P N P F P N",
}
HONEST = {g: {s: {"F": F, "N": N, "P": P}[t] for s, t in zip(S, row.split())} for g, row in _H.items()}

ANCH_D1 = frozenset(S) - {"s11", "s12", "s54"}


class Deployment:
    def __init__(self, code, roles, anchors, produced, absent_in_ref):
        self.code, self.roles, self.anchors, self.produced = code, tuple(roles), frozenset(anchors), frozenset(produced)
        self.ref = tuple(N if s in absent_in_ref else P for s in S)

    def honest(self, g, s):
        if g == "G6" and s == "s11":
            return F
        if s not in self.produced:
            return N
        return HONEST[g][s]


DEPS = {
    "D1": Deployment("D1", [r for r in ROLES if r != "REV"], ANCH_D1, ANCH_D1, {"s11", "s12", "s54"}),
    "D2": Deployment("D2", [r for r in ROLES if r not in ("REV", "IND")], ANCH_D1 - {"s24"}, ANCH_D1 - {"s24"},
                     {"s11", "s12", "s54", "s24"}),
    "D3": Deployment("D3", ROLES, ANCH_D1 | {"s12"}, ANCH_D1, {"s11", "s12", "s54"}),
}

SEMANTICS = {"0.1.5": frozenset(), "0.1.7": frozenset({"s52", "s53"})}   # types the channel cannot withhold


def options(d: Deployment, g: str, s: str, C: FrozenSet[str], sem="0.1.5") -> List[int]:
    opts = {d.honest(g, s)}
    if ISSUER.get(s) in C and s in d.anchors:
        opts.add(P)                                  # forge
    if "CH" in C:
        if s not in SEMANTICS[sem]:
            opts.add(N)                              # withhold
        if s in REPLAY:
            opts.add(REPLAY[s])                      # replay the current genuine release
    return sorted(opts)


def best_record(d, g, C, sem="0.1.5") -> Tuple[int, ...]:
    return tuple(options(d, g, s, C, sem)[-1] for s in S)


# ----------------------------------------------------------------------------- rules
class Rules:
    CODES = ["R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10", "R11"]

    def __init__(self, d: Deployment, theta: Optional[Fr] = None):
        self.d = d
        ref = d.ref
        self.ref_rmin = rmin_rmax(ref)[0]
        self.theta = floor3(self.ref_rmin) if theta is None else theta
        self.theta_box = floor3(box_min_max(ref)[0])
        self.theta_add = floor3(additive(ref))
        self.refP = [s for s in S if ref[IDX[s]] == P]

    @staticmethod
    def _all_P(x, ids):
        return all(x[IDX[s]] == P for s in ids)

    def decide(self, code, x):
        if code == "R1":
            return ADMIT if self._all_P(x, ["s42", "s51"]) else REJECT
        if code == "R2":
            return ADMIT if self._all_P(x, ["s42", "s51", "s52", "s53"]) else REJECT
        if code == "R3":
            return ADMIT if self._all_P(x, ["s42", "s51", "s52", "s53", "s22"]) else REJECT
        if code == "R4":
            return ADMIT if self._all_P(x, ["s42", "s51", "s52", "s53", "s22", "s24"]) else REJECT
        if code == "R5":
            return ADMIT if binary(x) else REJECT
        if code == "R6":
            return ADMIT if binary(x) and x[IDX["s24"]] == P else REJECT
        if code == "R7":
            return ADMIT if self._all_P(x, self.refP) and all(st != F for st in x) else REJECT
        if code == "R8":
            g = blocking(x)
            if g is None:
                return REQUEST
            m = additive(x)
            if g == 0 or m < self.theta_add:
                return REJECT
            return ADMIT if binary(x) else REVIEW
        if code == "R9":
            lo, hi = rmin_rmax(x)
            if hi < self.theta:
                return REJECT
            return ADMIT if lo >= self.theta else REVIEW
        if code in ("R10", "R11"):
            g = blocking(x)
            if g is None:
                return REQUEST
            lo, hi = rmin_rmax(x) if code == "R10" else box_min_max(x)
            th = self.theta if code == "R10" else self.theta_box
            if g == 0 or hi < th:
                return REJECT
            if binary(x) and lo >= th:
                return ADMIT
            return REVIEW
        raise KeyError(code)


OUTCOME_OK = {"admit": {ADMIT}, "reach": {ADMIT, REVIEW}}

# ----------------------------------------------------------------------------- units (groupings)
GROUPS = {"separate": {}, "org": {"REL": ("TAG", "PKG", "SB", "CH"), "CI": ("BLD", "SAST", "TEST")}}


def units(d: Deployment, grouping: str) -> Dict[str, Tuple[str, ...]]:
    out, covered = {}, set()
    for name, mem in GROUPS[grouping].items():
        m = tuple(r for r in mem if r in d.roles)
        if m:
            out[name] = m
            covered |= set(m)
    for r in d.roles:
        if r not in covered:
            out[r] = (r,)
    return out


def entry_unit(d, grouping, g):
    for u, m in units(d, grouping).items():
        if ENTRY[g] in m:
            return u
    raise KeyError(g)


def roles_of(d, grouping, U: Iterable[str]) -> FrozenSet[str]:
    um = units(d, grouping)
    return frozenset(r for u in U for r in um[u])


def all_sets(d, grouping, g):
    um = list(units(d, grouping))
    e = entry_unit(d, grouping, g)
    rest = [u for u in um if u != e]
    for k in range(len(rest) + 1):
        for comb in itertools.combinations(rest, k):
            yield frozenset((e,) + comb)


def minimal(sets: Iterable[FrozenSet[str]]) -> List[FrozenSet[str]]:
    srt = sorted(set(sets), key=lambda s: (len(s), sorted(s)))
    out: List[FrozenSet[str]] = []
    for s in srt:
        if not any(m <= s for m in out):
            out.append(s)
    return out
