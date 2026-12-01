# -*- coding: utf-8 -*-
"""Case studies B (npm) and C (Uptane) in the generic role model with issuer structures.

An issuer structure of an evidence type is a list of minimal role sets that can produce the evidence
(a monotone DNF): [{"BLD"}] is a single issuer, [{"BLD"}, {"SIG"}] are alternative issuers,
threshold t-of-K is the list of t-subsets of K. Rules are requirement rules: admit iff every type in Q
is confirmed (P) and no type in Z is refuted (F). Families are computed by enumeration and checked by
joint generation (algo.joint_generation).
"""
import itertools
from typing import Dict, FrozenSet, List

from algo import joint_generation, minimal_transversals
from hmr import F, N, P, minimal


class Chain:
    def __init__(self, roles, channel, evidence, honest, entry, withholdable=None):
        self.roles = list(roles)
        self.channel = channel                # role that can withhold evidence (or None)
        self.evidence = evidence              # type -> list of frozensets (issuer structure)
        self.honest = honest                  # goal -> {type: state}
        self.entry = entry                    # goal -> role
        self.withholdable = set(withholdable if withholdable is not None else evidence)

    def best(self, g, C):
        x = {}
        for s, structure in self.evidence.items():
            opts = [self.honest[g][s]]
            if any(m <= C for m in structure):
                opts.append(P)
            if self.channel in C and s in self.withholdable:
                opts.append(N)
            x[s] = max(opts)
        return x

    def family(self, g, Q, Z):
        e = self.entry[g]
        rest = [r for r in self.roles if r != e]
        ok = lambda C: all(self.best(g, C)[s] == P for s in Q) and all(self.best(g, C)[s] != F for s in Z)
        sets = [frozenset((e,) + c) for k in range(len(rest) + 1) for c in itertools.combinations(rest, k)]
        fam = [C for C in sets if ok(C)]
        mins = minimal(fam)
        jg, _, calls = joint_generation(lambda C: ok(C), rest, e)
        assert sorted(map(sorted, jg)) == sorted(map(sorted, mins)), (g, Q, Z, mins, jg)
        k = min((len(m) for m in mins), default=None)
        return k, [sorted(m) for m in mins]


def npm_case():
    roles = ["BLD", "SIG", "TOK", "APR", "REG", "RB", "CH"]
    ev = {
        "n1": [frozenset({"REG"})],                                   # registry signature
        "n2": [frozenset({"BLD"}), frozenset({"SIG"})],               # provenance for the expected identity
        "n3": [frozenset({"BLD"}), frozenset({"REG"})],               # trusted-publisher trust level
        "n4": [frozenset({"APR"}), frozenset({"REG"})],               # staged-publish approval
        "n5": [frozenset({"RB"})],                                    # independent rebuild attestation
    }
    honest = {
        "B1": {"n1": P, "n2": N, "n3": N, "n4": P, "n5": N},          # injected into a genuine release run
        "B2": {"n1": P, "n2": N, "n3": N, "n4": N, "n5": N},          # stolen token, publish outside CI
        "B3": {"n1": F, "n2": F, "n3": P, "n4": P, "n5": F},          # tarball replaced by a mirror
    }
    entry = {"B1": "BLD", "B2": "TOK", "B3": "CH"}
    ch = Chain(roles, "CH", ev, honest, entry)
    rules = {
        "C1 registry signature, valid attestations": (["n1"], ["n2"]),
        "C2 C1 + trust level not downgraded": (["n1", "n3"], ["n2"]),
        "C3 C2 + provenance for expected identity": (["n1", "n2", "n3"], []),
        "C4 C3 + stage-only publishing": (["n1", "n2", "n3", "n4"], []),
        "C5 C3 + independent rebuild": (["n1", "n2", "n3", "n5"], []),
        "C6 C4 + C5": (["n1", "n2", "n3", "n4", "n5"], []),
    }
    print("npm case: k (minimal sets)")
    for name, (Q, Z) in rules.items():
        row = []
        for g in ["B1", "B2", "B3"]:
            k, mins = ch.family(g, Q, Z)
            row.append("%s %s" % (k, mins))
        print("  %-45s | %s" % (name, " | ".join(row)))


def uptane_case(t=1, n=3, keys_online=False, same_operator=False):
    K = ["K%d" % i for i in range(1, n + 1)]
    roles = ["SUP", "DIR", "IMG"] + K
    thr = [frozenset(c) for c in itertools.combinations(K, t)]
    img_struct = [frozenset({"IMG"}) | c for c in thr]
    if keys_online:                         # Targets keys stored on the Image repository server
        img_struct = [frozenset({"IMG"})]
    if same_operator:                       # one operator runs both repositories with online keys
        img_struct = [frozenset({"DIR"}) | c for c in thr] if not keys_online else [frozenset({"DIR"})]
    ev = {"u1": [frozenset({"DIR"})], "u2": img_struct}
    honest = {"U1": {"u1": P, "u2": P}, "U2": {"u1": F, "u2": F}}
    entry = {"U1": "SUP", "U2": "DIR"}
    ch = Chain(roles, None, ev, honest, entry)
    out = {}
    for name, (Q, Z) in {"PV": (["u1"], []), "FV": (["u1", "u2"], [])}.items():
        out[name] = {g: ch.family(g, Q, Z)[0] for g in ["U1", "U2"]}
    return out


if __name__ == "__main__":
    npm_case()
    for t in (1, 2, 3):
        print("Uptane t=%d of 3:" % t, uptane_case(t))
    print("Uptane, Image Targets keys online on the Image server (t=2):", uptane_case(2, keys_online=True))
    print("Uptane, one operator for both repositories (t=2):", uptane_case(2, same_operator=True))
