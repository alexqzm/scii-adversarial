# -*- coding: utf-8 -*-
"""Author tool: every number of the manuscript that comes from a computation is recomputed here
and compared with the text of build/manuscript_pandoc.md. Prints OK/FAIL per claim."""
import json
import re
import sys

from hmr import (ADMIT, CATALOG, DEPS, EDGE_CLASS, CLASS_SCALE, GOALS, IDX, ISSUER, OUTCOME_OK, P, REJECT,
                 REQUEST, REVIEW, Rules, S, all_sets, best_record, minimal, rmin_rmax, roles_of, units, R)
import cases

TXT = open(sys.argv[1], encoding="utf-8").read()
GATE_PROFILE = json.load(open(sys.argv[2]))
fails = 0


def check(label, ok, detail=""):
    global fails
    print(("OK   " if ok else "FAIL ") + label + (("  " + detail) if detail and not ok else ""))
    if not ok:
        fails += 1


def table(caption_start):
    i = TXT.index(caption_start)
    rows = []
    for line in TXT[i:].splitlines()[2:]:
        if not line.startswith("|"):
            if rows:
                break
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if all(c and set(c) <= set("-:") for c in cells):
            continue
        rows.append(cells)
    return rows[0], rows[1:]


def k_of(fam):
    mins = minimal(fam)
    return min((len(m) for m in mins), default=None)


def fams(dc, grouping, g, sem="0.1.5"):
    d = DEPS[dc]
    rs = Rules(d)
    out = {c: {"admit": [], "reach": []} for c in rs.CODES}
    for U in all_sets(d, grouping, g):
        x = best_record(d, g, roles_of(d, grouping, U), sem)
        for c in rs.CODES:
            dec = rs.decide(c, x)
            for oc in ("admit", "reach"):
                if dec in OUTCOME_OK[oc]:
                    out[c][oc].append(U)
    return out


def fmt(k):
    return "∞" if k is None else str(k)


# ---------------------------------------------------------------- Table 1 vs model and the real profile
hdr, rows = table("**Table 1.**")
prof_types = {e["id"]: e for v, lst in GATE_PROFILE["catalog"].items() for e in lst}
CLS = GATE_PROFILE["class_codes"]
prof_edges = [CLS[e["class"]] for e in GATE_PROFILE["edges"]]
ok = True
for r in rows:
    s, alpha, issuer = r[1], r[3], r[4]
    model_alpha = CATALOG[s][1]
    if abs(float(alpha) - float(model_alpha)) > 1e-9:
        ok = False; print("   alpha", s, alpha, model_alpha)
    iss = issuer.split()[0]
    model_iss = ISSUER.get(s, {"s52": "gate", "s53": "gate"}.get(s, "none"))
    if iss != model_iss:
        ok = False; print("   issuer", s, iss, model_iss)
check("Table 1: 17 rows, weights and issuers equal the model", ok and len(rows) == 17)
if prof_types:
    okp = len(prof_types) == 17 and all(abs(float(prof_types[r[1]]["alpha"]) - float(r[3])) < 1e-9 for r in rows)
    check("Table 1: weights equal ardupilot_cubeorange.json (%d types found)" % len(prof_types), okp)
edges = [float(CLASS_SCALE[EDGE_CLASS[e]]) for e in sorted(EDGE_CLASS)]
check("edge weights 0.8, 1, 0.8 and 0.8 (model and profile)", edges == [0.8, 1.0, 0.8, 0.8] and prof_edges == [0.8, 1.0, 0.8, 0.8]
      and "edge weights 0.8, 1, 0.8 and 0.8" in TXT)
check("profile theta = 0.496", GATE_PROFILE["theta"] == 0.496)
mand = sorted(e["id"] for e in prof_types.values() if e.get("mandatory"))
check("mandatory types s22, s42 in the profile", mand == ["s22", "s42"], str(mand))
ref = DEPS["D1"].ref
check("reference confirms 14 types", sum(1 for v in ref if v == P) == 14 and "The reference record confirms 14 types" in TXT)
check("R = 0.577, R^min = 0.4968, theta = 0.496",
      round(float(R(ref)), 3) == 0.577 and float(rmin_rmax(ref)[0]) == 0.4968 and float(Rules(DEPS["D1"]).theta) == 0.496
      and "R = 0.577 and R^min^ = 0.4968, which gives θ = 0.496" in TXT)

# ---------------------------------------------------------------- Table 3 (D1, separate units)
hdr, rows = table("**Table 3.**")
F1 = {g: fams("D1", "separate", g) for g in GOALS}
ok = True
for r in rows:
    c = r[0]
    for j, g in enumerate(GOALS):
        ka, kr = k_of(F1[g][c]["admit"]), k_of(F1[g][c]["reach"])
        want = fmt(ka) if ka == kr else "%s (%s)" % (fmt(ka), fmt(kr))
        if r[2 + j] != want:
            ok = False; print("   Table 3", c, g, r[2 + j], want)
check("Table 3: 66 cells (k and k^rev) equal the computation", ok and len(rows) == 11)

# organisational grouping: only G5 changes
FO = {g: fams("D1", "org", g) for g in GOALS}
ok = True
for g in GOALS:
    for c in Rules.CODES:
        if g != "G5" and k_of(FO[g][c]["admit"]) != k_of(F1[g][c]["admit"]):
            ok = False; print("   org", g, c)
g5 = [k_of(FO["G5"][c]["admit"]) for c in Rules.CODES]
check("org grouping: only G5 changes, 1,1,2,3,2,3 for R1-R6 and 4 for R7-R11",
      ok and g5 == [1, 1, 2, 3, 2, 3, 4, 4, 4, 4, 4], str(g5))

# enumeration cost per goal and rule on the test bed
nunits = len(units(DEPS["D1"], "separate"))
check("2^(|Pi|-1) = 1,024 on the test bed", 2 ** (nunits - 1) == 1024, str(nunits))
tot = sum(2 ** (len(units(DEPS[dc], gr)) - 1) * 6 * 11 * 2 for dc in DEPS for gr in ("separate", "org"))
check("enumeration total 487,872", tot == 487872 and "enumeration 487,872" in TXT, str(tot))

# ---------------------------------------------------------------- Section 6.4 sentences
fam_sizes = [len(F1[g]["R7"]["admit"]) for g in GOALS]
same = all(sorted(map(sorted, F1[g][c]["admit"])) == sorted(map(sorted, F1[g]["R7"]["admit"]))
           for g in GOALS for c in ("R8", "R9", "R10", "R11"))
check("R7-R11 identical families; 512, 256, 256, 256, 32, 0 of 1,024",
      same and fam_sizes == [512, 256, 256, 256, 32, 0] and "512, 256, 256, 256, 32 and 0 of the 1,024 sets" in TXT,
      str(fam_sizes))
mins = {g: [sorted(m) for m in minimal(F1[g]["R7"]["admit"])] for g in GOALS}
check("minimal sets of the strict layout",
      mins["G1"] == [["BLD", "IND"]] and mins["G2"] == [["ARC", "BLD", "IND"]] and mins["G3"] == [["BLD", "DEP", "IND"]]
      and mins["G4"] == [["BLD", "IND", "REPO"]] and mins["G5"] == [["BLD", "CH", "IND", "PKG", "REPO", "SB"]], str(mins))
r5 = {g: [sorted(m) for m in minimal(F1[g]["R5"]["admit"])] for g in GOALS}
check("binary control: {BLD,CH} for G1, {CH,DEP} for G3, {BLD,CH,PKG} for G5, {BLD,CH} for G6",
      ["BLD", "CH"] in r5["G1"] and ["CH", "DEP"] in r5["G3"] and ["BLD", "CH", "PKG"] in r5["G5"] and ["BLD", "CH"] in r5["G6"],
      str(r5))
reach10 = [len(F1[g]["R10"]["reach"]) for g in GOALS[:4]]
bin_adm = [len(F1[g]["R5"]["admit"]) for g in GOALS[:4]]
same_sets = all(sorted(map(sorted, F1[g]["R10"]["reach"])) == sorted(map(sorted, F1[g]["R5"]["admit"])) for g in GOALS[:4])
check("R10 reach = binary admit for G1-G4 (768, 384, 640, 384)",
      same_sets and reach10 == [768, 384, 640, 384] and "(768, 384, 640 and 384 sets)" in TXT, str(reach10))

# slack: theta = 0.465
from fractions import Fraction as Fr
rs465 = Rules(DEPS["D1"], theta=Fr(465, 1000))
def k_theta(g):
    d = DEPS["D1"]
    fam = [U for U in all_sets(d, "separate", g) if rs465.decide("R10", best_record(d, g, roles_of(d, "separate", U))) == ADMIT]
    return k_of(fam), [sorted(m) for m in minimal(fam)]
k1, m1 = k_theta("G1"); k5, _ = k_theta("G5")
check("theta 0.465: {BLD,CH} joins {BLD,IND} for G1; G5 drops from 6 to 5",
      sorted(m1) == [["BLD", "CH"], ["BLD", "IND"]] and k5 == 5)

# ---------------------------------------------------------------- Table 4
hdr, rows = table("**Table 4.**")
d = DEPS["D1"]; rs = Rules(d)
sup = [s for s in S if d.ref[IDX[s]] == P and s in ISSUER]
counts = {}
from itertools import combinations
from hmr import N
recs = []
for k in range(1, len(sup) + 1):
    for comb in combinations(sup, k):
        x = list(d.ref)
        for s in comb:
            x[IDX[s]] = N
        recs.append(tuple(x))
for c in rs.CODES:
    dec = [rs.decide(c, x) for x in recs]
    counts[c] = [dec.count(ADMIT), dec.count(REVIEW), dec.count(REQUEST), dec.count(REJECT)]
ok = len(recs) == 4095 and len(sup) == 12
for r in rows:
    vals = [int(v.replace(",", "")) for v in r[1:5]]
    for c in [t.strip() for t in r[0].split(",")]:
        if counts[c] != vals:
            ok = False; print("   Table 4", c, vals, counts[c])
check("Table 4: decisions on 4,095 genuine incomplete records", ok)

# ---------------------------------------------------------------- D2, D3
F2 = {g: fams("D2", "separate", g) for g in GOALS}
nine = [c for c in Rules.CODES if rs.decide(c, d.ref) == ADMIT]
rs2 = Rules(DEPS["D2"])
admit_ref2 = [c for c in Rules.CODES if rs2.decide(c, DEPS["D2"].ref) == ADMIT]
check("D2: R4, R6 admit nothing; k=1 for G1 for the nine rules that admit the reference",
      sorted(set(Rules.CODES) - set(admit_ref2)) == ["R4", "R6"] and all(k_of(F2["G1"][c]["admit"]) == 1 for c in admit_ref2)
      and all(len(F2[g][c]["admit"]) == 0 for g in GOALS for c in ("R4", "R6")))
F3 = {g: fams("D3", "separate", g) for g in GOALS}
check("D3: G1 1,280 of 2,048 against R10, 1,024 against R7",
      len(F3["G1"]["R10"]["admit"]) == 1280 and len(F3["G1"]["R7"]["admit"]) == 1024 and
      len(list(all_sets(DEPS["D3"], "separate", "G1"))) == 2048)
check("D3: R8 and R11 admit the rollback with four and three roles",
      k_of(F3["G6"]["R8"]["admit"]) == 4 and k_of(F3["G6"]["R11"]["admit"]) == 3,
      "%s %s" % (k_of(F3["G6"]["R8"]["admit"]), k_of(F3["G6"]["R11"]["admit"])))
dom = []
for c in Rules.CODES:
    sub = all(set(F3[g]["R10"]["admit"]) <= set(F3[g][c]["admit"]) for g in GOALS)
    if not sub:
        dom.append(c)
check("D3: R10 no longer at least as resilient as R4, R6 and R7", dom == ["R4", "R6", "R7"], str(dom))
x = best_record(DEPS["D3"], "G1", frozenset({"BLD", "CH", "REV"}))
lo, hi = rmin_rmax(x)
check("D3 {BLD,CH,REV}: bounds 0.621 and 0.760",
      round(float(lo), 3) == 0.621 and round(float(hi), 3) == 0.760 and "0.621 and 0.760" in TXT)

# ---------------------------------------------------------------- gate 0.1.7 semantics
F17 = {g: fams("D1", "separate", g, "0.1.7") for g in GOALS}
diff = []
for g in GOALS:
    for c in Rules.CODES:
        for oc in ("admit", "reach"):
            a, b = k_of(F1[g][c][oc]), k_of(F17[g][c][oc])
            if a != b:
                diff.append((g, c, oc, a, b))
check("0.1.7: only G6 changes: R5 2->inf, R6 3->inf, R11 k^rev 2->inf",
      sorted(diff) == sorted([("G6", "R5", "admit", 2, None), ("G6", "R5", "reach", 2, None),
                              ("G6", "R6", "admit", 3, None), ("G6", "R6", "reach", 3, None),
                              ("G6", "R11", "reach", 2, None)]), str(diff))
check("0.1.7: rollback unreachable for every rule that checks the version (R2-R11); R1 does not check it",
      all(k_of(F17["G6"][c]["reach"]) is None for c in Rules.CODES[1:]) and k_of(F17["G6"]["R1"]["admit"]) == 1)

# ---------------------------------------------------------------- npm (Table 5) and Uptane
hdr, rows = table("**Table 5.**")
import io, contextlib
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    cases.npm_case()
got5 = {}
for line in buf.getvalue().splitlines()[1:]:
    name, rest = line.split("|", 1)
    got5[name.strip()[:2]] = [part.strip().split()[0] for part in rest.split("|")]
check("Table 5 equals the npm model", all(got5[r[0][:2]] == r[1:4] for r in rows) and len(rows) == 6, str(got5))
ut = [cases.uptane_case(t) for t in (1, 2, 3)]
check("Uptane computed: U1 = 1 (PV, FV), U2: PV 1, FV 3, 4, 5; online 2; one operator 3 (t=2)",
      all(u["PV"] == {"U1": 1, "U2": 1} and u["FV"]["U1"] == 1 for u in ut) and [u["FV"]["U2"] for u in ut] == [3, 4, 5]
      and cases.uptane_case(2, keys_online=True)["FV"]["U2"] == 2 and cases.uptane_case(2, same_operator=True)["FV"]["U2"] == 3)
check("Uptane: k = 2 + t (3, 4, 5); online keys 2; one operator 1 + t",
      "3, 4 and 5 roles for t = 1, 2 and 3" in TXT and "k = 2 for every t" in TXT and "k = 1 + t" in TXT)

print("\nfailures:", fails)
