# -*- coding: utf-8 -*-
"""Анализы вне программы эксперимента по замечаниям рецензента к статье для «Трудов ИСП РАН» (05.12.2026).

Программа эксперимента docs/PROTOCOL.md не меняется, и гипотезы Г0–Г8 эти анализы не проверяют. Отклонение
записано в docs/DEVIATIONS.md. Расчёт ведётся в варианте политики D1 (эталон B1, порог 0,496), если не сказано иное.

1. profile: профиль стенда в виде таблицы статьи. Вершины и классы рёбер, веса α, обязательность, кто формирует
   свидетельство, эталон и якоря D1–D3, честные состояния для целей Ц1–Ц6, пороги правил.
2. statement2: какие правила допускают эталон, условия утверждения 2 с запасом до порога и следствие из него.
   При обоих условиях правило (2) не слабее любого правила, которое допускает эталон.
3. genuine: 4095 подлинных неполных записей. Строгая схема с исходом «запрос свидетельств», разбор решений П10
   по составу недостающих свидетельств, решения при одном недостающем свидетельстве, записи, которые допускают П1 и П5.
4. reach: число наборов, при которых подменённый образ допускается и при которых он доходит хотя бы до человека.
5. sensitivity: k-стойкость при двух других допущениях о независимой пересборке.
6. compensation: записи без части эталона, которые правило (2) допускает, если подтверждены свидетельства вне
   эталона. Какие из них используют атаки в D3. Две альтернативы правилу 1 построения политики.

    python -m adv.posthoc --out results/posthoc.json
    python -m adv.compare posthoc NEW.json
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import itertools
import json
import os
from collections import Counter
from fractions import Fraction
from typing import Dict, FrozenSet, Iterable, Iterator, List, Tuple

from . import semantics as S
from .analysis import (ROOT, RULES, _gate_commit, _sha256, dominance, evaluate_sets, genuine_records, minimal,
                       rec_key, summarize_families)
from .rules import (ADMIT, PROFILE, REJECT, REQUEST, REVIEW, RULESETS, SCII_VERSION, THETA_TOL, additive, floor3,
                    interval, interval_box)
from .semantics import DEPLOYMENTS, EVIDENCE, F, GOALS, N, P, PRODUCER

D1 = "D1"
#: обязательные свидетельства профиля (s22, s42)
MANDATORY = [s.id for v in PROFILE.order for s in PROFILE.catalog[v] if s.mandatory]


def _sorted(sets: Iterable[Iterable[str]]) -> List[List[str]]:
    return [sorted(s) for s in sorted({frozenset(x) for x in sets}, key=lambda s: (len(s), sorted(s)))]


def _drop(st: Dict[str, str], *ids: str) -> Dict[str, str]:
    out = dict(st)
    out.update({e: N for e in ids})
    return out


def label(st: Dict[str, str], v: str) -> Fraction:
    """Метка вершины ℓ(v) в рациональной арифметике: сумма весов подтверждённых свидетельств, нуль при опровержении."""
    if any(st[s.id] == F for s in PROFILE.catalog[v]):
        return Fraction(0)
    return sum((Fraction(str(s.alpha)) for s in PROFILE.catalog[v] if st[s.id] == P), Fraction(0))


# ---------------- 1. профиль ----------------
def profile_table() -> dict:
    data = PROFILE.data
    evidence = []
    for v in PROFILE.order:
        for s in PROFILE.catalog[v]:
            evidence.append({
                "id": s.id, "name": s.name, "vertex": v, "alpha": s.alpha, "mandatory": bool(s.mandatory),
                "producer": PRODUCER.get(s.id),
                "reference": {d: DEPLOYMENTS[d].reference[s.id] for d in DEPLOYMENTS},
                "anchor": {d: s.id in DEPLOYMENTS[d].anchors for d in DEPLOYMENTS},
                "honest_D1": {g: S.honest_state(DEPLOYMENTS[D1], g, s.id) for g in GOALS}})
    return {
        "vertices": data["vertices"],
        "edges": [dict(e, weight=data["class_codes"][e["class"]]) for e in data["edges"]],
        "class_codes": data["class_codes"], "root": PROFILE.root, "evidence": evidence,
        "mandatory": MANDATORY,
        "thresholds": {d: rs.thresholds() for d, rs in RULESETS.items()},
        "reference_interval": {d: list(interval(PROFILE, DEPLOYMENTS[d].reference)) for d in DEPLOYMENTS},
        "reference_interval_box": {d: list(interval_box(PROFILE, DEPLOYMENTS[d].reference)) for d in DEPLOYMENTS},
        "honest_note": "Честные состояния в D1 и D3. В D2 честная цепочка не формирует s24, его состояние N.",
    }


# ---------------- 2. утверждение 2 и следствие ----------------
def _nearest(ref: Dict[str, str], ids: Iterable[str], fn) -> Tuple[float, str]:
    """Наибольшее значение fn на записях «эталон без одного свидетельства» и это свидетельство."""
    return max((fn(_drop(ref, e)), e) for e in ids)


def statement2() -> dict:
    out = {}
    for d_code, d in DEPLOYMENTS.items():
        rs, ref = RULESETS[d_code], d.reference
        admits = [r for r in RULES if rs.decide(r, ref) == ADMIT]
        near10 = _nearest(ref, d.reference_P, lambda st: interval(PROFILE, st)[0])
        near11 = _nearest(ref, d.reference_P, lambda st: interval_box(PROFILE, st)[0])
        near8 = _nearest(ref, d.reference_P, additive)
        cond1 = set(d.anchors) <= set(d.reference_P)
        cond2 = {"П10": {"theta": rs.theta, "max_without_one": near10[0], "evidence": near10[1],
                         "holds": near10[0] < rs.theta - THETA_TOL},
                 "П11": {"theta": rs.theta_box, "max_without_one": near11[0], "evidence": near11[1],
                         "holds": near11[0] < rs.theta_box - THETA_TOL},
                 "П8": {"theta": str(rs.theta_add), "max_without_one": str(near8[0]), "evidence": near8[1],
                        "holds": near8[0] < rs.theta_add}}
        dom = dominance(evaluate_sets(d_code, "separate"))
        both = cond1 and all(c["holds"] for c in cond2.values())
        out[d_code] = {
            "rules_admitting_reference": admits,
            "condition1_anchors_within_reference": cond1,
            "anchors_outside_reference": sorted(set(d.anchors) - set(d.reference_P)),
            "condition2": cond2,
            "conditions_hold": both,
            "П10_not_weaker_than": [r for r in RULES if dom["П10"][r]["not_weaker"]],
            "not_weaker_than_П10": [r for r in RULES if dom[r]["П10"]["not_weaker"]],
            # следствие: при обоих условиях П10 не слабее каждого правила, допускающего эталон
            "corollary_holds": (not both) or all(dom["П10"][r]["not_weaker"] for r in admits),
        }
    return out


# ---------------- 3. подлинные неполные записи ----------------
def strict_with_request(d: S.Deployment, st: Dict[str, str]) -> str:
    """Строгая схема П7 с исходом «запрос свидетельств»: опровержение даёт отказ, все свидетельства эталона
    подтверждены — допуск, иначе запрос недостающих."""
    if any(st[e] == F for e in EVIDENCE):
        return REJECT
    if all(st[e] == P for e in d.reference_P):
        return ADMIT
    return REQUEST


def genuine(d_code: str = D1) -> dict:
    d, rs = DEPLOYMENTS[d_code], RULESETS[d_code]
    full = rec_key(d.reference)
    recs = [st for st in genuine_records(d_code) if rec_key(st) != full]
    missing: List[FrozenSet[str]] = [frozenset(e for e in d.supplied if st[e] == N) for st in recs]
    dec = [rs.all(st) for st in recs]
    zero = {ADMIT: 0, REVIEW: 0, REQUEST: 0, REJECT: 0}
    mand = set(MANDATORY)

    rej = [m for x, m in zip(dec, missing) if x["П10"] == REJECT]
    rev = [m for x, m in zip(dec, missing) if x["П10"] == REVIEW]
    p10 = {
        "counts": {**zero, **Counter(x["П10"] for x in dec)},
        "request_iff_mandatory_missing": all((x["П10"] == REQUEST) == bool(m & mand) for x, m in zip(dec, missing)),
        "reject": {"count": len(rej),
                   "missing_s51": sum("s51" in m for m in rej),
                   "s51_present": sum("s51" not in m for m in rej),
                   "s51_present_by_missing_count": dict(sorted(Counter(len(m) for m in rej if "s51" not in m).items())),
                   "minimal_missing_sets": _sorted(minimal(rej))},
        "review": {"count": len(rev), "by_missing_count": dict(sorted(Counter(len(m) for m in rev).items())),
                   "missing_s51": sum("s51" in m for m in rev)},
    }
    # записи, которые допускает двоичный контроль П5: на них П10 только рассматривает или отклоняет
    p5_adm = [x for x in dec if x["П5"] == ADMIT]
    p10["on_records_admitted_by_П5"] = {**zero, **Counter(x["П10"] for x in p5_adm)}

    single = {}
    for e in d.supplied:
        st = _drop(d.reference, e)
        single[e] = {"strict_with_request": strict_with_request(d, st), **rs.all(st)}

    need = {"П1": ["s42", "s51"], "П5": sorted(mand)}
    adm = {r: {i for i, x in enumerate(dec) if x[r] == ADMIT} for r in need}
    p1p5 = {r: {"admitted": len(adm[r]), "records_with": need[r],
                "equals_records_with": adm[r] == {i for i, st in enumerate(recs) if all(st[e] == P for e in need[r])}}
            for r in need}
    p1p5["both"] = len(adm["П1"] & adm["П5"])

    return {
        "records": len(recs), "supplied": d.supplied, "mandatory": MANDATORY,
        "decisions": {r: {**zero, **Counter(x[r] for x in dec)} for r in RULES},
        "strict_with_request": {**zero, **Counter(strict_with_request(d, st) for st in recs)},
        "П10": p10, "single_missing": single, "П1_П5": p1p5,
    }


# ---------------- 4. до допуска и до человека ----------------
def reach(rows_by_goal: Dict[str, List[dict]]) -> dict:
    fams = summarize_families(rows_by_goal)
    out = {r: {o: [fams[g][r][o]["count"] for g in GOALS] for o in ("admit", "reach")} for r in RULES}
    return {"sets_per_goal": [len(rows_by_goal[g]) for g in GOALS], "counts": out}


# ---------------- 5. чувствительность к допущениям ----------------
@contextlib.contextmanager
def honest_override(goal: str, e: str, state: str) -> Iterator[None]:
    """Временно меняет честное состояние свидетельства e для цели goal."""
    old = S.HONEST[goal][e]
    S.HONEST[goal][e] = state
    try:
        yield
    finally:
        S.HONEST[goal][e] = old


@contextlib.contextmanager
def extra_grouping(name: str, groups: Dict[str, Tuple[str, ...]]) -> Iterator[None]:
    """Временно добавляет группировку участников в единицы компрометации."""
    if name in S.GROUPINGS:
        raise KeyError(name)
    S.GROUPINGS[name] = groups
    try:
        yield
    finally:
        del S.GROUPINGS[name]


def _k(d_code: str, grouping: str) -> dict:
    fams = summarize_families(evaluate_sets(d_code, grouping))
    return {"k": {r: [fams[g][r]["admit"]["k"] for g in GOALS] for r in RULES},
            "k_reach": {r: [fams[g][r]["reach"]["k"] for g in GOALS] for r in RULES},
            "minimal": {r: {g: fams[g][r]["admit"]["minimal"] for g in GOALS} for r in ("П4", "П6", "П7", "П10")}}


def _changes(base: Dict[str, list], new: Dict[str, list]) -> dict:
    return {r: {g: [base[r][i], new[r][i]] for i, g in enumerate(GOALS) if base[r][i] != new[r][i]}
            for r in RULES if base[r] != new[r]}


def sensitivity() -> dict:
    base = _k(D1, "separate")
    with honest_override("Ц3", "s24", P):
        same_source = _k(D1, "separate")
    with extra_grouping("build_service", {"BI": ("BLD", "IND")}):
        one_service = _k(D1, "build_service")
    org = S.GROUPINGS["org"]
    org_sep = _k(D1, "org")
    with extra_grouping("org_ind_in_ci", {"REL": org["REL"], "CI": org["CI"] + ("IND",)}):
        org_ci = _k(D1, "org_ind_in_ci")
    return {
        "baseline": base,
        "rebuild_same_dependency_source": dict(
            same_source, assumption="Независимый исполнитель берёт зависимость из того же источника, что и сборка: "
                                    "при подмене зависимости (Ц3) честная пересборка совпадает с образом, s24 = P.",
            changes=_changes(base["k"], same_source["k"])),
        "build_and_rebuild_one_service": dict(
            one_service, assumption="Сборку и контрольную пересборку ведёт одна служба: BLD и IND образуют одну "
                                    "единицу компрометации BI.",
            changes=_changes(base["k"], one_service["k"])),
        "org_rebuild_in_ci": {
            "assumption": "Организационная группировка, служба пересборки входит в секреты конвейера CI.",
            "IND_separate": org_sep, "IND_in_CI": org_ci, "changes": _changes(org_sep["k"], org_ci["k"])},
    }


# ---------------- 6. компенсация свидетельствами вне эталона ----------------
def _subsets(items: List[str]) -> Iterator[Tuple[str, ...]]:
    for k in range(1, len(items) + 1):
        yield from itertools.combinations(items, k)


def compensation(d_code: str = D1) -> dict:
    d, rs = DEPLOYMENTS[d_code], RULESETS[d_code]
    ref = d.reference_P
    outside = [e for e in EVIDENCE if d.reference[e] != P]
    ref_labels = {v: label(d.reference, v) for v in PROFILE.order}
    by_conf, admitted = {}, []
    for conf in _subsets(outside):
        items = []
        for hidden in _subsets(ref):
            st = _drop(d.reference, *hidden)
            st.update({e: P for e in conf})
            if rs.decide("П10", st) == ADMIT:
                assert rs.decide("П7", st) == REJECT
                items.append(list(hidden))
                admitted.append((conf, hidden, st))
        by_conf["+".join(conf)] = {"count": len(items), "hidden_singly": sorted(h[0] for h in items if len(h) == 1),
                                   "max_hidden": max((len(h) for h in items), default=0), "hidden": _sorted(items)}
    lacking = {e: sum(e in h for _, h, _ in admitted) for e in ref}

    # альтернатива 1: порог на каждую вершину не ниже метки эталона
    per_stage = [(conf, h) for conf, h, st in admitted
                 if all(label(st, v) >= ref_labels[v] for v in PROFILE.order)]
    # альтернатива 2: эталон, расширенный свидетельствами с якорем, и порог по нему
    extended = {}
    for conf in _subsets(outside):
        ext = dict(d.reference)
        ext.update({e: P for e in conf})
        theta = floor3(interval(PROFILE, ext)[0])
        near = _nearest(ext, [e for e in EVIDENCE if ext[e] == P], lambda st: interval(PROFILE, st)[0])
        extended["+".join(conf)] = {"theta": theta, "max_without_one": near[0], "evidence": near[1],
                                    "condition2_holds": near[0] < theta - THETA_TOL}

    # какие записи без части эталона дают атаки в D3 (якорь рецензента s12)
    d3 = DEPLOYMENTS["D3"]
    used = {}
    for g, rows in evaluate_sets("D3", "separate").items():
        miss = Counter()
        for r in rows:
            if r["decisions"]["П10"] == ADMIT and r["decisions"]["П7"] != ADMIT:
                st = dict(zip(EVIDENCE, r["record"]))
                miss[tuple(e for e in d3.reference_P if st[e] != P)] += 1
        used[g] = {"+".join(k) if k else "-": n for k, n in sorted(miss.items())}

    return {
        "theta": rs.theta, "reference": ref, "outside": outside,
        "by_confirmed_outside": by_conf,
        "total": len(admitted),
        "lacking": lacking,
        "never_hidden": [e for e in ref if lacking[e] == 0],
        "alternative_per_stage_threshold": {"admitted": len(per_stage),
                                            "items": [{"confirmed": list(c), "hidden": list(h)} for c, h in per_stage]},
        "alternative_extended_reference": extended,
        "D3_attack_records_missing": used,
    }


# ---------------- запуск ----------------
def run() -> dict:
    rows1 = evaluate_sets(D1, "separate")
    return {
        "generated": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "protocol_sha256": _sha256(os.path.join(ROOT, "docs", "PROTOCOL.md")),
        "scii_gate": {"commit": _gate_commit(), "version": SCII_VERSION},
        "note": "Анализы вне программы эксперимента (docs/DEVIATIONS.md, запись от 05.12.2026).",
        "profile": profile_table(),
        "statement2": statement2(),
        "genuine_D1": genuine(D1),
        "reach_D1": reach(rows1),
        "sensitivity_D1": sensitivity(),
        "compensation_D1": compensation(D1),
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="adv.posthoc")
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "posthoc.json"))
    a = ap.parse_args(argv)
    res = run()
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(res, f, ensure_ascii=False, indent=1, default=str)
    print("записано %s" % a.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
