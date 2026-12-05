# -*- coding: utf-8 -*-
"""results/posthoc.json: анализы вне программы по замечаниям рецензента (docs/DEVIATIONS.md, запись 2)."""
import hashlib
import json
import os

from adv import posthoc
from adv import semantics as S

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GOALS_1_5 = ("Ц1", "Ц2", "Ц3", "Ц4", "Ц5")


def _load():
    with open(os.path.join(ROOT, "results", "posthoc.json"), encoding="utf-8") as f:
        return json.load(f)


def test_bound_to_protocol():
    with open(os.path.join(ROOT, "docs", "PROTOCOL.md"), "rb") as f:
        assert _load()["protocol_sha256"] == hashlib.sha256(f.read()).hexdigest()


def test_profile_table():
    prof = _load()["profile"]
    assert [e["id"] for e in prof["evidence"]] == S.EVIDENCE
    assert prof["mandatory"] == ["s22", "s42"]
    assert prof["thresholds"]["D1"] == {"П8": "21/25", "П9": "0.496", "П10": "0.496", "П11": "0.270"}
    assert [e["class"] for e in prof["edges"]] == ["сильная", "критическая", "сильная", "сильная"]
    s24 = next(e for e in prof["evidence"] if e["id"] == "s24")
    assert s24["honest_D1"] == {"Ц1": "F", "Ц2": "F", "Ц3": "F", "Ц4": "F", "Ц5": "F", "Ц6": "N"}


def test_statement2_corollary():
    st2 = _load()["statement2"]
    assert st2["D1"]["conditions_hold"] and st2["D2"]["conditions_hold"]
    assert not st2["D3"]["condition1_anchors_within_reference"]
    assert st2["D3"]["anchors_outside_reference"] == ["s12"]
    # все 11 правил допускают эталон D1, и правило П10 не слабее каждого из них
    assert st2["D1"]["rules_admitting_reference"] == st2["D1"]["П10_not_weaker_than"]
    assert len(st2["D1"]["rules_admitting_reference"]) == 11
    assert set(st2["D2"]["rules_admitting_reference"]) <= set(st2["D2"]["П10_not_weaker_than"])
    assert {"П4", "П6", "П7"}.isdisjoint(st2["D3"]["П10_not_weaker_than"])
    assert st2["D1"]["condition2"]["П10"]["evidence"] == "s24"
    assert all(v["corollary_holds"] for v in st2.values())


def test_genuine_records():
    g = _load()["genuine_D1"]
    assert g["records"] == 4095
    assert g["strict_with_request"] == {"допуск": 0, "ручное рассмотрение": 0, "запрос свидетельств": 4095,
                                        "отказ": 0}
    p10 = g["П10"]
    assert p10["counts"] == {"допуск": 0, "ручное рассмотрение": 462, "запрос свидетельств": 3072, "отказ": 561}
    assert p10["request_iff_mandatory_missing"]
    assert (p10["reject"]["missing_s51"], p10["reject"]["s51_present"]) == (512, 49)
    assert p10["reject"]["minimal_missing_sets"][:2] == [["s51"], ["s31", "s32", "s41", "s43"]]
    assert p10["review"]["missing_s51"] == 0
    assert p10["on_records_admitted_by_П5"] == {"допуск": 0, "ручное рассмотрение": 462, "запрос свидетельств": 0,
                                                "отказ": 561}
    assert g["П1_П5"]["both"] == 511
    assert g["П1_П5"]["П1"]["equals_records_with"] and g["П1_П5"]["П5"]["equals_records_with"]
    single = {e: v["П10"] for e, v in g["single_missing"].items()}
    assert single.pop("s51") == "отказ"
    assert {single.pop("s22"), single.pop("s42")} == {"запрос свидетельств"}
    assert set(single.values()) == {"ручное рассмотрение"}


def test_reach():
    c = _load()["reach_D1"]["counts"]
    assert c["П10"]["admit"] == c["П7"]["admit"] == [512, 256, 256, 256, 32, 0]
    assert c["П10"]["reach"] == [768, 384, 640, 384, 128, 0]
    assert c["П5"]["admit"][:4] == c["П10"]["reach"][:4]


def test_sensitivity():
    s = _load()["sensitivity_D1"]
    a = s["rebuild_same_dependency_source"]
    assert a["changes"]["П10"] == {"Ц3": [3, 2]} and a["changes"]["П4"] == {"Ц3": [2, 1]}
    assert a["minimal"]["П10"]["Ц3"] == [["BLD", "DEP"]]
    b = s["build_and_rebuild_one_service"]
    assert b["k"]["П10"] == [1, 2, 2, 2, 5, None]
    assert all(b["k"][r][0] == 1 for r in b["k"])
    o = s["org_rebuild_in_ci"]
    assert o["IND_separate"]["k"]["П10"] == [2, 3, 3, 3, 4, None]
    assert o["IND_in_CI"]["k"]["П10"] == [1, 2, 2, 2, 3, None]


def test_compensation():
    c = _load()["compensation_D1"]
    counts = {k: v["count"] for k, v in c["by_confirmed_outside"].items()}
    assert counts == {"s11": 18, "s12": 9, "s54": 1, "s11+s12": 61, "s11+s54": 36, "s12+s54": 20,
                      "s11+s12+s54": 106}
    assert c["total"] == 251
    assert c["by_confirmed_outside"]["s12"]["hidden_singly"] == ["s13", "s14", "s21", "s23", "s24", "s53"]
    assert (c["lacking"]["s51"], c["lacking"]["s52"]) == (6, 22)
    assert c["never_hidden"] == ["s22", "s42"]
    assert c["alternative_per_stage_threshold"]["admitted"] == 18
    assert all(v["condition2_holds"] for v in c["alternative_extended_reference"].values())
    used = {g: list(v) for g, v in c["D3_attack_records_missing"].items() if v}
    assert used == {g: ["s24"] for g in GOALS_1_5}


def test_overrides_restore_model():
    honest, groupings = json.dumps(S.HONEST, sort_keys=True), json.dumps(S.GROUPINGS, sort_keys=True)
    with posthoc.honest_override("Ц3", "s24", S.P):
        assert S.HONEST["Ц3"]["s24"] == S.P
    with posthoc.extra_grouping("tmp", {"BI": ("BLD", "IND")}):
        assert "tmp" in S.GROUPINGS
    assert json.dumps(S.HONEST, sort_keys=True) == honest
    assert json.dumps(S.GROUPINGS, sort_keys=True) == groupings


def test_genuine_recomputed():
    """Быстрая часть пересчитывается и совпадает с сохранённой."""
    fresh = json.loads(json.dumps(posthoc.genuine("D1"), ensure_ascii=False, default=str))
    assert fresh == _load()["genuine_D1"]
