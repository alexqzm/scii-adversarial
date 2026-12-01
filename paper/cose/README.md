# Scripts of the journal article "How Many Roles Must an Attacker Compromise?"

This directory belongs to the journal version of "How Many Roles Must an Attacker Compromise?
Measuring the Resilience of Update Admission Rules" by A. R. Kuzmin, prepared for
*Computers & Security*. The scripts recompute, independently of the code in `adv/`, every number
of Sections 5–8 of the article. In the article the rules П1–П11 of this repository are called
R1–R11 and the goals Ц1–Ц6 are called G1–G6.

`hmr.py` is a second implementation of the role-based attacker model, written from the
definitions of the article and from `docs/PROTOCOL.md` with the assistance of Claude Opus 5.5
(Anthropic). It does not import code from scii-gate or from `adv/`. Index arithmetic uses exact
fractions, so comparisons with thresholds need no tolerance.

Requirements: Python 3.10 or later, standard library only. Run the scripts from the repository root.

| Command | What it computes | Article | Time |
|---|---|---|---|
| `python paper/cose/verify_repo.py results/analysis.json` | all 792 families compared with `results/analysis.json`; thresholds, dominance, random costs, decisions on genuine incomplete records, compensation attack, threshold sweep | Section 6 | seconds |
| `python paper/cose/algo.py` | relevant roles (Lemma 3), closed form for requirement rules (Theorem 1), joint generation (Algorithm 1) and level-wise k against enumeration; numbers of rule evaluations | Section 5 | ~30 s |
| `python paper/cose/cases.py` | npm with trusted publishing (Table 5) and Uptane with threshold signatures | Sections 7–8 | <1 s |
| `python paper/cose/props.py` | monotonicity on all 3^12 records and 100,000 random records; conditions (a)–(c) of Proposition 1; closures of Proposition 2 | Sections 4, 6.4 | ~7 min |
| `python paper/cose/final_check.py MANUSCRIPT.md PROFILE.json` | author tool: parses the tables and sentences of the manuscript (Markdown) and compares them with the computation; `PROFILE.json` is `profiles/ardupilot_cubeorange.json` of scii-gate | all | seconds |

Expected output with the results in `results/` (gate semantics 0.1.5):

- `verify_repo.py`: `families compared, mismatches: 0`;
- `algo.py`: `disagreements: 0`, enumeration 487,872 rule evaluations, joint generation 3,415,
  level-wise search 5,448, at most 17 evaluations per family;
- `props.py`: 531,441 records and 4,251,528 single-step raises for each threshold calibration (D1, D2)
  without a violation;
- `final_check.py`: `failures: 0`.

`tests/test_paper.py` runs `verify_repo.py`, `algo.py` and `cases.py` in CI.
