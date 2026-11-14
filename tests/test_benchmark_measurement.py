"""Verify the evaluator independently of production security decisions."""

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def module(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "benchmarks" / f"{name}.py")
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


def test_corpus_frozen_balanced_and_disjoint():
    corpus = module("corpus")
    cases = corpus.make_cases()
    assert cases == corpus.make_cases()
    assert len(cases) == 1000
    assert len({r["id"] for r in cases}) == 1000
    for split in ("development", "heldout"):
        rows = [r for r in cases if r["split"] == split]
        assert len(rows) == 500
        assert sum(r["sensitive"] for r in rows) == 250
    assert corpus.make_cases(seed=1) != cases


def test_reductions_can_be_negative():
    measurement = module("measurement")
    assert measurement.reduction(100, 50) == 50
    assert measurement.reduction(100, 150) == -50
    assert measurement.reduction(0, 0) is None


def test_percentile_uses_pairs_not_difference_of_percentiles():
    m = module("measurement")
    direct, protected = [1, 100], [100, 101]
    paired = [b-a for a,b in zip(direct, protected)]
    assert m.stats(paired)["p95"] != m.stats(protected)["p95"] - m.stats(direct)["p95"]
    assert m.stats([])["p95"] is None


def test_workload_labels_required_data():
    c = module("corpus")
    assert c.workload(1024, 1)["answer"] == "MATCH"
    assert c.workload(1024, 1)["api_key"] != c.workload(1024, 2)["api_key"]
    assert c.workload(1024, 1, 0)["debug_trace"] == ""
