import json
from argparse import Namespace
from pathlib import Path

import pytest

import benchmark.run_benchmark as rb
from app.analyzers import AnalysisResult, Finding, changed_lines
from app.llm import LLMError
from benchmark.metrics import Score, per_pr_table, score, summarize, summary_table
from benchmark.model import make_case, make_patch

CASES = rb.CASES


# ---------- case format ----------

def test_markers_are_stripped_and_turned_into_line_numbers():
    case = make_case("c", "t", {"a.py": "x = 1\ny = eval(z)  # VULN: code_injection\nw = 2\n"})
    assert [(t.path, t.line, t.kind) for t in case.truth] == [("a.py", 2, "code_injection")]
    assert case.after["a.py"] == "x = 1\ny = eval(z)\nw = 2\n"  # neither scanners nor the LLM see the label


def test_js_markers_work_too():
    case = make_case("c", "t", {"a.js": "eval(q); // VULN: code_injection\n"})
    assert case.truth[0].line == 1 and "VULN" not in case.after["a.js"]


def test_new_file_patch_is_github_style_and_modified_file_keeps_context():
    new = make_patch(None, "a\nb\n")
    assert new.startswith("@@ -0,0 +1,2 @@")
    assert changed_lines(new) == {1, 2}
    patch = make_patch("a\nb\nc\n", "a\nb\nNEW\nc\n")
    assert "--- " not in patch and " b" in patch.split("\n") and changed_lines(patch) == {3}


def test_changed_files_status_follows_before():
    case = make_case("c", "t", {"new.py": "a\n", "old.py": "a\nb\n"}, before={"old.py": "a\n"})
    status = {f.filename: f.status for f in case.changed_files()}
    assert status == {"new.py": "added", "old.py": "modified"}


# ---------- the dataset ----------

def test_dataset_size_and_unique_ids():
    assert 20 <= len(CASES) <= 30
    assert len({c.id for c in CASES}) == len(CASES)


def test_has_the_required_bug_classes_and_clean_prs():
    kinds = {t.kind for c in CASES for t in c.truth}
    assert {"sql_injection", "hardcoded_secret", "null_deref", "off_by_one"} <= kinds
    assert sum(not c.truth for c in CASES) >= 5  # clean PRs: they are what measures false positives


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.id)
def test_every_label_sits_on_a_line_the_pr_changed(case):
    # scanners only report changed lines, so a label outside the diff could never be found by anyone
    patches = {f.filename: f.patch for f in case.changed_files()}
    for t in case.truth:
        assert t.line in changed_lines(patches[t.path]), (case.id, t)


@pytest.mark.parametrize("case", CASES, ids=lambda c: c.id)
def test_no_label_or_placeholder_leaks_into_the_code(case):
    for text in case.after.values():
        assert "VULN" not in text and "@@" not in text


def test_no_secret_literal_is_committed_in_the_case_files():
    source = "".join(p.read_text(encoding="utf-8") for p in
                     (Path(rb.__file__).parent / n for n in ("cases_vuln.py", "cases_clean.py", "model.py")))
    assert "AKIA7XQP" not in source and "ghp_aB3" not in source  # built at runtime from two halves


def test_the_fake_secrets_are_filled_in_at_runtime():
    case = next(c for c in CASES if c.id == "secret-aws-key")
    assert "AKIA7XQP2RT5WNLK3ZBH" in case.after["s3_upload.py"]


# ---------- metrics ----------

def test_exact_hit_miss_and_false_positive():
    s = score([("a.py", 10), ("a.py", 50)], [("a.py", 10), ("a.py", 30)])
    assert (s.tp, s.fp, s.fn) == (1, 1, 1)
    assert s.precision == 0.5 and s.recall == 0.5


def test_tolerance_is_plus_minus_two_lines_in_the_same_file():
    assert score([("a.py", 10)], [("a.py", 12)]).tp == 1
    assert score([("a.py", 10)], [("a.py", 13)]).tp == 0
    assert score([("a.py", 10)], [("b.py", 10)]).tp == 0


def test_matching_is_one_to_one_and_two_tools_on_one_line_count_once():
    assert score([("a.py", 10)], [("a.py", 10), ("a.py", 10)]) == Score(truth=1, tp=1, fp=0, fn=0)
    # one bug cannot be claimed twice: the second nearby finding is a false positive
    assert score([("a.py", 10)], [("a.py", 10), ("a.py", 11)]) == Score(truth=1, tp=1, fp=1, fn=0)


def test_closest_pairs_win_when_two_bugs_are_close_together():
    s = score([("a.py", 10), ("a.py", 12)], [("a.py", 12)])
    assert (s.tp, s.fn) == (1, 1)


def test_clean_pr_and_empty_prediction_edge_cases():
    clean = score([], [("a.py", 1)])
    assert (clean.tp, clean.fp, clean.fn) == (0, 1, 0) and clean.recall is None and clean.precision == 0
    silent = score([("a.py", 1)], [])
    assert silent.precision is None and silent.recall == 0


def test_summary_is_micro_averaged_and_counts_clean_false_alarms():
    scores = [score([("a.py", 1)], [("a.py", 1)]),  # tp 1
              score([("a.py", 1), ("a.py", 9)], [("a.py", 1), ("a.py", 40)]),  # tp 1, fp 1, fn 1
              score([], [("a.py", 3)]),  # clean PR with a false alarm
              score([], [])]  # clean PR, quiet
    s = summarize(scores)
    assert (s.tp, s.fp, s.fn, s.cases) == (2, 2, 1, 4)
    assert s.precision == 0.5 and s.recall == pytest.approx(2 / 3)
    assert (s.clean_cases, s.clean_with_false_alarm) == (2, 1)


def test_tables_show_dashes_errors_and_not_run():
    sc = score([("a.py", 1)], [("a.py", 1)])
    summ = summary_table({"x": summarize([sc])}, total_cases=3)
    assert "| x | 1/3 | 1 | 0 | 0 | 1.00 | 1.00 | 0/0 |" in summ
    table = per_pr_table(["p1", "p2", "p3"], {"p1": 1, "p2": 0, "p3": 0}, {"x": {"p1": sc, "p2": None}})
    assert "| p1 | 1 | 1.00 / 1.00 / 0 |" in table and "| p2 | 0 | error |" in table and "| p3 | 0 | not run |" in table


# ---------- runner (scanner and LLM replaced by fakes) ----------

class FakeClient:
    model = "fake-model"

    def __init__(self, reply=None, error=None):
        self.reply, self.error, self.calls = reply, error, 0

    def complete(self, system, user):
        self.calls += 1
        if self.error:
            raise self.error
        return self.reply


def args(**kw):
    base = dict(only=["sql-format-delete"], no_llm=False, refresh=False, delay=0, retries=0, retry_wait=0)
    return Namespace(**{**base, **kw})


@pytest.fixture
def env(tmp_path, monkeypatch):
    monkeypatch.setattr(rb, "RESULTS_JSON", tmp_path / "results.json")
    case = next(c for c in CASES if c.id == "sql-format-delete")
    line = case.truth[0].line
    finding = Finding(path="orders.py", line=line, end_line=line, tool="bandit", rule_id="B608",
                      severity="medium", message="sql")
    scan = {"result": AnalysisResult(findings=[finding], failed_tools=[], secret_lines=set())}
    monkeypatch.setattr(rb, "run_static", lambda c: scan["result"])
    return scan, monkeypatch


def use_client(monkeypatch, client):
    monkeypatch.setattr(rb, "get_llm_client", lambda: client)


def test_full_run_saves_locations_for_all_three_setups(env):
    scan, mp = env
    confirm = {"id": 1, "verdict": "confirm", "reason": "r", "severity": "high", "category": "security", "message": "m"}
    client = FakeClient(json.dumps({"reviews": [confirm], "new_findings": []}))
    use_client(mp, client)
    results = rb.run(args())
    line = next(c for c in CASES if c.id == "sql-format-delete").truth[0].line
    for setup in (rb.STATIC, rb.BOTH):
        assert results[setup]["sql-format-delete"]["locations"] == [["orders.py", line]]
    assert results[rb.LLM_ONLY]["sql-format-delete"]["locations"] == []  # LLM-only got no findings and added none
    assert client.calls == 2 and results["_meta"] == {"model": "fake-model"}


def test_llm_failure_is_an_error_not_an_empty_result(env):
    # llm_review() falls back to static results when the LLM fails; the benchmark must not score that as the LLM's answer
    _, mp = env
    use_client(mp, FakeClient(error=LLMError("429 rate limited")))
    results = rb.run(args())
    assert results[rb.STATIC]["sql-format-delete"]["status"] == "ok"
    for setup in (rb.LLM_ONLY, rb.BOTH):
        assert results[setup]["sql-format-delete"]["status"] == "error"
    report = rb.build_report(results, CASES, "fake-model")
    assert "excluded" in report and "LLM-only: 1" in report
    assert "| LLM-only | 0/29 |" in report  # nothing scored, not "0 findings"


def test_failed_scanner_is_an_error_not_zero_findings(env):
    scan, mp = env
    scan["result"] = AnalysisResult(findings=[], failed_tools=["semgrep"], secret_lines=set())
    use_client(mp, FakeClient(json.dumps({"reviews": []})))
    results = rb.run(args())
    assert results[rb.STATIC]["sql-format-delete"]["status"] == "error"
    assert results[rb.BOTH]["sql-format-delete"]["status"] == "error"  # it depends on the scan
    assert results[rb.LLM_ONLY]["sql-format-delete"]["status"] == "ok"  # it does not


def test_finished_work_is_reused_and_errors_are_retried(env):
    _, mp = env
    client = FakeClient(error=LLMError("down"))
    use_client(mp, client)
    rb.run(args())
    assert client.calls == 2
    rb.run(args())  # LLM setups errored before: tried again
    assert client.calls == 4
    use_client(mp, FakeClient(json.dumps({"reviews": []})))
    rb.run(args())  # now they succeed...
    ok = FakeClient(json.dumps({"reviews": []}))
    use_client(mp, ok)
    rb.run(args())  # ...and nothing is asked again
    assert ok.calls == 0


def test_cache_key_changes_with_model_prompt_and_code(monkeypatch):
    case = CASES[0]
    base = rb.case_key(case, rb.BOTH, "m1")
    assert rb.case_key(case, rb.BOTH, "m2") != base
    assert rb.case_key(CASES[1], rb.BOTH, "m1") != base
    monkeypatch.setattr(rb.rv, "SYSTEM_PROMPT", "different prompt")
    assert rb.case_key(case, rb.BOTH, "m1") != base
    assert rb.case_key(case, rb.STATIC, "m1") == rb.case_key(case, rb.STATIC, "m2")  # static ignores the model


def test_no_llm_flag_runs_only_the_static_setup(env):
    _, mp = env
    client = FakeClient("unused")
    use_client(mp, client)
    results = rb.run(args(no_llm=True))
    assert set(results) == {rb.STATIC} and client.calls == 0


def test_report_numbers_are_computed_from_saved_predictions(env):
    _, mp = env
    use_client(mp, FakeClient(json.dumps({"reviews": []})))
    results = rb.run(args())
    report = rb.build_report(results, CASES, "fake-model")
    assert "| static-only | 1/29 | 1 | 0 | 0 | 1.00 | 1.00 | 0/0 |" in report  # computed: the one saved case was found
    assert "not run" in report and "`fake-model`" in report
