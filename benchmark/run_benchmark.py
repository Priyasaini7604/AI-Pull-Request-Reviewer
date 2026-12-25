"""Run the benchmark:  python -m benchmark.run_benchmark   (from the project root)

Three setups on every synthetic PR:
  static-only : Semgrep + Bandit + gitleaks (findings on changed lines), no AI
  LLM-only    : the LLM reads the diff alone, with no scanner findings
  static+LLM  : the real pipeline: scanners first, then the LLM confirms/rejects and may add findings
Predictions are saved in benchmark/results.json (resumable); the tables go to benchmark/RESULTS.md.
"""
import argparse
import hashlib
import json
import sys
import tempfile
import time
from datetime import date
from pathlib import Path

import app.reviewer as rv
from app.analyzers import PROJECT_ROOT, AnalysisResult, analyze
from app.llm import LLMError, get_llm_client
from benchmark.cases_clean import CLEAN
from benchmark.cases_vuln import VULNERABLE
from benchmark.metrics import TOLERANCE, Score, per_pr_table, score, summarize, summary_table
from benchmark.model import Case

HERE = Path(__file__).parent
RESULTS_JSON = HERE / "results.json"
RESULTS_MD = HERE / "RESULTS.md"
CASES = VULNERABLE + CLEAN
STATIC, LLM_ONLY, BOTH = "static-only", "LLM-only", "static+LLM"
SETUPS = [STATIC, LLM_ONLY, BOTH]


# ---------- running one case ----------

def run_static(case: Case) -> AnalysisResult:
    """Write the PR's files to a temp dir and scan them, exactly like the real pipeline does."""
    with tempfile.TemporaryDirectory(prefix="bench-") as tmp:
        for path, text in case.after.items():
            target = Path(tmp) / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8", newline="\n")
        return analyze(Path(tmp), case.changed_files())


class Throttle:
    """Free LLM tiers allow only a few requests per minute: keep a minimum gap between calls."""

    def __init__(self, gap: float):
        self.gap, self.last = gap, 0.0

    def wait(self) -> None:
        time.sleep(max(0.0, self.last + self.gap - time.monotonic()))
        self.last = time.monotonic()


def ask_llm(case: Case, findings, secret_lines, client, throttle: Throttle, retries: int, retry_wait: float):
    """-> ReviewResult from the LLM, or None. llm_review() quietly falls back to static results when the
    LLM fails (rate limit, bad JSON...). That is right for the product but would poison the benchmark
    (a failed LLM call would look like 'found nothing'), so a fallback counts as a failure here."""
    for attempt in range(retries + 1):
        throttle.wait()
        result = rv.llm_review(case.changed_files(), findings, secret_lines, client=client)
        if result.source == "llm":
            return result
        print(f"    LLM unavailable (attempt {attempt + 1}/{retries + 1})", flush=True)
        if attempt < retries:
            time.sleep(retry_wait)
    return None


def locations(findings) -> list[list]:
    return [list(loc) for loc in sorted({(f.path, f.line) for f in findings})]  # lists: same as after a JSON round trip


def case_key(case: Case, setup: str, model: str) -> str:
    """Changes whenever the PR, the rules or the prompt change, so stale results are never reused."""
    parts: list = [setup, case.after]
    if setup != LLM_ONLY:
        parts.append((PROJECT_ROOT / "rules" / "semgrep.yml").read_text(encoding="utf-8"))
    if setup != STATIC:
        parts += [model, rv.SYSTEM_PROMPT]
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()[:16]


# ---------- the run ----------

def load_results() -> dict:
    return json.loads(RESULTS_JSON.read_text(encoding="utf-8")) if RESULTS_JSON.exists() else {}


def save_results(results: dict) -> None:
    RESULTS_JSON.write_text(json.dumps(results, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def record(results: dict, setup: str, case: Case, key: str, locs: list | None, note: str = "") -> None:
    """Save one setup's predictions for one PR. locs=None means the setup failed (status 'error')."""
    results.setdefault(setup, {})[case.id] = {
        "key": key, "status": "ok" if locs is not None else "error", "locations": locs or [], "note": note}


def needs_run(results: dict, setup: str, case: Case, key: str) -> bool:
    saved = results.get(setup, {}).get(case.id)
    return not (saved and saved["key"] == key and saved["status"] == "ok")  # errors are always retried


def run(args) -> dict:
    results = load_results()
    client = None
    if not args.no_llm:
        try:
            client = get_llm_client()
        except LLMError as exc:
            print(f"LLM not configured ({exc}): running static-only", flush=True)
    if client:
        results["_meta"] = {"model": client.model}
    model = getattr(client, "model", "none")
    throttle = Throttle(args.delay)
    todo = [c for c in CASES if not args.only or c.id in args.only]
    for n, case in enumerate(todo, 1):
        keys = {s: case_key(case, s, model) for s in SETUPS}
        setups = [s for s in SETUPS if (s == STATIC or client) and (args.refresh or needs_run(results, s, case, keys[s]))]
        print(f"[{n}/{len(todo)}] {case.id}: " + (", ".join(setups) or "cached"), flush=True)
        if not setups:
            continue
        analysis = run_static(case)  # one scan serves both static setups
        scan_failed = bool(analysis.failed_tools)  # a missing scanner must not look like 'no findings'
        note = "scanner failed: " + ", ".join(analysis.failed_tools)
        show("static", analysis.findings)
        if STATIC in setups:
            record(results, STATIC, case, keys[STATIC], None if scan_failed else locations(analysis.findings),
                   note if scan_failed else "")
        if LLM_ONLY in setups:
            res = ask_llm(case, [], set(), client, throttle, args.retries, args.retry_wait)
            record(results, LLM_ONLY, case, keys[LLM_ONLY], locations(res.findings) if res else None,
                   "" if res else "LLM unavailable")
            show("llm-only", res.findings if res else [])
        if BOTH in setups:
            res = None if scan_failed else ask_llm(case, analysis.findings, analysis.secret_lines, client,
                                                   throttle, args.retries, args.retry_wait)
            record(results, BOTH, case, keys[BOTH], locations(res.findings) if res else None,
                   "" if res else (note if scan_failed else "LLM unavailable"))
            show("static+llm", res.findings if res else [])
        save_results(results)  # after every PR: an interruption (rate limit, Ctrl+C) loses nothing
    return results


def show(label: str, findings) -> None:
    """Console only (messages are never written to disk: they may quote the fake secrets)."""
    for f in findings:
        print(f"      {label:10} {f.path}:{f.line} [{f.severity}] {f.message[:80]}", flush=True)


# ---------- report ----------

def build_report(results: dict, cases: list[Case], model: str) -> str:
    truth = {c.id: [(t.path, t.line) for t in c.truth] for c in cases}
    scores: dict[str, dict[str, Score | None]] = {}
    for setup in SETUPS:
        scores[setup] = {}
        for cid, entry in results.get(setup, {}).items():
            if cid in truth:
                scores[setup][cid] = (score(truth[cid], [tuple(loc) for loc in entry["locations"]])
                                      if entry["status"] == "ok" else None)
    summaries = {s: summarize([v for v in scores[s].values() if v is not None]) for s in SETUPS}
    errors = {s: sum(v is None for v in scores[s].values()) for s in SETUPS}
    vuln = sum(bool(truth[c.id]) for c in cases)
    out = [f"_Generated {date.today()} by `python -m benchmark.run_benchmark`. LLM: `{model}`. "
           f"{len(cases)} synthetic PRs ({vuln} with bugs, {len(cases) - vuln} clean), "
           f"{sum(len(t) for t in truth.values())} labelled bugs._", "",
           summary_table(summaries, len(cases)), ""]
    if any(errors.values()):
        out += ["PRs excluded because the setup failed (scanner or LLM unavailable): "
                + ", ".join(f"{s}: {n}" for s, n in errors.items() if n), ""]
    out += ["### Per PR (precision / recall / false positives)", "",
            per_pr_table([c.id for c in cases], {c.id: len(c.truth) for c in cases}, scores), "",
            "**How to read this**",
            f"- A finding is a hit if it is in the right file within ±{TOLERANCE} lines of a labelled bug; "
            "each bug can be matched once, extra findings are false positives (FP), unmatched bugs are false negatives (FN).",
            "- `–` means undefined (precision: nothing reported; recall: a clean PR has no bug to find).",
            "- Totals are micro-averaged: TP/FP/FN are summed over all PRs, then divided.",
            "- Two findings on one bug (e.g. the line that fetches a value and the line that uses it) count as "
            "one hit plus one false positive.",
            "- Bug labels, and which clean PRs are \"really\" clean, are the author's judgement. "
            "Low-severity scanner notes such as `import pickle` count as false positives.",
            "- Small synthetic set written by the project author, one run per setup. LLM output can differ between "
            "runs even at temperature 0, so small differences between setups are noise. "
            "It shows relative behaviour on these cases, not accuracy on real-world PRs."]
    return "\n".join(out) + "\n"


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--only", nargs="+", metavar="ID", help="run only these case ids")
    p.add_argument("--no-llm", action="store_true", help="skip the two LLM setups")
    p.add_argument("--refresh", action="store_true", help="ignore saved results and run again")
    p.add_argument("--report-only", action="store_true", help="just rebuild RESULTS.md from results.json")
    p.add_argument("--delay", type=float, default=6.0, help="min seconds between LLM calls (rate limit)")
    p.add_argument("--retries", type=int, default=2, help="extra tries when the LLM call fails")
    p.add_argument("--retry-wait", type=float, default=30.0, help="seconds to wait before a retry")
    args = p.parse_args()
    results = load_results() if args.report_only else run(args)
    report = build_report(results, CASES, results.get("_meta", {}).get("model", "not run"))
    RESULTS_MD.write_text(report, encoding="utf-8")
    print("\n" + report)


if __name__ == "__main__":
    main()
