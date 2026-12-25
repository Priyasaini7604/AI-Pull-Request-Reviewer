"""Scoring and the markdown report. Pure functions: every number in the report is computed here."""
from dataclasses import dataclass

TOLERANCE = 2  # a finding counts as a hit if it is on the same file within +-2 lines of a labelled line

Location = tuple[str, int]  # (path, line)


@dataclass(frozen=True)
class Score:
    truth: int  # labelled bugs in this PR
    tp: int  # labelled bugs that were found
    fp: int  # reported locations that match no labelled bug
    fn: int  # labelled bugs that were missed

    @property
    def precision(self) -> float | None:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else None  # None: nothing was reported

    @property
    def recall(self) -> float | None:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else None  # None: nothing to find (clean PR)


def score(truth: list[Location], predicted: list[Location], tolerance: int = TOLERANCE) -> Score:
    """One-to-one matching: each labelled bug can be claimed by one finding and vice versa."""
    predicted = sorted(set(predicted))  # two tools on the same line = one flagged location
    pairs = sorted((abs(tl - pl), ti, pi)
                   for ti, (tp_, tl) in enumerate(truth)
                   for pi, (pp, pl) in enumerate(predicted)
                   if tp_ == pp and abs(tl - pl) <= tolerance)  # closest pairs are matched first
    used_t: set[int] = set()
    used_p: set[int] = set()
    for _, ti, pi in pairs:
        if ti not in used_t and pi not in used_p:
            used_t.add(ti)
            used_p.add(pi)
    tp = len(used_t)
    return Score(truth=len(truth), tp=tp, fp=len(predicted) - tp, fn=len(truth) - tp)


@dataclass(frozen=True)
class Summary:
    cases: int  # PRs that were scored (errors excluded)
    tp: int
    fp: int
    fn: int
    clean_cases: int
    clean_with_false_alarm: int

    @property
    def precision(self) -> float | None:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else None

    @property
    def recall(self) -> float | None:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else None


def summarize(scores: list[Score]) -> Summary:
    """Micro-average: add up TP/FP/FN over all PRs, then divide (big PRs count for more)."""
    clean = [s for s in scores if s.truth == 0]
    return Summary(cases=len(scores), tp=sum(s.tp for s in scores), fp=sum(s.fp for s in scores),
                   fn=sum(s.fn for s in scores), clean_cases=len(clean),
                   clean_with_false_alarm=sum(s.fp > 0 for s in clean))


# ---------- markdown ----------

def _f(x: float | None) -> str:
    return "–" if x is None else f"{x:.2f}"


def summary_table(summaries: dict[str, Summary], total_cases: int) -> str:
    rows = ["| Setup | PRs scored | TP | FP | FN | Precision | Recall | Clean PRs with a false alarm |",
            "|---|---|---|---|---|---|---|---|"]
    for name, s in summaries.items():
        rows.append(f"| {name} | {s.cases}/{total_cases} | {s.tp} | {s.fp} | {s.fn} | {_f(s.precision)} | "
                    f"{_f(s.recall)} | {s.clean_with_false_alarm}/{s.clean_cases} |")
    return "\n".join(rows)


def per_pr_table(case_ids: list[str], truth_counts: dict[str, int],
                 scores: dict[str, dict[str, Score | None]]) -> str:
    """scores[setup][case_id]: a Score, None if that setup failed on that PR (error), absent if never run."""
    setups = list(scores)
    rows = ["| PR | Bugs | " + " | ".join(f"{s} (P / R / FP)" for s in setups) + " |",
            "|---|---|" + "---|" * len(setups)]
    for cid in case_ids:
        cells = []
        for setup in setups:
            if cid not in scores[setup]:
                cells.append("not run")
                continue
            sc = scores[setup][cid]
            cells.append("error" if sc is None else f"{_f(sc.precision)} / {_f(sc.recall)} / {sc.fp}")
        rows.append(f"| {cid} | {truth_counts[cid]} | " + " | ".join(cells) + " |")
    return "\n".join(rows)
