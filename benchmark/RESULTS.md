_Generated 2026-12-25 by `python -m benchmark.run_benchmark`. LLM: `gemini-3.5-flash-lite`. 29 synthetic PRs (21 with bugs, 8 clean), 22 labelled bugs._

| Setup | PRs scored | TP | FP | FN | Precision | Recall | Clean PRs with a false alarm |
|---|---|---|---|---|---|---|---|
| static-only | 29/29 | 15 | 7 | 7 | 0.68 | 0.68 | 3/8 |
| LLM-only | 29/29 | 22 | 3 | 0 | 0.88 | 1.00 | 2/8 |
| static+LLM | 29/29 | 22 | 3 | 0 | 0.88 | 1.00 | 1/8 |

### Per PR (precision / recall / false positives)

| PR | Bugs | static-only (P / R / FP) | LLM-only (P / R / FP) | static+LLM (P / R / FP) |
|---|---|---|---|---|
| sql-fstring-login | 1 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 |
| sql-concat-search | 1 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 |
| sql-format-delete | 1 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 |
| secret-aws-key | 1 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 |
| secret-github-token | 1 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 |
| secret-db-password | 1 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 |
| null-find-user | 1 | – / 0.00 / 0 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 |
| null-regex-match | 1 | – / 0.00 / 0 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 |
| null-config-get | 1 | – / 0.00 / 0 | 0.50 / 1.00 / 1 | 0.50 / 1.00 / 1 |
| off-by-one-range | 1 | – / 0.00 / 0 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 |
| off-by-one-last-two | 1 | – / 0.00 / 0 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 |
| off-by-one-while | 1 | – / 0.00 / 0 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 |
| cmd-shell-true | 1 | 0.50 / 1.00 / 1 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 |
| cmd-os-system | 1 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 |
| unsafe-yaml-load | 1 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 |
| unsafe-pickle | 1 | 0.50 / 1.00 / 1 | 1.00 / 1.00 / 0 | 0.50 / 1.00 / 1 |
| eval-input | 1 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 |
| path-traversal | 1 | – / 0.00 / 0 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 |
| weak-hash-md5 | 1 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 |
| mixed-secret-and-sql | 2 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 |
| js-eval-query | 1 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 | 1.00 / 1.00 / 0 |
| clean-parameterized-sql | 0 | – / – / 0 | – / – / 0 | – / – / 0 |
| clean-whitelisted-order-by | 0 | 0.00 / – / 1 | – / – / 0 | – / – / 0 |
| clean-subprocess-list | 0 | 0.00 / – / 2 | 0.00 / – / 1 | – / – / 0 |
| clean-safe-yaml-env-secret | 0 | – / – / 0 | 0.00 / – / 1 | 0.00 / – / 1 |
| clean-test-placeholder-password | 0 | 0.00 / – / 2 | – / – / 0 | – / – / 0 |
| clean-bounds-checked | 0 | – / – / 0 | – / – / 0 | – / – / 0 |
| clean-none-checked | 0 | – / – / 0 | – / – / 0 | – / – / 0 |
| clean-refactor-docs | 0 | – / – / 0 | – / – / 0 | – / – / 0 |

**How to read this**
- A finding is a hit if it is in the right file within ±2 lines of a labelled bug; each bug can be matched once, extra findings are false positives (FP), unmatched bugs are false negatives (FN).
- `–` means undefined (precision: nothing reported; recall: a clean PR has no bug to find).
- Totals are micro-averaged: TP/FP/FN are summed over all PRs, then divided.
- Two findings on one bug (e.g. the line that fetches a value and the line that uses it) count as one hit plus one false positive.
- Bug labels, and which clean PRs are "really" clean, are the author's judgement. Low-severity scanner notes such as `import pickle` count as false positives.
- Small synthetic set written by the project author, one run per setup. LLM output can differ between runs even at temperature 0, so small differences between setups are noise. It shows relative behaviour on these cases, not accuracy on real-world PRs.
