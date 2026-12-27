# AI Pull Request Reviewer

A GitHub App that reviews pull requests by combining static analysis (Semgrep, Bandit, gitleaks) with an LLM,
and posts the result as one GitHub review: inline comments on the changed lines plus a summary.

- **Static tools find, the LLM judges.** Scanners run on the changed files; the LLM confirms or rejects each
  finding (cutting false positives) and may add bugs scanners cannot see (null dereference, off-by-one, ...).
- **Safe by construction.** Webhooks are signature-checked, PR code is never executed, a PR cannot switch the
  scanners off, secrets are masked before anything goes to the LLM.
- **Degrades gracefully.** If the LLM is down or rate limited, the review still goes out with static findings.

**Live:** [health check](https://ai-pr-reviewer-production-894a9507.up.railway.app/health) (deployed on Railway; this is a webhook service, so there is no web page to browse).

## Status

| Part | State |
|---|---|
| Webhook with HMAC signature check | done, tested |
| GitHub App auth, fetch changed files, download files at the PR's head commit | done, tested against real GitHub |
| Semgrep + Bandit + gitleaks wrappers, changed-lines filter, secret redaction | done, tested with the real tools |
| LLM review: strict JSON, retry, static fallback | done, tested with a real LLM |
| Big PRs: file filter and chunked LLM calls | done, tested with a fake LLM |
| Posting: line mapping, summary, duplicate suppression across commits (SQLite) | done, tested against a real PR |
| Rate-limit / timeout handling, JSON logs, `/health` | done, tested with mocks (no real 429 provoked) |
| Dockerfile, `render.yaml`, `railway.toml` | image builds and runs locally; deployed on Railway and tried on a sandbox PR (`render.yaml` not tried on Render) |
| Benchmark (29 synthetic PRs, three setups) | done, results below |
| `review_pr()` chains all of the above after a webhook (stale-event check, 2 reviews at a time, never raises) | done, tested with fakes and the real scanners; live runs: see Demo below |

Each box in the diagram below is tested on its own, and `app/pipeline.py` chains them. The webhook ignores draft
PRs (they are reviewed when marked "ready for review") and anything not sent by a GitHub App installation.

## Demo

**Deployed (Railway).** A pull request on a throw-away sandbox repository added a deliberately unsafe file. The
deployed bot posted 3 new high-severity findings as inline comments, did not repeat 1 finding already reported on
that pull request, and listed 1 static finding the LLM dismissed as a false positive.

**Local.** An earlier run on the same kind of sandbox: a push to an open pull request triggered the webhook, the pipeline
ran Semgrep + Bandit + gitleaks and the LLM, and the bot posted an inline comment on the risky line
(about 50 seconds from push to review, run locally behind a smee.io tunnel).

![Inline review comment on `result = eval(input())`](docs/demo-inline-comment.png)

## Architecture

```mermaid
flowchart TD
    GH["GitHub<br/>pull_request event"] -->|"signed webhook"| WH["FastAPI /webhook<br/>verify HMAC-SHA256<br/>answer 200 right away"]
    WH -->|"background task"| RP["review_pr(repo, PR)"]
    RP --> AUTH["GitHub App auth<br/>JWT, then installation token"]
    AUTH --> FILES["Changed files + diffs<br/>skip lock / generated / binary<br/>max 60 files"]
    FILES --> SCAN["Static analysis on a temp copy<br/>Semgrep, Bandit, gitleaks<br/>keep findings on changed lines only"]
    SCAN --> LLM["LLM review in chunks<br/>confirm or reject findings, add new ones<br/>strict JSON, retry, fallback to static"]
    LLM --> DEDUP["Drop findings already posted<br/>content hash, not line number"]
    DEDUP --> POST["pr.create_review<br/>inline comments + summary"]
    POST --> OUT["Review appears on the pull request"]
    DEDUP <--> DB[("SQLite<br/>reviews + findings")]
```

Code map:

```
app/
  main.py            FastAPI: /webhook (signature check, background task), /health
  pipeline.py        review_pr(): the whole review for one PR, from webhook data to posted review
  github_client.py   GitHub App auth, changed files, download at head SHA, post review (timeouts, bounded retry)
  large_pr.py        which files to skip, splitting big diffs into LLM-sized chunks
  analyzers.py       Semgrep / Bandit / gitleaks wrappers, Finding model, changed-lines filter
  llm.py             provider-agnostic LLM client (OpenAI-compatible API), retry with Retry-After
  reviewer.py        prompt, strict JSON parsing, merge, line mapping, review text, duplicate suppression
  db.py              SQLite store: reviews and findings
  health.py          /health checks (config only, no network)
  logging_config.py  JSON logs with repo / PR / delivery id on every line
rules/semgrep.yml    small offline Semgrep ruleset
benchmark/           synthetic PRs, ground-truth labels, scoring script, results
tests/               pytest suite
Dockerfile, render.yaml, railway.toml, .dockerignore
```

## Setup (local)

You need Python 3.12, git, and (to receive GitHub webhooks on your laptop) Node.js for `smee-client`.

1. **Install the app.**
   ```bash
   git clone https://github.com/Priyasaini7604/AI-Pull-Request-Reviewer.git
   cd AI-Pull-Request-Reviewer
   python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
   pip install -r requirements.txt
   ```
2. **Install the scanners in a separate environment** (Semgrep pins newer libraries than FastAPI here).
   Never activate this one; the app calls the tools by path.
   ```bash
   python -m venv .tools
   .tools/bin/python -m pip install -r requirements-tools.txt      # Windows: .tools\Scripts\python
   ```
   gitleaks is a single binary: `winget install Gitleaks.Gitleaks` or `brew install gitleaks` (tested with 8.30.1).
3. **Create a GitHub App** (GitHub -> Settings -> Developer settings -> GitHub Apps -> New).
   - Repository permissions: **Contents: Read-only**, **Pull requests: Read and write**. Nothing else.
   - Subscribe to events: **Pull request**.
   - Webhook secret: `python -c "import secrets; print(secrets.token_hex(32))"`; keep it for `.env`.
   - Generate a private key (`.pem`) and note the App ID. Install the app on **one test repository only**.
4. **Configure.** `cp .env.example .env` and fill it in (see the table below). `.env` and `*.pem` are git-ignored.
5. **Receive webhooks locally.** Create a channel at https://smee.io, set it as the App's webhook URL, then
   ```bash
   npx smee-client --url https://smee.io/YOUR-CHANNEL --target http://localhost:8000/webhook
   uvicorn app.main:app --reload
   ```
6. **Check it.** `curl localhost:8000/health` and `python -m pytest`.

## Configuration

Set these in `.env` locally, or in the host's dashboard when deployed. Names are exactly what the code reads;
`.env.example` has the same list with comments.

| Variable | Required | What it is |
|---|---|---|
| `GITHUB_WEBHOOK_SECRET` | yes | Shared secret used to verify webhook signatures. Without it every webhook is refused. |
| `GITHUB_APP_ID` | yes | App ID from the GitHub App's General page. |
| `GITHUB_PRIVATE_KEY_PATH` | one of the two | Path to the App's `.pem` file. |
| `GITHUB_PRIVATE_KEY` | one of the two | The whole `.pem` text, for hosts without secret files. Wins over the path. |
| `LLM_BASE_URL`, `LLM_API_KEY`, `LLM_MODEL` | no | Any OpenAI-compatible provider (Groq, Gemini, OpenRouter, ...). If any is empty the bot posts static findings only. |
| `LLM_JSON_MODE` | no | `false` if the provider rejects `response_format=json_object` (default `true`). |
| `BANDIT_BIN`, `SEMGREP_BIN`, `GITLEAKS_BIN` | no | Paths to the scanners when they are not on `PATH` (the Docker image needs none). |
| `SEMGREP_CONFIG` | no | Semgrep rules. Default: the offline `rules/semgrep.yml`; e.g. `p/security-audit` for the public registry. |
| `DB_PATH` | no | SQLite file. Default `reviews.db` in the project folder (`/data/reviews.db` in Docker). |
| `LOG_LEVEL`, `LOG_FORMAT` | no | `INFO` and `json` by default; `text` is easier to read while developing. |
| `PORT` | host sets it | Port to listen on in Docker (default 8000). |

## Deployment

The `Dockerfile` builds one image with the app **and** the three scanners (gitleaks is pinned by version and
SHA-256). It runs as a non-root user with one uvicorn worker, listening on `$PORT`.

**Try the image locally**

```bash
docker build --platform linux/amd64 -t pr-reviewer .
docker run --rm pr-reviewer sh -c "bandit --version && semgrep --version && gitleaks version"
docker run --rm -p 8000:8000 --env-file docker.env \
  -v "$PWD/github-app-private-key.pem:/run/key.pem:ro" -e GITHUB_PRIVATE_KEY_PATH=/run/key.pem \
  -v pr-reviewer-data:/data pr-reviewer
curl localhost:8000/health
```

`docker.env` is a git-ignored file of plain `NAME=value` lines (no quotes). Do **not** copy the `*_BIN` lines from
your `.env` into it: they hold paths from your own machine.

**Render** (`render.yaml` is a Blueprint)

1. Push the repository to GitHub. Never commit `.env` or the `.pem`.
2. Render dashboard -> New -> Blueprint -> select the repository. Fill in the secrets it asks for
   (`GITHUB_WEBHOOK_SECRET`, `GITHUB_APP_ID`, `GITHUB_PRIVATE_KEY` = full `.pem` text, `LLM_*`).
3. Wait for the build (installing Semgrep takes a few minutes), then open `https://<name>.onrender.com/health`.
4. In the GitHub App settings, set the webhook URL to `https://<name>.onrender.com/webhook`. Delete any old
   repository-level webhook so events are not delivered twice. Use "Recent deliveries -> Redeliver" to test.

**Railway** (`railway.toml`)

1. New Project -> Deploy from GitHub repo.
2. In the service's **Variables** tab add `GITHUB_WEBHOOK_SECRET`, `GITHUB_APP_ID`, `GITHUB_PRIVATE_KEY` (the full
   `.pem` text, including the `BEGIN` and `END` lines, no quotes) and `LLM_*`. Do not add
   `GITHUB_PRIVATE_KEY_PATH` or the `*_BIN` variables.
3. To keep the database across deploys, add a Volume mounted at `/data` and set `RAILWAY_RUN_UID=0`. Railway mounts
   volumes as root, so the image's non-root user cannot write to them. The catch: the container, which parses code
   written by strangers, then runs as root.
4. Generate a public domain, open `https://<domain>/health`, then set the App's webhook URL to
   `https://<domain>/webhook`.

**If a review does not appear**

- A draft PR is skipped until it is marked ready for review.
- App settings -> Advanced -> Recent deliveries shows whether the webhook arrived; use Redeliver to retry.
- In the deploy logs, search for `review failed`. `InvalidKeyError` means `GITHUB_PRIVATE_KEY` is not a valid key.
  `/health` only checks that a key is set, not that it works.

Keep it at **one instance**: the lock that stops two simultaneous reviews of one PR is in process memory.

## Benchmark

29 small synthetic PRs (21 contain a bug, 8 are clean, 22 labelled bugs in total), each labelled with the exact
lines a reviewer should flag. Three setups run on every PR: **static-only** (the scanners), **LLM-only** (the LLM
reads the diff, no scanner output) and **static+LLM** (the real pipeline). All numbers are computed by
`benchmark/run_benchmark.py` from saved predictions; nothing is typed in by hand.

| Setup | PRs scored | TP | FP | FN | Precision | Recall | Clean PRs with a false alarm |
|---|---|---|---|---|---|---|---|
| static-only | 29/29 | 15 | 7 | 7 | 0.68 | 0.68 | 3/8 |
| LLM-only | 29/29 | 22 | 3 | 0 | 0.88 | 1.00 | 2/8 |
| static+LLM | 29/29 | 22 | 3 | 0 | 0.88 | 1.00 | 1/8 |

Per-PR precision / recall / false positives: [benchmark/RESULTS.md](benchmark/RESULTS.md).

What the table shows: the scanners missed 7 of the 22 bugs (the 3 null dereferences, the 3 off-by-one errors and
the path traversal), while both LLM setups found all 22. static+LLM and LLM-only have identical totals,
so on this set the difference between them is within noise.

How to read it: a finding is a hit if it is in the right file within +-2 lines of a labelled bug, one hit per bug,
extra findings are false positives. The labels, and which "clean" PRs are really clean, are my own judgement.
One run per setup, and LLM output can differ between runs even at temperature 0. This is a small synthetic set: it
compares the setups on these cases, it does not measure accuracy on real-world PRs.

Reproduce (uses your LLM key, roughly 60 calls):

```bash
python -m benchmark.run_benchmark              # all setups; finished work is reused
python -m benchmark.run_benchmark --no-llm     # static only, no API calls
python -m benchmark.run_benchmark --report-only
```

## Design decisions

_To be written by the author. Each bullet is a prompt: answer it in your own words._

- **Webhook:** Why verify an HMAC over the raw body instead of trusting the payload? Why `compare_digest`? Why answer 200 first and review in a background task? What happens if the secret is missing?
- **GitHub App vs personal access token:** Why an App? What do the JWT and the installation token each do, and why is the token short-lived? Why only these two permissions, and why install on a single repository?
- **Three scanners:** Why Semgrep + Bandit + gitleaks, and why my own small offline ruleset? What does each catch that the others do not?
- **Untrusted PR code:** Why are `.bandit`, `.semgrepignore`, `.gitleaks.toml` and inline `nosec` / `nosem` / `gitleaks:allow` ignored? Why is code never executed? What did the mutation checks show?
- **Changed lines only:** Why filter findings to lines the PR touched? What do you lose by doing so?
- **LLM as a judge:** Why is the LLM asked to confirm or reject findings by id instead of returning new locations? Why "if unsure, confirm"? Why can new findings only sit on added lines?
- **Prompt injection:** Which defences are in the prompt and in the code, and which one would you trust if the prompt failed?
- **Provider-agnostic client:** Why a one-method interface? What would switching provider involve? Why temperature 0, and why is the output still not deterministic?
- **Fallbacks:** Why post static-only findings when the LLM fails instead of failing the review? How is a partial failure (some chunks) shown to the reader?
- **Secrets and privacy:** What reaches the LLM provider? How are secrets masked, including those on unchanged context lines? What is still exposed?
- **Posting the review:** Why `COMMENT` and never approve / request changes? Why does an out-of-diff finding go into the summary? What happens when GitHub answers 422?
- **No duplicate comments:** Why hash path + code text instead of the line number? Why save to the database only after GitHub accepted the review? What does the per-PR lock protect against?
- **SQLite:** Why SQLite and not Postgres here? What breaks first if you add workers or instances?
- **Large PRs:** What is skipped and why? Why chunk at hunk boundaries, and why cap files and chunks? What does the reader see about what was not reviewed?
- **Rate limits and timeouts:** Why retry GET but not POST on GitHub? Why give up when `Retry-After` is long? Why cap concurrent LLM calls?
- **Benchmark design:** Why marker-based labels, a +-2 line tolerance, and counting an LLM failure as an error instead of "found nothing"? What would make the numbers more trustworthy?
- **Pipeline:** Why skip a webhook whose commit is no longer the PR's head? Why at most two reviews at once? Why refuse to post when every scanner failed, and why only log a failed review instead of commenting on the PR?
- **Deployment:** Why one image with the scanners, a separate virtualenv for Semgrep, a non-root user and one worker?

## Limitations

- **Failures are only logged.** If a review fails (GitHub down, rate limit too long to wait out), nothing is posted on the PR; use "Redeliver" in the App's webhook settings or push a new commit. Nothing is lost, because findings are saved only after GitHub accepted the review.
- **Drafts and non-App webhooks are skipped.** A draft PR is reviewed only after it is marked ready.
- **The benchmark is small and self-made:** 29 synthetic PRs, my own labels, one run, LLM output varies run to run. It says little about real-world accuracy.
- **Narrow static coverage:** Bandit only understands Python, and the offline Semgrep ruleset has just four rules. Other languages get gitleaks, Semgrep's JavaScript `eval` rule and the LLM.
- **Your code goes to the LLM provider.** Detected secrets are masked first, but anything gitleaks does not recognise is sent as part of the diff.
- **Skipped on purpose:** lock files, generated and binary files, files over 60 per PR, and files GitHub gives no diff for (so a huge added text file gets no secret scan). Beyond 4 chunks the AI reads no more; static findings still appear. The summary lists what was skipped.
- **One process only.** The duplicate-review lock lives in memory; several workers or instances can still double-post.
- **SQLite on a throwaway disk.** Without a persistent volume the "already reported" memory is lost on every deploy, so findings can be posted again.
- **Free hosting sleeps.** A free Render service spins down when idle; the first webhook after a sleep can exceed GitHub's 10 second limit and shows as failed (use "Redeliver").
- **Old comments stay.** When a finding is fixed the bot does not resolve or remove its earlier comment.
- **GitHub rate limits are respected, not beaten.** A very long rate-limit wait is not waited out; that delivery needs a redeliver or a new push.
- **Only lightly run live.** Deployed on Railway and tried on a sandbox repository; `render.yaml` has not been used on a
  real Render service.

## Future work

- Run the bot against a real, active repository for a while and tune from what it gets wrong.
- Resolve or minimise outdated bot comments when a finding disappears.
- A job queue (for example Redis) and Postgres, so several workers can share state and the lock.
- Per-repository config file (ignored paths, severity threshold, enabled scanners).
- More languages and rules: ESLint security rules, Go and Java scanners, a larger Semgrep ruleset.
- Post fixes as GitHub "suggested changes" blocks.
- Publish findings through the Checks API as well as review comments.
- Evaluate on real, historical PRs with human-labelled issues, several runs, and more than one model.
- Re-run a review on demand with a PR comment command.
