"""Static analysis: run Semgrep/Bandit/gitleaks, normalize output, keep findings on changed lines."""
import json
import logging
import os
import re
import subprocess
from pathlib import Path
from typing import Iterator, Literal

from dotenv import load_dotenv
from pydantic import BaseModel

from app.github_client import ChangedFile

PROJECT_ROOT = Path(__file__).resolve().parent.parent
load_dotenv(PROJECT_ROOT / ".env")  # explicit path: works from any cwd (and for tool paths like BANDIT_BIN)

logger = logging.getLogger(__name__)

TOOL_TIMEOUT_SECONDS = 120
# Files a PR author could add to switch off or weaken our scanners. We delete them before scanning.
TOOL_CONFIG_FILES = {".bandit", ".semgrepignore", ".gitleaks.toml", ".gitleaksignore"}
# Bandit B105/B106/B107 put the hardcoded password VALUE inside their message, so we replace it
BANDIT_PASSWORD_IDS = {"B105", "B106", "B107"}

Severity = Literal["low", "medium", "high"]
SEVERITY_MAP = {"info": "low", "low": "low", "warning": "medium", "medium": "medium", "error": "high", "high": "high"}


class Finding(BaseModel):
    path: str  # relative to the repo root, forward slashes (same format as ChangedFile.filename)
    line: int
    end_line: int  # == line for one-line findings; lets us match multi-line statements
    tool: Literal["semgrep", "bandit", "gitleaks"]
    rule_id: str
    severity: Severity
    message: str


class AnalysisResult(BaseModel):
    findings: list[Finding]
    failed_tools: list[str]  # so the reviewer never says "all clear" when a scanner crashed
    # (path, line) of every line a secret scanner flagged, BEFORE the changed-line filter.
    # Mask these before any code leaves our server (e.g. to an LLM): context lines can hold secrets too.
    secret_lines: set[tuple[str, int]] = set()


class AnalyzerError(RuntimeError):
    """A scanner could not run or returned unusable output."""


# ---------- running tools ----------

def _tool_path(env_name: str, default: str) -> str:
    """Binary to run. A bare name uses PATH; a path is resolved against the project root."""
    value = os.getenv(env_name) or default
    if "/" in value or "\\" in value:
        path = Path(value)
        return str(path if path.is_absolute() else PROJECT_ROOT / path)
    return value


def _run(cmd: list[str], ok_codes: tuple[int, ...]) -> str:
    """Run a scanner WITHOUT a shell (no injection) and return stdout."""
    name = Path(cmd[0]).name
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=TOOL_TIMEOUT_SECONDS, env={**os.environ, "PYTHONUTF8": "1"},
        )
    except FileNotFoundError as exc:
        raise AnalyzerError(f"'{cmd[0]}' not found. Install it or set its *_BIN variable in .env") from exc
    except subprocess.TimeoutExpired as exc:
        raise AnalyzerError(f"{name} timed out after {TOOL_TIMEOUT_SECONDS}s") from exc
    if proc.returncode not in ok_codes:
        # Only stderr, never stdout: stdout is the findings and may hold code or secrets
        raise AnalyzerError(f"{name} exited with {proc.returncode}: {proc.stderr[-300:]}")
    return proc.stdout


def _load_json(text: str, tool: str):
    try:
        return json.loads(text)
    except ValueError as exc:
        raise AnalyzerError(f"{tool} did not return valid JSON") from exc


def _rel_path(raw: str, root: Path) -> str | None:
    """Tool-reported path (absolute, any slash style) -> 'dir/file.py' relative to root."""
    try:
        return Path(raw).resolve().relative_to(root).as_posix()
    except ValueError:
        return None


# ---------- parsing: pure functions, tested without the real tools ----------

def parse_semgrep(data: dict, root: Path) -> list[Finding]:
    findings = []
    for r in data.get("results", []):
        path = _rel_path(r["path"], root)
        if path is None:
            continue
        findings.append(Finding(
            path=path, line=r["start"]["line"], end_line=r["end"]["line"], tool="semgrep",
            rule_id=r["check_id"], message=r["extra"]["message"],
            severity=SEVERITY_MAP.get(r["extra"]["severity"].lower(), "medium"),
        ))
    return findings


def parse_bandit(data: dict, root: Path) -> list[Finding]:
    findings = []
    for r in data.get("results", []):
        path = _rel_path(r["filename"], root)
        if path is None:
            continue
        message = r["issue_text"]
        if r["test_id"] in BANDIT_PASSWORD_IDS:
            message = "Possible hardcoded password (value redacted)"
        findings.append(Finding(
            path=path, line=r["line_number"], end_line=max(r.get("line_range") or [r["line_number"]]),
            tool="bandit", rule_id=r["test_id"], message=message,
            severity=SEVERITY_MAP.get(r["issue_severity"].lower(), "medium"),
        ))
    return findings


def parse_gitleaks(data: list, root: Path) -> list[Finding]:
    findings = []
    for r in data:
        path = _rel_path(r["File"], root)
        if path is None:
            continue
        # NEVER read r["Secret"] or r["Match"]: the secret value must not enter our data at all
        findings.append(Finding(
            path=path, line=r["StartLine"], end_line=r["EndLine"], tool="gitleaks",
            rule_id=r["RuleID"], severity="high", message=f"Secret detected: {r['Description']}",
        ))
    return findings


# ---------- one runner per tool ----------

def run_semgrep(root: Path) -> list[Finding]:
    config = os.getenv("SEMGREP_CONFIG") or str(PROJECT_ROOT / "rules" / "semgrep.yml")
    out = _run([
        _tool_path("SEMGREP_BIN", "semgrep"), "scan", "--json", "--quiet", "--metrics=off",
        "--disable-version-check", "--no-git-ignore", "--disable-nosem",
        "--x-ignore-semgrepignore-files",  # a PR must not be able to ignore itself
        "--config", config, str(root),
    ], ok_codes=(0,))
    return parse_semgrep(_load_json(out, "semgrep"), root)


def run_bandit(root: Path) -> list[Finding]:
    if not any(root.rglob("*.py")):  # Bandit only understands Python
        return []
    out = _run([
        _tool_path("BANDIT_BIN", "bandit"), "-r", str(root), "-f", "json", "-q", "--ignore-nosec",
    ], ok_codes=(0, 1))  # Bandit exits 1 when it finds issues
    return parse_bandit(_load_json(out, "bandit"), root)


def run_gitleaks(root: Path) -> list[Finding]:
    out = _run([
        _tool_path("GITLEAKS_BIN", "gitleaks"), "dir", str(root),
        "--report-format", "json", "--report-path", "-",  # "-" = JSON on stdout, no report file on disk
        "--redact",  # secret values are replaced by REDACTED in the output itself
        "--exit-code", "0", "--no-banner", "--no-color", "--ignore-gitleaks-allow",
        "--max-target-megabytes", "1",
    ], ok_codes=(0,))
    return parse_gitleaks(_load_json(out, "gitleaks") if out.strip() else [], root)


# ---------- keep only what the PR changed ----------

_HUNK_HEADER = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


def walk_patch(patch: str) -> Iterator[tuple[str, int | None]]:
    """Yield (row, new_file_line_number) for each row of a unified-diff patch.

    The number is set for added ("+") and context (" ") rows. It is None for hunk headers,
    removed rows and "\\ No newline at end of file" markers: they have no line in the new file.
    """
    new_no = 0
    for row in patch.split("\n"):  # not splitlines(): it also splits on \f, \u2028... inside code
        header = _HUNK_HEADER.match(row)
        if header:
            new_no = int(header.group(1))  # "+12,5" -> this hunk starts at line 12 of the new file
            yield row, None
        elif row.startswith(("-", "\\")):
            yield row, None
        else:
            yield row, new_no
            new_no += 1


def changed_lines(patch: str) -> set[int]:
    """New-file line numbers of the lines a unified-diff patch ADDS (or modifies)."""
    return {no for row, no in walk_patch(patch) if no is not None and row.startswith("+")}


def filter_to_changed_lines(findings: list[Finding], files: list[ChangedFile]) -> list[Finding]:
    changed: dict[str, set[int] | None] = {}  # None = every line of the file counts
    for f in files:
        if f.patch is not None:
            changed[f.filename] = changed_lines(f.patch)
        elif f.status == "added":
            changed[f.filename] = None  # brand-new file whose diff GitHub omitted: all lines are new
        else:
            changed[f.filename] = set()  # no patch, so we cannot tell which lines changed
    kept = []
    for finding in findings:
        lines = changed.get(finding.path, set())
        # keep if ANY line of the finding's range was changed
        if lines is None or not lines.isdisjoint(range(finding.line, finding.end_line + 1)):
            kept.append(finding)
    return kept


# ---------- public entry points ----------

def _remove_tool_configs(root: Path) -> None:
    for path in list(root.rglob("*")):
        if path.is_file() and path.name in TOOL_CONFIG_FILES:
            logger.info("Removing scanner config from the PR copy: %s", path.relative_to(root))
            path.unlink()


def run_analyzers(root: Path) -> tuple[list[Finding], list[str]]:
    """Run all scanners on root. Returns (all findings, names of tools that failed)."""
    root = root.resolve()
    _remove_tool_configs(root)
    findings: list[Finding] = []
    failed: list[str] = []
    for name, runner in (("semgrep", run_semgrep), ("bandit", run_bandit), ("gitleaks", run_gitleaks)):
        try:
            findings += runner(root)
        except (AnalyzerError, KeyError, TypeError, ValueError) as exc:  # one broken tool must not stop the rest
            logger.error("%s failed: %s", name, exc)
            failed.append(name)
    return findings, failed


def secret_lines(findings: list[Finding]) -> set[tuple[str, int]]:
    """(path, line) of every line flagged as holding a secret (gitleaks, or Bandit's password checks)."""
    return {
        (f.path, n) for f in findings
        if f.tool == "gitleaks" or (f.tool == "bandit" and f.rule_id in BANDIT_PASSWORD_IDS)
        for n in range(f.line, f.end_line + 1)
    }


def analyze(root: Path, files: list[ChangedFile]) -> AnalysisResult:
    """Scan the downloaded PR files and return only findings on lines the PR changed."""
    findings, failed = run_analyzers(root)
    kept = filter_to_changed_lines(findings, files)
    kept.sort(key=lambda f: (f.path, f.line, f.tool))
    return AnalysisResult(findings=kept, failed_tools=failed, secret_lines=secret_lines(findings))
