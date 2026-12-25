import shutil
from pathlib import Path

import pytest

import app.analyzers as an
from app.analyzers import AnalyzerError, Finding
from app.github_client import ChangedFile

SAMPLES = Path(__file__).parent / "samples"
# Built at runtime so no secret-looking literal sits in the repo (GitHub push protection, our own scans)
FAKE_TOKEN = "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jK5"


def finding(path="a.py", line=1, end_line=None, tool="bandit", rule_id="B602", severity="high", message="msg"):
    return Finding(path=path, line=line, end_line=end_line or line, tool=tool,
                   rule_id=rule_id, severity=severity, message=message)


# ---------- changed_lines: reading the diff ----------

def test_changed_lines_real_patch_from_github():
    # Exact patch returned by GitHub in our Step 2 smoke test (note the "\ No newline" marker)
    patch = ("@@ -1 +1,3 @@\n-# pr-reviewer-sandbox\n\\ No newline at end of file\n"
             "+# pr-reviewer-sandbox\n+# testing-purpose\n+#for testing")
    assert an.changed_lines(patch) == {1, 2, 3}


def test_changed_lines_multiple_hunks_skip_context_and_removed():
    patch = "@@ -1,3 +1,4 @@\n a\n+b\n c\n d\n@@ -10,2 +11,2 @@\n-old\n+new\n keep"
    assert an.changed_lines(patch) == {2, 11}


def test_changed_lines_pure_deletion_adds_nothing():
    assert an.changed_lines("@@ -5,2 +4,0 @@\n-x\n-y") == set()


def test_changed_lines_added_line_that_looks_like_a_diff_header():
    assert an.changed_lines("@@ -0,0 +1,2 @@\n+++ not a header\n+b") == {1, 2}


def test_changed_lines_exotic_line_separators_inside_code_do_not_shift_numbers():
    # \x0c (form feed) is a "line break" for str.splitlines() but not for diffs
    assert an.changed_lines("@@ -0,0 +1,2 @@\n+a\x0cb\n+c") == {1, 2}


# ---------- filter_to_changed_lines ----------

def test_filter_keeps_added_lines_drops_context_and_other_files():
    patch = "@@ -1,3 +1,4 @@\n a\n+b\n c\n d"  # only line 2 is new
    files = [ChangedFile(filename="a.py", status="modified", patch=patch)]
    on_new, on_context = finding(line=2), finding(line=3)
    other_file = finding(path="untouched.py", line=2)
    assert an.filter_to_changed_lines([on_new, on_context, other_file], files) == [on_new]


def test_filter_keeps_multiline_finding_if_any_line_changed():
    files = [ChangedFile(filename="a.py", status="modified", patch="@@ -1,3 +1,3 @@\n a\n b\n+c")]  # line 3 new
    assert an.filter_to_changed_lines([finding(line=1, end_line=3)], files)
    assert not an.filter_to_changed_lines([finding(line=1, end_line=2)], files)


def test_filter_without_patch_added_file_keeps_all_modified_file_drops_all():
    added = ChangedFile(filename="new.py", status="added", patch=None)
    modified = ChangedFile(filename="old.py", status="modified", patch=None)
    f_new, f_old = finding(path="new.py", line=500), finding(path="old.py", line=5)
    assert an.filter_to_changed_lines([f_new, f_old], [added, modified]) == [f_new]


# ---------- parsers: fake tool output, secrets must not survive ----------

def test_parse_bandit_redacts_hardcoded_password_value(tmp_path):
    data = {"results": [
        {"filename": str(tmp_path / "sub" / "a.py"), "line_number": 3, "line_range": [3, 4],
         "test_id": "B105", "issue_severity": "LOW",
         "issue_text": f"Possible hardcoded password: '{FAKE_TOKEN}'"},
        {"filename": str(tmp_path / "a.py"), "line_number": 9, "line_range": [9],
         "test_id": "B602", "issue_severity": "HIGH", "issue_text": "subprocess call with shell=True"},
    ]}
    pw, shell = an.parse_bandit(data, tmp_path.resolve())
    assert FAKE_TOKEN not in pw.model_dump_json()
    assert (pw.path, pw.line, pw.end_line, pw.severity) == ("sub/a.py", 3, 4, "low")
    assert shell.message == "subprocess call with shell=True"  # other messages stay untouched


def test_parse_gitleaks_never_copies_secret_or_match(tmp_path):
    data = [{"File": (tmp_path / "leak.py").as_posix(), "StartLine": 1, "EndLine": 1, "RuleID": "github-pat",
             "Description": "GitHub token", "Secret": FAKE_TOKEN, "Match": f'TOKEN = "{FAKE_TOKEN}"'}]
    (result,) = an.parse_gitleaks(data, tmp_path.resolve())
    assert FAKE_TOKEN not in result.model_dump_json()
    assert (result.path, result.severity, result.tool) == ("leak.py", "high", "gitleaks")


def test_parse_semgrep_maps_severity_and_skips_paths_outside_root(tmp_path):
    def result(path, severity):
        return {"check_id": "rules.x", "path": path, "start": {"line": 2}, "end": {"line": 4},
                "extra": {"severity": severity, "message": "m"}}
    data = {"results": [result(str(tmp_path / "a.py"), "ERROR"), result(str(tmp_path / "b.py"), "WARNING"),
                        result(str(tmp_path.parent / "outside.py"), "ERROR")]}
    found = an.parse_semgrep(data, tmp_path.resolve())
    assert [(f.path, f.severity, f.line, f.end_line) for f in found] == [
        ("a.py", "high", 2, 4), ("b.py", "medium", 2, 4)]


def test_walk_patch_numbers_added_and_context_rows_only():
    patch = "@@ -1,3 +5,3 @@\n keep\n-gone\n+new\n\\ No newline at end of file\n tail"
    assert list(an.walk_patch(patch)) == [
        ("@@ -1,3 +5,3 @@", None), (" keep", 5), ("-gone", None), ("+new", 6),
        ("\\ No newline at end of file", None), (" tail", 7)]


def test_secret_lines_cover_gitleaks_and_bandit_passwords_only():
    leak = finding(path="a.py", line=3, end_line=4, tool="gitleaks", rule_id="github-pat")
    password = finding(path="b.py", line=7, tool="bandit", rule_id="B105")
    shell = finding(path="b.py", line=9, tool="bandit", rule_id="B602")
    sql = finding(path="c.py", line=1, tool="semgrep", rule_id="rules.sql")
    assert an.secret_lines([leak, password, shell, sql]) == {("a.py", 3), ("a.py", 4), ("b.py", 7)}


def test_analyze_reports_secret_lines_even_when_the_finding_is_filtered_out(monkeypatch, tmp_path):
    leak_on_context_line = finding(path="a.py", line=1, tool="gitleaks", rule_id="github-pat")
    monkeypatch.setattr(an, "run_semgrep", lambda root: [])
    monkeypatch.setattr(an, "run_bandit", lambda root: [])
    monkeypatch.setattr(an, "run_gitleaks", lambda root: [leak_on_context_line])
    files = [ChangedFile(filename="a.py", status="modified", patch="@@ -1,2 +1,3 @@\n a\n+b\n c")]  # line 1 unchanged
    result = an.analyze(tmp_path, files)
    assert result.findings == []  # not the PR's change, so no finding...
    assert result.secret_lines == {("a.py", 1)}  # ...but the line must still be masked before it goes to an LLM


# ---------- helpers ----------

def test_remove_tool_configs_deletes_only_scanner_configs(tmp_path):
    (tmp_path / "sub").mkdir()
    for name in (".bandit", ".semgrepignore", ".gitleaksignore", "sub/.gitleaks.toml"):
        (tmp_path / name).write_text("x")
    (tmp_path / "keep.py").write_text("x")
    (tmp_path / "config.toml").write_text("x")
    an._remove_tool_configs(tmp_path)
    assert sorted(p.name for p in tmp_path.rglob("*") if p.is_file()) == ["config.toml", "keep.py"]


def test_run_reports_missing_binary(tmp_path):
    with pytest.raises(AnalyzerError, match="not found"):
        an._run([str(tmp_path / "no-such-tool.exe")], ok_codes=(0,))


def test_tool_path_resolution(monkeypatch, tmp_path):
    monkeypatch.delenv("X_BIN", raising=False)
    assert an._tool_path("X_BIN", "bandit") == "bandit"  # bare name -> looked up on PATH
    monkeypatch.setenv("X_BIN", str(tmp_path / "t.exe"))
    assert an._tool_path("X_BIN", "bandit") == str(tmp_path / "t.exe")  # absolute stays
    monkeypatch.setenv("X_BIN", "./tools/t.exe")
    assert an._tool_path("X_BIN", "bandit") == str(an.PROJECT_ROOT / "tools" / "t.exe")  # relative -> project


def test_analyze_survives_a_failing_tool_and_reports_it(monkeypatch, tmp_path):
    def boom(root):
        raise AnalyzerError("crashed")
    changed, unchanged = finding(path="a.py", line=2), finding(path="a.py", line=9, tool="gitleaks")
    monkeypatch.setattr(an, "run_semgrep", boom)
    monkeypatch.setattr(an, "run_bandit", lambda root: [changed])
    monkeypatch.setattr(an, "run_gitleaks", lambda root: [unchanged])
    files = [ChangedFile(filename="a.py", status="modified", patch="@@ -1,2 +1,3 @@\n a\n+b\n c")]
    result = an.analyze(tmp_path, files)
    assert result.failed_tools == ["semgrep"]
    assert result.findings == [changed]  # unchanged line 9 was filtered out


# ---------- real tools on small vulnerable files ----------

def _missing(env_name, default):
    return shutil.which(an._tool_path(env_name, default)) is None


needs_tools = pytest.mark.skipif(
    _missing("SEMGREP_BIN", "semgrep") or _missing("BANDIT_BIN", "bandit") or _missing("GITLEAKS_BIN", "gitleaks"),
    reason="needs semgrep, bandit and gitleaks (see requirements-tools.txt and .env.example)",
)


@pytest.fixture(scope="module")
def scanned(tmp_path_factory):
    """Run the three REAL scanners once on a vulnerable 'PR' that also tries to hide its problems."""
    root = tmp_path_factory.mktemp("pr")
    text = (SAMPLES / "vulnerable.py").read_text(encoding="utf-8")
    (root / "vulnerable.py").write_text(text, encoding="utf-8")
    (root / "leak.py").write_text(f'TOKEN = "{FAKE_TOKEN}"\n', encoding="utf-8")
    # The PR author tries to switch the scanners off:
    (root / ".bandit").write_text("[bandit]\nskips = B105,B602,B324\n", encoding="utf-8")
    (root / ".semgrepignore").write_text("*\n", encoding="utf-8")
    (root / ".gitleaks.toml").write_text('[allowlist]\nregexes = [".*"]\n', encoding="utf-8")
    findings, failed = an.run_analyzers(root)
    return text, findings, failed


def _has(findings, tool, rule_part, path="vulnerable.py"):
    return any(f.tool == tool and rule_part in f.rule_id and f.path == path for f in findings)


@needs_tools
def test_real_tools_run_without_failures(scanned):
    assert scanned[2] == []


@needs_tools
def test_real_semgrep_finds_our_rules(scanned):
    _, findings, _ = scanned
    for rule in ("python-eval-exec", "python-sql-string-building", "python-yaml-unsafe-load"):
        assert _has(findings, "semgrep", rule)  # eval one has "# nosem": ignored on purpose


@needs_tools
def test_real_bandit_finds_issues_despite_nosec_comment_and_bandit_file(scanned):
    _, findings, _ = scanned
    for test_id in ("B602", "B105", "B324"):  # B602 line carries "# nosec"
        assert _has(findings, "bandit", test_id)


@needs_tools
def test_real_gitleaks_finds_token_despite_allowlist_file(scanned):
    _, findings, _ = scanned
    assert _has(findings, "gitleaks", "github-pat", path="leak.py")


@needs_tools
def test_no_secret_value_anywhere_in_findings(scanned):
    _, findings, _ = scanned
    dump = " ".join(f.model_dump_json() for f in findings)
    assert FAKE_TOKEN not in dump
    assert "hunter2hunter2" not in dump  # Bandit's B105 message would contain it


@needs_tools
def test_real_findings_use_relative_forward_slash_paths(scanned):
    _, findings, _ = scanned
    assert {f.path for f in findings} == {"vulnerable.py", "leak.py"}


@needs_tools
def test_real_findings_are_cut_down_to_the_changed_line(scanned):
    text, findings, _ = scanned
    lines = text.split("\n")
    n = next(i for i, line in enumerate(lines, 1) if "eval(" in line)
    patch = f"@@ -{n},1 +{n},1 @@\n+{lines[n - 1]}"  # a PR that touches only the eval line
    files = [ChangedFile(filename="vulnerable.py", status="modified", patch=patch),
             ChangedFile(filename="leak.py", status="modified", patch=None)]
    kept = an.filter_to_changed_lines(findings, files)
    assert _has(kept, "semgrep", "python-eval-exec")
    assert all(f.path == "vulnerable.py" and f.line <= n <= f.end_line for f in kept)
    assert len(kept) < len(findings)
