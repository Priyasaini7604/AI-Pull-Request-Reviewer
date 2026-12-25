"""A benchmark case = a tiny synthetic PR (files before/after) plus ground-truth labels.

Labels are written INSIDE the source as a trailing marker, e.g.   `query = f"..."  # VULN: sql_injection`
make_case() strips the marker (so neither the scanners nor the LLM ever see it) and remembers the line.
That way nobody has to count line numbers by hand.
"""
import difflib
import re
from dataclasses import dataclass, field

from app.github_client import ChangedFile

MARKER = re.compile(r"\s*(?:#|//)\s*VULN:\s*(\w+)\s*$")

# Fake secrets are assembled at runtime so no secret-looking literal sits in the repo
# (GitHub push protection and our own gitleaks would flag it).
PLACEHOLDERS = {
    "@@AWS_KEY@@": "AKIA" + "7XQP2RT5WNLK3ZBH",
    "@@GH_TOKEN@@": "ghp_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bD1fH3jK5",
}


@dataclass(frozen=True)
class Truth:
    path: str
    line: int  # line number in the NEW version of the file
    kind: str


@dataclass(frozen=True)
class Case:
    id: str
    title: str
    after: dict[str, str]  # path -> file content in the PR head (markers already stripped)
    before: dict[str, str | None]  # path -> content before the PR (None = new file)
    truth: list[Truth] = field(default_factory=list)  # empty = a clean PR: any finding is a false positive

    def changed_files(self) -> list[ChangedFile]:
        """The same shape GitHub's API gives us: filename, status and a unified-diff patch."""
        return [ChangedFile(filename=p, status="added" if self.before.get(p) is None else "modified",
                            patch=make_patch(self.before.get(p), text)) for p, text in self.after.items()]


def make_patch(before: str | None, after: str) -> str:
    """GitHub-style patch: hunks only (no ---/+++ header), 3 lines of context."""
    diff = difflib.unified_diff((before or "").splitlines(), after.splitlines(), lineterm="", n=3)
    return "\n".join(list(diff)[2:])


def _fill(text: str) -> str:
    for key, value in PLACEHOLDERS.items():
        text = text.replace(key, value)
    return text


def make_case(id: str, title: str, after: dict[str, str], before: dict[str, str] | None = None) -> Case:
    before = before or {}
    clean_after: dict[str, str] = {}
    truth: list[Truth] = []
    for path, text in after.items():
        lines = []
        for no, line in enumerate(_fill(text).strip("\n").split("\n"), start=1):
            found = MARKER.search(line)
            if found:
                truth.append(Truth(path, no, found.group(1)))
                line = line[:found.start()]
            lines.append(line)
        clean_after[path] = "\n".join(lines) + "\n"
    return Case(id, title, clean_after, {p: (_fill(before[p]).strip("\n") + "\n" if p in before else None)
                                         for p in after}, truth)
