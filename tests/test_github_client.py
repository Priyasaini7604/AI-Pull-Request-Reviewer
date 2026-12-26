import os
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from github import Github, GithubException

import app.github_client as gc
from app.github_client import ChangedFile


# ---------- auth ----------

@pytest.fixture
def app_env(tmp_path, monkeypatch):
    """Create a throwaway RSA key (like GitHub's .pem) and point the env vars at it."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    key_file = tmp_path / "test-key.pem"
    key_file.write_bytes(pem)
    monkeypatch.setenv("GITHUB_APP_ID", "12345")
    monkeypatch.setenv("GITHUB_PRIVATE_KEY_PATH", str(key_file))
    return key.public_key()


def test_app_auth_creates_valid_short_lived_jwt(app_env):
    token = gc._app_auth().token  # the JWT
    # GitHub verifies it with the PUBLIC key of the pair; we do the same here
    claims = jwt.decode(token, app_env, algorithms=["RS256"])
    assert str(claims["iss"]) == "12345"
    assert claims["exp"] - claims["iat"] <= 600  # GitHub allows max 10 minutes


def test_get_installation_client_needs_no_network(app_env):
    assert isinstance(gc.get_installation_client(42), Github)


def test_missing_env_raises_clear_error(monkeypatch):
    monkeypatch.delenv("GITHUB_APP_ID", raising=False)
    monkeypatch.delenv("GITHUB_PRIVATE_KEY_PATH", raising=False)
    monkeypatch.delenv("GITHUB_PRIVATE_KEY", raising=False)
    with pytest.raises(RuntimeError, match="GITHUB_APP_ID"):
        gc._app_auth()


def test_missing_key_raises_clear_error(monkeypatch):
    monkeypatch.setenv("GITHUB_APP_ID", "1")
    monkeypatch.delenv("GITHUB_PRIVATE_KEY_PATH", raising=False)
    monkeypatch.delenv("GITHUB_PRIVATE_KEY", raising=False)
    with pytest.raises(RuntimeError, match="GITHUB_PRIVATE_KEY"):
        gc._app_auth()


@pytest.mark.parametrize("newlines", ["real", "escaped"])
def test_private_key_can_be_given_inline_for_hosts_without_secret_files(app_env, monkeypatch, tmp_path, newlines):
    pem = Path(os.environ["GITHUB_PRIVATE_KEY_PATH"]).read_text()
    monkeypatch.delenv("GITHUB_PRIVATE_KEY_PATH")
    # many web consoles keep a multi-line value as one line with literal \n
    monkeypatch.setenv("GITHUB_PRIVATE_KEY", pem if newlines == "real" else pem.replace("\n", "\\n"))
    token = gc._app_auth().token
    assert jwt.decode(token, app_env, algorithms=["RS256"])["iss"] == "12345"


def test_inline_key_wins_over_the_path(monkeypatch):
    monkeypatch.setenv("GITHUB_PRIVATE_KEY_PATH", "does-not-exist.pem")
    monkeypatch.setenv("GITHUB_PRIVATE_KEY", "PEM-TEXT")
    assert gc._private_key() == "PEM-TEXT"  # the unreadable path is never touched


# ---------- changed files ----------

def make_gh(files=None):
    """Fake Github client: gh.get_repo(...).get_pull(...).get_files() returns `files`."""
    gh = MagicMock()
    repo = gh.get_repo.return_value
    repo.get_pull.return_value.get_files.return_value = files or []
    return gh


def test_get_changed_files_maps_fields():
    gh = make_gh([
        SimpleNamespace(filename="a.py", status="modified", patch="@@ -1 +1 @@"),
        SimpleNamespace(filename="logo.png", status="added", patch=None),  # binary: no patch
    ])
    files = gc.get_changed_files(gh, "octo/repo", 7)
    assert files == [
        ChangedFile(filename="a.py", status="modified", patch="@@ -1 +1 @@"),
        ChangedFile(filename="logo.png", status="added", patch=None),
    ]
    gh.get_repo.assert_called_once_with("octo/repo")
    gh.get_repo.return_value.get_pull.assert_called_once_with(7)


def test_get_pr_head_sha():
    gh = make_gh()
    gh.get_repo.return_value.get_pull.return_value.head.sha = "abc123"
    assert gc.get_pr_head_sha(gh, "octo/repo", 7) == "abc123"


# ---------- download ----------

def fake_file(data: bytes, type_="file", size=None):
    return SimpleNamespace(type=type_, size=len(data) if size is None else size, decoded_content=data)


def gh_with_contents(mapping):
    """Fake client whose get_contents(path, ref=...) looks the path up in `mapping`."""
    gh = MagicMock()
    repo = gh.get_repo.return_value

    def get_contents(path, ref):
        value = mapping[path]
        if isinstance(value, Exception):
            raise value
        return value

    repo.get_contents.side_effect = get_contents
    return gh, repo


def test_download_writes_files_at_head_sha_and_cleans_up():
    gh, repo = gh_with_contents({
        "a.py": fake_file(b"print('a')"),
        "pkg/b.py": fake_file(b"print('b')"),
    })
    files = [
        ChangedFile(filename="a.py", status="modified"),
        ChangedFile(filename="pkg/b.py", status="added"),  # nested dir must be created
        ChangedFile(filename="gone.py", status="removed"),  # must not be requested
    ]
    with gc.download_pr_files(gh, "octo/repo", "abc123", files) as root:
        assert (root / "a.py").read_bytes() == b"print('a')"
        assert (root / "pkg" / "b.py").read_bytes() == b"print('b')"
        assert not (root / "gone.py").exists()
    repo.get_contents.assert_any_call("a.py", ref="abc123")  # exact commit, not the branch
    assert repo.get_contents.call_count == 2
    assert not Path(root).exists()  # temp dir deleted after the with-block


def test_temp_dir_is_deleted_even_if_caller_raises():
    gh, _ = gh_with_contents({"a.py": fake_file(b"x")})
    files = [ChangedFile(filename="a.py", status="added")]
    with pytest.raises(ValueError):
        with gc.download_pr_files(gh, "octo/repo", "sha", files) as root:
            raise ValueError("analyzer crashed")
    assert not Path(root).exists()


def test_download_blocks_path_traversal():
    gh, repo = gh_with_contents({"../evil.txt": fake_file(b"pwned")})
    files = [ChangedFile(filename="../evil.txt", status="added")]
    with gc.download_pr_files(gh, "octo/repo", "sha", files) as root:
        repo.get_contents.assert_not_called()
        assert not (root.parent / "evil.txt").exists()


def test_download_skips_large_files_dirs_and_submodules():
    gh, _ = gh_with_contents({
        "big.bin": fake_file(b"", size=gc.MAX_FILE_BYTES + 1),
        "vendor/lib": fake_file(b"", type_="submodule"),
        "somedir": [fake_file(b"x")],  # a directory comes back as a list
        "ok.py": fake_file(b"ok"),
    })
    files = [ChangedFile(filename=n, status="modified") for n in ("big.bin", "vendor/lib", "somedir", "ok.py")]
    with gc.download_pr_files(gh, "octo/repo", "sha", files) as root:
        assert sorted(p.name for p in root.rglob("*") if p.is_file()) == ["ok.py"]


def test_download_continues_when_one_file_fails():
    gh, _ = gh_with_contents({
        "missing.py": GithubException(404, {"message": "Not Found"}, {}),
        "ok.py": fake_file(b"ok"),
    })
    files = [ChangedFile(filename="missing.py", status="modified"), ChangedFile(filename="ok.py", status="modified")]
    with gc.download_pr_files(gh, "octo/repo", "sha", files) as root:
        assert (root / "ok.py").read_bytes() == b"ok"
        assert not (root / "missing.py").exists()


# ---------- timeout and retry policy ----------

def test_retry_policy_is_bounded_and_never_retries_posts():
    retry = gc._retry_policy()
    assert retry.total <= 5
    assert retry.max_rate_limit_wait is not None and retry.max_rate_limit_wait <= 120  # never sleep an hour
    assert "GET" in retry.allowed_methods and "POST" not in retry.allowed_methods  # a retried POST could double-post a review


def test_installation_client_is_built_with_timeout_and_retry(app_env, monkeypatch):
    seen = {}

    class FakeIntegration:
        def __init__(self, **kwargs):
            seen.update(kwargs)

        def get_github_for_installation(self, installation_id):
            return "client"

    monkeypatch.setattr(gc, "GithubIntegration", FakeIntegration)
    assert gc.get_installation_client(42) == "client"
    assert seen["timeout"] == gc.GITHUB_TIMEOUT and seen["retry"].max_rate_limit_wait is not None
