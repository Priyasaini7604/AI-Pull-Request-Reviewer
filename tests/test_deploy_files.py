import json
import re
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")
DOCKERFILE = (ROOT / "Dockerfile").read_text(encoding="utf-8")
ENV_EXAMPLE = (ROOT / ".env.example").read_text(encoding="utf-8")
SECRET_NAMES = {"GITHUB_WEBHOOK_SECRET", "GITHUB_PRIVATE_KEY", "LLM_API_KEY"}


def section(title: str) -> str:
    """Text of the README section that starts with '## <title>' (up to the next '## ')."""
    match = re.search(rf"^## {re.escape(title)}\n(.*?)(?=^## |\Z)", README, re.S | re.M)
    assert match, f"README has no '## {title}' section"
    return match.group(1)


# ---------- configuration is documented ----------

def env_names_used_by_the_code() -> set[str]:
    prefixes = r"(?:GITHUB|LLM|LOG|DB|SEMGREP|BANDIT|GITLEAKS)_[A-Z0-9_]+"
    names = set()
    for path in (ROOT / "app").glob("*.py"):
        names |= set(re.findall(rf'"({prefixes})"', path.read_text(encoding="utf-8")))
    return names


def test_every_env_var_the_code_reads_is_in_env_example_and_the_readme():
    names = env_names_used_by_the_code()
    assert {"GITHUB_WEBHOOK_SECRET", "LLM_API_KEY", "DB_PATH", "LOG_FORMAT", "BANDIT_BIN"} <= names  # the scan works
    for name in sorted(names):
        assert name in ENV_EXAMPLE, f"{name} is read by the code but missing from .env.example"
        assert f"`{name}`" in section("Configuration"), f"{name} is read by the code but missing from the README table"


# ---------- README ----------

def test_readme_has_the_requested_sections_and_a_mermaid_diagram():
    for title in ("Architecture", "Setup (local)", "Configuration", "Deployment", "Benchmark",
                  "Design decisions", "Limitations", "Future work"):
        section(title)
    assert re.search(r"```mermaid\nflowchart TD\n.*?\n```", section("Architecture"), re.S)


def test_readme_demo_images_exist_so_github_does_not_show_a_broken_picture():
    images = re.findall(r"!\[[^\]]*\]\(([^)]+)\)", section("Demo"))
    assert images, "the Demo section should show at least one screenshot"
    for image in images:
        assert not image.startswith(("http://", "https://")), "keep the screenshot in the repo (docs/)"
        assert (ROOT / image).is_file(), f"README links {image} but the file is missing - save the screenshot there"
        assert (ROOT / image).stat().st_size < 1_000_000, f"{image} is over 1 MB, shrink it"


def test_readme_benchmark_table_is_exactly_the_computed_one():
    results = (ROOT / "benchmark" / "RESULTS.md").read_text(encoding="utf-8").splitlines()
    start = next(i for i, line in enumerate(results) if line.startswith("| Setup"))
    end = next(i for i in range(start, len(results)) if not results[i].startswith("|"))
    assert "\n".join(results[start:end]) in section("Benchmark"), "README table differs from benchmark/RESULTS.md"


def test_design_decisions_are_left_as_prompts_for_the_author():
    lines = [line for line in section("Design decisions").splitlines() if line.strip()]
    assert lines[0].startswith("_To be written")
    bullets = lines[1:]
    assert len(bullets) >= 10 and all(line.startswith("- **") for line in bullets)  # prompts only, no prose answers
    assert all(line.count("?") >= 1 for line in bullets)


def test_readme_matches_the_pipeline_status():
    import app.main as main
    from app.pipeline import review_pr
    assert main.review_pr is review_pr, "the webhook must call the real pipeline"
    assert "stub" not in (review_pr.__doc__ or "").lower()
    assert "not written yet" not in README and "is a stub" not in README, "README still says the pipeline is missing"


def test_readme_contains_no_secret_looking_values():
    assert not re.search(r"ghp_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16}|sk-[A-Za-z0-9]{20,}|BEGIN [A-Z ]*PRIVATE KEY", README)


# ---------- Dockerfile ----------

def test_dockerfile_copies_only_what_runs_and_never_secrets():
    copies = re.findall(r"^COPY\s+(?:--\S+\s+)*(\S+)", DOCKERFILE, re.M)
    assert sorted(copies) == ["app", "requirements-tools.txt", "requirements.txt", "rules"]
    code = "\n".join(line for line in DOCKERFILE.splitlines() if not line.lstrip().startswith("#"))
    assert ".env" not in code and ".pem" not in code


def test_dockerfile_pins_and_verifies_gitleaks():
    assert re.search(r"ARG GITLEAKS_VERSION=\d+\.\d+\.\d+", DOCKERFILE)
    assert re.search(r"ARG GITLEAKS_SHA256=[0-9a-f]{64}", DOCKERFILE) and "sha256sum -c" in DOCKERFILE


def test_dockerfile_runs_as_non_root_with_one_worker_on_the_hosts_port():
    assert re.search(r"^USER reviewer$", DOCKERFILE, re.M) and DOCKERFILE.index("USER reviewer") < DOCKERFILE.index("CMD")
    cmd = json.loads(re.search(r"^CMD (\[.*\])$", DOCKERFILE, re.M).group(1))
    assert cmd[:2] == ["sh", "-c"] and "exec uvicorn app.main:app" in cmd[2]
    assert "--workers 1" in cmd[2] and "${PORT:-8000}" in cmd[2] and "--host 0.0.0.0" in cmd[2]


def test_dockerfile_keeps_semgrep_in_its_own_venv_and_finds_the_tools_on_path():
    assert "python -m venv /opt/tools" in DOCKERFILE and "/opt/tools/bin/pip install -r requirements-tools.txt" in DOCKERFILE
    assert 'PATH="${PATH}:/opt/tools/bin"' in DOCKERFILE  # last: python/pip stay the app's own and "SEMGREP_SEND_METRICS=off" in DOCKERFILE


def test_dockerignore_keeps_secrets_out_of_the_build_context():
    ignored = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    for pattern in (".env", "*.pem", ".tools/", "*.db", "docker.env", ".git"):
        assert pattern in ignored


def test_gitignore_covers_the_docker_env_file():
    assert "docker.env" in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()


# ---------- platform configs ----------

def test_render_blueprint_asks_for_secrets_instead_of_storing_them():
    service = yaml.safe_load((ROOT / "render.yaml").read_text(encoding="utf-8"))["services"][0]
    assert service["runtime"] == "docker" and service["healthCheckPath"] == "/health"
    env = {e["key"]: e for e in service["envVars"]}
    for name in SECRET_NAMES | {"GITHUB_APP_ID", "LLM_BASE_URL", "LLM_MODEL"}:
        assert env[name] == {"key": name, "sync": False}, f"{name} must be filled in on the dashboard, not stored in git"
    assert all(f"`{key}`" in section("Configuration") for key in env)


def test_railway_config_uses_the_dockerfile_one_replica_and_the_health_endpoint():
    config = tomllib.loads((ROOT / "railway.toml").read_text(encoding="utf-8"))
    assert config["build"]["builder"] == "DOCKERFILE"
    assert config["deploy"]["healthcheckPath"] == "/health" and config["deploy"]["numReplicas"] == 1


@pytest.mark.parametrize("path", ["Dockerfile", "render.yaml", "railway.toml", ".dockerignore"])
def test_deploy_files_contain_no_secret_looking_values(path):
    text = (ROOT / path).read_text(encoding="utf-8")
    assert not re.search(r"ghp_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16}|sk-[A-Za-z0-9]{20,}|BEGIN [A-Z ]*PRIVATE KEY", text)
