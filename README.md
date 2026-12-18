# AI Pull Request Reviewer

A GitHub App that reviews pull requests by combining static analysis
(Semgrep, Bandit, gitleaks) with an LLM, and posts review comments on the PR.

## Status

Work in progress. Project skeleton only.

## Features

_TODO_

## Architecture

_TODO_

## Project Structure

```
app/
  main.py            # FastAPI entrypoint (webhooks)
  github_client.py   # PyGithub wrapper
  analyzers.py       # Semgrep / Bandit / gitleaks wrappers
  reviewer.py        # Combines findings + LLM into review comments
  db.py              # SQLite storage
benchmark/           # Evaluation of review quality
tests/               # Automated tests
.env.example         # Template for secrets/config
requirements.txt
```

## Setup

_TODO_

## Configuration

_TODO_

## Running Tests

_TODO_

## Benchmark

_TODO_

## Design Decisions

_TODO_

## Limitations & Future Work

_TODO_
