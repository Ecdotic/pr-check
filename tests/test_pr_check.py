"""Ecdotic PR Check: demo scenarios and the never-guess-Allow rules. No network calls."""

import json
import shutil
from datetime import date
from pathlib import Path

import pytest

from pr_check import evaluate, matches
from pr_check.__main__ import main

DEMO = Path(__file__).resolve().parents[1] / "pr_check" / "demo"
TODAY = date(2026, 12, 14)
SCENARIOS = sorted((DEMO / "scenarios").glob("*.json"))


def pr(**kw):
    base = {"author": "jo", "head_sha": "h1", "files": ["scripts/deploy.sh", "docs/runbooks/release.md"],
            "reviews": [{"user": "maya", "state": "APPROVED", "commit": "h1"}]}
    base.update(kw)
    return base


@pytest.fixture
def repo(tmp_path):
    shutil.copytree(DEMO / "repo", tmp_path / "repo")
    return tmp_path / "repo"


def run(root, event, **kw):
    return evaluate(root, event, today=TODAY, **kw)


@pytest.mark.parametrize("path", SCENARIOS, ids=lambda p: p.stem)
def test_demo_scenarios(path):
    event = json.loads(path.read_text())
    assert run(DEMO / "repo", event).verdict == event["expect"]


def test_owner_approval_on_current_commit_allows(repo):
    assert run(repo, pr()).verdict == "ALLOW"


def test_stale_approval_does_not_count(repo):
    result = run(repo, pr(reviews=[{"user": "maya", "state": "APPROVED", "commit": "old"}]))
    assert result.verdict == "REQUIRE_REVIEW"
    assert "earlier commit" in result.findings[0].why


def test_latest_review_wins(repo):
    reviews = [{"user": "maya", "state": "APPROVED", "commit": "h1"},
               {"user": "maya", "state": "CHANGES_REQUESTED", "commit": "h1"}]
    assert run(repo, pr(reviews=reviews)).verdict == "REQUIRE_REVIEW"


def test_author_and_agent_approvals_never_count(repo):
    agent = "acme-coding-agent[bot]"
    own = run(repo, pr(author="maya"))
    assert own.verdict == "REQUIRE_REVIEW"
    by_agent = run(repo, pr(reviews=[{"user": agent, "state": "APPROVED", "commit": "h1"}]))
    assert by_agent.verdict == "REQUIRE_REVIEW"
    assert "declared agent" in by_agent.findings[0].why


def test_undeclared_team_is_unresolved_not_allow(repo):
    policy = repo / ".ecdotic" / "policy.yml"
    policy.write_text(policy.read_text().replace('  "@acme/platform": ["@maya", "@lee"]\n', ""))
    result = run(repo, pr())
    assert result.verdict == "UNRESOLVED"


def test_missing_evidence_is_unresolved(repo):
    event = pr()
    del event["reviews"]
    assert run(repo, event).verdict == "UNRESOLVED"
    assert run(repo, pr(files=[])).verdict == "UNRESOLVED"
    assert run(repo / "nowhere", pr()).verdict == "UNRESOLVED"


def test_frequency_never_authorizes(repo):
    event = pr(reviews=[], prior_unreviewed_merges=40, note="we always do it this way")
    assert run(repo, event).verdict == "REQUIRE_REVIEW"


def test_live_exception_allows_and_expired_blocks(repo):
    event = pr(files=["config/production/payments.yml"])
    assert run(repo, event).verdict == "BLOCK"
    allowed = evaluate(repo, event, today=date(2026, 11, 1))
    assert allowed.verdict == "ALLOW"
    assert "sanctioned exception" in allowed.findings[0].rule
    other = pr(files=["config/production/ledger.yml"])  # no exception covers it
    assert evaluate(repo, other, today=date(2026, 11, 1)).verdict == "BLOCK"


def test_runbook_drift(repo):
    result = run(repo, pr(files=["scripts/rollback.sh"]))
    assert result.verdict == "REQUIRE_REVIEW"
    drift = [f for f in result.findings if "drift" in f.rule][0]
    assert drift.evidence == "docs/runbooks/release.md:6" and drift.needs == "@acme/sre"


def test_policy_changes_need_policy_owner(repo):
    result = run(repo, pr(files=[".ecdotic/policy.yml"]))
    assert result.verdict == "REQUIRE_REVIEW" and result.findings[0].needs == "@acme/security"
    sam = run(repo, pr(files=[".ecdotic/policy.yml"],
                       reviews=[{"user": "sam", "state": "APPROVED", "commit": "h1"}]))
    assert sam.verdict == "ALLOW"


def test_action_scope_and_uncovered_files(repo):
    assert run(repo, pr(files=["README.md"])).verdict == "ALLOW"
    scoped = run(repo, pr(files=["README.md", "scripts/deploy.sh"], reviews=[]), action="deploy")
    assert scoped.verdict == "REQUIRE_REVIEW"
    assert run(repo, pr(), action="nope").verdict == "UNRESOLVED"


@pytest.mark.parametrize("path,pattern,hit", [
    ("scripts/deploy.sh", "scripts/**", True), ("a/b/c.yml", "*.yml", True),
    ("config/production/x.yml", "/config/production/", True), ("src/config/production/x", "/config/production/", False),
    ("docs/a.md", "docs/*.md", True), ("docs/sub/a.md", "docs/*.md", False)])
def test_matches(path, pattern, hit):
    assert matches(path, pattern) is hit


def test_cli_gate_exit_codes(tmp_path):
    out = tmp_path / "r.json"
    blocked = str(DEMO / "scenarios" / "3-expired-exception.json")
    allowed = str(DEMO / "scenarios" / "1-approved-release.json")
    common = ["--repo", str(DEMO / "repo"), "--today", "2026-12-14"]
    assert main(common + ["--event", blocked, "--gate", "--json", str(out)]) == 1
    assert json.loads(out.read_text())["verdict"] == "BLOCK"
    assert main(common + ["--event", blocked]) == 0  # advisory mode never fails the step
    assert main(common + ["--event", allowed, "--gate"]) == 0


def test_untrusted_file_names_are_inert_in_markdown(repo):
    from pr_check import markdown
    evil = "scripts/x`](https://evil)|<img src=x>.sh"
    policy = repo / ".ecdotic" / "policy.yml"
    policy.write_text(policy.read_text().replace('paths: ["scripts/deploy.sh", "scripts/rollback.sh"]',
                                                 'paths: ["scripts/**"]'))
    md = markdown(run(repo, pr(files=[evil], reviews=[])))
    row = [line for line in md.splitlines() if "evil" in line][0]
    file_cell = row.split(" | ")[1]
    # One code span (GitHub renders <img> and links inside it literally) and the table stays intact.
    assert file_cell.count("`") == 2 and file_cell.startswith("`") and file_cell.endswith("`")
    assert row.count(" | ") == 5


def test_runbook_outside_repo_is_unresolved(repo):
    policy = repo / ".ecdotic" / "policy.yml"
    policy.write_text(policy.read_text().replace("runbook: docs/runbooks/release.md", "runbook: ../../etc/passwd"))
    assert run(repo, pr()).verdict == "UNRESOLVED"
