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
    base = {"author": "jo", "head_sha": "a1b2c3d", "files": ["scripts/deploy.sh", "docs/runbooks/release.md"],
            "reviews": [{"user": "maya", "state": "APPROVED", "commit": "a1b2c3d"}]}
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
    result = run(repo, pr(reviews=[{"user": "maya", "state": "APPROVED", "commit": "0dd0dd0"}]))
    assert result.verdict == "REQUIRE_REVIEW"
    assert "earlier commit" in result.findings[0].why


def test_latest_review_wins(repo):
    reviews = [{"user": "maya", "state": "APPROVED", "commit": "a1b2c3d"},
               {"user": "maya", "state": "CHANGES_REQUESTED", "commit": "a1b2c3d"}]
    assert run(repo, pr(reviews=reviews)).verdict == "REQUIRE_REVIEW"


def test_a_comment_after_an_approval_keeps_the_approval(repo):
    # On GitHub a comment-only review doesn't replace an approval; a dismissal or change request does.
    reviews = [{"user": "maya", "state": "APPROVED", "commit": "a1b2c3d"},
               {"user": "maya", "state": "COMMENTED", "commit": "a1b2c3d"},
               {"user": "maya", "state": "PENDING", "commit": "a1b2c3d"}]
    assert run(repo, pr(reviews=reviews)).verdict == "ALLOW"
    dismissed = [{"user": "maya", "state": "DISMISSED", "commit": "a1b2c3d"},
                 {"user": "maya", "state": "COMMENTED", "commit": "a1b2c3d"}]
    assert run(repo, pr(reviews=dismissed)).verdict == "REQUIRE_REVIEW"


def test_author_and_agent_approvals_never_count(repo):
    agent = "acme-coding-agent[bot]"
    own = run(repo, pr(author="maya"))
    assert own.verdict == "REQUIRE_REVIEW"
    by_agent = run(repo, pr(reviews=[{"user": agent, "state": "APPROVED", "commit": "a1b2c3d"}]))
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
                       reviews=[{"user": "sam", "state": "APPROVED", "commit": "a1b2c3d"}]))
    assert sam.verdict == "ALLOW"


def test_action_scope_and_uncovered_files(repo):
    assert run(repo, pr(files=["README.md"])).verdict == "ALLOW"
    scoped = run(repo, pr(files=["README.md", "scripts/deploy.sh"], reviews=[]), action="deploy")
    assert scoped.verdict == "REQUIRE_REVIEW"
    assert run(repo, pr(), action="nope").verdict == "UNRESOLVED"


@pytest.mark.parametrize("path,pattern,hit", [
    ("scripts/deploy.sh", "scripts/**", True), ("a/b/c.yml", "*.yml", True),
    ("config/production/x.yml", "/config/production/", True), ("src/config/production/x", "/config/production/", False),
    ("docs/a.md", "docs/*.md", True), ("docs/sub/a.md", "docs/*.md", False),
    # As on GitHub: a pattern naming a directory owns everything under it; docs/* owns one level only.
    ("doc/source/development/extending.rst", "doc/source/development", True),
    ("apps/github/a/b.py", "/apps/github", True), ("x/build/logs/a/b.log", "**/logs", True),
    ("doc/source/developmentx/a.rst", "doc/source/development", False),
    ("docs/a/b.md", "docs/*", False), ("docs/b.md", "docs/*", True)])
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


# ---------- evidence links: pinned to the revision the rules were read from ----------

def git(root, *args):
    import subprocess
    return subprocess.run(["git", "-C", str(root), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                          check=True, capture_output=True, text=True).stdout.strip()


def make_repo(root, remote="https://github.com/acme/payments.git", init=()):
    git(root, "init", "-q", "-b", "main", *init)
    if remote:
        git(root, "remote", "add", "origin", remote)
    git(root, "add", "-A")
    git(root, "commit", "-qm", "base")
    return git(root, "rev-parse", "HEAD")


@pytest.fixture
def checkout(tmp_path):
    """The demo repo as Actions sees it: base commit checked out (detached), a newer PR head elsewhere."""
    root = tmp_path / "payments"
    shutil.copytree(DEMO / "repo", root)
    base = make_repo(root)
    git(root, "switch", "-qc", "pr")
    for name in (".ecdotic/policy.yml", "CODEOWNERS", "docs/runbooks/release.md"):
        f = root / name
        f.write_text("# head-only line\n" + f.read_text())  # shifts every line in the PR head
    git(root, "commit", "-qam", "head")
    head = git(root, "rev-parse", "HEAD")
    git(root, "checkout", "-q", base)
    return root, base, head


def scenario(name, **kw):
    event = json.loads((DEMO / "scenarios" / f"{name}.json").read_text())
    event.update(kw)
    return event


def linked(root, event, server="https://github.com", after=None):
    """Render as the CLI does: commit and repository captured first, rules read, links verified;
    `after` runs between evaluation and verification."""
    from pr_check import markdown, snapshot, source_links
    snap = snapshot(root, server)
    result = run(root, event)
    if after:
        after()
    return markdown(result, source_links(result, snap))


def permalink(sha, path, line, base="https://github.com/acme/payments"):
    return f"[`{path}:{line}`]({base}/blob/{sha}/{path}#L{line})"


def plain_cell(label):
    return f"| `{label}` |"


@pytest.mark.parametrize("name,path,line", [
    ("3-expired-exception", ".ecdotic/policy.yml", 29),       # policy
    ("4-runbook-drift", "docs/runbooks/release.md", 6),       # runbook
    ("5-agent-edits-policy", "CODEOWNERS", 3),                # CODEOWNERS
])
def test_each_source_links_to_the_base_revision_it_was_read_from(checkout, name, path, line):
    root, base, head = checkout
    md = linked(root, scenario(name, head_sha=head))  # the event names the real PR head
    assert permalink(base, path, line) in md
    assert head not in md


def test_link_follows_the_checkout_not_the_pull_request(checkout):
    root, base, head = checkout
    git(root, "checkout", "-q", head)  # a workflow that reads the rules from the head instead
    md = linked(root, scenario("3-expired-exception"))
    assert permalink(head, ".ecdotic/policy.yml", 30) in md and base not in md


def test_checkout_moving_after_evaluation_keeps_the_evaluated_revision(checkout):
    root, base, head = checkout
    md = linked(root, scenario("3-expired-exception"), after=lambda: git(root, "checkout", "-q", head))
    assert permalink(base, ".ecdotic/policy.yml", 29) in md and head not in md


def test_modified_or_untracked_source_stays_plain_text(checkout):
    root, base, _ = checkout
    runbook = root / "docs/runbooks/release.md"
    runbook.write_text(runbook.read_text() + "\nlocal edit\n")  # differs from the commit: revision unknown
    md = linked(root, scenario("4-runbook-drift"))
    assert plain_cell("docs/runbooks/release.md:6") in md
    assert permalink(base, "CODEOWNERS", 1) in md  # the unmodified source is still linked
    git(root, "rm", "-q", "--cached", "CODEOWNERS")
    git(root, "commit", "-qm", "stop tracking CODEOWNERS")  # still on disk, absent from the commit
    assert plain_cell("CODEOWNERS:3") in linked(root, scenario("5-agent-edits-policy"))


def test_index_flags_cannot_hide_a_local_edit(checkout):
    root, *_ = checkout
    git(root, "update-index", "--assume-unchanged", "CODEOWNERS")
    owners = root / "CODEOWNERS"
    owners.write_text("# local\n" + owners.read_text())  # git status now reports nothing
    md = linked(root, scenario("5-agent-edits-policy"))
    assert plain_cell("CODEOWNERS:4") in md and "](" not in md


def test_wildcard_characters_in_a_path_are_literal(tmp_path):
    root = tmp_path / "r"
    shutil.copytree(DEMO / "repo", root)
    (root / "docs/runbooks/r1.md").write_text("scripts/rollback.sh\n")
    policy = root / ".ecdotic/policy.yml"
    policy.write_text(policy.read_text().replace("runbook: docs/runbooks/release.md", 'runbook: "docs/runbooks/r?.md"'))
    make_repo(root)
    (root / "docs/runbooks/r?.md").write_text("scripts/rollback.sh\n")  # untracked; r1.md is tracked
    md = linked(root, scenario("4-runbook-drift"))
    assert plain_cell("docs/runbooks/r?.md:1") in md and "r%3F" not in md


def test_line_breaks_in_names_never_crash_or_escape_the_table(checkout, tmp_path, monkeypatch):
    root, *_ = checkout
    policy = root / ".ecdotic/policy.yml"
    policy.write_text(policy.read_text().replace("runbook: docs/runbooks/release.md",
                                                 'runbook: "docs/x\\r\\r[approve](https://evil.example)\\r\\ny"'))
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    event = str(DEMO / "scenarios" / "4-runbook-drift.json")
    main(["--repo", str(root), "--event", event, "--today", "2026-12-14"])  # used to raise TypeError
    md = summary.read_text()
    assert "\r" not in md and "Unresolved" in md
    row = [line for line in md.splitlines() if "evil" in line][0]
    assert row.startswith("| ") and row.count(" | ") == 5


def test_carriage_returns_in_file_names_stay_inside_the_code_span(repo):
    from pr_check import markdown
    evil = "scripts/a\r\r[approve](https://evil.example)\r\rb.sh"
    policy = repo / ".ecdotic" / "policy.yml"
    policy.write_text(policy.read_text().replace('paths: ["scripts/deploy.sh", "scripts/rollback.sh"]',
                                                 'paths: ["scripts/**"]'))
    md = markdown(run(repo, pr(files=[evil], reviews=[])))
    assert "\r" not in md
    assert [line for line in md.splitlines() if "evil" in line][0].count(" | ") == 5


def test_labels_without_a_line_or_with_two_meanings_stay_plain_text(checkout):
    root, base, _ = checkout
    (root / ".github").mkdir()  # takes precedence; the root CODEOWNERS stays, tracked but unread
    (root / ".github/CODEOWNERS").write_text("/docs/runbooks/      @acme/sre\n")
    git(root, "add", "-A")
    git(root, "commit", "-qam", "owners under .github, policy unowned")
    md = linked(root, scenario("5-agent-edits-policy"))
    assert plain_cell("CODEOWNERS") in md and "/CODEOWNERS" not in md  # generic fallback label: no link


def test_a_runbook_named_like_a_citation_is_not_read_as_one(checkout):
    root, *_ = checkout
    (root / "guide").write_text("nothing about scripts here\n" * 8)
    policy = root / ".ecdotic/policy.yml"
    policy.write_text(policy.read_text().replace("runbook: docs/runbooks/release.md", 'runbook: "guide:6"'))
    git(root, "add", "-A")
    git(root, "commit", "-qm", "runbook named guide:6")
    md = linked(root, scenario("4-runbook-drift"))
    assert plain_cell("guide:6") in md and "#L6" not in md


@pytest.mark.parametrize("remote", [
    None, "https://gitlab.com/acme/payments.git", "/srv/mirror/payments",
    "https://evil.example?x=@github.com/acme/payments.git", "https://evil.example#@github.com/acme/payments",
    "https://github.com/acme/payments/extra.git", "https://github.com:8443/acme/payments.git",
    "ftp://github.com/acme/payments.git",
])
def test_unknown_or_misleading_repository_stays_plain_text(checkout, remote):
    root, *_ = checkout
    if remote:
        git(root, "remote", "set-url", "origin", remote)
    else:
        git(root, "remote", "remove", "origin")
    md = linked(root, scenario("3-expired-exception"))
    assert plain_cell(".ecdotic/policy.yml:29") in md and "](" not in md


def test_credentials_in_the_remote_never_reach_the_link(checkout):
    root, base, _ = checkout
    git(root, "remote", "set-url", "origin", "https://x-access-token:ghs_SECRET@github.com/acme/payments.git")
    md = linked(root, scenario("3-expired-exception"))
    assert permalink(base, ".ecdotic/policy.yml", 29) in md and "SECRET" not in md


def test_invalid_utf8_remote_stays_plain_text(checkout):
    root, *_ = checkout
    config = root / ".git/config"
    config.write_bytes(config.read_bytes().replace(b"github.com/acme", b"github.com/ac\xffme"))
    md = linked(root, scenario("3-expired-exception"))
    assert plain_cell(".ecdotic/policy.yml:29") in md


@pytest.mark.parametrize("remote", ["https://ghe.example/git/acme/payments.git", "git@ghe.example:acme/payments.git",
                                    "ssh://git@ghe.example/acme/payments.git"])
def test_enterprise_server_with_a_path_prefix(tmp_path, remote):
    root = tmp_path / "r"
    shutil.copytree(DEMO / "repo", root)
    sha = make_repo(root, remote)
    md = linked(root, scenario("3-expired-exception"), server="https://ghe.example/git")
    assert permalink(sha, ".ecdotic/policy.yml", 29, base="https://ghe.example/git/acme/payments") in md


def test_sha256_repository_stays_plain_text(tmp_path):
    root = tmp_path / "r"
    shutil.copytree(DEMO / "repo", root)
    try:
        make_repo(root, init=("--object-format=sha256",))
    except Exception:
        pytest.skip("this git can't create SHA-256 repositories")
    md = linked(root, scenario("3-expired-exception"))
    assert plain_cell(".ecdotic/policy.yml:29") in md


def test_missing_git_stays_plain_text(checkout, monkeypatch):
    root, *_ = checkout
    monkeypatch.setenv("PATH", "")
    md = linked(root, scenario("3-expired-exception"))
    assert plain_cell(".ecdotic/policy.yml:29") in md


def test_not_a_git_checkout_stays_plain_text(repo):
    md = linked(repo, scenario("3-expired-exception"))
    assert plain_cell(".ecdotic/policy.yml:29") in md and "](" not in md


def test_symlinked_runbook_stays_plain_text(checkout):
    root, *_ = checkout
    runbook = root / "docs/runbooks/release.md"
    real = root / "docs/release-real.md"
    real.write_text(runbook.read_text())
    runbook.unlink()
    runbook.symlink_to("../release-real.md")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "runbook as symlink")
    md = linked(root, scenario("4-runbook-drift"))
    assert plain_cell("docs/runbooks/release.md:6") in md


def test_checkout_in_a_subdirectory_and_ssh_remote(tmp_path):
    root = tmp_path / "mono"
    shutil.copytree(DEMO / "repo", root / "services" / "payments")
    sha = make_repo(root, "git@github.com:acme/mono.git")
    sub = root / "services" / "payments"
    md = linked(sub, scenario("3-expired-exception"))
    assert (f"[`.ecdotic/policy.yml:29`](https://github.com/acme/mono/blob/{sha}/"
            "services/payments/.ecdotic/policy.yml#L29)") in md


def test_cli_step_summary_carries_the_links(checkout, tmp_path, monkeypatch):
    root, base, _ = checkout
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    event = str(DEMO / "scenarios" / "3-expired-exception.json")
    main(["--repo", str(root), "--event", event, "--today", "2026-12-14"])
    assert permalink(base, ".ecdotic/policy.yml", 29) in summary.read_text()


def test_one_label_with_two_meanings_stays_plain_text(checkout):
    root, *_ = checkout
    (root / "guide").write_text("intro\n" * 5 + "scripts/deploy.sh\n")  # cited as guide:6
    (root / ".ecdotic/policy.yml").write_text("""teams:
  "@acme/platform": ["@maya", "@lee"]
rules:
  - name: Deploy runbook
    paths: ["scripts/deploy.sh"]
    owner: "@acme/platform"
    runbook: guide
  - name: Runbook named like a citation
    paths: ["scripts/deploy.sh"]
    owner: "@acme/platform"
    runbook: "guide:6"
""")
    git(root, "add", "-A")
    git(root, "commit", "-qm", "two runbooks whose labels collide")
    md = linked(root, scenario("2-agent-stale-approval", files=["scripts/deploy.sh"]))
    assert md.count(plain_cell("guide:6")) == 2 and "#L6" not in md  # guide line 6, and the runbook "guide:6"



def test_large_codeowners_verifies_only_displayed_citations(checkout):
    import time as _time
    root, base, _ = checkout
    owners = root / "CODEOWNERS"
    owners.write_text("".join(f"/generated/dir{i}/ @acme/platform\n" for i in range(32000)) + owners.read_text())
    git(root, "commit", "-qam", "32k CODEOWNERS entries")
    sha = git(root, "rev-parse", "HEAD")
    t = _time.monotonic()
    md = linked(root, scenario("3-expired-exception"))
    assert _time.monotonic() - t < 5
    assert permalink(sha, ".ecdotic/policy.yml", 29) in md and md.count("](") == 1
    from pr_check import snapshot, source_links
    result = run(root, scenario("3-expired-exception"))
    assert len(result.citations) > 32000
    assert list(source_links(result, snapshot(root))) == [".ecdotic/policy.yml:29"]  # only what's shown


def test_each_runbook_is_read_once_and_every_finding_links_that_text(checkout, monkeypatch):
    from pathlib import Path as P
    root, base, _ = checkout
    reads = []
    real = P.read_text
    def counting(self, *a, **kw):
        reads.append(self.name)
        return real(self, *a, **kw)
    monkeypatch.setattr(P, "read_text", counting)
    md = linked(root, scenario("4-runbook-drift", files=["scripts/deploy.sh", "scripts/rollback.sh"]))
    assert reads.count("release.md") == 1
    assert permalink(base, "docs/runbooks/release.md", 4) in md  # deploy.sh's runbook line
    assert permalink(base, "docs/runbooks/release.md", 6) in md  # rollback.sh's runbook line


def test_replacement_objects_cannot_vouch_for_other_contents(checkout):
    root, base, head = checkout
    git(root, "replace", base, head)
    git(root, "checkout", "-q", "--force", base)  # HEAD names base; the files are head's
    md = linked(root, scenario("5-agent-edits-policy"))
    assert "](" not in md


def test_repository_is_captured_with_the_commit(checkout):
    root, base, _ = checkout
    md = linked(root, scenario("3-expired-exception"),
                after=lambda: git(root, "remote", "set-url", "origin", "https://github.com/other/project.git"))
    assert permalink(base, ".ecdotic/policy.yml", 29) in md and "other/project" not in md


@pytest.mark.parametrize("server,remote,linked_ok", [
    ("https://github.com:bad", None, False),
    ("https://github.com", "https://github.com/../payments.git", False),
    ("https://github.com", "https://github.com:443/acme/payments.git", True),
])
def test_server_and_remote_edge_cases(checkout, tmp_path, monkeypatch, server, remote, linked_ok):
    root, base, _ = checkout
    if remote:
        git(root, "remote", "set-url", "origin", remote)
    monkeypatch.setenv("GITHUB_SERVER_URL", server)
    summary, out = tmp_path / "summary.md", tmp_path / "r.json"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    event = str(DEMO / "scenarios" / "3-expired-exception.json")
    assert main(["--repo", str(root), "--event", event, "--today", "2026-12-14", "--json", str(out)]) == 0
    assert json.loads(out.read_text())["verdict"] == "BLOCK"
    assert (permalink(base, ".ecdotic/policy.yml", 29) in summary.read_text()) is linked_ok


@pytest.mark.parametrize("sep", [" ", "\r", "\x0c"])
def test_files_github_numbers_differently_get_no_links(checkout, sep):
    root, *_ = checkout
    (root / "docs/runbooks/release.md").write_bytes(f"intro{sep}scripts/rollback.sh\n".encode())
    git(root, "commit", "-qam", "runbook with an unusual line break")
    md = linked(root, scenario("4-runbook-drift"))
    assert plain_cell("docs/runbooks/release.md:2") in md  # same label as before this change, unlinked


@pytest.mark.parametrize("sep", [" ", "\x0c"])
def test_codeowners_parsing_and_verdicts_are_unchanged_by_unusual_line_breaks(checkout, sep):
    root, *_ = checkout
    (root / "CODEOWNERS").write_text(f"* @maya\n# restricted{sep}/.ecdotic/ @sam\n")
    git(root, "commit", "-qam", "CODEOWNERS with an unusual line break")
    event = pr(files=[".ecdotic/policy.yml"], reviews=[{"user": "maya", "state": "APPROVED", "commit": "a1b2c3d"}])
    result = run(root, event)
    assert result.verdict == "REQUIRE_REVIEW"  # the @sam rule still applies, as before
    assert "](" not in linked(root, event)


PREFIX_POLICY = """rules:
  - name: Deploy staging
    paths: ["staging/**"]
    owner: "@sam"
  - name: Deploy
    paths: ["scripts/deploy.sh"]
    owner: "@jo"
"""


def test_a_citation_that_may_name_another_rule_is_never_linked(checkout):
    root, *_ = checkout
    (root / ".ecdotic/policy.yml").write_text(PREFIX_POLICY)
    git(root, "commit", "-qam", "rule names that share a prefix")
    md = linked(root, pr(files=["scripts/deploy.sh"], reviews=[]))
    assert plain_cell(".ecdotic/policy.yml:2") in md  # the label earlier releases showed, unlinked
    assert "](" not in md


@pytest.mark.parametrize("name", ["On", "42", "2026-01-01", "[a, b]", "{x: y}"])
def test_non_string_rule_names_stay_unresolved(repo, name):
    (repo / ".ecdotic/policy.yml").write_text(f"rules:\n  - name: {name}\n    paths: [app]\n    owner: jo\n")
    event = pr(files=["app"], reviews=[{"user": "jo", "state": "APPROVED", "commit": "a1b2c3d"}], author="lee")
    assert run(repo, event).verdict == "UNRESOLVED"


@pytest.mark.parametrize("policy", [
    # aliased key: the key node is defined on the Stage rule
    """rules:
  - &key name: Stage
    paths: ["staging/**"]
    owner: "@sam"
  - *key : Deploy
    paths: ["scripts/deploy.sh"]
    owner: "@jo"
""",
    # aliased key whose defining line also matches the label lookup ("name:" and "Deploy")
    """rules:
  - &key name: Deploy staging
    paths: ["staging/**"]
    owner: "@sam"
  - *key : Deploy
    paths: ["scripts/deploy.sh"]
    owner: "@jo"
""",
    # merge key inside the rules list
    """rules:
  - &b {name: Stage, paths: ["staging/**"], owner: "@sam"}
  - <<: *b
    name: Deploy
    paths: ["scripts/deploy.sh"]
    owner: "@jo"
""",
    # explicit !!merge tags: the evaluated rule is on line 4, the label lookup finds line 2
    """!!merge rules:
- !!merge name: {agents: [Deploy]}
- rules:
  - name: Deploy
    paths: ["scripts/deploy.sh"]
    owner: "@jo"
""",
])
def test_ambiguous_yaml_citations_are_never_linked(checkout, policy):
    root, *_ = checkout
    (root / ".ecdotic/policy.yml").write_text(policy)
    git(root, "commit", "-qam", "ambiguous YAML")
    event = pr(files=["scripts/deploy.sh"], reviews=[])
    result = run(root, event)
    assert result.verdict == "UNRESOLVED"  # aliases and merge keys are refused, not interpreted
    assert "policy.yml#" not in linked(root, event)


def test_unambiguous_policy_citation_is_linked(checkout):
    root, *_ = checkout
    (root / ".ecdotic/policy.yml").write_text(PREFIX_POLICY.replace("Deploy staging", "Stage"))
    git(root, "commit", "-qam", "distinct rule names")
    sha = git(root, "rev-parse", "HEAD")
    assert permalink(sha, ".ecdotic/policy.yml", 5) in linked(root, pr(files=["scripts/deploy.sh"], reviews=[]))


def test_a_committed_symlink_never_vouches_for_its_target(checkout):
    root, *_ = checkout
    policy = root / ".ecdotic/policy.yml"
    policy.write_text(policy.read_text().replace("runbook: docs/runbooks/release.md", "runbook: manual"))
    (root / "manual").symlink_to("rollback.sh")  # the committed blob is the text "rollback.sh"
    git(root, "add", "-A")
    git(root, "commit", "-qm", "runbook as a symlink to an untracked file")
    (root / "rollback.sh").write_text("rollback.sh")  # untracked target with exactly those bytes
    md = linked(root, scenario("4-runbook-drift"))
    assert plain_cell("manual:1") in md and "manual#" not in md


def test_symlink_loop_root_still_reports(tmp_path, monkeypatch):
    loop = tmp_path / "loop"
    loop.symlink_to(loop)
    out = tmp_path / "r.json"
    event = str(DEMO / "scenarios" / "3-expired-exception.json")
    assert main(["--repo", str(loop), "--event", event, "--json", str(out)]) == 0
    assert json.loads(out.read_text())["verdict"] == "UNRESOLVED"


@pytest.mark.parametrize("server", ["https://github.com?x=y", "https://user:pw@github.com", "http://github.com"])
def test_unusual_server_urls_get_no_links(checkout, server):
    root, *_ = checkout
    md = linked(root, scenario("3-expired-exception"), server=server)
    assert plain_cell(".ecdotic/policy.yml:29") in md


def test_one_time_budget_covers_capture_and_verification(checkout, monkeypatch):
    import pr_check
    from pr_check import snapshot, source_links
    root, *_ = checkout
    snap = snapshot(root)
    result = run(root, scenario("3-expired-exception"))
    real = pr_check.time.monotonic
    monkeypatch.setattr(pr_check.time, "monotonic", lambda: real() + pr_check._BUDGET + 1)
    assert source_links(result, snap) == {}


def test_json_output_is_the_same_with_or_without_links(checkout, repo, tmp_path):
    for name in ("3-expired-exception", "4-runbook-drift", "5-agent-edits-policy"):
        a, b = tmp_path / "a.json", tmp_path / "b.json"
        event = str(DEMO / "scenarios" / f"{name}.json")
        main(["--repo", str(checkout[0]), "--event", event, "--today", "2026-12-14", "--json", str(a)])
        main(["--repo", str(repo), "--event", event, "--today", "2026-12-14", "--json", str(b)])
        assert a.read_text() == b.read_text()


# ---------- zero config: CODEOWNERS only ----------

def owners_only(tmp_path, codeowners):
    root = tmp_path / "plain"
    (root / ".github").mkdir(parents=True)
    (root / ".github" / "CODEOWNERS").write_text(codeowners)
    return root


def test_without_a_policy_codeowners_are_the_rules(tmp_path):
    root = owners_only(tmp_path, "src/billing/ @maya\n*.md @lee\n")
    event = pr(files=["src/billing/pay.py", "README.md", "src/util.py"],
               reviews=[{"user": "maya", "state": "APPROVED", "commit": "a1b2c3d"}])
    result = run(root, event)
    assert result.verdict == "REQUIRE_REVIEW"
    by_path = {f.path: f for f in result.findings}
    assert by_path["src/billing/pay.py"].verdict == "ALLOW"
    assert by_path["src/billing/pay.py"].evidence == ".github/CODEOWNERS:1"
    assert by_path["README.md"].verdict == "REQUIRE_REVIEW"
    assert by_path["README.md"].needs == "@lee"
    assert "src/util.py" not in by_path  # no owner declared: nothing to verify, as with uncovered files


def test_without_a_policy_unowned_files_only_is_allow_with_a_note(tmp_path):
    root = owners_only(tmp_path, "docs/ @lee\n")
    result = run(root, pr(files=["src/util.py"], reviews=[]))
    assert result.verdict == "ALLOW"
    assert "CODEOWNERS" in result.findings[0].why


def test_without_a_policy_or_codeowners_is_unresolved_with_setup_help(tmp_path):
    (tmp_path / "empty").mkdir()
    result = run(tmp_path / "empty", pr())
    assert result.verdict == "UNRESOLVED"
    assert "CODEOWNERS" in result.findings[0].why and ".ecdotic/policy.yml" in result.findings[0].why


def test_without_a_policy_an_action_gate_is_unresolved(tmp_path):
    root = owners_only(tmp_path, "* @maya\n")
    assert run(root, pr(), action="deploy").verdict == "UNRESOLVED"


def test_without_a_policy_codeowners_changes_need_their_owner(tmp_path):
    root = owners_only(tmp_path, "* @maya\n.github/CODEOWNERS @sam\n")
    result = run(root, pr(files=[".github/CODEOWNERS"]))
    assert result.verdict == "REQUIRE_REVIEW"
    assert result.findings[0].needs == "@sam"


def test_an_undeclared_team_is_one_finding_that_says_how_to_fix_it(tmp_path):
    root = owners_only(tmp_path, "* @acme/core\n")
    result = run(root, pr(files=["a.py", "b.py", "c/d.py"]))
    assert result.verdict == "UNRESOLVED"
    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.needs == "@acme/core" and "3 files" in f.path
    assert "teams:" in f.why and ".ecdotic/policy.yml" in f.why


def test_without_a_policy_bot_approvals_never_count(tmp_path):
    root = owners_only(tmp_path, "* @ci-approver[bot] @maya\n")
    result = run(root, pr(files=["a.py"], reviews=[{"user": "ci-approver[bot]", "state": "APPROVED", "commit": "a1b2c3d"}]))
    assert result.verdict == "REQUIRE_REVIEW"
    assert "agent" in result.findings[0].why


def test_a_policy_with_teams_but_no_rules_keeps_codeowners_as_the_rules(tmp_path):
    root = owners_only(tmp_path, "* @acme/core\n")
    (root / ".ecdotic").mkdir()
    (root / ".ecdotic" / "policy.yml").write_text('teams:\n  "@acme/core": ["@maya"]\nagents: ["@helper"]\n')
    assert run(root, pr(files=["a.py"], reviews=[])).verdict == "REQUIRE_REVIEW"
    assert run(root, pr(files=["a.py"])).verdict == "ALLOW"
    by_agent = run(root, pr(files=["a.py"], reviews=[{"user": "helper", "state": "APPROVED", "commit": "a1b2c3d"}]))
    assert by_agent.verdict == "REQUIRE_REVIEW"


# ---------- review findings on PR #96: no input may turn into a wrong Allow ----------

def policy_repo(tmp_path, codeowners, policy):
    root = owners_only(tmp_path, codeowners)
    (root / ".ecdotic").mkdir()
    (root / ".ecdotic" / "policy.yml").write_text(policy)
    return root


def test_an_exception_for_a_file_does_not_cover_paths_under_that_name(tmp_path):
    root = policy_repo(tmp_path, "", 'rules:\n  - name: Freeze\n    paths: ["config/**"]\n    forbid: true\n'
                       'exceptions:\n  - rule: Freeze\n    paths: ["config/prod.yml"]\n    approved_by: sam\n'
                       '    expires: 2026-12-31\n')
    result = run(root, pr(files=["config/prod.yml/extra.yml"], reviews=[]))
    assert result.verdict == "BLOCK"


def test_an_approval_without_a_verifiable_commit_never_counts(tmp_path):
    root = owners_only(tmp_path, "* @maya\n")
    no_commit = [{"user": "maya", "state": "APPROVED"}, {"user": "maya", "state": "COMMENTED", "commit": "a1b2c3d"}]
    assert run(root, pr(files=["a.py"], reviews=no_commit)).verdict == "UNRESOLVED"
    no_head = {"author": "jo", "files": ["a.py"], "reviews": [{"user": "maya", "state": "APPROVED", "commit": "a1b2c3d"}]}
    assert run(root, no_head).verdict == "UNRESOLVED"


@pytest.mark.parametrize("bad", ["***/*.rb @sam", "*.py sam", "!*.py @sam", "[ab].py @sam"])
def test_invalid_codeowners_lines_are_skipped_as_on_github(tmp_path, bad):
    root = owners_only(tmp_path, f"* @maya\n{bad}\n")
    event = pr(files=["lib/a.py", "lib/a.rb", "a.py", "b.py"], reviews=[{"user": "sam", "state": "APPROVED", "commit": "a1b2c3d"}])
    result = run(root, event)
    # The invalid line never grants ownership (Sam's approval doesn't count); where it would cover a
    # file it is reported as Unresolved instead of being skipped silently.
    assert result.verdict in ("REQUIRE_REVIEW", "UNRESOLVED")
    assert not any(f.verdict == "ALLOW" for f in result.findings)
    assert all(f.needs in ("@maya", "CODEOWNERS owner") for f in result.findings)


@pytest.mark.parametrize("line,path", [
    ("apps/ @maya", "src/apps/pay.py"),
    ("/release\\ notes/ @maya", "release notes/secret.md"),
    ("/apps/github @maya", "apps/github/a\nb"),
])
def test_valid_codeowners_patterns_cover_their_files(tmp_path, line, path):
    root = owners_only(tmp_path, line + "\n")
    assert run(root, pr(files=[path], reviews=[])).verdict == "REQUIRE_REVIEW"


@pytest.mark.parametrize("policy", ["rules: null\n", "rules: {}\n", "rules: [plain]\n",
                                    'rules:\n  - name: R\n    paths: "src/**"\n'])
def test_malformed_rules_are_unresolved(tmp_path, policy):
    root = policy_repo(tmp_path, "* @maya\n", policy)
    assert run(root, pr(files=["src/x.py"], reviews=[])).verdict == "UNRESOLVED"


def test_a_malformed_action_is_unresolved(tmp_path):
    root = policy_repo(tmp_path, "* @maya\n", 'actions:\n  deploy: "deploy"\nrules: []\n')
    assert run(root, pr(files=["deploy/extra.py"], reviews=[]), action="deploy").verdict == "UNRESOLVED"


def test_the_deploy_gate_always_checks_changes_to_the_rules(repo):
    # After merge the gate reads the base branch's newest rules, which include the pull request's own
    # edits; a rules change outside the action's files must still need the rules owner.
    event = pr(files=["scripts/deploy.sh", "docs/runbooks/release.md", ".ecdotic/policy.yml"])
    result = run(repo, event, action="deploy")
    assert result.verdict == "REQUIRE_REVIEW"
    assert any(f.path == ".ecdotic/policy.yml" and f.rule == "Changes to the rules" for f in result.findings)


# ---------- second review of #96 ----------

@pytest.mark.parametrize("change", ["add-higher", "rename-away", "team-swap"])
def test_after_merge_a_rules_change_never_passes_the_gate(tmp_path, change):
    # The gate reads the merged rules, which the change itself wrote; its approval can't be judged by them.
    root = policy_repo(tmp_path, "* @sam\n.ecdotic/ @acme/rules\n",
                       'teams:\n  "@acme/rules": ["@sam"]\nactions:\n  deploy: ["scripts/**"]\nrules: []\n')
    files = {"add-higher": [".github/CODEOWNERS", "scripts/x.sh"],
             "rename-away": ["CODEOWNERS", "old/CODEOWNERS", "scripts/x.sh"],
             "team-swap": [".ecdotic/policy.yml", "scripts/x.sh"]}[change]
    event = pr(files=files, reviews=[{"user": "sam", "state": "APPROVED", "commit": "a1b2c3d"}])
    result = evaluate(root, event, action="deploy", today=TODAY, merged=True)
    assert result.verdict == "REQUIRE_REVIEW"


@pytest.mark.parametrize("paths", ['[" "]', '["prod/"]', '[""]'])
def test_an_exception_grants_no_more_than_it_names(tmp_path, paths):
    root = policy_repo(tmp_path, "", 'rules:\n  - name: F\n    paths: ["config/**"]\n    forbid: true\n'
                       f'exceptions:\n  - rule: F\n    paths: {paths}\n    approved_by: sam\n    expires: 2026-12-31\n')
    for path in ("config/prod/x", "config/locked.yml"):
        assert run(root, pr(files=[path], reviews=[])).verdict in ("BLOCK", "UNRESOLVED")


@pytest.mark.parametrize("sha", [123, "  ", ""])
def test_malformed_commit_ids_never_count(tmp_path, sha):
    root = owners_only(tmp_path, "* @maya\n")
    event = {"author": "jo", "head_sha": sha, "files": ["a.py"], "reviews": [{"user": "maya", "state": "APPROVED", "commit": sha}]}
    assert run(root, event).verdict != "ALLOW"


@pytest.mark.parametrize("policy", [
    'actions:\n  deploy: ["scripts/**"]\nrules:\n  - name: R\n    paths: [42]\n',
    'rules:\n  - name: F\n    paths: ["**"]\n    forbid: true\nrules: []\n',
    'rules:\n  - name: R\n    paths: ["src/**"]\nexceptions:\n  - rule: R\n    paths: 42\n',
    'rules:\n  - name: F\n    paths: ["**"]\n    forbid: true\nexceptions:\n  - just text\n',
])
def test_any_malformed_policy_part_is_unresolved(tmp_path, policy):
    root = policy_repo(tmp_path, "* @maya\n", policy)
    event = pr(files=["docs/a.md"])
    assert run(root, event, action="deploy" if "actions" in policy else None).verdict == "UNRESOLVED"


def test_backslash_hash_lines_are_skipped_and_escaped_trailing_spaces_kept(tmp_path):
    root = owners_only(tmp_path, "* @maya\n\\#note @sam\n/release\\  @lee\n")
    approved_by_sam = pr(files=["#note"], reviews=[{"user": "sam", "state": "APPROVED", "commit": "a1b2c3d"}])
    assert run(root, approved_by_sam).verdict == "REQUIRE_REVIEW"
    assert run(root, pr(files=["release "], reviews=[])).findings[0].needs == "@lee"


def test_an_email_owner_does_not_stop_another_listed_owner_approving(tmp_path):
    root = owners_only(tmp_path, "*.go docs@example.com @maya\n*.rs docs@example.com\n")
    assert run(root, pr(files=["a.go"])).verdict == "ALLOW"
    assert run(root, pr(files=["a.rs"])).verdict == "UNRESOLVED"


def test_a_section_given_twice_is_unresolved_not_the_last_one(checkout):
    # YAML keeps the last copy, which could silently drop a freeze written in the first.
    root, *_ = checkout
    (root / ".ecdotic/policy.yml").write_text('rules:\n  - name: Old\n    paths: ["scripts/deploy.sh"]\n'
                                              '    owner: "@sam"\nrules:\n  - name: Deploy\n'
                                              '    paths: ["scripts/deploy.sh"]\n    owner: "@jo"\n')
    assert run(root, pr(files=["scripts/deploy.sh"], reviews=[])).verdict == "UNRESOLVED"


def test_cli_gate_after_merge_fails_on_a_rules_change(tmp_path):
    event = json.loads((DEMO / "scenarios" / "1-approved-release.json").read_text())
    event["files"] = event["files"] + [".ecdotic/policy.yml"]
    event["reviews"] = event["reviews"] + [{"user": "sam", "state": "APPROVED", "commit": event["head_sha"]}]
    path = tmp_path / "e.json"
    path.write_text(json.dumps(event))
    common = ["--repo", str(DEMO / "repo"), "--today", "2026-12-14", "--event", str(path), "--action", "deploy"]
    assert main(common + ["--gate"]) == 0  # before merge the rules owner's approval is enough
    event["merged"] = True
    path.write_text(json.dumps(event))
    common = ["--repo", str(DEMO / "repo"), "--today", "2026-12-14", "--event", str(path), "--action", "deploy"]
    assert main(common + ["--gate"]) == 1


def test_github_event_carries_the_merged_state(monkeypatch):
    from pr_check.github import PullRequest
    payload = {"pull_request": {"number": 7, "head": {"sha": "a1b2c3d"}, "base": {"sha": "b1"}, "merged": True,
                                "merge_commit_sha": "m1"}, "repository": {"full_name": "acme/x"}}
    pr_obj = PullRequest(payload, "t")
    api = {"/pulls/7/files?per_page=100&page=1": [{"filename": "a.py"}],
           "/pulls/7/reviews?per_page=100&page=1": [],
           "/pulls/7": {"head": {"sha": "a1b2c3d"}, "base": {"sha": "b1"}, "changed_files": 1, "user": {"login": "jo"},
                        "merged": True}}
    monkeypatch.setattr(pr_obj, "_call", lambda path, body=None: api[path])
    assert pr_obj.event()["merged"] is True


# ---------- third review of #96: a strict schema, so no malformed input reaches Allow ----------

FREEZE = 'rules:\n  - name: F\n    paths: ["config/**"]\n    forbid: true\n'


@pytest.mark.parametrize("policy", [
    'rules:\n  - name: R\n    paths: ["src/**"]\n    forbid: true\n    forbid: false\n',            # duplicate key in a rule
    FREEZE + 'exceptions:\n  - rule: F\n    paths: ["config/x"]\n    approved_by: sam\n    approved_by: lee\n'
             '    expires: 2026-12-31\n',
    'teams:\n  "@Acme/ops": ["@maya"]\n  "acme/ops": ["@lee"]\nrules: []\n',                         # same team twice
    FREEZE + '  - name: F\n    paths: ["src/**"]\n    forbid: true\n',                                   # rule name twice
    FREEZE + 'exceptions:\n  - rule: F\n    paths: ["config/x "]\n    approved_by: sam\n    expires: 2026-12-31\n',
    "[]\n", "teams: []\nrules: []\n", "agents: {}\nrules: []\n", "actions: false\nrules: []\n",
    "exceptions: {}\nrules: []\n", 'actions:\n  1: ["x/**"]\nrules: []\n',
    'rules:\n  - name: R\n    paths: ["nothing/**"]\n    runbook: []\n',
    'rules:\n  - name: R\n    paths: ["nothing/**"]\n    forbid: "yes"\n',
    'rules:\n  - name: R\n    paths: ["nothing/**"]\n    ownr: "@x"\n',                                 # unknown key
    FREEZE + 'exceptions:\n  - rule: F\n    paths: ["config/x"]\n    approved_by: sam\n    expires: 20261231\n',
])
def test_a_malformed_or_ambiguous_policy_is_unresolved(tmp_path, policy):
    root = policy_repo(tmp_path, "* @maya\n", policy)
    assert run(root, pr(files=["src/a.py", "config/x"])).verdict == "UNRESOLVED"


@pytest.mark.parametrize("change", [
    {"head_sha": "not a sha", "reviews": [{"user": "maya", "state": "APPROVED", "commit": "not a sha"}]},
    {"files": [""]}, {"files": [42]}, {"reviews": {}}, {"merged": "true"},
])
def test_malformed_pull_request_evidence_is_never_allow(tmp_path, change):
    root = owners_only(tmp_path, "* @maya\n")
    assert run(root, pr(files=["a.py"]) | change).verdict != "ALLOW"


def test_the_adapter_trusts_either_source_saying_merged(monkeypatch):
    from pr_check.github import PullRequest
    payload = {"pull_request": {"number": 7, "head": {"sha": "a1b2c3d"}, "base": {"sha": "b1"}, "merged": True,
                                "merge_commit_sha": "m1"}, "repository": {"full_name": "acme/x"}}
    pr_obj = PullRequest(payload, "t")
    api = {"/pulls/7/files?per_page=100&page=1": [{"filename": "a.py"}],
           "/pulls/7/reviews?per_page=100&page=1": [],
           "/pulls/7": {"head": {"sha": "a1b2c3d"}, "base": {"sha": "b1"}, "changed_files": 1, "user": {"login": "jo"},
                        "merged": False}}
    monkeypatch.setattr(pr_obj, "_call", lambda path, body=None: api[path])
    assert pr_obj.event()["merged"] is True


def test_cli_merged_false_is_an_open_pull_request(tmp_path):
    event = json.loads((DEMO / "scenarios" / "1-approved-release.json").read_text())
    event["files"] = event["files"] + [".ecdotic/policy.yml"]
    event["reviews"] = event["reviews"] + [{"user": "sam", "state": "APPROVED", "commit": event["head_sha"]}]
    event["merged"] = False
    path = tmp_path / "e.json"
    path.write_text(json.dumps(event))
    assert main(["--repo", str(DEMO / "repo"), "--today", "2026-12-14", "--event", str(path),
                 "--action", "deploy", "--gate"]) == 0


# ---------- fourth review of #96: allow-lists instead of case-by-case rejection ----------

@pytest.mark.parametrize("policy", [
    'rules:\n  - name: F\n    paths: ["config/**"]\n    <<: [{forbid: false}, {forbid: true}]\n',   # merge keys
    'base: &b\nrules:\n  - name: F\n    paths: ["config/**"]\n    forbid: true\n',               # anchors
    'rules:\n  - name: F\n    paths: ["config/**"]\n    reason: &c [*c]\n',                         # recursion
    'rules:\n  - name: F\n    paths: ["config/**"]\n    runbook: ""\n',
    'rules:\n  - name: F\n    paths: ["config/**"]\n    forbid: true\n    reason: [x]\n',
    'rules:\n  - name: F\n    paths: ["./config/**"]\n    forbid: true\n',
    'rules:\n  - name: F\n    paths: ["config/../x"]\n    forbid: true\n',
])
def test_policy_outside_the_documented_shape_is_unresolved(tmp_path, policy):
    root = policy_repo(tmp_path, "* @maya\n", policy)
    assert run(root, pr(files=["config/x"])).verdict == "UNRESOLVED"


@pytest.mark.parametrize("change", [
    {"files": ["./config/x"]}, {"files": ["config/x\0"]}, {"files": ["/config/x"]}, {"files": ["a//b"]},
    {"reviews": [{"user": "maya", "state": "APPROVED", "commit": "a1b2c3d"}, {"user": "lee", "commit": "a1b2c3d"}]},
    {"reviews": [{"user": "maya", "state": "APPROVED", "commit": "a1b2c3d"}, {"state": "COMMENTED", "commit": "a1b2c3d"}]},
    {"reviews": [{"user": "maya", "state": "APPROVED", "commit": "a1b2c3d"}, {"user": "lee", "state": "APPROVED"}]},
    {"reviews": [{"user": "maya", "state": "APPROVED", "commit": "a1b2c3d"}, {"user": "lee", "state": "WHATEVER", "commit": "a1b2c3d"}]},
])
def test_pull_request_evidence_outside_the_schema_is_unresolved(tmp_path, change):
    root = owners_only(tmp_path, "* @maya\n")
    assert run(root, pr(files=["config/x"]) | change).verdict == "UNRESOLVED"


def test_a_missing_head_sha_is_unresolved_even_without_reviews(tmp_path):
    root = policy_repo(tmp_path, "", FREEZE + 'exceptions:\n  - rule: F\n    paths: ["config/x"]\n'
                       '    approved_by: sam\n    expires: 2026-12-31\n')
    event = {"author": "jo", "files": ["config/x"], "reviews": []}
    assert run(root, event).verdict == "UNRESOLVED"


def test_cli_rejects_duplicate_json_keys_and_non_object_events(tmp_path):
    common = ["--repo", str(DEMO / "repo"), "--today", "2026-12-14", "--gate"]
    dup = tmp_path / "dup.json"
    dup.write_text('{"author": "jo", "head_sha": "c41f0a2", "files": ["x"], "reviews": [], "merged": true, "merged": false}')
    assert main(common + ["--event", str(dup)]) == 1
    arr = tmp_path / "arr.json"
    arr.write_text("[]")
    assert main(common + ["--event", str(arr)]) == 1


def test_an_abbreviated_review_commit_is_not_called_an_earlier_commit(tmp_path):
    root = owners_only(tmp_path, "* @maya\n")
    event = pr(head_sha="a1b2c3d" + "0" * 33, files=["a.py"])
    result = run(root, event)
    assert result.verdict == "REQUIRE_REVIEW"
    assert "earlier commit" not in result.findings[0].why


@pytest.mark.parametrize("webhook,api", [("true", None), (True, None), (False, None)])
def test_the_adapter_needs_a_boolean_merged_state(monkeypatch, webhook, api):
    from pr_check import PolicyError
    from pr_check.github import PullRequest
    payload = {"pull_request": {"number": 7, "head": {"sha": "a1b2c3d"}, "base": {"sha": "b1"}, "merged": webhook,
                                "merge_commit_sha": "m1"}, "repository": {"full_name": "acme/x"}}
    with pytest.raises(PolicyError):
        pr_obj = PullRequest(payload, "t")
        api_pr = {"head": {"sha": "a1b2c3d"}, "base": {"sha": "b1"}, "changed_files": 1, "user": {"login": "jo"},
                  "merged": api, "merge_commit_sha": "m1"}
        calls = {"/pulls/7/files?per_page=100&page=1": [{"filename": "a.py"}],
                 "/pulls/7/reviews?per_page=100&page=1": [], "/pulls/7": api_pr}
        monkeypatch.setattr(pr_obj, "_call", lambda path, body=None: calls[path])
        pr_obj.event()


def test_the_adapter_posts_to_the_merge_commit_when_the_api_says_merged(monkeypatch):
    from pr_check.github import PullRequest
    payload = {"pull_request": {"number": 7, "head": {"sha": "a1b2c3d"}, "base": {"sha": "b1"}, "merged": False,
                                "merge_commit_sha": None}, "repository": {"full_name": "acme/x"}}
    pr_obj = PullRequest(payload, "t")
    api_pr = {"head": {"sha": "a1b2c3d"}, "base": {"sha": "b1"}, "changed_files": 1, "user": {"login": "jo"},
              "merged": True, "merge_commit_sha": "feedbee"}
    calls = {"/pulls/7/files?per_page=100&page=1": [{"filename": "a.py"}],
             "/pulls/7/reviews?per_page=100&page=1": [], "/pulls/7": api_pr}
    monkeypatch.setattr(pr_obj, "_call", lambda path, body=None: calls[path])
    assert pr_obj.event()["merged"] is True
    assert pr_obj.target == "feedbee"


def test_a_null_review_commit_from_github_is_valid_but_never_counts(tmp_path):
    # GitHub returns commit_id null for some reviews (e.g. after force pushes): real data, not malformed.
    root = owners_only(tmp_path, "* @maya\n")
    reviews = [{"user": "lee", "state": "COMMENTED", "commit": None}, {"user": "maya", "state": "APPROVED", "commit": None}]
    result = run(root, pr(files=["a.py"], reviews=reviews))
    assert result.verdict == "REQUIRE_REVIEW"
    assert "can't be checked" in result.findings[0].why
    with_valid = reviews + [{"user": "maya", "state": "APPROVED", "commit": "a1b2c3d"}]
    assert run(root, pr(files=["a.py"], reviews=with_valid)).verdict == "ALLOW"


# ---------- final review of #96: realistic pull requests and admin mistakes ----------

def test_a_freeze_on_the_rules_files_applies_to_them(tmp_path):
    root = policy_repo(tmp_path, "* @maya\n", 'rules:\n  - name: Rules freeze\n    paths: [".ecdotic/**"]\n    forbid: true\n')
    assert run(root, pr(files=[".ecdotic/policy.yml"])).verdict == "BLOCK"


def test_a_removed_runbook_is_not_an_updated_runbook(repo):
    event = pr() | {"removed": ["docs/runbooks/release.md"]}
    assert run(repo, event).verdict == "UNRESOLVED"


def test_removed_paths_must_be_changed_files(repo):
    assert run(repo, pr() | {"removed": ["elsewhere.md"]}).verdict == "UNRESOLVED"


def test_an_invalid_codeowners_line_covering_a_file_is_unresolved(tmp_path):
    root = owners_only(tmp_path, "/src/ maya\n")
    result = run(root, pr(files=["src/pay.py"], reviews=[]))
    assert result.verdict == "UNRESOLVED"
    assert "CODEOWNERS:1" in result.findings[0].evidence


def test_a_freeze_rule_cannot_also_name_an_owner(tmp_path):
    root = policy_repo(tmp_path, "", 'rules:\n  - name: F\n    paths: ["config/**"]\n    forbid: true\n    owner: "@maya"\n'
                       'exceptions:\n  - rule: F\n    paths: ["config/x"]\n    approved_by: sam\n    expires: 2026-12-31\n')
    assert run(root, pr(files=["config/x"], reviews=[])).verdict == "UNRESOLVED"


def test_a_runbook_naming_a_longer_file_does_not_describe_this_one(tmp_path):
    root = policy_repo(tmp_path, "* @maya\n", 'rules:\n  - name: R\n    paths: ["scripts/deploy.sh"]\n'
                       '    runbook: docs/release.md\n')
    (root / "docs").mkdir()
    (root / "docs" / "release.md").write_text("Copy scripts/deploy.sh.example first.\n")
    assert run(root, pr(files=["scripts/deploy.sh", "docs/release.md"])).verdict == "UNRESOLVED"
    (root / "docs" / "release.md").write_text("Run scripts/deploy.sh.\n")
    assert run(root, pr(files=["scripts/deploy.sh", "docs/release.md"])).verdict == "ALLOW"


def test_the_adapter_refuses_a_file_list_read_while_the_head_moved(monkeypatch):
    from pr_check import PolicyError
    from pr_check.github import PullRequest
    payload = {"pull_request": {"number": 7, "head": {"sha": "a1b2c3d"}, "base": {"sha": "b1"}, "merged": False,
                                "merge_commit_sha": None}, "repository": {"full_name": "acme/x"}}
    pr_obj = PullRequest(payload, "t")
    heads = iter(["ffff000", "a1b2c3d"])  # moved while the files were read, then back
    def call(path, body=None):
        if path == "/pulls/7":
            return {"head": {"sha": next(heads)}, "base": {"sha": "b1"}, "changed_files": 1,
                    "user": {"login": "jo"}, "merged": False}
        return {"/pulls/7/files?per_page=100&page=1": [{"filename": "a.py"}],
                "/pulls/7/reviews?per_page=100&page=1": []}[path]
    monkeypatch.setattr(pr_obj, "_call", call)
    with pytest.raises(PolicyError):
        pr_obj.event()


def test_the_adapter_reports_removed_and_renamed_away_paths(monkeypatch):
    from pr_check.github import PullRequest
    payload = {"pull_request": {"number": 7, "head": {"sha": "a1b2c3d"}, "base": {"sha": "b1"}, "merged": False,
                                "merge_commit_sha": None}, "repository": {"full_name": "acme/x"}}
    pr_obj = PullRequest(payload, "t")
    api = {"/pulls/7": {"head": {"sha": "a1b2c3d"}, "base": {"sha": "b1"}, "changed_files": 2,
                        "user": {"login": "jo"}, "merged": False},
           "/pulls/7/files?per_page=100&page=1": [{"filename": "gone.md", "status": "removed"},
                                                  {"filename": "new.md", "status": "renamed", "previous_filename": "old.md"}],
           "/pulls/7/reviews?per_page=100&page=1": []}
    monkeypatch.setattr(pr_obj, "_call", lambda path, body=None: api[path])
    event = pr_obj.event()
    assert event["removed"] == ["gone.md", "old.md"]
    assert event["files"] == ["gone.md", "new.md", "old.md"]
