# Ecdotic PR Check

[![test](https://github.com/ecdotic/pr-check/actions/workflows/test.yml/badge.svg)](https://github.com/ecdotic/pr-check/actions/workflows/test.yml)

AI writes more of the commits now, and doc tools and agents treat whatever merged as the truth. Ecdotic PR Check checks each pull request against what your repo has declared (owners, policy and runbooks) before the docs and agents inherit the change. Each verdict is Allow, Require review, Block or Unresolved, with the file and line it rests on. In the recommended workflow, each cited line links to the commit the rules were read from.

Every decision is made by code from declared rules. No model guesses. Missing evidence returns Unresolved, never Allow.

## What it catches

| Situation | Verdict |
|---|---|
| Owner approved the current commit | Allow |
| Approval was for an earlier commit, by the author, or by an AI agent | Require review, naming who must approve |
| Change to a frozen path, or one whose exception has expired | Block, citing the exception and its expiry |
| A script changed but the runbook describing it didn't | Require review, citing the runbook line |
| A pull request edits the policy or CODEOWNERS | Require review by the owner of the rules |
| A team's members or a path's owner aren't declared | Unresolved |

## See it on real pull requests

[ecdotic/pr-check-demo](https://github.com/ecdotic/pr-check-demo/pulls) has five open pull requests with the Action installed: one Allowed, three needing review, one Blocked.

## Try it in 30 seconds

```sh
git clone https://github.com/ecdotic/pr-check && cd pr-check
pip install pyyaml
python -m pr_check.demo
```

This runs five sample pull requests against a sample payments repo (`pr_check/demo/`).

## Add it to a repo

1. Copy `examples/workflow.yml` to `.github/workflows/ecdotic.yml`.
2. That's enough if the repo has a CODEOWNERS file: each file it lists needs an approval from its owner on the current commit, from someone other than the author and not from a bot. If an owner is a team, list its members once, since a workflow token can't read team membership:

```yaml
# .ecdotic/policy.yml
teams:
  "@acme/platform": ["@maya", "@lee"]
```

3. For freezes, exceptions, runbooks, AI agents and a deploy gate, write the full `.ecdotic/policy.yml`. With a policy file, owner checks apply to the paths its rules cover:

```yaml
teams:                         # who is on each team; Ecdotic never guesses
  "@acme/platform": ["@maya", "@lee"]
agents: ["@acme-coding-agent[bot]"]   # their approvals never count
actions:
  deploy: ["scripts/**", "config/production/**"]
rules:
  - name: Release scripts need platform approval
    paths: ["scripts/deploy.sh"]      # owner comes from CODEOWNERS unless `owner:` is set
    runbook: docs/runbooks/release.md
  - name: Production config freeze
    paths: ["config/production/**"]
    forbid: true
    reason: "frozen for the year-end close"
exceptions:
  - rule: Production config freeze
    paths: ["config/production/payments.yml"]
    approved_by: "@sam"
    expires: 2026-12-31
```

The check posts a result on every pull request and review, and updates it when someone approves. After merge, `gate: "true"` fails the workflow before your deploy step unless the deploy files are Allowed. The workflow reads the rules from the newest commit of the base branch, so a pull request can't loosen its own check and rules added after it opened still apply. After merge the rules include the pull request's own edits, so a merged pull request that changed the policy or CODEOWNERS always fails the gate: have the rules' owner confirm it, then deploy. On pull requests from forks, GitHub gives workflows a read-only token, so the result appears in the run's job summary instead of as a check on the pull request.

## Run locally

```sh
python -m pr_check --repo . --event pr.json [--action deploy] [--gate] [--json out.json]
```

`pr.json` holds `author`, `head_sha`, `files` and `reviews` (`user`, `state`, `commit`). See `pr_check/demo/scenarios/` for examples.

## Security and license

See [SECURITY.md](SECURITY.md) to report a vulnerability or pin the Action to a commit. MIT licensed; see [LICENSE](LICENSE). "Ecdotic" is not licensed for use as the name of forks or derived products.
