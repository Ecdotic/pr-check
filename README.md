# Ecdotic PR Check

[![test](https://github.com/ecdotic/pr-check/actions/workflows/test.yml/badge.svg)](https://github.com/ecdotic/pr-check/actions/workflows/test.yml)

PR Check is a GitHub Action that checks whether the right person approved each pull request, and shows you the rule behind its answer. It works with the CODEOWNERS file you already have.

Here is its result on [a real demo pull request](https://github.com/ecdotic/pr-check-demo/pull/4) that raises a production rate limit:

> **⛔ Block**
>
> | File | Rule | Evidence | Why |
> |---|---|---|---|
> | `config/production/payments.yml` | Production config freeze | [`.ecdotic/policy.yml:30`](https://github.com/ecdotic/pr-check-demo/blob/50adcac7990578160e874ea26fb057e2daf05341/.ecdotic/policy.yml#L30) | production config is frozen for the year-end close; the exception approved by @sam expired on 2026-11-30 |

Every pull request gets one of four verdicts: **Allow**, **Require review**, **Block** or **Unresolved**. Fixed rules decide, not an AI model. If evidence is missing, the verdict is Unresolved, never Allow.

This matters more as AI agents write and review code. An approval from the author, from an agent you've listed, or for an earlier commit doesn't count.

## What it catches

| Situation | Verdict |
|---|---|
| Owner approved the current commit | Allow |
| Approval was for an earlier commit, by the author, or by an AI agent | Require review, naming who must approve |
| Change to a frozen path, or one whose exception has expired | Block, citing the exception and its expiry |
| A script changed but the runbook describing it didn't | Require review, citing the runbook line |
| A pull request edits the policy or CODEOWNERS | Require review by the owner of the rules |
| A team's members or a path's owner aren't declared | Unresolved |

## See the evidence

- [Five open demo pull requests](https://github.com/ecdotic/pr-check-demo/pulls) with the Action installed: one Allowed, three needing review, one Blocked. The people and teams in the demo's rules are made up.
- [200 merged pull requests](https://github.com/ecdotic/pr-check-evidence) from 8 public repos, with every verdict and a script to re-run them.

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
