# Security

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: **Security → Report a vulnerability** on this repository. Don't open a public issue. We aim to acknowledge reports within three business days.

## Using this Action safely

- **Pin to a commit SHA** for the strongest guarantee, e.g. `ecdotic/pr-check@<full-commit-sha>`. Release tags are protected, but a SHA can't change at all.
- **Read the rules from the base branch.** The example workflow checks out `github.event.pull_request.base.sha`, so a pull request can't loosen its own policy.
- **Grant the minimum permissions:** `contents: read`, `pull-requests: read`, `checks: write`.
- The Action needs no secrets beyond the workflow's `GITHUB_TOKEN`, sends data only to the GitHub API, and never defaults to Allow when evidence is missing.
