# Release runbook

1. Confirm the release ticket is approved by the platform on-call.
2. Run `scripts/deploy.sh <version>` from a clean checkout of `main`.
3. Watch the payments error-rate dashboard for 15 minutes.
4. If error rate exceeds 1%, run `scripts/rollback.sh <previous-version>`.
