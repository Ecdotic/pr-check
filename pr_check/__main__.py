"""Command line: `python -m pr_check --repo . --event pr.json`, or `--github` inside GitHub Actions."""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import date

from pr_check import LABEL, Finding, PolicyError, Result, evaluate, markdown, plain, snapshot, source_links


def _unique(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise PolicyError("the pull request record has a key twice")
    return dict(pairs)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pr_check", description="Ecdotic PR Check")
    ap.add_argument("--repo", default=".", help="checkout holding CODEOWNERS and .ecdotic/policy.yml; in "
                    "Actions, check out the base branch so a pull request can't rewrite its own rules")
    ap.add_argument("--event", help="pull request JSON: author, head_sha, files, reviews")
    ap.add_argument("--github", action="store_true", help="read the pull request from GitHub Actions "
                    "and post the result as a check run")
    ap.add_argument("--action", help="check only the files of a declared action, e.g. deploy")
    ap.add_argument("--gate", action="store_true", help="exit 1 unless the verdict is ALLOW")
    ap.add_argument("--json", dest="json_out", help="also write the result as JSON to this file")
    ap.add_argument("--today", type=date.fromisoformat, help="evaluation date, YYYY-MM-DD")
    args = ap.parse_args(argv)
    if not (args.event or args.github):
        ap.error("give --event FILE or --github")

    pr = None
    snap = None
    try:
        if args.github:
            from pr_check.github import PullRequest
            with open(os.environ["GITHUB_EVENT_PATH"]) as f:
                pr = PullRequest(json.load(f), os.environ["GITHUB_TOKEN"])
            event = pr.event()
        else:
            with open(args.event) as f:
                event = json.load(f, object_pairs_hook=_unique)
        if not isinstance(event, dict):
            raise PolicyError("the pull request record must be a JSON object")
        # Just before the rules are read, so links name the evaluated commit and repository and
        # slow GitHub API calls above don't use up the link budget.
        snap = snapshot(args.repo, os.environ.get("GITHUB_SERVER_URL", "https://github.com"))
        result = evaluate(args.repo, event, action=args.action, today=args.today,
                          merged=event.get("merged") is True)
    except (OSError, KeyError, ValueError, PolicyError) as exc:  # never fall through to ALLOW
        result = Result("UNRESOLVED", [Finding("UNRESOLVED", "-", "Evidence", "-", "repo owner",
                                               f"can't read the pull request: {exc}")], "unknown", False)

    links = source_links(result, snap)
    md = markdown(result, links)
    print(plain(result))
    if args.json_out:
        with open(args.json_out, "w") as f:
            json.dump(result.to_dict(), f, indent=2)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
            f.write(md + "\n")
    if pr:
        name = "Ecdotic PR Check" + (f" / {args.action}" if args.action else "")
        try:
            print("posted as a " + pr.publish(result.verdict, LABEL[result.verdict], md, args.gate, name))
        except OSError as exc:
            print(f"could not post the result: {exc}", file=sys.stderr)
    return 1 if args.gate and result.verdict != "ALLOW" else 0


if __name__ == "__main__":
    sys.exit(main())
