"""GitHub glue: read the pull request, post the result. Standard library only."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from pr_check import PolicyError


class PullRequest:
    def __init__(self, payload: dict, token: str):
        pr = payload["pull_request"]
        self.number = int(pr["number"])
        self.head = pr["head"]["sha"]
        self.base = pr["base"]["sha"]
        # After merge, the deploy gate reports on the commit that ships.
        if not isinstance(pr.get("merged"), bool):
            raise PolicyError("the event's merged state is missing or malformed")
        self.merged = pr["merged"]
        self.merge_commit = pr.get("merge_commit_sha")
        self.target = self.merge_commit if self.merged else self.head
        self.token = token
        api = os.environ.get("GITHUB_API_URL", "https://api.github.com")
        self.url = f"{api}/repos/{payload['repository']['full_name']}"

    def _call(self, path: str, body: dict | None = None):
        req = urllib.request.Request(
            self.url + path, data=json.dumps(body).encode() if body is not None else None,
            headers={"Authorization": f"Bearer {self.token}", "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "ecdotic-pr-check"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read() or b"null")

    def _pages(self, kind: str) -> list:
        out, page = [], 1
        while True:
            batch = self._call(f"/pulls/{self.number}/{kind}?per_page=100&page={page}")
            if not isinstance(batch, list):
                raise PolicyError(f"incomplete GitHub response for {kind}")
            out += batch
            if len(batch) < 100:
                return out
            page += 1

    def _current(self) -> dict:
        pr = self._call(f"/pulls/{self.number}")
        if pr["head"]["sha"] != self.head or pr["base"]["sha"] != self.base:
            raise PolicyError("the pull request changed while it was being checked; rerun")
        return pr

    def event(self) -> dict:
        """The check's input: author, head commit, every touched path, and the review record.
        The head is read before and after the files and reviews, so all of them belong to it."""
        self._current()
        changes = self._pages("files")
        files, removed = [], []
        for c in changes:
            files.append(c["filename"])
            if c.get("status") == "removed":
                removed.append(c["filename"])
            if c.get("previous_filename"):
                files.append(c["previous_filename"])  # a rename touches both paths
                removed.append(c["previous_filename"])
        # A deleted account's reviews come back with no user; they can't be anyone's approval.
        reviews = [{"user": r["user"]["login"], "state": r["state"], "commit": r.get("commit_id")}
                   for r in self._pages("reviews") if r.get("user")]
        pr = self._current()
        if len(changes) != pr["changed_files"]:
            raise PolicyError("GitHub returned an incomplete file list")
        if not isinstance(pr.get("merged"), bool):
            raise PolicyError("GitHub's merged state is missing or malformed")
        if pr["merged"] and not self.merged:  # merged while this run started: report on what ships
            self.merged, self.target = True, pr.get("merge_commit_sha")
        if self.merged and not (isinstance(self.target, str) and self.target):
            raise PolicyError("the merged pull request has no merge commit")
        return {"author": pr["user"]["login"], "head_sha": self.head, "files": sorted(set(files)),
                "removed": sorted(set(removed)), "reviews": reviews, "merged": self.merged}

    def publish(self, verdict: str, title: str, summary: str, gate: bool, name: str) -> str:
        """Post a check run; fall back to a PR comment if the token can't write checks."""
        if verdict == "ALLOW":
            conclusion = "success"
        elif verdict == "BLOCK" or gate:
            conclusion = "failure"
        else:
            conclusion = "neutral"
        try:
            self._call("/check-runs", {"name": name, "head_sha": self.target, "status": "completed",
                                       "conclusion": conclusion,
                                       "output": {"title": title, "summary": summary[:60000]}})
            return "check run"
        except urllib.error.HTTPError:
            self._call(f"/issues/{self.number}/comments", {"body": summary[:60000]})
            return "comment"
