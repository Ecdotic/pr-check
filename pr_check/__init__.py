"""Ecdotic PR Check: decide whether a pull request is authorized, from declared rules only.

Inputs are the repo's own declarations (CODEOWNERS, .ecdotic/policy.yml, runbooks) and the
pull request (author, changed files, reviews). Every decision is made in code. Nothing is
inferred: an owner, team or approval that isn't declared or recorded makes the result
UNRESOLVED, never ALLOW. How often something happened before never authorizes it.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from datetime import date
from pathlib import Path

import yaml

VERDICTS = ("ALLOW", "REQUIRE_REVIEW", "UNRESOLVED", "BLOCK")  # worst last
POLICY = ".ecdotic/policy.yml"
CODEOWNERS_PATHS = (".github/CODEOWNERS", "CODEOWNERS", "docs/CODEOWNERS")


@dataclass
class Finding:
    verdict: str
    path: str
    rule: str
    evidence: str  # file:line the decision rests on
    needs: str  # who must act, or "-"
    why: str


@dataclass
class Result:
    verdict: str
    findings: list[Finding]
    author: str
    author_is_agent: bool

    def to_dict(self) -> dict:
        return {"verdict": self.verdict, "author": self.author,
                "author_is_agent": self.author_is_agent,
                "findings": [asdict(f) for f in self.findings]}


class PolicyError(ValueError):
    pass


# ---------- matching and loading ----------

def handle(name: str) -> str:
    """Normalize a GitHub login or team to '@lowercase'."""
    if not isinstance(name, str) or not re.fullmatch(r"@?[\w.-]+(/[\w.-]+)?(\[bot\])?", name.strip()):
        raise PolicyError(f"invalid GitHub handle: {name!r}")
    return "@" + name.strip().lstrip("@").lower()


def matches(path: str, pattern: str) -> bool:
    """Gitignore-style subset: *, ?, **; a leading / anchors; a bare name matches at any depth."""
    pat = pattern.strip()
    if pat.endswith("/"):
        pat += "**"
    if "/" not in pat.rstrip("/"):
        pat = "**/" + pat
    regex = ""
    parts = pat.lstrip("/").split("/")
    for i, part in enumerate(parts):
        last = i == len(parts) - 1
        if part == "**":
            regex += ".*" if last else "(?:[^/]+/)*"
            continue
        regex += re.escape(part).replace(r"\*", "[^/]*").replace(r"\?", "[^/]")
        if not last:
            regex += "/"
    return re.fullmatch(regex, path) is not None


def _line_of(text: str, needle: str) -> int | None:
    for n, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return n
    return None


@dataclass
class Repo:
    root: Path
    policy: dict
    policy_text: str
    codeowners: list[tuple[str, list[str], str]]  # (pattern, owners, "file:line")

    @classmethod
    def load(cls, root: str | Path) -> "Repo":
        root = Path(root)
        policy_file = root / POLICY
        if not policy_file.is_file():
            raise PolicyError(f"no {POLICY} in the repository")
        text = policy_file.read_text()
        policy = yaml.safe_load(text) or {}
        if not isinstance(policy, dict):
            raise PolicyError(f"{POLICY} must be a mapping")
        unknown = set(policy) - {"teams", "agents", "actions", "rules", "exceptions"}
        if unknown:
            raise PolicyError(f"unknown policy keys: {sorted(unknown)}")
        rows = []
        for name in CODEOWNERS_PATHS:
            f = root / name
            if f.is_file():
                for n, line in enumerate(f.read_text().splitlines(), 1):
                    parts = line.split("#", 1)[0].split()
                    if parts:
                        rows.append((parts[0], parts[1:], f"{name}:{n}"))
                break
        return cls(root, policy, text, rows)

    def where(self, *needles: str) -> str:
        """policy.yml:line of the first line containing every needle (quotes ignored)."""
        for n, line in enumerate(self.policy_text.splitlines(), 1):
            bare = line.replace('"', "").replace("'", "")
            if all(x in bare for x in needles):
                return f"{POLICY}:{n}"
        return POLICY

    def policy_owner(self) -> str:
        hit = self.codeowner(POLICY)
        return _need(hit[0]) if hit else "repo owner"

    def codeowner(self, path: str) -> tuple[list[str], str] | None:
        hit = None
        for pattern, owners, where in self.codeowners:  # last match wins, as on GitHub
            if matches(path, pattern):
                hit = (owners, where)
        return hit if hit and hit[0] else None

    def members(self, owner: str) -> set[str] | None:
        """People who can approve for an owner; None if a team's members aren't declared."""
        owner = handle(owner)
        if "/" not in owner:
            return {owner}
        teams = {handle(k): v for k, v in (self.policy.get("teams") or {}).items()}
        people = teams.get(owner)
        if not people:
            return None
        return {handle(p) for p in people}


# ---------- approvals ----------

def approvals(event: dict, agents: set[str]) -> tuple[set[str], dict[str, str]]:
    """Valid approvers, plus a note for each approval that doesn't count and why.

    An approval counts only if it is the reviewer's latest review, it approves the PR's current
    head commit, and the reviewer is neither the author nor a declared agent.
    """
    author = handle(event["author"])
    head = event.get("head_sha")
    latest: dict[str, dict] = {}
    for review in event.get("reviews", []):
        latest[handle(review["user"])] = review  # reviews arrive oldest first
    valid, ignored = set(), {}
    for user, review in latest.items():
        if review.get("state", "").upper() != "APPROVED":
            continue
        if user == author:
            ignored[user] = "authors can't approve their own change"
        elif user in agents:
            ignored[user] = "a declared agent can't approve"
        elif head and review.get("commit") and review["commit"] != head:
            ignored[user] = f"approved an earlier commit ({review['commit'][:7]}), not the current one"
        else:
            valid.add(user)
    return valid, ignored


# ---------- evaluation ----------

def evaluate(root: str | Path, event: dict, *, action: str | None = None,
             today: date | None = None) -> Result:
    """Check one pull request. Any missing or malformed evidence yields UNRESOLVED."""
    author = str(event.get("author", "unknown"))
    try:
        repo = Repo.load(root)
        return _evaluate(repo, event, action, today or date.today())
    except (PolicyError, KeyError, TypeError, ValueError, yaml.YAMLError, OSError) as exc:
        f = Finding("UNRESOLVED", "-", "Evidence", POLICY, "repo owner", f"can't evaluate: {exc}")
        return Result("UNRESOLVED", [f], author, False)


def _need(owners: list[str]) -> str:
    return " or ".join(handle(o) for o in owners)


def _owner_check(repo, path, rule, owners, where, valid, ignored, out):
    eligible: set[str] = set()
    for owner in owners:
        people = repo.members(owner)
        if people is None:
            out.append(Finding("UNRESOLVED", path, rule, where, handle(owner),
                               f"members of {handle(owner)} aren't declared in {POLICY} (teams:), "
                               "so no approval can be verified"))
            return
        eligible |= people
    signed = sorted(eligible & valid)
    if signed:
        out.append(Finding("ALLOW", path, rule, where, "-", "approved by " + ", ".join(signed)))
        return
    why = "no approval from a required owner on the current commit"
    notes = [f"{u}: {n}" for u, n in sorted(ignored.items())]
    if notes:
        why += " (ignored: " + "; ".join(notes) + ")"
    out.append(Finding("REQUIRE_REVIEW", path, rule, where, _need(owners), why))


def _evaluate(repo: Repo, event: dict, action: str | None, today: date) -> Result:
    policy = repo.policy
    files = event["files"]
    if not isinstance(files, list) or not files:
        raise PolicyError("the pull request's changed files are missing")
    if "reviews" not in event:
        raise PolicyError("the pull request's review record is missing")
    agents = {handle(a) for a in policy.get("agents") or []}
    author = handle(event["author"])
    valid, ignored = approvals(event, agents)

    paths = sorted(set(files))
    if action:
        globs = (policy.get("actions") or {}).get(action)
        if not globs:
            raise PolicyError(f"action {action!r} isn't declared under actions: in {POLICY}")
        paths = [p for p in paths if any(matches(p, g) for g in globs)]

    rules = policy.get("rules") or []
    exceptions = policy.get("exceptions") or []
    out: list[Finding] = []

    for path in paths:
        # Changes to the rules themselves always need their owner: an agent can't rewrite its own gate.
        if path == POLICY or path in CODEOWNERS_PATHS:
            hit = repo.codeowner(path)
            if hit:
                _owner_check(repo, path, "Changes to the rules", hit[0], hit[1], valid, ignored, out)
            else:
                out.append(Finding("UNRESOLVED", path, "Changes to the rules", "CODEOWNERS", "repo owner",
                                   f"{path} has no declared owner in CODEOWNERS"))
            continue

        for rule in rules:
            name = rule.get("name")
            globs = rule.get("paths")
            if not name or not isinstance(globs, list):
                raise PolicyError("every rule needs a name and a paths: list")
            if not any(matches(path, g) for g in globs):
                continue
            where = repo.where("name:", name)

            if rule.get("forbid"):
                live = expired = None
                for exc in exceptions:
                    if exc.get("rule") != name or not any(matches(path, g) for g in exc.get("paths", [])):
                        continue
                    until = date.fromisoformat(str(exc["expires"]))
                    if until >= today:
                        live = (exc, until)
                    else:
                        expired = (exc, until)
                if live:
                    exc, until = live
                    out.append(Finding("ALLOW", path, f"{name} (sanctioned exception)",
                                       repo.where("approved_by:", exc["approved_by"]), "-",
                                       f"exception approved by {handle(exc['approved_by'])}, valid until {until}"))
                else:
                    why = rule.get("reason") or "policy forbids changes here"
                    evidence = where
                    if expired:
                        exc, until = expired
                        why += f"; the exception approved by {handle(exc['approved_by'])} expired on {until}"
                        evidence = repo.where("approved_by:", exc["approved_by"])
                    out.append(Finding("BLOCK", path, name, evidence, repo.policy_owner(), why))
                continue

            if rule.get("owner"):
                _owner_check(repo, path, name, [rule["owner"]], where, valid, ignored, out)
            else:
                hit = repo.codeowner(path)
                if hit:
                    _owner_check(repo, path, name, hit[0], hit[1], valid, ignored, out)
                else:
                    out.append(Finding("UNRESOLVED", path, name, where, "repo owner",
                                       "no owner is declared for this path (rule or CODEOWNERS)"))

            runbook = rule.get("runbook")
            if runbook:
                doc = (repo.root / runbook).resolve()
                if not doc.is_relative_to(repo.root.resolve()):
                    raise PolicyError(f"runbook path {runbook!r} is outside the repository")
                text = doc.read_text() if doc.is_file() else ""
                line = _line_of(text, path) or _line_of(text, Path(path).name)
                if not line:
                    out.append(Finding("UNRESOLVED", path, f"{name}: runbook", runbook, "runbook owner",
                                       f"{runbook} is declared for this path but doesn't describe it"))
                elif runbook not in files:
                    hit = repo.codeowner(runbook)
                    out.append(Finding("REQUIRE_REVIEW", path, f"{name}: runbook drift", f"{runbook}:{line}",
                                       _need(hit[0]) if hit else "runbook owner",
                                       f"{runbook} describes {path} but wasn't updated; update it or have "
                                       "its owner confirm it still holds, before people and agents follow it"))

    if not out:
        note = f"no changed file is part of the {action!r} action" if action else "no declared rule covers these files"
        out.append(Finding("ALLOW", "-", "-", POLICY, "-", note))
    verdict = max((f.verdict for f in out), key=VERDICTS.index)
    return Result(verdict, out, author, author in agents)


# ---------- output ----------

ICON = {"ALLOW": "✅", "REQUIRE_REVIEW": "🟡", "UNRESOLVED": "❔", "BLOCK": "⛔"}
LABEL = {"ALLOW": "Allow", "REQUIRE_REVIEW": "Require review", "UNRESOLVED": "Unresolved", "BLOCK": "Block"}


def _ordered(result: Result) -> list[Finding]:
    return sorted(result.findings, key=lambda f: -VERDICTS.index(f.verdict))


def _who(result: Result) -> str:
    return f"{result.author} (declared agent)" if result.author_is_agent else result.author


def _text(value: str) -> str:
    """Make untrusted text (file names come from the pull request) inert in a Markdown table."""
    value = str(value).replace("\r", " ").replace("\n", " ")
    for ch in "\\`*_[]<>|!":
        value = value.replace(ch, "\\" + ch)
    return value


def _code(value: str) -> str:
    return "`" + str(value).replace("`", "'").replace("\n", " ").replace("|", "\\|") + "`"


def markdown(result: Result) -> str:
    lines = [f"## {ICON[result.verdict]} Ecdotic PR Check: {LABEL[result.verdict]}", "",
             f"Author: {_code(_who(result))}", "",
             "| | File | Rule | Evidence | Needs | Why |", "|---|---|---|---|---|---|"]
    for f in _ordered(result):
        cells = [ICON[f.verdict], _code(f.path), _text(f.rule), _code(f.evidence), _text(f.needs), _text(f.why)]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def plain(result: Result) -> str:
    lines = [f"{ICON[result.verdict]} {LABEL[result.verdict].upper()}   author {_who(result)}"]
    for f in _ordered(result):
        lines.append(f"  {ICON[f.verdict]} {f.path}  [{f.rule}]")
        lines.append(f"      why:      {f.why}")
        lines.append(f"      evidence: {f.evidence}" + (f"   needs: {f.needs}" if f.needs != "-" else ""))
    return "\n".join(lines)
