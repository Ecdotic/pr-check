"""Ecdotic PR Check: decide whether a pull request is authorized, from declared rules only.

Inputs are the repo's own declarations (CODEOWNERS, .ecdotic/policy.yml, runbooks) and the
pull request (author, changed files, reviews). Without a policy file, CODEOWNERS alone is the rules. Every decision is made in code. Nothing is
inferred: an owner, team or approval that isn't declared or recorded makes the result
UNRESOLVED, never ALLOW. How often something happened before never authorizes it.
"""

from __future__ import annotations

import re
import io
import os
import subprocess
import time
from dataclasses import asdict, dataclass, field
from datetime import date
from pathlib import Path
from urllib.parse import quote, urlsplit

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
    # Not part of the JSON output: the text of each rules file as evaluated, and what each
    # evidence label refers to ({label: {(path, line or None), ...}}), for evidence links.
    sources: dict = field(default_factory=dict, repr=False)
    citations: dict = field(default_factory=dict, repr=False)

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


def matches(path: str, pattern: str, dirs: bool = True) -> bool:
    """Gitignore-style subset: *, ?, **; a leading / anchors; a bare name matches at any depth.

    As in CODEOWNERS, a pattern whose last part has no wildcard also owns everything under it
    (`docs/api` owns `docs/api/x/y.md`), while `docs/*` owns only the files directly in docs/.
    `dirs=False` turns that off, for grants such as exceptions that must name exactly what they cover.
    """
    if not isinstance(pattern, str) or not pattern.strip():
        raise PolicyError(f"empty path pattern: {pattern!r}")
    pat = pattern
    if dirs and "/" not in pat.rstrip("/"):  # a trailing slash doesn't anchor: `apps/` is any apps directory
        pat = "**/" + pat
    if pat.endswith("/"):
        pat += "**"
    if not dirs and "/" not in pat:  # exceptions: a bare name still matches at any depth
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
    if dirs and not any(ch in parts[-1] for ch in "*?"):
        regex += "(?:/.*)?"  # a directory owns its contents
    return re.fullmatch(regex, path, re.DOTALL) is not None


def _line_of(text: str, needle: str) -> int | None:
    """First line naming `needle` as a whole path: `deploy.sh` is not found in `deploy.sh.example`
    or `my-deploy.sh`; it may follow a `/` and end a sentence."""
    pattern = re.compile(r"(?<![\w.-])" + re.escape(needle) + r"(?![\w/-]|\.\w)")
    for n, line in enumerate(text.splitlines(), 1):
        if pattern.search(line):
            return n
    return None


def _plain_key(node) -> bool:
    """A key that is just a string: not a merge key (<< or !!merge), not otherwise tagged."""
    return isinstance(node, yaml.ScalarNode) and node.tag == "tag:yaml.org,2002:str" and node.value != "<<"


def _marks(node) -> dict:
    """Line of each key in the rules: and exceptions: entries, where the YAML is unambiguous.

    Used only to confirm a citation before linking it. Anything that can move a value away from
    where it is written (aliases, merge keys, a section given twice) leaves no mark for that part.
    """
    out: dict = {}
    if not isinstance(node, yaml.MappingNode):
        return out
    seen: dict[int, int] = {}

    def walk(n):
        seen[id(n)] = seen.get(id(n), 0) + 1
        if seen[id(n)] > 1:
            return  # an alias: the same node appears again
        if isinstance(n, yaml.MappingNode):
            for k, v in n.value:
                walk(k)
                walk(v)
        elif isinstance(n, yaml.SequenceNode):
            for v in n.value:
                walk(v)

    walk(node)
    if not all(_plain_key(k) for k, _ in node.value):
        return out  # a merge (<< or !!merge) or other tagged key at the top level
    keys = [k.value for k, _ in node.value]
    for key, value in node.value:
        if key.value not in ("rules", "exceptions") or keys.count(key.value) != 1:
            continue
        if not isinstance(value, yaml.SequenceNode) or seen[id(value)] != 1:
            continue
        for i, item in enumerate(value.value):
            if not isinstance(item, yaml.MappingNode) or seen[id(item)] != 1:
                continue
            if not all(_plain_key(k) for k, _ in item.value):
                continue  # a merge (<< or !!merge) or other tagged key in this entry
            names = [k.value for k, _ in item.value]
            for k, v in item.value:
                if seen[id(k)] == 1 and seen[id(v)] == 1 and names.count(k.value) == 1:
                    out[(key.value, i, k.value)] = k.start_mark.line + 1
    return out


_OWNER = re.compile(r"@[\w.-]+(/[\w.-]+)?(\[bot\])?|[^@\s]+@[^@\s]+\.[^@\s]+")


def _codeowners_line(line: str) -> tuple[str, list[str]] | None:
    """(pattern, owners) for a valid line. Lines GitHub would skip as invalid are skipped here too:
    negation (!), character ranges ([ ]), *** and owners that aren't @user, @org/team or an email."""
    tokens = re.findall(r"(?:\\.|\S)+", re.split(r"(?<!\\)#", line, maxsplit=1)[0])
    if not tokens:
        return None
    pattern, owners = tokens[0].replace("\\ ", " "), tokens[1:]
    if tokens[0].startswith("\\#") or pattern.startswith("!") or "[" in pattern or "]" in pattern or "***" in pattern:
        return None
    if not all(_OWNER.fullmatch(o) for o in owners):
        return None
    return pattern, owners


def _path(value, what: str, pattern: bool = False) -> str:
    """A repository-relative path or pattern in canonical form, else PolicyError. Patterns may
    start with / (anchor) and end with / (directory); changed files may do neither."""
    if not isinstance(value, str) or not value.strip() or "\0" in value or (pattern and value != value.strip()):
        raise PolicyError(f"{what} {value!r} isn't a valid path")
    body = value.lstrip("/") if pattern else value
    body = body[:-1] if pattern and body.endswith("/") else body
    parts = body.split("/")
    if (not pattern and value.startswith("/")) or value.startswith("//") or any(p in ("", ".", "..") for p in parts):
        raise PolicyError(f"{what} {value!r} isn't a valid path")
    return value


def _globs(value, what: str) -> list[str]:
    if not isinstance(value, list) or not value:
        raise PolicyError(f"{what} must be a list of path patterns")
    return [_path(g, what, pattern=True) for g in value]
    return value


_RULE_KEYS = {"name", "paths", "owner", "runbook", "forbid", "reason"}
_EXCEPTION_KEYS = {"rule", "paths", "approved_by", "expires", "reason"}


def _plain_yaml(node, seen: set | None = None) -> None:
    """Only plain YAML: no aliases (so no shared or recursive values), no merge keys (<<), no
    custom tags, and no key twice in one mapping. YAML would otherwise keep one of two conflicting
    values, which could silently drop a freeze; refuse instead."""
    seen = set() if seen is None else seen
    if id(node) in seen:
        raise PolicyError(f"{POLICY} uses a YAML alias; write each value out")
    seen.add(id(node))
    if isinstance(node, yaml.MappingNode):
        keys = []
        for k, v in node.value:
            if not _plain_key(k):
                raise PolicyError(f"{POLICY} uses a YAML merge key or tagged key; write each value out")
            keys.append(k.value)
            _plain_yaml(k, seen)
            _plain_yaml(v, seen)
        if len(keys) != len(set(keys)):
            raise PolicyError(f"a key appears twice in the same section of {POLICY}")
    elif isinstance(node, yaml.SequenceNode):
        for v in node.value:
            _plain_yaml(v, seen)
    elif node.tag.startswith("!"):
        raise PolicyError(f"{POLICY} uses a custom YAML tag")


def _section(policy: dict, key: str, kind: type):
    value = policy.get(key)
    if value is None:
        return kind()
    if not isinstance(value, kind):
        raise PolicyError(f"{key}: must be a {'mapping' if kind is dict else 'list'}")
    return value


def _validate(policy: dict, node) -> None:
    """Reject any malformed or ambiguous part of the policy before it is used, so nothing is
    silently skipped or overridden. Only the documented shape is accepted."""
    _plain_yaml(node)
    teams = _section(policy, "teams", dict)
    names = [handle(t) for t in teams]
    if len(names) != len(set(names)):
        raise PolicyError("the same team is declared twice under teams:")
    for people in teams.values():
        if not isinstance(people, list):
            raise PolicyError("teams: must map each team to a list of people")
        [handle(p) for p in people]
    [handle(a) for a in _section(policy, "agents", list)]
    for name, globs in _section(policy, "actions", dict).items():
        if not isinstance(name, str):
            raise PolicyError("actions: names must be text")
        [matches("x", g) for g in _globs(globs, f"actions: {name}")]
    if "rules" in policy:
        rules = policy["rules"]
        if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
            raise PolicyError("rules: must be a list of rules")
        seen = set()
        for rule in rules:
            if set(rule) - _RULE_KEYS:
                raise PolicyError(f"unknown rule keys: {sorted(map(str, set(rule) - _RULE_KEYS))}")
            if not isinstance(rule.get("name"), str) or not rule["name"].strip():
                raise PolicyError("every rule needs a name and a paths: list")
            if rule["name"] in seen:
                raise PolicyError(f"two rules are named {rule['name']!r}")
            seen.add(rule["name"])
            [matches("x", g) for g in _globs(rule.get("paths"), f"rule {rule['name']!r} paths:")]
            if rule.get("owner") is not None:
                handle(rule["owner"])
            if "runbook" in rule:
                _path(rule["runbook"], f"rule {rule['name']!r} runbook:")
            if "reason" in rule and not (isinstance(rule["reason"], str) and rule["reason"].strip()):
                raise PolicyError(f"rule {rule['name']!r} reason: must be text")
            if "forbid" in rule and not isinstance(rule["forbid"], bool):
                raise PolicyError(f"rule {rule['name']!r} forbid: must be true or false")
            if rule.get("forbid") and (rule.get("owner") is not None or "runbook" in rule):
                raise PolicyError(f"rule {rule['name']!r} is a freeze (forbid: true), so it can't also name an "
                                  "owner or runbook; write a separate rule")
    exceptions = _section(policy, "exceptions", list)
    if not all(isinstance(e, dict) for e in exceptions):
        raise PolicyError("exceptions: must be a list of exceptions")
    for exc in exceptions:
        if set(exc) - _EXCEPTION_KEYS:
            raise PolicyError(f"unknown exception keys: {sorted(map(str, set(exc) - _EXCEPTION_KEYS))}")
        if not isinstance(exc.get("rule"), str):
            raise PolicyError("every exception needs the rule: it applies to")
        [matches("x", g, dirs=False) for g in _globs(exc.get("paths"), "an exception's paths:")]
        handle(exc.get("approved_by"))
        if "reason" in exc and not (isinstance(exc["reason"], str) and exc["reason"].strip()):
            raise PolicyError("an exception's reason: must be text")
        expires = exc.get("expires")
        if not isinstance(expires, (date, str)):
            raise PolicyError("an exception's expires: must be a date (YYYY-MM-DD)")
        date.fromisoformat(str(expires))


@dataclass
class Repo:
    root: Path
    policy: dict
    policy_text: str
    codeowners: list[tuple[str, list[str], str]]  # (pattern, owners, "file:line")
    sources: dict = field(default_factory=dict)  # path -> text as read
    marks: dict = field(default_factory=dict)  # (section, index, key) -> line in the policy file
    citations: dict = field(default_factory=dict)  # label -> {(path, line or None)}
    implicit: bool = False  # no rules declared: CODEOWNERS alone is the rules
    invalid_owner_lines: list = field(default_factory=list)  # (pattern, "file:line") GitHub skips

    def cite(self, path: str, line: int | None = None, confirmed: bool = True) -> str:
        """An evidence label, recorded with the exact file and line it names. A label that isn't
        confirmed is recorded without a line, so it is never linked."""
        label = f"{path}:{line}" if line else path
        self.citations.setdefault(label, set()).add((path, line if confirmed else None))
        return label

    @classmethod
    def load(cls, root: str | Path) -> "Repo":
        root = Path(root)
        policy_file = root / POLICY
        if policy_file.is_file():
            text = policy_file.read_text()
            node = yaml.compose(text, Loader=yaml.SafeLoader)
            if node is not None:
                _plain_yaml(node)
            policy = yaml.safe_load(text)
            policy = {} if policy is None else policy
            if not isinstance(policy, dict):
                raise PolicyError(f"{POLICY} must be a mapping")
            unknown = set(policy) - {"teams", "agents", "actions", "rules", "exceptions"}
            if unknown:
                raise PolicyError(f"unknown policy keys: {sorted(unknown)}")
            # No rules declared: CODEOWNERS stays the rules; teams: and agents: still apply.
            _validate(policy, yaml.compose(text, Loader=yaml.SafeLoader))
            repo = cls(root, policy, text, [], implicit="rules" not in policy)
            repo.sources[POLICY] = text
            repo.marks = _marks(yaml.compose(text, Loader=yaml.SafeLoader))
        else:
            repo = cls(root, {}, "", [], implicit=True)
        for name in CODEOWNERS_PATHS:
            f = root / name
            if f.is_file():
                owners_text = f.read_text()
                repo.sources[name] = owners_text
                for n, line in enumerate(owners_text.splitlines(), 1):
                    row = _codeowners_line(line)
                    if row:
                        repo.codeowners.append((*row, repo.cite(name, n)))
                    else:
                        tokens = re.split(r"(?<!\\)#", line, maxsplit=1)[0].split()
                        if tokens:  # an invalid line GitHub skips: never ownership, but never silent
                            repo.invalid_owner_lines.append((tokens[0], repo.cite(name, n)))
                break
        if repo.implicit and not repo.owners_file:
            raise PolicyError(f"no CODEOWNERS file and no rules: in {POLICY}; add either one "
                              "to declare who must approve which files")
        return repo

    @property
    def owners_file(self) -> str | None:
        return next((n for n in CODEOWNERS_PATHS if n in self.sources), None)

    def where(self, mark: tuple[str, int, str], *needles: str) -> str:
        """policy.yml:line of the first line containing every needle (quotes ignored).

        The label is unchanged from earlier releases. It is linkable only if that line is where the
        YAML parser placed `mark` (section, index, key), i.e. the cited line is the entry that applied.
        """
        for n, line in enumerate(self.policy_text.splitlines(), 1):
            bare = line.replace('"', "").replace("'", "")
            if all(x in bare for x in needles):
                return self.cite(POLICY, n, confirmed=self.marks.get(mark) == n)
        return self.cite(POLICY)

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

REVIEW_STATES = {"APPROVED", "CHANGES_REQUESTED", "COMMENTED", "DISMISSED", "PENDING"}


def _check_event(event) -> None:
    """The pull request's evidence in exactly the documented shape, else PolicyError."""
    if not isinstance(event, dict):
        raise PolicyError("the pull request record must be an object")
    handle(event.get("author"))
    if not _sha(event.get("head_sha")):
        raise PolicyError("the pull request's head commit is missing or malformed")
    files = event.get("files")
    if not isinstance(files, list) or not files:
        raise PolicyError("the pull request's changed files are missing")
    for f in files:
        _path(f, "changed file")
    reviews = event.get("reviews")
    if not isinstance(reviews, list):
        raise PolicyError("the pull request's review record is missing")
    for r in reviews:
        # GitHub sends commit_id null for some reviews: valid, but such an approval never counts.
        if not isinstance(r, dict) or str(r.get("state")).upper() not in REVIEW_STATES or "commit" not in r \
                or not (r["commit"] is None or _sha(r["commit"])):
            raise PolicyError("the pull request's review record has a malformed review")
        handle(r.get("user"))
    if "merged" in event and not isinstance(event["merged"], bool):
        raise PolicyError("the pull request's merged state is malformed")
    removed = event.get("removed", [])
    if not isinstance(removed, list) or not set(removed) <= set(files):
        raise PolicyError("the pull request's removed files must be among its changed files")


def _sha(value) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{7,64}", value) is not None


def approvals(event: dict, agents: set[str]) -> tuple[set[str], dict[str, str]]:
    """Valid approvers, plus a note for each approval that doesn't count and why.

    An approval counts only if it is the reviewer's latest deciding review, it approves the PR's
    current head commit, and the reviewer is neither the author nor a declared agent. As on GitHub,
    a comment-only or pending review doesn't replace an earlier approval or change request.
    """
    author = handle(event["author"])
    head = event.get("head_sha")
    latest: dict[str, dict] = {}
    for review in event.get("reviews", []):  # reviews arrive oldest first
        if str(review.get("state", "")).upper() not in ("COMMENTED", "PENDING"):
            latest[handle(review["user"])] = review
    valid, ignored = set(), {}
    for user, review in latest.items():
        if review.get("state", "").upper() != "APPROVED":
            continue
        if user == author:
            ignored[user] = "authors can't approve their own change"
        elif user in agents:
            ignored[user] = "a declared agent can't approve"
        elif not (_sha(head) and _sha(review.get("commit"))):
            ignored[user] = "the approval's commit can't be checked against the current one"
        elif review["commit"] != head and (head.startswith(review["commit"]) or review["commit"].startswith(head)):
            ignored[user] = "the approval's commit is abbreviated, so it can't be checked against the current one"
        elif review["commit"] != head:
            ignored[user] = f"approved an earlier commit ({review['commit'][:7]}), not the current one"
        else:
            valid.add(user)
    return valid, ignored


# ---------- evaluation ----------

def evaluate(root: str | Path, event: dict, *, action: str | None = None,
             today: date | None = None, merged: bool = False) -> Result:
    """Check one pull request. Any missing or malformed evidence yields UNRESOLVED.

    `merged` means the rules were read after the pull request merged (the deploy gate), so they
    include its own changes: any change to the rules files then needs review outside this check.
    """
    author = str(event.get("author", "unknown"))
    try:
        repo = Repo.load(root)
        result = _evaluate(repo, event, action, today or date.today(), merged)
        result.sources, result.citations = repo.sources, repo.citations
        return result
    except (PolicyError, KeyError, TypeError, ValueError, AttributeError, RecursionError, yaml.YAMLError,
            OSError) as exc:
        f = Finding("UNRESOLVED", "-", "Evidence", POLICY, "repo owner", f"can't evaluate: {exc}")
        return Result("UNRESOLVED", [f], author, False)


def _need(owners: list[str]) -> str:
    return " or ".join(o if _is_email(o) else handle(o) for o in owners)


def _is_email(owner: str) -> bool:
    return not owner.startswith("@") and "@" in owner


def _owner_check(repo, path, rule, owners, where, valid, ignored, out):
    """As on GitHub, an approval from any one listed owner satisfies the line. An owner whose
    people can't be known (an undeclared team, an email) leaves the result UNRESOLVED only when no
    verifiable owner approved."""
    eligible: set[str] = set()
    unknown: list[tuple[str, str]] = []
    for owner in owners:
        if _is_email(owner):
            unknown.append((owner, f"{owner} is an email, which can't be matched to a GitHub account, "
                                   "so no approval can be verified; list the person's @handle in CODEOWNERS"))
            continue
        people = repo.members(owner)
        if people is None:
            unknown.append((handle(owner), f"members of {handle(owner)} aren't declared in {POLICY} (teams:), "
                                           "so no approval can be verified"))
            continue
        eligible |= people
    signed = sorted(eligible & valid)
    if signed:
        out.append(Finding("ALLOW", path, rule, where, "-", "approved by " + ", ".join(signed)))
        return
    if unknown:
        who, why = unknown[0]
        out.append(Finding("UNRESOLVED", path, rule, where, who, why))
        return
    why = "no approval from a required owner on the current commit"
    notes = [f"{u}: {n}" for u, n in sorted(ignored.items())]
    if notes:
        why += " (ignored: " + "; ".join(notes) + ")"
    out.append(Finding("REQUIRE_REVIEW", path, rule, where, _need(owners), why))


def _one_per_team(findings: list[Finding]) -> list[Finding]:
    """Collapse the findings for one undeclared team into a single row that says how to fix it."""
    out, rows = [], {}
    for f in findings:
        if f.verdict == "UNRESOLVED" and f.why.startswith(f"members of {f.needs} aren't declared"):
            rows.setdefault(f.needs, []).append(f)
        else:
            out.append(f)
    for team, fs in rows.items():
        paths = sorted({f.path for f in fs})
        where = paths[0] if len(paths) == 1 else f"{paths[0]} (+{len(paths) - 1} more, {len(paths)} files)"
        rules = sorted({f.rule for f in fs})
        out.append(Finding("UNRESOLVED", where, "; ".join(rules), fs[0].evidence, team,
                           f"members of {team} aren't declared, so no approval can be verified; "
                           f"list them under teams: in {POLICY}"))
    return out


def _evaluate(repo: Repo, event: dict, action: str | None, today: date, merged: bool = False) -> Result:
    policy = repo.policy
    _check_event(event)
    files = event["files"]
    removed = set(event.get("removed") or [])
    agents = {handle(a) for a in policy.get("agents") or []}
    author = handle(event["author"])
    if repo.implicit:  # nobody declared the agents: no GitHub App account's approval counts
        agents |= {handle(r["user"]) for r in event["reviews"] if handle(r["user"]).endswith("[bot]")}
        agents |= {author} if author.endswith("[bot]") else set()
    valid, ignored = approvals(event, agents)

    paths = sorted(set(files))
    if action:
        actions = policy.get("actions") or {}
        globs = actions.get(action) if isinstance(actions, dict) else None
        if globs is not None:
            globs = _globs(globs, f"actions: {action}")
        if not globs:
            raise PolicyError(f"action {action!r} isn't declared under actions: in {POLICY}")
        # Rules files always count: after merge the gate reads rules that include this change.
        paths = [p for p in paths if p == POLICY or p in CODEOWNERS_PATHS or any(matches(p, g) for g in globs)]

    rules = [] if repo.implicit else policy.get("rules")
    if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
        raise PolicyError("rules: must be a list of rules")
    exceptions = policy.get("exceptions") or []
    out: list[Finding] = []

    for path in paths:
        # Changes to the rules themselves always need their owner: an agent can't rewrite its own gate.
        if merged and (path == POLICY or path in CODEOWNERS_PATHS):
            out.append(Finding("REQUIRE_REVIEW", path, "Changes to the rules (after merge)", repo.cite(path),
                               repo.policy_owner(),
                               "the rules read after merge include this change, so its approval can't be "
                               "judged by them; have the rules' owner confirm it, then deploy"))
            continue
        elif path == POLICY or path in CODEOWNERS_PATHS:
            hit = repo.codeowner(path)
            if hit:
                _owner_check(repo, path, "Changes to the rules", hit[0], hit[1], valid, ignored, out)
            else:
                out.append(Finding("UNRESOLVED", path, "Changes to the rules", repo.cite("CODEOWNERS"), "repo owner",
                                   f"{path} has no declared owner in CODEOWNERS"))
        rules_file = path == POLICY or path in CODEOWNERS_PATHS  # declared rules (a freeze) still apply

        for pattern, where in repo.invalid_owner_lines:
            try:
                covered = matches(path, pattern)
            except (PolicyError, re.error):
                covered = False
            if covered:
                out.append(Finding("UNRESOLVED", path, "Code owners", where, "CODEOWNERS owner",
                                   f"{where} would cover this file but isn't valid CODEOWNERS syntax, so GitHub "
                                   "skips it; fix the line so its owner is known"))

        if repo.implicit and rules_file:
            continue
        if repo.implicit:  # CODEOWNERS alone: each owned file needs its owner's approval
            hit = repo.codeowner(path)
            if hit:
                _owner_check(repo, path, "Code owner approval", hit[0], hit[1], valid, ignored, out)
            continue

        for r, rule in enumerate(rules):
            name = rule.get("name")
            globs = rule.get("paths")
            if not name or not isinstance(globs, list) or not all(isinstance(g, str) for g in globs):
                raise PolicyError("every rule needs a name and a paths: list")
            if not any(matches(path, g) for g in globs):
                continue
            where = repo.where(("rules", r, "name"), "name:", name)

            if rule.get("forbid"):
                live = expired = None
                for e, exc in enumerate(exceptions):
                    if exc.get("rule") != name or not any(matches(path, g, dirs=False) for g in _globs(exc.get("paths"), "an exception's paths:")):
                        continue
                    until = date.fromisoformat(str(exc["expires"]))
                    if until >= today:
                        live = (exc, until, e)
                    else:
                        expired = (exc, until, e)
                if live:
                    exc, until, e = live
                    out.append(Finding("ALLOW", path, f"{name} (sanctioned exception)",
                                       repo.where(("exceptions", e, "approved_by"), "approved_by:", exc["approved_by"]), "-",
                                       f"exception approved by {handle(exc['approved_by'])}, valid until {until}"))
                else:
                    why = rule.get("reason") or "policy forbids changes here"
                    evidence = where
                    if expired:
                        exc, until, e = expired
                        why += f"; the exception approved by {handle(exc['approved_by'])} expired on {until}"
                        evidence = repo.where(("exceptions", e, "approved_by"), "approved_by:", exc["approved_by"])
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
                if runbook in repo.sources:  # read once: every finding rests on the same text
                    text = repo.sources[runbook]
                elif doc.is_file():
                    text = repo.sources[runbook] = doc.read_text()
                else:
                    text = ""
                line = _line_of(text, path) or _line_of(text, Path(path).name)
                if runbook in removed:
                    out.append(Finding("UNRESOLVED", path, f"{name}: runbook", repo.cite(runbook), "runbook owner",
                                       f"this pull request removes or renames {runbook}, which is declared for this "
                                       "path; update the rule's runbook: or keep the file"))
                elif not line:
                    out.append(Finding("UNRESOLVED", path, f"{name}: runbook", repo.cite(runbook), "runbook owner",
                                       f"{runbook} is declared for this path but doesn't describe it"))
                elif runbook not in files:
                    hit = repo.codeowner(runbook)
                    out.append(Finding("REQUIRE_REVIEW", path, f"{name}: runbook drift", repo.cite(runbook, line),
                                       _need(hit[0]) if hit else "runbook owner",
                                       f"{runbook} describes {path} but wasn't updated; update it or have "
                                       "its owner confirm it still holds, before people and agents follow it"))

    if not out and repo.implicit:
        out.append(Finding("ALLOW", "-", "-", repo.cite(repo.owners_file), "-",
                           f"no changed file has an owner in {repo.owners_file}"))
    elif not out:
        note = f"no changed file is part of the {action!r} action" if action else "no declared rule covers these files"
        out.append(Finding("ALLOW", "-", "-", repo.cite(POLICY), "-", note))
    out = _one_per_team(out)
    verdict = max((f.verdict for f in out), key=VERDICTS.index)
    return Result(verdict, out, author, author in agents)


# ---------- evidence links ----------

_SCP = re.compile(r"git@([\w.-]+):([\w.-]+)/([\w.-]+?)(?:\.git)?/?")
_NAME = re.compile(r"[\w.-]+")
_BUDGET = 20.0  # seconds for all git calls behind one summary's links


def _git(root: Path, *args: str, deadline: float | None = None) -> bytes | None:
    timeout = 10.0 if deadline is None else min(10.0, deadline - time.monotonic())
    if timeout <= 0:
        return None
    try:
        done = subprocess.run(["git", "-C", str(root), *args], capture_output=True, timeout=timeout,
                              env={**os.environ, "GIT_NO_REPLACE_OBJECTS": "1", "GIT_LITERAL_PATHSPECS": "1"})
    except (OSError, subprocess.SubprocessError):
        return None
    return done.stdout if done.returncode == 0 else None


def _line(out: bytes | None) -> str | None:
    try:
        return out.decode("utf-8").strip() if out is not None else None
    except UnicodeDecodeError:
        return None


def _repository(remote: str | None, server: str) -> tuple[str, str] | None:
    """(owner, repo) if `remote` is a repository on `server`; anything unusual returns None."""
    if not remote:
        return None
    try:
        want = urlsplit(server)
        want_port = want.port or 443
    except ValueError:
        return None
    if want.scheme != "https" or not want.hostname or want.query or want.fragment or "@" in want.netloc:
        return None
    prefix = [p for p in want.path.split("/") if p]  # GitHub Enterprise may serve under a path
    m = _SCP.fullmatch(remote)
    if m:
        host, parts = m[1], [*prefix, m[2], m[3]]  # SSH paths never carry the web path prefix
    else:
        try:
            u = urlsplit(remote)
            port = u.port
        except ValueError:
            return None
        if u.scheme not in ("https", "ssh") or u.query or u.fragment or not u.hostname:
            return None
        if u.scheme == "https" and (port or 443) != want_port:
            return None
        host = u.hostname
        parts = [p for p in u.path.split("/") if p]
        if u.scheme == "ssh":
            parts = [*prefix, *parts]
        if parts:
            parts[-1] = parts[-1].removesuffix(".git")
    if host.lower() != want.hostname.lower() or parts[:len(prefix)] != prefix or len(parts) != len(prefix) + 2:
        return None
    owner, name = parts[len(prefix):]
    if not (_NAME.fullmatch(owner) and _NAME.fullmatch(name)) or {owner, name} & {".", ".."}:
        return None
    return owner, name


def _github_lines(blob: bytes) -> int:
    """Lines as GitHub numbers them: LF only. A file with other line breaks (bare CR, U+2028, form
    feed...) is numbered differently by Python, so it gets no links rather than wrong anchors."""
    return blob.count(b"\n") + (1 if blob and not blob.endswith(b"\n") else 0)


def _as_read(blob: bytes) -> str | None:
    """Decode committed bytes the way Path.read_text decoded the checkout's file."""
    try:
        return io.TextIOWrapper(io.BytesIO(blob)).read()
    except (UnicodeDecodeError, ValueError):
        return None


@dataclass
class Snapshot:
    """Where the rules come from, captured before they are read."""
    root: Path
    sha: str
    owner: str
    name: str
    prefix: Path  # the checkout's place inside the git repository
    web: str  # server URL
    deadline: float


def snapshot(root: str | Path, server: str = "https://github.com") -> Snapshot | None:
    """The checkout's commit and repository, taken before the rules are read, so links name the
    evaluated revision. None when either can't be established; then every citation is plain text.
    One time budget covers this and the later link verification."""
    deadline = time.monotonic() + _BUDGET
    try:
        root = Path(root).resolve()
    except (OSError, RuntimeError):  # e.g. a symlink loop
        return None
    sha = _line(_git(root, "rev-parse", "--verify", "HEAD^{commit}", deadline=deadline))
    if not (sha and re.fullmatch(r"[0-9a-f]{40}", sha)):
        return None  # SHA-256 repositories and anything unexpected
    repo = _repository(_line(_git(root, "remote", "get-url", "origin", deadline=deadline)), server)
    top = _line(_git(root, "rev-parse", "--show-toplevel", deadline=deadline))
    if not (repo and top):
        return None
    try:
        prefix = root.relative_to(Path(top).resolve())
    except ValueError:
        return None
    return Snapshot(root, sha, repo[0], repo[1], prefix, server.rstrip("/"), deadline)


def source_links(result: Result, snap: Snapshot | None) -> dict[str, str]:
    """Permalink for each displayed evidence label whose source revision is established.

    A label is linked only if it names exactly one file and line, that file was read by the
    evaluation, the line exists, and the text evaluated equals the file at the snapshot's commit,
    read from git's object store (so pathspecs, index flags, replacement objects and later checkout
    changes can't vouch for other contents). Everything else renders as plain text. This does not
    prove the commit exists on GitHub: in the recommended Actions checkout of the base branch it
    does; a local checkout with unpushed commits can yield links that don't open.
    """
    if snap is None:
        return {}
    verified: dict[str, int | None] = {}  # path -> line count if its text matches the commit
    out = {}
    for label in sorted({f.evidence for f in result.findings}):
        if time.monotonic() >= snap.deadline:
            break
        targets = result.citations.get(label, ())
        if len(targets) != 1:
            continue  # unrecorded, or the same label names different things: don't guess
        (path, line), = targets
        text = result.sources.get(path)
        if not line or text is None or Path(path).is_absolute() or ".." in Path(path).parts:
            continue
        rel = (snap.prefix / path).as_posix()
        if path not in verified:
            entry = _git(snap.root, "ls-tree", "--full-tree", "-z", snap.sha, "--", rel, deadline=snap.deadline)
            regular = bool(entry) and entry.split(b" ", 1)[0] in (b"100644", b"100755") \
                and entry.rstrip(b"\0").split(b"\t", 1)[-1] == rel.encode()
            blob = _git(snap.root, "cat-file", "blob", f"{snap.sha}:{rel}", deadline=snap.deadline) if regular else None
            verified[path] = None
            if blob is not None and _as_read(blob) == text and len(text.splitlines()) == _github_lines(blob):
                verified[path] = len(text.splitlines())
        if verified[path] and line <= verified[path]:
            out[label] = f"{snap.web}/{snap.owner}/{snap.name}/blob/{snap.sha}/{quote(rel)}#L{line}"
    return out


def _evidence(value: str, links: dict[str, str]) -> str:
    """The path:line label, linked to the exact line when the file's revision is known."""
    url = links.get(value)
    return f"[{_code(value)}]({url})" if url else _code(value)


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
    return "`" + str(value).replace("`", "'").replace("\r", " ").replace("\n", " ").replace("|", "\\|") + "`"


def markdown(result: Result, links: dict[str, str] | None = None) -> str:
    links = links or {}
    lines = [f"## {ICON[result.verdict]} Ecdotic PR Check: {LABEL[result.verdict]}", "",
             f"Author: {_code(_who(result))}", "",
             "| | File | Rule | Evidence | Needs | Why |", "|---|---|---|---|---|---|"]
    for f in _ordered(result):
        cells = [ICON[f.verdict], _code(f.path), _text(f.rule), _evidence(f.evidence, links), _text(f.needs), _text(f.why)]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def plain(result: Result) -> str:
    lines = [f"{ICON[result.verdict]} {LABEL[result.verdict].upper()}   author {_who(result)}"]
    for f in _ordered(result):
        lines.append(f"  {ICON[f.verdict]} {f.path}  [{f.rule}]")
        lines.append(f"      why:      {f.why}")
        lines.append(f"      evidence: {f.evidence}" + (f"   needs: {f.needs}" if f.needs != "-" else ""))
    return "\n".join(lines)
