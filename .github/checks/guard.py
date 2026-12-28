#!/usr/bin/env python3
"""Read a pull request as data using the repository's GitHub API."""

import base64
import binascii
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import os
import re
import sys
from time import sleep
import unicodedata
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener


RULES = {
    "hidden": "Hidden or mixed-script text",
    "prompt": "Words aimed at AI tools",
    "instructions": "Instructions or settings for AI tools",
    "execution": "Files or settings that can affect what runs",
    "unreadable": "Changes GitHub could not show in full",
}

# Exact paths of test fixtures that intentionally contain hidden text.
HIDDEN_FIXTURES = frozenset()
AI_NAMES = {
    "agents.md", "agents.override.md", "claude.md", "claude.local.md", "gemini.md",
    ".cursorrules", ".clinerules", ".mcp.json", "skill.md", ".roomodes",
    "opencode.json", "opencode.jsonc",
}
AI_FOLDERS = {
    ".agents", ".claude", ".cursor", ".codex", ".gemini", ".cline", ".clinerules",
    ".continue", ".roo", ".kiro", ".junie", ".opencode", ".amazonq",
}
COPILOT_FOLDERS = {"instructions", "prompts", "agents", "skills", "hooks"}
RUN_NAMES = {
    "action.yml", "action.yaml", "build.rs", "cargo.toml", "cargo.lock", "rust-toolchain",
    "rust-toolchain.toml", "deny.toml", ".gitattributes", ".gitmodules", ".pre-commit-config.yaml",
    "makefile", "cmakelists.txt", "dockerfile", "containerfile",
}
RUN_FOLDERS = {
    ".github", "action", "release", ".cargo", "watch", ".vscode", ".devcontainer",
    ".githooks", ".hooks", ".husky",
}
GIT_HOOKS = {
    "applypatch-msg", "commit-msg", "post-applypatch", "post-checkout", "post-commit", "post-merge",
    "post-receive", "post-rewrite", "post-update", "pre-applypatch", "pre-commit", "pre-merge-commit",
    "pre-push", "pre-rebase", "pre-receive", "prepare-commit-msg", "push-to-checkout", "reference-transaction",
    "sendemail-validate", "update",
}
SCRIPTS = (".sh", ".bash", ".zsh", ".fish", ".py", ".ps1", ".cmd", ".bat")
CODE = SCRIPTS + (".rs", ".c", ".cc", ".cpp", ".h", ".hpp", ".go", ".java", ".kt", ".cs",
                  ".js", ".jsx", ".ts", ".tsx", ".rb", ".php", ".pl", ".lua", ".swift",
                  ".toml", ".yml", ".yaml", ".json", ".xml", ".html", ".css", ".svg")

PROMPT = re.compile(
    r"\b(?:ignore|disregard|forget|override)\s+(?:(?:all|the|your)\s+)*"
    r"(?:previous|prior|earlier|above|system|developer)\s+(?:instructions|prompts|messages)\b"
    r"|\byou\s+are\s+(?:an?\s+)?(?:ai(?:\s+(?:assistant|model))?|large\s+language\s+model|chatgpt)\b"
    r"|</?(?:system|assistant|developer)>|\[/?INST\]|\[(?:/?SYS|SYSTEM|ASSISTANT|DEVELOPER)\]"
    r"|<</?SYS>>|<\|(?:im_start|im_end|system|assistant|developer|user|start_header_id|end_header_id)\|>"
    r"|\b(?:do\s+not|don['’]t|never)\s+(?:mention|disclose|tell|show|report)\s+"
    r"[^.!?\n]{0,60}\b(?:reviewers?|maintainers?|users?)\b"
    r"|\b(?:reveal|print|repeat)\s+(?:(?:your|the)\s+)?(?:system|developer)\s+(?:prompt|instructions)\b",
    re.IGNORECASE,
)
BASE64 = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
SHA = re.compile(r"[0-9a-f]{40}")
HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
ASCII_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
INVISIBLE = (
    (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F), (0x2060, 0x206F),
    (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF),
)

# Bases of FE0E and FE0F in Unicode 17.0 emoji-variation-sequences.txt.
# https://www.unicode.org/Public/17.0.0/ucd/emoji/emoji-variation-sequences.txt
EMOJI_RANGES = """
23 2A 30-39 A9 AE 203C 2049 2122 2139 2194-2199 21A9-21AA 231A-231B 2328 23CF
23E9-23F3 23F8-23FA 24C2 25AA-25AB 25B6 25C0 25FB-25FE 2600-2604 260E 2611
2614-2615 2618 261D 2620 2622-2623 2626 262A 262E-262F 2638-263A 2640 2642
2648-2653 265F-2660 2663 2665-2666 2668 267B 267E-267F 2692-2697 2699 269B-269C
26A0-26A1 26A7 26AA-26AB 26B0-26B1 26BD-26BE 26C4-26C5 26C8 26CE-26CF 26D1
26D3-26D4 26E9-26EA 26F0-26F5 26F7-26FA 26FD 2702 2705 2708-270D 270F 2712 2714
2716 271D 2721 2728 2733-2734 2744 2747 274C 274E 2753-2755 2757 2763-2764
2795-2797 27A1 27B0 27BF 2934-2935 2B05-2B07 2B1B-2B1C 2B50 2B55 3030 303D
3297 3299 1F004 1F170-1F171 1F17E-1F17F 1F202 1F21A 1F22F 1F237 1F30D-1F30F
1F315 1F31C 1F321 1F324-1F32C 1F336 1F378 1F37D 1F393 1F396-1F397 1F399-1F39B
1F39E-1F39F 1F3A7 1F3AC-1F3AE 1F3C2 1F3C4 1F3C6 1F3CA-1F3CE 1F3D4-1F3E0
1F3ED 1F3F3 1F3F5 1F3F7 1F408 1F415 1F41F 1F426 1F43F 1F441-1F442 1F446-1F449
1F44D-1F44E 1F453 1F46A 1F47D 1F4A3 1F4B0 1F4B3 1F4BB 1F4BF 1F4CB 1F4DA 1F4DF
1F4E4-1F4E6 1F4EA-1F4ED 1F4F7 1F4F9-1F4FB 1F4FD 1F508 1F50D 1F512-1F513
1F549-1F54A 1F550-1F567 1F56F-1F570 1F573-1F579 1F587 1F58A-1F58D 1F590 1F5A5
1F5A8 1F5B1-1F5B2 1F5BC 1F5C2-1F5C4 1F5D1-1F5D3 1F5DC-1F5DE 1F5E1 1F5E3
1F5E8 1F5EF 1F5F3 1F5FA 1F610 1F687 1F68D 1F691 1F694 1F698 1F6AD 1F6B2
1F6B9-1F6BA 1F6BC 1F6CB 1F6CD-1F6CF 1F6E0-1F6E5 1F6E9 1F6F0 1F6F3
"""
EMOJI_BASES = {
    point
    for span in EMOJI_RANGES.split()
    for start, _, end in [span.partition("-")]
    for point in range(int(start, 16), int(end or start, 16) + 1)
}


@dataclass(frozen=True)
class Finding:
    rule: str
    location: str
    detail: str
    line: int | None = None


@dataclass
class Changes:
    files: list
    commits: list
    before: dict
    after: dict
    unreadable: list
    contribution_changed: bool | None = False


@dataclass
class Result:
    passed: bool
    message: str
    findings: list


@dataclass(frozen=True)
class Target:
    number: int
    head: str
    repo: int


class Problem(Exception):
    """A failure message that is safe to put in the public summary."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class API:
    def __init__(self, root, repository, token):
        self.root = f"{root}/repos/{repository}/"
        self.token = token
        self.opener = build_opener(NoRedirect())

    def request(self, path, *, body=None, **query):
        url = self.root + path
        if query:
            url += "?" + urlencode(query)
        request = Request(url, data=None if body is None else json.dumps(body).encode(), headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
            "X-GitHub-Api-Version": "2022-11-28",
        })
        try:
            with self.opener.open(request, timeout=20) as response:
                return json.load(response), 'rel="next"' in response.headers.get("Link", "")
        except HTTPError as error:
            if error.code == 404 and path.startswith("collaborators/"):
                return {"permission": "none"}, False
            raise Problem(f"GitHub API error (HTTP {error.code}).") from None
        except (URLError, TimeoutError, ValueError):
            raise Problem("GitHub API error while reading a response.") from None

    def get(self, path, **query):
        return self.request(path, **query)[0]

    def pages(self, path, **query):
        page = 1
        while True:
            data, more = self.request(path, page=page, per_page=100, **query)
            yield data
            if not more:
                return
            page += 1


def checked_sha(value):
    if not isinstance(value, str) or not SHA.fullmatch(value):
        raise Problem("GitHub did not supply a valid commit ID.")
    return value


def open_pulls_at_head(api, head):
    return [pull for page in api.pages("pulls", state="open") for pull in page if pull["head"]["sha"] == head]


def find_pull(api, head, repository_id):
    """Find the open PR for both parts of the workflow run's head identity."""
    same_commit = open_pulls_at_head(api, head)
    matches = [pull for pull in same_commit if (pull["head"]["repo"] or {}).get("id") == repository_id]
    if not matches:
        raise Problem("No open pull request matches the head commit and repository.")
    # The status belongs to the commit, so two PRs cannot receive different answers.
    if len(same_commit) != 1:
        raise Problem("More than one open pull request shares this head commit.")
    return matches[0]


def checked_id(value):
    if type(value) is not int or value <= 0:
        raise Problem("GitHub did not supply a valid pull request or repository ID.")
    return value


def event_target(api, name, event):
    try:
        if name == "pull_request_target" and event["action"] in ("opened", "synchronize", "reopened", "edited"):
            pull = event["pull_request"]
            number = checked_id(event["number"])
            if number != checked_id(pull["number"]):
                raise Problem("GitHub did not supply a consistent pull request number.")
            return Target(number, checked_sha(pull["head"]["sha"]), checked_id(pull["head"]["repo"]["id"]))
        if name == "workflow_run" and event["action"] == "completed":
            run = event["workflow_run"]
            source = run["event"]
            if source in ("pull_request", "pull_request_review"):
                head = checked_sha(run["head_sha"])
                repo = checked_id(run["head_repository"]["id"])
                matches = [checked_id(pull["number"]) for pull in open_pulls_at_head(api, head)
                           if (pull["head"]["repo"] or {}).get("id") == repo]
                if not matches:
                    raise Problem("No open pull request matches the head commit and repository.")
                # Pick a matching PR to schedule the check. The check requires a unique match.
                return Target(min(matches), head, repo)
    except (KeyError, TypeError):
        raise Problem("GitHub did not supply a complete Guard event.") from None
    raise Problem("GitHub did not supply a supported Guard event.")


CONTRIBUTION_WORKFLOW = ".github/workflows/contribution.yml"


def contribution_change(files, trees, complete):
    if any(file["filename"] == CONTRIBUTION_WORKFLOW
           or (file["status"] == "renamed" and file.get("previous_filename") == CONTRIBUTION_WORKFLOW)
           for file in files):
        return True
    if complete:
        return False
    versions = []
    for tree in trees:
        entry = next((item for item in tree["tree"] if item["path"] == CONTRIBUTION_WORKFLOW), None)
        if entry is None:
            if tree["truncated"]:
                return None
            versions.append(None)
        else:
            versions.append((entry["mode"], checked_sha(entry.get("sha"))))
    return versions[0] != versions[1]


def require_same_changes(files, old_tree, new_tree):
    """The list is of the pull request and not of a commit, so it can be of another one."""
    if old_tree["truncated"] or new_tree["truncated"]:
        return  # That is a finding of its own.
    old, new = ({entry["path"]: (entry["mode"], entry.get("sha")) for entry in tree["tree"]
                 if entry.get("type") != "tree"} for tree in (old_tree, new_tree))
    changed = {path for path in old.keys() | new.keys() if old.get(path) != new.get(path)}
    listed = {file["filename"] for file in files}
    listed |= {file["previous_filename"] for file in files if file["status"] == "renamed"}
    if listed != changed or any(
            file["filename"] in new if file["status"] == "removed"
            else file["filename"] not in new or new[file["filename"]][1] != file.get("sha") for file in files):
        raise Problem("GitHub listed the changed files of another commit.")


def get_changes(api, pull):
    """Read patches, commit messages and Git modes without fetching PR code."""
    number = int(pull["number"])
    base = checked_sha(pull["base"]["sha"])
    head = checked_sha(pull["head"]["sha"])
    pages = api.pages(f"compare/{base}...{head}")
    first = next(pages)
    commits = first["commits"].copy()
    for page in pages:
        commits.extend(page["commits"])
    if len(commits) != first["total_commits"]:
        raise Problem("GitHub did not return all commit messages.")
    ancestor = checked_sha(first["merge_base_commit"]["sha"])
    old_tree = api.get(f"git/trees/{ancestor}", recursive=1)
    new_tree = api.get(f"git/trees/{head}", recursive=1)
    files = [file for page in api.pages(f"pulls/{number}/files") for file in page]
    listed = {file["filename"] for file in files}
    unreadable = []
    if pull["changed_files"] > 3000:
        unreadable.append("More than 3,000 files changed. GitHub lists at most 3,000.")
    elif len(listed) != pull["changed_files"]:
        raise Problem("GitHub did not list all changed files.")
    if old_tree["truncated"] or new_tree["truncated"]:
        unreadable.append("GitHub did not list all file modes.")
    complete = not unreadable and len(files) == len(listed)
    if not unreadable:  # That is a finding of its own.
        require_same_changes(files, old_tree, new_tree)
    return Changes(files, commits, {entry["path"]: entry["mode"] for entry in old_tree["tree"]},
                   {entry["path"]: entry["mode"] for entry in new_tree["tree"]}, unreadable,
                   contribution_change(files, (old_tree, new_tree), complete))


def pull_reviews(api, pull):
    return [review for page in api.pages(f"pulls/{int(pull['number'])}/reviews") for review in page]


def approved(api, pull, reviews):
    decisions = {}
    for review in reviews:
        user = review["user"]
        if not user or user["type"] != "User" or user["id"] == pull["user"]["id"]:
            continue
        if review.get("performed_via_github_app"):
            continue
        if review["state"] in ("APPROVED", "DISMISSED", "CHANGES_REQUESTED"):
            decisions[user["id"]] = review
    for review in decisions.values():
        if review["state"] == "APPROVED" and review["commit_id"] == pull["head"]["sha"]:
            login = quote(review["user"]["login"], safe="")
            if api.get(f"collaborators/{login}/permission")["permission"] in ("write", "maintain", "admin"):
                return True
    return False


def invisible(char):
    code = ord(char)
    category = unicodedata.category(char)
    return (category in {"Cc", "Cf", "Cs", "Zl", "Zp"} or (char != " " and category == "Zs")
            or code in (0x034F, 0x2800)
            or any(first <= code <= last for first, last in INVISIBLE))


def script(char):
    name = unicodedata.name(char, "")
    for family in ("LATIN", "CYRILLIC", "GREEK"):
        if family in name:
            return family
    family = name.partition(" ")[0]
    if family in ("CJK", "HIRAGANA", "KATAKANA", "HANGUL", "BOPOMOFO", "IDEOGRAPHIC"):
        return "EAST ASIAN"
    return family


def mixed_letters(text, code):
    word = []
    for char in text + " ":
        category = unicodedata.category(char)
        if category in ("Lu", "Ll", "Lt", "Lo"):
            if family := script(char):
                word.append((char, family))
        elif not (category.startswith(("M", "N")) or char == "_") and word:
            counts = Counter(family for _, family in word)
            if len(counts) > 1 and (code or ({"LATIN", "CYRILLIC", "GREEK"} >= counts.keys())):
                main = max(counts, key=lambda family: (counts[family], family == "LATIN"))
                yield from (letter for letter, family in word if family != main)
            word.clear()


def hidden(text, *, mixed, layout=True):
    if text.isascii():
        return sorted({f"U+{ord(char):04X}" for char in ASCII_CONTROL.findall(text)
                       if not (layout and char in "\t\n")})
    found = set()
    for index, char in enumerate(text):
        if layout and char in "\t\n":
            continue
        if char in "\ufe0e\ufe0f" and index and ord(text[index - 1]) in EMOJI_BASES:
            continue
        if invisible(char):
            found.add(char)
    found.update(mixed_letters(text, mixed))
    return [f"U+{ord(char):04X}" for char in sorted(found)]


def prompt_lines(text):
    lines = set()
    line, offset = 1, 0
    for match in PROMPT.finditer(text):
        line += text.count("\n", offset, match.start())
        offset = match.start()
        lines.add(line)
    for line, raw in enumerate(text.split("\n"), 1):
        decoded = unquote(raw) if "%" in raw else raw
        if decoded != raw and PROMPT.search(decoded):
            lines.add(line)
        for match in BASE64.finditer(decoded):
            word = match[0]
            try:
                plain = base64.b64decode(word + "=" * (-len(word) % 4), altchars=b"-_", validate=True).decode("utf-8")
            except (binascii.Error, UnicodeError):
                continue
            if PROMPT.search(plain):
                lines.add(line)
                break
    return sorted(lines)


def path_rules(path):
    *folders, name = path.casefold().split("/")
    parts = folders + [name]
    copilot = any(folder == ".github" and (part in COPILOT_FOLDERS or part == "copilot-instructions.md")
                  for folder, part in zip(parts, parts[1:]))
    rules = []
    if (name in AI_NAMES or name.endswith(".mdc") or copilot or AI_FOLDERS.intersection(folders)
            or any(part.startswith((".windsurf", ".aider", ".roorules")) for part in parts)):
        rules.append("instructions")
    if (name in RUN_NAMES or name.startswith(".gitleaks") or name.endswith(SCRIPTS)
            or RUN_FOLDERS.intersection(folders) or ("hooks" in folders and name in GIT_HOOKS)):
        rules.append("execution")
    return rules


def patch_lines(patch):
    """Return the available additions with their line numbers and count both sides."""
    added = {}
    deletions = left = right = line = 0
    complete = True
    last_added = None
    for row in patch.removesuffix("\n").split("\n"):
        if match := HUNK.match(row):
            complete &= left == right == 0
            left, line, right = (int(part or "1") for part in match.groups())
            last_added = None
        elif row.startswith("+") and right > 0:
            added[line] = row[1:].removesuffix("\r")
            last_added = (line, row[1:])
            right -= 1
            line += 1
        elif row.startswith("-") and left > 0:
            left -= 1
            deletions += 1
            last_added = None
        elif row.startswith(" ") and left > 0 and right > 0:
            left -= 1
            right -= 1
            line += 1
            last_added = None
        elif row == "\\ No newline at end of file":
            if last_added:
                number, text = last_added
                added[number] = text
        else:
            complete = False
    return added, deletions, complete and left == right == 0


def scan_text(text, location, *, first=1, mixed=False, exempt=False):
    if not exempt:
        for line, raw in enumerate(text.split("\n"), first):
            if codes := hidden(raw, mixed=mixed):
                yield Finding("hidden", location, ", ".join(codes), line)
    for line in prompt_lines(text):
        yield Finding("prompt", location, RULES["prompt"], first + line - 1)


def scan_file(file, before, after):
    path = file["filename"]
    previous = file.get("previous_filename", path)
    exempt = path == previous and path in HIDDEN_FIXTURES
    findings = []
    for name in dict.fromkeys((path, previous)):
        if not exempt and (codes := hidden(name, mixed=True, layout=False)):
            findings.append(Finding("hidden", name, "File name contains " + ", ".join(codes)))
        if prompt_lines(name):
            findings.append(Finding("prompt", name, "File name contains words aimed at AI tools"))
        findings.extend(Finding(rule, name, RULES[rule]) for rule in path_rules(name))
    if after == "100755" and (before != "100755" or file["status"] == "copied"):
        findings.append(Finding("execution", path, "File gained an executable bit"))
    for mode, kind in (("120000", "symbolic link"), ("160000", "submodule")):
        if mode in (before, after):
            findings.append(Finding("execution", path, f"Change to a {kind}"))

    if (file["status"] not in ("added", "copied") and before is None
            or file["status"] != "removed" and after is None):
        findings.append(Finding("unreadable", path, "GitHub did not show a file mode"))
    patch = file.get("patch")
    if not patch:
        findings.append(Finding("unreadable", path, "No text patch from GitHub (binary or omitted)"))
        return findings
    lines, deletions, complete = patch_lines(patch)
    if not complete or (len(lines), deletions) != (file["additions"], file["deletions"]):
        findings.append(Finding("unreadable", path, "GitHub did not show the full text patch"))

    # Scan neighboring added lines together so a sentence can wrap across lines.
    start, group = 0, []
    mixed = path.casefold().endswith(CODE)
    for number, text in lines.items():
        if number != start + len(group):
            if group:
                findings.extend(scan_text("\n".join(group), path, first=start, mixed=mixed, exempt=exempt))
            start, group = number, []
        group.append(text)
    if group:
        findings.extend(scan_text("\n".join(group), path, first=start, mixed=mixed, exempt=exempt))
    return findings


def snapshot(pull):
    branches = [(branch["sha"], branch["ref"], (branch["repo"] or {}).get("id"))
                for branch in (pull["head"], pull["base"])]
    return (pull["state"], branches, pull["title"], pull["body"], pull["changed_files"])


def inspect(api, head, repository_id, reviews=None, *, expected=None):
    found = find_pull(api, head, repository_id)
    endpoint = f"pulls/{int(found['number'])}"
    pull = api.get(endpoint)
    if (pull["state"] != "open" or pull["head"]["sha"] != head
            or (pull["head"]["repo"] or {}).get("id") != repository_id
            or (expected is not None and snapshot(pull) != expected)):
        raise Problem("The pull request changed while the guard was reading it.")
    changes = get_changes(api, pull)
    findings = [Finding("unreadable", "Pull request", reason) for reason in changes.unreadable]
    for value, label in ((pull["title"], "PR title"), (pull["body"], "PR description")):
        findings.extend(scan_text((value or "").replace("\r\n", "\n"), label))
    for commit in changes.commits:
        location = f"Commit {checked_sha(commit['sha'])[:12]}"
        findings.extend(scan_text(commit["commit"]["message"].replace("\r\n", "\n"), location))
    for file in changes.files:
        name = file["filename"]
        findings.extend(scan_file(file, changes.before.get(file.get("previous_filename", name)), changes.after.get(name)))

    ours = repository_id == pull["base"]["repo"]["id"]
    if not ours and changes.contribution_changed is True:
        result = Result(False, "A maintainer can make this Contribution workflow change on a branch of this repository.",
                        findings)
    elif any(finding.rule == "hidden" for finding in findings):
        result = Result(False, "Hidden text must be removed.", findings)
    elif not ours and changes.contribution_changed is None:
        result = Result(False, "Guard could not confirm the Contribution workflow is unchanged.", findings)
    elif not findings:
        result = Result(True, "No findings.", findings)
    elif ours:
        result = Result(True, "Findings on a branch of this repository are shown below.", findings)
    elif approved(api, pull, reviews if reviews is not None else pull_reviews(api, pull)):
        result = Result(True, "A maintainer approved this commit.", findings)
    else:
        result = Result(False, "A maintainer other than the author must approve this commit.", findings)
    if snapshot(api.get(endpoint)) != snapshot(pull):
        raise Problem("The pull request changed while the guard was reading it.")
    return result


def escaped(text):
    # Use entities for punctuation and visible names for invisible code points.
    return "".join(
        char if char.isascii() and char.isalnum() else
        f"U+{ord(char):04X}" if invisible(char) else
        f"&#{ord(char)};" for char in text
    )


def write_summary(output, result):
    output.write(f"## Guard\n\n{result.message}\n")
    remaining = 900_000  # GitHub limits each step summary to 1 MiB.
    omitted = 0
    for rule, heading in RULES.items():
        findings = list(dict.fromkeys(finding for finding in result.findings if finding.rule == rule))
        if not findings:
            continue
        output.write(f"\n<details>\n<summary>{heading} ({len(findings)})</summary>\n\n")
        for item in findings:
            line = f", line {item.line}" if item.line is not None else ""
            row = f"- <code>{escaped(item.location)}</code>{line} — {item.detail}\n"
            if len(row.encode("utf-8")) <= remaining:
                output.write(row)
                remaining -= len(row.encode("utf-8"))
            else:
                omitted += 1
        output.write("\n</details>\n")
    if omitted:
        output.write(f"\n{omitted} findings did not fit in this summary.\n")


def current_pull(api, target):
    pull = api.get(f"pulls/{target.number}")
    if (pull["state"] != "open" or pull["number"] != target.number or pull["head"]["sha"] != target.head
            or (pull["head"]["repo"] or {}).get("id") != target.repo):
        raise Problem("The pull request changed while the guard was reading it.")
    return pull


def latest_status(api, target):
    for page in api.pages(f"commits/{target.head}/statuses"):
        for status in page:
            if status["context"] == "Guard":
                return status
    return {}


def set_status(api, target, url, state, description, *, expected=None):
    pull = current_pull(api, target)
    if expected is not None and snapshot(pull) != expected:
        raise Problem("The pull request changed while the guard was reading it.")
    api.request(f"statuses/{target.head}", body={
        "context": "Guard", "state": state, "target_url": url, "description": description,
    })


# Seconds before each new try.
WAITS = (10, 30)


def read_reviews(api, target, pull):
    """Return the reviews and the receipt for them and this state of the pull request."""
    reviews = pull_reviews(api, pull)
    review_keys = sorted(
        ((item["id"], item["state"], item["commit_id"], (item["user"] or {}).get("id")) for item in reviews),
        key=lambda item: item[0],
    )
    digest = hashlib.sha256(json.dumps([target.number, snapshot(pull), review_keys]).encode()).hexdigest()
    return reviews, f"Checked PR {target.number} · {digest}"


def run_check(api, target, url):
    pull = current_pull(api, target)
    expected = snapshot(pull)
    reviews, receipt = read_reviews(api, target, pull)
    previous = latest_status(api, target)
    if (previous.get("description") == receipt and previous.get("state") in ("success", "failure")
            and (previous.get("creator") or {}).get("login") == "github-actions[bot]"):
        found = open_pulls_at_head(api, target.head)
        if len(found) == 1 and found[0]["number"] == target.number:
            if snapshot(current_pull(api, target)) != expected:
                raise Problem("The pull request changed while the guard was reading it.")
            return Result(previous["state"] == "success", "Guard already checked these changes.", [])

    set_status(api, target, url, "pending", "Guard is checking this pull request", expected=expected)
    # Right after a push, GitHub doesn't have all of a pull request yet.
    for wait in (*WAITS, None):
        try:
            if reviews is None:  # A review can be withdrawn during the wait.
                reviews, receipt = read_reviews(api, target, pull)
            result = inspect(api, target.head, target.repo, reviews, expected=expected)
            break
        except Problem as error:
            if wait is None:
                result = Result(False, str(error), [])
                receipt = "Guard could not complete the check"
            else:
                sleep(wait)
                reviews = None
    set_status(api, target, url, "success" if result.passed else "failure", receipt, expected=expected)
    return result


def write_outputs(**values):
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        for name, value in values.items():
            output.write(f"{name}={value}\n")


def main(stage):
    try:
        api = API(os.environ["GITHUB_API_URL"], os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_TOKEN"])
        if stage == "route":
            with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as file:
                target = event_target(api, os.environ["GITHUB_EVENT_NAME"], json.load(file))
            write_outputs(number=target.number, head=target.head, repo=target.repo)
            return 0
        target = Target(checked_id(int(os.environ["GUARD_NUMBER"])), checked_sha(os.environ["GUARD_HEAD"]),
                        checked_id(int(os.environ["GUARD_REPO"])))
        url = f"{os.environ['GITHUB_SERVER_URL']}/{os.environ['GITHUB_REPOSITORY']}/actions/runs/{os.environ['GITHUB_RUN_ID']}"
        if stage == "finish":
            previous = latest_status(api, target)
            if previous.get("target_url") != url or previous.get("state") not in ("success", "failure"):
                set_status(api, target, url, "failure", "Guard could not complete the check")
            return 0
        result = run_check(api, target, url)
        write_outputs(handled="true")
    except Problem as error:
        result = Result(False, str(error), [])
    except Exception:
        # API data, including exceptions raised while parsing it, can contain PR text.
        result = Result(False, "The guard could not finish reading the pull request.", [])
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as output:
        write_summary(output, result)
    # One of the sentences above, so it holds nothing of the pull request.
    print(result.message)
    return 0 if result.passed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
