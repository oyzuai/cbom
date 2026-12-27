#!/usr/bin/env python3
"""Asks of a pull request from outside what CONTRIBUTING.md asks of it: that a person sends
it, stands behind each commit (the DCO) and says what AI had to do with it.

It reads the event that GitHub hands to a workflow, and the commits of the checkout. What
comes from inside is not asked: only who may write here can push a branch to this
repository, and that is us, Dependabot and the release watch.
"""

import json
import os
import re
import subprocess
import sys

AI_USE = ("no ai wrote any part of this change", "ai helped")
PROMISES = (
    "i have read every line of this change",
    "i ran the checks in contributing.md",
    "i wrote this description",
    "every commit is signed off by me",
)
# Tools, and not people: Claude is a name that people have too.
TOOL = re.compile(
    r"@(anthropic|openai|cursor)\.com\b|\[bot\]|\bcopilot\b|\bchatgpt\b|\bcodex\b|\bgemini\b|\bdevin ai\b"
    r"|\bcursor (agent|ai)\b|\bclaude (code|opus|sonnet|haiku|fable)\b|\bgpt-?\d",
    re.IGNORECASE,
)
SIGNED = re.compile(r"^Signed-off-by:\s*(.+?)\s*<([^<>\s]+)>\s*$", re.IGNORECASE | re.MULTILINE)
FIX = """How to sign off: `git commit --amend --signoff --no-edit` for the last commit, or
`git rebase --signoff BASE` for all of them, and then `git push --force-with-lease`. The
name and the address have to be those of the commit's author (`git config user.name` and
`git config user.email`)."""


def boxes(body, heading):
    """Of the part under this heading, each box with whether it is ticked, and its text."""
    body = re.sub(r"<!--.*?-->", "", body, flags=re.DOTALL).replace("\r", "")
    part = re.search(rf"^##\s+{re.escape(heading)}\s*$(.*?)(?=^##\s|\Z)", body, re.DOTALL | re.MULTILINE | re.IGNORECASE)
    if not part:
        return None
    found = re.split(r"^\s*[-*]\s+\[([ xX])\]\s*", part[1], flags=re.MULTILINE)
    return [(tick != " ", text.strip()) for tick, text in zip(found[1::2], found[2::2])]


def about_text(body):
    use = boxes(body, "AI use")
    if use is None:
        yield 'The part "## AI use" of the form is missing from the description.'
    else:
        ticked = [text for tick, text in use if tick and text.lower().startswith(AI_USE)]
        if len(ticked) != 1:
            yield 'Under "AI use", tick exactly one of the two boxes.'
        elif ticked[0].lower().startswith(AI_USE[1]) and not re.search(r"\w", ticked[0].partition(":")[2]):
            yield 'Under "AI use", write which tool it was and what it did.'
    promises = boxes(body, "Before you send it")
    if promises is None:
        yield 'The part "## Before you send it" of the form is missing from the description.'
        return
    ticked = [text.lower() for tick, text in promises if tick]
    for promise in PROMISES:
        if not any(text.startswith(promise) for text in ticked):
            yield f'Under "Before you send it", this box isn\'t ticked: "{promise}…".'


def about_commit(commit, name, email, message):
    lines = SIGNED.findall(message)
    if TOOL.search(f"{name} <{email}>"):
        yield f"{commit[:12]} has a tool as its author. The author is the person who answers for it."
    elif any(TOOL.search(f"{by} <{address}>") for by, address in lines):
        yield f"{commit[:12]} is signed off by a tool. Only a person can sign off."
    elif (name.casefold(), email.casefold()) not in [(by.casefold(), address.casefold()) for by, address in lines]:
        yield f"{commit[:12]} isn't signed off by its author, {name}."


def commits(base, head):
    # A merge of main into the branch adds nothing of its own, and what is ours already isn't asked.
    text = subprocess.run(
        ["git", "log", "--no-merges", "--format=%H%x00%an%x00%ae%x00%B%x00%x00", head, "--not", base, "--remotes=origin", "--"],
        check=True, stdout=subprocess.PIPE, text=True, errors="replace",
    ).stdout  # fmt: skip
    for part in text.split("\0\0\n"):
        if part.strip("\0\n"):
            yield part.split("\0", 3)


def problems(event):
    pull = event["pull_request"]
    if (pull["head"]["repo"] or {}).get("full_name") == event["repository"]["full_name"]:
        return []
    found = []
    if pull["user"]["type"] != "User":
        found.append("A person has to send a pull request, not an app.")
    found += about_text(pull["body"] or "")
    unsigned = [line for commit in commits(pull["base"]["sha"], pull["head"]["sha"]) for line in about_commit(*commit)]
    return found + unsigned + ([FIX] if unsigned else [])


def plain(problem):
    """On one line, and without signs that the runner or a terminal could take for orders."""
    return re.sub(r"[^\w .,:;'\"`…@<>()#/-]", "?", " ".join(problem.split()))


def main():
    with open(os.environ["GITHUB_EVENT_PATH"], encoding="utf-8") as file:
        found = problems(json.load(file))
    for problem in found:
        print(plain(problem))
    if found:
        sys.exit("\nSee CONTRIBUTING.md. Editing the description or pushing again starts this check anew.")
    print("Nothing is missing.")


if __name__ == "__main__":
    main()
