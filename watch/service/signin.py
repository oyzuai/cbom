#!/usr/bin/env python3
"""Signs in to GitHub as our GitHub App, for one hour at a time.

An App that can push a branch can also merge, as long as the rules of the repository let
it. So this refuses to go on where the rules in `rules/` don't keep the App away from
`main` and from every tag, or where the App can do or reach more than the watch needs.

    signin.py       tries it, with the files `app` and `key` in CREDENTIALS_DIRECTORY
"""

import base64
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

REPOSITORY = "oyzuai/cbom"
NEEDS = {"contents": "write", "pull_requests": "write", "metadata": "read"}


class Refused(Exception):
    pass


def ask(path, bearer, body=None):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(f"https://api.github.com/{path}", data)
    request.add_header("Authorization", f"Bearer {bearer}")
    request.add_header("Accept", "application/vnd.github+json")
    request.add_header("User-Agent", "release-watch")
    with urllib.request.urlopen(request, timeout=60) as answer:
        return json.load(answer)


def written(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def statement(folder):
    """What the App says to prove who it is. It holds for a few minutes."""
    app = (folder / "app").read_text().strip()
    if not re.fullmatch(r"\d{1,12}", app):
        raise Refused("the App ID has to be a number")
    now = int(time.time())
    parts = [{"alg": "RS256", "typ": "JWT"}, {"iat": now - 60, "exp": now + 300, "iss": app}]
    text = ".".join(written(json.dumps(part).encode()) for part in parts)
    call = ["openssl", "dgst", "-sha256", "-sign", str(folder / "key")]
    done = subprocess.run(call, input=text.encode(), capture_output=True, timeout=60)
    if done.returncode:
        raise Refused("the private key can't be read. Was all of it pasted?")
    return f"{text}.{written(done.stdout)}"


def sign_in(folder, write):
    """A key for an hour, which can only do what this step needs."""
    proof = statement(folder)
    try:
        here = ask(f"repos/{REPOSITORY}/installation", proof)
    except urllib.error.HTTPError as error:
        if error.code == 401:
            raise Refused("GitHub doesn't know this App ID with this private key") from None
        if error.code == 404:
            raise Refused(f"the App isn't installed on {REPOSITORY}") from None
        raise
    if here["permissions"] != NEEDS:
        raise Refused(f"the App has the permissions {here['permissions']}, and should have {NEEDS}")
    keys = f"app/installations/{int(here['id'])}/access_tokens"
    look = ask(keys, proof, {"permissions": {"metadata": "read"}})["token"]
    reached = [one["full_name"] for one in ask("installation/repositories?per_page=100", look)["repositories"]]
    if reached != [REPOSITORY]:
        raise Refused(f"the App should only be installed on {REPOSITORY}, and is on {', '.join(reached)}")
    keep_off_main(look)
    keep_off_tags(look)
    kind = "write" if write else "read"
    rights = {"contents": kind, "pull_requests": kind}
    return ask(keys, proof, {"repositories": [REPOSITORY.split("/")[1]], "permissions": rights})["token"]


def keep_off_main(key):
    """`update` is the rule that only lets those change a branch who are named in it,
    and merging a pull request is a change too."""
    rules = [rule for rule in ask(f"repos/{REPOSITORY}/rules/branches/main?per_page=100", key) if rule["type"] == "update"]
    if not rules:
        raise Refused("no rule keeps the App from changing main: it needs a ruleset with 'Restrict updates'")
    for rule in rules:
        ruleset = ask(f"repos/{REPOSITORY}/rulesets/{int(rule['ruleset_id'])}", key)
        if ruleset.get("current_user_can_bypass") == "never":
            return
    raise Refused("GitHub doesn't say that the App can never bypass the rule for main")


def keep_off_tags(key):
    """A tag can be what a release is made of."""
    for one in ask(f"repos/{REPOSITORY}/rulesets?per_page=100", key):
        if one["target"] != "tag" or one["enforcement"] != "active":
            continue
        ruleset = ask(f"repos/{REPOSITORY}/rulesets/{int(one['id'])}", key)
        names = ruleset.get("conditions", {}).get("ref_name", {})
        every = "~ALL" in names.get("include", []) and names.get("exclude") == []
        kinds = {rule["type"] for rule in ruleset.get("rules", [])}
        if every and kinds >= {"creation", "update", "deletion"} and ruleset.get("current_user_can_bypass") == "never":
            return
    raise Refused("GitHub doesn't say that a rule keeps the App from every tag")


if __name__ == "__main__":
    try:
        sign_in(Path(os.environ["CREDENTIALS_DIRECTORY"]), write=True)
    except Refused as why:
        sys.exit(f"This doesn't work yet: {why}.")
    print(f"It works. The App can open pull requests in {REPOSITORY}, and can't change main or a tag.")
