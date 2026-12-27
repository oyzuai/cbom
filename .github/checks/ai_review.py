"""Prepare, request and report a defensive review of a fork's exact head."""

import base64
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import re
import sys
from time import sleep

from guard import Problem, checked_sha, escaped, find_pull, get_changes, patch_lines
from review_providers import PROVIDERS, KINDS, SEVERITIES, ask, check_findings, configured, reservations
from review_providers import time_limit
from review_transport import GitHub, recipient, seal, unseal


MAX_INPUT = 300_000
MONTHLY_BUDGET = 25_000_000  # Microdollars, separately for each provider.
PREPARE_SECONDS = 120
DELIVERY_SECONDS = 25
REPORT_WAIT_SECONDS = 1500
EARLIER_TRY = "an earlier try did not finish"
SLOT = "cbom-ai-review-slot"
WORKFLOW = ".github/workflows/ai-review.yml"
HUNK = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")
SAFE_TEXT = re.compile(r"[^a-zA-Z0-9 .,!?'()-]")
LINK = re.compile(r"(?:\b(?:https?|ftp|mailto):\S+|\bwww\.\S+|\b\S+@\S+)", re.IGNORECASE)
PRIVATE = "A maintainer has something to look at privately"
PUBLIC_DESCRIPTION = {
    "prompt": "Check for text that tries to direct a reviewer or an AI tool.",
    "build": "Check what this change lets the build or workflow run.",
    "code": "Check the security of the added code at this line.",
    "dependency": "Check the trust and permissions of this dependency change.",
    "data": "Check how the added code handles or exposes data.",
}


def json_text(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"))


def load(path):
    return json.loads(path.read_bytes())


def save(path, value):
    temp = path.with_suffix(".tmp")
    temp.write_text(json_text(value), encoding="ascii")
    temp.replace(path)


def moment(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def identity(pull):
    metadata = json_text([pull["title"], pull["body"], pull["changed_files"]])
    return {
        "pull": int(pull["number"]), "head": checked_sha(pull["head"]["sha"]),
        "repo": int(pull["head"]["repo"]["id"]), "base": checked_sha(pull["base"]["sha"]),
        "metadata": hashlib.sha256(metadata.encode("ascii")).hexdigest(),
    }


def is_current(before, now):
    return now["state"] == "open" and now["head"]["repo"] is not None and identity(now) == identity(before)


def external(pull):
    head = pull["head"]["repo"]
    return head is not None and head["id"] != pull["base"]["repo"]["id"]


def resolve(api):
    event = load(Path(os.environ["GITHUB_EVENT_PATH"]))
    if os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch":
        raw = os.environ["REQUESTED_PULL"]
        if not re.fullmatch(r"[1-9][0-9]{0,9}", raw):
            raise Problem("A pull request number is required.")
        pull = api.get(f"pulls/{int(raw)}")
        if pull["state"] != "open" or not external(pull):
            return None
        found = find_pull(api, checked_sha(pull["head"]["sha"]), int(pull["head"]["repo"]["id"]))
        if found["number"] != pull["number"]:
            return None
    else:
        run = event["workflow_run"]
        if run.get("event") != "pull_request":
            return None
        head = checked_sha(run["head_sha"])
        repo = int(run["head_repository"]["id"])
        if repo == int(os.environ["GITHUB_REPOSITORY_ID"]):
            return None
        found = find_pull(api, head, repo)
        pull = api.get(f"pulls/{int(found['number'])}")
        if pull["state"] != "open" or not external(pull) or (pull["head"]["sha"], pull["head"]["repo"]["id"]) != (head, repo):
            return None
    return pull


def make_input(pull, changes, main_modes, *, limit=MAX_INPUT):
    """Keep complete units of JSON. Reserve space to report everything we leave out."""
    payload = {"title": "", "body": "", "commits": [], "files": [], "omitted": [], "omitted_count": 0}
    remaining = limit - len(json_text(payload)) - 20
    omission_space = min(60_000, remaining // 3)
    remaining -= omission_space

    def append(key, item):
        nonlocal remaining, omission_space
        cost = len(json_text(item)) + bool(payload[key])
        if key == "omitted" and cost <= omission_space:
            omission_space -= cost
        elif cost <= remaining:
            remaining -= cost
        else:
            return False
        payload[key].append(item)
        return True

    def omit(file, reason):
        payload["omitted_count"] += 1
        append("omitted", {"file": file, "reason": reason})

    for key in ("title", "body"):
        value = pull[key] or ""
        cost = len(json_text(value)) - 2
        if cost <= remaining:
            payload[key] = value
            remaining -= cost
        else:
            omit("PR " + key, "input limit")
    for reason in changes.unreadable:
        omit("Pull request", reason)
    for file in changes.files:
        if not file.get("patch"):
            omit(file["filename"], "binary or no patch from GitHub")
    for commit in changes.commits:
        record = {"commit": checked_sha(commit["sha"]), "message": commit["commit"]["message"]}
        if not append("commits", record):
            omit("Commit " + record["commit"][:12], "input limit")
    for file in changes.files:
        path, patch = file["filename"], file.get("patch")
        if not patch:
            continue
        added, deleted, complete = patch_lines(patch)
        complete = complete and (len(added), deleted) == (file["additions"], file["deletions"])
        if not complete:
            omit(path, "incomplete patch from GitHub")
        # Only lines in a fully added file absent from current main have public locations.
        novel = complete and main_modes is not None and path not in main_modes and file["status"] == "added"
        record = {"file": path, "patch": patch, "novel": novel}
        if file.get("previous_filename"):
            record["previous_file"] = file["previous_filename"]
        if not append("files", record):
            omit(path, "input limit")
    return payload


def diff_locations(patch):
    locations = set()
    old = new = None
    for row in patch.split("\n"):
        if hunk := HUNK.match(row):
            old, new = map(int, hunk.groups())
        elif old is not None:
            if row.startswith((" ", "+")):
                locations.add(new)
                new += 1
            if row.startswith((" ", "-")):
                locations.add(old)
                old += 1
    return locations


def plain(text):
    text = LINK.sub(" ", text)
    return " ".join(SAFE_TEXT.sub(" ", text).split())[:300].rstrip()


def empty_report(description, state="pending"):
    return {"state": state, "description": description, "findings": [],
            "private": False, "dropped": 0, "omitted": [], "omitted_count": 0}


def not_reviewed(reason):
    return empty_report(f"Not reviewed: {reason}"[:140])


def classify(payload, findings):
    files = {record["file"]: record for record in payload["files"]}
    # Cache indices only for the files the model identified.
    indexed = {}
    private_rows, public_rows, dropped = [], [], 0
    needs_private = serious = False
    for row in findings:
        record = files.get(row["file"])
        if record is None:
            dropped += 1
            continue
        name, patch = record["file"], record["patch"]
        if name not in indexed:
            indexed[name] = (diff_locations(patch), patch_lines(patch)[0].keys() if record["novel"] else set())
        location, new = indexed[name]
        line = row["line"]
        if line not in location:
            dropped += 1
            continue
        item = {"kind": row["kind"], "severity": row["severity"], "file": name, "line": line}
        private_rows.append(item | {"file": name[:400],
                                   "sentence": plain(row["sentence"]) or PUBLIC_DESCRIPTION[row["kind"]]})
        if line in new:
            public_rows.append(item)
        else:
            needs_private = True
        serious |= row["severity"] in ("critical", "high")
    partial = bool(payload["omitted_count"] or dropped)
    if needs_private:
        description = PRIVATE
    elif partial:
        description = "Reviewed in part: some changes or locations could not be checked"
    elif serious:
        description = "AI review found issues for a maintainer to check"
    else:
        description = "AI review finished with no high or critical findings"
    state = "failure" if serious else "pending" if partial or needs_private else "success"
    return {
        "state": state, "description": description, "private": needs_private,
        "findings": [] if needs_private else public_rows, "dropped": dropped,
        "omitted": payload["omitted"], "omitted_count": payload["omitted_count"],
    }, private_rows


def slot_reservation(slot, provider):
    amounts = slot.get("reservations")
    cost = amounts.get(provider.name) if isinstance(amounts, dict) else None
    maximum = provider.reservation()
    return cost if type(cost) is int and 0 < cost <= maximum else maximum


def month_start(now):
    return now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


def admission_reason(slots, pr, head, now, *, retry=False):
    if not retry and any(slot["head"] == head for slot in slots):
        return "head already reserved"
    day = [slot for slot in slots if slot["created"] >= now - timedelta(days=1)]
    if len(day) >= 30 or sum(slot["pull"] == pr for slot in day) >= 3:
        return "daily review limit reached"
    return None


def limit_slots(slots, pr, head, now, requested, *, retry=False):
    if reason := admission_reason(slots, pr, head, now, retry=retry):
        return [], reason
    month_slots = [slot for slot in slots if slot["created"] >= month_start(now)]
    available = []
    for provider in PROVIDERS:
        if provider.name not in requested:
            continue
        reserved = sum(slot_reservation(slot, provider) for slot in month_slots if provider.name in slot["providers"])
        if reserved + requested[provider.name] <= MONTHLY_BUDGET:
            available.append(provider.name)
    return (available, None) if available else ([], "monthly limit reached")


def old_slots(api, now=None):
    """Only admission artifacts made by this workflow running on main can reserve quota."""
    now = now or datetime.now(timezone.utc)
    cutoff = min(month_start(now), now - timedelta(days=1))
    repo = int(os.environ["GITHUB_REPOSITORY_ID"])
    for page in api.pages("actions/artifacts", name=SLOT):
        for item in page["artifacts"]:
            origin = item.get("workflow_run")
            if (item["name"] != SLOT or item["expired"] or not isinstance(origin, dict)
                    or origin.get("head_repository_id") != repo or origin.get("head_branch") != "main"
                    or type(origin.get("id")) is not int or not isinstance(item.get("created_at"), str)):
                continue
            try:
                created = moment(item["created_at"])
            except ValueError:
                continue
            if created.tzinfo is None or created < cutoff:
                continue
            run = api.get(f"actions/runs/{origin['id']}")
            if (run["path"].split("@", 1)[0] != WORKFLOW or run["head_branch"] != "main"
                    or run["event"] not in ("workflow_run", "workflow_dispatch")
                    or run["head_repository"]["id"] != repo):
                continue
            yield api.artifact_json(item, "slot.json") | {"created": created, "run_status": run.get("status")}


def ai_statuses(api, head):
    for page in api.pages(f"commits/{head}/statuses"):
        yield from (status for status in page if status["context"] == "AI review")


def output(**values):
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as file:
        for key, value in values.items():
            file.write(f"{key}={value}\n")


def artifact_name(name):
    return f"cbom-ai-review-{name}-{int(os.environ['GITHUB_RUN_ATTEMPT'])}"


def review_instructions():
    return (Path(__file__).resolve().parents[1] / "review/instructions.md").read_text(encoding="utf-8")


def prepare(api, folder):
    pull = resolve(api)
    if pull is None:
        return
    target = identity(pull)
    output(external="true", head=target["head"], pull=target["pull"])
    manual = os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
    slots = list(old_slots(api))
    matching = [slot for slot in slots if slot["head"] == target["head"]]
    if any(slot["run_status"] != "completed" for slot in matching):
        output(duplicate="true")
        return
    if not manual:
        statuses = list(ai_statuses(api, target["head"]))
        if matching and not statuses:
            output(reason=EARLIER_TRY)
            return
        if matching or any(status["description"] and not status["description"].startswith("Not reviewed: ")
                           for status in statuses):
            output(duplicate="true")
            return
    selected = [provider.name for provider in PROVIDERS if configured(provider, os.environ)]
    if not selected:
        output(reason="not set up yet")
        return
    if int(os.environ["GITHUB_RETENTION_DAYS"]) < 45:
        output(reason="review reservations need at least 45 days of retention")
        return
    now = datetime.now(timezone.utc)
    reason = admission_reason(slots, target["pull"], target["head"], now, retry=manual)
    if reason:
        output(reason=reason)
        return
    changes = get_changes(api, pull)
    main = None
    if pull["base"]["ref"] == "main":
        tree = api.get(f"git/trees/{target['base']}", recursive=1)
        if not tree["truncated"]:
            main = {item["path"] for item in tree["tree"]}
    if not is_current(pull, api.get(f"pulls/{target['pull']}")):
        output(reason="pull request changed")
        return
    payload = make_input(pull, changes, main)
    estimate = reservations(json_text(payload), review_instructions())
    requested = {name: estimate[name] for name in selected}
    now = datetime.now(timezone.utc)
    allowed, reason = limit_slots(slots, target["pull"], target["head"], now, requested, retry=manual)
    if reason:
        output(reason=reason)
        return
    save(folder / "input.json", {"target": target, "payload": payload})
    save(folder / "slot.json", target | {"providers": allowed, "issued": now.isoformat(),
                                        "reservations": {name: requested[name] for name in allowed}})
    output(send="true")


def matched_target(api):
    pull = resolve(api)
    if pull is None:
        return None
    target = identity(pull)
    if (target["head"] != os.environ["EXPECTED_HEAD"] or target["pull"] != int(os.environ["EXPECTED_PULL"])):
        return None
    return target


def prepare_model(api, folder):
    run_id = os.environ["GITHUB_RUN_ID"]
    target = matched_target(api)
    if target is None:
        return
    slot = api.run_artifact(run_id, SLOT, "slot.json")
    source = load(folder / "input.json")
    if (source["target"] != target or slot is None or any(slot[key] != value for key, value in target.items())
            or datetime.now(timezone.utc) - moment(slot["issued"]) > timedelta(minutes=3)):
        raise Problem("The review reservation no longer matches the pull request.")
    key = api.run_artifact(run_id, artifact_name("recipient"), "recipient.json", wait=90)
    if (key is None or key["target"] != target or matched_target(api) != target
            or datetime.now(timezone.utc) - moment(slot["issued"]) > timedelta(minutes=3)):
        raise Problem("The review recipient or pull request changed.")
    text = json_text(source["payload"])
    if len(text) > MAX_INPUT:
        raise Problem("The review input was too large.")
    options = [provider for provider in PROVIDERS if provider.name in slot["providers"]]
    instructions = review_instructions()
    estimate = reservations(text, instructions)
    if any(estimate[provider.name] > slot_reservation(slot, provider) for provider in options):
        raise Problem("The review input exceeds its reservation.")
    return target, source, key, text, options, instructions


def ask_model(api, folder):
    with time_limit(PREPARE_SECONDS):
        prepared = prepare_model(api, folder)
    if prepared is None:
        return
    target, source, key, text, options, instructions = prepared
    answer = ask(options, instructions, text, os.environ, print)
    with time_limit(DELIVERY_SECONDS):
        details = []
        if answer.findings is None:
            public = not_reviewed(answer.reason)
        else:
            public, details = classify(source["payload"], answer.findings)
        boxed = seal({"target": target, "findings": details}, key["certificate"]) if details else None
        save(folder / "report.json", {"target": target, "public": public, "sealed": boxed})


def sarif(findings, target):
    rules = [{"id": kind, "shortDescription": {"text": description}}
             for kind, description in PUBLIC_DESCRIPTION.items()]
    results = []
    for item in findings:
        text = (f"{item['severity'].title()}. PR {target['pull']}, head {target['head'][:12]}, "
                f"{plain(item['file']) or 'diff file'} line {item['line']}. {plain(item['sentence'])}")
        fingerprint = json_text([target["head"], item["file"], item["line"], item["kind"]])
        results.append({
            "ruleId": item["kind"], "level": {"critical": "error", "high": "error",
                                             "medium": "warning", "low": "note"}[item["severity"]],
            "message": {"text": text},
            "partialFingerprints": {"primaryLocationLineHash": hashlib.sha256(fingerprint.encode()).hexdigest()},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": ".github/review/instructions.md"},
                                                "region": {"startLine": 1}}}],
        })
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "cbom AI review", "rules": rules}},
            "automationDetails": {"id": f"cbom-ai-review/{target['pull']}/"}, "results": results}]}


def deliver_private(api, folder):
    target = matched_target(api)
    if target is None:
        return
    private, certificate = recipient()
    save(folder / "recipient.json", {"target": target, "certificate": certificate.decode("ascii")})
    boxed = api.run_artifact(os.environ["GITHUB_RUN_ID"], artifact_name("report"), "report.json",
                             wait=REPORT_WAIT_SECONDS)
    if boxed is None or boxed["target"] != target:
        raise Problem("The private review did not finish.")
    if not boxed["sealed"]:
        return
    data = unseal(boxed["sealed"], private)
    if data["target"] != target or matched_target(api) != target:
        raise Problem("The pull request changed.")
    report = sarif(check_findings({"findings": data["findings"]}), target)
    # A main-branch upload appears in Security. A PR-ref upload can annotate the public PR.
    uploaded = api.post("code-scanning/sarifs", {
        "commit_sha": checked_sha(os.environ["GITHUB_SHA"]), "ref": "refs/heads/main",
        "sarif": base64.b64encode(gzip.compress(json_text(report).encode())).decode(),
    })
    sarif_id = uploaded["id"]
    if not re.fullmatch(r"[a-f0-9-]{36}", sarif_id):
        raise Problem("The Code Scanning upload could not be confirmed.")
    for _ in range(10):
        state = api.get(f"code-scanning/sarifs/{sarif_id}")["processing_status"]
        if state == "complete":
            return
        if state != "pending":
            break
        sleep(3)
    raise Problem("The Code Scanning upload could not be confirmed.")


def show(summary, result):
    if (result["state"] not in ("success", "pending", "failure")
            or not re.fullmatch(r"[A-Za-z0-9 :.,'-]{1,140}", result["description"])
            or type(result["private"]) is not bool):
        raise Problem("The review status was invalid.")
    if result["private"] and (result["description"] != PRIVATE or result["findings"]):
        raise Problem("The private review status was invalid.")
    summary.write("## AI review\n\nThis is a model's opinion. It does not approve a pull request.\n\n")
    summary.write(result["description"] + ".\n")
    if result["private"]:
        return
    for item in result["findings"]:
        if (item["kind"] not in KINDS or item["severity"] not in SEVERITIES or type(item["line"]) is not int
                or item["line"] < 1 or not isinstance(item["file"], str)):
            raise Problem("The review summary was invalid.")
        summary.write(f"\n- {item['severity'].title()} in <code>{escaped(item['file'])}</code>, "
                      f"line {item['line']}. {PUBLIC_DESCRIPTION[item['kind']]}")
    if result["dropped"]:
        summary.write(f"\n\n{int(result['dropped'])} findings pointed outside the diff and were dropped.\n")
    if result["omitted_count"]:
        summary.write(f"\n\n{int(result['omitted_count'])} parts could not be reviewed.\n")
        for item in result["omitted"]:
            summary.write(f"\n- <code>{escaped(item['file'])}</code> ({plain(item['reason'])})")


def status_target(api, reserved):
    try:
        return matched_target(api)
    except Problem:
        if not reserved:
            raise
        return None


def status_report(api, target, reason):
    result = not_reviewed(reason)
    summary = StringIO()
    try:
        boxed = (api.run_artifact(os.environ["GITHUB_RUN_ID"], artifact_name("report"), "report.json")
                 if target is not None else None)
        if boxed is not None and boxed["target"] == target:
            result = boxed["public"]
            if boxed["sealed"] and os.environ.get("PRIVATE_RESULT") != "success":
                state = "failure" if result["state"] == "failure" else "pending"
                result = empty_report("Review details could not be delivered", state)
        show(summary, result)
    except (Problem, KeyError, TypeError, ValueError, OSError):
        result = not_reviewed("the review result could not be read")
        summary = StringIO()
        show(summary, result)
    return result, summary


def publish(api, folder):
    reserved = os.environ.get("RESERVED") == "true"
    target = status_target(api, reserved)
    if target is None and not reserved:
        return
    reason = os.environ.get("READ_REASON", "") or "review did not finish"
    result, summary = status_report(api, target, reason)
    head = target["head"] if target is not None else checked_sha(os.environ["EXPECTED_HEAD"])
    if reason == EARLIER_TRY:
        if (any(slot["head"] == head and slot["run_status"] != "completed" for slot in old_slots(api))
                or any(ai_statuses(api, head))):
            return
    if target is None or status_target(api, reserved) != target:
        if not reserved:
            return
        result, summary = status_report(api, None, "pull request changed")
    api.post(f"statuses/{head}", {
        "state": result["state"], "context": "AI review", "description": result["description"],
        "target_url": f"{os.environ['GITHUB_SERVER_URL']}/{os.environ['GITHUB_REPOSITORY']}/actions/runs/"
                      f"{int(os.environ['GITHUB_RUN_ID'])}",
    })
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as file:
        file.write(summary.getvalue())


def main(stage):
    api = GitHub(os.environ["GITHUB_API_URL"], os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_TOKEN"])
    folder = Path(os.environ["RUNNER_TEMP"]) / "cbom-ai-review"
    folder.mkdir(exist_ok=True)
    stages = {"read": prepare, "ask": ask_model, "private": deliver_private, "say": publish}
    try:
        stages[stage](api, folder)
    except Exception:
        # API errors and model output can include private text.
        print("The AI review stage could not finish.", file=sys.stderr)
        if stage == "private":
            (folder / "private-done").write_text("failure", encoding="ascii")
        return 1
    if stage == "private":
        (folder / "private-done").write_text("success", encoding="ascii")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
