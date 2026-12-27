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
from zipfile import BadZipFile

from guard import Problem, checked_id, checked_sha, escaped, find_pull, get_changes, patch_lines
from review_format import PULL_NUMBER, REVIEW_BYTES, alert_text, alert_version, file_name, other_alert_text, plain
from review_providers import MAX_FINDINGS, MAX_FINDING_TEXT
from review_providers import PROVIDERS, KINDS, SEVERITIES, ask, check_findings, configured, reservations
from review_providers import time_limit
from review_transport import CMS_OVERHEAD, GitHub, alert_certificate, alert_log, recipient, seal, unseal


MAX_INPUT = 300_000
# Public rows can repeat a file name. UTF-8 JSON uses at most six bytes
# per filename character, and the omitted entries fit inside MAX_INPUT.
REPORT_BYTES = (MAX_INPUT + MAX_FINDINGS * (6 * MAX_FINDING_TEXT + 90)
                + 4 * ((REVIEW_BYTES + CMS_OVERHEAD + 2) // 3) + 1024)
MONTHLY_BUDGET = 25_000_000  # Microdollars, separately for each provider.
PREPARE_SECONDS = 120
DELIVERY_SECONDS = 25
REPORT_WAIT_SECONDS = 1500
EARLIER_TRY = "an earlier try did not finish"
SLOT = "cbom-ai-review-slot"
RECEIPT = "cbom-ai-review-reservation"
HISTORY_DAYS = 45
WORKFLOW = ".github/workflows/ai-review.yml"
HUNK = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@")
PRIVATE = "A maintainer has something to look at privately"
REVIEW_TOOL = "cbom AI review"
CHECKED = "A maintainer checked this version"
CHANGE = "A maintainer asks for a change"
UNDELIVERED = "Review details could not be delivered"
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


def save(path, value, *, size=None):
    data = json.dumps(value, ensure_ascii=size is None, separators=(",", ":")).encode("utf-8", "backslashreplace")
    if size is not None:
        if len(data) > size:
            raise Problem("The review report was too large.")
        data = data.ljust(size)
    temp = path.with_suffix(".tmp")
    temp.write_bytes(data)
    temp.replace(path)


def moment(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def identity(pull):
    metadata = json_text([pull["title"], pull["body"], pull["changed_files"]])
    return {
        "pull": int(pull["number"]), "head": checked_sha(pull["head"]["sha"]),
        "repo": int(pull["head"]["repo"]["id"]), "base": checked_sha(pull["base"]["sha"]),
        "base_ref": pull["base"]["ref"],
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
        if not PULL_NUMBER.fullmatch(raw):
            raise Problem("A pull request number is required.")
        pull = api.get(f"pulls/{int(raw)}")
        if pull["state"] != "open" or pull["head"]["repo"] is None:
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


def empty_report(description, state="pending"):
    return {"state": state, "description": description, "findings": [],
            "private": False, "dropped": 0, "omitted": [], "omitted_count": 0}


def not_reviewed(reason):
    return empty_report(f"Not reviewed: {reason}"[:140])


def finding_fingerprint(item, sentence):
    value = json_text([item["file"], item["line"], item["kind"], sentence])
    return hashlib.sha256(value.encode("ascii")).hexdigest()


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
        private_rows.append(item | {"file": file_name(name),
                                   "sentence": plain(row["sentence"]) or PUBLIC_DESCRIPTION[row["kind"]],
                                   "fingerprint": finding_fingerprint(item, row["sentence"])})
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


def review_scope(target):
    value = json_text([target["pull"], target["base_ref"], target["base"]])
    return hashlib.sha256(value.encode("ascii")).hexdigest()


def day_at_limit(entries, pull, now):
    cutoff = now - timedelta(days=1)
    day = [number for number, _, _, _, issued in entries if moment(issued) >= cutoff]
    return len(day) >= 30 or day.count(pull) >= 3


def month_totals(history, now):
    if history["month"] == now.strftime("%Y-%m"):
        return history["totals"].copy()
    return {provider.name: 0 for provider in PROVIDERS}


def within_monthly_limit(totals, requested):
    return [name for name in requested if totals[name] + requested[name] <= MONTHLY_BUDGET]


def latest_artifact(api, name, cutoff, runs):
    repo = int(os.environ["GITHUB_REPOSITORY_ID"])
    candidates = []
    for page in api.pages("actions/artifacts", name=name):
        for item in page["artifacts"]:
            origin = item.get("workflow_run")
            if (item.get("name") != name or not isinstance(origin, dict)
                    or origin.get("head_repository_id") != repo or origin.get("head_branch") != "main"
                    or type(origin.get("id")) is not int or type(item.get("id")) is not int
                    or not isinstance(item.get("created_at"), str)):
                continue
            try:
                created = moment(item["created_at"])
            except ValueError:
                continue
            if created.tzinfo is None or created < cutoff:
                continue
            candidates.append((created, item["id"], origin["id"], item))
    for _, _, run_id, item in sorted(candidates, key=lambda candidate: candidate[:2], reverse=True):
        if run_id not in runs:
            runs[run_id] = api.get(f"actions/runs/{run_id}")
        run = runs[run_id]
        if (run["path"].split("@", 1)[0] == WORKFLOW and run["head_branch"] == "main"
                and run["event"] in ("workflow_run", "workflow_dispatch") and run["head_repository"]["id"] == repo):
            return item
    return None


def reservation_history(api, now):
    cutoff = now - timedelta(days=HISTORY_DAYS)
    runs = {}
    receipt = latest_artifact(api, RECEIPT, cutoff, runs)
    slot = latest_artifact(api, SLOT, cutoff, runs)
    if receipt is None and slot is None:
        return {"month": "", "totals": {}, "entries": []}
    if (receipt is None or slot is None or receipt["expired"] or slot["expired"]
            or receipt["workflow_run"]["id"] != slot["workflow_run"]["id"]):
        raise Problem("Reservation history unavailable.")
    record = api.artifact_json(slot, "slot.json")
    history = record["history"]
    entries, totals = history["entries"], history["totals"]
    if (not isinstance(entries, list) or not 1 <= len(entries) <= (HISTORY_DAYS + 1) * 30
            or not isinstance(totals, dict) or set(totals) != {provider.name for provider in PROVIDERS}
            or any(type(amount) is not int or not 0 <= amount <= MONTHLY_BUDGET for amount in totals.values())):
        raise Problem("Reservation history unavailable.")
    previous = None
    for number, head, scope, run_id, issued in entries:
        if not isinstance(issued, str):
            raise Problem("Reservation history unavailable.")
        stamp = moment(issued)
        if (type(number) is not int or number < 1 or type(run_id) is not int or run_id < 1
                or not isinstance(scope, str) or not re.fullmatch(r"[0-9a-f]{64}", scope)
                or stamp.utcoffset() != timedelta(0) or (previous is not None and stamp < previous)):
            raise Problem("Reservation history unavailable.")
        checked_sha(head)
        previous = stamp
    if (entries[-1][:4] != [record["pull"], record["head"], review_scope(record), slot["workflow_run"]["id"]]
            or history["month"] != previous.strftime("%Y-%m")):
        raise Problem("Reservation history unavailable.")
    return history


def reservation_run(entries, target):
    key = (target["pull"], target["head"], review_scope(target))
    return next((run for pull, head, scope, run, _ in reversed(entries) if (pull, head, scope) == key), None)


def ai_statuses(api, target):
    return scoped_statuses(api, target["head"], review_scope(target))


def scoped_statuses(api, head, scope):
    marker = "#ai-review-" + scope
    for page in api.pages(f"commits/{head}/statuses"):
        yield from (status for status in page if status["context"] == "AI review"
                    and (status.get("target_url") or "").endswith(marker))


def reviewed(status):
    return bool(status["description"]) and not status["description"].startswith("Not reviewed: ")


def status_run_prefix():
    return f"{os.environ['GITHUB_SERVER_URL']}/{os.environ['GITHUB_REPOSITORY']}/actions/runs/"


def trusted_review_status(status, scope):
    return ((status.get("creator") or {}).get("login") == "github-actions[bot]"
            and re.fullmatch(re.escape(status_run_prefix()) + r"[1-9][0-9]*#ai-review-" + re.escape(scope),
                             status.get("target_url") or "") is not None)


def settled(status, scope):
    return ((status.get("state"), status.get("description")) in (("success", CHECKED), ("failure", CHANGE))
            and trusted_review_status(status, scope))


def status_value(state, description, scope):
    return {
        "state": state, "context": "AI review", "description": description,
        "target_url": f"{status_run_prefix()}{int(os.environ['GITHUB_RUN_ID'])}#ai-review-{scope}",
    }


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
    scope = review_scope(target)
    output(external="true", head=target["head"], pull=target["pull"], scope=scope)
    if target["base_ref"] != "main":
        output(reason="not for main")
        return
    manual = os.environ.get("GITHUB_EVENT_NAME") == "workflow_dispatch"
    status = next(ai_statuses(api, target), None)
    if status and (settled(status, scope) or (not manual and reviewed(status))):
        output(duplicate="true")
        return
    now = datetime.now(timezone.utc)
    try:
        history = reservation_history(api, now)
        entries = history["entries"]
        earlier = reservation_run(entries, target)
        if earlier is not None and api.get(f"actions/runs/{earlier}").get("status") != "completed":
            output(duplicate="true")
            return
    except (Problem, KeyError, TypeError, ValueError, OSError, BadZipFile, RecursionError):
        output(reason="reservation history unavailable")
        return
    if not manual and earlier is not None:
        output(**({"duplicate": "true"} if status else {"reason": EARLIER_TRY}))
        return
    selected = [provider.name for provider in PROVIDERS if configured(provider, os.environ)]
    if not selected:
        output(reason="not set up yet")
        return
    if int(os.environ["GITHUB_RETENTION_DAYS"]) < HISTORY_DAYS:
        output(reason="review reservations need at least 45 days of retention")
        return
    if day_at_limit(entries, target["pull"], now):
        output(reason="daily review limit reached")
        return
    changes = get_changes(api, pull)
    tree = api.get(f"git/trees/{target['base']}", recursive=1)
    main = None if tree["truncated"] else {item["path"] for item in tree["tree"]}
    if not is_current(pull, api.get(f"pulls/{target['pull']}")):
        output(reason="pull request changed")
        return
    payload = make_input(pull, changes, main)
    estimate = reservations(json_text(payload), review_instructions())
    requested = {name: estimate[name] for name in selected}
    now = datetime.now(timezone.utc)
    totals = month_totals(history, now)
    allowed = within_monthly_limit(totals, requested)
    if not allowed:
        output(reason="monthly limit reached")
        return
    for name in allowed:
        totals[name] += requested[name]
    cutoff = now - timedelta(days=HISTORY_DAYS)
    entries = [entry for entry in entries if moment(entry[-1]) >= cutoff]
    entries.append([target["pull"], target["head"], scope, int(os.environ["GITHUB_RUN_ID"]), now.isoformat()])
    history = {"month": now.strftime("%Y-%m"), "totals": totals, "entries": entries}
    save(folder / "input.json", {"target": target, "payload": payload})
    save(folder / "slot.json", target | {"providers": allowed, "issued": now.isoformat(),
                                        "reservations": {name: requested[name] for name in allowed}, "history": history})
    output(send="true")


def matched_target(api):
    pull = resolve(api)
    if pull is None:
        return None
    target = identity(pull)
    if (target["head"] != os.environ["EXPECTED_HEAD"] or target["pull"] != int(os.environ["EXPECTED_PULL"])
            or review_scope(target) != os.environ["EXPECTED_SCOPE"]):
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
        boxed = seal({"target": target, "findings": details}, key["certificate"]) if answer.findings is not None else None
        save(folder / "report.json", {"target": target, "public": public, "sealed": boxed}, size=REPORT_BYTES)


def category(pull):
    return f"cbom-ai-review/{pull}/"


def sarif(findings, target):
    rules = [{"id": kind, "shortDescription": {"text": description}}
             for kind, description in PUBLIC_DESCRIPTION.items()]
    results = []
    for item in findings:
        text = alert_text(item, target["pull"], target["head"])
        signature = item.get("fingerprint") or finding_fingerprint(item, item["sentence"])
        fingerprint = json_text([target["pull"], target["head"], signature])
        results.append({
            "ruleId": item["kind"], "level": {"critical": "error", "high": "error",
                                             "medium": "warning", "low": "note"}[item["severity"]],
            "message": {"text": text},
            "partialFingerprints": {"primaryLocationLineHash": hashlib.sha256(fingerprint.encode()).hexdigest()},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": ".github/review/instructions.md"},
                                                "region": {"startLine": 1}}}],
        })
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": REVIEW_TOOL, "rules": rules}},
            "automationDetails": {"id": category(target["pull"])}, "results": results}]}


def deliver_private(api, folder):
    target = matched_target(api)
    if target is None:
        return
    private, certificate = recipient()
    save(folder / "recipient.json", {"target": target, "certificate": certificate.decode("ascii")})
    boxed = api.run_artifact(os.environ["GITHUB_RUN_ID"], artifact_name("report"), "report.json",
                             wait=REPORT_WAIT_SECONDS, interval=30)
    if boxed is None or boxed["target"] != target:
        raise Problem("The private review did not finish.")
    if not reviewed(boxed["public"]):
        return
    data = unseal(boxed["sealed"], private) if boxed["sealed"] else {"target": target, "findings": []}
    if data["target"] != target or matched_target(api) != target:
        raise Problem("The pull request changed.")
    rows = data["findings"]
    findings = check_findings({"findings": [{key: value for key, value in row.items() if key != "fingerprint"}
                                          for row in rows]})
    for item, raw in zip(findings, rows, strict=True):
        if "fingerprint" in raw:
            if not re.fullmatch(r"[a-f0-9]{64}", raw["fingerprint"]):
                raise Problem("The review fingerprint was invalid.")
            item["fingerprint"] = raw["fingerprint"]
    upload_review(api, target, findings)


def upload_review(api, target, findings):
    report = sarif(findings, target)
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


def requested_target():
    raw_pull = os.environ["REQUESTED_PULL"]
    if (os.environ["GITHUB_EVENT_NAME"] != "workflow_dispatch" or os.environ["GITHUB_REF"] != "refs/heads/main"
            or os.environ["GITHUB_REPOSITORY"] != "oyzuai/cbom" or not PULL_NUMBER.fullmatch(raw_pull)):
        raise Problem("The review request was invalid.")
    return int(raw_pull), checked_sha(os.environ["REQUESTED_HEAD"].lower())


def pull_version(api, pull_number):
    pull = api.get(f"pulls/{pull_number}")
    if pull["number"] != pull_number:
        raise Problem("The pull request did not match.")
    return pull


def in_alert_category(instance, pull):
    # The API can return the SARIF category without its trailing delimiter.
    return (instance.get("category") in (category(pull), category(pull)[:-1])
            and instance.get("ref") == "refs/heads/main" and instance.get("state") == "open")


def alert_message(instance):
    return (instance.get("message") or {}).get("text") or ""


def category_alerts(api, pull):
    for page in api.pages("code-scanning/alerts", state="open", tool_name=REVIEW_TOOL, ref="refs/heads/main"):
        for alert in page:
            instance = alert.get("most_recent_instance") or {}
            if (alert.get("state") == "open" and (alert.get("tool") or {}).get("name") == REVIEW_TOOL
                    and in_alert_category(instance, pull)):
                yield checked_id(alert["number"]), alert_message(instance)


def show_alerts(api):
    pull, head = requested_target()
    if os.environ["REQUESTED_ANSWER"] != "show":
        raise Problem("The review request was invalid.")
    version = pull_version(api, pull)
    if version["head"]["sha"] != head and not any(commit["sha"] == head
                                                   for page in api.pages(f"pulls/{pull}/commits") for commit in page):
        raise Problem("The pull request did not contain that version.")
    certificate = alert_certificate(os.environ["REQUESTED_CERTIFICATE"])
    alerts, other = [], []
    for text in dict(category_alerts(api, pull)).values():
        version = alert_version(text, pull)
        if version == head:
            alerts.append(text)
        else:
            other.append(other_alert_text(text, version))
    sys.stdout.write(alert_log(pull, head, alerts, certificate, other=other))


def settlement_target(api, pull, head, *, fixed):
    version = pull_version(api, pull)
    if version["head"]["sha"] != head or version["base"]["ref"] != "main":
        raise Problem("The pull request did not match.")
    if fixed:
        eligible = version["state"] == "closed" and version["merged"] is True
    else:
        eligible = version["state"] == "open" and version["head"]["repo"] is not None
    if not eligible:
        raise Problem("The pull request did not match.")
    return {"pull": pull, "head": head, "base_ref": "main", "base": checked_sha(version["base"]["sha"])}


def settle_review(api):
    pull, head = requested_target()
    answer = os.environ["REQUESTED_ANSWER"]
    if answer not in ("clear", "tracked", "change", "fixed"):
        raise Problem("The review request was invalid.")
    target = settlement_target(api, pull, head, fixed=answer == "fixed")

    def recheck():
        if settlement_target(api, pull, head, fixed=answer == "fixed") != target:
            raise Problem("The pull request changed.")

    if answer == "fixed":
        recheck()
        upload_review(api, target, [])
        return

    scope = review_scope(target)
    status = next(ai_statuses(api, target), None)
    if status is None or not reviewed(status) or not trusted_review_status(status, scope):
        raise Problem("The review was not finished.")
    if answer != "change" and status["description"] == UNDELIVERED:
        raise Problem("The review has findings that nobody could read.")
    if answer == "clear":
        alerts = dict(category_alerts(api, pull))
        if any(alert_version(text, pull) != head for text in alerts.values()):
            raise Problem("The review has alerts of another version.")
        numbers = []
        for number in sorted(alerts):
            # Dismissal applies to the whole alert across all of its configurations.
            instances = [item for page in api.pages(f"code-scanning/alerts/{number}/instances")
                         for item in page if item.get("state") == "open"]
            matching = [item for item in instances if in_alert_category(item, pull)]
            if any(alert_version(alert_message(item), pull) != head for item in matching):
                raise Problem("The review has alerts of another version.")
            if matching and len(matching) == len(instances):
                numbers.append(number)
        for number in numbers:
            recheck()
            api.patch(f"code-scanning/alerts/{number}", {
                "state": "dismissed", "dismissed_reason": "false positive",
                "dismissed_comment": CHECKED + ".",
            })
    recheck()
    api.post(f"statuses/{head}", status_value("failure", CHANGE, scope) if answer == "change"
             else status_value("success", CHECKED, scope))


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
            if reviewed(result) and os.environ.get("PRIVATE_RESULT") != "success":
                state = "failure" if result["state"] == "failure" else "pending"
                result = empty_report(UNDELIVERED, state)
        show(summary, result)
    except (Problem, KeyError, TypeError, ValueError, OSError):
        result = not_reviewed("the review result could not be read")
        summary = StringIO()
        show(summary, result)
    return result, summary


def publish(api, folder):
    reserved = os.environ.get("RESERVED") == "true"
    read_reason = os.environ.get("READ_REASON", "")
    if os.environ.get("READ_RESULT") == "cancelled" and not os.environ.get("EXPECTED_HEAD"):
        pull = resolve(api)
        if pull is None:
            return
        target = identity(pull)
        read_reason = "not for main" if target["base_ref"] != "main" else "review could not start"
        if next(ai_statuses(api, target), None) is not None or not is_current(pull, api.get(f"pulls/{target['pull']}")):
            return
    else:
        target = status_target(api, reserved)
    if target is None and not reserved:
        return
    reason = read_reason or "review did not finish"
    result, summary = status_report(api, target if not read_reason else None, reason)
    head = target["head"] if target is not None else checked_sha(os.environ["EXPECTED_HEAD"])
    scope = review_scope(target) if target is not None else os.environ["EXPECTED_SCOPE"]
    existing = next(scoped_statuses(api, head, scope), None)
    has_settlement = existing is not None and settled(existing, scope)
    if has_settlement and (result["state"] == "success" or not reviewed(result)):
        return
    if reason == EARLIER_TRY and target is not None:
        history = reservation_history(api, datetime.now(timezone.utc))
        earlier = reservation_run(history["entries"], target)
        if earlier is None or api.get(f"actions/runs/{earlier}").get("status") != "completed":
            return
    if not reserved and target is not None and next(ai_statuses(api, target), None) is not None:
        return
    if os.environ.get("EXPECTED_HEAD") and (target is None or status_target(api, reserved) != target):
        if not reserved or has_settlement:
            return
        current = api.get(f"pulls/{int(os.environ['EXPECTED_PULL'])}")
        if (current["state"] == "open" and current["head"]["sha"] == head
                and current["head"]["repo"] is not None and review_scope(identity(current)) != scope):
            return
        result, summary = status_report(api, None, "pull request changed")
    api.post(f"statuses/{head}", status_value(result["state"], result["description"], scope))
    if reviewed(result) and result["description"] != UNDELIVERED:
        # "Reviewed in part" doesn't say which of the two it was. Only the numbers go into the log.
        print(f"Left out: {int(result['omitted_count'])}. Dropped as outside the change: {int(result['dropped'])}.")
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as file:
        file.write(summary.getvalue())


def main(stage):
    if stage in ("settle", "show"):
        try:
            api = GitHub(os.environ["GITHUB_API_URL"], os.environ["GITHUB_REPOSITORY"], os.environ["GITHUB_TOKEN"])
            (show_alerts if stage == "show" else settle_review)(api)
        except Exception as error:
            if stage == "show":
                print("The AI review alerts could not be shown.", file=sys.stderr)
            else:
                # A problem's own words are fixed. Anything else can hold private text.
                reason = str(error) if isinstance(error, Problem) else ""
                print(f"The AI review could not be settled. {reason}".rstrip(), file=sys.stderr)
            return 1
        return 0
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
