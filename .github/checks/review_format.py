"""Text and byte limits for private AI review messages."""

import json
import re
from textwrap import TextWrapper

from review_providers import KINDS, MAX_FINDINGS, MAX_FINDING_LINE, SEVERITIES


FILE_CHARS = 200
SENTENCE_CHARS = 300
LINE_CHARS = 38
MAX_PULL = 9_999_999_999
PULL_NUMBER = re.compile(rf"[1-9][0-9]{{0,{len(str(MAX_PULL)) - 1}}}")
SAFE_TEXT = re.compile(r"[^a-zA-Z0-9 _.,!?'()-]")
SAFE_FILE = re.compile(r"[^a-zA-Z0-9._/+-]")
WEB_NAME = re.compile(r"(?<![a-zA-Z0-9])(www)\.", re.IGNORECASE)
LINK = re.compile(r"(?:\b(?:https?|ftp|mailto):\S+|(?<![a-zA-Z0-9])www\.\S+|\b\S+@\S+)", re.IGNORECASE)


def trim(text, limit):
    return text if len(text) <= limit else text[:limit - 3].rstrip() + "..."


def plain(text):
    text = LINK.sub(" ", text)
    return trim(" ".join(SAFE_TEXT.sub(" ", text).split()), SENTENCE_CHARS)


def file_name(text):
    return trim(WEB_NAME.sub(r"\1?", SAFE_FILE.sub("?", text)), FILE_CHARS)


def alert_header(severity, pull, head):
    return f"{severity.title()}. PR {pull}\nHead {head[:32]}\n{head[32:]}\n"


def alert_text(item, pull, head):
    wrapper = TextWrapper(width=LINE_CHARS, drop_whitespace=False, break_on_hyphens=False)
    location = f"{file_name(item['file'])} line {item['line']}."
    lines = wrapper.wrap(location) + wrapper.wrap(plain(item["sentence"]))
    return alert_header(item["severity"], pull, head) + "\n".join(lines)


def alert_version(text, pull):
    lines = text.split("\n", 3)
    if len(lines) != 4 or not re.fullmatch(r"Head [0-9a-f]{32}", lines[1]) or not re.fullmatch(r"[0-9a-f]{8}", lines[2]):
        return None
    head = lines[1][5:] + lines[2]
    return head if any(text.startswith(alert_header(severity, pull, head)) for severity in SEVERITIES) else None


def other_alert_text(text, version):
    if (version is not None and re.fullmatch(r"[a-zA-Z0-9 _.,!?'()/+\n-]*", text)
            and all(len(line) <= LINE_CHARS for line in text.split("\n"))):
        return text
    return plain(text)


def json_bytes(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def reply_value(pull, head, alerts, other):
    return {"version": 1, "pull": pull, "head": head, "alerts": alerts, "other": other}


def alert_budget():
    # A path can use one line per chunk plus the line number. In a word-wrapped
    # sentence each pair of adjacent lines occupies more than one line's width.
    path_lines = (FILE_CHARS + LINE_CHARS - 1) // LINE_CHARS + 1
    pairs, last = divmod(SENTENCE_CHARS, LINE_CHARS + 1)
    sentence_breaks = 2 * pairs + bool(last) - 1
    header = alert_header("critical", MAX_PULL, "f" * 40)
    location = "f" * FILE_CHARS + f" line {MAX_FINDING_LINE}."
    message = header + location + "\n" * path_lines + "s" * SENTENCE_CHARS + "\n" * sentence_breaks
    return len(json_bytes(reply_value(MAX_PULL, "f" * 40, [message] * MAX_FINDINGS, [])))


MAX_TARGET = {"pull": MAX_PULL, "head": "f" * 40, "repo": 2**64 - 1,
              "base": "f" * 40, "base_ref": "main", "metadata": "f" * 64}
MAX_ROW = {"kind": max(KINDS, key=len), "severity": max(SEVERITIES, key=len), "line": MAX_FINDING_LINE,
           "file": "f" * FILE_CHARS, "sentence": "s" * SENTENCE_CHARS, "fingerprint": "f" * 64}
REVIEW_BYTES = len(json_bytes({"target": MAX_TARGET, "findings": [MAX_ROW] * MAX_FINDINGS}))
ALERT_BYTES = alert_budget()
