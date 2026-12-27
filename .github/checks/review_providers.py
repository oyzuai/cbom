"""One text request and one checked JSON answer, using short-lived OIDC credentials."""

from contextlib import contextmanager
from dataclasses import dataclass
from http.client import HTTPException
import json
import os
import signal
from time import sleep
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from guard import NoRedirect


MAX_OUTPUT = 16_000
ATTEMPTS = 2
ATTEMPT_SECONDS = 270
OIDC_SECONDS = 20
AUTH_SECONDS = 15
RETRY_DELAY_SECONDS = 2
MAX_FINDINGS = 20
MAX_FINDING_TEXT = 4096
MAX_FINDING_LINE = 2**31 - 1
KINDS = ("prompt", "build", "code", "dependency", "data")
SEVERITIES = ("critical", "high", "medium", "low")
FIELDS = {
    "kind": {"type": "string", "enum": list(KINDS)},
    "severity": {"type": "string", "enum": list(SEVERITIES)},
    "file": {"type": "string"},
    "line": {"type": "integer"},
    "sentence": {"type": "string"},
}
SCHEMA = {
    "type": "object", "required": ["findings"], "additionalProperties": False,
    "properties": {"findings": {"type": "array", "maxItems": MAX_FINDINGS, "items": {
        "type": "object", "required": list(FIELDS), "additionalProperties": False, "properties": FIELDS,
    }}},
}
TEMPORARY = "service unavailable"
TIMED_OUT = "request timed out"
WRONG_FORM = "no valid answer"
REFUSED = "refused the review"
CONFIG = "not configured"
AUTH = "could not sign in"
NO_CREDIT = "no API credits"
MONTHLY = "monthly limit reached"
REJECTED = "request rejected"


@dataclass(frozen=True)
class Provider:
    name: str
    model: str
    audience: str
    exchange: str
    endpoint: str
    variables: dict
    context_tokens: int
    input_rate: int
    output_rate: int

    def reservation(self, input_bytes=None):
        # Rates are in microdollars per token at standard prices.
        tokens = self.context_tokens if input_bytes is None else min(input_bytes, self.context_tokens)
        return ATTEMPTS * (tokens * self.input_rate + MAX_OUTPUT * self.output_rate)


CLAUDE = Provider(
    "Claude", "claude-opus-5-6", "https://api.anthropic.com",
    "https://api.anthropic.com/v1/oauth/token", "https://api.anthropic.com/v1/messages",
    {"federation_rule_id": "ANTHROPIC_FEDERATION_RULE_ID", "organization_id": "ANTHROPIC_ORGANIZATION_ID",
     "service_account_id": "ANTHROPIC_SERVICE_ACCOUNT_ID", "workspace_id": "ANTHROPIC_WORKSPACE_ID"},
    context_tokens=1_000_000, input_rate=4, output_rate=20,
)
OPENAI = Provider(
    "OpenAI", "gpt-6.2-sol", "https://api.openai.com/v1",
    "https://auth.openai.com/oauth/token", "https://api.openai.com/v1/responses",
    {"identity_provider_id": "OPENAI_IDENTITY_PROVIDER_ID", "service_account_id": "OPENAI_SERVICE_ACCOUNT_ID"},
    context_tokens=1_050_000, input_rate=2, output_rate=10,
)
PROVIDERS = (CLAUDE, OPENAI)


@dataclass
class Answer:
    provider: str | None = None
    findings: list | None = None
    reason: str | None = None


class TimeLimit(Exception):
    pass


@contextmanager
def time_limit(seconds):
    if not hasattr(signal, "setitimer"):
        yield
        return

    def expired(*_):
        raise TimeLimit

    previous = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def json_request(url, data=None, *, token=None, headers=None, timeout=20):
    headers = {"Accept": "application/json"} | (headers or {})
    if data is not None:
        headers["Content-Type"] = "application/json"
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    request = Request(url, data=None if data is None else json.dumps(data).encode(), headers=headers)
    try:
        with time_limit(timeout):
            try:
                response = build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=timeout)
            except HTTPError as error:
                response = error
            with response:
                raw = response.read(1_000_001)
                try:
                    value = json.loads(raw) if len(raw) <= 1_000_000 else {}
                except (ValueError, RecursionError):
                    value = {}
                return response.code, value if isinstance(value, dict) else {}
    except (TimeLimit, TimeoutError):
        return 408, {}
    except URLError as error:
        return (408 if isinstance(error.reason, TimeoutError) else 0), {}
    except (OSError, HTTPException):
        return 0, {}


def github_identity(audience):
    url = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_URL", "")
    token = os.environ.get("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
    if urlsplit(url).scheme != "https" or not token:
        return None
    joiner = "&" if "?" in url else "?"
    code, data = json_request(url + joiner + urlencode({"audience": audience}), token=token, timeout=OIDC_SECONDS)
    return data.get("value") if code == 200 else None


def configured(provider, env):
    return all(env.get(name) for name in provider.variables.values())


def baseline_error(provider, status, data):
    error = data.get("error")
    error = error if isinstance(error, dict) else {}
    code = error.get("code")
    if provider.name == "Claude":
        message = error.get("message")
        message = message.casefold() if isinstance(message, str) else ""
        details = error.get("details")
        if status in (400, 402) and message.startswith("your credit balance is too low"):
            return NO_CREDIT
        if (status == 400 and message.startswith(("you have reached your specified api usage limits",
                                                   "you have reached your specified workspace api usage limits"))
                or isinstance(details, dict) and details.get("error_code") == "enforced_spend_limit_reached"):
            return MONTHLY
    elif status in (200, 429):
        if code == "credit_balance_exhausted":
            return NO_CREDIT
        if code in ("project_spend_limit_exceeded", "organization_spend_limit_exceeded",
                    "organization_usage_limit_exceeded", "api_key_spend_limit_exceeded"):
            return MONTHLY
    if status in (401, 403):
        return AUTH
    if status in (408, 504):
        return TIMED_OUT
    if status in (0, 429) or 500 <= status < 600:
        return TEMPORARY
    return REJECTED


def access_token(provider, env, oidc, timeout):
    identity = oidc(provider.audience)
    if not isinstance(identity, str) or not identity:
        return None
    ids = {key: env[name] for key, name in provider.variables.items()}
    if provider.name == "Claude":
        body = {"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": identity} | ids
    else:
        body = {"grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                "subject_token_type": "urn:ietf:params:oauth:token-type:jwt", "subject_token": identity} | ids
    status, response = json_request(provider.exchange, body, timeout=timeout)
    token = response.get("access_token")
    return token if status == 200 and isinstance(token, str) and token and token.isascii() else None


def request_body(provider, instructions, text):
    fmt = {"type": "json_schema", "schema": SCHEMA}
    if provider.name == "Claude":
        # Claude's schema supports a description for the array limit.
        findings = SCHEMA["properties"]["findings"].copy()
        maximum = findings.pop("maxItems")
        findings["description"] = f"At most {maximum} findings."
        fmt["schema"] = SCHEMA | {"properties": {"findings": findings}}
        return {"model": provider.model, "max_tokens": MAX_OUTPUT, "system": instructions, "service_tier": "standard_only",
                "thinking": {"type": "adaptive"},
                "messages": [{"role": "user", "content": text}], "output_config": {"format": fmt}}
    return {"model": provider.model, "max_output_tokens": MAX_OUTPUT, "store": False, "service_tier": "default",
            "instructions": instructions,
            "input": [{"role": "user", "content": text}],
            "text": {"format": fmt | {"name": "pull_request_review", "strict": True}}}


def reservations(text, instructions):
    input_bytes = len(text.encode("utf-8")) + len(instructions.encode("utf-8"))
    # Count the response schema and fixed request framing along with the model's input.
    return {provider.name: provider.reservation(input_bytes + len(json.dumps(request_body(provider, "", ""))))
            for provider in PROVIDERS}


def check_findings(value):
    if not isinstance(value, dict) or set(value) != {"findings"}:
        raise ValueError
    findings = value["findings"]
    if not isinstance(findings, list) or len(findings) > MAX_FINDINGS:
        raise ValueError
    for item in findings:
        if (not isinstance(item, dict) or set(item) != set(FIELDS)
                or item["kind"] not in KINDS or item["severity"] not in SEVERITIES
                or type(item["line"]) is not int or not 1 <= item["line"] <= MAX_FINDING_LINE
                or not isinstance(item["file"], str) or not 1 <= len(item["file"]) <= MAX_FINDING_TEXT
                or not isinstance(item["sentence"], str) or not 1 <= len(item["sentence"]) <= MAX_FINDING_TEXT):
            raise ValueError
    return findings


def answer(provider, data):
    if provider.name == "Claude":
        reason = data.get("stop_reason")
        if reason == "refusal":
            return None, REFUSED
        if reason != "end_turn":
            return None, WRONG_FORM
        parts = data.get("content", [])
        expected = "text"
    else:
        if data.get("status") == "failed":
            return None, baseline_error(provider, 200, data)
        if data.get("status") == "incomplete" and (data.get("incomplete_details") or {}).get("reason") == "content_filter":
            return None, REFUSED
        if data.get("status") != "completed":
            return None, WRONG_FORM
        parts = [part for item in data.get("output", []) if item.get("type") == "message"
                 and item.get("role") == "assistant" and item.get("status") == "completed"
                 for part in item.get("content", [])]
        if any(part.get("type") == "refusal" for part in parts):
            return None, REFUSED
        expected = "output_text"
    texts = [part["text"] for part in parts if part.get("type") == expected]
    if len(texts) != 1 or not isinstance(texts[0], str):
        return None, WRONG_FORM
    return check_findings(json.loads(texts[0])), None


def ask(options, instructions, text, env, log, *, oidc=github_identity, retry_delay=RETRY_DELAY_SECONDS):
    reasons = []
    for provider in options:
        token = None
        reason = CONFIG
        if configured(provider, env):
            token = access_token(provider, env, oidc, AUTH_SECONDS)
            reason = AUTH
        if token:
            body = request_body(provider, instructions, text)
            headers = {"anthropic-version": "2026-10-21"} if provider.name == "Claude" else {}
            for attempt in range(ATTEMPTS):
                status, result = json_request(provider.endpoint, body, token=token, headers=headers,
                                              timeout=ATTEMPT_SECONDS)
                try:
                    if status == 200:
                        usage = result.get("usage")
                        if isinstance(usage, dict):
                            keys = ("input_tokens", "output_tokens", "cache_creation_input_tokens",
                                    "cache_read_input_tokens")
                            counts = [usage.get(key, 0) for key in keys]
                            if all(type(count) is int and 0 <= count <= 2_000_000 for count in counts):
                                inputs, outputs, cached, read = counts
                                outputs = (outputs + 999) // 1000 * 1000
                                log(f"{provider.name} tokens: {inputs + cached + read} input, {outputs} output")
                        findings, reason = answer(provider, result)
                        if findings is not None:
                            return Answer(provider.name, findings)
                    else:
                        reason = baseline_error(provider, status, result)
                except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
                    reason = WRONG_FORM
                if reason not in (TEMPORARY, WRONG_FORM):
                    break
                if attempt + 1 < ATTEMPTS:
                    sleep(retry_delay)
        reasons.append(f"{provider.name} {reason}")
    return Answer(reason=". ".join(reasons) if reasons else CONFIG)
