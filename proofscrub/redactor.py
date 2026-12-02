"""Deterministic redaction engine for evidence files.

No network access, no external dependencies. Every replacement is a stable
placeholder so two occurrences of the same secret stay correlatable without
publishing the secret itself.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Pattern


@dataclass
class RedactionResult:
    text: str
    counts: dict[str, int] = field(default_factory=dict)
    fingerprints: dict[str, str] = field(default_factory=dict)

    def summary(self) -> str:
        if not self.counts:
            return "no sensitive values found"
        return ", ".join(f"{kind}={count}" for kind, count in sorted(self.counts.items()))


SENSITIVE_KEYS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "csrf",
        "csrftoken",
        "x-csrf-token",
        "x-xsrf-token",
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "apikey",
        "api_key",
        "api-key",
        "access_token",
        "refresh_token",
        "id_token",
        "token",
        "session",
        "sessionid",
        "phpsessid",
        "jwt",
        "privatekey",
        "private_key",
        "aws_secret_access_key",
        "github_token",
        "slack_token",
        "email",
        "phone",
    }
)

_NORMALIZED_SENSITIVE = frozenset(re.sub(r"[^a-z0-9]", "", key.lower()) for key in SENSITIVE_KEYS)


def is_sensitive_key(name: str) -> bool:
    """Normalize header names and JSON keys to one form before comparing.

    ``X-CSRF-Token``, ``x_csrf_token`` and ``xcsrftoken`` all collapse to the
    same token, so the same rule covers HTTP headers, form fields and JSON keys.
    """
    return re.sub(r"[^a-z0-9]", "", name.lower()) in _NORMALIZED_SENSITIVE


@dataclass(frozen=True)
class Pattern:
    kind: str
    regex: Pattern[str]


PATTERNS = (
    Pattern(
        "private_key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----.*?"
            r"-----END (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
            re.DOTALL,
        ),
    ),
    Pattern(
        "github_token",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    ),
    Pattern(
        "aws_access_key",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    Pattern(
        "slack_token",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    ),
    Pattern(
        "stripe_key",
        re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    ),
    Pattern(
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    Pattern(
        "header",
        re.compile(
            r"(?im)^(?P<name>Authorization|Proxy-Authorization|Cookie|Set-Cookie|X-CSRF-Token|X-XSRF-Token)"
            r"(?P<sep>\s*:\s*)[^\r\n]*"
        ),
    ),
    Pattern(
        # Tokens are long; requiring 20 characters keeps prose like "bearer tokens"
        # out of the net while still matching every real bearer value.
        "bearer",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*"),
    ),
    Pattern(
        "credential",
        re.compile(
            r"(?i)\b(?P<name>api[_-]?key|apikey|access[_-]?token|refresh[_-]?token|id[_-]?token|token|"
            r"client[_-]?secret|password|passwd|pwd|secret|session[_-]?id)"
            r"(?P<sep>\s*[:=]\s*)(?P<quote>[\"']?)(?P<value>[^\s\"'&,;}\]`]+)"
        ),
    ),
    Pattern(
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
)

BURP_NAME_VALUE = re.compile(
    r"(?is)(<name>\s*(?:Cookie|Authorization|Set-Cookie|Token|Password|API[-_ ]?Key)\s*</name>"
    r"\s*<value>)(.*?)(</value>)"
)


class Redactor:
    """Redact secrets from raw text or parsed JSON structures."""

    def __init__(self, salt: str = "") -> None:
        self.salt = salt
        self.counts: Counter[str] = Counter()
        self.fingerprints: dict[str, str] = {}

    def reset(self) -> None:
        self.counts.clear()
        self.fingerprints.clear()

    def placeholder(self, kind: str, raw: object) -> str:
        digest = hashlib.sha256((self.salt + str(raw)).encode("utf-8")).hexdigest()[:12]
        token = f"<REDACTED:{kind}:{digest}>"
        self.fingerprints[token] = digest
        self.counts[kind] += 1
        return token

    def redact_text(self, text: str) -> str:
        text = self._redact_burp(text)
        for pattern in PATTERNS:
            text = pattern.regex.sub(lambda m, p=pattern: self._replace(p, m), text)
        return text

    def _redact_burp(self, text: str) -> str:
        def replace(match: re.Match[str]) -> str:
            raw = match.group(2).strip()
            if not raw or raw.startswith("<REDACTED:"):
                return match.group(0)
            token = self.placeholder("burp_field", raw)
            return f"{match.group(1)}{token}{match.group(3)}"

        return BURP_NAME_VALUE.sub(replace, text)

    def _replace(self, pattern: Pattern, match: re.Match[str]) -> str:
        raw = match.group(0)
        if raw.startswith("<REDACTED:"):
            return raw
        token = self.placeholder(pattern.kind, raw)
        if "name" in match.groupdict() and "sep" in match.groupdict():
            return f"{match.group('name')}{match.group('sep')}{token}"
        if pattern.kind == "bearer":
            return f"Bearer {token}"
        return token

    def redact_value(self, value: Any, key: str | None = None) -> Any:
        if key and is_sensitive_key(key):
            if isinstance(value, (dict, list)):
                return self.redact_value(value, None)
            return self.placeholder("field", value)
        if isinstance(value, dict):
            # HAR and Burp models carry headers as {"name": "Cookie", "value": "..."};
            # the sibling name decides whether the value is sensitive, not the key "value".
            if "name" in value and "value" in value and isinstance(value["name"], str):
                if is_sensitive_key(value["name"]):
                    redacted = dict(value)
                    redacted["value"] = self.placeholder("field", value["value"])
                    return redacted
            return {k: self.redact_value(v, k) for k, v in value.items()}
        if isinstance(value, list):
            return [self.redact_value(item) for item in value]
        if isinstance(value, str):
            return self.redact_text(value)
        return value

    def redact(self, text: str, fmt: str) -> RedactionResult:
        self.reset()
        if fmt in {"json", "har"}:
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid JSON at line {exc.lineno}, column {exc.colno}") from None
            redacted = self.redact_value(parsed)
            output = json.dumps(redacted, indent=2, ensure_ascii=False)
        elif fmt in {"xml", "text", "log"}:
            output = self.redact_text(text)
        else:
            raise ValueError(f"unsupported format: {fmt}")
        return RedactionResult(output, dict(self.counts), dict(self.fingerprints))
