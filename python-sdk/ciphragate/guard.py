from __future__ import annotations

import functools
import ipaddress
import re
from typing import Any, Callable, TypeVar
from urllib.parse import urlparse

F = TypeVar("F", bound=Callable[..., Any])

_DANGEROUS_SQL = re.compile(
    r"\b(?:DROP\s+TABLE|DROP\s+DATABASE|TRUNCATE\s+TABLE|UNION\s+SELECT|XP_CMDSHELL)\b",
    re.IGNORECASE,
)
_DANGEROUS_SHELL = re.compile(
    r"(?:rm\s+-rf|curl\s+[^|]+\|\s*(?:sh|bash)|;\s*(?:rm|wget|curl|nc)\b|\$\()",
    re.IGNORECASE,
)
_URL_RE = re.compile(r"(?:https?|file|gopher)://[^\s\"']+", re.IGNORECASE)
_SECRET_RULES: list[tuple[str, re.Pattern[str]]] = [
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("STRIPE_SECRET_KEY", re.compile(r"\bsk_(?:live|test)_[0-9a-zA-Z]{16,}\b")),
    ("OPENAI_API_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b")),
    ("GITHUB_TOKEN", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("IN_PAN", re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")),
]


class ToolGuardError(PermissionError):
    """Raised when a Python agent tool call violates local security policy."""


def redact_secrets(text: str) -> str:
    """Redact common API keys and PII tokens from text before logging or LLM calls."""
    redacted = text
    for kind, pattern in _SECRET_RULES:
        count = 0

        def _replace(_match: re.Match[str]) -> str:
            nonlocal count
            count += 1
            return f"[REDACTED:{kind}:{count}]"

        redacted = pattern.sub(_replace, redacted)
    return redacted


def _is_unsafe_url(raw_url: str) -> str | None:
    try:
        parsed = urlparse(raw_url)
    except ValueError:
        return "Invalid URL"
    if parsed.scheme not in ("http", "https"):
        return f"Disallowed scheme: {parsed.scheme}"
    host = (parsed.hostname or "").strip("[]").lower()
    if host in ("localhost", "0.0.0.0"):
        return f"Blocked SSRF host: {host}"
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved:
            return f"Blocked private/metadata IP: {host}"
    except ValueError:
        pass
    return None


def _iter_strings(value: Any) -> list[str]:
    out: list[str] = []
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, (list, tuple)):
        for item in value:
            out.extend(_iter_strings(item))
    elif isinstance(value, dict):
        for v in value.values():
            out.extend(_iter_strings(v))
    return out


def inspect_tool_arguments(tool_name: str, args: tuple[Any, ...], kwargs: dict[str, Any]) -> None:
    """Validate Python agent tool arguments against SQLi, shell RCE, and SSRF."""
    for text in _iter_strings((args, kwargs)):
        if _DANGEROUS_SQL.search(text):
            raise ToolGuardError(f"Blocked SQL injection pattern in tool '{tool_name}'")
        if _DANGEROUS_SHELL.search(text):
            raise ToolGuardError(f"Blocked shell RCE pattern in tool '{tool_name}'")
        for url in _URL_RE.findall(text):
            err = _is_unsafe_url(url)
            if err:
                raise ToolGuardError(f"Blocked SSRF in tool '{tool_name}': {err}")


def guard_tool(allowed: bool = True) -> Callable[[F], F]:
    """Decorator that protects Python AI agent tool functions against SSRF, SQLi, and RCE."""

    def decorator(fn: F) -> F:
        @functools.wraps(fn)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            if not allowed:
                raise ToolGuardError(f"Tool '{fn.__name__}' is blocked by policy")
            inspect_tool_arguments(fn.__name__, args, kwargs)
            return fn(*args, **kwargs)

        return wrapper  # type: ignore[return-value]

    return decorator
