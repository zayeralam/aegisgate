from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any


class CiphraGatewayError(RuntimeError):
    """Base error for CiphraGate API failures."""


class CiphraPolicyViolationError(CiphraGatewayError):
    """Raised when CiphraGate blocks a request (HTTP 403)."""

    def __init__(self, message: str, risk_score: int = 0, audit_id: str | None = None) -> None:
        super().__init__(message)
        self.risk_score = risk_score
        self.audit_id = audit_id


class CiphraRateLimitError(CiphraGatewayError):
    """Raised when CiphraGate rate or token budget is exceeded (HTTP 429)."""


class CiphraGateClient:
    """Zero-dependency Python client for the CiphraGate OpenAI-compatible AI Gateway."""

    def __init__(self, base_url: str, api_key: str, timeout: float = 15.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout

    def health(self) -> dict[str, Any]:
        req = urllib.request.Request(f"{self.base_url}/api/health", method="GET")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def chat_completions(
        self,
        model: str,
        messages: list[dict[str, str]],
        tool_calls: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"model": model, "messages": messages}
        if tool_calls is not None:
            payload["tool_calls"] = tool_calls

        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/v1/chat/completions",
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8", errors="replace")
            try:
                err_obj = json.loads(raw).get("error", {})
            except json.JSONDecodeError:
                err_obj = {"message": raw}

            msg = str(err_obj.get("message", f"HTTP {err.code}"))
            if err.code == 403:
                raise CiphraPolicyViolationError(
                    msg,
                    risk_score=int(err_obj.get("risk_score", 0)),
                    audit_id=err_obj.get("audit_id"),
                ) from err
            if err.code == 429:
                raise CiphraRateLimitError(msg) from err
            raise CiphraGatewayError(f"HTTP {err.code}: {msg}") from err
