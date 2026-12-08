"""Structured JSONL audit logging with automatic secret/content redaction."""

from __future__ import annotations

import json
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

AuditStatus = Literal["ok", "rejected", "error"]

_REDACTED_KEYS: frozenset[str] = frozenset(
    {
        "content",
        "old_text",
        "new_text",
        "diff",
        "command",
        "command_preview",
        "stdout",
        "stderr",
        "password",
        "token",
        "access_token",
        "refresh_token",
        "client_secret",
        "secret",
        "authorization",
    }
)
_MAX_DETAIL_STR_LEN = 300


def utc_now_iso() -> str:
    return datetime.now(UTC).isoformat()


def _sanitize_value(key: str, value: Any) -> Any:
    if key.lower() in _REDACTED_KEYS:
        return "[REDACTED]"
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, str):
        if len(value) > _MAX_DETAIL_STR_LEN:
            return f"{value[:_MAX_DETAIL_STR_LEN]}...(truncated)"
        return value
    if isinstance(value, dict):
        return {str(k): _sanitize_value(str(k), v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_value(key, item) for item in value[:20]]
    return value


class AuditLogger:
    """Thread-safe JSONL audit logger for MCP tool invocations and security rejections."""

    def __init__(self, log_path: Path, *, enabled: bool = True) -> None:
        self.log_path = log_path
        self.enabled = enabled
        self._lock = threading.Lock()

    def record(
        self,
        tool: str,
        status: AuditStatus,
        *,
        target: str | None = None,
        details: dict[str, Any] | None = None,
        duration_ms: float | None = None,
    ) -> dict[str, Any]:
        """Record a single audit event as JSONL and return the serialized event dict."""
        event: dict[str, Any] = {
            "timestamp": utc_now_iso(),
            "tool": tool,
            "status": status,
        }
        if target is not None:
            event["target"] = target
        if duration_ms is not None:
            event["duration_ms"] = round(duration_ms, 2)
        if details:
            event["details"] = {
                str(k): _sanitize_value(str(k), v) for k, v in details.items()
            }

        if not self.enabled:
            return event

        line = json.dumps(event, ensure_ascii=False)
        with self._lock:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8", newline="\n") as fh:
                fh.write(line + "\n")
        return event
