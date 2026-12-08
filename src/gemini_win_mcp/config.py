"""Configuration loading, environment variable expansion, and path normalization."""

from __future__ import annotations

import os
import re
import tomllib
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, field_validator

_WIN_ENV_VAR_RE = re.compile(r"%([^%]+)%")


def _expand_windows_env_vars(value: str) -> str:
    """Expand Windows-style `%VAR%` placeholders on POSIX systems as well."""
    return _WIN_ENV_VAR_RE.sub(lambda m: os.environ.get(m.group(1), m.group(0)), value)


def expand_path(raw: str | Path) -> Path:
    """Expand Windows/POSIX environment variables and user home, then normalize."""
    text = str(raw).strip()
    if os.name != "nt":
        text = _expand_windows_env_vars(text).replace("\\", "/")
    expanded = os.path.expandvars(os.path.expanduser(text))
    return Path(os.path.abspath(os.path.normpath(expanded)))


class ServerConfig(BaseModel):
    host: str = "127.0.0.1"
    port: int = Field(default=8765, ge=1024, le=65535)
    public_url: str = ""
    mcp_path: str = "/mcp"
    disallow_admin: bool = True

    @field_validator("public_url")
    @classmethod
    def _strip_trailing_slash(cls, value: str) -> str:
        return value.strip().rstrip("/")

    @field_validator("mcp_path")
    @classmethod
    def _normalize_mcp_path(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned.startswith("/"):
            cleaned = f"/{cleaned}"
        return cleaned.rstrip("/") or "/mcp"


class SecurityConfig(BaseModel):
    mode: Literal["allowlist"] = "allowlist"
    allowed_roots: list[str] = Field(default_factory=list)
    denied_patterns: list[str] = Field(
        default_factory=lambda: [
            "**/.git/**",
            "**/.env",
            "**/.env.*",
            "**/*.pem",
            "**/*.key",
            "**/id_rsa*",
            "**/config.toml",
            "**/audit.log",
            "**/oauth_state.json",
        ]
    )
    block_symlink_escape: bool = True
    allow_recycle_bin: bool = True


class LimitsConfig(BaseModel):
    max_read_chars: int = Field(default=20000, ge=500, le=500000)
    max_file_bytes: int = Field(default=10 * 1024 * 1024, ge=1024, le=100 * 1024 * 1024)
    max_search_results: int = Field(default=50, ge=1, le=500)
    max_search_scanned_files: int = Field(default=5000, ge=10, le=100000)
    max_directory_entries: int = Field(default=100, ge=1, le=1000)
    patch_token_ttl_seconds: int = Field(default=600, ge=30, le=3600)
    max_pending_patches: int = Field(default=32, ge=1, le=256)
    max_pending_patch_bytes: int = Field(
        default=32 * 1024 * 1024,
        ge=65536,
        le=256 * 1024 * 1024,
    )


class OAuthConfig(BaseModel):
    access_token_ttl_hours: int = Field(default=24, ge=1, le=720)
    refresh_token_ttl_days: int = Field(default=30, ge=1, le=365)
    state_dir: str = "%LOCALAPPDATA%\\gemini-win-mcp"


class TunnelConfig(BaseModel):
    provider: Literal["ngrok", "cloudflared", "tailscale", "manual"] = "ngrok"
    binary_path: str = ""
    domain: str = ""
    ngrok_disable_inspect: bool = True


class ShellConfig(BaseModel):
    enabled: bool = False
    executable: str = ""
    default_timeout_seconds: int = Field(default=30, ge=5, le=300)
    max_timeout_seconds: int = Field(default=300, ge=5, le=600)
    max_output_chars: int = Field(default=20000, ge=500, le=200000)


class AuditConfig(BaseModel):
    enabled: bool = True
    log_path: str = "%LOCALAPPDATA%\\gemini-win-mcp\\audit.log"


class AppConfig(BaseModel):
    server: ServerConfig = Field(default_factory=ServerConfig)
    security: SecurityConfig = Field(default_factory=SecurityConfig)
    limits: LimitsConfig = Field(default_factory=LimitsConfig)
    oauth: OAuthConfig = Field(default_factory=OAuthConfig)
    tunnel: TunnelConfig = Field(default_factory=TunnelConfig)
    shell: ShellConfig = Field(default_factory=ShellConfig)
    audit: AuditConfig = Field(default_factory=AuditConfig)

    def resolved_allowed_roots(self) -> list[Path]:
        """Return deduplicated, expanded absolute paths for all configured allowlist roots."""
        seen: set[str] = set()
        roots: list[Path] = []
        for raw in self.security.allowed_roots:
            if not raw or not raw.strip():
                continue
            resolved = expand_path(raw)
            key = os.path.normcase(str(resolved))
            if key not in seen:
                seen.add(key)
                roots.append(resolved)
        return roots

    def resolved_state_dir(self) -> Path:
        return expand_path(self.oauth.state_dir)

    def resolved_audit_log_path(self) -> Path:
        return expand_path(self.audit.log_path)


def load_config(path: str | Path) -> AppConfig:
    """Load and validate a TOML configuration file."""
    config_path = expand_path(path)
    if not config_path.is_file():
        raise FileNotFoundError(f"Configuration file not found: {config_path}")
    with config_path.open("rb") as f:
        data = tomllib.load(f)
    return AppConfig.model_validate(data)
