"""Streamable HTTP MCP server assembly, OAuth protection, and non-admin guard."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import uvicorn
from fastmcp import FastMCP
from starlette.middleware import Middleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from gemini_win_mcp import __version__
from gemini_win_mcp.audit import AuditLogger
from gemini_win_mcp.config import AppConfig
from gemini_win_mcp.oauth import BearerAuthMiddleware, OAuthManager
from gemini_win_mcp.patcher import PatchEngine
from gemini_win_mcp.security import PathGuard, is_running_as_admin
from gemini_win_mcp.tools import WorkspaceToolkit, register_tools


class AdminPrivilegeError(PermissionError):
    """Raised when launching under Administrator privileges while disallow_admin=True."""


@dataclass
class ServerRuntime:
    config: AppConfig
    guard: PathGuard
    patcher: PatchEngine
    audit: AuditLogger
    toolkit: WorkspaceToolkit
    oauth: OAuthManager
    mcp: FastMCP


def build_app(
    config: AppConfig,
    *,
    config_path: Path | None = None,
    enforce_non_admin: bool = True,
    stateless_http: bool = True,
    json_response: bool = True,
) -> tuple[Any, ServerRuntime]:
    """Assemble the protected Starlette + FastMCP Streamable HTTP application."""
    if enforce_non_admin and config.server.disallow_admin and is_running_as_admin():
        raise AdminPrivilegeError(
            "Refusing to start under Administrator/root privileges. "
            "Run as a standard user or set server.disallow_admin = false."
        )

    state_dir = config.resolved_state_dir()
    audit_log_path = config.resolved_audit_log_path()

    extra_protected: list[Path] = [state_dir, audit_log_path]
    if config_path is not None:
        extra_protected.append(config_path)

    guard = PathGuard(
        allowed_roots=config.resolved_allowed_roots(),
        denied_patterns=config.security.denied_patterns,
        block_symlink_escape=config.security.block_symlink_escape,
        extra_protected_paths=extra_protected,
    )
    patcher = PatchEngine(
        ttl_seconds=config.limits.patch_token_ttl_seconds,
        max_file_bytes=config.limits.max_file_bytes,
        max_pending_patches=config.limits.max_pending_patches,
        max_pending_bytes=config.limits.max_pending_patch_bytes,
    )
    audit = AuditLogger(audit_log_path, enabled=config.audit.enabled)
    toolkit = WorkspaceToolkit(
        guard=guard,
        patcher=patcher,
        audit=audit,
        limits=config.limits,
        allow_recycle_bin=config.security.allow_recycle_bin,
        shell_config=config.shell,
    )

    mcp = FastMCP("gemini-win-mcp")
    register_tools(
        mcp,
        toolkit,
        allow_recycle_bin=config.security.allow_recycle_bin,
        enable_shell=config.shell.enabled,
    )

    oauth = OAuthManager.from_config(config, audit=audit)

    app = mcp.http_app(
        path=config.server.mcp_path,
        transport="streamable-http",
        json_response=json_response,
        stateless_http=stateless_http,
        middleware=[
            Middleware(
                BearerAuthMiddleware,
                oauth=oauth,
                protected_prefix=config.server.mcp_path,
            )
        ],
        host_origin_protection=False,
    )

    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse(
            {
                "ok": True,
                "service": "gemini-win-mcp",
                "version": __version__,
                "issuer": oauth.public_url,
                "mcp_path": config.server.mcp_path,
                "allowed_roots_count": len(guard.allowed_roots),
            }
        )

    for route in [*oauth.routes(), Route("/healthz", healthz, methods=["GET"])]:
        app.router.routes.append(route)

    runtime = ServerRuntime(
        config=config,
        guard=guard,
        patcher=patcher,
        audit=audit,
        toolkit=toolkit,
        oauth=oauth,
        mcp=mcp,
    )
    return app, runtime


def run_server(config: AppConfig, *, config_path: Path | None = None) -> None:
    """Start the local Streamable HTTP server via Uvicorn."""
    app, _ = build_app(config, config_path=config_path, enforce_non_admin=True)
    uvicorn.run(
        app,
        host=config.server.host,
        port=config.server.port,
        log_level="info",
    )
