"""Unit tests for AuditLogger, WorkspaceToolkit (10 tools), and FastMCP registration."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from fastmcp import FastMCP

from gemini_win_mcp.audit import AuditLogger
from gemini_win_mcp.config import LimitsConfig, ShellConfig
from gemini_win_mcp.patcher import PatchEngine
from gemini_win_mcp.security import PathGuard
from gemini_win_mcp.tools import WorkspaceToolkit, register_tools


@pytest.fixture()
def env(tmp_path: Path) -> tuple[Path, Path, Path, WorkspaceToolkit]:
    root = tmp_path / "vault"
    outside = tmp_path / "outside"
    audit_log = tmp_path / "logs" / "audit.log"
    root.mkdir()
    outside.mkdir()

    (root / "notes").mkdir()
    (root / "notes" / "alpha.md").write_text(
        "# Alpha\nFirst line\nTarget keyword here\nLast line\n",
        encoding="utf-8",
        newline="\n",
    )
    (root / "notes" / "beta.md").write_text(
        "# Beta\nAnother keyword match\n",
        encoding="utf-8",
        newline="\n",
    )
    (root / "notes" / "binary.bin").write_bytes(b"\x00\x01\x02keyword\x03")
    (root / ".env").write_text("SECRET_KEY=keyword_should_never_leak\n", encoding="utf-8")
    (root / ".git").mkdir()
    (root / ".git" / "config").write_text("keyword inside git\n", encoding="utf-8")
    (outside / "private.txt").write_text("outside secret", encoding="utf-8")

    guard = PathGuard(
        allowed_roots=[root],
        denied_patterns=["**/.git/**", "**/.env", "**/.env.*", "**/*.key"],
        block_symlink_escape=True,
        extra_protected_paths=[audit_log],
    )
    patcher = PatchEngine(ttl_seconds=120)
    audit = AuditLogger(audit_log, enabled=True)
    toolkit = WorkspaceToolkit(
        guard=guard,
        patcher=patcher,
        audit=audit,
        limits=LimitsConfig(max_read_chars=1000, max_search_results=20, max_directory_entries=50),
    )
    return root, outside, audit_log, toolkit


def _read_audit_events(audit_log: Path) -> list[dict]:
    if not audit_log.exists():
        return []
    return [json.loads(line) for line in audit_log.read_text(encoding="utf-8").splitlines() if line]


def test_audit_logger_redacts_secrets_and_respects_disabled(tmp_path: Path) -> None:
    disabled_path = tmp_path / "disabled.log"
    disabled = AuditLogger(disabled_path, enabled=False)
    ev = disabled.record("write_text_file", "ok", details={"content": "secret body", "bytes": 11})
    assert ev["details"]["content"] == "[REDACTED]"
    assert ev["details"]["bytes"] == 11
    assert not disabled_path.exists()

    enabled_path = tmp_path / "enabled.log"
    enabled = AuditLogger(enabled_path, enabled=True)
    enabled.record(
        "oauth",
        "rejected",
        details={
            "password": "p@ss",
            "token": "abc",
            "command": "curl -H Bearer_secret",
            "client_secret": "cs_123",
        },
    )
    events = _read_audit_events(enabled_path)
    assert len(events) == 1
    assert events[0]["details"]["password"] == "[REDACTED]"
    assert events[0]["details"]["token"] == "[REDACTED]"
    assert events[0]["details"]["command"] == "[REDACTED]"
    assert events[0]["details"]["client_secret"] == "[REDACTED]"


def test_list_roots_and_directory_skips_protected(
    env: tuple[Path, Path, Path, WorkspaceToolkit],
) -> None:
    root, _, _, toolkit = env

    roots_res = toolkit.list_roots()
    assert roots_res["ok"] is True
    assert roots_res["count"] == 1
    assert Path(roots_res["roots"][0]["path"]) == root.resolve()

    dir_res = toolkit.list_directory(str(root))
    assert dir_res["ok"] is True
    names = [e["name"] for e in dir_res["entries"]]
    assert "notes" in names
    assert ".env" not in names
    assert ".git" not in names
    assert dir_res["skipped_protected"] == 2


def test_create_folder_write_read_and_move(
    env: tuple[Path, Path, Path, WorkspaceToolkit],
) -> None:
    root, outside, _, toolkit = env

    # Create nested folder
    nested = root / "projects" / "demo"
    assert toolkit.create_folder(str(nested), create_parents=False)["ok"] is False
    created = toolkit.create_folder(str(nested), create_parents=True)
    assert created["ok"] is True
    assert created["status"] == "created"
    assert toolkit.create_folder(str(nested))["status"] == "exists"

    # Write file (overwrite protection)
    target = nested / "draft.md"
    w1 = toolkit.write_text_file(str(target), "hello world\n")
    assert w1["ok"] is True
    assert w1["status"] == "written"

    w2 = toolkit.write_text_file(str(target), "overwrite attempt")
    assert w2["ok"] is False
    assert w2["error_type"] == "FileExistsError"

    w3 = toolkit.write_text_file(str(target), "updated content\n", overwrite=True)
    assert w3["ok"] is True
    assert w3["status"] == "overwritten"

    # Read with truncation
    r1 = toolkit.read_text_file(str(target), max_chars=7)
    assert r1["ok"] is True
    assert r1["truncated"] is True
    assert r1["content"] == "updated"

    # Move inside allowlist, refuse overwrite, refuse moving outside or moving root
    moved_dst = nested / "final.md"
    m1 = toolkit.move_or_rename(str(target), str(moved_dst))
    assert m1["ok"] is True
    assert moved_dst.is_file()
    assert not target.exists()

    m_outside = toolkit.move_or_rename(str(moved_dst), str(outside / "escape.md"))
    assert m_outside["ok"] is False
    assert m_outside["status"] == "rejected"

    m_root = toolkit.move_or_rename(str(root), str(root.parent / "renamed_vault"))
    assert m_root["ok"] is False
    assert m_root["status"] == "rejected"


def test_two_phase_patch_workflow_and_audit(
    env: tuple[Path, Path, Path, WorkspaceToolkit],
) -> None:
    root, _, audit_log, toolkit = env
    alpha = root / "notes" / "alpha.md"

    lines_res = toolkit.read_text_file_lines(str(alpha), start_line=1, end_line=4)
    assert lines_res["ok"] is True
    sha = lines_res["sha256"]

    preview = toolkit.preview_text_file_patch(
        str(alpha),
        old_text="Target keyword here",
        new_text="Updated keyword here",
        expected_sha256=sha,
    )
    assert preview["ok"] is True
    assert "+Updated keyword here" in preview["diff"]

    commit = toolkit.commit_text_file_patch(
        patch_id=preview["patch_id"],
        expected_sha256=sha,
    )
    assert commit["ok"] is True
    assert commit["status"] == "patched"
    assert "Updated keyword here" in alpha.read_text(encoding="utf-8")

    # Audit log must exist and never contain raw file content or patch diff.
    events = _read_audit_events(audit_log)
    tools_logged = [e["tool"] for e in events]
    assert "read_text_file_lines" in tools_logged
    assert "preview_text_file_patch" in tools_logged
    assert "commit_text_file_patch" in tools_logged
    raw_audit = audit_log.read_text(encoding="utf-8")
    assert "Updated keyword here" not in raw_audit


def test_search_files_skips_protected_and_binary_with_pagination(
    env: tuple[Path, Path, Path, WorkspaceToolkit],
) -> None:
    root, _, _, toolkit = env

    res = toolkit.search_files(str(root), query="keyword", name_pattern="*", max_results=1, offset=0)
    assert res["ok"] is True
    assert res["returned"] == 1
    assert res["truncated"] is True
    assert res["next_offset"] == 1
    assert res["matches"][0]["path"].endswith("alpha.md")
    assert res["matches"][0]["line"] == 3

    page2 = toolkit.search_files(
        str(root), query="keyword", name_pattern="*", max_results=5, offset=1
    )
    assert page2["ok"] is True
    assert page2["returned"] == 1
    assert page2["truncated"] is False
    assert page2["matches"][0]["path"].endswith("beta.md")

    # Filename-only search
    name_res = toolkit.search_files(str(root), query="beta", search_content=False)
    assert name_res["ok"] is True
    assert name_res["returned"] == 1
    assert name_res["matches"][0]["line"] is None


def test_security_rejection_logged_to_audit(
    env: tuple[Path, Path, Path, WorkspaceToolkit],
) -> None:
    root, outside, audit_log, toolkit = env

    r_env = toolkit.read_text_file(str(root / ".env"))
    assert r_env["ok"] is False
    assert r_env["status"] == "rejected"

    r_out = toolkit.read_text_file(str(outside / "private.txt"))
    assert r_out["ok"] is False
    assert r_out["status"] == "rejected"

    events = _read_audit_events(audit_log)
    rejected = [e for e in events if e["status"] == "rejected"]
    assert len(rejected) == 2


def test_fastmcp_registers_all_tools_with_annotations(
    env: tuple[Path, Path, Path, WorkspaceToolkit],
) -> None:
    _, _, _, toolkit = env
    mcp = FastMCP("test-gemini-win-mcp")
    register_tools(mcp, toolkit)

    registered = asyncio.run(mcp.list_tools())
    by_name = {tool.name: tool for tool in registered}

    expected_names = {
        "list_roots",
        "list_directory",
        "create_folder",
        "move_or_rename",
        "read_text_file",
        "read_text_file_lines",
        "search_files",
        "write_text_file",
        "preview_text_file_patch",
        "commit_text_file_patch",
        "move_to_recycle_bin",
        "run_powershell",
    }
    assert set(by_name.keys()) == expected_names
    assert by_name["read_text_file"].annotations.read_only_hint is True
    assert by_name["preview_text_file_patch"].annotations.read_only_hint is True
    assert by_name["write_text_file"].annotations.destructive_hint is True
    assert by_name["commit_text_file_patch"].annotations.destructive_hint is True
    assert by_name["move_or_rename"].annotations.destructive_hint is True
    assert by_name["move_to_recycle_bin"].annotations.destructive_hint is True
    assert by_name["run_powershell"].annotations.destructive_hint is True

    # Setting allow_recycle_bin=False hides move_to_recycle_bin completely.
    mcp_no_recycle = FastMCP("test-no-recycle")
    register_tools(mcp_no_recycle, toolkit, allow_recycle_bin=False)
    no_recycle_names = {tool.name for tool in asyncio.run(mcp_no_recycle.list_tools())}
    assert "move_to_recycle_bin" not in no_recycle_names
    assert len(no_recycle_names) == 11

    # Setting enable_shell=False hides run_powershell completely for filesystem-only setups.
    mcp_no_shell = FastMCP("test-no-shell")
    register_tools(mcp_no_shell, toolkit, enable_shell=False)
    no_shell_names = {tool.name for tool in asyncio.run(mcp_no_shell.list_tools())}
    assert "run_powershell" not in no_shell_names
    assert len(no_shell_names) == 11


def test_move_or_rename_blocks_directory_containing_protected_path(tmp_path: Path) -> None:
    root = tmp_path / "vault"
    internal = root / "internal_cfg"
    internal.mkdir(parents=True)
    protected_file = internal / "custom_state.dat"
    protected_file.write_text("secret", encoding="utf-8")

    guard = PathGuard(allowed_roots=[root], extra_protected_paths=[protected_file])
    toolkit = WorkspaceToolkit(
        guard=guard,
        patcher=PatchEngine(),
        audit=AuditLogger(tmp_path / "audit.log", enabled=False),
    )

    res = toolkit.move_or_rename(str(internal), str(root / "moved_cfg"))
    assert res["ok"] is False
    assert res["status"] == "rejected"
    assert res["reason"] == "contains_protected_internal_path"
    assert internal.exists()


def test_read_and_write_enforce_max_file_bytes(tmp_path: Path) -> None:
    root = tmp_path / "vault"
    root.mkdir()
    oversized = root / "huge.txt"
    oversized.write_text("a" * 2048, encoding="utf-8")

    guard = PathGuard(allowed_roots=[root])
    limits = LimitsConfig(max_file_bytes=1024)
    toolkit = WorkspaceToolkit(
        guard=guard,
        patcher=PatchEngine(max_file_bytes=1024),
        audit=AuditLogger(tmp_path / "audit.log", enabled=False),
        limits=limits,
    )

    r1 = toolkit.read_text_file(str(oversized))
    assert r1["ok"] is False
    assert r1["error_type"] == "FileTooLargeError"

    r2 = toolkit.read_text_file_lines(str(oversized))
    assert r2["ok"] is False
    assert r2["error_type"] == "FileTooLargeError"

    w1 = toolkit.write_text_file(str(root / "new_huge.txt"), "b" * 2048)
    assert w1["ok"] is False
    assert w1["error_type"] == "FileTooLargeError"
    assert not (root / "new_huge.txt").exists()


def test_search_files_skips_build_dirs_respects_scan_limit_and_metadata(tmp_path: Path) -> None:
    root = tmp_path / "vault"
    root.mkdir()
    (root / "good.md").write_text("needle line 1\nneedle line 2\n", encoding="utf-8")
    for skip_dir in ("node_modules", ".venv", "__pycache__"):
        d = root / skip_dir
        d.mkdir()
        (d / "ignored.txt").write_text("needle inside build dir\n", encoding="utf-8")

    guard = PathGuard(allowed_roots=[root])
    toolkit = WorkspaceToolkit(
        guard=guard,
        patcher=PatchEngine(),
        audit=AuditLogger(tmp_path / "audit.log", enabled=False),
        limits=LimitsConfig(max_search_scanned_files=50),
    )

    res = toolkit.search_files(str(root), query="needle")
    assert res["ok"] is True
    assert res["one_match_per_file"] is True
    assert res["scan_complete"] is True
    assert res["stop_reason"] is None
    assert res["returned"] == 1
    assert res["matches"][0]["path"].endswith("good.md")
    assert res["matches"][0]["line"] == 1

    # Verify max_search_scanned_files stops early with explicit stop_reason.
    many_root = tmp_path / "many"
    many_root.mkdir()
    for i in range(15):
        (many_root / f"file_{i:02d}.txt").write_text("no match here\n", encoding="utf-8")

    capped_toolkit = WorkspaceToolkit(
        guard=PathGuard(allowed_roots=[many_root]),
        patcher=PatchEngine(),
        audit=AuditLogger(tmp_path / "audit2.log", enabled=False),
        limits=LimitsConfig(max_search_scanned_files=10),
    )
    capped = capped_toolkit.search_files(str(many_root), query="absent_keyword")
    assert capped["ok"] is True
    assert capped["scanned_files"] == 10
    assert capped["scan_complete"] is False
    assert capped["truncated"] is True
    assert capped["stop_reason"] == "max_scanned_files"
    assert capped["next_offset"] is None


def test_move_to_recycle_bin_guards_and_reversible_execution(tmp_path: Path) -> None:
    import ctypes
    import os

    from gemini_win_mcp.tools import _SHFILEOPSTRUCTW

    root = tmp_path / "vault"
    outside = tmp_path / "outside"
    sub = root / "temp_dir"
    protected_dir = root / "internal"
    for d in (root, outside, sub, protected_dir):
        d.mkdir(parents=True, exist_ok=True)

    draft = root / "draft.md"
    draft.write_text("temp note\n", encoding="utf-8")
    (sub / "child.md").write_text("child\n", encoding="utf-8")
    env_file = root / ".env"
    env_file.write_text("SECRET=1\n", encoding="utf-8")
    protected_file = protected_dir / "state.json"
    protected_file.write_text("{}", encoding="utf-8")
    outside_file = outside / "keep.txt"
    outside_file.write_text("keep", encoding="utf-8")

    recycled_paths: list[Path] = []

    def _fake_recycle(target: Path) -> str:
        recycled_paths.append(target)
        return "mock_recycle_bin"

    guard = PathGuard(
        allowed_roots=[root],
        denied_patterns=["**/.env"],
        extra_protected_paths=[protected_file],
    )
    audit_log = tmp_path / "logs" / "audit.log"
    toolkit = WorkspaceToolkit(
        guard=guard,
        patcher=PatchEngine(),
        audit=AuditLogger(audit_log, enabled=True),
        allow_recycle_bin=True,
        recycle_fn=_fake_recycle,
    )

    # 1. Single file inside allowlist succeeds and records audit log.
    ok_res = toolkit.move_to_recycle_bin(str(draft))
    assert ok_res["ok"] is True
    assert ok_res["status"] == "recycled"
    assert ok_res["type"] == "file"
    assert ok_res["reversible"] is True
    assert recycled_paths == [draft.resolve()]

    # 2. Directory requires explicit allow_directory=True.
    dir_blocked = toolkit.move_to_recycle_bin(str(sub))
    assert dir_blocked["ok"] is False
    assert dir_blocked["error_type"] == "IsADirectoryError"

    dir_ok = toolkit.move_to_recycle_bin(str(sub), allow_directory=True)
    assert dir_ok["ok"] is True
    assert dir_ok["type"] == "dir"

    # 3. Allowed root, protected directory, denied file, and outside path are all rejected.
    root_res = toolkit.move_to_recycle_bin(str(root), allow_directory=True)
    assert root_res["ok"] is False
    assert root_res["reason"] == "cannot_delete_allowed_root"

    prot_res = toolkit.move_to_recycle_bin(str(protected_dir), allow_directory=True)
    assert prot_res["ok"] is False
    assert prot_res["reason"] == "contains_protected_internal_path"

    env_res = toolkit.move_to_recycle_bin(str(env_file))
    assert env_res["ok"] is False
    assert env_res["status"] == "rejected"

    out_res = toolkit.move_to_recycle_bin(str(outside_file))
    assert out_res["ok"] is False
    assert out_res["reason"] == "outside_allowed_roots"

    # 4. Disabled switch blocks invocation even if called directly.
    disabled_toolkit = WorkspaceToolkit(
        guard=guard,
        patcher=PatchEngine(),
        audit=AuditLogger(tmp_path / "disabled_audit.log", enabled=False),
        allow_recycle_bin=False,
        recycle_fn=_fake_recycle,
    )
    dis_res = disabled_toolkit.move_to_recycle_bin(str(draft))
    assert dis_res["ok"] is False
    assert dis_res["reason"] == "recycle_bin_disabled"

    # 5. Verify Windows 64-bit SHFILEOPSTRUCTW ABI struct size matches Win32 header (56 bytes).
    if os.name == "nt" and ctypes.sizeof(ctypes.c_void_p) == 8:
        assert ctypes.sizeof(_SHFILEOPSTRUCTW) == 56


def test_run_powershell_opt_in_execution_guards_and_limits(tmp_path: Path) -> None:
    import os

    root = tmp_path / "vault"
    outside = tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (root / "hello.txt").write_text("hi\n", encoding="utf-8")

    guard = PathGuard(allowed_roots=[root])
    audit_log = tmp_path / "logs" / "shell_audit.log"

    # Disabled by default -> rejected.
    disabled_tk = WorkspaceToolkit(
        guard=guard,
        patcher=PatchEngine(),
        audit=AuditLogger(audit_log, enabled=True),
        shell_config=ShellConfig(enabled=False),
    )
    dis_res = disabled_tk.run_powershell("echo hello")
    assert dis_res["ok"] is False
    assert dis_res["status"] == "rejected"
    assert dis_res["reason"] == "shell_disabled"

    # Enabled -> runs inside allowed working_dir, supports UTF-8 Chinese output, enforces bounds.
    enabled_tk = WorkspaceToolkit(
        guard=guard,
        patcher=PatchEngine(),
        audit=AuditLogger(audit_log, enabled=True),
        shell_config=ShellConfig(
            enabled=True,
            executable="" if os.name == "nt" else "/bin/sh",
            default_timeout_seconds=15,
            max_timeout_seconds=20,
            max_output_chars=500,
        ),
    )

    if os.name == "nt":
        ok_cmd = "Write-Output '你好 PowerShell SUPER_SECRET_TOKEN_999'; (Get-Location).Path"
        trunc_cmd = "Write-Output ('A' * 1200)"
        timeout_cmd = "Start-Sleep -Seconds 5"
    else:
        ok_cmd = "printf '你好 PowerShell SUPER_SECRET_TOKEN_999\\n'; pwd"
        trunc_cmd = "python3 -c \"print('A' * 1200)\""
        timeout_cmd = "sleep 5"

    res = enabled_tk.run_powershell(ok_cmd)
    assert res["ok"] is True
    assert res["exit_code"] == 0
    assert res["timed_out"] is False
    assert "你好 PowerShell" in res["stdout"]
    assert Path(res["working_dir"]) == root.resolve()

    # Audit log must never store raw shell command text or embedded secrets (only hash & length).
    raw_audit = audit_log.read_text(encoding="utf-8")
    assert "SUPER_SECRET_TOKEN_999" not in raw_audit
    shell_events = [e for e in _read_audit_events(audit_log) if e["tool"] == "run_powershell"]
    ok_ev = [e for e in shell_events if e["status"] == "ok"][-1]
    assert len(ok_ev["details"]["command_sha256"]) == 64
    assert ok_ev["details"]["command_chars"] == len(ok_cmd)

    # Working directory outside allowlist is rejected.
    bad_cwd = enabled_tk.run_powershell("echo bad", working_dir=str(outside))
    assert bad_cwd["ok"] is False
    assert bad_cwd["status"] == "rejected"
    assert bad_cwd["reason"] == "outside_allowed_roots"

    # Output exceeding max_output_chars is truncated safely.
    trunc = enabled_tk.run_powershell(trunc_cmd)
    assert trunc["ok"] is True
    assert trunc["truncated"] is True
    assert len(trunc["stdout"]) == 500

    # Timeout returns structured timeout response without raising.
    timed = enabled_tk.run_powershell(timeout_cmd, timeout_seconds=1)
    assert timed["ok"] is False
    assert timed["status"] == "timeout"
    assert timed["timed_out"] is True
    assert timed["exit_code"] is None
