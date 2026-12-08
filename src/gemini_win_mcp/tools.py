"""Core filesystem tools, optional PowerShell execution, and FastMCP registration."""

from __future__ import annotations

import base64
import ctypes
import fnmatch
import os
import secrets
import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from fastmcp import FastMCP

from gemini_win_mcp.audit import AuditLogger, utc_now_iso
from gemini_win_mcp.config import LimitsConfig, ShellConfig
from gemini_win_mcp.patcher import (
    FileTooLargeError,
    PatchEngine,
    PatchError,
    read_text_lines_with_hash,
    sha256_bytes,
)
from gemini_win_mcp.security import PathAccessDenied, PathGuard

_MAX_SEARCH_FILE_BYTES = 5 * 1024 * 1024  # 5 MiB per file during content search
_MAX_SNIPPET_CHARS = 240
_DEFAULT_SKIP_DIR_NAMES: frozenset[str] = frozenset(
    {
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        ".tox",
        "dist",
        "build",
    }
)
_HANDLED_TOOL_ERRORS = (PathAccessDenied, PatchError, OSError, ValueError, shutil.Error)

_FO_DELETE = 0x0003
_FOF_SILENT = 0x0004
_FOF_NOCONFIRMATION = 0x0010
_FOF_ALLOWUNDO = 0x0040
_FOF_NOERRORUI = 0x0400


class _SHFILEOPSTRUCTW(ctypes.Structure):
    if ctypes.sizeof(ctypes.c_void_p) == 4:
        _pack_ = 1
    _fields_ = [
        ("hwnd", ctypes.c_void_p),
        ("wFunc", ctypes.c_uint),
        ("pFrom", ctypes.POINTER(ctypes.c_wchar)),
        ("pTo", ctypes.POINTER(ctypes.c_wchar)),
        ("fFlags", ctypes.c_uint16),
        ("fAnyOperationsAborted", ctypes.c_int),
        ("hNameMappings", ctypes.c_void_p),
        ("lpszProgressTitle", ctypes.c_wchar_p),
    ]


def _send_to_recycle_bin(path: Path) -> str:
    """Move a file or folder to the OS Recycle Bin / Trash (never permanently delete)."""
    if os.name == "nt":
        # create_unicode_buffer appends one trailing NUL; adding one more gives double-NUL pFrom.
        from_buf = ctypes.create_unicode_buffer(f"{path}\0")
        op = _SHFILEOPSTRUCTW(
            hwnd=None,
            wFunc=_FO_DELETE,
            pFrom=from_buf,
            pTo=None,
            fFlags=_FOF_ALLOWUNDO | _FOF_NOCONFIRMATION | _FOF_NOERRORUI | _FOF_SILENT,
            fAnyOperationsAborted=0,
            hNameMappings=None,
            lpszProgressTitle=None,
        )
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        shell32.SHFileOperationW.argtypes = [ctypes.POINTER(_SHFILEOPSTRUCTW)]
        shell32.SHFileOperationW.restype = ctypes.c_int
        rc = shell32.SHFileOperationW(ctypes.byref(op))
        if rc != 0 or op.fAnyOperationsAborted:
            raise OSError(
                f"Failed to move path to Windows Recycle Bin (SHFileOperationW rc={rc}): {path}"
            )
        return "windows_recycle_bin"

    # POSIX fallback: move into XDG Trash directory so deletion remains reversible.
    trash_files = Path.home() / ".local" / "share" / "Trash" / "files"
    trash_files.mkdir(parents=True, exist_ok=True)
    candidate = trash_files / path.name
    if candidate.exists():
        candidate = trash_files / f"{path.stem}_{secrets.token_hex(4)}{path.suffix}"
    shutil.move(str(path), str(candidate))
    return str(candidate)


def _coerce_output_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _build_shell_argv(command: str, executable: str = "") -> list[str]:
    """Build a non-interactive UTF-8 command invocation for PowerShell (or POSIX fallback)."""
    explicit = executable.strip()
    if os.name == "nt":
        shell_exe = explicit or shutil.which("powershell.exe") or shutil.which("pwsh") or "powershell.exe"
        wrapped = (
            "[Console]::InputEncoding = [System.Text.UTF8Encoding]::new($false)\n"
            "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n"
            "$OutputEncoding = [System.Text.UTF8Encoding]::new($false)\n"
            f"{command}\n"
        )
        encoded = base64.b64encode(wrapped.encode("utf-16-le")).decode("ascii")
        return [
            shell_exe,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            encoded,
        ]

    shell_exe = explicit or shutil.which("pwsh") or shutil.which("bash") or "/bin/sh"
    exe_name = Path(shell_exe).name.lower()
    if exe_name in {"pwsh", "powershell", "powershell.exe"}:
        return [shell_exe, "-NoProfile", "-NonInteractive", "-Command", command]
    return [shell_exe, "-c", command]


class WorkspaceToolkit:
    """Implements the allowlist-guarded local filesystem tools with audit logging."""

    def __init__(
        self,
        *,
        guard: PathGuard,
        patcher: PatchEngine,
        audit: AuditLogger,
        limits: LimitsConfig | None = None,
        allow_recycle_bin: bool = True,
        shell_config: ShellConfig | None = None,
        recycle_fn: Callable[[Path], str] | None = None,
    ) -> None:
        self.guard = guard
        self.patcher = patcher
        self.audit = audit
        self.limits = limits or LimitsConfig()
        self.allow_recycle_bin = allow_recycle_bin
        self.shell_config = shell_config or ShellConfig()
        self._recycle_fn = recycle_fn or _send_to_recycle_bin

    def _error_response(
        self,
        *,
        tool: str,
        target: str | None,
        exc: Exception,
        started: float,
    ) -> dict[str, Any]:
        duration_ms = (time.perf_counter() - started) * 1000.0
        if isinstance(exc, PathAccessDenied):
            self.audit.record(
                tool,
                "rejected",
                target=target,
                details={"reason": exc.reason},
                duration_ms=duration_ms,
            )
            return {
                "ok": False,
                "status": "rejected",
                "reason": exc.reason,
                "error": str(exc),
                "timestamp": utc_now_iso(),
            }

        self.audit.record(
            tool,
            "error",
            target=target,
            details={"error_type": type(exc).__name__, "message": str(exc)},
            duration_ms=duration_ms,
        )
        return {
            "ok": False,
            "status": "error",
            "error_type": type(exc).__name__,
            "error": str(exc),
            "timestamp": utc_now_iso(),
        }

    # 1. list_roots
    def list_roots(self) -> dict[str, Any]:
        """List all explicitly allowed workspace roots configured in allowlist mode."""
        started = time.perf_counter()
        roots = [
            {
                "index": idx,
                "name": root.name or str(root),
                "path": str(root),
                "exists": root.exists(),
            }
            for idx, root in enumerate(self.guard.allowed_roots, start=1)
        ]
        duration_ms = (time.perf_counter() - started) * 1000.0
        self.audit.record(
            "list_roots",
            "ok",
            details={"count": len(roots)},
            duration_ms=duration_ms,
        )
        return {
            "ok": True,
            "mode": "allowlist",
            "count": len(roots),
            "roots": roots,
            "timestamp": utc_now_iso(),
        }

    # 2. list_directory
    def list_directory(self, path: str, max_entries: int = 100) -> dict[str, Any]:
        """List files and subfolders inside an allowed directory (skipping protected entries)."""
        started = time.perf_counter()
        try:
            resolved = self.guard.validate(path, must_exist=True)
            if not resolved.is_dir():
                raise NotADirectoryError(f"Path is not a directory: {resolved}")

            cap = max(1, min(max_entries, self.limits.max_directory_entries))
            dirs: list[dict[str, Any]] = []
            files: list[dict[str, Any]] = []
            skipped_protected = 0

            with os.scandir(resolved) as it:
                for entry in it:
                    entry_path = Path(entry.path)
                    try:
                        self.guard.validate(entry_path)
                    except PathAccessDenied:
                        skipped_protected += 1
                        continue

                    try:
                        is_dir = entry.is_dir(follow_symlinks=False)
                        size_bytes = None if is_dir else entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue

                    item = {
                        "name": entry.name,
                        "type": "dir" if is_dir else "file",
                        "size_bytes": size_bytes,
                    }
                    if is_dir:
                        dirs.append(item)
                    else:
                        files.append(item)

            dirs.sort(key=lambda x: x["name"].lower())
            files.sort(key=lambda x: x["name"].lower())
            combined = dirs + files
            truncated = len(combined) > cap
            entries = combined[:cap]

            duration_ms = (time.perf_counter() - started) * 1000.0
            self.audit.record(
                "list_directory",
                "ok",
                target=str(resolved),
                details={
                    "count": len(entries),
                    "truncated": truncated,
                    "skipped_protected": skipped_protected,
                },
                duration_ms=duration_ms,
            )
            return {
                "ok": True,
                "path": str(resolved),
                "count": len(entries),
                "truncated": truncated,
                "skipped_protected": skipped_protected,
                "entries": entries,
                "timestamp": utc_now_iso(),
            }
        except _HANDLED_TOOL_ERRORS as exc:
            return self._error_response(
                tool="list_directory", target=path, exc=exc, started=started
            )

    # 3. create_folder
    def create_folder(self, path: str, create_parents: bool = False) -> dict[str, Any]:
        """Create a new folder inside an allowed workspace directory."""
        started = time.perf_counter()
        try:
            resolved = self.guard.validate(path, must_exist=False)
            if resolved.exists():
                if resolved.is_dir():
                    status = "exists"
                else:
                    raise FileExistsError(f"A file already exists at path: {resolved}")
            else:
                if not create_parents and not resolved.parent.exists():
                    raise FileNotFoundError(
                        f"Parent directory does not exist (set create_parents=True): {resolved.parent}"
                    )
                resolved.mkdir(parents=create_parents, exist_ok=True)
                status = "created"

            duration_ms = (time.perf_counter() - started) * 1000.0
            self.audit.record(
                "create_folder",
                "ok",
                target=str(resolved),
                details={"status": status, "create_parents": create_parents},
                duration_ms=duration_ms,
            )
            return {
                "ok": True,
                "status": status,
                "path": str(resolved),
                "timestamp": utc_now_iso(),
            }
        except _HANDLED_TOOL_ERRORS as exc:
            return self._error_response(
                tool="create_folder", target=path, exc=exc, started=started
            )

    # 4. move_or_rename
    def move_or_rename(self, source_path: str, destination_path: str) -> dict[str, Any]:
        """Move or rename a file or folder within allowed roots without overwriting targets."""
        started = time.perf_counter()
        audit_target = f"{source_path} -> {destination_path}"
        try:
            src = self.guard.validate(source_path, must_exist=True)
            dst = self.guard.validate(destination_path, must_exist=False)

            src_norm = os.path.normcase(str(src))
            for root in self.guard.allowed_roots:
                if src_norm == os.path.normcase(str(root)):
                    raise PathAccessDenied("cannot_move_allowed_root", source_path)

            if src.is_dir() and self.guard.contains_protected_path(src):
                raise PathAccessDenied("contains_protected_internal_path", source_path)

            if dst.exists():
                raise FileExistsError(f"Destination already exists: {dst}")
            if not dst.parent.exists():
                raise FileNotFoundError(f"Destination parent does not exist: {dst.parent}")

            shutil.move(str(src), str(dst))
            duration_ms = (time.perf_counter() - started) * 1000.0
            self.audit.record(
                "move_or_rename",
                "ok",
                target=f"{src} -> {dst}",
                details={"status": "moved"},
                duration_ms=duration_ms,
            )
            return {
                "ok": True,
                "status": "moved",
                "source_path": str(src),
                "destination_path": str(dst),
                "timestamp": utc_now_iso(),
            }
        except _HANDLED_TOOL_ERRORS as exc:
            return self._error_response(
                tool="move_or_rename", target=audit_target, exc=exc, started=started
            )

    # 5. read_text_file
    def read_text_file(self, path: str, max_chars: int = 12000) -> dict[str, Any]:
        """Read a UTF-8 text file inside an allowed workspace directory."""
        started = time.perf_counter()
        try:
            resolved = self.guard.validate(path, must_exist=True)
            if not resolved.is_file():
                raise IsADirectoryError(f"Path is not a file: {resolved}")

            file_size = resolved.stat().st_size
            if file_size > self.limits.max_file_bytes:
                raise FileTooLargeError(
                    f"File exceeds max_file_bytes ({file_size} > {self.limits.max_file_bytes}): {resolved}"
                )

            cap = max(1, min(max_chars, self.limits.max_read_chars))
            raw_bytes = resolved.read_bytes()
            try:
                text = raw_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError(f"File is not valid UTF-8: {resolved}") from exc

            truncated = len(text) > cap
            content = text[:cap] if truncated else text

            duration_ms = (time.perf_counter() - started) * 1000.0
            self.audit.record(
                "read_text_file",
                "ok",
                target=str(resolved),
                details={"chars_returned": len(content), "truncated": truncated},
                duration_ms=duration_ms,
            )
            return {
                "ok": True,
                "path": str(resolved),
                "truncated": truncated,
                "total_chars": len(text),
                "content": content,
                "timestamp": utc_now_iso(),
            }
        except _HANDLED_TOOL_ERRORS as exc:
            return self._error_response(
                tool="read_text_file", target=path, exc=exc, started=started
            )

    # 6. read_text_file_lines
    def read_text_file_lines(
        self,
        path: str,
        start_line: int = 1,
        end_line: int | None = None,
        tail_lines: int | None = None,
        max_chars: int = 20000,
    ) -> dict[str, Any]:
        """Read a line range or tail lines of a UTF-8 file and return its whole-file SHA-256."""
        started = time.perf_counter()
        try:
            resolved = self.guard.validate(path, must_exist=True)
            cap = max(1, min(max_chars, self.limits.max_read_chars))
            result = read_text_lines_with_hash(
                resolved,
                start_line=start_line,
                end_line=end_line,
                tail_lines=tail_lines,
                max_chars=cap,
                max_file_bytes=self.limits.max_file_bytes,
            )
            duration_ms = (time.perf_counter() - started) * 1000.0
            self.audit.record(
                "read_text_file_lines",
                "ok",
                target=str(resolved),
                details={
                    "start_line": result.start_line,
                    "end_line": result.end_line,
                    "total_lines": result.total_lines,
                    "truncated": result.truncated,
                    "sha256": result.sha256,
                },
                duration_ms=duration_ms,
            )
            return {
                "ok": True,
                "path": str(result.path),
                "sha256": result.sha256,
                "total_lines": result.total_lines,
                "start_line": result.start_line,
                "end_line": result.end_line,
                "truncated": result.truncated,
                "content": result.content,
                "timestamp": utc_now_iso(),
            }
        except _HANDLED_TOOL_ERRORS as exc:
            return self._error_response(
                tool="read_text_file_lines", target=path, exc=exc, started=started
            )

    # 7. search_files
    def search_files(
        self,
        root_path: str,
        query: str = "",
        name_pattern: str = "*",
        search_content: bool = True,
        case_sensitive: bool = False,
        max_results: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Recursively search filenames or UTF-8 text content within an allowed directory.

        Returns at most one match (first matching line) per file and skips common build/cache
        directories (such as node_modules, .venv, and __pycache__).
        """
        started = time.perf_counter()
        try:
            resolved_root = self.guard.validate(root_path, must_exist=True)
            if not resolved_root.is_dir():
                raise NotADirectoryError(f"root_path is not a directory: {resolved_root}")
            if offset < 0:
                raise ValueError("offset must be >= 0.")

            cap = max(1, min(max_results, self.limits.max_search_results))
            max_scanned = self.limits.max_search_scanned_files
            max_file_bytes = min(_MAX_SEARCH_FILE_BYTES, self.limits.max_file_bytes)
            needle = query if case_sensitive else query.lower()
            pat = name_pattern or "*"
            pat_cmp = pat if case_sensitive else pat.lower()

            matches: list[dict[str, Any]] = []
            observed_matches = 0
            scanned_files = 0
            stop_reason: str | None = None

            for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
                # Prune protected, escaping, or heavy build/cache subdirectories before descending.
                allowed_dirs: list[str] = []
                for dname in sorted(dirnames, key=str.lower):
                    if dname.lower() in _DEFAULT_SKIP_DIR_NAMES:
                        continue
                    dpath = Path(dirpath) / dname
                    if dpath.is_symlink():
                        continue
                    try:
                        self.guard.validate(dpath)
                        allowed_dirs.append(dname)
                    except PathAccessDenied:
                        continue
                dirnames[:] = allowed_dirs

                for fname in sorted(filenames, key=str.lower):
                    if scanned_files >= max_scanned:
                        stop_reason = "max_scanned_files"
                        break

                    fpath = Path(dirpath) / fname
                    if fpath.is_symlink():
                        continue
                    try:
                        valid_file = self.guard.validate(fpath)
                    except PathAccessDenied:
                        continue

                    fname_cmp = fname if case_sensitive else fname.lower()
                    if not fnmatch.fnmatchcase(fname_cmp, pat_cmp):
                        continue

                    scanned_files += 1
                    matched_entry: dict[str, Any] | None = None

                    if not query:
                        matched_entry = {"path": str(valid_file), "line": None, "snippet": ""}
                    elif not search_content:
                        if needle in fname_cmp:
                            matched_entry = {"path": str(valid_file), "line": None, "snippet": ""}
                    else:
                        try:
                            if valid_file.stat().st_size > max_file_bytes:
                                continue
                            raw_bytes = valid_file.read_bytes()
                            if b"\x00" in raw_bytes[:4096]:
                                continue
                            text = raw_bytes.decode("utf-8")
                        except (OSError, UnicodeDecodeError):
                            continue

                        for line_no, line in enumerate(text.splitlines(), start=1):
                            haystack = line if case_sensitive else line.lower()
                            if needle in haystack:
                                snippet = line.strip()
                                if len(snippet) > _MAX_SNIPPET_CHARS:
                                    snippet = snippet[:_MAX_SNIPPET_CHARS]
                                matched_entry = {
                                    "path": str(valid_file),
                                    "line": line_no,
                                    "snippet": snippet,
                                }
                                break

                    if matched_entry is not None:
                        observed_matches += 1
                        if observed_matches <= offset:
                            continue
                        if len(matches) < cap:
                            matches.append(matched_entry)
                        else:
                            stop_reason = "max_results"
                            break
                if stop_reason is not None:
                    break

            truncated = stop_reason is not None
            scan_complete = stop_reason is None
            duration_ms = (time.perf_counter() - started) * 1000.0
            self.audit.record(
                "search_files",
                "ok",
                target=str(resolved_root),
                details={
                    "name_pattern": pat,
                    "search_content": search_content,
                    "scanned_files": scanned_files,
                    "returned": len(matches),
                    "truncated": truncated,
                    "stop_reason": stop_reason,
                },
                duration_ms=duration_ms,
            )
            return {
                "ok": True,
                "root_path": str(resolved_root),
                "query": query,
                "name_pattern": pat,
                "one_match_per_file": True,
                "scanned_files": scanned_files,
                "scan_complete": scan_complete,
                "stop_reason": stop_reason,
                "offset": offset,
                "returned": len(matches),
                "truncated": truncated,
                "next_offset": offset + len(matches) if stop_reason == "max_results" else None,
                "matches": matches,
                "timestamp": utc_now_iso(),
            }
        except _HANDLED_TOOL_ERRORS as exc:
            return self._error_response(
                tool="search_files", target=root_path, exc=exc, started=started
            )

    # 8. write_text_file
    def write_text_file(
        self, path: str, content: str, overwrite: bool = False
    ) -> dict[str, Any]:
        """Atomically write UTF-8 text to a file inside an allowed directory (overwrite=False by default)."""
        started = time.perf_counter()
        try:
            resolved = self.guard.validate(path, must_exist=False)
            if not resolved.parent.exists():
                raise FileNotFoundError(f"Parent directory does not exist: {resolved.parent}")

            encoded = content.encode("utf-8")
            if len(encoded) > self.limits.max_file_bytes:
                raise FileTooLargeError(
                    f"Content exceeds max_file_bytes ({len(encoded)} > {self.limits.max_file_bytes})."
                )

            with self.patcher.file_lock(resolved):
                existed = resolved.exists()
                if existed:
                    if resolved.is_dir():
                        raise IsADirectoryError(f"Target path is a directory: {resolved}")
                    if not overwrite:
                        raise FileExistsError(
                            f"File already exists (set overwrite=True or use two-phase patch): {resolved}"
                        )

                tmp_path: Path | None = None
                try:
                    with tempfile.NamedTemporaryFile(
                        mode="wb",
                        dir=resolved.parent,
                        prefix=".gemini_win_mcp_",
                        suffix=".tmp",
                        delete=False,
                    ) as tmp:
                        tmp_path = Path(tmp.name)
                        tmp.write(encoded)
                        tmp.flush()
                        os.fsync(tmp.fileno())

                    os.replace(tmp_path, resolved)
                    tmp_path = None
                finally:
                    if tmp_path is not None and tmp_path.exists():
                        try:
                            tmp_path.unlink()
                        except OSError:
                            pass

            file_sha = sha256_bytes(encoded)
            status = "overwritten" if existed else "written"
            duration_ms = (time.perf_counter() - started) * 1000.0
            self.audit.record(
                "write_text_file",
                "ok",
                target=str(resolved),
                details={
                    "status": status,
                    "bytes_written": len(encoded),
                    "sha256": file_sha,
                },
                duration_ms=duration_ms,
            )
            return {
                "ok": True,
                "status": status,
                "path": str(resolved),
                "bytes_written": len(encoded),
                "sha256": file_sha,
                "timestamp": utc_now_iso(),
            }
        except _HANDLED_TOOL_ERRORS as exc:
            return self._error_response(
                tool="write_text_file", target=path, exc=exc, started=started
            )

    # 9. preview_text_file_patch
    def preview_text_file_patch(
        self,
        path: str,
        old_text: str,
        new_text: str,
        expected_sha256: str,
    ) -> dict[str, Any]:
        """Stage a unique exact-substring patch after checking SHA-256; never modifies disk."""
        started = time.perf_counter()
        try:
            resolved = self.guard.validate(path, must_exist=True)
            preview = self.patcher.preview_patch(
                resolved,
                old_text=old_text,
                new_text=new_text,
                expected_sha256=expected_sha256,
            )
            duration_ms = (time.perf_counter() - started) * 1000.0
            self.audit.record(
                "preview_text_file_patch",
                "ok",
                target=str(resolved),
                details={
                    "expected_sha256": preview.expected_sha256,
                    "new_sha256": preview.new_sha256,
                },
                duration_ms=duration_ms,
            )
            return {
                "ok": True,
                "status": "previewed",
                "patch_id": preview.patch_id,
                "path": str(preview.path),
                "expected_sha256": preview.expected_sha256,
                "new_sha256": preview.new_sha256,
                "expires_in_seconds": preview.expires_in_seconds,
                "diff": preview.diff,
                "timestamp": utc_now_iso(),
            }
        except _HANDLED_TOOL_ERRORS as exc:
            return self._error_response(
                tool="preview_text_file_patch", target=path, exc=exc, started=started
            )

    # 10. commit_text_file_patch
    def commit_text_file_patch(
        self,
        patch_id: str,
        expected_sha256: str,
    ) -> dict[str, Any]:
        """Consume a preview token, revalidate path/identity/SHA-256, and atomically apply patch."""
        started = time.perf_counter()
        try:
            result = self.patcher.commit_patch(
                patch_id=patch_id,
                expected_sha256=expected_sha256,
                path_validator=lambda p: self.guard.validate(p, must_exist=True),
            )
            duration_ms = (time.perf_counter() - started) * 1000.0
            self.audit.record(
                "commit_text_file_patch",
                "ok",
                target=str(result.path),
                details={
                    "previous_sha256": result.previous_sha256,
                    "new_sha256": result.new_sha256,
                    "bytes_written": result.bytes_written,
                },
                duration_ms=duration_ms,
            )
            return {
                "ok": True,
                "status": "patched",
                "path": str(result.path),
                "previous_sha256": result.previous_sha256,
                "new_sha256": result.new_sha256,
                "bytes_written": result.bytes_written,
                "timestamp": utc_now_iso(),
            }
        except _HANDLED_TOOL_ERRORS as exc:
            return self._error_response(
                tool="commit_text_file_patch",
                target=f"patch:{patch_id[:8]}",
                exc=exc,
                started=started,
            )

    # 11. move_to_recycle_bin
    def move_to_recycle_bin(self, path: str, allow_directory: bool = False) -> dict[str, Any]:
        """Move a file (or directory when allow_directory=True) to the OS Recycle Bin.

        Never performs permanent deletion. Refuses allowed roots and directories containing
        protected internal paths.
        """
        started = time.perf_counter()
        try:
            if not self.allow_recycle_bin:
                raise PathAccessDenied("recycle_bin_disabled", path)

            resolved = self.guard.validate(path, must_exist=True)
            resolved_norm = os.path.normcase(str(resolved))
            for root in self.guard.allowed_roots:
                if resolved_norm == os.path.normcase(str(root)):
                    raise PathAccessDenied("cannot_delete_allowed_root", path)

            is_dir = resolved.is_dir()
            if is_dir:
                if not allow_directory:
                    raise IsADirectoryError(
                        f"Refusing to recycle directory unless allow_directory=True: {resolved}"
                    )
                if self.guard.contains_protected_path(resolved):
                    raise PathAccessDenied("contains_protected_internal_path", path)

            with self.patcher.file_lock(resolved):
                if not resolved.exists():
                    raise FileNotFoundError(f"Path does not exist: {resolved}")
                destination = self._recycle_fn(resolved)

            item_type = "dir" if is_dir else "file"
            duration_ms = (time.perf_counter() - started) * 1000.0
            self.audit.record(
                "move_to_recycle_bin",
                "ok",
                target=str(resolved),
                details={"type": item_type, "destination": destination},
                duration_ms=duration_ms,
            )
            return {
                "ok": True,
                "status": "recycled",
                "path": str(resolved),
                "type": item_type,
                "destination": destination,
                "reversible": True,
                "timestamp": utc_now_iso(),
            }
        except _HANDLED_TOOL_ERRORS as exc:
            return self._error_response(
                tool="move_to_recycle_bin", target=path, exc=exc, started=started
            )

    # 12. run_powershell (enabled by default; toggle via [shell] enabled = false)
    def run_powershell(
        self,
        command: str,
        working_dir: str = "",
        timeout_seconds: int | None = None,
    ) -> dict[str, Any]:
        """Run a non-interactive PowerShell command inside an allowed workspace directory.

        Enabled by default; disable via `[shell] enabled = false` in `config.toml`.
        """
        started = time.perf_counter()
        target_for_audit = working_dir.strip() or "<default_root>"
        try:
            if not self.shell_config.enabled:
                raise PathAccessDenied("shell_disabled", "run_powershell")
            cleaned_cmd = command.strip()
            if not cleaned_cmd:
                raise ValueError("command must not be empty.")

            if working_dir.strip():
                cwd = self.guard.validate(working_dir, must_exist=True)
            else:
                if not self.guard.allowed_roots:
                    raise PathAccessDenied("no_allowed_roots_configured", "")
                cwd = self.guard.validate(self.guard.allowed_roots[0], must_exist=True)
            if not cwd.is_dir():
                raise NotADirectoryError(f"working_dir is not a directory: {cwd}")
            target_for_audit = str(cwd)

            requested_timeout = (
                self.shell_config.default_timeout_seconds
                if timeout_seconds is None
                else timeout_seconds
            )
            timeout = max(1, min(requested_timeout, self.shell_config.max_timeout_seconds))
            max_chars = self.shell_config.max_output_chars
            argv = _build_shell_argv(cleaned_cmd, self.shell_config.executable)

            timed_out = False
            exit_code: int | None
            try:
                proc = subprocess.run(
                    argv,
                    cwd=str(cwd),
                    stdin=subprocess.DEVNULL,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=timeout,
                    check=False,
                )
                exit_code = proc.returncode
                stdout = _coerce_output_text(proc.stdout)
                stderr = _coerce_output_text(proc.stderr)
            except subprocess.TimeoutExpired as exc:
                timed_out = True
                exit_code = None
                stdout = _coerce_output_text(exc.stdout)
                stderr = _coerce_output_text(exc.stderr)

            stdout_truncated = len(stdout) > max_chars
            stderr_truncated = len(stderr) > max_chars
            if stdout_truncated:
                stdout = stdout[:max_chars]
            if stderr_truncated:
                stderr = stderr[:max_chars]
            truncated = stdout_truncated or stderr_truncated

            duration_ms = (time.perf_counter() - started) * 1000.0
            cmd_sha = sha256_bytes(cleaned_cmd.encode("utf-8"))
            self.audit.record(
                "run_powershell",
                "error" if timed_out else "ok",
                target=str(cwd),
                details={
                    "command_sha256": cmd_sha,
                    "command_chars": len(cleaned_cmd),
                    "exit_code": exit_code,
                    "timed_out": timed_out,
                    "truncated": truncated,
                    "stdout_chars": len(stdout),
                    "stderr_chars": len(stderr),
                },
                duration_ms=duration_ms,
            )
            return {
                "ok": not timed_out,
                "status": "timeout" if timed_out else "completed",
                "working_dir": str(cwd),
                "exit_code": exit_code,
                "timed_out": timed_out,
                "timeout_seconds": timeout,
                "truncated": truncated,
                "stdout": stdout,
                "stderr": stderr,
                "timestamp": utc_now_iso(),
            }
        except _HANDLED_TOOL_ERRORS as exc:
            return self._error_response(
                tool="run_powershell", target=target_for_audit, exc=exc, started=started
            )


def register_tools(
    mcp: FastMCP,
    toolkit: WorkspaceToolkit,
    *,
    allow_recycle_bin: bool | None = None,
    enable_shell: bool | None = None,
) -> None:
    """Register all allowlist-guarded filesystem (and optional shell) tools on a FastMCP server."""
    readonly_hints = {
        "readOnlyHint": True,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
    create_hints = {
        "readOnlyHint": False,
        "destructiveHint": False,
        "idempotentHint": True,
        "openWorldHint": False,
    }
    destructive_hints = {
        "readOnlyHint": False,
        "destructiveHint": True,
        "idempotentHint": False,
        "openWorldHint": False,
    }

    mcp.tool(
        toolkit.list_roots,
        name="list_roots",
        title="List Allowed Workspace Roots",
        annotations=readonly_hints,
    )
    mcp.tool(
        toolkit.list_directory,
        name="list_directory",
        title="List Directory Contents",
        annotations=readonly_hints,
    )
    mcp.tool(
        toolkit.create_folder,
        name="create_folder",
        title="Create Folder",
        annotations=create_hints,
    )
    mcp.tool(
        toolkit.move_or_rename,
        name="move_or_rename",
        title="Move or Rename File or Folder",
        annotations=destructive_hints,
    )
    mcp.tool(
        toolkit.read_text_file,
        name="read_text_file",
        title="Read UTF-8 Text File",
        annotations=readonly_hints,
    )
    mcp.tool(
        toolkit.read_text_file_lines,
        name="read_text_file_lines",
        title="Read Text File by Line Range",
        annotations=readonly_hints,
    )
    mcp.tool(
        toolkit.search_files,
        name="search_files",
        title="Search Files and Text Content",
        annotations=readonly_hints,
    )
    mcp.tool(
        toolkit.write_text_file,
        name="write_text_file",
        title="Write UTF-8 Text File",
        annotations=destructive_hints,
    )
    mcp.tool(
        toolkit.preview_text_file_patch,
        name="preview_text_file_patch",
        title="Preview Text File Patch",
        annotations=readonly_hints,
    )
    mcp.tool(
        toolkit.commit_text_file_patch,
        name="commit_text_file_patch",
        title="Commit Text File Patch",
        annotations=destructive_hints,
    )
    enable_recycle = toolkit.allow_recycle_bin if allow_recycle_bin is None else allow_recycle_bin
    if enable_recycle:
        mcp.tool(
            toolkit.move_to_recycle_bin,
            name="move_to_recycle_bin",
            title="Move File or Folder to Recycle Bin",
            annotations=destructive_hints,
        )
    should_enable_shell = toolkit.shell_config.enabled if enable_shell is None else enable_shell
    if should_enable_shell:
        mcp.tool(
            toolkit.run_powershell,
            name="run_powershell",
            title="Run PowerShell Command in Workspace",
            annotations=destructive_hints,
        )
