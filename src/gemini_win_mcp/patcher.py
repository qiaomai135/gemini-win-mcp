"""Two-phase SHA-256 atomic text patching engine."""

from __future__ import annotations

import difflib
import hashlib
import os
import secrets
import tempfile
import threading
import time
import weakref
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

DEFAULT_MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MiB
DEFAULT_MAX_PENDING_PATCHES = 32
DEFAULT_MAX_PENDING_BYTES = 32 * 1024 * 1024  # 32 MiB


class PatchError(ValueError):
    """Base error for two-phase patching failures."""


class FileTooLargeError(PatchError):
    """Raised when a file exceeds the configured byte size limit."""


class HashMismatchError(PatchError):
    """Raised when the file's SHA-256 does not match `expected_sha256`."""


class TargetNotFoundError(PatchError):
    """Raised when `old_text` is not present in the target file."""


class AmbiguousMatchError(PatchError):
    """Raised when `old_text` matches multiple locations in the target file."""


class InvalidPatchTokenError(PatchError):
    """Raised when a patch token is unknown or already consumed."""


class TokenExpiredError(PatchError):
    """Raised when a preview patch token has exceeded its TTL."""


@dataclass(frozen=True)
class ReadLinesResult:
    path: Path
    sha256: str
    total_lines: int
    start_line: int
    end_line: int
    truncated: bool
    content: str


@dataclass(frozen=True)
class PatchPreview:
    patch_id: str
    path: Path
    expected_sha256: str
    new_sha256: str
    diff: str
    expires_in_seconds: int


@dataclass(frozen=True)
class PatchCommitResult:
    path: Path
    previous_sha256: str
    new_sha256: str
    bytes_written: int


@dataclass(frozen=True)
class _PendingPatch:
    patch_id: str
    resolved_path: Path
    expected_sha256: str
    new_bytes: bytes
    new_sha256: str
    file_identity: tuple[int, int]
    created_at: float
    expires_at: float


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(path.read_bytes())


def read_text_lines_with_hash(
    path: Path,
    *,
    start_line: int = 1,
    end_line: int | None = None,
    tail_lines: int | None = None,
    max_chars: int = 20000,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
) -> ReadLinesResult:
    """Read a line range or tail of a UTF-8 file alongside its whole-file SHA-256."""
    if not path.is_file():
        raise FileNotFoundError(f"File not found: {path}")

    file_size = path.stat().st_size
    if file_size > max_file_bytes:
        raise FileTooLargeError(
            f"File exceeds max_file_bytes ({file_size} > {max_file_bytes}): {path}"
        )

    raw_bytes = path.read_bytes()
    file_hash = sha256_bytes(raw_bytes)
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"File is not valid UTF-8: {path}") from exc

    lines = text.splitlines(keepends=True)
    total_lines = len(lines)

    if total_lines == 0:
        return ReadLinesResult(
            path=path,
            sha256=file_hash,
            total_lines=0,
            start_line=1,
            end_line=0,
            truncated=False,
            content="",
        )

    if tail_lines is not None:
        if tail_lines <= 0:
            raise ValueError("tail_lines must be a positive integer.")
        actual_start = max(1, total_lines - tail_lines + 1)
        actual_end = total_lines
    else:
        if start_line < 1:
            raise ValueError("start_line must be >= 1.")
        if start_line > total_lines:
            return ReadLinesResult(
                path=path,
                sha256=file_hash,
                total_lines=total_lines,
                start_line=start_line,
                end_line=0,
                truncated=False,
                content="",
            )
        actual_start = start_line
        actual_end = total_lines if end_line is None else min(max(end_line, actual_start), total_lines)

    selected = "".join(lines[actual_start - 1 : actual_end])
    truncated = False
    if len(selected) > max_chars:
        selected = selected[:max_chars]
        truncated = True

    return ReadLinesResult(
        path=path,
        sha256=file_hash,
        total_lines=total_lines,
        start_line=actual_start,
        end_line=actual_end,
        truncated=truncated,
        content=selected,
    )


class _WeakFileLock:
    """Weak-referenceable wrapper around threading.Lock for per-file serialization."""

    __slots__ = ("__weakref__", "lock")

    def __init__(self) -> None:
        self.lock = threading.Lock()


class PatchEngine:
    """Manages one-time preview tokens and atomic SHA-256-verified file commits."""

    def __init__(
        self,
        *,
        ttl_seconds: int = 600,
        max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
        max_pending_patches: int = DEFAULT_MAX_PENDING_PATCHES,
        max_pending_bytes: int = DEFAULT_MAX_PENDING_BYTES,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive.")
        if max_file_bytes <= 0:
            raise ValueError("max_file_bytes must be positive.")
        if max_pending_patches <= 0:
            raise ValueError("max_pending_patches must be positive.")
        if max_pending_bytes <= 0:
            raise ValueError("max_pending_bytes must be positive.")

        self.ttl_seconds = ttl_seconds
        self.max_file_bytes = max_file_bytes
        self.max_pending_patches = max_pending_patches
        self.max_pending_bytes = max_pending_bytes
        self._lock = threading.Lock()
        self._pending: dict[str, _PendingPatch] = {}
        self._file_locks_guard = threading.Lock()
        self._file_locks: weakref.WeakValueDictionary[str, _WeakFileLock] = (
            weakref.WeakValueDictionary()
        )

    @contextmanager
    def file_lock(self, path: Path) -> Iterator[None]:
        """Serialize concurrent writes/commits targeting the same canonical file."""
        key = os.path.normcase(os.path.realpath(os.path.abspath(str(path))))
        with self._file_locks_guard:
            entry = self._file_locks.get(key)
            if entry is None:
                entry = _WeakFileLock()
                self._file_locks[key] = entry
        with entry.lock:
            yield

    def _purge_expired_locked(self, now: float) -> None:
        expired = [pid for pid, item in self._pending.items() if now > item.expires_at]
        for pid in expired:
            del self._pending[pid]

    def _evict_for_capacity_locked(self, incoming_bytes: int) -> None:
        total_bytes = sum(len(item.new_bytes) for item in self._pending.values())
        while self._pending and (
            len(self._pending) >= self.max_pending_patches
            or total_bytes + incoming_bytes > self.max_pending_bytes
        ):
            oldest_key = next(iter(self._pending))
            evicted = self._pending.pop(oldest_key)
            total_bytes -= len(evicted.new_bytes)

    def preview_patch(
        self,
        path: Path,
        *,
        old_text: str,
        new_text: str,
        expected_sha256: str,
    ) -> PatchPreview:
        """Validate SHA-256 and unique match, then stage an atomic patch preview."""
        if not old_text:
            raise PatchError("old_text must not be empty.")
        if not path.is_file():
            raise FileNotFoundError(f"File not found: {path}")

        st = path.stat()
        if st.st_size > self.max_file_bytes:
            raise FileTooLargeError(
                f"File exceeds max_file_bytes ({st.st_size} > {self.max_file_bytes}): {path}"
            )

        raw_bytes = path.read_bytes()
        current_sha = sha256_bytes(raw_bytes)
        expected_norm = expected_sha256.strip().lower()
        if current_sha != expected_norm:
            raise HashMismatchError(
                f"SHA-256 mismatch for {path}: expected {expected_norm}, actual {current_sha}"
            )

        try:
            original_text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PatchError(f"File is not valid UTF-8: {path}") from exc

        is_pure_crlf = "\r\n" in original_text and "\n" not in original_text.replace("\r\n", "")
        effective_old = old_text
        effective_new = new_text
        match_count = original_text.count(effective_old)

        if is_pure_crlf:
            if match_count == 0 and "\r" not in old_text and "\n" in old_text:
                # Web AI clients typically send LF in JSON even when editing Windows CRLF files.
                crlf_old = old_text.replace("\n", "\r\n")
                crlf_count = original_text.count(crlf_old)
                if crlf_count > 0:
                    effective_old = crlf_old
                    match_count = crlf_count
            if "\n" in effective_new:
                # Preserve pure CRLF even for single-line -> multi-line replacements.
                effective_new = effective_new.replace("\r\n", "\n").replace("\n", "\r\n")

        if match_count == 0:
            raise TargetNotFoundError("old_text was not found in the target file.")
        if match_count > 1:
            raise AmbiguousMatchError(
                f"old_text matched {match_count} locations; provide more surrounding context."
            )

        updated_text = original_text.replace(effective_old, effective_new, 1)
        new_bytes = updated_text.encode("utf-8")
        if len(new_bytes) > self.max_file_bytes or len(new_bytes) > self.max_pending_bytes:
            raise FileTooLargeError(
                f"Patched file size ({len(new_bytes)} bytes) exceeds configured limit."
            )
        new_sha = sha256_bytes(new_bytes)

        diff_lines = difflib.unified_diff(
            original_text.splitlines(keepends=True),
            updated_text.splitlines(keepends=True),
            fromfile=f"a/{path.name}",
            tofile=f"b/{path.name}",
        )
        diff_text = "".join(diff_lines)

        now = time.monotonic()
        patch_id = secrets.token_urlsafe(24)
        pending = _PendingPatch(
            patch_id=patch_id,
            resolved_path=path,
            expected_sha256=current_sha,
            new_bytes=new_bytes,
            new_sha256=new_sha,
            file_identity=(st.st_dev, st.st_ino),
            created_at=now,
            expires_at=now + self.ttl_seconds,
        )

        with self._lock:
            self._purge_expired_locked(now)
            self._evict_for_capacity_locked(len(new_bytes))
            self._pending[patch_id] = pending

        return PatchPreview(
            patch_id=patch_id,
            path=path,
            expected_sha256=current_sha,
            new_sha256=new_sha,
            diff=diff_text,
            expires_in_seconds=self.ttl_seconds,
        )

    def commit_patch(
        self,
        *,
        patch_id: str,
        expected_sha256: str,
        path_validator: Callable[[Path], Path] | None = None,
    ) -> PatchCommitResult:
        """Consume a preview token, revalidate path/identity/SHA-256, and atomically write."""
        now = time.monotonic()
        with self._lock:
            pending = self._pending.pop(patch_id, None)
            self._purge_expired_locked(now)

        if pending is None:
            raise InvalidPatchTokenError(f"Unknown or already consumed patch_id: {patch_id}")
        if now > pending.expires_at:
            raise TokenExpiredError(f"Patch token expired: {patch_id}")

        expected_norm = expected_sha256.strip().lower()
        if expected_norm != pending.expected_sha256:
            raise HashMismatchError(
                f"expected_sha256 does not match preview token: {expected_norm} != {pending.expected_sha256}"
            )

        target_path = pending.resolved_path
        with self.file_lock(target_path):
            if path_validator is not None:
                revalidated = path_validator(target_path)
                if os.path.normcase(str(revalidated)) != os.path.normcase(str(target_path)):
                    raise PatchError("Resolved path changed between preview and commit.")

            if not target_path.is_file():
                raise FileNotFoundError(f"File disappeared before commit: {target_path}")

            # Revalidate current SHA-256 and file identity while holding the per-file lock
            # so concurrent commits against the same file cannot clobber each other.
            st = target_path.stat()
            current_sha = sha256_file(target_path)
            if current_sha != pending.expected_sha256:
                raise HashMismatchError(
                    f"File was modified concurrently: expected {pending.expected_sha256}, actual {current_sha}"
                )

            current_identity = (st.st_dev, st.st_ino)
            if current_identity != pending.file_identity:
                raise PatchError("File identity changed between preview and commit.")

            # Atomic write via temporary file in the same directory + os.replace.
            tmp_path: Path | None = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="wb",
                    dir=target_path.parent,
                    prefix=".gemini_win_mcp_",
                    suffix=".tmp",
                    delete=False,
                ) as tmp:
                    tmp_path = Path(tmp.name)
                    tmp.write(pending.new_bytes)
                    tmp.flush()
                    os.fsync(tmp.fileno())

                os.replace(tmp_path, target_path)
                tmp_path = None
            finally:
                if tmp_path is not None and tmp_path.exists():
                    try:
                        tmp_path.unlink()
                    except OSError:
                        pass

            # Post-write integrity verification.
            final_sha = sha256_file(target_path)
            if final_sha != pending.new_sha256:
                raise HashMismatchError(
                    f"Post-write SHA-256 verification failed: expected {pending.new_sha256}, actual {final_sha}"
                )

        return PatchCommitResult(
            path=target_path,
            previous_sha256=pending.expected_sha256,
            new_sha256=final_sha,
            bytes_written=len(pending.new_bytes),
        )
