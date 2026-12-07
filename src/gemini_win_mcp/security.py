"""Default-Deny path security guard and Windows privilege checks."""

from __future__ import annotations

import ctypes
import os
import re
from collections.abc import Sequence
from pathlib import Path

RESERVED_WINDOWS_NAMES: frozenset[str] = frozenset(
    {
        "CON",
        "PRN",
        "AUX",
        "NUL",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


class PathAccessDenied(PermissionError):
    """Raised when a path violates allowlist, denylist, or traversal rules."""

    def __init__(self, reason: str, raw_path: str = "") -> None:
        self.reason = reason
        self.raw_path = raw_path
        message = (
            f"Path access denied ({reason}): {raw_path}"
            if raw_path
            else f"Path access denied: {reason}"
        )
        super().__init__(message)


def is_running_as_admin() -> bool:
    """Return True if the current process holds Administrator / root privileges."""
    if os.name == "nt":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    """Convert a POSIX-style glob with `**` support into a case-insensitive regex."""
    normalized = pattern.replace("\\", "/").strip()
    i = 0
    n = len(normalized)
    out: list[str] = ["^"]
    while i < n:
        ch = normalized[i]
        if ch == "*":
            if i + 1 < n and normalized[i + 1] == "*":
                # Match zero or more path segments for `**/`
                if i + 2 < n and normalized[i + 2] == "/":
                    out.append("(?:.*/)?")
                    i += 3
                else:
                    out.append(".*")
                    i += 2
            else:
                out.append("[^/]*")
                i += 1
        elif ch == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(ch))
            i += 1
    out.append("$")
    return re.compile("".join(out), re.IGNORECASE)


def _is_within_directory(target: str, root: str) -> bool:
    """Check whether `target` is equal to or inside `root`, handling Windows case rules."""
    norm_target = os.path.normcase(os.path.normpath(target))
    norm_root = os.path.normcase(os.path.normpath(root))

    target_drive, _ = os.path.splitdrive(norm_target)
    root_drive, _ = os.path.splitdrive(norm_root)
    if target_drive != root_drive:
        return False

    try:
        return os.path.commonpath([norm_target, norm_root]) == norm_root
    except ValueError:
        return False


def _split_raw_segments(raw_path: str) -> list[str]:
    return [seg for seg in re.split(r"[\\/]+", raw_path) if seg]


class PathGuard:
    """Validates file system paths against a Default-Deny allowlist and denylist."""

    def __init__(
        self,
        allowed_roots: Sequence[str | Path],
        denied_patterns: Sequence[str] = (),
        *,
        block_symlink_escape: bool = True,
        extra_protected_paths: Sequence[str | Path] = (),
    ) -> None:
        self.block_symlink_escape = block_symlink_escape
        self._allowed_roots: list[Path] = []
        seen: set[str] = set()
        for root in allowed_roots:
            resolved = Path(os.path.realpath(os.path.abspath(str(root))))
            key = os.path.normcase(str(resolved))
            if key not in seen:
                seen.add(key)
                self._allowed_roots.append(resolved)

        self._protected_paths: list[Path] = [
            Path(os.path.realpath(os.path.abspath(str(p)))) for p in extra_protected_paths
        ]
        self._denied_regexes: list[tuple[str, re.Pattern[str]]] = []
        for pat in denied_patterns:
            cleaned = pat.strip()
            if not cleaned:
                continue
            self._denied_regexes.append((cleaned, _glob_to_regex(cleaned)))
            # A directory-tree pattern like `**/.git/**` must also deny the `.git` directory itself.
            norm_pat = cleaned.replace("\\", "/")
            if norm_pat.endswith("/**") and len(norm_pat) > 3:
                self._denied_regexes.append((cleaned, _glob_to_regex(norm_pat[:-3])))

    @property
    def allowed_roots(self) -> tuple[Path, ...]:
        return tuple(self._allowed_roots)

    def contains_protected_path(self, directory: Path) -> bool:
        """Return True if any explicitly protected path resides inside `directory`."""
        dir_canonical = os.path.realpath(os.path.abspath(str(directory)))
        return any(
            _is_within_directory(str(protected), dir_canonical)
            for protected in self._protected_paths
        )

    def validate(self, raw_path: str | Path, *, must_exist: bool = False) -> Path:
        """Validate and return the resolved canonical path, or raise PathAccessDenied."""
        raw = str(raw_path).strip()
        if not raw:
            raise PathAccessDenied("empty_path", raw)
        if "\x00" in raw:
            raise PathAccessDenied("nul_byte", raw)

        # 1. Block Windows extended-length/device prefixes and UNC network paths.
        if raw.startswith(("\\\\?\\", "\\\\.\\", "//?/", "//./")):
            raise PathAccessDenied("device_or_extended_prefix", raw)
        if raw.startswith(("\\\\", "//")):
            raise PathAccessDenied("unc_network_path", raw)

        # 2. Block NTFS Alternate Data Streams (colon outside Windows drive letter).
        if os.name == "nt":
            colon_positions = [idx for idx, ch in enumerate(raw) if ch == ":"]
            if len(colon_positions) > 1 or (len(colon_positions) == 1 and colon_positions[0] != 1):
                raise PathAccessDenied("alternate_data_stream", raw)

        # 3. Explicitly reject `..` traversal segments before normalization.
        segments = _split_raw_segments(raw)
        if any(seg == ".." for seg in segments):
            raise PathAccessDenied("path_traversal", raw)

        # 4. Reject Windows reserved device names (e.g. CON, NUL, PRN.txt, COM1).
        for idx, seg in enumerate(segments):
            # Skip Windows drive token like `C:`
            if idx == 0 and len(seg) == 2 and seg[1] == ":" and seg[0].isalpha():
                continue
            stem = seg.split(".", 1)[0].rstrip(" ").upper()
            if stem in RESERVED_WINDOWS_NAMES:
                raise PathAccessDenied("reserved_device_name", raw)

        # 5. Require an absolute path (and explicit drive letter on Windows).
        if not os.path.isabs(raw):
            raise PathAccessDenied("relative_path_not_allowed", raw)
        if os.name == "nt" and not os.path.splitdrive(raw)[0]:
            raise PathAccessDenied("missing_drive_letter", raw)

        if not self._allowed_roots:
            raise PathAccessDenied("no_allowed_roots_configured", raw)

        # 6. Resolve canonical path (expanding symlinks and NTFS junctions).
        lexical = os.path.abspath(os.path.normpath(raw))
        canonical = os.path.realpath(lexical) if self.block_symlink_escape else lexical

        # 7. Check allowlist membership.
        matched_root: Path | None = None
        for root in self._allowed_roots:
            if _is_within_directory(canonical, str(root)):
                matched_root = root
                break
        if matched_root is None:
            # Distinguish symlink escape from ordinary out-of-bounds access for clearer auditing.
            if self.block_symlink_escape and any(
                _is_within_directory(lexical, str(root)) for root in self._allowed_roots
            ):
                raise PathAccessDenied("symlink_or_junction_escape", raw)
            raise PathAccessDenied("outside_allowed_roots", raw)

        # 8. Check explicit protected paths (e.g., config.toml, audit.log, state_dir).
        for protected in self._protected_paths:
            if _is_within_directory(canonical, str(protected)):
                raise PathAccessDenied("protected_internal_path", raw)

        # 9. Check secondary denylist glob patterns against relative and full POSIX paths.
        rel_path = os.path.relpath(canonical, str(matched_root))
        rel_posix = "" if rel_path == "." else rel_path.replace("\\", "/")
        full_posix = canonical.replace("\\", "/")
        for pat, regex in self._denied_regexes:
            if (rel_posix and regex.match(rel_posix)) or regex.match(full_posix):
                raise PathAccessDenied(f"denied_pattern:{pat}", raw)

        resolved = Path(canonical)
        if must_exist and not resolved.exists():
            raise FileNotFoundError(f"Path does not exist: {resolved}")
        return resolved
