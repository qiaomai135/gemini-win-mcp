"""Unit tests for Default-Deny PathGuard and Windows path-bypass defenses."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from gemini_win_mcp.config import AppConfig, _expand_windows_env_vars, expand_path, load_config
from gemini_win_mcp.security import PathAccessDenied, PathGuard


@pytest.fixture()
def workspace(tmp_path: Path) -> tuple[Path, Path, PathGuard]:
    allowed = tmp_path / "allowed_vault"
    outside = tmp_path / "outside_secret"
    allowed.mkdir()
    outside.mkdir()

    (allowed / "note.md").write_text("# Hello\n", encoding="utf-8")
    (outside / "secret.txt").write_text("top-secret", encoding="utf-8")

    audit_log = allowed / "audit.log"
    guard = PathGuard(
        allowed_roots=[allowed],
        denied_patterns=[
            "**/.git/**",
            "**/.env",
            "**/.env.*",
            "**/*.pem",
            "**/*.key",
            "**/id_rsa*",
            "**/config.toml",
        ],
        block_symlink_escape=True,
        extra_protected_paths=[audit_log],
    )
    return allowed, outside, guard


def test_allows_valid_file_inside_root(workspace: tuple[Path, Path, PathGuard]) -> None:
    allowed, _, guard = workspace
    resolved = guard.validate(allowed / "note.md", must_exist=True)
    assert resolved == (allowed / "note.md").resolve()


def test_blocks_path_outside_allowlist(workspace: tuple[Path, Path, PathGuard]) -> None:
    _, outside, guard = workspace
    with pytest.raises(PathAccessDenied) as exc_info:
        guard.validate(outside / "secret.txt")
    assert exc_info.value.reason == "outside_allowed_roots"


def test_blocks_dotdot_traversal(workspace: tuple[Path, Path, PathGuard]) -> None:
    allowed, _, guard = workspace
    traversal = f"{allowed}\\..\\outside_secret\\secret.txt"
    with pytest.raises(PathAccessDenied) as exc_info:
        guard.validate(traversal)
    assert exc_info.value.reason == "path_traversal"


def test_blocks_relative_path(workspace: tuple[Path, Path, PathGuard]) -> None:
    _, _, guard = workspace
    with pytest.raises(PathAccessDenied) as exc_info:
        guard.validate("note.md")
    assert exc_info.value.reason == "relative_path_not_allowed"


@pytest.mark.parametrize(
    "bad_path,expected_reason",
    [
        (r"\\?\C:\Windows\System32\cmd.exe", "device_or_extended_prefix"),
        (r"\\.\PhysicalDrive0", "device_or_extended_prefix"),
        (r"\\fileserver\share\secret.txt", "unc_network_path"),
        ("//fileserver/share/secret.txt", "unc_network_path"),
    ],
)
def test_blocks_windows_prefix_and_unc(
    workspace: tuple[Path, Path, PathGuard],
    bad_path: str,
    expected_reason: str,
) -> None:
    _, _, guard = workspace
    with pytest.raises(PathAccessDenied) as exc_info:
        guard.validate(bad_path)
    assert exc_info.value.reason == expected_reason


@pytest.mark.parametrize("name", ["CON", "nul", "PRN.txt", "sub\\COM1.log", "LPT9"])
def test_blocks_reserved_windows_device_names(
    workspace: tuple[Path, Path, PathGuard],
    name: str,
) -> None:
    allowed, _, guard = workspace
    with pytest.raises(PathAccessDenied) as exc_info:
        guard.validate(f"{allowed}\\{name}")
    assert exc_info.value.reason == "reserved_device_name"


@pytest.mark.skipif(os.name != "nt", reason="Windows-only NTFS ADS and case-insensitivity tests")
def test_windows_case_insensitivity_and_ads(workspace: tuple[Path, Path, PathGuard]) -> None:
    allowed, _, guard = workspace
    # Mixed-case path inside allowed root should pass on Windows.
    mixed = str(allowed / "NOTE.MD").swapcase()
    resolved = guard.validate(mixed)
    assert os.path.normcase(str(resolved)) == os.path.normcase(str((allowed / "note.md").resolve()))

    # Alternate Data Stream syntax must be rejected.
    ads_path = f"{allowed}\\note.md:hidden_stream"
    with pytest.raises(PathAccessDenied) as exc_info:
        guard.validate(ads_path)
    assert exc_info.value.reason == "alternate_data_stream"


@pytest.mark.parametrize(
    "rel_target",
    [
        ".env",
        "project/.ENV.production",
        ".git/config",
        "nested/.git/HEAD",
        "certs/private.pem",
        "keys/API.KEY",
        "ssh/id_rsa",
        "config.toml",
    ],
)
def test_blocks_denied_patterns_case_insensitively(
    workspace: tuple[Path, Path, PathGuard],
    rel_target: str,
) -> None:
    allowed, _, guard = workspace
    with pytest.raises(PathAccessDenied) as exc_info:
        guard.validate(allowed / rel_target)
    assert exc_info.value.reason.startswith("denied_pattern:")


def test_blocks_extra_protected_path(workspace: tuple[Path, Path, PathGuard]) -> None:
    allowed, _, guard = workspace
    with pytest.raises(PathAccessDenied) as exc_info:
        guard.validate(allowed / "audit.log")
    assert exc_info.value.reason == "protected_internal_path"


@pytest.mark.skipif(os.name != "nt", reason="NTFS junction test runs on Windows")
def test_blocks_ntfs_junction_escape(workspace: tuple[Path, Path, PathGuard]) -> None:
    allowed, outside, guard = workspace
    junction = allowed / "escape_junction"
    proc = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(junction), str(outside)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        pytest.skip(f"Unable to create NTFS junction: {proc.stderr.strip()}")

    with pytest.raises(PathAccessDenied) as exc_info:
        guard.validate(junction / "secret.txt")
    assert exc_info.value.reason == "symlink_or_junction_escape"


def test_config_loads_example_toml(tmp_path: Path) -> None:
    cfg_file = tmp_path / "config.toml"
    cfg_file.write_text(
        '[server]\nport = 8765\npublic_url = "https://demo.ngrok-free.dev/"\n'
        '[security]\nallowed_roots = ["%TEMP%"]\n',
        encoding="utf-8",
    )
    cfg = load_config(cfg_file)
    assert isinstance(cfg, AppConfig)
    assert cfg.server.public_url == "https://demo.ngrok-free.dev"
    assert len(cfg.resolved_allowed_roots()) == 1


@pytest.mark.skipif(os.name != "nt", reason="Windows drive-letter check runs on Windows")
def test_blocks_drive_relative_root_path_on_windows(
    workspace: tuple[Path, Path, PathGuard],
) -> None:
    _, _, guard = workspace
    with pytest.raises(PathAccessDenied) as exc_info:
        guard.validate(r"\Windows\System32")
    assert exc_info.value.reason == "missing_drive_letter"


def test_contains_protected_path(tmp_path: Path) -> None:
    root = tmp_path / "vault"
    nested = root / "internal" / "deep"
    sibling = root / "other"
    nested.mkdir(parents=True)
    sibling.mkdir(parents=True)
    protected = nested / "state.json"
    protected.write_text("{}", encoding="utf-8")

    guard = PathGuard(allowed_roots=[root], extra_protected_paths=[protected])
    assert guard.contains_protected_path(root / "internal") is True
    assert guard.contains_protected_path(nested) is True
    assert guard.contains_protected_path(sibling) is False


def test_expand_path_handles_windows_env_vars(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target_base = tmp_path / "localappdata"
    monkeypatch.setenv("LOCALAPPDATA", str(target_base))

    assert _expand_windows_env_vars(r"%LOCALAPPDATA%\gemini-win-mcp") == (
        f"{target_base}\\gemini-win-mcp"
    )
    resolved = expand_path(r"%LOCALAPPDATA%\gemini-win-mcp")
    assert resolved == target_base / "gemini-win-mcp"
