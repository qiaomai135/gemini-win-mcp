"""Unit tests for the gemini-win-mcp CLI (`init`, `show-password`, `reset-password`, `doctor`)."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from gemini_win_mcp import cli as cli_mod
from gemini_win_mcp.cli import main, render_config_toml, render_launcher_bat
from gemini_win_mcp.config import AppConfig, SecurityConfig, ServerConfig, TunnelConfig, load_config


def test_render_config_toml_roundtrip_with_windows_backslashes(tmp_path: Path) -> None:
    vault = tmp_path / "Obsidian Vault"
    vault.mkdir()
    cfg = AppConfig(
        server=ServerConfig(port=8766, public_url="https://mcp.example.com"),
        security=SecurityConfig(allowed_roots=[str(vault)]),
        tunnel=TunnelConfig(provider="ngrok", domain="mcp.example.com"),
    )
    out = tmp_path / "roundtrip.toml"
    out.write_text(render_config_toml(cfg), encoding="utf-8")

    loaded = load_config(out)
    assert loaded.server.port == 8766
    assert loaded.server.public_url == "https://mcp.example.com"
    assert loaded.resolved_allowed_roots() == [vault.resolve()]
    assert loaded.tunnel.domain == "mcp.example.com"


def test_cli_init_non_interactive_generates_config_password_and_launcher(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))
    vault = tmp_path / "vault"
    vault.mkdir()
    cfg_path = tmp_path / "config.toml"
    bat_path = tmp_path / "Start-gemini-win-mcp.bat"

    rc = main(
        [
            "init",
            "--non-interactive",
            "--config",
            str(cfg_path),
            "--root",
            str(vault),
            "--port",
            "8777",
            "--provider",
            "ngrok",
            "--domain",
            "mcp.example.com",
            "--launcher-out",
            str(bat_path),
        ]
    )
    assert rc == 0
    assert cfg_path.is_file()
    assert bat_path.is_file()

    bat_text = bat_path.read_text(encoding="utf-8")
    assert "{{" not in bat_text
    assert "--inspect=false" in bat_text
    assert "wt.exe" in bat_text
    assert "8777" in bat_text

    # Re-running init without --force must refuse to overwrite existing config.
    rc_dup = main(
        [
            "init",
            "--non-interactive",
            "--config",
            str(cfg_path),
            "--root",
            str(vault),
        ]
    )
    assert rc_dup == 1

    # show-password returns the initialized password; reset-password rotates it.
    capsys.readouterr()
    assert main(["show-password", "--config", str(cfg_path)]) == 0
    pwd1 = capsys.readouterr().out.strip()
    assert len(pwd1) >= 16

    assert main(["reset-password", "--config", str(cfg_path), "--password", "CustomPass1234"]) == 0
    capsys.readouterr()
    assert main(["show-password", "--config", str(cfg_path)]) == 0
    pwd2 = capsys.readouterr().out.strip()
    assert pwd2 == "CustomPass1234"
    assert pwd2 != pwd1


def test_cli_doctor_passes_healthy_and_fails_on_missing_root_or_admin(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))
    monkeypatch.setattr(cli_mod, "is_running_as_admin", lambda: False)

    vault = tmp_path / "vault"
    vault.mkdir()
    cfg_path = tmp_path / "config.toml"
    assert (
        main(
            [
                "init",
                "--non-interactive",
                "--config",
                str(cfg_path),
                "--root",
                str(vault),
                "--port",
                "18765",
                "--provider",
                "manual",
                "--public-url",
                "https://mcp.example.com",
            ]
        )
        == 0
    )
    capsys.readouterr()

    # Healthy configuration passes doctor.
    assert main(["doctor", "--config", str(cfg_path)]) == 0
    out_ok = capsys.readouterr().out
    assert "[FAIL]" not in out_ok
    assert "[OK] Running as standard (non-admin) user" in out_ok

    # Simulated admin privilege causes doctor to fail.
    monkeypatch.setattr(cli_mod, "is_running_as_admin", lambda: True)
    assert main(["doctor", "--config", str(cfg_path)]) == 1
    out_admin = capsys.readouterr().out
    assert "[FAIL] Process is running with Administrator/root privileges" in out_admin

    # Non-existent allowed root causes doctor to fail.
    monkeypatch.setattr(cli_mod, "is_running_as_admin", lambda: False)
    vault.rmdir()
    assert main(["doctor", "--config", str(cfg_path)]) == 1
    out_missing = capsys.readouterr().out
    assert "Allowed root does not exist" in out_missing


def test_example_config_toml_loads_cleanly() -> None:
    example_path = Path(__file__).resolve().parents[1] / "config.example.toml"
    cfg = load_config(example_path)
    assert cfg.limits.max_file_bytes == 10 * 1024 * 1024
    assert cfg.limits.max_search_scanned_files == 5000
    assert cfg.limits.max_pending_patches == 32
    assert cfg.limits.max_pending_patch_bytes == 32 * 1024 * 1024
    assert cfg.security.allow_recycle_bin is True
    assert cfg.shell.enabled is True


def test_render_launcher_bat_fallbacks_empty_public_url(tmp_path: Path) -> None:
    vault = tmp_path / "vault"
    vault.mkdir()
    cfg = AppConfig(
        server=ServerConfig(host="127.0.0.1", port=8899, public_url=""),
        security=SecurityConfig(allowed_roots=[str(vault)]),
        tunnel=TunnelConfig(provider="manual"),
    )
    bat = render_launcher_bat(cfg, config_path=tmp_path / "config.toml")
    assert 'set "MCP_PUBLIC_URL=http://127.0.0.1:8899"' in bat
    assert "{{" not in bat


@pytest.mark.skipif(os.name != "nt", reason="Real cmd.exe launcher execution test runs on Windows")
@pytest.mark.parametrize(
    "dir_label",
    ["nospace", "Program Files (x86) Space", "测试中文目录 (含空格)"],
)
def test_launcher_bat_commands_execute_in_real_cmd(tmp_path: Path, dir_label: str) -> None:
    base = tmp_path / dir_label
    base.mkdir(parents=True)
    py_stub = base / "python_stub.cmd"
    tunnel_stub = base / "tunnel_stub.cmd"
    cfg_path = base / "config.toml"
    cfg_path.write_text("", encoding="utf-8")

    py_stub.write_text("@echo PY_OK %*\r\n", encoding="utf-8")
    tunnel_stub.write_text("@echo TUNNEL_OK %*\r\n", encoding="utf-8")

    cfg = AppConfig(
        server=ServerConfig(host="127.0.0.1", port=18777, public_url="https://mcp.example.com"),
        security=SecurityConfig(allowed_roots=[str(base)]),
        tunnel=TunnelConfig(
            provider="cloudflared",
            binary_path=str(tunnel_stub),
            domain="my-cf-tunnel",
        ),
    )
    bat_text = render_launcher_bat(
        cfg,
        config_path=cfg_path,
        project_dir=base,
        python_exe=py_stub,
    )
    assert "chcp 65001 >nul" in bat_text
    assert '""' not in bat_text.replace('call "%PYTHON_EXE%"', "").replace('"%CONFIG_PATH%""', "")

    # Extract `chcp`, variable assignments, existence checks, and SERVER_CMD / TUNNEL_CMD
    # from the rendered launcher and run in real `cmd.exe /c` (including Chinese & spaced paths).
    assigns = [
        line
        for line in bat_text.splitlines()
        if re.match(r'^set "(PROJECT_DIR|PYTHON_EXE|CONFIG_PATH|MCP_|TUNNEL_|NGROK_)', line)
    ]
    harness = base / "verify_commands.bat"
    harness.write_text(
        "\r\n".join(
            [
                "@echo off",
                "chcp 65001 >nul",
                "setlocal EnableExtensions",
                *assigns,
                'if not exist "%PYTHON_EXE%" exit /b 9',
                'if not exist "%CONFIG_PATH%" exit /b 10',
                'set "SERVER_CMD=call "%PYTHON_EXE%" -m gemini_win_mcp.cli serve --config "%CONFIG_PATH%""',
                'set "TUNNEL_CMD=call "%TUNNEL_BINARY%" tunnel run %TUNNEL_DOMAIN%"',
                "cmd /c %SERVER_CMD%",
                "if errorlevel 1 exit /b 11",
                "cmd /c %TUNNEL_CMD%",
                "if errorlevel 1 exit /b 12",
                "exit /b 0",
            ]
        )
        + "\r\n",
        encoding="utf-8",
    )

    proc = subprocess.run(
        ["cmd.exe", "/c", str(harness)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr!r} stdout={proc.stdout!r}"
    assert "PY_OK -m gemini_win_mcp.cli serve --config" in proc.stdout
    assert str(cfg_path) in proc.stdout
    assert "TUNNEL_OK tunnel run my-cf-tunnel" in proc.stdout


def test_gitignore_preserves_launcher_templates_and_ignores_runtime_files(
    tmp_path: Path,
) -> None:
    git = shutil.which("git")
    if git is None:
        pytest.skip("Git is required to check the repository's ignore rules")

    gitignore = Path(__file__).resolve().parents[1] / ".gitignore"
    shutil.copyfile(gitignore, tmp_path / ".gitignore")
    subprocess.run([git, "init", "--quiet", "--template="], cwd=tmp_path, check=True)

    runtime_paths = ["oauth_state.json", "Start-gemini-win-mcp.bat"]
    template_paths = ["scripts/start-template.bat", "src/gemini_win_mcp/templates/start-template.bat"]
    result = subprocess.run(
        [
            git, "-c", "core.ignorecase=true",
            "-c", f"core.excludesFile={tmp_path / 'global-excludes'}",
            "check-ignore", "--no-index", "--", *runtime_paths, *template_paths,
        ],
        cwd=tmp_path,
        check=True,
        capture_output=True,
        text=True,
    )
    assert result.stdout.splitlines() == runtime_paths


def test_cli_init_cloudflared_interactive_and_non_interactive(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))
    vault = tmp_path / "vault"
    vault.mkdir()

    # Non-interactive cloudflared keeps tunnel name separate from public HTTPS origin.
    cfg_ni = tmp_path / "cf_ni.toml"
    bat_ni = tmp_path / "cf_ni.bat"
    rc_ni = main(
        [
            "init",
            "--non-interactive",
            "--config",
            str(cfg_ni),
            "--root",
            str(vault),
            "--provider",
            "cloudflared",
            "--domain",
            "gemini-win-mcp-tunnel",
            "--public-url",
            "https://mcp.example.com",
            "--launcher-out",
            str(bat_ni),
            "--disable-shell",
        ]
    )
    assert rc_ni == 0
    loaded_ni = load_config(cfg_ni)
    assert loaded_ni.tunnel.provider == "cloudflared"
    assert loaded_ni.tunnel.domain == "gemini-win-mcp-tunnel"
    assert loaded_ni.server.public_url == "https://mcp.example.com"
    assert loaded_ni.shell.enabled is False
    assert 'set "TUNNEL_DOMAIN=gemini-win-mcp-tunnel"' in bat_ni.read_text(encoding="utf-8")

    # Interactive cloudflared wizard prompts for tunnel name, public origin, and shell opt-in.
    cfg_int = tmp_path / "cf_int.toml"
    answers = iter(
        [
            str(vault),  # allowed roots
            "cloudflared",  # provider
            "8765",  # port
            "my-named-tunnel",  # Cloudflare Tunnel name
            "https://notes.example.com",  # Public HTTPS origin
            "",  # binary path
            "n",  # generate launcher
            "",  # blank Enter must not bypass the explicit y/n shell prompt
            "n",  # explicitly disable run_powershell
        ]
    )
    monkeypatch.setattr("builtins.input", lambda _prompt="": next(answers))
    rc_int = main(["init", "--config", str(cfg_int)])
    assert rc_int == 0
    loaded_int = load_config(cfg_int)
    assert loaded_int.tunnel.domain == "my-named-tunnel"
    assert loaded_int.server.public_url == "https://notes.example.com"
    assert loaded_int.shell.enabled is False


def test_cli_reset_password_and_revoke_sessions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    import json

    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "localappdata"))
    vault = tmp_path / "vault"
    vault.mkdir()
    cfg_path = tmp_path / "config.toml"
    assert (
        main(
            [
                "init",
                "--non-interactive",
                "--config",
                str(cfg_path),
                "--root",
                str(vault),
                "--provider",
                "manual",
                "--public-url",
                "https://mcp.example.com",
            ]
        )
        == 0
    )

    state_file = tmp_path / "localappdata" / "gemini-win-mcp" / "oauth_state.json"
    state = json.loads(state_file.read_text(encoding="utf-8"))
    secret_before = state["signing_secret"]
    state["refresh_tokens"]["fakehash"] = {"client_id": "c1", "scope": "mcp:tools", "exp": 9999999999}
    state_file.write_text(json.dumps(state), encoding="utf-8")

    # --keep-sessions preserves signing_secret and refresh_tokens.
    assert (
        main(
            [
                "reset-password",
                "--config",
                str(cfg_path),
                "--password",
                "KeepSessionPass1",
                "--keep-sessions",
            ]
        )
        == 0
    )
    state_kept = json.loads(state_file.read_text(encoding="utf-8"))
    assert state_kept["signing_secret"] == secret_before
    assert "fakehash" in state_kept["refresh_tokens"]

    # Default reset-password revokes sessions (rotates signing_secret & clears refresh_tokens).
    assert (
        main(
            [
                "reset-password",
                "--config",
                str(cfg_path),
                "--password",
                "RevokeSessionPass2",
            ]
        )
        == 0
    )
    state_revoked = json.loads(state_file.read_text(encoding="utf-8"))
    assert state_revoked["signing_secret"] != secret_before
    assert state_revoked["refresh_tokens"] == {}

    # Dedicated revoke-sessions command also rotates signing_secret and clears refresh_tokens.
    secret_mid = state_revoked["signing_secret"]
    state_revoked["refresh_tokens"]["anotherhash"] = {
        "client_id": "c2",
        "scope": "mcp:tools",
        "exp": 9999999999,
    }
    state_file.write_text(json.dumps(state_revoked), encoding="utf-8")
    capsys.readouterr()
    assert main(["revoke-sessions", "--config", str(cfg_path)]) == 0
    out = capsys.readouterr().out
    assert "refresh_tokens_revoked=1" in out
    state_after = json.loads(state_file.read_text(encoding="utf-8"))
    assert state_after["signing_secret"] != secret_mid
    assert state_after["refresh_tokens"] == {}
