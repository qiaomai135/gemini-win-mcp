# gemini-win-mcp

[![CI](https://github.com/qiaomai135/gemini-win-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/qiaomai135/gemini-win-mcp/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/gemini-win-mcp.svg)](https://pypi.org/project/gemini-win-mcp/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](pyproject.toml)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-qiaomai135-gemini-win-mcp-4cd253e4/badge.svg)](https://www.tensorblock.co/mcp/servers/github-qiaomai135-gemini-win-mcp-4cd253e4)

**English** | [简体中文](README.zh-CN.md)

> Connect Web AI clients (such as **Gemini Web**) directly to your local Windows workspaces via **Streamable HTTP**, **OAuth 2.1 (PKCE)**, and **on-demand tunneling** — without running an always-on background service.

## Why This Exists

Most filesystem MCP servers target local `stdio` clients (Claude Desktop, Cursor). Connecting a **Web-based AI** back to your own Windows PC hits three practical walls:

1. **Streamable HTTP + OAuth 2.1 (PKCE S256)** required by remote Web MCP connectors.
2. **Safe public exposure** without leaving an always-on daemon open to the internet.
3. **Preventing AI from corrupting long files** during multi-step edits.

`gemini-win-mcp` packages all three into a single, auditable, on-demand workflow.

> **Full capabilities out of the box, clear security boundaries**  
> `gemini-win-mcp` includes all 12 tools (filesystem operations, reversible OS Recycle Bin cleanup via `move_to_recycle_bin`, and non-interactive UTF-8 PowerShell via `run_powershell`). **Important:** `PathGuard` only validates `run_powershell`'s initial `working_dir` — commands executed by PowerShell run with your Windows user privileges and are **not** confined to `allowed_roots` or `denied_patterns` (tagged `destructiveHint: true`; whether a confirmation prompt is shown depends on your Web AI client). The `init` wizard requires an explicit `y`/`n` choice before enabling `run_powershell`, and you can toggle `[shell] enabled = false` or `security.allow_recycle_bin = false` in `config.toml` anytime.

## Preview

| Local OAuth 2.1 Consent Screen | Connected in Gemini Web (Connector Setup Preview) |
| :---: | :---: |
| ![Local OAuth 2.1 Consent Screen](docs/assets/oauth-consent.png) | ![Connected in Gemini Web Connector Preview](docs/assets/gemini-tools-connected.png) |

## Architecture

```mermaid
flowchart LR
    WebAI["Web AI Client\n(e.g. Gemini Web)"] -- "HTTPS + OAuth 2.1 (PKCE S256)" --> Tunnel["On-Demand Tunnel\n(ngrok / Cloudflare / Tailscale)"]
    Tunnel -- "127.0.0.1:8765/mcp" --> Auth["OAuth 2.1 + Bearer Middleware\n(RFC 9728 / 8414 / 8707 / 7591)"]
    Auth --> Server["gemini-win-mcp\n(Non-Admin Process)"]
    Server --> Guard["Default-Deny PathGuard\n(Allowlist + Denylist + Symlink/Junction Check)"]
    Guard --> FS["Allowed Local Workspaces\n(Obsidian Vault, Projects, etc.)"]
    Server --> Audit["Redacted JSONL audit.log"]
```

## Key Features

- **Default-Deny Workspace Allowlist**: Only explicitly configured directories are reachable. `.env`, `.git`, private keys (`*.pem`, `*.key`, `id_rsa*`), `..\` traversal, UNC paths, `\\?\` prefixes, NTFS Alternate Data Streams, reserved Windows device names (`CON`, `NUL`, `COM1`), and symlink/NTFS Junction escapes are blocked.
- **On-Demand Exposure (Single-Window Toggle)**: No Windows service or startup task. The generated `.bat` launcher uses **Windows Terminal (`wt.exe`) split panes** when available so closing one window severs both the local server and the public tunnel (supports spaces and non-ASCII/Chinese paths).
- **Two-Phase SHA-256 Atomic Patching**: `read_text_file_lines` → `preview_text_file_patch` → `commit_text_file_patch` holds a per-file lock to verify whole-file SHA-256 and file identity `(st_dev, st_ino)` before atomically replacing via `fsync` + `os.replace`, preventing concurrent clobbering while preserving Windows CRLF line endings automatically.
- **Self-Contained OAuth 2.1 (PKCE S256)**: Includes RFC 9728 / 8414 / 8707 metadata, rate-limited dynamic client registration, a local consent page with independent Approve/Deny forms (so pressing Enter never accidentally denies), PBKDF2-hashed local password with brute-force lockout and Windows DPAPI storage protection, 24h access tokens, rotating 30d refresh tokens, `/oauth/revoke`, and `revoke-sessions`.
- **Tunnel Agnostic**: Works out of the box with ngrok's free static dev domain (`--inspect=false` enabled by default), Cloudflare Named Tunnel, Tailscale Funnel, or a custom reverse proxy. See [`docs/TUNNELS.md`](docs/TUNNELS.md).
- **Redacted JSONL Audit Trail**: Logs every tool call, latency, and security rejection while redacting raw file content, patch diffs, shell command text (recording only SHA-256 & length), passwords, and tokens.

## 3-Minute Quick Start

### Prerequisites
- Windows 10/11 (standard, non-Administrator user account)
- Python `>= 3.11` and [`uv`](https://docs.astral.sh/uv/)
- A tunnel provider (e.g., [ngrok](https://ngrok.com/) free static dev domain — see [`docs/TUNNELS.md`](docs/TUNNELS.md))
- **Gemini Web connector eligibility** (if connecting via Gemini Web): Google currently requires a personal Google account (18+), US region, Web & App Activity enabled, and English UI for custom MCP connectors — see [Google's official help article](https://support.google.com/gemini/answer/17209137). Other Streamable HTTP + OAuth 2.1 MCP clients can connect without this restriction.

### 1. Install
Install from PyPI (recommended — keeps a persistent environment for the Desktop `.bat` launcher):
```powershell
uv tool install gemini-win-mcp
# or: pip install gemini-win-mcp
```

Or install from source:
```powershell
git clone https://github.com/qiaomai135/gemini-win-mcp.git
cd gemini-win-mcp
uv sync --no-editable
```
(`--no-editable` supports Windows project paths with non-ASCII characters on Python 3.11; if running from source, prefix commands below with `uv run --no-sync`.)

### 2. Run the interactive setup wizard
```powershell
gemini-win-mcp init
```
This walks you through selecting your allowed workspace directories, tunnel provider, and port, then generates:
- `config.toml` (git-ignored)
- `%LOCALAPPDATA%\gemini-win-mcp\oauth_state.json` (with a generated local authorization password)
- An optional Desktop `.bat` launcher (`Start-gemini-win-mcp.bat`)

### 3. Verify environment health
```powershell
gemini-win-mcp doctor
```

### 4. Start on demand & connect from Gemini Web
1. Double-click `Start-gemini-win-mcp.bat` (or run `gemini-win-mcp serve` alongside your tunnel).
2. In your Web AI client's MCP connector settings, enter your public MCP endpoint:
   `https://<your-dev-domain>.ngrok-free.dev/mcp` (or `https://mcp.example.com/mcp`).
3. Complete the OAuth consent page using your local password (run `gemini-win-mcp show-password` anytime to view it, `reset-password` to rotate it and revoke existing sessions, or `revoke-sessions` to invalidate all active tokens immediately).
4. Close the terminal window when finished to immediately disconnect.

## Exposed Tools (12)

| Category | Tool | Access | Notes |
| :--- | :--- | :--- | :--- |
| Navigation | `list_roots` | Read-only | Returns configured allowlist roots (never exposes full drive list) |
| Navigation | `list_directory` | Read-only | Lists allowed entries; hides protected/denied files & folders |
| Navigation | `create_folder` | Write | Creates a folder inside an allowed root |
| Navigation | `move_or_rename` | Destructive | Moves/renames within allowlist; refuses overwriting or moving a root |
| Cleanup | `move_to_recycle_bin` | Destructive | Reversible OS Recycle Bin delete (never permanent; files by default, directories require `allow_directory=true`; disable via `security.allow_recycle_bin = false`) |
| Reading | `read_text_file` | Read-only | Reads UTF-8 text up to `limits.max_read_chars` |
| Reading | `read_text_file_lines` | Read-only | Reads line ranges or `tail_lines`, returning whole-file `sha256` |
| Search | `search_files` | Read-only | Recursive filename/content search with pagination; skips binaries & denied paths |
| Writing | `write_text_file` | Destructive | Atomic UTF-8 write (`overwrite=false` by default) |
| Patching | `preview_text_file_patch` | Read-only | Verifies SHA-256 & unique substring match; returns diff + one-time `patch_id` |
| Patching | `commit_text_file_patch` | Destructive | Revalidates path, file identity & SHA-256, then atomically commits patch |
| Shell | `run_powershell` | Destructive | Runs non-interactive UTF-8 PowerShell (initial `working_dir` checked against `allowed_roots`, timeout & output caps, tagged `destructiveHint: true`; disable via `[shell] enabled = false`) |

## Recommended Preset: Gemini Web × Obsidian Vault

Add your Obsidian vault directory to `security.allowed_roots` in `config.toml`, then add a personalization / saved instruction in Gemini:

```text
Obsidian Vault root: C:\Users\YourName\Documents\ObsidianVault
For note tasks, search existing notes via my local MCP connector first, read with read_text_file_lines, and update files via preview_text_file_patch -> commit_text_file_patch while preserving [[wikilinks]].
```

## Security Model & Threat Boundaries

- **Protected against**:
  - Unauthenticated internet access (OAuth 2.1 PKCE `S256` + Bearer middleware)
  - Privilege escalation (refuses to launch as Administrator by default)
  - Directory traversal (`..\`), Windows extended/device prefixes (`\\?\`, `\\.\`), UNC paths, NTFS Alternate Data Streams (`file:stream`), reserved device names, and Symlink/NTFS Junction escapes
  - Secret leakage inside workspaces (`.env`, `.git`, `*.pem`, `*.key`, `id_rsa*`, `config.toml`, `audit.log`, `oauth_state.json`)
  - Accidental permanent deletion via filesystem tools (cleanup only moves to OS Recycle Bin; `move_to_recycle_bin` can also be disabled via `security.allow_recycle_bin = false`)
  - Concurrent edit clobbering (two-phase SHA-256 + per-file locking + inode identity checks)
- **Out of scope**:
  - **Commands executed inside `run_powershell`**: When `[shell] enabled = true`, `PathGuard` only checks the initial `working_dir`; PowerShell itself runs with your full non-admin Windows user permissions and is **not** sandboxed by `allowed_roots` or `denied_patterns`. If you want strict directory-level isolation, choose `n` in `gemini-win-mcp init` or set `[shell] enabled = false` in `config.toml`.
  - **Indirect prompt injection**: Malicious instructions hidden inside untrusted web pages or external documents could attempt to steer the AI into invoking `run_powershell` or modifying files. When working with untrusted content, consider disabling `[shell] enabled = false` or carefully reviewing every tool command before approving.
  - A compromised host OS or malicious local process running under the same Windows user account
  - Misconfiguration where an entire system drive (e.g. `C:\`) is manually added to `allowed_roots`

## Practical Tips & Troubleshooting

- **First-time ngrok blue screen**: Click **Visit Site** once on the ngrok free-tier interstitial to reach the local OAuth consent screen.
- **Authorize in a regular browser tab (not a desktop PWA window)**: If you click **Connect** from an installed Gemini desktop PWA window and Windows opens the OAuth page in a different browser, the callback loses the original session (`Account linking is required`). Complete the connection inside the same browser window.
- **Token lifetimes**: Access tokens last 24 hours and refresh tokens rotate with a 30-day lifetime (configurable in `[oauth]`). If a session expires, simply re-authorize once.
- **Web client confirmation dialogs**: Some Web AI frontends may stall if multiple `destructiveHint: true` calls (`write_text_file` / `commit_text_file_patch`) are queued concurrently in a single turn. Prefer applying multi-file edits sequentially when using manual approval prompts.

## Development & Testing

```powershell
uv sync --no-editable --extra dev
uv run --no-sync ruff check src tests
uv run --no-sync pytest -v
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for module internals and design details.

## Glama MCP Directory

Browse this server's tools, metadata, and quality score on [Glama](https://glama.ai/mcp/servers/qiaomai135/gemini-win-mcp):

<a href="https://glama.ai/mcp/servers/qiaomai135/gemini-win-mcp">
  <img width="380" height="200" src="https://glama.ai/mcp/servers/qiaomai135/gemini-win-mcp/badge" alt="gemini-win-mcp MCP server" />
</a>

## License

[MIT](LICENSE)
