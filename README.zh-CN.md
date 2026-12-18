# gemini-win-mcp

[![CI](https://github.com/qiaomai135/gemini-win-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/qiaomai135/gemini-win-mcp/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/gemini-win-mcp.svg)](https://pypi.org/project/gemini-win-mcp/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB.svg)](pyproject.toml)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-qiaomai135-gemini-win-mcp-4cd253e4/badge.svg)](https://www.tensorblock.co/mcp/servers/github-qiaomai135-gemini-win-mcp-4cd253e4)

[English](README.md) | **简体中文**

> 通过 **Streamable HTTP**、**OAuth 2.1 (PKCE)** 和 **按需公网隧道**，让网页版 AI（如 **Gemini Web**）安全直连你的 Windows 本地工作区——无需常驻后台服务，双击开启、关窗即断。

## 为什么做这个项目

大多数本地文件系统 MCP 服务器面向的是 `stdio` 本地客户端（Claude Desktop、Cursor 等）。如果要把 **网页版 AI** 连回自己的 Windows 电脑，往往会卡在三件事上：

1. **Streamable HTTP + OAuth 2.1 (PKCE S256)**：远程 Web MCP 连接器强制要求的鉴权与传输协议。
2. **安全按需暴露**：既要公网可达，又不想在电脑上留一个 24 小时常驻的开放后台。
3. **防止 AI 改坏长文件**：多轮编辑几千字笔记或代码时，整文件覆盖极易出错或被并发覆盖。

`gemini-win-mcp` 将这三者打包成一个开箱即用、可审计、即开即断的 Windows 工作流。

> **开箱即用满血能力，安全边界透明可选**  
> `gemini-win-mcp` 提供完整 12 个工具（受控文件读写、可撤销系统回收站清理 `move_to_recycle_bin`、非交互 UTF-8 PowerShell `run_powershell`）。**重要说明**：`PathGuard` 仅校验 `run_powershell` 的初始工作目录（`working_dir`），PowerShell 进程以你当前普通 Windows 用户权限运行，**不受 `allowed_roots` 白名单与黑名单约束**（已标记 `destructiveHint: true`，是否弹窗确认取决于所用 Web AI 客户端）。`init` 向导会要求你显式输入 `y`/`n` 决定是否启用，也可随时在 `config.toml` 中设置 `[shell] enabled = false` 或 `security.allow_recycle_bin = false` 关闭。

## 效果预览

| 本地 OAuth 2.1 授权确认页（明示白名单目录） | Gemini 网页端接入成功（连接器同步示例） |
| :---: | :---: |
| ![本地 OAuth 2.1 授权确认页](docs/assets/oauth-consent.png) | ![Gemini 网页端接入成功](docs/assets/gemini-tools-connected.png) |

## 架构概览

```mermaid
flowchart LR
    WebAI["网页版 AI 客户端\n(如 Gemini Web)"] -- "HTTPS + OAuth 2.1 (PKCE S256)" --> Tunnel["按需公网隧道\n(ngrok / Cloudflare / Tailscale)"]
    Tunnel -- "127.0.0.1:8765/mcp" --> Auth["OAuth 2.1 + Bearer 中间件\n(RFC 9728 / 8414 / 8707 / 7591)"]
    Auth --> Server["gemini-win-mcp\n(普通用户权限进程)"]
    Server --> Guard["默认拒绝 PathGuard\n(白名单 + 黑名单 + Symlink/Junction 防逃逸)"]
    Guard --> FS["授权的本地工作区\n(Obsidian 笔记库、项目目录等)"]
    Server --> Audit["自动脱敏 JSONL 审计日志"]
```

## 核心特性

- **默认拒绝（Default-Deny）白名单隔离**：仅放行明确配置的目录。自动拦截 `.env`、`.git`、私钥（`*.pem`、`*.key`、`id_rsa*`）、`config.toml`、`audit.log`、`oauth_state.json`，以及 `..\` 路径穿越、UNC 网络路径、`\\?\` 前缀、NTFS 备用数据流（ADS）、Windows 保留设备名（`CON`、`NUL`、`COM1`）和符号链接 / NTFS Junction 逃逸。
- **按需暴露（单窗口一键开关）**：不注册 Windows 服务、不写开机自启。生成的桌面 `.bat` 启动器在有 **Windows Terminal (`wt.exe`)** 时自动单窗分屏，关掉一个窗口即可同时切断本地服务与公网隧道（支持中文目录与含空格路径）。
- **两阶段 SHA-256 原子补丁**：`read_text_file_lines` → `preview_text_file_patch` → `commit_text_file_patch` 在提交前通过文件级互斥锁复验整文件 SHA-256 与文件身份 `(st_dev, st_ino)`，经 `fsync` + `os.replace` 原子替换落盘，并自动保持 Windows 的 CRLF 换行格式。
- **自包含 OAuth 2.1 (PKCE S256)**：内置 RFC 9728 / 8414 / 8707 元数据、限流保护的动态客户端注册（DCR）、防回车误拒的独立 Approve/Deny 本地授权页、PBKDF2 密码校验与暴力破解锁定、Windows DPAPI 加密静态存储密码、24 小时访问令牌、30 天轮换刷新令牌，以及 `/oauth/revoke` 与一键吊销全部会话。
- **不绑定单一隧道商**：默认适配 ngrok 免费静态开发域名（默认开启 `--inspect=false` 关闭本地明文抓包），也支持 Cloudflare Named Tunnel、Tailscale Funnel 或自定义反向代理。详见 [`docs/TUNNELS.md`](docs/TUNNELS.md)。
- **自动脱敏的 JSONL 审计日志**：记录每次工具调用、耗时与安全拦截，同时自动脱敏文件正文、补丁 Diff、Shell 命令原文（仅记 SHA-256 与长度）、密码与令牌。

## 3 分钟快速上手

### 环境准备
- Windows 10/11（**标准非管理员用户**）
- Python `>= 3.11` 与 [`uv`](https://docs.astral.sh/uv/)
- 一个支持固定域名的 HTTPS 隧道（推荐免费 [ngrok](https://ngrok.com/) 静态开发域名，配置步骤见 [`docs/TUNNELS.md`](docs/TUNNELS.md)）
- **Gemini 网页端账号门槛**（若通过 Gemini Web 接入）：Google 目前要求使用年满 18 岁的个人 Google 账号、位于美国地区、开启 Web 与应用活动记录，并将界面设为英语——详见 [Google 官方接入说明](https://support.google.com/gemini/answer/17209137)。其他支持 Streamable HTTP + OAuth 2.1 的 MCP 客户端不受此限制。

### 1. 安装
直接从 PyPI 安装（推荐，保留持久运行环境，生成的桌面 `.bat` 启动器可长期稳定使用）：
```powershell
uv tool install gemini-win-mcp
# 或使用 pip：pip install gemini-win-mcp
```

也可以从源码安装：
```powershell
git clone https://github.com/qiaomai135/gemini-win-mcp.git
cd gemini-win-mcp
uv sync --no-editable
```
> 使用 `--no-editable` 可确保在 Python 3.11 + 中文 Windows 目录下稳定运行；若从源码运行，给下面每条命令加上 `uv run --no-sync` 前缀即可。

### 2. 运行交互式初始化向导
```powershell
gemini-win-mcp init
```
向导会依次引导你选择允许 AI 访问的工作区目录、隧道类型与端口，并自动生成：
- `config.toml`（已被 `.gitignore` 忽略，仅留本地）
- `%LOCALAPPDATA%\gemini-win-mcp\oauth_state.json`（含随机生成的本地授权密码，Windows 下使用 DPAPI 加密存储）
- 可选的桌面一键启动器（`Start-gemini-win-mcp.bat`）

### 3. 运行环境自检
```powershell
gemini-win-mcp doctor
```

### 4. 按需启动并连入 Gemini 网页端
1. 双击桌面上的 `Start-gemini-win-mcp.bat`（或手工运行 `gemini-win-mcp serve` 并同时启动隧道）。
2. 在网页版 AI 客户端的自定义 MCP 连接器中填入你的公网端点：
   `https://<your-dev-domain>.ngrok-free.dev/mcp`（或 `https://mcp.example.com/mcp`）。
3. 在弹出的本地授权确认页核对允许访问的目录，输入本地授权密码批准即可：
   - 查看密码：`gemini-win-mcp show-password`
   - 重置密码并踢出所有旧会话：`gemini-win-mcp reset-password`
   - 立即吊销全部活跃令牌：`gemini-win-mcp revoke-sessions`
4. 用完直接关闭终端窗口，本地服务与公网入口即刻断开。

## 暴露的 12 个核心工具

| 分类 | 工具名 | 权限级别 | 说明 |
| :--- | :--- | :--- | :--- |
| 目录导航 | `list_roots` | 只读 | 返回白名单允许的根目录（绝不暴露全盘盘符） |
| 目录导航 | `list_directory` | 只读 | 列出目录内容，自动隐藏受保护和黑名单条目 |
| 目录导航 | `create_folder` | 写入 | 在白名单目录内新建文件夹 |
| 目录导航 | `move_or_rename` | 破坏性 | 白名单内移动/重命名；禁止覆盖已有目标、移动根目录或含受保护路径的目录 |
| 安全清理 | `move_to_recycle_bin` | 破坏性 | 移入系统回收站（可撤销恢复、绝不永久删除；默认仅限单文件，删目录需显式传 `allow_directory=true`，可通过 `security.allow_recycle_bin = false` 关闭） |
| 读取 | `read_text_file` | 只读 | 读取 UTF-8 文本，受 `limits.max_read_chars` 与 `max_file_bytes` 限制 |
| 读取 | `read_text_file_lines` | 只读 | 按行范围或尾部 N 行读取，并返回整文件 `sha256` |
| 检索 | `search_files` | 只读 | 递归按文件名/正文搜索并分页；跳过二进制、受保护路径及 `node_modules`/`.venv` 等构建目录 |
| 写入 | `write_text_file` | 破坏性 | 原子写入 UTF-8 文件（默认 `overwrite=false` 防误覆盖） |
| 补丁 | `preview_text_file_patch` | 只读 | 校验 SHA-256 与唯一精确子串匹配，返回 unified diff 与一次性 `patch_id` |
| 补丁 | `commit_text_file_patch` | 破坏性 | 加文件锁二次校验路径、文件身份与 SHA-256 后原子落盘 |
| 终端 | `run_powershell` | 破坏性 | 非交互执行 UTF-8 PowerShell 命令（初始 `working_dir` 校验白名单，带超时与输出截断，标记 `destructiveHint: true`；如需纯文件模式可在 `config.toml` 设置 `[shell] enabled = false` 关闭） |

## 推荐场景：Gemini Web × Obsidian 笔记库

在 `config.toml` 的 `security.allowed_roots` 中加入你的 Obsidian Vault 目录，然后在 Gemini 的 Personalization / Saved Info 中添加如下指令：

```text
Obsidian Vault root: C:\Users\YourName\Documents\ObsidianVault
For note tasks, search existing notes via my local MCP connector first, read with read_text_file_lines, and update files via preview_text_file_patch -> commit_text_file_patch while preserving [[wikilinks]].
```

## 安全模型与威胁边界

- **防护范围**：
  - 未授权公网访问（OAuth 2.1 PKCE `S256` + RFC 8707 `aud` 资源校验 + Bearer 中间件）
  - 权限过大风险（默认拒绝以 Administrator 管理员权限启动）
  - 路径绕过攻击（`..\`、设备/长路径前缀 `\\?\` / `\\.\`、UNC 路径、NTFS ADS、保留设备名、Symlink / NTFS Junction 逃逸）
  - 工作区敏感信息泄露（`.env`、`.git`、`*.pem`、`*.key`、`id_rsa*`、`config.toml`、`audit.log`、`oauth_state.json`）
  - 文件工具误操作导致的永久删除（清理仅走系统回收站，也可通过 `security.allow_recycle_bin = false` 关闭）
  - 并发编辑互相覆盖（两阶段 SHA-256 + 文件级互斥锁 + inode 身份复验）
- **不在防护范围内**：
  - **`run_powershell` 命令内部的访问范围**：启用 `[shell] enabled = true` 后，`PathGuard` 仅校验初始 `working_dir`，PowerShell 进程本身拥有当前非管理员 Windows 用户的全部读写执行权限，**不受 `allowed_roots` 白名单或 `denied_patterns` 黑名单限制**。如需严格按目录隔离的文件助手，请在 `init` 向导中选 `n` 或在 `config.toml` 设置 `[shell] enabled = false`。
  - **间接提示注入（Prompt Injection）**：不可信网页或外部文档中隐藏的恶意指令，可能会诱导 AI 调用 `run_powershell` 或修改本地文件。让 AI 处理不可信内容（网页、陌生人发来的文档）时，建议临时关闭 `[shell] enabled = false`，或逐条人工仔细审核弹出的命令后再放行。
  - 宿主机操作系统已被入侵，或同 Windows 用户账号下的恶意本地进程攻击
  - 用户主动将整块系统盘（如 `C:\`）手工加入 `allowed_roots`

## 实用提示与排查

- **首次打开 ngrok 的蓝色警告页**：使用 ngrok 免费版首次跳转授权时，点击一次 **Visit Site** 即可进入本地授权页面。
- **请在普通浏览器标签页内完成首次授权（不要用桌面 PWA 窗口）**：如果在已安装的 Gemini 桌面 PWA 窗口中点连接，Windows 可能会把外部授权页甩给默认浏览器打开，导致回调跨浏览器丢失发起会话（报错 `Account linking is required`）。在同一浏览器窗口内重新点 Next 即可顺利完成。
- **令牌有效期**：访问令牌默认 24 小时、刷新令牌轮换 30 天（可在 `[oauth]` 调整）；过期后重新授权一次即可。
- **网页端连续确认弹窗**：部分 Web AI 前端在同一轮同时触发多个 `destructiveHint: true` 工具调用（如并发多次 `write_text_file` / `commit_text_file_patch`）时可能卡住审批弹框，建议多文件修改时串行提交。

## 开发与测试

```powershell
uv sync --no-editable --extra dev
uv run --no-sync ruff check src tests
uv run --no-sync pytest -v
```

更多模块设计与工程细节见 [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)。

## Glama MCP 导航页

也可以在 [Glama](https://glama.ai/mcp/servers/qiaomai135/gemini-win-mcp) 浏览本项目的工具清单与元数据：

<a href="https://glama.ai/mcp/servers/qiaomai135/gemini-win-mcp">
  <img width="380" height="200" src="https://glama.ai/mcp/servers/qiaomai135/gemini-win-mcp/badge" alt="gemini-win-mcp MCP server" />
</a>

## 开源协议

[MIT](LICENSE)
