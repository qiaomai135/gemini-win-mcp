# gemini-win-mcp v0.1.0 架构与工程规划

## 1. 项目定位

**通用型 Web AI × Windows 本地文件 MCP 连接器**（Route A）：

- 面向需要将 **Gemini 网页端** 等支持 Remote MCP（Streamable HTTP + OAuth 2.1 PKCE）的 Web AI 客户端，安全接入本机 Windows 工作区的个人开发者与知识工作者。
- 以 **Obsidian 本地知识库** 作为 README 与初始化向导中的默认推荐场景，但内核保持通用文件系统抽象，不耦合特定笔记软件。

---

## 2. 仓库目录结构

```text
gemini-win-mcp/
├── pyproject.toml              # uv / Hatch 项目配置与 CLI 入口
├── config.example.toml         # 脱敏配置模板（Default-Deny 白名单）
├── .gitignore                  # 严防 config.toml / audit.log / 密钥入库
├── README.md                   # 架构图、安全边界、3 分钟上手、Obsidian 预设
├── docs/
│   ├── ARCHITECTURE.md         # 本文件：架构与 v0.1.0 里程碑
│   └── TUNNELS.md              # ngrok / Cloudflare Named Tunnel / Tailscale Funnel 对接指南
├── scripts/
│   └── start-template.bat      # 由 `gemini-win-mcp init` 生成的按需启动脚本模板（支持 wt 分屏）
├── src/
│   └── gemini_win_mcp/
│       ├── __init__.py
│       ├── cli.py              # `init` / `serve` / `show-password` / `doctor` 子命令
│       ├── config.py           # TOML 加载、环境变量展开、路径规范化
│       ├── security.py         # 白名单 + 黑名单 + Symlink/Junction/长路径防护
│       ├── oauth.py            # OAuth 2.1 (PKCE) 元数据、本机密码授权页、Token 签发与刷新
│       ├── patcher.py          # 两阶段 SHA-256 原子补丁引擎（preview token + atomic replace）
│       ├── tools.py            # 10 个核心文件工具注册（FastMCP）
│       ├── audit.py            # 结构化 JSONL 审计日志（含脱敏与拒绝记录）
│       └── server.py           # Streamable HTTP 服务装配与非管理员启动守卫
└── tests/
    ├── test_security_paths.py  # Windows 路径穿越、大小写、Symlink/Junction、\\?\ 前缀测试
    ├── test_patcher.py         # SHA-256 冲突、并发修改、一次性 Token 过期与原子写入测试
    └── test_oauth.py           # PKCE S256 校验、独立表单防误拒、Token 过期测试
```

---

## 3. 安全模型与威胁边界

### 默认防御策略（Default-Deny）

1. **普通用户权限强制校验**：启动前检测 Windows Token 是否处于 Administrator 提权态，若提权默认拒绝运行。
2. **工作区白名单优先**：仅放行 `config.toml` 中明确声明的 `allowed_roots`。
3. **二次黑名单兜底**：即便在白名单目录内，仍拦截 `.env`、`.git`、私钥（`.pem`/`.key`/`id_rsa`）、服务自身配置与审计日志。
4. **Windows 路径绕过防护**：
   - 使用 `os.path.realpath(..., strict=False)` 展开符号链接与 NTFS Junction，再与白名单根目录做大小写不敏感的 `os.path.commonpath` 比对。
   - 拦截 `\\?\`、`\\.\` 设备/长路径前缀与 UNC 网络路径（`\\server\share`）。
   - 拒绝相对路径穿越（`..\`）与保留设备名（`CON`、`NUL`、`PRN` 等）。
5. **按需暴露**：不注册 Windows Service、不写开机自启；关闭终端即切断公网隧道。
6. **传输与认证**：公网侧由隧道提供 HTTPS，应用层执行 OAuth 2.1 (PKCE) + 本机随机授权密码，访问令牌 24h、刷新令牌 30d。

### 不在防护范围内（明确写进 README）

- 本机已被恶意软件接管或拥有同用户权限的本地进程攻击。
- 用户主动将敏感目录（如 `C:\` 或 `%USERPROFILE%`）加入 `allowed_roots`。

---

## 4. 10 个核心工具规范

| 分类 | 工具名 | 关键契约 |
| :--- | :--- | :--- |
| 目录 | `list_roots` / `list_drives` | 白名单模式下返回允许的根目录别名与路径（替代全盘暴露） |
| 目录 | `list_directory` | 列出允许路径下的子项，支持 `max_entries` 截断 |
| 目录 | `create_folder` | 在允许路径下建目录，可选 `create_parents` |
| 目录 | `move_or_rename` | 源与目标均须通过路径校验，严禁覆盖已存在目标 |
| 清理 | `move_to_recycle_bin` | 移入系统回收站（可恢复、绝不永久删除；默认仅单文件，禁止删根目录与受保护目录，可由 `security.allow_recycle_bin` 关闭） |
| 读取 | `read_text_file` | UTF-8 读取，默认字符上限可配置 |
| 读取 | `read_text_file_lines` | 按行范围或尾部 N 行读取，返回整文件 `sha256` |
| 检索 | `search_files` | 递归按文件名/内容检索，跳过黑名单文件，支持分页 `offset` |
| 写入 | `write_text_file` | 默认 `overwrite=false`，避免误覆盖 |
| 补丁 | `preview_text_file_patch` | 校验 `expected_sha256` 与唯一精确子串，返回 unified diff 与一次性 `patch_id` |
| 补丁 | `commit_text_file_patch` | 消费 `patch_id`，二次校验路径与文件 `sha256` 后原子替换（temp + `os.replace`） |
| 终端 | `run_powershell` | 默认开启（可通过 `[shell] enabled = false` 关闭）；在白名单目录内非交互执行 UTF-8 PowerShell，带超时与输出上限并写审计日志 |

---

## 5. v0.1.0 开发里程碑

- **M1（核心安全与补丁）**：实现 `config.py`、`security.py`、`patcher.py` 及 `tests/test_security_paths.py`、`tests/test_patcher.py`。
- **M2（MCP 工具与审计）**：实现 `audit.py`、`tools.py`（10 工具对齐）并完成本地 Streamable HTTP 冒烟测试。
- **M3（OAuth 2.1 PKCE 与服务端）**：实现 `oauth.py`、`server.py` 与 `tests/test_oauth.py`。
- **M4（CLI 初始化向导与启动器）**：实现 `cli.py`（`init` / `serve` / `show-password` / `doctor`）与一键启动脚本（支持 Windows Terminal 单窗分屏）。
- **M5（文档与首发）**：补齐 `docs/TUNNELS.md`、中英文 README 校对、GitHub Actions CI（Windows runner 跑 `pytest` + `ruff`），打 `v0.1.0` tag。
