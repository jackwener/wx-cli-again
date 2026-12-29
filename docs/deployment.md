# 部署与初始化指南

本文涵盖 `wx-cli` 的安装、升级、首次密钥初始化、分片密钥补齐、MCP Server 配置、数据目录与部署排查。

- 日常命令用法与 AI Agent 调用契约见 [SKILL.md](../SKILL.md)
- macOS 底层 `task_for_pid`、SIP、签名与 TCC 权限机制见 [macOS 权限完全指南](macos-permission-guide.md)
- WeChat 3.x 与 4.x 的 SQLCipher 加密结构对比见 [macOS 数据库解密指南](macos-3x-vs-4x-decryption-guide.md)

---

## 环境要求

| 项目 | 要求 |
|------|------|
| 支持平台 | macOS（Apple Silicon / Intel）、Linux（x86_64 / arm64）、Windows（x86_64） |
| 微信版本 | 微信桌面版 4.x 已安装并**登录** |
| 提权范围 | 仅首次 `wx init` 与补齐密钥（`wx key extract`）需要提升权限（macOS/Linux `sudo`，Windows 管理员） |
| 日常运行 | 密钥落盘后，日常查询与 MCP 运行**无需提权**，也**不要求微信常驻运行** |

---

## 安装与升级

源码与发布仓库：[jackwener/wx-cli-again](https://github.com/jackwener/wx-cli-again)。

### 方式一：一键安装脚本

脚本会从 GitHub Releases 下载当前平台的最新版本：

**macOS / Linux**（安装到 `/usr/local/bin/wx`）：

```bash
curl -fsSL https://raw.githubusercontent.com/jackwener/wx-cli-again/main/install.sh | bash
```

**Windows PowerShell**（安装到 `%LOCALAPPDATA%\wx-cli\wx.exe` 并加入当前用户 `PATH`）：

```powershell
irm https://raw.githubusercontent.com/jackwener/wx-cli-again/main/install.ps1 | iex
```

> **Windows 沙箱提示**：若通过 AI Agent 在沙箱工作区直接下载 `wx.exe`，可执行文件可能继承 `Low Mandatory Level` 完整性标签，导致普通权限运行时无法写入 `~/.wx-cli`（`os error 5`）。优先使用 `install.ps1` 安装到 `%LOCALAPPDATA%\wx-cli`，或手动解除标签：`icacls wx.exe /setintegritylevel Medium`。

### 方式二：GitHub Release 预编译包

从 [Releases](https://github.com/jackwener/wx-cli-again/releases) 下载对应平台二进制：

| 平台 | 文件名 |
|------|--------|
| macOS Apple Silicon | `wx-macos-arm64` |
| macOS Intel | `wx-macos-x86_64` |
| Linux x86_64 | `wx-linux-x86_64` |
| Linux arm64 | `wx-linux-arm64` |
| Windows x86_64 | `wx-windows-x86_64.exe` |

```bash
chmod +x wx-macos-arm64 && mv wx-macos-arm64 ~/.local/bin/wx
```

也可以用 `gh` CLI 直接下载（将文件名替换为对应平台）：

```bash
gh release download -R jackwener/wx-cli-again -p 'wx-macos-arm64' -O ~/.local/bin/wx
chmod +x ~/.local/bin/wx
```

### 方式三：从源码构建

需要 Rust 工具链（`cargo`）：

**macOS / Linux：**

```bash
git clone https://github.com/jackwener/wx-cli-again.git && cd wx-cli-again
cargo build --release --locked
mkdir -p ~/.local/bin && cp target/release/wx ~/.local/bin/wx
wx --version
```

**Windows（PowerShell）：**

```powershell
git clone https://github.com/jackwener/wx-cli-again.git
cd wx-cli-again
cargo build --release --locked
# 将 target\release\wx.exe 放入 PATH 目录
```

**从源码升级：**

```bash
git pull && cargo build --release --locked && cp target/release/wx ~/.local/bin/wx
```

> 公开 npm 上的 `@jackwener/wx-cli` 可能滞后于 `main` 分支最新提交，优先使用一键安装脚本、Release 预编译包或源码构建。

### 安装 AI Agent Skill

通过 [skills CLI](https://github.com/vercel-labs/skills) 安装到 Claude Code、Cursor、Codex 等 Agent：

```bash
npx skills add jackwener/wx-cli-again
# 或全局安装
npx skills add jackwener/wx-cli-again -g
```

安装后 Agent 会读取 [SKILL.md](../SKILL.md) 执行查询与分析任务。

---

## 首次初始化

初始化只需执行一次，用于定位本地微信 `db_storage` 目录、提取各数据库分片的 32-byte raw key，并写入配置文件与密钥文件。

### macOS

1. 打开并登录微信 4.x。
2. 检查 `/Applications/WeChat.app` 的签名状态：

```bash
codesign -dvv /Applications/WeChat.app 2>&1 | grep -E "Authority|Signature|flags"
codesign -d --entitlements :- /Applications/WeChat.app 2>&1 | grep get-task-allow
```

| 当前环境 | 能否直接取钥 | 处理建议 |
|----------|--------------|----------|
| 官方原版微信（`flags=0x10000(runtime)`，无 `get-task-allow`）+ 现代 macOS + 完整 SIP | 基本失败 | 恢复模式执行 `csrutil enable --without debug`（仅关闭调试保护）或 `csrutil disable`；取完密钥后可重新开启 SIP |
| 已是 ad-hoc 签名的微信（无 `runtime`）+ SIP 开启 | 可行 | 直接在本机终端执行 `sudo wx init` |

- 请在**本机 GUI Terminal**（Terminal.app / iTerm2 等，勿用 SSH）执行；若系统弹出「开发者工具」权限提示，请允许。
- **不建议**自行 `codesign` ad-hoc 重签官方微信：会破坏 TCC 权限并触发「微信想访问其他 App 的数据」弹窗，且微信更新后会失效。完整权限模型、SSH 远程方案与 TCC 恢复步骤见 [macOS 权限完全指南](macos-permission-guide.md)。

3. 执行初始化：

```bash
sudo wx init
```

`wx init` 分两阶段提取密钥：先通过进程内存扫描匹配缓存密钥与 salt 邻接密钥，再按需通过 LLDB hook `CCCryptorCreate` 捕获冷分片密钥（可用 `--hook-seconds 0` 禁用 hook）。扫描完成后会自动降权回调用用户，并将 `~/.wx-cli/` 收紧为 `0700`、`*.json` 收紧为 `0600`。

### Linux

保持微信 4.x 运行并登录，执行（通过 `/proc/<pid>/mem` 扫描）：

```bash
sudo wx init
```

### Windows

以**管理员身份**打开 PowerShell，保持 `Weixin.exe` 运行并登录，执行：

```powershell
wx init
```

---

## 验证与补齐分片密钥

初始化完成后执行健康检查：

```bash
wx --version
wx doctor            # 环境、配置、分片覆盖与全库纯只读 Page-1 HMAC 校验（有阻断项返回非 0；支持 --fix / --json）
wx sessions          # 验证查询；首次调用会自动拉起 wx-daemon
```

若 `wx doctor` 提示缺少关键分片或某库密钥 HMAC 失效（如微信重建换 salt），或查询返回的 `meta.unknown_shards` 非空：

1. **优先尝试离线复用**（无需提权，无需启动微信）：

```bash
wx key reuse-local
```

2. **未命中时按平台重新提取密钥**（等待期间在微信中点开对应聊天、向上滚动历史，触发冷分片加载）：

```bash
# macOS（本机 GUI Terminal）/ Linux
sudo wx key extract --hook-seconds 90

# Windows（管理员 PowerShell）
wx key extract
```

> 不要反复执行 `wx init --force` 补分片；`wx key extract` 会保留现有有效密钥并与新结果合并。

3. **其他密钥管理命令**：

```bash
wx key list                                 # 查看已收录密钥与缺失分片（完整 hex 需 --show-secrets）
wx key set message/message_1.db <64位hex>   # 手动写入并校验单个 DB 密钥，自动热重载 daemon
```

---

## MCP Server 配置

`wx mcp` 提供原生 Rust MCP Server，默认通过 stdio 暴露 34 个只读工具（`readOnlyHint: true`、`destructiveHint: false`）、5 个 Resources（`wx://*`）和 4 个 Prompts，内置不可信外部数据声明与 BiDi/零宽字符清理。标准 MCP Registry 清单见 [server.json](../server.json)。

### stdio 模式（默认，适合本地客户端）

生成可直接粘贴到 Claude Desktop、Claude Code、Cursor 等客户端的配置片段：

```bash
wx mcp --config
wx mcp --toolsets triage --redact --config   # 附带工具集与脱敏参数生成配置
```

常用运行参数：

```bash
wx mcp                                     # 默认 stdio，全部 34 个工具，响应字节预算 256 KiB
wx mcp --toolsets triage                   # 仅暴露日常高频 10 个工具（可选 all/triage/core/intel/media/kb/social，逗号组合）
wx mcp --strip-wxid                        # 隐私模式：返回远端 LLM 前剥离原始 wxid / username
wx mcp --redact                            # 自动脱敏 API Key、Token、URL 凭据、PEM、手机号、邮箱与身份证号
wx mcp --max-bytes 131072                  # 自定义单次工具返回字节上限（超限时保留分页游标与 meta）
wx mcp --tool-prefix wechat --tool-sep .   # 自定义工具名前缀与分隔符（_ 或 .；也可用 WX_MCP_TOOL_SEP）
```

### 本机回环 Streamable HTTP 模式（可选）

仅建议绑定回环地址，强制要求不少于 24 位的 Bearer Token（通过 `--token` 或环境变量 `WX_MCP_TOKEN` 传入），并启用 Host/Origin DNS-rebinding 防护：

```bash
wx mcp --http 127.0.0.1:8790 --token <至少24位随机密钥>
```

---

## 配置、数据目录与 Daemon 管理

### 配置文件查找顺序

`wx` 按以下优先级加载 `config.json`（示例见 [config.example.json](../config.example.json)）：

1. 当前工作目录 `./config.json`（便携模式）
2. 可执行文件所在目录 `<exe_dir>/config.json`
3. 默认用户目录 `~/.wx-cli/config.json`

本机登录过多个微信账号时，`wx init` 会保留现有配置中的 `db_dir`；如需切换账号，修改 `config.json` 里的 `db_dir` 后重新运行 `sudo wx init`（Windows 为管理员 `wx init`）。

### `~/.wx-cli/` 目录结构

```text
~/.wx-cli/
├── config.json           # 配置（db_dir / keys_file / decrypted_dir / wechat_process）
├── all_keys.json         # 数据库密钥（敏感文件，权限 0600，切勿分享）
├── daemon.sock/.pid/.log # wx-daemon IPC 套接字、PID 与日志
├── watch_state.json      # `wx watch` 原子持久化断点
├── recall_archive.jsonl  # 可选 `wx watch --archive-recalls` 纯只读近期消息缓存
├── search_index.db       # 可选本地 CJK FTS5 全文索引（wx index build）
├── cache/
│   ├── _mtimes.json      # 分片 mtime 索引
│   ├── *.db              # 回退解密缓存（仅在线 SQLCipher 不可用时生成）
│   └── articles/         # 公众号正文抓取缓存
├── storage_snapshots/    # 存储空间快照（wx storage snapshot）
├── storage_plans/        # 存储清理预演计划（wx storage clean-plan）
├── topics/               # 跨源知识专题配置与状态（wx kb topic）
└── vault/                # 默认 Obsidian 知识库目录（wx kb sync）
```

### Daemon 管理

`wx-daemon` 在首次查询时自动拉起，负责在线只读打开加密库及 mtime/WAL 缓存：

```bash
wx daemon status          # 查看运行状态
wx daemon stop            # 停止 daemon（下次查询自动重启）
wx daemon logs --follow   # 跟踪日志（默认输出最近 50 行，可用 -n 调整）
```

---

## 常见问题

| 问题 | 处理方式 |
|------|----------|
| `wx doctor` 缺关键分片或 `meta.unknown_shards` 非空 | 先执行 `wx key reuse-local`；未命中再运行 `sudo wx key extract --hook-seconds 90`，等待期间在微信中点开相关聊天 |
| `wx --version` 偏旧 | 重新运行一键安装脚本，或在源码目录执行 `git pull && cargo build --release --locked` 后覆盖安装二进制 |
| macOS 是否需要关闭 SIP？ | 官方原版微信（Hardened Runtime）在现代 macOS 下建议在恢复模式执行 `csrutil enable --without debug` 或 `csrutil disable`；仅微信已是 ad-hoc 签名时可不关。密钥落盘后日常查询不再依赖 |
| macOS 是否需要 ad-hoc 重签微信？ | 不建议。关闭 SIP 调试保护后无需修改 `WeChat.app` 且无 TCC 副作用。若已重签并出现截图/麦克风失效或跨容器弹窗，见 [macOS 权限完全指南](macos-permission-guide.md) |
| 多账号环境下扫描不到当前账号密钥 | 核对 `config.json` 的 `db_dir` 是否指向当前登录账号目录，退出其他账号并触发一条新消息后重新执行 `sudo wx key extract --hook-seconds 90` |
| daemon 无响应或更新密钥后未生效 | 执行 `wx daemon stop`，下次任意查询会自动重启并加载最新配置 |
| 了解 WeChat 4.x SQLCipher 加密细节 | 见 [macOS 数据库解密指南](macos-3x-vs-4x-decryption-guide.md) |
