<div align="center">

# wx-cli

**从命令行与原生 MCP 查询、分析本地微信 4.x 数据**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey.svg)](#快速开始)
[![Rust](https://img.shields.io/badge/built%20with-Rust-orange.svg)](https://www.rust-lang.org)

会话 · 聊天记录 · CJK 全文索引 · 原生 MCP · 群聊情报 · 关系与承诺 · 公众号归档 · 媒体与空间管理 · 个人知识库

</div>

---

## 特性

- **零依赖单二进制** — 纯 Rust 编译，无 Node / Python 运行时依赖，支持 macOS / Linux / Windows
- **完全本地、只读访问** — 数据不出本机，基于在线 SQLCipher 4 与 mtime/WAL 缓存，无需全量预解密
- **原生 Rust MCP Server** — `wx mcp` 支持 stdio 与安全回环 Streamable HTTP，内置 34 个只读工具、5 个 Resources、4 个 Prompts，支持 `--toolsets` 渐进式裁剪、`--redact` / `--strip-wxid` 脱敏、防间接提示注入、256 KiB 字节预算截断保游标与原生图片块
- **毫秒级检索与语音转文字缓存** — 本地 CJK FTS5 索引（`wx index`）支持 1–2 字中文子串检索；自动读取微信客户端已缓存的语音转文字（`packed_info_data`），覆盖历史、搜索、时间线、FTS5 索引与实时监听
- **本地确定性情报与关系分析** — 零外部 LLM 依赖：群聊去噪分线程（`wx digest group`）、30 天未兑现承诺与待回复（`wx digest contacts` / `wx relations`）、跨群规范链接（`wx links`）、转账/文件/小程序台账（`wx extras`）、7×24 热力图（`wx report`）、回复风格画像（`wx style`）
- **公众号整理与个人知识库** — `wx articles`（多图文展开、多源聚合、白名单抓正文、主题日报）与 `wx kb`（双命名空间 Obsidian Vault、零 AI 体检、跨源 Topic 追踪、单文件交互式 HTML 简报）
- **媒体、表情包与存储管理** — 全类型附件提取、语音导出解码、朋友圈 ISAAC-64 解密、表情包离线导出（`wx emoji`）、按会话归因的空间盘点及可恢复安全隔离清理（`wx storage`）

---

## 使用示例

所有命令默认输出 YAML（省 token、易读），加 `--json` 切换 JSON，加全局 `--redact` 自动脱敏 API Key、Token、手机号、邮箱与身份证号。时间参数统一支持绝对日期、Unix 时间戳、相对时长（`24h` / `7d` / `2w` / `1mo`）与自然语言（`today` / `今天` / `昨天` / `3天前`）。

```bash
# 会话、未读、历史与毫秒级全文搜索
wx sessions
wx unread --filter private,group
wx history "张三" --since 7d -n 200
wx index build && wx search "火锅" --fast

# 群聊情报、联系人承诺与关系洞察
wx digest group --since 24h --html group-brief.html
wx digest contacts --since 30d
wx relations awaiting

# 公众号归档、个人知识库与聊天导出
wx articles digest --since 24h -o ./biz-daily --fetch
wx kb report --since 7d -o wx-brief.html
wx export "张三" -f html -o chat.html

# 附件提取与存储审计
wx attachments "AI群" --kind all --since 7d
wx extract <attachment_id> -o photo.jpg
wx storage summary --top 20
```

---

### 多账号与独立目录

`wx --profile work sessions` 使用 `~/.wx-cli/profiles/work/`，配置、缓存、日志、进程锁与 IPC 均按目录区分。账号名限 1–40 个 ASCII 字母、数字、点、下划线或短横线，不能以短横线开头或以点结尾，请避免仅用大小写区分账号。

如需与另一套安装并行运行，设置 `WX_CLI_HOME` 为全新的绝对路径。此时默认配置放在该目录下，命名账号配置放在其 `profiles/<name>/` 下。使用任一隔离选项时，先在对应目录准备 `config.json`，将 `db_dir` 指向该账号的有效绝对路径。不会回退到当前目录、程序目录或最近登录的账号。避免多个账号共用绝对输出路径。生成的 stdio MCP 配置保留账号和目录选择。

### 本机语音转写与图片转换

```bash
wx --profile work attachments "联系人" --kind voice --json
wx --profile work transcribe "$VOICE_ID" --model "$MODEL" --language zh --json
wx --profile work extract "$IMAGE_ID" -o photo.jpg
wx --profile work extract "$IMAGE_ID" -o original.wxgf --raw
```

语音转写使用本机 whisper.cpp 模型、whisper-cli、ffmpeg 和 SILK v3 解码器。可指定 `WX_WHISPER_MODEL`、`WX_WHISPER_BIN`、`WX_FFMPEG`、`WX_SILK_DECODER`。工具与模型需自行提供。默认删除临时音频，`--keep-temp` 会保留原始音频和转码文件。仅处理当前媒体查询覆盖的分库（0–3），按会话、消息编号和时间匹配。

命令行 `extract` 默认把 WXGF 转成 JPEG，其他格式保持原样。需要原始容器时使用 `--raw`。转换使用后台进程启动时的 `WX_FFMPEG` 或 PATH。批量导出和 MCP 保持原有行为。

## 命令总览

| 分类 | 核心命令 | 说明 |
|------|----------|------|
| 会话与消息 | `sessions` `unread` `new-messages` `timeline` `watch` | 最近会话、按类型过滤未读、增量新消息、全局时间线与原生事件驱动（`inotify`/`kqueue`）实时流（支持过滤与只读撤回缓存） |
| 历史与检索 | `history` `context` `record` `calls` `revoked` `search` `index` | 游标翻页历史（含语音转文字缓存）、前后上下文、合并转发全展开、语音/视频通话记录、撤回审计、全库搜索与 CJK FTS5 索引 |
| 情报与关系 | `digest` `links` `relations` `extras` `stats` `report` `style` | 群聊分线程简报、承诺跟进、链接雷达、冷热关系、转账/文件/小程序、单会话统计与热力图 |
| 联系人与群组 | `contacts` `labels` `members` `common-groups` `announcements` `solitaires` `friend-requests` | 联系人/标签筛选、群成员名片、共同群交集/引荐、群公告、群接龙与好友申请记录 |
| 公众号与知识库 | `biz-articles` `articles` `kb` | 公众号多源汇总/抓正文/日报，双命名空间 Obsidian Vault、体检与 Topic 追踪 |
| 朋友圈与收藏 | `sns-notifications` `sns-feed` `sns-search` `favorites` | 本地已缓存朋友圈互动通知/时间线/搜索与微信收藏 |
| 媒体与存储 | `attachments` `extract` `media` `emoji` `storage` | 图片/视频/文件/语音提取、`.dat` 与朋友圈解密、表情包导出、空间盘点与隔离清理 |
| 导出 | `export` `export-batch` | 导出为 `markdown` / `obsidian` / `html` / `txt` / `json` / `jsonl` / `yaml` / `csv`，支持媒体与增量断点 |
| MCP 与运维 | `mcp` `init` `doctor` `key` `daemon` | 原生 MCP Server、首次初始化、环境体检、密钥管理与后台 daemon |

完整参数说明可运行 `wx --help` 或 `wx <子命令> --help`；面向 AI Agent 的命令路由、输出 schema 与 `meta` 状态契约见 [SKILL.md](SKILL.md)。

---

## 快速开始

### 1. 安装

**macOS / Linux：**

```bash
curl -fsSL https://raw.githubusercontent.com/jackwener/wx-cli-again/main/install.sh | bash
```

**Windows（PowerShell）：**

```powershell
irm https://raw.githubusercontent.com/jackwener/wx-cli-again/main/install.ps1 | iex
```

> **Windows 沙箱提示**：若通过 AI Agent 在沙箱工作区直接下载 `wx.exe`，文件可能继承 `Low Mandatory Level` 标签导致普通权限无法写入 `~/.wx-cli`。优先使用上方 `install.ps1` 安装到 `%LOCALAPPDATA%\wx-cli`，或手动解除标签：`icacls wx.exe /setintegritylevel Medium`。

GitHub Release 手动下载、从源码构建与升级方式见 [部署与初始化指南](docs/deployment.md#安装与升级)。

### 2. 初始化与验证（只需一次）

保持微信 4.x 运行并已登录，按平台执行初始化：

```bash
# macOS（本机 GUI Terminal） / Linux
sudo wx init

# Windows（管理员 PowerShell）
wx init

# 验证环境与密钥覆盖
wx doctor && wx sessions
```

> **macOS 提示**：官方原版微信（Hardened Runtime）在现代 macOS + 完整 SIP 下会被系统内核拦截调试附加，首次取钥建议在恢复模式关闭 SIP 调试保护（`csrutil enable --without debug`）；不建议 `codesign` ad-hoc 重签微信。密钥落盘后日常查询无需 `sudo`，也不要求微信常驻。详见 [部署与初始化指南](docs/deployment.md#首次初始化) 与 [macOS 权限完全指南](docs/macos-permission-guide.md)。

### 3. 安装 AI Agent Skill（可选）

通过 [skills CLI](https://github.com/vercel-labs/skills) 安装到 Claude Code、Cursor、Codex 等 Agent：

```bash
npx skills add jackwener/wx-cli-again
```

安装后 Agent 自动读取 [SKILL.md](SKILL.md) 执行本地查询与分析。

---

## 原生 MCP Server

直接将本地微信数据接入 Claude Desktop、Claude Code、Cursor、Windsurf 等 MCP 客户端：

```bash
wx mcp                        # 默认 stdio 模式（34 个只读工具 + 5 Resources + 4 Prompts）
wx mcp --toolsets triage      # 仅暴露高频日常 10 个工具，节省上下文 token（另支持 core/intel/media/kb/social）
wx mcp --config               # 打印可直接粘贴到客户端的 JSON 配置
```

所有工具声明只读 `annotations`，默认内置 BiDi/零宽字符清理与不可信数据防提示注入声明，带 256 KiB 字节预算截断保游标，支持 `--strip-wxid` / `--redact` 脱敏、`wx_extract_attachment` 原生图片块（`inline_image: true`）以及带 Bearer Token 的本机回环 Streamable HTTP。完整参数见 [部署与初始化指南](docs/deployment.md#mcp-server-配置)，MCP Registry 清单见 [server.json](server.json)。

---

## 架构与原理

```text
wx (CLI / MCP Server) ──Unix socket / Named Pipe──▶ wx-daemon (后台进程)
        │                                                   │
        ├─ 本地引擎 (index / intel / biz / kb / storage)    ├─ DBCache (在线 SQLCipher + mtime/WAL 增量)
        └─ 媒体引擎 (attachment / emoji / media)            └─ 联系人与分片元数据缓存
```

微信 4.x 使用 SQLCipher 4（AES-256-CBC + HMAC-SHA512，每个分片独立 32-byte raw key）加密本地数据库。**仅有一次性 `wx init` / `wx key extract` 会从微信进程读取密钥**；密钥落盘至 `~/.wx-cli/all_keys.json` 后，所有查询与 `wx-daemon` 均严格零风险、纯只读运行（不附加进程、不写微信库、优先在线 SQLCipher 只读打开，必要时回退按 mtime/WAL 增量缓存）。目录结构、分片密钥补齐与 daemon 管理见 [部署与初始化指南](docs/deployment.md)。

---

## 文档导航

| 文档 | 内容 |
|------|------|
| [部署与初始化指南](docs/deployment.md) | 安装方式、各平台初始化、分片补齐、MCP 配置、`~/.wx-cli/` 目录与部署排查 |
| [SKILL.md](SKILL.md) | AI Agent 技能指令、按场景命令路由与输出契约 |
| [macOS 权限完全指南](docs/macos-permission-guide.md) | macOS `task_for_pid`、SIP、Hardened Runtime、TCC 失效与跨容器弹窗机制 |
| [macOS 数据库解密指南](docs/macos-3x-vs-4x-decryption-guide.md) | WeChat 3.x 与 4.x SQLCipher 加密结构对比参考 |

---

## 致谢

本项目受 [ylytdeng/wechat-decrypt](https://github.com/ylytdeng/wechat-decrypt) 启发，并参考了微信本地工具生态的实践，以纯 Rust 独立实现。

---

## 免责声明

本工具仅用于学习和研究目的，用于只读解析**自己的**本地微信数据。请遵守相关法律法规，不得用于未经授权的数据访问。基于 [Apache-2.0](LICENSE) 许可证发布。
