<div align="center">

# wx-cli

**从命令行查询本地微信数据**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey.svg)](#安装)
[![Rust](https://img.shields.io/badge/built%20with-Rust-orange.svg)](https://www.rust-lang.org)

会话 · 聊天记录 · CJK 全文索引 · 原生 MCP · 群聊情报 · 关系/承诺 · 公众号归档 · 媒体与空间管理 · 个人知识库

</div>

---

## AI Agent Skill

通过 [skills CLI](https://github.com/vercel-labs/skills) 一键安装到 Claude Code、Cursor、Codex 等 agent：

```bash
npx skills add botiverse/wx-cli
```

或全局安装：

```bash
npx skills add botiverse/wx-cli -g
```

安装后 agent 会自动读取 `SKILL.md`，了解如何安装和调用 wx-cli。

源码与发布仓库：[botiverse/wx-cli](https://github.com/botiverse/wx-cli)。

---

## 特性

- **零依赖安装** — 单一 Rust 二进制，无 Node/Python 运行时，一行命令装完
- **原生 Rust MCP Server** — `wx mcp` 支持 stdio 与安全回环 Streamable HTTP，内置 30 个只读工具、5 个 Resources、4 个 Prompts、工具 annotations、256 KiB 字节预算截断保游标与原生图片块
- **毫秒级响应** — 后台 daemon 在线 SQLCipher + mtime/WAL 缓存，外加本地 CJK FTS5 索引（`wx index`）毫秒级检索全量聊天与文件
- **群聊情报与关系洞察** — 纯确定性本地引擎：`wx digest group/contacts`（去噪、反递归防套娃、45m 分线程、30 天未兑现承诺追踪）、`wx links`（跨群链接雷达）、`wx relations`（待回复/冷热关系/沉默唤醒/商业线索）、`wx extras`（转账/文件/小程序）、`wx report`（7×24 热力图）、`wx style`（个人回复风格画像）
- **公众号整理与个人知识库** — `wx articles`（多图文展开、`__biz|mid|idx` 去重、浏览器历史/RSS 聚合、SSRF 加固正文抓取、主题日报）与 `wx kb`（双命名空间 Obsidian Vault、零 AI 体检、跨源 Topic 专题、CSP 加固单文件交互式 HTML 简报）
- **媒体与空间管理** — 支持图片/视频/文件/语音全类型附件提取、表情包离线 AES-CBC 解密导出（`wx emoji`）、磁盘与 SQLite `dbstat` 盘点及可恢复安全隔离清理（`wx storage`）
- **完全本地** — 数据不出本机，实时解密，无需全量预解密

---

## 安装

> **当前仓库 [botiverse/wx-cli](https://github.com/botiverse/wx-cli) 为 private。**  
> 匿名 `curl` / 公开 npm 旧包（`@jackwener/wx-cli@0.3.0`）**拿不到**本仓库最新二进制。  
> 有仓库读权限时，请用下面的 **源码构建**（推荐）。

### 从源码构建（推荐）

```bash
git clone git@github.com:botiverse/wx-cli.git && cd wx-cli
cargo build --release
# 安装到用户 PATH（覆盖旧版）
mkdir -p ~/.local/bin
cp target/release/wx ~/.local/bin/wx
wx --version   # 应显示当前 Cargo.toml 版本，如 0.6.3
```

Windows：

```powershell
git clone git@github.com:botiverse/wx-cli.git
cd wx-cli
cargo build --release
# 将 target\release\wx.exe 放到 PATH 目录
```

### 已有 clone 时升级

```bash
git pull
cargo build --release
cp target/release/wx ~/.local/bin/wx
```

<details>
<summary>其他方式（需仓库权限 / 发布配置）</summary>

**GitHub Release 预编译包**（仓库 private 时仅协作者可见）

从 [Releases](https://github.com/botiverse/wx-cli/releases) 下载：

| 平台 | 文件 |
|------|------|
| macOS Apple Silicon | `wx-macos-arm64` |
| macOS Intel | `wx-macos-x86_64` |
| Linux x86_64 | `wx-linux-x86_64` |
| Linux arm64 | `wx-linux-arm64` |
| Windows x86_64 | `wx-windows-x86_64.exe` |

```bash
chmod +x wx-macos-arm64 && mv wx-macos-arm64 ~/.local/bin/wx
```

**一键脚本**（raw 链接在 private 仓库下对匿名用户 404；有权限时可用 `gh` 下载 release asset）

```bash
# 需已登录 gh 且对 botiverse/wx-cli 有读权限
gh release download -R botiverse/wx-cli -p 'wx-macos-arm64' -O ~/.local/bin/wx
chmod +x ~/.local/bin/wx
```

`install.sh` / `install.ps1` 仍维护在仓库内，仓库公开或 raw 可访问后可再启用：

```bash
curl -fsSL https://raw.githubusercontent.com/botiverse/wx-cli/main/install.sh | bash
```

**npm**

历史包名 `@jackwener/wx-cli` 仍存在于 npm，但公开 registry 上的版本可能严重滞后，**不要**当作当前主安装路径。

</details>

---

## 快速开始

### 新用户要做什么 / 不要做什么

> **macOS 重要提示：首次提取密钥强烈建议关闭 SIP**（推荐在恢复模式执行 `csrutil enable --without debug` 仅关闭调试保护，或直接 `csrutil disable`）。
>
> 在**现代 macOS + 开启完整 SIP + 官方原版微信**（带 Hardened Runtime `flags=0x10000(runtime)` 且无 `get-task-allow`）下，系统内核 `macOSTaskPolicy` 会同时拦截 `task_for_pid()` 与 `lldb` / `debugserver`，即使在本机 GUI Terminal 下用 `sudo` 也大概率失败（参见 Issue #1 / #21）。**仅当你的微信本身已是 ad-hoc 签名（无 Hardened Runtime）时，不关 SIP 才能直接成功。**

| | macOS 新用户 |
|--|--|
| **强烈建议** | 关闭 SIP 调试保护（恢复模式执行 `csrutil enable --without debug`，或直接 `csrutil disable`）—— 无需改微信签名、不破坏 TCC、微信升级不受影响 |
| **需要** | 微信 4.x 已安装并**登录**；从**本机 GUI Terminal**（Terminal.app / iTerm 等，不要用 SSH）执行 `sudo wx init` |
| **不建议** | 自行 `codesign` / ad-hoc **重签官方微信**（虽可绕过 Hardened Runtime，但会导致截图/麦克风/摄像头 TCC 静默失效、频繁弹「微信想访问其他 App 的数据」、且微信更新即失效） |
| **init 之后** | 密钥落盘 `~/.wx-cli/all_keys.json` 后，日常 `wx sessions` / `history` 等**无需 sudo**、**不要求微信一直开着**；若不想长期关 SIP，取完密钥后也可重新开启（直到微信新切分片需补 key） |

可先自查你本机微信的签名状态：

```bash
codesign -dvv /Applications/WeChat.app 2>&1 | grep -E "Authority|Signature|flags"
codesign -d --entitlements :- /Applications/WeChat.app 2>&1 | grep get-task-allow
```

| 你的环境 | 不关 SIP 能否取钥？ | 说明 |
|---|---|---|
| **官方原版微信**（`flags=0x10000(runtime)`，无 `get-task-allow`）+ **现代 macOS + SIP 开** | **❌ 基本必败** | `task_for_pid` 报 `kr=5`，`lldb` 同样被 `macOSTaskPolicy` 拒绝 |
| **ad-hoc 签名微信**（如打过补丁 / 已重签，无 `runtime`）+ **SIP 开** | **✅ 可行** | 无 Hardened Runtime，内核放行附加；但自行重签官方微信副作用大 |
| **官方原版微信** + **关闭 SIP 调试保护**（`csrutil enable --without debug`）或 **关闭 SIP** | **✅ 推荐** | 内核放行调试附加，不改 WeChat.app、无 TCC 副作用、微信升级不失效 |

### 初始化（只需一次）

保持微信运行并已登录，然后：

**macOS**

```bash
# 推荐：先在恢复模式执行 csrutil enable --without debug（或 csrutil disable）
# 然后在本机 GUI Terminal 下执行 sudo wx init
sudo wx init

# 若提示缺分片密钥 / meta.unknown_shards 非空：加长 hook，等待期间在微信里点开相关聊天
sudo wx key extract --hook-seconds 90
```

`wx init` 两阶段取密钥（都依赖内核允许附加微信进程）：

1. 进程内存扫描（`task_for_pid` 扫 `x'key+salt'` + salt 邻接）
2. LLDB hook `CCCryptorCreate`，补齐尚未加载进内存的 per-DB AES key

说明：

- **官方 Hardened Runtime 包**：**强烈建议关闭 SIP 调试保护**（`csrutil enable --without debug`）或完整关闭 SIP；仅靠本机 Terminal + `sudo` +「开发者工具」TCC 在现代 macOS 上通常仍会被 `macOSTaskPolicy` 拦截。
- **已是 ad-hoc 签名的 4.x 包**：不关 SIP 往往也能跑通（部分甚至用户态 LLDB 即可）。
- **不建议**默认对官方 WeChat 做 ad-hoc 重签：会打乱 TCC 权限、触发频繁跨容器访问弹窗且微信更新即失效；详见 [macOS 权限指南](docs/macos-permission-guide.md)。

**Linux**

```bash
sudo wx init
```

**Windows**（以管理员身份运行 PowerShell）

```powershell
wx init
```

### 验证

```bash
wx --version
wx doctor          # 密钥 / 分片 / SQLCipher 健康检查
wx sessions
```

能看到最近会话且 `wx doctor` 关键项通过即表示正常。daemon 在首次查询时自动启动。

若 `doctor` 提示关键分片缺密钥，或 `meta.unknown_shards` 非空：

```bash
sudo wx key extract --hook-seconds 90
# 等待期间在微信里打开相关聊天（冷分片可能需触发加载）
wx doctor
```

---

## 命令

### 诊断与密钥

```bash
wx doctor                                 # 环境 / 密钥 / 分片检查
wx doctor --fix --json                   # JSON + 修复建议
wx key list                               # 已有密钥与缺失覆盖
wx key reuse-local                        # 离线复用已有密钥校验补齐缺失分片（无需 sudo/微信）
wx key extract --hook-seconds 90          # 建议：sudo wx key extract --hook-seconds 90
wx key set message/message_1.db <64hex>   # 手动写入并校验
```

补密钥统一用 **`sudo wx key extract --hook-seconds 90`**（不要用裸的 `wx init --force` 当主路径）。  
macOS 官方原版微信（Hardened Runtime）建议先关闭 SIP 调试保护（`csrutil enable --without debug`）或完整关闭 SIP，并在本机 GUI Terminal 用 `sudo` 执行。

### 消息

```bash
wx sessions                                      # 最近 20 个会话
wx unread                                        # 有未读消息的会话
wx unread --filter private,group                 # 只看真人未读（过滤公众号/折叠入口）
wx new-messages                                  # 上次检查后的新消息（增量）
wx history "张三"                                # 最近 50 条记录
wx history "张三" -n 2000                        # 拉更多历史消息
wx history "AI群" --since 2026-04-01 --until 2026-04-15
wx search "关键词"                               # 全库搜索
wx search "关键词" -n 500                        # 放宽搜索结果条数
wx search "会议" --in "工作群" --since 2026-01-01
```

`history` / `search` / `export` 都支持 `-n` / `--limit` 指定条数。默认值只是为了避免一次性输出过多消息，不是硬上限。

会话/消息输出里都带 `chat_type` 字段，取值为 `private` / `group` / `official_account` / `folded`。`official_account` 涵盖公众号、订阅号、服务号及 `mphelper` / `qqsafe` 等系统通知；`folded` 对应微信里的"订阅号折叠"和"折叠群聊"两个聚合入口。

群聊里的 `last_sender`、`sender` 和 `stats` 的 `top_senders` 会优先使用群昵称（群名片）。如果本地数据库里没有对应群昵称，则回退到联系人备注、微信昵称或 username。

`history` / `search` / `new-messages` / `attachments` 以及 `stats.top_senders`，在群聊上下文里还会附带稳定身份三件套：

- `sender_username`：稳定 wxid，用来区分两个昵称同名的成员
- `sender_contact_display`：通讯录里的显示名（备注 > 昵称 > wxid 兜底）
- `sender_group_nickname`：群名片本身（同 `sender` 的来源，方便机器读取时不必再解析）

解析不到 wxid 时（id2u 没命中且老格式 `wxid_xxx:\n...` 前缀也不存在）这三字段不会输出，避免伪造空字段污染下游过滤。

`history` / `search` / `sessions` / `unread` / `new-messages` / `stats` / `attachments` 现在都会附带 `meta`：

- `status`: `ok` / `possibly_stale` / `possibly_stale_unknown_shards` / `windowed`
- `unknown_shards`: 磁盘上存在、但 daemon 当前没有 key 的 `message_N.db` 分片；非空时应先跑 `sudo wx key extract --hook-seconds 90`
- `chat_latest_timestamp` / `chat_latest_db`: 当前命中数据里最新一条消息的时间和分片来源
- `session_last_timestamp`: `session.db` 里 WeChat 自己记录的最新时间；如果明显领先于 `chat_latest_timestamp`，说明结果可能漏了消息

默认情况下，人类用户会在 stderr 看到可执行的 warning；agent / 脚本可直接读 stdout 里的 `meta`。传 `--with-meta` 会额外返回 `per_shard_latest` / `cache_mode_per_shard`，传隐藏 flag `--debug-source` 还会带真实 `shard_paths`。

引用消息会在 `history` / `search` / `new-messages` 输出中显示当前回复和被引用原文：

```text
[引用] 当前回复
  ↳ 发送者: 被引用内容
```

`--type link` / `--type file` 会包含微信 appmsg 里的链接、文件、合并聊天记录和引用消息等变体；搜索时也会匹配解压后可见的引用原文。

### 朋友圈（SNS）

三个独立命令，区分"通知"和"帖子"：

```bash
wx sns-notifications                             # 点赞/评论通知（默认仅未读）
wx sns-notifications --include-read -n 100       # 含已读

wx sns-feed                                      # 近 20 条朋友圈（时间线）
wx sns-feed --user "张三"                        # 限定作者
wx sns-feed --since 2026-04-01 -n 100            # 按时间

wx sns-search "关键词"                           # 全文搜索朋友圈正文
wx sns-search "婚礼" --user "李四" --since 2023-01-01
```

- **sns-notifications** 返回互动通知：`type`（`like`/`comment`）、`from_nickname`、`content`（评论正文）、`feed_preview` + `feed_author`（对应原帖）
- **sns-feed** / **sns-search** 返回朋友圈帖子：`author`、`content`（正文）、`media`、`media_count`、`location`、`timestamp`；`media` 字段含每张图的 url/thumb/key/token/md5/enc_idx/size，供下游做图片代理或离线渲染。`media_count = media.len()`，按 DOM 解析的合法 `<media>` 子节点计数（malformed XML 返回 0）

朋友圈数据只覆盖你本地刷到过的帖子（微信 app 按需下载）。

### 公众号文章

公众号文章推送存在独立的 `biz_message_*.db` 分片，用 `biz-articles` 单独查：

```bash
wx biz-articles                                   # 最近 50 篇
wx biz-articles -n 200                            # 更多
wx biz-articles --account "返朴"                  # 限定公众号（名称模糊匹配）
wx biz-articles --since 2026-05-01 --until 2026-05-10
wx biz-articles --unread                          # 仅有未读的公众号，每号取最新 1 篇
wx biz-articles --json | jq '.[].url'             # 下游消费 URL
```

每条返回：`account` / `account_username` / `title` / `url` / `digest` / `cover_url` / `time` / `timestamp` / `recv_time_str`。多图文推送会展开成多行。

### 附件提取（图片）

聊天里的附件本体存在 `xwechat_files/<wxid>/msg/attach/...` 下的 `.dat` 文件，需要按消息所在 `message_resource.db` 的 md5 + 平台相关 image key 解码才能拿到原图。

```bash
# 1) 列出会话里的图片附件，先拿到不透明的 attachment_id
wx attachments "张三"
wx attachments "AI群" --kind image -n 100
wx attachments "AI群" --since 2026-04-01 --until 2026-04-15

# 2) 把单个 attachment_id 解密写出去（扩展名建议保留 .jpg / .mp4 等）
wx extract <attachment_id> -o ~/Desktop/photo.jpg
wx extract <attachment_id> -o /tmp/x.jpg --overwrite
```

`attachments` 输出每条带：`attachment_id` / `kind` / `type` / `local_id` / `timestamp` / `time`，群聊里还有 `sender` 以及稳定身份三件套 `sender_username` / `sender_contact_display` / `sender_group_nickname`（语义同 `history` / `search` / `new-messages`：`sender_username` 是 wxid，用于两个同名成员之间的稳定区分；解析不到 wxid 时这三字段不输出）。当前 `kind` 固定为 `image`；命令名保留成 `attachments` 是为了后续扩到其他附件类型时不 break CLI。

`extract` 输出报告里带：`md5` / `dat_path` / `dat_size` / `output` / `output_size` / `format`（实际识别出的图片格式：jpg / png / gif / webp / hevc 等）/ `decoder`（实际选用的解码器：`legacy_xor` / `v1_aes` / `v2`）。

支持的解码档位：
- **legacy XOR**：早期单字节 XOR，无 magic（按文件首字节探测格式自动反推）
- **V1 fixed-AES**（`07 08 V1 08 07`）：AES-128-ECB + 固定 key `cfcd208495d565ef`
- **V2 AES + XOR**（`07 08 V2 08 07`）：AES-128-ECB + raw + XOR；AES key 平台派生

V2 image key 提取：
- **macOS**：`kvcomm` cache（`key_<uin>_*.statistic` 文件名取 uin → `md5(str(uin) + wxid)[:16]`）+ brute-force fallback（`md5(str(uin))[:4] == wxid_suffix` 枚举 2^24）；xor_key = `uin & 0xff`，**不是硬编码 0x88**
- **Windows**：扫 `Weixin.exe` 内存匹配 `[A-Za-z0-9]{32|16}` 候选，按 V2 template ciphertext-block 反验
- **Linux**：上游空白，遇到 V2 .dat 会报 unsupported

### 联系人 & 群组

```bash
wx contacts                  # 联系人列表
wx contacts --query "李"     # 按名字搜索
wx members "AI交流群"        # 群成员列表
```

`wx members --json` 返回的成员字段包括：

- `username`：微信内部 username
- `display`：用于展示的名称，优先使用群昵称
- `contact_display`：联系人备注或微信昵称
- `group_nickname`：群昵称；本地没有记录时为空字符串
- `is_owner`：是否群主

### 原生 MCP Server（Claude Desktop / Cursor / Claude Code / Antigravity）

```bash
wx mcp                                                          # stdio 模式（默认，暴露 30 个 wx_* 只读工具 + Resources + Prompts）
wx mcp --config                                                 # 打印可直接粘贴到 MCP 客户端的 JSON 配置
wx mcp --http 127.0.0.1:8790 --token <至少24位随机密钥>          # 可选：本机回环 Streamable HTTP（强制 Bearer + DNS-rebinding 防护）
wx mcp --tool-prefix wechat --tool-sep .                        # 可选：自定义工具名风格（默认 wx_* 下划线全客户端兼容）
```

MCP 特性：
- 全部工具标注只读 `annotations`（`readOnlyHint: true`），错误严格返回 `isError: true` + 机器可读 `error_code`
- 默认 256 KiB JSON 字节预算（`--max-bytes`），超限时裁剪正文并保留 `next_after_cursor` / `meta`
- `wx_extract_attachment` 支持 `inline_image: true`，直接返回 MCP 原生图片块给视觉模型看图
- 附带标准 MCP Registry 清单 [server.json](server.json)

### 本地 CJK FTS5 索引与高效检索

所有 `--since` / `--until` 均支持绝对日期、ISO-8601、相对时间（`24h` / `7d` / `2w` / `30m`）与中文自然表达（`今天` / `昨天` / `前天` / `上周` / `3天前`）。

```bash
wx index build                            # 增量构建本地 CJK FTS5 索引（支持 1-2 字中文子串与 C++/PM2.5 等符号）
wx index status                           # 查看索引分片覆盖与过期状态
wx search "火锅" --fast                   # 毫秒级查本地 FTS5 索引
wx context "AI群" --local-id 12345        # 查看命中消息前后上下文窗口
wx revoked --since 7d                     # 审计近期撤回消息
wx watch --jsonl                          # 实时监听新消息并逐条输出 JSONL
```

### 群聊情报、联系人承诺、关系与定量报告

全部为 100% 本地确定性 Rust 引擎（零外部 LLM 依赖、数据不出本机）：

```bash
# 群聊情报：去噪 / 反递归排除群日报 / 45m 话题分线程 / 交付群提权 / 跨群链接雷达 / 群价值矩阵
wx digest group --since 24h --md group-brief.md --html group-brief.html
wx digest group --since 3d --focus AI,Rust,发布 --json

# 联系人 5 态跟进队列（待兑现 > 待回复 > 等待对方 > 留意 > 无需立即回复）与 30 天承诺追踪
wx digest contacts --since 30d

# 跨群规范链接雷达（去 utm/chksm/scene 参数归一 + 商单/助力信号分级）
wx links --since 7d

# 关系与机会洞察
wx relations awaiting                     # 待回复私聊清单
wx relations bonds                        # 1:1 升温 / 变冷 / 仅微信联系关系
wx relations reactivation                 # 沉默唤醒雷达
wx relations leads                        # 商业/合作线索雷达

# 专项台账 / 互动定量报告 / 个人回复风格画像
wx extras money --since 30d               # 转账与红包合并台账（按 transferid 去重）
wx extras files --since 30d               # 跨会话共享文件汇总
wx extras mini --since 30d                # 跨会话小程序卡片汇总
wx report --since 30d --html report.html  # 7×24 热力图、连续活跃天数、深夜占比、回复耗时分桶、潜水群
wx style                                  # 个人回复风格画像（可传具体联系人对比）
```

### 公众号内容整理（`wx articles`）

在保留 `wx biz-articles` 兼容的同时，`wx articles` 提供完整的多源整理与归档链路：

```bash
wx articles list --since 3d --browser-history --rss feed.xml   # 聚合 biz_message.db + 内置浏览器历史 + RSS/Atom（按 __biz|mid|idx 去重）
wx articles fetch "https://mp.weixin.qq.com/s?..." -o art.md   # SSRF 域名白名单抓取单篇正文转为干净 Markdown（含本地缓存）
wx articles digest --since 24h -o ./biz-daily --fetch          # 按 6 大主题归类生成日报 README.md + 卡片 + 增量合并 .articles.json
wx articles search "DeepSeek" --dir ./biz-daily                # 搜索本地公众号归档
wx articles import-html ./saved.html -o ./imported             # 导入离线保存的公众号 HTML
```

### 个人知识库（`wx kb`）

```bash
wx kb init ~/wechat-vault                                      # 初始化双命名空间 Obsidian Vault（Wiki/Concepts vs Chat/Concepts）
wx kb sync --vault ~/wechat-vault --since 7d                   # 零 AI 同步聊天卡片、公众号文献、收藏与每日笔记
wx kb lint --vault ~/wechat-vault                              # 零 AI 体检：断链、孤岛、过期页、跨线同名冲突、空笔记
wx kb report --since 7d -o wx-brief.html                       # 旗舰单文件交互式 HTML 简报（4 标签页 + ⌘K 搜索 + 严格 SHA-256 CSP）

# 跨源专题追踪（Topic Spaces，永久忽略误报）
wx kb topic create mcp --name "MCP 生态" --kw MCP,Agent,Rust
wx kb topic scan mcp --since 30d
wx kb topic show mcp --unread
wx kb topic dismiss mcp <stable_key>
```

### 媒体、表情包与存储空间管理

```bash
# 全类型附件（image / video / file / voice / all）
wx attachments "AI群" --kind all -n 100
wx extract <attachment_id> -o ./out.mp4

# 语音列表 / 剥离 0x02 头 / 解码 WAV / 批量解密 .dat 目录（含已删会话缓存）
wx media voice-list --chat "张三"
wx media voice <svr_id> -o voice.wav --decode-wav
wx media decrypt /path/to/msg/attach/<hash> -o ./recovered-imgs

# 表情包目录与离线 AES-128-CBC 导出
wx emoji list --category favorite
wx emoji export -o ./stickers

# 存储空间审计、快照对比与可恢复安全隔离清理
wx storage summary --top 20                                    # 分类统计 + 硬链接去重 + SQLite dbstat 按会话归因
wx storage files --min-mb 20                                   # 大文件排行
wx storage snapshot && wx storage diff                         # 快照与空间增量对比
wx storage clean-plan --scope transient --min-age-days 30      # 只读预演（禁止 db_storage，自动跳过 24h 内文件与共享硬链接）
wx storage clean-apply <plan_id> --yes                         # 同卷原子移入隔离区并生成 SHA-256 manifest v2
wx storage clean-verify <batch_id>                             # 校验隔离区完整性
wx storage clean-restore <batch_id>                            # 无损原路径恢复
wx storage clean-gc <batch_id> --force                         # 确认后永久释放空间
```

### 联系人、标签、共同群与群公告

```bash
wx contacts --query "李" --label "同事"        # 按名字/签名或微信标签筛选联系人
wx labels                                     # 列出全部微信联系人标签及成员
wx members "AI交流群"                          # 群成员列表
wx common-groups "张三" "李四"                 # 精确计算多名联系人的共同群聊交集
wx common-groups --intro "张三"                # 查找可引荐目标联系人的共同群友排行
wx announcements                              # 查看全群或单群最新群公告
```

### 导出（Markdown / Obsidian / HTML / JSONL / CSV）

```bash
wx export "张三" -f html -o chat.html                          # 零依赖单文件交互式 HTML（搜索/筛选/深浅色/CSP）
wx export "张三" -f obsidian --with-media -o chat.md           # Obsidian YAML + callout + manifest v2 媒体资产
wx export "AI群" -f csv -o chat.csv                            # Excel 友好 UTF-8 BOM + RFC 4180 + CRLF
wx export "AI群" -f jsonl --incremental -o chat.jsonl          # 增量断点追加 JSONL
wx export-batch --top 10 -f obsidian -o ./exports              # 批量导出最近 10 个会话（单会话失败不影响其余）
```

### 收藏 & 统计

```bash
wx favorites                          # 全部收藏
wx favorites --type image             # 按类型筛选（text/image/article/card/video）
wx favorites --query "关键词"         # 搜索收藏内容
wx stats "AI群"                       # 聊天统计
wx stats "AI群" --since 2026-01-01   # 指定时间范围
```

### 导出

```bash
wx export "张三" --format markdown -o chat.md
wx export "张三" -n 2000 --format markdown -o chat.md
wx export "AI群" --since 2026-01-01 --format json
```

### 输出格式

默认输出 YAML；`--json` 可切换为 JSON。对 agent 而言，`history` / `search` / `sessions` / `new-messages` / `stats` / `attachments` 的 stdout 现在是 wrapper，而不是裸数组：

```bash
wx sessions --json
wx search "关键词" --json | jq '.results[0].content'
wx new-messages --json
wx history "张三" --json | jq '.meta'
wx history "张三" --json --with-meta | jq '.meta.cache_mode_per_shard'
```

### Daemon 管理

```bash
wx daemon status
wx daemon stop
wx daemon logs --follow
```

---

## 架构

```
wx (CLI) ──Unix socket──▶ wx-daemon (后台进程)
                              │
                    ┌─────────┴──────────┐
               DBCache               联系人缓存
           (mtime 感知复用)
```

daemon 首次解密后将数据库和 mtime 持久化到 `~/.wx-cli/cache/`。重启后 mtime 未变则直接复用，无需重解密。

```
~/.wx-cli/
├── config.json       # 配置
├── all_keys.json     # 数据库密钥
├── daemon.sock       # Unix socket
├── daemon.pid / .log
└── cache/
    ├── _mtimes.json  # mtime 索引
    └── *.db          # 解密后的数据库
```

---

## 原理

微信 4.x 使用 SQLCipher 4 加密本地数据库（AES-256-CBC + HMAC-SHA512，页级 raw key）。每个 DB 有独立的 32-byte AES key；密钥在微信进程打开 DB 时出现在内存中。

- **首次**：`sudo wx init` — 内存扫描（`x'key+salt'` + salt 邻接）+ 可选 LLDB hook，写入 `~/.wx-cli/all_keys.json`
- **补齐 / 新分片**：`sudo wx key extract --hook-seconds 90`（与 `init --force` 等价，是产品推荐命令）

之后 daemon **优先 SQLCipher 在线打开**加密库（无需全量预解密）；必要时才解密到 `~/.wx-cli/cache/` 并按 mtime / WAL 增量更新。

macOS 取钥依赖 `task_for_pid` / LLDB 调试附加能力。在现代 macOS 下，SIP 包含调试保护标志（`CSR_ALLOW_TASK_FOR_PID`）：当 SIP 开启且目标微信启用了 Hardened Runtime（`flags=0x10000(runtime)`）又无 `com.apple.security.get-task-allow` 时，内核 `macOSTaskPolicy` 会同时拦截 `task_for_pid` 与 `lldb`/`debugserver`。因此对官方原版微信**最好关闭 SIP 调试保护（`csrutil enable --without debug`）或完整关闭 SIP**（仅取钥阶段需要，密钥保存后日常查询不依赖）。

---

## 常见问题

| 问题 | 处理 |
|------|------|
| `meta.unknown_shards` / doctor 缺关键分片 | `sudo wx key extract --hook-seconds 90`，等待时打开相关聊天 |
| `wx --version` 偏旧 | `git pull && cargo build --release && cp target/release/wx ~/.local/bin/wx` |
| 是否需要关 SIP？ | **官方原版微信强烈建议关**（恢复模式执行 `csrutil enable --without debug` 或 `csrutil disable`）；仅微信已是 ad-hoc 签名时才可不关。密钥提取完成后日常查询不再依赖 |
| 是否必须 ad-hoc 重签微信？ | **不建议**；关 SIP 调试保护后无需改签名、无 TCC 副作用。若坚持不关 SIP 且微信为官方 Hardened Runtime，才需在「重签微信（吃 TCC 副作用）」和「关 SIP」间二选一 |
| daemon 无响应 | `wx daemon stop` 后任意查询会自动重启 |

---

## 致谢

本项目受 [ylytdeng/wechat-decrypt](https://github.com/ylytdeng/wechat-decrypt) 启发，在其基础上进行了重新设计与实现。感谢原作者的研究与探索。

---

## 免责声明

本工具仅用于学习和研究目的，用于解密**自己的**微信数据。请遵守相关法律法规，不得用于未经授权的数据访问。
