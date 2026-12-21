---
name: wx-cli
description: "wx-cli — 本地微信 4.x 只读 CLI & 原生 Rust MCP 服务：聊天记录、CJK FTS5 检索、群聊情报、联系人承诺/关系洞察、公众号归档、媒体/表情包/存储管理与 Obsidian 个人知识库。"
---

# wx-cli

## Triggers

- 查微信聊天记录
- 微信消息历史
- 微信联系人
- 微信群成员
- 微信群昵称 / 群名片
- 微信收藏
- 微信群聊日报 / 群聊情报 / 跨群链接雷达
- 微信未兑现承诺 / 待回复 / 关系分析 / 互动报告
- 微信公众号文章抓取 / 日报整理
- 微信空间占用 / 存储清理 / 表情包导出
- 微信个人知识库 / Obsidian 导出 / 专题追踪
- 微信 MCP Server（`wx mcp`）
- wechat history / messages / contacts / digest / mcp
- wx-cli
- 帮我看看微信里
- 搜索微信消息

## Prerequisites

- macOS（Apple Silicon / Intel）、Linux 或 Windows
- 微信桌面版 4.x 已安装并**登录**
- Node.js >= 14（npm 安装）或 curl / 源码构建
- 首次 `wx init` 需要提升权限（macOS/Linux: `sudo`；Windows: 管理员）

### macOS 新用户注意（常见误区）

- **强烈建议关闭 SIP**（推荐恢复模式 `csrutil enable --without debug` 仅关调试保护，或直接 `csrutil disable`）：现代 macOS + 官方 Hardened Runtime 微信在完整 SIP 开启时，`macOSTaskPolicy` 会同时拦截 `task_for_pid` 与 `lldb`；仅当微信本身已是 ad-hoc 签名时才可不关 SIP
- **不建议**自行 `codesign` / ad-hoc 重签官方 WeChat（会破坏 TCC 权限并频繁弹窗；关闭 SIP 调试保护后完全无需改 WeChat.app）
- **需要**本机 **GUI Terminal**（Terminal.app / iTerm 等），不要用 SSH 做首次 init
- 系统若弹出「开发者工具」权限，请允许；也可到「系统设置 → 隐私与安全性 → 开发者工具」勾选终端

---

## 安装

源码与发布仓库：[jackwener/wx-cli-again](https://github.com/jackwener/wx-cli-again)（公开仓库）。

### 推荐：一键安装脚本或预编译包

```bash
# macOS / Linux
curl -fsSL https://raw.githubusercontent.com/jackwener/wx-cli-again/main/install.sh | bash
```

```powershell
# Windows (PowerShell)
irm https://raw.githubusercontent.com/jackwener/wx-cli-again/main/install.ps1 | iex
```

也可直接从 [Releases](https://github.com/jackwener/wx-cli-again/releases) 或 `gh` 下载：

```bash
gh release download -R jackwener/wx-cli-again -p 'wx-macos-arm64' -O ~/.local/bin/wx
chmod +x ~/.local/bin/wx
```

### 从源码构建（体验 `main` 最新提交）

```bash
git clone https://github.com/jackwener/wx-cli-again.git && cd wx-cli-again
cargo build --release --locked
mkdir -p ~/.local/bin && cp target/release/wx ~/.local/bin/wx
wx --version
```

升级已有安装：

```bash
cd /path/to/wx-cli-again && git pull && cargo build --release --locked && cp target/release/wx ~/.local/bin/wx
```

> 注：公开 npm 上的 `@jackwener/wx-cli` 可能滞后于 `main`，优先用一键脚本、Release 或源码构建。

---

## 初始化（首次使用，只需一次）

### macOS

1. 打开并登录微信  
2. 在**本机 GUI Terminal** 执行：

```bash
sudo wx init
```

3. 若缺分片密钥（`unknown_shards` / 匹配数过低），加长 LLDB hook，并在等待期间点开相关聊天：

```bash
sudo wx key extract --hook-seconds 90
```

`wx init` 会：检测数据目录 → 内存扫描 + LLDB hook 取 per-DB 密钥 → 写入 `~/.wx-cli/config.json` 与 `all_keys.json`。

**不要**默认执行 `codesign --force --deep --sign - /Applications/WeChat.app`：会打乱 TCC，导致截图/公众号等权限异常。仅 SSH 等无 GUI 场景下 attach 失败时才考虑有副作用的重签。

### Linux

```bash
sudo wx init
```

### Windows（管理员 PowerShell）

```powershell
wx init
```

初始化完成后，后续查询**无需 sudo**，daemon 在首次调用时自动启动；日常查询**不要求微信进程一直运行**。

预检：

```bash
wx doctor --json
wx key list --json
```

缺关键分片时**只**推荐：`sudo wx key extract --hook-seconds 90`（等待期间点开相关聊天）。不要循环 `init --force`。

---

## 意图速查路由（优先使用确定性高阶命令或原生 MCP）

- **接入 MCP 客户端**：直接启动 `wx mcp`（stdio，暴露 30 个 `wx_*` 只读工具 + 5 Resources + 4 Prompts）或 `wx mcp --config` 生成配置。
- **相对时间语法**：所有 `--since` / `--until` 均支持 `24h` / `7d` / `2w` / `30d` / `今天` / `昨天` / `前天` / `上周` / `3天前` / `YYYY-MM-DD`。
- **快速查消息**：先 `wx index build`，之后用 `wx search "<词>" --fast --json` 毫秒级检索，再 `wx context "<会话>" --local-id <id>` 拉上下文；实时流用 `wx watch --jsonl`。
- **群聊情报 / 跨群链接**：用 `wx digest group --since 24h --json`（自动去噪、排除群内自动日报、45m 话题分线程、交付群提权）和 `wx links --since 7d --json`。
- **待办承诺 / 待回复 / 关系洞察**：用 `wx digest contacts --since 30d --json`、`wx relations awaiting|bonds|reactivation|leads --json`、`wx style "<联系人>" --json`。
- **转账/文件/小程序/定量报告**：用 `wx extras money|files|mini --json` 和 `wx report --since 30d --html report.html`。
- **联系人标签 / 共同群 / 群公告 / 撤回**：用 `wx labels`、`wx contacts --label "<标签>"`、`wx common-groups "<A>" "<B>"`、`wx common-groups --intro "<人>"`、`wx announcements`、`wx revoked`。
- **公众号整理**：用 `wx articles list|fetch|digest|search|import-html`（`fetch` 严格校验 `mp.weixin.qq.com` 域名白名单）。
- **媒体 / 表情包 / 空间管理**：用 `wx attachments "<会话>" --kind all` + `wx extract`、`wx media voice-list|voice|decrypt|sns`、`wx emoji list|export`、`wx storage summary|files|snapshot|diff|clean-plan|clean-apply|clean-restore|clean-verify|clean-gc`。
- **个人知识库与交互简报**：用 `wx export -f html|obsidian|csv|jsonl --with-media --incremental`、`wx export-batch`、`wx kb init|sync|lint|report`、`wx kb topic create|scan|show|dismiss`。
- **离线补密钥**：新分片共享旧 key 时可先尝试 `wx key reuse-local`（无需 sudo），未命中再执行 `sudo wx key extract --hook-seconds 90`。

## 命令速查

所有命令默认输出 YAML，更省 token & 易读；`--json` 可切换为 JSON（方便 `jq` 处理等）。

### 会话与消息

```bash
# 最近 20 个会话
wx sessions

# 有未读消息的会话
wx unread

# 只看真人（私聊 + 群聊）的未读，过滤公众号与折叠入口
wx unread --filter private,group

# 上次检查后的新消息（增量）
wx new-messages
wx new-messages --json          # JSON 输出，适合 agent 解析

# 聊天记录（支持昵称/备注名）
wx history "张三"
wx history "张三" -n 2000
wx history "AI群" --since 2026-04-01 --until 2026-04-15 -n 100

# 全库搜索
wx search "关键词"
wx search "关键词" -n 500
wx search "会议" --in "工作群" --since 2026-01-01
```

`history` / `search` / `export` 都支持 `-n` / `--limit` 指定返回条数。默认值只是为了避免一次输出过多，不是硬上限。

`sessions` / `unread` / `history` / `new-messages` / `stats` 的输出都带 `chat_type` 字段，agent 可据此分流：

| 取值 | 含义 | username 特征 |
|------|------|--------------|
| `private` | 真人私聊 | `wxid_*` 或自定义短号 |
| `group` | 群聊 | `*@chatroom` |
| `official_account` | 公众号 / 订阅号 / 服务号 / 系统通知 | `gh_*`、`biz_*`、`mphelper`、`qqsafe`、`@opencustomerservicemsg` |
| `folded` | 折叠入口（订阅号折叠、折叠群聊的聚合条目） | `brandsessionholder`、`@placeholder_foldgroup` |

`wx unread --filter` 支持 `private` / `group` / `official` / `folded` / `all`，逗号分隔多选。默认 `all`。

群聊消息里的 `last_sender`、`sender` 和 `stats.top_senders` 会优先显示群昵称（群名片）。如果本地数据库没有群昵称，再回退到联系人备注、微信昵称或 username。

`history` / `search` / `new-messages` / `attachments` 和 `stats.top_senders` 在群上下文里同时输出稳定身份三件套：`sender_username`（稳定 wxid，用来区分同名成员）/ `sender_contact_display`（备注 > 昵称 > wxid 兜底）/ `sender_group_nickname`（群名片，等价于 `sender` 的来源，免去再做字符串解析）。当 wxid 解析不到时，这三字段不会输出，避免空字符串污染下游过滤。

`sessions` / `unread` / `history` / `search` / `new-messages` / `stats` / `attachments` 的 stdout 现在统一是 wrapper：

```json
{
  "messages": [...],
  "meta": {
    "status": "ok",
    "unknown_shards": [],
    "chat_latest_timestamp": 1715750400,
    "chat_latest_db": "message/message_2.db",
    "session_last_timestamp": 1715760000
  }
}
```

其中：

- `status = possibly_stale_unknown_shards`：磁盘上出现 daemon 不认识的新 `message_N.db`，先跑 `sudo wx key extract --hook-seconds 90`
- `status = possibly_stale`：`session.db` 记录的最新时间明显领先于本次查到的最新消息，结果可能漏消息
- `status = windowed`：这次查询本来就是窗口化/过滤后的局部视图，不应把它当作"全量最新状态"
- `--with-meta`：额外返回 `per_shard_latest` / `cache_mode_per_shard`
- `--debug-source`：在 `--with-meta` 基础上再暴露真实 `shard_paths`

引用消息（appmsg `type=57`）在 `history` / `search` / `new-messages` 输出里会展开为两行：第一行是当前回复，第二行以 `↳` 开头显示被引用原文，例如：

```text
[引用] 当前回复
  ↳ 发送者: 被引用内容
```

`--type link` / `--type file` 会覆盖微信 appmsg 的链接、文件、合并聊天记录和引用消息等变体；`search --type link` 也会匹配解压并格式化后的引用原文。

### 联系人与群组

```bash
# 联系人列表 / 搜索
wx contacts
wx contacts --query "李"

# 群成员列表
wx members "AI交流群"
```

`wx members --json` 每个成员包含：

- `username`：微信内部 username
- `display`：推荐展示名，优先使用群昵称
- `contact_display`：联系人备注或微信昵称
- `group_nickname`：群昵称；没有记录时为空字符串
- `is_owner`：是否群主

Agent 展示群成员时优先用 `display`。需要区分群昵称和联系人名时，再读取 `group_nickname` 与 `contact_display`。

### 朋友圈（SNS）

三个命令，作用各不同：

```bash
# 1) 互动通知（点赞 / 评论，默认仅未读）
wx sns-notifications
wx sns-notifications --include-read --since 2026-04-01 -n 100

# 2) 时间线：浏览本地缓存的朋友圈帖子
wx sns-feed                                    # 近 20 条
wx sns-feed --user "张三"                      # 只看某人
wx sns-feed --since 2026-04-01 --until 2026-04-18 -n 100

# 3) 全文搜索：在正文里找关键词
wx sns-search "关键词"
wx sns-search "婚礼" --user "李四" --since 2023-01-01 -n 50
```

**字段区分**：

- `sns-notifications` 返回"通知"条目：`type`（`like`/`comment`）、`from_nickname`、`content`（评论正文，点赞为空）、`feed_preview` + `feed_author`（对应的原帖）
- `sns-feed` / `sns-search` 返回"帖子"条目：`author`、`content`（朋友圈正文）、`media`、`media_count`（图片/视频数）、`location`、`timestamp`；`media` 字段含每张图的 url/thumb/key/token/md5/enc_idx/size，供下游做图片代理或离线渲染。`media_count = media.len()`，按 DOM 解析的合法 `<media>` 子节点计数（malformed XML 返回 0）

> 只保存你本地刷到过的朋友圈（微信 app 按需下载）。没刷到过的帖子不在本地，任何命令都拿不到。

### 公众号文章

公众号的文章推送存在独立的 `biz_message_*.db` 分片，与普通 `message_0.db` 分开：

```bash
# 最近 50 篇（默认）
wx biz-articles

# 更多
wx biz-articles -n 200

# 限定公众号（名称模糊匹配 display name / username）
wx biz-articles --account "返朴"

# 时间范围（YYYY-MM-DD，发布时间，非接收时间）
wx biz-articles --since 2026-05-01 --until 2026-05-10

# 仅有未读消息的公众号，每号取最新 1 篇（适合"今天有什么新推送"扫描）
wx biz-articles --unread
wx biz-articles --unread --account "Datawhale"   # 与 --account 取交集

# 下游消费：拿 URL 做内容抓取
wx biz-articles --since 2026-05-10 --json | jq '.[].url'
```

每条返回的字段：`account` / `account_username`（`gh_*`）/ `title` / `url`（`mp.weixin.qq.com` 链接）/ `digest` / `cover_url` / `time` + `timestamp`（文章发布时间）/ `recv_time_str` + `recv_time`（微信接收推送的时间）。多图文推送会展开为多行。

### 附件提取（图片 / 视频 / 文件 / 语音）

聊天里的附件本体位于 `xwechat_files/<wxid>/msg/attach/...`、`msg/video/`、`msg/file/` 或 `message/media_*.db`，通过 `message_resource.db` 与 `hardlink.db` 解析定位。两步走：

```bash
# 1) 列出附件，拿到不透明的 attachment_id（支持 image / video / file / voice / all）
wx attachments "张三"
wx attachments "AI群" --kind all --since 7d -n 100

# 2) 用 attachment_id 把单个资源提取/解密写到指定路径
wx extract <attachment_id> -o ~/Desktop/photo.jpg
wx extract <attachment_id> -o /tmp/video.mp4 --overwrite
```

`attachments` 输出每条带：`attachment_id` / `kind`（`image` / `video` / `file` / `voice`）/ `type` / `local_id` / `timestamp` / `time`，群聊里另带 `sender` 和稳定身份三件套（同上文）。

`extract` 报告里带：`md5` / `dat_path` / `dat_size` / `output` / `output_size` / `format`（实际识别出的图片格式：jpg / png / gif / webp / hevc 等）/ `decoder`（实际选用的解码器：`legacy_xor` / `v1_aes` / `v2`）。

支持的解码档位：
- **legacy XOR**：早期单字节 XOR，无 magic（按文件首字节探测格式自动反推）
- **V1 fixed-AES**（`07 08 V1 08 07`）：AES-128-ECB + 固定 key `cfcd208495d565ef`
- **V2 AES + XOR**（`07 08 V2 08 07`）：AES-128-ECB + raw + XOR；AES key 平台派生

V2 image key 提取（macOS / Windows 自动；Linux 暂不支持）：
- macOS：`kvcomm` cache（`key_<uin>_*.statistic` 文件名取 uin → `md5(str(uin) + wxid)[:16]`）+ brute-force fallback；`xor_key = uin & 0xff`
- Windows：扫 `Weixin.exe` 内存匹配 `[A-Za-z0-9]{32|16}` 候选，按 V2 template ciphertext-block 反验

### 收藏与统计

```bash
# 全部收藏
wx favorites

# 按类型筛选：text / image / article / card / video
wx favorites --type image

# 搜索收藏内容
wx favorites --query "关键词"

# 聊天统计（发言人、消息类型、活跃时段）
wx stats "AI群"
wx stats "AI群" --since 2026-01-01
```

### 导出

```bash
# 导出为 Markdown（默认）
wx export "张三" --format markdown -o chat.md
wx export "张三" -n 2000 --format markdown -o chat.md

# 导出为 JSON
wx export "AI群" --since 2026-01-01 --format json -o chat.json
```

### Daemon 管理

```bash
wx daemon status
wx daemon stop
wx daemon logs --follow
```

---

## Agent 使用建议

查询结果需要程序处理时，统一加 `--json`：

```bash
wx sessions --json
wx new-messages --json
wx search "关键词" --json | jq '.results[0]'
wx history "张三" --json -n 50 | jq '.messages[0]'
wx history "张三" --json | jq '.meta'
wx history "张三" --json --with-meta | jq '.meta.cache_mode_per_shard'
```

CHAT 参数支持昵称、备注名、微信 ID，模糊匹配。不确定准确名称时，先用 `wx contacts --query` 搜索。

---

## 数据文件位置

```
~/.wx-cli/
├── config.json           # 配置
├── all_keys.json         # 数据库密钥（敏感，勿分享）
├── daemon.sock/.pid/.log # daemon IPC 与日志
├── search_index.db       # 本地 CJK FTS5 索引
├── cache/                # 解密缓存与公众号正文缓存
├── storage_snapshots/    # 空间快照
├── storage_plans/        # 安全清理计划
├── topics/               # 跨源知识专题
└── vault/                # Obsidian 知识库
```

---

## 常见问题

**是不是必须关 SIP？**：官方原版微信（Hardened Runtime）在现代 macOS 下**强烈建议关闭 SIP 调试保护**（`csrutil enable --without debug`）或完整关闭 SIP，否则 `task_for_pid` 与 `lldb` 大概率都被内核 `macOSTaskPolicy` 拦截；仅当微信本身已是 ad-hoc 签名时才可不关 SIP。取完密钥后日常查询不再依赖。

**是不是必须 ad-hoc 重签微信？**：不建议。关闭 SIP 调试保护后无需改微信签名、无 TCC 副作用；只有坚持不关 SIP 且微信是官方 Hardened Runtime 时才需要考虑重签（且有明显 TCC 副作用）。

**微信重启后密钥失效 / 新分片没 key**：重新运行 `sudo wx key extract --hook-seconds 90`（微信必须正在运行；等待期间点开相关聊天）。

**daemon 无响应**：`wx daemon stop` 后重新调用任意命令自动重启。

**找不到聊天**：用 `wx contacts --query` 确认昵称/备注名，或用微信 ID 直接查询。

**为什么只能获取 500 条消息？**：这是默认输出条数，不是硬限制。显式传 `-n` 即可，例如 `wx history "张三" -n 2000` 或 `wx export "张三" -n 2000 -o chat.md`。