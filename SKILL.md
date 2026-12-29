---
name: wx-cli
description: "通过 wx CLI 与原生 MCP 只读查询和分析本地微信 4.x 数据。当用户要查微信消息、未读、聊天记录、语音转文字、通话记录、搜索关键词、联系人/标签/群成员/群公告/群接龙/好友申请、撤回消息、朋友圈、公众号文章、收藏、图片/视频/语音/文件附件、表情包、存储占用与清理、群聊情报、待回复与承诺追踪、关系分析、聊天导出、Obsidian 知识库，或提及 wx-cli / wechat history / messages / contacts / digest / mcp 时务必使用此技能，即使未显式提到 wx 命令。"
---

# wx-cli

用 `wx` 查询和分析本机已初始化的微信 4.x 数据（对微信数据库始终只读）。

## 前置检查与未就绪处理

先假设环境已就绪并直接执行查询；仅在命令不存在、报配置/密钥错误或结果提示分片缺失时再做诊断：

```bash
wx doctor --json
wx key list --json
```

- **未安装或未初始化**（找不到 `wx`、`config.json` 或 `all_keys.json`）：停止查询，引导用户按 [docs/deployment.md](docs/deployment.md)（独立安装技能时见 `https://github.com/jackwener/wx-cli-again/blob/main/docs/deployment.md`）完成安装与一次性 `wx init`。不要自行执行 `codesign` 重签 `WeChat.app`，也不要编造安装或提权脚本。
- **运行中发现缺失分片或密钥失效**（`meta.status == "possibly_stale_unknown_shards"`、`meta.unknown_shards` 非空或 `wx doctor` 返回非 0）：先执行离线复用 `wx key reuse-local --json`（无需提权、不触碰微信）。若仍缺分片，提示用户按平台重新提取密钥（macOS/Linux 本机终端运行 `sudo wx key extract --hook-seconds 90` 并在等待期间点开相关聊天；Windows 在管理员 PowerShell 运行 `wx key extract`）。不要反复调用 `wx init --force`。
- **daemon 无响应**：执行 `wx daemon stop`，下一次查询会自动拉起。

---

## 调用规范与输出契约

- **输出格式与脱敏**：默认输出 YAML（省 token、适合直接阅读）；需要 `jq` 过滤或程序化解析字段时加 `--json`；需要对外分享或防凭据泄露时可加全局 `--redact` 自动屏蔽 API Key、Token、URL 凭据参数、PEM、手机号、邮箱与身份证号。
- **时间参数**：所有 `--since` / `--until` 统一支持 `YYYY-MM-DD`、`YYYY-MM-DD HH:MM`、ISO-8601、Unix 秒级时间戳、相对时长（`30m` / `24h` / `7d` / `2w` / `1mo`）及自然语言（`today` / `yesterday` / `今天` / `昨天` / `前天` / `上周` / `上个月` / `3天前`）。
- **对象名称匹配**：`CHAT` 参数支持备注名、昵称、群名或 wxid 模糊匹配。拿不准准确名称或同名冲突时，先用 `wx contacts --query "<词>" --json` 或 `wx sessions --json` 定位后再传。
- **条数与分页**：`-n` / `--limit` 的默认值仅用于控制单次输出体积，不是硬上限；需要更多记录时显式传 `-n`，长历史翻页优先用 `--older-than` / `--newer-than`（兼容旧名 `--after` / `--before`）游标而非深 `--offset`。
- **结果 freshness（`meta` wrapper）**：`sessions` / `unread` / `history` / `search` / `new-messages` / `stats` / `attachments` 均返回 `{ ..., "meta": { "status", "unknown_shards", "chat_latest_timestamp", "session_last_timestamp" } }`：
  - `ok`：正常覆盖
  - `possibly_stale_unknown_shards`：磁盘有未收录密钥的新 `message_N.db`，先走上方缺失分片流程
  - `possibly_stale`：`session.db` 时间明显新于本次扫描结果，向用户说明可能遗漏最新消息
  - `windowed`：带过滤条件的局部窗口，不要当成全量最新状态
  - 排查分片缓存详情时加全局参数 `--with-meta`（返回 `per_shard_latest` / `cache_mode_per_shard`）
- **`chat_type` 分类**：`sessions` / `unread` / `history` / `new-messages` / `stats` 均带 `chat_type`，按此分流以免把公众号或折叠入口混入真人消息：

| `chat_type` | 含义 | username 特征 |
|-------------|------|---------------|
| `private` | 真人私聊 | `wxid_*` 或自定义微信号 |
| `group` | 群聊 | `*@chatroom` |
| `official_account` | 公众号 / 服务号 / 系统通知 | `gh_*`、`biz_*`、`mphelper`、`qqsafe`、`@opencustomerservicemsg` |
| `folded` | 折叠订阅号 / 折叠群聊入口 | `brandsessionholder`、`@placeholder_foldgroup` |

- **发送者身份**：`sender`、`last_sender` 与 `stats.top_senders` 优先展示群昵称，缺失时回退备注 > 昵称 > wxid。`history` / `search` / `record` 在私聊和群聊均输出稳定 `sender_username` 与 `is_self`（群聊另附 `sender_contact_display`、`sender_group_nickname`，解析不到时省略）；区分同名成员或做跨时间归并时请用 `sender_username` / `is_self`，不要解析展示字符串。
- **引用、语音转文字、通话与消息类型**：引用消息（appmsg `type=57`）会展开为 `[引用] 当前回复` + `↳ 发送者: 被引用内容`；合并转发（`type=19`）支持容错完整展开，长合集可用 `wx record <CHAT>` 单独列出或导出；语音消息（`type=34`）自动提取客户端已缓存的 `voice_transcript` 与 `voice_duration_sec`（且支持直接 `wx search` 与 `wx index` 全文检索）；通话消息（`type=50`）附结构化 `call: { kind, outcome, duration_sec, status_text }`。`--type` 接受 `text|image|voice|video|card|sticker|location|link|file|appmsg|call|system|revoke` 或数字 code（`search --type link` 也会匹配引用原文）。
- **副作用边界**：绝大多数命令只读本地数据；以下两类有外部或文件系统副作用，执行前须明确边界：
  - `wx storage clean-apply <plan_id> --yes` / `clean-gc <batch_id> --force` 会移动或删除非数据库缓存文件——必须先运行只读 `wx storage clean-plan` 展示范围和大小，经用户确认后再执行。
  - `wx articles fetch` 与 `wx articles digest --fetch` 会发起联网请求（仅允许 `mp.weixin.qq.com` 白名单域名）。

---

## 按场景选用命令

优先使用内置的确定性高阶命令（`digest` / `relations` / `links` / `extras` / `report` / `articles` / `kb` / `search --fast`），避免先拉取数千条原始聊天记录再让模型手工汇总——这样既省 token 又避免漏算跨分片数据。任意子命令的完整参数可通过 `wx <命令> --help` 核对。

### 1. 会话、未读与实时流

```bash
wx sessions -n 20                                # 最近会话
wx unread --filter private,group                 # 只看真人私聊与群聊未读（默认 all）
wx new-messages --json                           # 上次检查后的增量新消息
wx timeline --since 24h                          # 跨会话全局时间线
wx watch --jsonl                                 # 实时监听新消息（Linux inotify / macOS kqueue 事件驱动，逐条 JSONL）
wx watch --chat "产品群" --filter group --archive-recalls --redact --jsonl  # 按会话/类型过滤、纯只读撤回缓存与脱敏
```

### 2. 聊天历史、上下文与全文搜索

```bash
wx history "张三" --since 7d -n 200              # 聊天记录（长历史用 --after 游标翻页）
wx context "AI群" --local-id 12345               # 目标消息前后窗口（也支持 --timestamp）
wx record "AI群" --list                          # 列出合并转发聊天记录合集（不带 --list 则完整展开最新一条，支持 --local-id / -f markdown|txt|json|yaml / -o）
wx calls --missed --since 7d                     # 查询结构化语音/视频通话记录与未接来电（可加 --chat）
wx revoked --since 7d                            # 审计撤回消息（可加 --chat）

# 多次检索或 1–2 字中文/符号查询，先建本地 CJK FTS5 索引再 --fast 毫秒级检索
wx index status
wx index build
wx search "火锅" --fast --json
wx search "会议" --in "工作群" --since 30d       # 未建索引时直接全库扫描
```

### 3. 群聊情报、承诺与关系洞察

本地确定性引擎，直接产出结构化结果：

```bash
wx digest group --since 24h --json               # 群聊去噪/排除群日报/45m 分线程/交付群提权（支持 --focus / --md / --html）
wx digest contacts --since 30d --json            # 联系人 5 态跟进队列与 30 天未兑现承诺
wx links --since 7d --json                       # 跨群规范链接雷达（去追踪参数归一 + 商单信号分级）
wx relations awaiting --json                     # 待回复私聊（另支持 bonds / reactivation / leads）
wx extras money --since 30d --json               # 转账红包合并台账（另支持 files / mini）
wx stats "AI群" --since 30d --json               # 单会话统计（发言人排行、消息类型与活跃时段）
wx report --since 30d --html report.html         # 跨会话定量报告（7×24 热力图/回复耗时/潜水群）
wx style "张三" --json                           # 个人回复风格画像（省略参数为全局画像）
```

### 4. 联系人、标签与群组

```bash
wx contacts --query "李" --label "同事"          # 按名字/签名或微信标签筛选
wx labels                                        # 全部联系人标签与成员
wx members "AI交流群" --json                     # 群成员：优先展示 display，区分群名片用 group_nickname / contact_display
wx common-groups "张三" "李四"                   # 共同群聊交集
wx common-groups --intro "张三"                  # 可引荐目标联系人的共同群友排行
wx announcements                                 # 全群或单群最新群公告
wx solitaires --chat "活动群" -q "报名"           # 查询群接龙记录（solitaire/solitaire.db）
wx friend-requests --direction incoming          # 查询好友申请与验证附言（general/general.db）
```

### 5. 公众号文章整理

公众号推送存在独立的 `biz_message_*.db`，多图文会自动展开为多条记录：

```bash
wx biz-articles --since 7d --unread              # 轻量本地查询（支持 --account / --since / --until）
wx articles list --since 3d --browser-history --rss feed.xml   # 多源聚合（DB + 内置浏览器历史 + RSS/Atom）
wx articles fetch "https://mp.weixin.qq.com/s?..." -o art.md   # 抓取单篇正文转为 Markdown（限 mp.weixin.qq.com）
wx articles digest --since 24h -o ./biz-daily --fetch          # 主题归类日报 + 卡片 + 增量合并
wx articles search "DeepSeek" --dir ./biz-daily                # 搜索已归档公众号目录
wx articles import-html ./saved.html -o ./imported             # 导入离线保存的公众号 HTML
```

### 6. 朋友圈（SNS）与收藏

朋友圈仅覆盖本机已刷到并缓存的帖子，未刷到过的内容不在本地：

```bash
wx sns-notifications                             # 互动通知（默认仅未读；含 like/comment、feed_preview；加 --include-read 看全部）
wx sns-feed --user "张三" --since 30d -n 100     # 朋友圈帖子时间线（含 author/content/media/media_count/location）
wx sns-search "关键词" --since 2025-01-01        # 搜索本地朋友圈正文
wx favorites --type article --query "关键词"     # 微信收藏（text/image/article/card/video）
```

### 7. 附件、媒体、表情包与存储管理

聊天附件分两步提取——先拿不透明 `attachment_id`，再解密落盘（图片支持 legacy XOR、V1 fixed-AES、V2 AES+XOR，三端均支持自动推导或读取 V2 图片密钥）：

```bash
wx attachments "AI群" --kind all --since 7d -n 100   # kind: image/video/file/voice/all
wx extract <attachment_id> -o ./output.jpg --overwrite

wx media voice-list --chat "张三"                    # 列出语音 svr_id
wx media voice <svr_id> -o voice.wav --decode-wav    # 导出语音（--strip-header 剥离 0x02，--decode-wav 转 WAV）
wx media decrypt /path/to/msg/attach/<hash> -o ./out # 批量解密 .dat 目录（可用于已删会话缓存恢复）
wx media sns --tid <tid> -o ./sns.jpg                # 下载并 ISAAC-64 解密朋友圈图片/小视频（--video）

wx emoji list --category favorite                    # 表情包列表（all/favorite/custom/store）
wx emoji export -o ./stickers                        # 离线 AES-128-CBC 导出表情包

wx storage summary --top 20                          # 空间占用与 SQLite dbstat 按会话归因
wx storage files --min-mb 20                         # 大文件排行
wx storage snapshot && wx storage diff               # 空间快照与增量对比
wx storage clean-plan --scope transient --min-age-days 30   # 只读预演（禁止 db_storage）
# 以下两步仅在用户明确确认 plan_id / batch_id 后执行：
# wx storage clean-apply <plan_id> --yes             # 同卷原子移入隔离区（可 clean-verify / clean-restore）
# wx storage clean-gc <batch_id> --force             # 永久删除隔离批次
```

### 8. 导出与个人知识库（`wx kb`）

```bash
# 支持 markdown / obsidian / html / txt / json / jsonl / yaml / csv
wx export "张三" -f html -o chat.html
wx export "张三" -f obsidian --with-media -o chat.md
wx export "AI群" -f jsonl --incremental -o chat.jsonl
wx export-batch --top 10 -f obsidian -o ./exports

wx kb init ~/wechat-vault                            # 初始化双命名空间 Obsidian Vault
wx kb sync --vault ~/wechat-vault --since 7d         # 同步聊天/公众号/收藏与概念页
wx kb lint --vault ~/wechat-vault                    # 检查断链/孤岛/过期页/跨线同名冲突
wx kb report --since 7d -o wx-brief.html             # 单文件交互式综合 HTML 简报
wx kb topic create mcp --name "MCP 生态" --kw MCP,Agent,Rust
wx kb topic scan mcp --since 30d && wx kb topic show mcp --unread
```

### 9. 原生 MCP Server

当用户需要将微信数据直接暴露给支持 MCP 的客户端时，使用 `wx mcp`（提供 34 个只读工具、5 个 `wx://*` Resources 和 4 个 Prompts；支持 `--toolsets triage` 按场景裁剪工具集、`--redact` / `--strip-wxid` 脱敏，以及 `wx_extract_attachment` 的 `inline_image: true` 原生图片块）。客户端配置与 HTTP 模式参数见 [docs/deployment.md](docs/deployment.md#mcp-server-配置)。

---

## 运行时常见问题

| 现象 | 处理 |
|------|------|
| `meta.unknown_shards` 非空或漏查新消息 | 先跑 `wx key reuse-local --json`；未命中则请用户在本机 GUI Terminal 执行 `sudo wx key extract --hook-seconds 90` 并在等待期间点开相关聊天 |
| 找不到聊天对象 | 先用 `wx contacts --query "<关键词>" --json` 或 `wx sessions --json` 核对名称，必要时直接传 wxid |
| 只返回 50 / 500 条消息 | 这是默认条数上限，不是截断限制；显式传 `-n` 或使用 `--after` 游标继续翻页 |
| 朋友圈搜不到更早的帖子 | 本地仅保留刷到过的朋友圈缓存，无法拉取远端未缓存帖子 |
| daemon 无响应 | 运行 `wx daemon stop` 后重新执行查询命令 |
