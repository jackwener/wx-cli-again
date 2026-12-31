pub mod attachments;
pub mod biz_articles;
pub mod contacts;
pub mod daemon_cmd;
pub mod doctor;
pub mod export;
pub mod extended;
pub mod extract;
pub mod favorites;
pub mod history;
pub(crate) mod init;
pub mod key_cmd;
pub mod media;
pub mod members;
pub mod new_messages;
pub mod output;
pub mod search;
pub mod sessions;
pub mod sns_feed;
pub mod sns_notifications;
pub mod sns_search;
pub mod stats;
pub mod timeline;
pub mod transport;
mod transcribe;
pub mod unread;
pub mod watch;

use std::path::PathBuf;
use self::output::OutputOpts;
use anyhow::Result;
use clap::{Parser, Subcommand};

/// Clap `value_parser` for `--type`: must accept every slug/`type_id` and numeric codes
/// that `history::parse_msg_type` knows — closed string lists reject agent round-trips.
fn clap_parse_msg_type(s: &str) -> std::result::Result<String, String> {
    history::parse_msg_type_required(s)
        .map(|_| s.to_string())
        .map_err(|e| e.to_string())
}

const MSG_TYPE_HELP: &str = "消息类型过滤 [text|image|voice|video|card|sticker|location|link|file|appmsg|call|system|revoke|数字code]";

/// wx — 微信本地数据 CLI & 原生 MCP 服务
#[derive(Parser)]
#[command(
    name = "wx",
    version = env!("CARGO_PKG_VERSION"),
    about = "wx — 微信本地数据 CLI & 原生 MCP 服务"
)]
pub struct Cli {
    /// 独立配置、缓存和 daemon 的账号名称
    #[arg(long, global = true)]
    profile: Option<String>,
    /// 返回更重的 freshness/source 元数据（如 per-shard latest、cache modes）
    #[arg(long, global = true)]
    with_meta: bool,
    /// 在 meta 里暴露真实 shard 路径（调试用）
    #[arg(long, global = true, hide = true)]
    debug_source: bool,
    /// 脱敏输出中的敏感凭据与个人隐私（API Key、Token、URL 凭据、PEM、手机号、邮箱、身份证号）
    #[arg(long, global = true)]
    redact: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// 转写单个语音 attachment_id（SILK -> WAV -> whisper.cpp）
    Transcribe {
        /// 由 `wx attachments --kind voice` 输出的不透明 ID（base64url 字符串）
        attachment_id: String,
        /// whisper.cpp 模型路径；也可用 WX_WHISPER_MODEL
        #[arg(long, value_name = "PATH")]
        model: Option<PathBuf>,
        /// whisper.cpp 的 whisper-cli 路径；默认找 WX_WHISPER_BIN 或 PATH 里的 whisper-cli
        #[arg(long = "whisper-bin", value_name = "PATH")]
        whisper_bin: Option<PathBuf>,
        /// SILK v3 decoder 路径；默认找 WX_SILK_DECODER 或 PATH 里的 silk-decoder/silk_v3_decoder/silk_decoder
        #[arg(long = "silk-decoder", value_name = "PATH")]
        silk_decoder: Option<PathBuf>,
        /// ffmpeg 路径；默认找 WX_FFMPEG 或 PATH 里的 ffmpeg
        #[arg(long, value_name = "PATH")]
        ffmpeg: Option<PathBuf>,
        /// 语音语言，传给 whisper.cpp -l；普通话建议 zh，自动识别用 auto
        #[arg(short = 'l', long = "language", default_value = "zh")]
        language: String,
        /// 保留中间文件（raw/silk/pcm/wav），用于调试转码质量
        #[arg(long)]
        keep_temp: bool,
        /// 输出 JSON（默认 YAML）
        #[arg(long)]
        json: bool,
    },

    /// 初始化：检测数据目录并扫描加密密钥
    Init {
        /// 强制重新扫描（与已有有效密钥合并，不会因部分失败而清空）
        #[arg(long)]
        force: bool,
        /// macOS: LLDB hook 等待秒数（0=禁用）
        #[arg(long)]
        hook_seconds: Option<u64>,
    },
    /// 启动原生 Rust MCP Server（默认 stdio，可选 --http Streamable HTTP）
    Mcp {
        /// 启用本机回环 Streamable HTTP（如 127.0.0.1:8790；必须配 --token 或 WX_MCP_TOKEN）
        #[arg(long)]
        http: Option<String>,
        /// HTTP Bearer 密钥（至少 24 位；也可通过环境变量 WX_MCP_TOKEN 传入）
        #[arg(long)]
        token: Option<String>,
        /// 单次工具返回最大字节预算（默认 256 KiB，超限时截断主体并保留分页游标）
        #[arg(long, default_value_t = crate::mcp::DEFAULT_MAX_BYTES)]
        max_bytes: usize,
        /// MCP 工具名前缀（默认 wx）
        #[arg(long, default_value = "wx")]
        tool_prefix: String,
        /// MCP 工具名分隔符（默认 _ 兼容所有客户端；可选 .）
        #[arg(long, default_value = "_", value_parser = ["_", "."])]
        tool_sep: String,
        /// 渐进式工具集过滤（逗号分隔：all|triage|core|intel|media|kb|social；默认 all 暴露全部 34 个只读工具）
        #[arg(long, value_delimiter = ',')]
        toolsets: Vec<String>,
        /// 隐私模式：在返回给远端 LLM 的输出中剥离原始 wxid / username 字段
        #[arg(long)]
        strip_wxid: bool,
        /// 打印可直接粘贴到 Claude Desktop / Cursor 的 MCP 配置片段
        #[arg(long)]
        config: bool,
    },
    /// 列出最近会话
    Sessions {
        /// 会话数量
        #[arg(short = 'n', long, default_value = "20")]
        limit: usize,
        /// 输出 JSON（默认 YAML）
        #[arg(long)]
        json: bool,
    },
    /// 查看聊天记录
    History {
        /// 聊天对象名称（支持模糊匹配）
        chat: String,
        /// 消息数量
        #[arg(short = 'n', long, default_value = "50")]
        limit: usize,
        /// 分页偏移（深 offset 慢；优先用 --after 游标）
        #[arg(long, default_value = "0")]
        offset: usize,
        /// 起始时间（YYYY-MM-DD / 7d / 24h / 今天 / 昨天）
        #[arg(long)]
        since: Option<String>,
        /// 结束时间
        #[arg(long)]
        until: Option<String>,
        /// 倒序分页游标：只返回早于该时间的更旧消息（Unix 秒或日期；翻下一页，推荐用 --older-than）
        #[arg(long, visible_alias = "older-than")]
        after: Option<String>,
        /// 倒序分页游标：只返回晚于该时间的更新消息（Unix 秒或日期；翻上一页，推荐用 --newer-than）
        #[arg(long, visible_alias = "newer-than")]
        before: Option<String>,
        #[arg(long = "type", value_name = "TYPE", help = MSG_TYPE_HELP, value_parser = clap_parse_msg_type)]
        msg_type: Option<String>,
        /// 输出 JSON（默认 YAML）
        #[arg(long)]
        json: bool,
    },
    /// 查看某条消息的前后上下文窗口
    Context {
        /// 会话名称
        chat: String,
        /// 目标消息 local_id
        #[arg(long)]
        local_id: Option<i64>,
        /// 目标消息 Unix 时间戳
        #[arg(long)]
        timestamp: Option<i64>,
        /// 向前取条数
        #[arg(long, default_value = "10")]
        before: usize,
        /// 向后取条数
        #[arg(long, default_value = "10")]
        after: usize,
        /// 输出 JSON（默认 YAML）
        #[arg(long)]
        json: bool,
    },
    /// 完整展开或列出合并转发聊天记录合集（不截断 10 条，支持嵌套与文件元数据）
    Record {
        /// 聊天对象名称（支持模糊匹配）
        chat: String,
        /// 指定合并转发消息的 local_id（留空默认取该会话最新一条合集）
        #[arg(long)]
        local_id: Option<i64>,
        /// 仅列出该会话中的合并转发合集清单
        #[arg(long)]
        list: bool,
        /// `--list` 时最多列出条数
        #[arg(short = 'n', long, default_value = "20")]
        limit: usize,
        /// 导出格式（非 `--list` 时生效）
        #[arg(
            short = 'f',
            long,
            default_value = "markdown",
            value_parser = ["markdown", "txt", "json", "yaml"]
        )]
        format: String,
        /// 输出文件路径（省略则打印到 stdout）
        #[arg(short = 'o', long)]
        output: Option<String>,
        /// 输出完整结构化 JSON（等价于 `-f json`）
        #[arg(long)]
        json: bool,
    },
    /// 搜索消息（加 --fast 走本地 CJK FTS5 毫秒级索引）
    Search {
        /// 搜索关键词
        keyword: String,
        /// 限定聊天（可多次指定）
        #[arg(long = "in", value_name = "CHAT")]
        chats: Vec<String>,
        /// 结果数量
        #[arg(short = 'n', long, default_value = "20")]
        limit: usize,
        /// 起始时间（YYYY-MM-DD / 7d / 24h / 今天 / 昨天）
        #[arg(long)]
        since: Option<String>,
        /// 结束时间
        #[arg(long)]
        until: Option<String>,
        #[arg(long = "type", value_name = "TYPE", help = MSG_TYPE_HELP, value_parser = clap_parse_msg_type)]
        msg_type: Option<String>,
        /// 使用本地 CJK FTS5 索引极速检索（需先 `wx index build`）
        #[arg(long)]
        fast: bool,
        /// 输出 JSON（默认 YAML）
        #[arg(long)]
        json: bool,
    },
    /// 本地 CJK FTS5 全文检索索引管理
    Index {
        #[command(subcommand)]
        action: IndexAction,
    },
    /// 查看联系人（支持按名字/签名过滤或按标签 --label 筛选）
    Contacts {
        /// 按名字或签名过滤
        #[arg(short = 'q', long)]
        query: Option<String>,
        /// 按微信联系人标签名或 ID 过滤
        #[arg(long)]
        label: Option<String>,
        /// 显示数量
        #[arg(short = 'n', long, default_value = "50")]
        limit: usize,
        /// 输出 JSON（默认 YAML）
        #[arg(long)]
        json: bool,
    },
    /// 查看全部微信联系人标签
    Labels {
        #[arg(long)]
        json: bool,
    },
    /// 查找多名联系人的共同群聊交集，或查找潜在引荐人 (--intro)
    CommonGroups {
        /// 1 个或多个联系人名称
        chats: Vec<String>,
        /// 查找可引荐目标联系人的共同群友排行
        #[arg(long = "intro")]
        intro_for: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 查看微信群公告
    Announcements {
        /// 可选限定单个群聊
        chat: Option<String>,
        #[arg(short = 'n', long, default_value = "30")]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// 审计撤回消息
    Revoked {
        /// 可选限定单个会话
        #[arg(long)]
        chat: Option<String>,
        /// 起始时间
        #[arg(long)]
        since: Option<String>,
        /// 结束时间
        #[arg(long)]
        until: Option<String>,
        #[arg(short = 'n', long, default_value = "50")]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// 查询结构化语音/视频通话记录（类型、接听/未接状态、时长汇总）
    Calls {
        /// 可选限定单个会话
        #[arg(long)]
        chat: Option<String>,
        /// 仅看未接来电
        #[arg(long)]
        missed: bool,
        /// 起始时间（YYYY-MM-DD / 7d / 24h / 今天 / 昨天）
        #[arg(long)]
        since: Option<String>,
        /// 结束时间
        #[arg(long)]
        until: Option<String>,
        #[arg(short = 'n', long, default_value = "50")]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// 查询群接龙记录（读取 solitaire/solitaire.db）
    Solitaires {
        /// 可选限定单个群聊
        #[arg(long)]
        chat: Option<String>,
        /// 按标题/内容关键词过滤
        #[arg(short = 'q', long)]
        query: Option<String>,
        /// 起始时间
        #[arg(long)]
        since: Option<String>,
        /// 结束时间
        #[arg(long)]
        until: Option<String>,
        #[arg(short = 'n', long, default_value = "50")]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// 查询好友申请与验证记录（读取 general/general.db FMessageTable）
    FriendRequests {
        /// 方向过滤：all | incoming | outgoing
        #[arg(long, value_parser = ["all", "incoming", "outgoing"])]
        direction: Option<String>,
        /// 按昵称、微信号、验证消息或来源过滤
        #[arg(short = 'q', long)]
        query: Option<String>,
        /// 起始时间
        #[arg(long)]
        since: Option<String>,
        /// 结束时间
        #[arg(long)]
        until: Option<String>,
        #[arg(short = 'n', long, default_value = "50")]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// 导出聊天记录（支持 markdown/obsidian/html/txt/json/jsonl/yaml/csv 及 --with-media / --incremental）
    Export {
        /// 聊天对象名称
        chat: String,
        /// 起始时间（YYYY-MM-DD / 7d / 24h / 今天 / 昨天）
        #[arg(long)]
        since: Option<String>,
        /// 结束时间
        #[arg(long)]
        until: Option<String>,
        /// 最多导出条数
        #[arg(short = 'n', long, default_value = "500")]
        limit: usize,
        /// 输出格式
        #[arg(
            short = 'f',
            long,
            default_value = "markdown",
            value_parser = ["markdown", "obsidian", "html", "txt", "json", "jsonl", "yaml", "csv"]
        )]
        format: String,
        /// 输出文件（默认 stdout）
        #[arg(short = 'o', long)]
        output: Option<String>,
        /// 同时提取窗口内附件到 `<输出>_assets/` 并生成 manifest.json v2
        #[arg(long)]
        with_media: bool,
        /// 增量导出（记录断点，下次仅追加新消息）
        #[arg(long)]
        incremental: bool,
    },
    /// 批量导出多个会话（单会话失败不影响其余）
    ExportBatch {
        /// 指定要导出的会话（逗号分隔或多次传入）；留空时结合 --top 取最近会话
        #[arg(long = "chat", value_delimiter = ',')]
        chats: Vec<String>,
        /// 未指定 --chat 时导出最近 N 个会话
        #[arg(long)]
        top: Option<usize>,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(short = 'n', long, default_value = "500")]
        limit: usize,
        #[arg(
            short = 'f',
            long,
            default_value = "markdown",
            value_parser = ["markdown", "obsidian", "html", "txt", "json", "jsonl", "yaml", "csv"]
        )]
        format: String,
        /// 输出目录
        #[arg(short = 'o', long)]
        output_dir: String,
        #[arg(long)]
        with_media: bool,
    },
    /// 显示有未读消息的会话
    Unread {
        /// 显示数量
        #[arg(short = 'n', long, default_value = "20")]
        limit: usize,
        /// 按会话类型过滤，逗号分隔
        #[arg(
            long,
            value_name = "TYPES",
            value_delimiter = ',',
            value_parser = ["all", "private", "group", "official", "folded"]
        )]
        filter: Vec<String>,
        /// 输出 JSON（默认 YAML）
        #[arg(long)]
        json: bool,
    },
    /// 查看群成员
    Members {
        /// 群聊名称（支持模糊匹配）
        chat: String,
        /// 输出 JSON（默认 YAML）
        #[arg(long)]
        json: bool,
    },
    /// 获取自上次检查以来的新消息
    NewMessages {
        /// 显示数量上限
        #[arg(short = 'n', long, default_value = "200")]
        limit: usize,
        /// 输出 JSON（默认 YAML）
        #[arg(long)]
        json: bool,
    },
    /// 聊天统计分析
    Stats {
        /// 聊天对象名称（支持模糊匹配）
        chat: String,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 跨会话定量互动报告（7×24 热力图、连续活跃天数、深夜占比、回复耗时分桶、潜水群）
    Report {
        /// 可选限定单个会话
        chat: Option<String>,
        /// 起始时间（默认 30d）
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long, default_value = "40")]
        max_chats: usize,
        /// 输出单文件交互 HTML 报告
        #[arg(long)]
        html: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 确定性情报简报（群聊线程/去噪/价值矩阵 + 联系人5态跟进与30天承诺追踪）
    Digest {
        #[command(subcommand)]
        action: DigestAction,
    },
    /// 跨群规范链接雷达（去追踪参数归一、跨群统计与商单信号分级）
    Links {
        /// 起始时间（默认 7d）
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long = "in")]
        chats: Vec<String>,
        #[arg(long, default_value = "40")]
        max_chats: usize,
        #[arg(long)]
        json: bool,
    },
    /// 关系与机会洞察（awaiting 待回复 / bonds 冷热关系 / reactivation 沉默唤醒 / leads 商业线索）
    Relations {
        #[command(subcommand)]
        action: RelationsAction,
    },
    /// 结构化专项记录（money 转账红包 / files 文件 / mini 小程序）
    Extras {
        #[command(subcommand)]
        action: ExtrasAction,
    },
    /// 个人回复风格画像（基于近 30 天发出私聊统计短句、标点与常用词）
    Style {
        /// 可选限定对比单个联系人
        chat: Option<String>,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 个人知识库（双命名空间 Obsidian Vault、健康体检、跨源 Topic 专题与交互式综合简报）
    Kb {
        #[command(subcommand)]
        action: KbAction,
    },
    /// 查看微信收藏内容
    Favorites {
        #[arg(short = 'n', long, default_value = "50")]
        limit: usize,
        #[arg(
            long = "type",
            value_name = "TYPE",
            value_parser = ["text", "image", "article", "card", "video"]
        )]
        fav_type: Option<String>,
        #[arg(short = 'q', long)]
        query: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 朋友圈互动通知：别人对我的朋友圈点赞/评论 + 我评过的帖子下的跟帖
    SnsNotifications {
        #[arg(short = 'n', long, default_value = "50")]
        limit: usize,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long)]
        include_read: bool,
        #[arg(long)]
        json: bool,
    },
    /// 朋友圈时间线：按时间/作者筛选本地缓存的朋友圈
    SnsFeed {
        #[arg(short = 'n', long, default_value = "20")]
        limit: usize,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 查询公众号文章推送（本地缓存；兼容旧命令，更多能力见 `wx articles`）
    BizArticles {
        #[arg(short = 'n', long, default_value = "50")]
        limit: usize,
        #[arg(long)]
        account: Option<String>,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long)]
        unread: bool,
        #[arg(long)]
        json: bool,
    },
    /// 公众号内容整理（多源汇总、正文抓取、日报归档、归档搜索、离线 HTML 导入）
    Articles {
        #[command(subcommand)]
        action: ArticlesAction,
    },
    /// 朋友圈全文搜索：匹配正文关键词
    SnsSearch {
        keyword: String,
        #[arg(short = 'n', long, default_value = "20")]
        limit: usize,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long)]
        user: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 列出某会话的附件（支持 image / video / file / voice / all），返回不透明 attachment_id
    Attachments {
        chat: String,
        #[arg(
            long = "kind",
            value_name = "KIND",
            value_parser = ["image", "img", "video", "file", "doc", "voice", "audio", "all"]
        )]
        kinds: Vec<String>,
        #[arg(short = 'n', long, default_value = "50")]
        limit: usize,
        #[arg(long, default_value = "0")]
        offset: usize,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 把单个 attachment_id 对应的资源（图片/视频/文件/语音）提取写到指定文件路径
    Extract {
        /// 保留 WXGF 容器，不调用 ffmpeg 转 JPEG
        #[arg(long)]
        raw: bool,
        attachment_id: String,
        #[arg(short = 'o', long)]
        output: String,
        #[arg(long)]
        overwrite: bool,
        #[arg(long)]
        json: bool,
    },
    /// 表情包管理（列出 emoticon.db 与离线 AES-CBC 导出）
    Emoji {
        #[command(subcommand)]
        action: EmojiAction,
    },
    /// 存储空间审计、快照对比与安全隔离清理
    Storage {
        #[command(subcommand)]
        action: StorageAction,
    },
    /// 管理 wx-daemon
    Daemon {
        #[command(subcommand)]
        cmd: DaemonCommands,
    },
    /// 环境 / 密钥 / 分片健康检查
    Doctor {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        fix: bool,
    },
    /// 密钥管理
    Key {
        #[command(subcommand)]
        action: KeyAction,
    },
    /// 跨会话时间线（按时间合并多 chat 消息）
    Timeline {
        #[arg(short = 'n', long, default_value = "50")]
        limit: usize,
        #[arg(long, default_value = "0")]
        offset: usize,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long)]
        after: Option<String>,
        #[arg(long = "type", value_name = "TYPE", help = MSG_TYPE_HELP, value_parser = clap_parse_msg_type)]
        msg_type: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 实时监听新消息（Linux inotify / macOS kqueue 事件驱动，自动回退轮询；支持过滤与纯只读撤回缓存）
    Watch {
        #[arg(long, default_value = "1500")]
        interval: u64,
        #[arg(short = 'n', long, default_value = "50")]
        limit: usize,
        /// 仅监听指定会话（可多次传入，支持名称模糊匹配或精确 username）
        #[arg(long = "chat", value_name = "CHAT")]
        chats: Vec<String>,
        /// 按会话类型过滤（逗号分隔：all|private|group|official）
        #[arg(
            long,
            value_name = "TYPES",
            value_delimiter = ',',
            value_parser = ["all", "private", "group", "official"]
        )]
        filter: Vec<String>,
        /// 纯只读本地缓存近期消息到 ~/.wx-cli/recall_archive.jsonl，收到撤回事件时自动附带候选原文
        #[arg(long)]
        archive_recalls: bool,
        #[arg(long)]
        json: bool,
        /// 逐条输出单行 JSONL（适合管道 / Agent 消费）
        #[arg(long)]
        jsonl: bool,
    },
    /// 媒体工具（语音导出/转 WAV、朋友圈解密、批量 .dat 目录解密）
    Media {
        #[command(subcommand)]
        action: MediaAction,
    },
}

#[derive(Subcommand)]
enum IndexAction {
    /// 查看本地 FTS5 索引覆盖状态
    Status {
        #[arg(long)]
        json: bool,
    },
    /// 增量构建或重建本地 CJK FTS5 检索索引
    Build {
        #[arg(long)]
        rebuild: bool,
        /// 每张聊天表最多索引条数（留空全量）
        #[arg(long)]
        max_per_table: Option<usize>,
        #[arg(long)]
        json: bool,
    },
    /// 在本地 CJK FTS5 索引中极速搜索
    Search {
        keyword: String,
        #[arg(long = "in")]
        chats: Vec<String>,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long = "type", value_parser = clap_parse_msg_type)]
        msg_type: Option<String>,
        #[arg(short = 'n', long, default_value = "30")]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// 清空本地 FTS5 索引文件
    Clear {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum DigestAction {
    /// 群聊情报分析（去噪、反递归排除群日报、45m 话题分线程、链接雷达、群价值矩阵）
    Group {
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long = "in")]
        chats: Vec<String>,
        /// 重点关注关键词（命中线程自动提权）
        #[arg(long, value_delimiter = ',')]
        focus: Vec<String>,
        /// 指定群内自动汇总机器人/发送者名（防递归总结）
        #[arg(long, value_delimiter = ',')]
        recap_sender: Vec<String>,
        #[arg(long, default_value = "30")]
        max_chats: usize,
        #[arg(long, default_value = "300")]
        per_chat: usize,
        /// 输出 Markdown 简报路径
        #[arg(long)]
        md: Option<String>,
        /// 输出单文件交互 HTML 简报路径
        #[arg(long)]
        html: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 联系人 5 态优先级队列与 30 天未兑现承诺追踪
    Contacts {
        #[arg(long)]
        since: Option<String>,
        #[arg(long, default_value = "50")]
        max_chats: usize,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum RelationsAction {
    /// 待回复私聊清单（按紧急度与等待时长排序）
    Awaiting {
        #[arg(long)]
        since: Option<String>,
        #[arg(long, default_value = "60")]
        max_chats: usize,
        #[arg(long)]
        json: bool,
    },
    /// 1:1 关系温度（升温 / 变冷 / 仅微信联系）
    Bonds {
        #[arg(long)]
        since: Option<String>,
        #[arg(long, default_value = "80")]
        max_chats: usize,
        #[arg(long)]
        json: bool,
    },
    /// 沉默唤醒雷达（按时间事件优先级识别可重新激活的联系人）
    Reactivation {
        #[arg(long)]
        since: Option<String>,
        #[arg(long, default_value = "80")]
        max_chats: usize,
        #[arg(long)]
        json: bool,
    },
    /// 零 AI 商业/合作线索雷达
    Leads {
        #[arg(long)]
        since: Option<String>,
        #[arg(long, default_value = "60")]
        max_chats: usize,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ExtrasAction {
    /// 转账与红包台账（按 transferid 自动合并去重）
    Money {
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long, default_value = "40")]
        max_chats: usize,
        #[arg(long)]
        json: bool,
    },
    /// 跨会话共享文件清单
    Files {
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long, default_value = "40")]
        max_chats: usize,
        #[arg(long)]
        json: bool,
    },
    /// 跨会话小程序卡片汇总
    Mini {
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long, default_value = "40")]
        max_chats: usize,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ArticlesAction {
    /// 多源汇总公众号文章（biz_message.db + 可选内置浏览器历史 / RSS）
    List {
        #[arg(short = 'n', long, default_value = "50")]
        limit: usize,
        #[arg(long)]
        account: Option<String>,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long)]
        unread: bool,
        /// 同时读取微信内置 Chromium 浏览器历史中的 mp.weixin.qq.com 记录
        #[arg(long)]
        browser_history: bool,
        /// 附加本地 RSS/Atom XML 文件路径（可多次传入）
        #[arg(long = "rss")]
        rss_files: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// SSRF 加固抓取单篇 mp.weixin.qq.com 文章转为干净 Markdown
    Fetch {
        url: String,
        #[arg(short = 'o', long)]
        output: Option<String>,
        #[arg(long)]
        force_refresh: bool,
        #[arg(long)]
        json: bool,
    },
    /// 生成按主题分组的公众号日报与 Markdown 卡片归档（支持增量合并）
    Digest {
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        until: Option<String>,
        #[arg(long)]
        account: Option<String>,
        #[arg(short = 'n', long, default_value = "100")]
        limit: usize,
        #[arg(short = 'o', long, default_value = "articles-digest")]
        output_dir: String,
        /// 同时联网抓取每篇原文正文
        #[arg(long)]
        fetch: bool,
        #[arg(long)]
        browser_history: bool,
        #[arg(long = "rss")]
        rss_files: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// 在已归档的公众号 Markdown 目录中搜索关键词
    Search {
        keyword: String,
        #[arg(long, default_value = "articles-digest")]
        dir: String,
        #[arg(short = 'n', long, default_value = "30")]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// 将离线保存的公众号 HTML 文件/目录导入为干净 Markdown
    ImportHtml {
        input: String,
        #[arg(short = 'o', long, default_value = "articles-imported")]
        output_dir: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum KbAction {
    /// 初始化双命名空间 Obsidian Vault 目录结构
    Init {
        dir: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 零 AI 确定性同步聊天/公众号/收藏到 Obsidian Vault 并生成双命名空间概念页
    Sync {
        #[arg(long)]
        vault: Option<String>,
        #[arg(long)]
        since: Option<String>,
        #[arg(long, default_value = "30")]
        max_chats: usize,
        #[arg(long, default_value_t = true)]
        articles: bool,
        #[arg(long, default_value_t = true)]
        favorites: bool,
        #[arg(long)]
        json: bool,
    },
    /// 零 AI 知识库健康体检（断链、孤岛、过期页、跨线同名冲突、空笔记）
    Lint {
        #[arg(long)]
        vault: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 生成旗舰单文件交互式 HTML 综合情报与知识库简报（4 标签页 + ⌘K 搜索 + 严格 CSP）
    Report {
        #[arg(long)]
        since: Option<String>,
        #[arg(short = 'o', long, default_value = "wx-brief.html")]
        output: String,
        #[arg(long, default_value = "40")]
        max_chats: usize,
        #[arg(long)]
        json: bool,
    },
    /// 跨源专题追踪（Topic Spaces）
    Topic {
        #[command(subcommand)]
        action: TopicAction,
    },
}

#[derive(Subcommand)]
enum TopicAction {
    Create {
        id: String,
        #[arg(long)]
        name: String,
        #[arg(long = "kw", value_delimiter = ',')]
        keywords: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    List {
        #[arg(long)]
        json: bool,
    },
    Show {
        id: String,
        #[arg(long)]
        unread: bool,
        #[arg(long)]
        json: bool,
    },
    Scan {
        id: String,
        #[arg(long)]
        since: Option<String>,
        #[arg(long)]
        json: bool,
    },
    Dismiss {
        id: String,
        stable_key: String,
        #[arg(long)]
        json: bool,
    },
    Delete {
        id: String,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum EmojiAction {
    /// 列出 emoticon.db 中的收藏/自定义/商店表情包
    List {
        #[arg(long, value_parser = ["all", "favorite", "custom", "store"])]
        category: Option<String>,
        #[arg(short = 'n', long, default_value = "50")]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// 离线解密导出本地缓存的表情包文件（AES-128-CBC）
    Export {
        #[arg(short = 'o', long)]
        output: String,
        #[arg(long, value_parser = ["all", "favorite", "custom", "store"])]
        category: Option<String>,
        #[arg(short = 'n', long, default_value = "100")]
        limit: usize,
        /// 可选手动指定 kvcomm 数字码
        #[arg(long)]
        kvcomm: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum StorageAction {
    /// 盘点微信本地存储占用（按分类与会话排行，含 SQLite dbstat 统计）
    Summary {
        #[arg(long, default_value = "20")]
        top: usize,
        /// 禁用 SQLite dbstat 统计（纯文件系统 stat，更快）
        #[arg(long)]
        no_dbstat: bool,
        #[arg(long)]
        json: bool,
    },
    /// 列出占用空间最大的单个文件
    Files {
        #[arg(long, default_value = "10")]
        min_mb: u64,
        #[arg(short = 'n', long, default_value = "50")]
        limit: usize,
        #[arg(long)]
        scope: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 保存当前存储占用快照
    Snapshot {
        #[arg(long, default_value = "20")]
        top: usize,
        #[arg(long)]
        json: bool,
    },
    /// 列出历史存储快照
    Snapshots {
        #[arg(long)]
        json: bool,
    },
    /// 对比两份存储快照的空间变化（默认对比最近两份）
    Diff {
        from: Option<String>,
        to: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// 生成安全清理预演计划（只读，绝不删文件，自动跳过 db_storage / 24h 内新文件 / 硬链接）
    CleanPlan {
        /// 清理类别（逗号分隔：transient,chat_media,business,misc；禁止 db_storage）
        #[arg(long, value_delimiter = ',', default_value = "transient")]
        scope: Vec<String>,
        /// 最少静默天数（默认 30 天）
        #[arg(long, default_value = "30")]
        min_age_days: u64,
        #[arg(long)]
        json: bool,
    },
    /// 执行指定清理计划（同卷原子移动到隔离区，可无损恢复）
    CleanApply {
        plan_id: String,
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        allow_running: bool,
        #[arg(long)]
        json: bool,
    },
    /// 无损恢复某次隔离批次
    CleanRestore {
        batch_id: String,
        #[arg(long)]
        json: bool,
    },
    /// 校验隔离批次内所有文件的 SHA-256 完整性
    CleanVerify {
        batch_id: String,
        #[arg(long)]
        json: bool,
    },
    /// 永久清空指定隔离批次（不可撤销，必须 --force）
    CleanGc {
        batch_id: String,
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum KeyAction {
    /// 扫描进程内存 / LLDB hook 提取密钥（建议 sudo）
    Extract {
        #[arg(long)]
        hook_seconds: Option<u64>,
    },
    /// 列出 all_keys.json 中的密钥
    List {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        show_secrets: bool,
    },
    /// 手动写入某个 DB 的密钥
    Set {
        db: String,
        enc_key: String,
    },
    /// 离线密钥复用：用已有密钥校验缺失分片并自动补齐（无需 sudo / 无需触碰微信）
    ReuseLocal {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum MediaAction {
    /// 按 svr_id 从 message/media_*.db 导出语音（支持剥离 0x02 头或解码 WAV）
    Voice {
        svr_id: i64,
        #[arg(long)]
        chat: Option<String>,
        #[arg(short = 'o', long)]
        output: String,
        /// 剥离微信 0x02 前导字节，输出标准 `#!SILK_V3` 文件
        #[arg(long)]
        strip_header: bool,
        /// 自动调用 silk_v3_decoder / ffmpeg 解码为 16kHz WAV
        #[arg(long)]
        decode_wav: bool,
    },
    /// 列出 message/media_*.db 中的语音记录（获取 svr_id）
    VoiceList {
        #[arg(long)]
        chat: Option<String>,
        #[arg(short = 'n', long, default_value = "30")]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// 批量解密整个目录的微信 .dat 图片（可用于已删会话缓存恢复）
    Decrypt {
        input: String,
        #[arg(short = 'o', long)]
        output: String,
        #[arg(short = 'n', long)]
        limit: Option<usize>,
        #[arg(long)]
        json: bool,
    },
    /// 下载并解密朋友圈图片或小视频（ISAAC-64）
    Sns {
        #[arg(long, allow_hyphen_values = true)]
        tid: Option<i64>,
        #[arg(long, default_value = "0")]
        index: usize,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        video: bool,
        #[arg(short = 'o', long)]
        output: String,
        #[arg(long)]
        overwrite: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub enum DaemonCommands {
    /// 查看 daemon 运行状态
    Status,
    /// 停止 daemon
    Stop,
    /// 查看 daemon 日志
    Logs {
        #[arg(short = 'f', long)]
        follow: bool,
        #[arg(short = 'n', long, default_value = "50")]
        lines: usize,
    },
}

pub fn run() {
    let json_mode = std::env::args_os().any(|a| a == "--json");
    let cli = Cli::parse();
    if let Err(e) = dispatch(cli) {
        if json_mode {
            let msg = format!("{:#}", e);
            let (code, hint) = classify_cli_error(&msg);
            let payload = serde_json::json!({
                "error": msg,
                "code": code,
                "hint": hint,
            });
            if let Ok(s) = serde_json::to_string_pretty(&payload) {
                eprintln!("{}", s);
            } else {
                eprintln!("错误: {}", e);
            }
        } else {
            eprintln!("错误: {}", e);
        }
        std::process::exit(1);
    }
}

fn classify_cli_error(msg: &str) -> (&'static str, Option<&'static str>) {
    if msg.contains("Low Integrity") || msg.contains("Low Mandatory Level") {
        (
            "low_integrity",
            Some("请通过 install.ps1 安装到 %LOCALAPPDATA%\\wx-cli 或执行 icacls <exe> /setintegritylevel Medium"),
        )
    } else if msg.contains("匹配到") && msg.contains("请改用精确") {
        (
            "ambiguous_contact",
            Some("请改传候选列表中的精确 username（如 wxid_... 或 ...@chatroom）"),
        )
    } else if msg.contains("找不到联系人") {
        (
            "contact_not_found",
            Some("可先运行 `wx contacts --query <关键词>` 或 `wx sessions` 查询精确 username"),
        )
    } else if msg.contains("无法写入") || msg.contains("权限不足") || msg.contains("拒绝访问") {
        (
            "permission_denied",
            Some("检查 ~/.wx-cli 目录权限或当前进程权限级别"),
        )
    } else if msg.contains("config.json") || msg.contains("all_keys.json") || msg.contains("请先 wx init") {
        ("not_initialized", Some("请先运行 `wx init` 完成初始化"))
    } else if msg.contains("HMAC") || msg.contains("密钥") {
        ("key_error", Some(crate::config::RECOMMENDED_KEY_EXTRACT_HINT))
    } else if msg.contains("超时") {
        ("timeout", Some("检查 `wx daemon status` 与 `wx daemon logs`"))
    } else {
        ("error", None)
    }
}

fn dispatch(cli: Cli) -> Result<()> {
    crate::config::select_profile(cli.profile)?;
    let base_with_meta = cli.with_meta;
    let base_debug_source = cli.debug_source;
    let base_redact = cli.redact;
    output::set_global_redact(base_redact);
    let mk_opts = |json: bool| OutputOpts {
        json,
        with_meta: base_with_meta,
        debug_source: base_debug_source,
        redact: base_redact,
    };

    match cli.command {
        Commands::Init {
            force,
            hook_seconds,
        } => init::cmd_init(force, hook_seconds),
        Commands::Mcp {
            http,
            token,
            max_bytes,
            tool_prefix,
            tool_sep,
            toolsets,
            strip_wxid,
            config,
        } => extended::cmd_mcp(
            http,
            token,
            max_bytes,
            tool_prefix,
            tool_sep,
            toolsets,
            strip_wxid,
            base_redact,
            config,
        ),
        Commands::Sessions { limit, json } => sessions::cmd_sessions(limit, mk_opts(json)),
        Commands::History {
            chat,
            limit,
            offset,
            since,
            until,
            after,
            before,
            msg_type,
            json,
        } => history::cmd_history(
            chat,
            limit,
            offset,
            since,
            until,
            after,
            before,
            msg_type,
            mk_opts(json),
        ),
        Commands::Context {
            chat,
            local_id,
            timestamp,
            before,
            after,
            json,
        } => extended::cmd_context(chat, local_id, timestamp, before, after, json),
        Commands::Record {
            chat,
            local_id,
            list,
            limit,
            format,
            output,
            json,
        } => extended::cmd_record(chat, local_id, list, limit, format, output, json),
        Commands::Search {
            keyword,
            chats,
            limit,
            since,
            until,
            msg_type,
            fast,
            json,
        } => search::cmd_search(
            keyword,
            chats,
            limit,
            since,
            until,
            msg_type,
            fast,
            mk_opts(json),
        ),
        Commands::Index { action } => match action {
            IndexAction::Status { json } => extended::cmd_index_status(json),
            IndexAction::Build {
                rebuild,
                max_per_table,
                json,
            } => extended::cmd_index_build(rebuild, max_per_table, json),
            IndexAction::Search {
                keyword,
                chats,
                since,
                until,
                msg_type,
                limit,
                json,
            } => extended::cmd_index_search(keyword, chats, since, until, msg_type, limit, json),
            IndexAction::Clear { json } => extended::cmd_index_clear(json),
        },
        Commands::Contacts {
            query,
            label,
            limit,
            json,
        } => contacts::cmd_contacts(query, label, limit, json),
        Commands::Labels { json } => extended::cmd_labels(json),
        Commands::CommonGroups {
            chats,
            intro_for,
            json,
        } => extended::cmd_common_groups(chats, intro_for, json),
        Commands::Announcements { chat, limit, json } => {
            extended::cmd_announcements(chat, limit, json)
        }
        Commands::Revoked {
            chat,
            since,
            until,
            limit,
            json,
        } => extended::cmd_revoked(chat, since, until, limit, json),
        Commands::Calls {
            chat,
            missed,
            since,
            until,
            limit,
            json,
        } => extended::cmd_calls(chat, missed, since, until, limit, json),
        Commands::Solitaires {
            chat,
            query,
            since,
            until,
            limit,
            json,
        } => extended::cmd_solitaires(chat, query, since, until, limit, json),
        Commands::FriendRequests {
            direction,
            query,
            since,
            until,
            limit,
            json,
        } => extended::cmd_friend_requests(direction, query, since, until, limit, json),
        Commands::Export {
            chat,
            since,
            until,
            limit,
            format,
            output,
            with_media,
            incremental,
        } => {
            let export_json = format == "json";
            export::cmd_export(
                chat,
                since,
                until,
                limit,
                format,
                output,
                with_media,
                incremental,
                mk_opts(export_json),
            )
        }
        Commands::ExportBatch {
            chats,
            top,
            since,
            until,
            limit,
            format,
            output_dir,
            with_media,
        } => {
            let export_json = format == "json";
            export::cmd_export_batch(
                chats,
                top,
                since,
                until,
                limit,
                format,
                output_dir,
                with_media,
                mk_opts(export_json),
            )
        }
        Commands::Unread {
            limit,
            filter,
            json,
        } => unread::cmd_unread(limit, filter, mk_opts(json)),
        Commands::Members { chat, json } => members::cmd_members(chat, json),
        Commands::NewMessages { limit, json } => new_messages::cmd_new_messages(limit, mk_opts(json)),
        Commands::Stats {
            chat,
            since,
            until,
            json,
        } => stats::cmd_stats(chat, since, until, mk_opts(json)),
        Commands::Report {
            chat,
            since,
            until,
            max_chats,
            html,
            json,
        } => extended::cmd_report(chat, since, until, max_chats, html, json),
        Commands::Digest { action } => match action {
            DigestAction::Group {
                since,
                until,
                chats,
                focus,
                recap_sender,
                max_chats,
                per_chat,
                md,
                html,
                json,
            } => extended::cmd_digest_group(
                since,
                until,
                chats,
                focus,
                recap_sender,
                max_chats,
                per_chat,
                md,
                html,
                json,
            ),
            DigestAction::Contacts {
                since,
                max_chats,
                json,
            } => extended::cmd_digest_contacts(since, max_chats, json),
        },
        Commands::Links {
            since,
            until,
            chats,
            max_chats,
            json,
        } => extended::cmd_links(since, until, chats, max_chats, json),
        Commands::Relations { action } => match action {
            RelationsAction::Awaiting {
                since,
                max_chats,
                json,
            } => extended::cmd_relations("awaiting", since, max_chats, json),
            RelationsAction::Bonds {
                since,
                max_chats,
                json,
            } => extended::cmd_relations("bonds", since, max_chats, json),
            RelationsAction::Reactivation {
                since,
                max_chats,
                json,
            } => extended::cmd_relations("reactivation", since, max_chats, json),
            RelationsAction::Leads {
                since,
                max_chats,
                json,
            } => extended::cmd_relations("leads", since, max_chats, json),
        },
        Commands::Extras { action } => match action {
            ExtrasAction::Money {
                since,
                until,
                max_chats,
                json,
            } => extended::cmd_extras("money", since, until, max_chats, json),
            ExtrasAction::Files {
                since,
                until,
                max_chats,
                json,
            } => extended::cmd_extras("files", since, until, max_chats, json),
            ExtrasAction::Mini {
                since,
                until,
                max_chats,
                json,
            } => extended::cmd_extras("mini", since, until, max_chats, json),
        },
        Commands::Style { chat, since, json } => extended::cmd_style(chat, since, json),
        Commands::Kb { action } => match action {
            KbAction::Init { dir, json } => extended::cmd_kb_init(dir, json),
            KbAction::Sync {
                vault,
                since,
                max_chats,
                articles,
                favorites,
                json,
            } => extended::cmd_kb_sync(vault, since, max_chats, articles, favorites, json),
            KbAction::Lint { vault, json } => extended::cmd_kb_lint(vault, json),
            KbAction::Report {
                since,
                output,
                max_chats,
                json,
            } => extended::cmd_kb_report(since, output, max_chats, json),
            KbAction::Topic { action } => match action {
                TopicAction::Create {
                    id,
                    name,
                    keywords,
                    json,
                } => extended::cmd_kb_topic_create(id, name, keywords, json),
                TopicAction::List { json } => extended::cmd_kb_topic_list(json),
                TopicAction::Show { id, unread, json } => {
                    extended::cmd_kb_topic_show(id, unread, json)
                }
                TopicAction::Scan { id, since, json } => {
                    extended::cmd_kb_topic_scan(id, since, json)
                }
                TopicAction::Dismiss {
                    id,
                    stable_key,
                    json,
                } => extended::cmd_kb_topic_dismiss(id, stable_key, json),
                TopicAction::Delete { id, json } => extended::cmd_kb_topic_delete(id, json),
            },
        },
        Commands::Favorites {
            limit,
            fav_type,
            query,
            json,
        } => favorites::cmd_favorites(limit, fav_type, query, json),
        Commands::SnsNotifications {
            limit,
            since,
            until,
            include_read,
            json,
        } => sns_notifications::cmd_sns_notifications(limit, since, until, include_read, json),
        Commands::SnsFeed {
            limit,
            since,
            until,
            user,
            json,
        } => sns_feed::cmd_sns_feed(limit, since, until, user, json),
        Commands::SnsSearch {
            keyword,
            limit,
            since,
            until,
            user,
            json,
        } => sns_search::cmd_sns_search(keyword, limit, since, until, user, json),
        Commands::BizArticles {
            limit,
            account,
            since,
            until,
            unread,
            json,
        } => biz_articles::cmd_biz_articles(limit, account, since, until, unread, json),
        Commands::Articles { action } => match action {
            ArticlesAction::List {
                limit,
                account,
                since,
                until,
                unread,
                browser_history,
                rss_files,
                json,
            } => extended::cmd_articles_list(
                limit,
                account,
                since,
                until,
                unread,
                browser_history,
                rss_files,
                json,
            ),
            ArticlesAction::Fetch {
                url,
                output,
                force_refresh,
                json,
            } => extended::cmd_articles_fetch(url, output, force_refresh, json),
            ArticlesAction::Digest {
                since,
                until,
                account,
                limit,
                output_dir,
                fetch,
                browser_history,
                rss_files,
                json,
            } => extended::cmd_articles_digest(
                since,
                until,
                account,
                limit,
                output_dir,
                fetch,
                browser_history,
                rss_files,
                json,
            ),
            ArticlesAction::Search {
                keyword,
                dir,
                limit,
                json,
            } => extended::cmd_articles_search(keyword, dir, limit, json),
            ArticlesAction::ImportHtml {
                input,
                output_dir,
                json,
            } => extended::cmd_articles_import_html(input, output_dir, json),
        },
        Commands::Attachments {
            chat,
            kinds,
            limit,
            offset,
            since,
            until,
            json,
        } => attachments::cmd_attachments(chat, kinds, limit, offset, since, until, mk_opts(json)),
        Commands::Transcribe {
            attachment_id,
            model,
            whisper_bin,
            silk_decoder,
            ffmpeg,
            language,
            keep_temp,
            json,
        } => transcribe::cmd_transcribe(
            attachment_id,
            model,
            whisper_bin,
            silk_decoder,
            ffmpeg,
            language,
            keep_temp,
            json,
        ),
        Commands::Extract {
            raw,
            attachment_id,
            output,
            overwrite,
            json,
        } => extract::cmd_extract(attachment_id, output, overwrite, raw, json),
        Commands::Emoji { action } => match action {
            EmojiAction::List {
                category,
                limit,
                json,
            } => extended::cmd_emoji_list(category, limit, json),
            EmojiAction::Export {
                output,
                category,
                limit,
                kvcomm,
                json,
            } => extended::cmd_emoji_export(output, category, limit, kvcomm, json),
        },
        Commands::Storage { action } => match action {
            StorageAction::Summary {
                top,
                no_dbstat,
                json,
            } => extended::cmd_storage_summary(top, !no_dbstat, json),
            StorageAction::Files {
                min_mb,
                limit,
                scope,
                json,
            } => extended::cmd_storage_files(min_mb, limit, scope, json),
            StorageAction::Snapshot { top, json } => extended::cmd_storage_snapshot(top, json),
            StorageAction::Snapshots { json } => extended::cmd_storage_snapshots(json),
            StorageAction::Diff { from, to, json } => extended::cmd_storage_diff(from, to, json),
            StorageAction::CleanPlan {
                scope,
                min_age_days,
                json,
            } => extended::cmd_storage_clean_plan(scope, min_age_days, json),
            StorageAction::CleanApply {
                plan_id,
                yes,
                allow_running,
                json,
            } => extended::cmd_storage_clean_apply(plan_id, yes, allow_running, json),
            StorageAction::CleanRestore { batch_id, json } => {
                extended::cmd_storage_clean_restore(batch_id, json)
            }
            StorageAction::CleanVerify { batch_id, json } => {
                extended::cmd_storage_clean_verify(batch_id, json)
            }
            StorageAction::CleanGc {
                batch_id,
                force,
                json,
            } => extended::cmd_storage_clean_gc(batch_id, force, json),
        },
        Commands::Daemon { cmd } => daemon_cmd::cmd_daemon(cmd),
        Commands::Doctor { json, fix } => doctor::cmd_doctor(json, fix),
        Commands::Key { action } => match action {
            KeyAction::Extract { hook_seconds } => key_cmd::cmd_key_extract(hook_seconds),
            KeyAction::List { json, show_secrets } => key_cmd::cmd_key_list(json, show_secrets),
            KeyAction::Set { db, enc_key } => key_cmd::cmd_key_set(&db, &enc_key),
            KeyAction::ReuseLocal { json } => key_cmd::cmd_key_reuse_local(json),
        },
        Commands::Timeline {
            limit,
            offset,
            since,
            until,
            after,
            msg_type,
            json,
        } => timeline::cmd_timeline(limit, offset, since, until, after, msg_type, mk_opts(json)),
        Commands::Watch {
            interval,
            limit,
            chats,
            filter,
            archive_recalls,
            json,
            jsonl,
        } => watch::cmd_watch(watch::WatchOpts {
            interval_ms: interval,
            limit,
            jsonl,
            chats,
            filter,
            archive_recalls,
            output: OutputOpts {
                json,
                with_meta: false,
                debug_source: false,
                redact: base_redact,
            },
        }),
        Commands::Media { action } => match action {
            MediaAction::Voice {
                svr_id,
                chat,
                output,
                strip_header,
                decode_wav,
            } => media::cmd_voice_export(svr_id, chat, output, strip_header, decode_wav),
            MediaAction::VoiceList { chat, limit, json } => {
                extended::cmd_media_voice_list(chat, limit, json)
            }
            MediaAction::Decrypt {
                input,
                output,
                limit,
                json,
            } => extended::cmd_media_decrypt(input, output, limit, json),
            MediaAction::Sns {
                tid,
                index,
                url,
                key,
                video,
                output,
                overwrite,
                json,
            } => media::cmd_sns_media_extract(tid, index, url, key, video, output, overwrite, json),
        },
    }
}

#[cfg(test)]
mod clap_msg_type_wiring_tests {
    use super::Cli;
    use clap::Parser;

    /// Real CLI parse path (not just parse_msg_type helper): clap value_parser must accept
    /// agent type_id round-trips and numeric codes.
    #[test]
    fn history_accepts_appmsg_card_revoke_and_digit_type() {
        for ty in ["appmsg", "card", "revoke", "49", "link", "text"] {
            let cli = Cli::try_parse_from(["wx", "history", "someone", "--type", ty])
                .unwrap_or_else(|e| panic!("--type {ty} must parse: {e}"));
            match cli.command {
                super::Commands::History { msg_type, .. } => {
                    assert_eq!(msg_type.as_deref(), Some(ty));
                }
                _ => panic!("expected History for --type {ty}"),
            }
        }
    }

    #[test]
    fn search_and_timeline_accept_appmsg() {
        let s = Cli::try_parse_from(["wx", "search", "kw", "--type", "appmsg"])
            .expect("search --type appmsg");
        match s.command {
            super::Commands::Search { msg_type, .. } => {
                assert_eq!(msg_type.as_deref(), Some("appmsg"));
            }
            _ => panic!("expected Search"),
        }
        let t =
            Cli::try_parse_from(["wx", "timeline", "--type", "57"]).expect("timeline --type 57");
        match t.command {
            super::Commands::Timeline { msg_type, .. } => {
                assert_eq!(msg_type.as_deref(), Some("57"));
            }
            _ => panic!("expected Timeline"),
        }
    }

    #[test]
    fn clap_rejects_unknown_type_before_dispatch() {
        let err = match Cli::try_parse_from(["wx", "history", "x", "--type", "nope"]) {
            Ok(_) => panic!("unknown --type must fail at clap parse"),
            Err(e) => e,
        };
        let msg = err.to_string();
        assert!(
            msg.contains("未知消息类型") || msg.contains("nope"),
            "unexpected error: {msg}"
        );
    }

    #[test]
    fn history_supports_older_than_and_newer_than_cursor_aliases() {
        let cli = Cli::try_parse_from([
            "wx",
            "history",
            "Alice",
            "--older-than",
            "1700000000",
            "--newer-than",
            "1690000000",
        ])
        .expect("--older-than / --newer-than aliases must parse");
        match cli.command {
            super::Commands::History { after, before, .. } => {
                assert_eq!(after.as_deref(), Some("1700000000"));
                assert_eq!(before.as_deref(), Some("1690000000"));
            }
            _ => panic!("expected History"),
        }
    }

    #[test]
    fn new_cli_subcommands_parse_cleanly() {
        for argv in [
            vec!["wx", "mcp", "--config"],
            vec!["wx", "mcp", "--toolsets", "triage,media", "--redact", "--config"],
            vec!["wx", "mcp", "--http", "127.0.0.1:8790", "--token", "0123456789abcdef01234567"],
            vec!["wx", "watch", "--jsonl"],
            vec!["wx", "watch", "--chat", "产品群", "--filter", "group,private", "--archive-recalls", "--redact", "--jsonl"],
            vec!["wx", "calls", "--missed", "--since", "7d", "--json"],
            vec!["wx", "solitaires", "--chat", "活动群", "-q", "聚餐"],
            vec!["wx", "friend-requests", "--direction", "incoming", "--redact"],
            vec!["wx", "history", "Alice", "--redact"],
            vec!["wx", "labels", "--json"],
            vec!["wx", "common-groups", "Alice", "Bob"],
            vec!["wx", "common-groups", "--intro", "Alice"],
            vec!["wx", "announcements"],
            vec!["wx", "context", "Alice", "--local-id", "42"],
            vec!["wx", "record", "Alice"],
            vec!["wx", "record", "Alice", "--list", "-n", "10"],
            vec!["wx", "record", "Alice", "--local-id", "42", "-f", "markdown", "-o", "out.md"],
            vec!["wx", "revoked", "--since", "7d"],
            vec!["wx", "index", "status"],
            vec!["wx", "storage", "summary", "--top", "10"],
            vec!["wx", "storage", "clean-plan", "--scope", "transient"],
            vec!["wx", "emoji", "list"],
            vec!["wx", "articles", "list", "--since", "3d"],
            vec!["wx", "digest", "group", "--since", "24h"],
            vec!["wx", "digest", "contacts", "--since", "30d"],
            vec!["wx", "links", "--since", "7d"],
            vec!["wx", "relations", "bonds"],
            vec!["wx", "extras", "money"],
            vec!["wx", "report", "--since", "30d"],
            vec!["wx", "style"],
            vec!["wx", "kb", "lint"],
            vec!["wx", "kb", "topic", "list"],
            vec!["wx", "export", "Alice", "-f", "html", "--with-media", "-o", "a.html"],
            vec!["wx", "attachments", "Alice", "--kind", "all"],
            vec!["wx", "key", "reuse-local"],
        ] {
            Cli::try_parse_from(&argv).unwrap_or_else(|e| panic!("failed to parse {:?}: {}", argv, e));
        }
    }
}
