//! Deterministic Group Chat Intelligence, Link Radar, Contact Promises, Relations,
//! Reply Style Profiler, Structured Extras, and Quantitative Chat Report engine.
//!
//! 100% pure Rust over typed `BatchDataset` — zero external LLM dependency,
//! deterministic, fast, and exhaustively unit-testable.

use chrono::{Datelike, Local, TimeZone, Timelike};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BatchDataset {
    #[serde(default)]
    pub owner_wxid: String,
    #[serde(default)]
    pub chats: Vec<ChatDataset>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChatDataset {
    pub chat: String,
    pub username: String,
    #[serde(default)]
    pub chat_type: String,
    #[serde(default)]
    pub is_group: bool,
    #[serde(default)]
    pub unread: i64,
    #[serde(default)]
    pub last_timestamp: i64,
    #[serde(default)]
    pub total_fetched: usize,
    #[serde(default)]
    pub messages: Vec<ChatMessage>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChatMessage {
    #[serde(default)]
    pub local_id: i64,
    #[serde(default)]
    pub timestamp: i64,
    #[serde(default)]
    pub time: String,
    #[serde(default)]
    pub sender: String,
    #[serde(default)]
    pub sender_username: String,
    #[serde(default)]
    pub is_self: bool,
    #[serde(default)]
    pub type_code: i64,
    #[serde(default)]
    pub type_id: String,
    #[serde(default)]
    pub appmsg_type: Option<i64>,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub extra: Option<Value>,
}

pub fn parse_batch_dataset(v: &Value) -> BatchDataset {
    serde_json::from_value(v.clone()).unwrap_or_default()
}

// ─── Canonical URL Normalizer & Cross-Group Link Radar ───────────────────────

const TRACKING_PARAMS: &[&str] = &[
    "utm_source",
    "utm_medium",
    "utm_campaign",
    "utm_term",
    "utm_content",
    "spm",
    "from",
    "isappinstalled",
    "scene",
    "subscene",
    "clicktime",
    "enterid",
    "chksm",
    "mpshare",
    "srcid",
    "sharer_sharetime",
    "sharer_shareid",
    "fbclid",
    "gclid",
    "s",
    "t",
    "vd_source",
    "share_source",
    "xtrack",
];

fn url_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"https?://[^\s<>'"\)\]\u{3000}\u{ff0c}\u{3002}]+"#).unwrap())
}

pub fn extract_urls_from_text(text: &str) -> Vec<String> {
    url_regex()
        .find_iter(text)
        .map(|m| {
            m.as_str()
                .trim_end_matches(|c: char| matches!(c, '.' | ',' | ';' | '!' | '?' | ')' | ']' | '，' | '。'))
                .to_string()
        })
        .collect()
}

/// Normalize URLs across chats: enforce https, strip `www.`, map `twitter.com` -> `x.com`,
/// drop tracking params, and skip WeChat CDN image hosts (`qpic.cn`, `qlogo.cn`).
pub fn canonicalize_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim().split('#').next().unwrap_or("").trim();
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))?;
    let (host_port, path_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let mut host = host_port
        .split(':')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if let Some(h) = host.strip_prefix("www.") {
        host = h.to_string();
    }
    if host == "twitter.com" || host == "mobile.twitter.com" {
        host = "x.com".to_string();
    }
    if host.is_empty()
        || host.ends_with(".qpic.cn")
        || host == "qpic.cn"
        || host.ends_with(".qlogo.cn")
        || host.ends_with(".wx.qq.com")
    {
        return None;
    }

    let (path, query_opt) = match path_query.split_once('?') {
        Some((p, q)) => (p.trim_end_matches('/'), Some(q)),
        None => (path_query.trim_end_matches('/'), None),
    };

    let clean_query = query_opt.map(|q| {
        let mut kept: Vec<&str> = q
            .split('&')
            .filter(|pair| {
                let k = pair.split('=').next().unwrap_or("").to_ascii_lowercase();
                !k.is_empty() && !TRACKING_PARAMS.contains(&k.as_str())
            })
            .collect();
        kept.sort_unstable();
        kept.join("&")
    });

    match clean_query {
        Some(q) if !q.is_empty() => Some(format!("https://{}{}?{}", host, path, q)),
        _ => Some(format!("https://{}{}", host, path)),
    }
}

fn classify_link_commercial_tier(context: &str, cross_group_count: usize) -> &'static str {
    let low = context.to_lowercase();
    const ANTI_SIGNALS: &[&str] = &[
        "非商单", "非广告", "纯分享", "自来水", "无广", "没收钱", "个人笔记", "开源项目",
    ];
    const HIGH_BOOST: &[&str] = &[
        "互赞", "求点赞", "帮忙点个赞", "三连", "在看", "求转发", "冲榜", "拉票", "砍一刀",
        "助力", "恰饭", "商单", "推广链接", "优惠码", "返佣",
    ];
    const SUSPECT_PROMO: &[&str] = &[
        "限时优惠", "报名链接", "扫码领取", "免费领", "抽奖", "福利", "推广", "广告",
    ];
    if ANTI_SIGNALS.iter().any(|k| low.contains(k)) {
        return "明确非商单";
    }
    if HIGH_BOOST.iter().any(|k| low.contains(k)) {
        return "高概率商单";
    }
    if SUSPECT_PROMO.iter().any(|k| low.contains(k)) || cross_group_count >= 4 {
        return "疑似商单";
    }
    "普通内容"
}

pub fn analyze_links(dataset: &BatchDataset) -> Value {
    struct LinkAcc {
        canonical: String,
        sample_url: String,
        mentions: usize,
        groups: HashSet<String>,
        senders: HashSet<String>,
        first_ts: i64,
        last_ts: i64,
        contexts: Vec<String>,
        sample_title: String,
    }

    let mut map: HashMap<String, LinkAcc> = HashMap::new();
    for chat in &dataset.chats {
        for m in &chat.messages {
            let mut urls = Vec::new();
            if let Some(ref u) = m.url {
                urls.push(u.clone());
            }
            urls.extend(extract_urls_from_text(&m.content));

            for raw_u in urls {
                let Some(canon) = canonicalize_url(&raw_u) else {
                    continue;
                };
                let entry = map.entry(canon.clone()).or_insert_with(|| LinkAcc {
                    canonical: canon,
                    sample_url: raw_u.clone(),
                    mentions: 0,
                    groups: HashSet::new(),
                    senders: HashSet::new(),
                    first_ts: m.timestamp,
                    last_ts: m.timestamp,
                    contexts: Vec::new(),
                    sample_title: String::new(),
                });
                entry.mentions += 1;
                entry.groups.insert(chat.chat.clone());
                if !m.sender.is_empty() {
                    entry.senders.insert(m.sender.clone());
                }
                entry.first_ts = entry.first_ts.min(m.timestamp);
                entry.last_ts = entry.last_ts.max(m.timestamp);
                if entry.contexts.len() < 4 {
                    entry.contexts.push(truncate_chars(&m.content, 120));
                }
                if entry.sample_title.is_empty() && m.content.starts_with('[') {
                    entry.sample_title = truncate_chars(&m.content, 80);
                }
            }
        }
    }

    let mut links: Vec<Value> = map
        .into_values()
        .map(|acc| {
            let joined_ctx = acc.contexts.join(" | ");
            let tier = classify_link_commercial_tier(&joined_ctx, acc.groups.len());
            let mut grp_list: Vec<String> = acc.groups.into_iter().collect();
            grp_list.sort();
            json!({
                "canonical_url": acc.canonical,
                "url": acc.sample_url,
                "title_hint": acc.sample_title,
                "mentions": acc.mentions,
                "group_count": grp_list.len(),
                "groups": grp_list,
                "sender_count": acc.senders.len(),
                "signal_tier": tier,
                "last_ts": acc.last_ts,
                "last_time": fmt_ts(acc.last_ts),
                "contexts": acc.contexts,
            })
        })
        .collect();

    links.sort_by(|a, b| {
        b["group_count"]
            .as_u64()
            .unwrap_or(0)
            .cmp(&a["group_count"].as_u64().unwrap_or(0))
            .then_with(|| {
                b["mentions"]
                    .as_u64()
                    .unwrap_or(0)
                    .cmp(&a["mentions"].as_u64().unwrap_or(0))
            })
            .then_with(|| {
                b["last_ts"]
                    .as_i64()
                    .unwrap_or(0)
                    .cmp(&a["last_ts"].as_i64().unwrap_or(0))
            })
    });

    let cross_group = links
        .iter()
        .filter(|l| l["group_count"].as_u64().unwrap_or(0) >= 2)
        .count();

    json!({
        "total_unique_links": links.len(),
        "cross_group_links": cross_group,
        "links": links,
    })
}

// ─── Group Chat Intelligence Engine (`wx digest group`) ──────────────────────

#[derive(Debug, Clone, Default)]
pub struct GroupDigestOpts {
    pub focus_keywords: Vec<String>,
    pub recap_senders: Vec<String>,
    pub owner_mentions: Vec<String>,
}

fn is_low_value_filler(text: &str) -> bool {
    let t = text
        .trim()
        .trim_matches(|c: char| matches!(c, '!' | '！' | '。' | '.' | '~' | '～' | ' '));
    if t.is_empty() {
        return true;
    }
    let low = t.to_lowercase();
    const FILLERS: &[&str] = &[
        "收到", "好的", "好", "ok", "okay", "嗯", "嗯嗯", "明白", "了解", "知道了", "没问题",
        "谢谢", "感谢", "多谢", "辛苦了", "666", "6666", "+1", "1", "哈哈", "哈哈哈", "哈哈哈哈",
        "牛", "牛逼", "厉害", "赞", "太强了", "学习了", "mark", "已读", "打卡", "早", "早安",
        "晚安", "恭喜", "加油", "[表情]", "[动画表情]",
    ];
    if FILLERS.contains(&low.as_str()) {
        return true;
    }
    // Pure emoji / punctuation
    t.chars()
        .all(|c| !c.is_alphanumeric() && !('\u{4e00}'..='\u{9fff}').contains(&c))
}

fn is_in_group_recap(text: &str, sender: &str, recap_senders: &[String]) -> bool {
    if recap_senders
        .iter()
        .any(|s| !s.is_empty() && sender.to_lowercase().contains(&s.to_lowercase()))
    {
        return true;
    }
    let char_count = text.chars().count();
    if char_count < 80 {
        return false;
    }
    const RECAP_HEADERS: &[&str] = &[
        "群聊日报",
        "今日群聊总结",
        "今日摘要",
        "群消息总结",
        "AI 摘要",
        "昨日回顾",
        "每日情报",
        "核心话题汇总",
    ];
    let hit_headers = RECAP_HEADERS.iter().filter(|h| text.contains(**h)).count();
    hit_headers >= 1 && (text.contains("1.") || text.contains("•") || text.contains("###"))
}

fn is_pure_boost_message(text: &str) -> bool {
    let low = text.to_lowercase();
    const BOOST: &[&str] = &[
        "互赞", "求点赞", "求在看", "帮忙转发", "帮点一下", "助力", "砍一刀", "冲榜", "三连支持",
    ];
    const SUBSTANTIVE: &[&str] = &[
        "架构", "源码", "bug", "上线", "发布", "方案", "合同", "排期", "报价", "问题", "测试",
        "评审", "接口", "数据", "论文", "模型",
    ];
    BOOST.iter().any(|k| low.contains(k)) && !SUBSTANTIVE.iter().any(|k| low.contains(k))
}

fn infer_thread_topic(texts: &[&str]) -> &'static str {
    let hay = texts.join(" ").to_lowercase();
    const TOPICS: &[(&str, &[&str])] = &[
        ("技术与工程", &["bug", "pr", "ci", "部署", "代码", "api", "数据库", "架构", "rust", "python", "报错", "修复", "性能"]),
        ("AI与模型", &["ai", "llm", "agent", "mcp", "claude", "gemini", "gpt", "deepseek", "模型", "微调", "prompt", "推理"]),
        ("项目交付与排期", &["上线", "排期", "交付", "需求", "评审", "milestone", "deadline", "截止", "进度", "验收", "同步"]),
        ("商务与合作", &["报价", "合同", "发票", "赞助", "合作", "预算", "客户", "签约", "对接", "付款", "商务"]),
        ("产品与增长", &["产品", "用户", "增长", "转化", "体验", "功能", "设计", "反馈", "运营", "活动"]),
        ("投研与行业", &["财报", "估值", "融资", "市场", "宏观", "股票", "基金", "行业", "趋势", "并购"]),
    ];
    let mut best = "综合讨论";
    let mut best_hits = 0usize;
    for (label, kws) in TOPICS {
        let hits = kws.iter().filter(|kw| hay.contains(**kw)).count();
        if hits > best_hits {
            best_hits = hits;
            best = label;
        }
    }
    best
}

pub fn analyze_groups(dataset: &BatchDataset, opts: &GroupDigestOpts) -> Value {
    const GAP_SPLIT_SECS: i64 = 45 * 60;
    const NEIGHBOR_ABSORB_SECS: i64 = 10 * 60;

    let mut group_reports = Vec::new();
    let mut matrix_rows = Vec::new();
    let mut total_msgs_all = 0usize;
    let mut total_filtered_all = 0usize;
    let mut total_recaps_excluded = 0usize;
    let mut total_boosts_isolated = 0usize;
    let mut earliest_covered: Option<i64> = None;

    for chat in &dataset.chats {
        if !chat.is_group {
            continue;
        }
        let raw_total = chat.messages.len();
        total_msgs_all += raw_total;
        if let Some(first) = chat.messages.first() {
            earliest_covered = Some(match earliest_covered {
                Some(cur) => cur.min(first.timestamp),
                None => first.timestamp,
            });
        }

        let mut substantive_indices: Vec<usize> = Vec::new();
        let mut speakers: HashSet<String> = HashSet::new();
        let mut recap_excluded = 0usize;
        let mut boost_isolated = 0usize;
        let mut filler_dropped = 0usize;
        let mut owner_mentioned = false;

        for (idx, m) in chat.messages.iter().enumerate() {
            if !m.sender.is_empty() {
                speakers.insert(m.sender.clone());
            }
            if matches!(m.type_code, 10000 | 10002 | 47) {
                filler_dropped += 1;
                continue;
            }
            if is_in_group_recap(&m.content, &m.sender, &opts.recap_senders) {
                recap_excluded += 1;
                continue;
            }
            if is_pure_boost_message(&m.content) {
                boost_isolated += 1;
                continue;
            }
            if is_low_value_filler(&m.content) {
                filler_dropped += 1;
                continue;
            }
            if !opts.owner_mentions.is_empty()
                && opts
                    .owner_mentions
                    .iter()
                    .any(|kw| m.content.contains(&format!("@{}", kw)))
            {
                owner_mentioned = true;
            }
            substantive_indices.push(idx);
        }

        total_recaps_excluded += recap_excluded;
        total_boosts_isolated += boost_isolated;
        total_filtered_all += filler_dropped + recap_excluded + boost_isolated;

        let substantive_ratio = if raw_total == 0 {
            0.0
        } else {
            substantive_indices.len() as f64 / raw_total as f64
        };

        // Small delivery/project group promotion (<=12 speakers + delivery/commercial terms or @owner)
        let joined_sub: String = substantive_indices
            .iter()
            .map(|&i| chat.messages[i].content.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        let has_delivery_signal = [
            "上线", "排期", "交付", "合同", "报价", "发票", "需求", "bug", "评审", "截止", "进度",
        ]
        .iter()
        .any(|k| joined_sub.to_lowercase().contains(k));
        let is_promoted_project =
            speakers.len() <= 12 && (has_delivery_signal || owner_mentioned) && !substantive_indices.is_empty();

        // Stage 1: 45-min inactivity gap split
        let mut raw_clusters: Vec<Vec<usize>> = Vec::new();
        for &idx in &substantive_indices {
            let ts = chat.messages[idx].timestamp;
            let start_new = match raw_clusters.last().and_then(|c| c.last()) {
                None => true,
                Some(&prev_idx) => ts - chat.messages[prev_idx].timestamp > GAP_SPLIT_SECS,
            };
            if start_new {
                raw_clusters.push(vec![idx]);
            } else if let Some(last) = raw_clusters.last_mut() {
                last.push(idx);
            }
        }

        // Stage 2: classify topic & absorb adjacent cluster within 10 min sharing same topic
        let mut merged_clusters: Vec<(String, Vec<usize>)> = Vec::new();
        for cluster in raw_clusters {
            let texts: Vec<&str> = cluster
                .iter()
                .map(|&i| chat.messages[i].content.as_str())
                .collect();
            let topic = infer_thread_topic(&texts).to_string();
            let can_absorb = match merged_clusters.last() {
                Some((prev_topic, prev_indices)) if prev_topic == &topic => {
                    let prev_end = chat.messages[*prev_indices.last().unwrap()].timestamp;
                    let cur_start = chat.messages[cluster[0]].timestamp;
                    cur_start - prev_end <= NEIGHBOR_ABSORB_SECS
                }
                _ => false,
            };
            if can_absorb {
                merged_clusters.last_mut().unwrap().1.extend(cluster);
            } else {
                merged_clusters.push((topic, cluster));
            }
        }

        // Score threads, pick deduplicated evidence quotes, and detect +-2 adjacent attachments
        let mut threads_json = Vec::new();
        let mut max_thread_score = 0.0f64;

        for (topic, indices) in merged_clusters {
            let mut thread_speakers = HashSet::new();
            let mut has_url = false;
            let mut has_focus_hit = false;
            let mut has_action = false;
            let mut quotes: Vec<(f64, Value)> = Vec::new();
            let mut seen_quote_prefix: HashSet<String> = HashSet::new();
            let mut adjacent_attachments = 0usize;

            for &idx in &indices {
                let m = &chat.messages[idx];
                if !m.sender.is_empty() {
                    thread_speakers.insert(m.sender.clone());
                }
                if m.url.is_some() || !extract_urls_from_text(&m.content).is_empty() {
                    has_url = true;
                }
                let low = m.content.to_lowercase();
                if opts
                    .focus_keywords
                    .iter()
                    .any(|kw| !kw.is_empty() && low.contains(&kw.to_lowercase()))
                {
                    has_focus_hit = true;
                }
                if ["确认", "决定", "待办", "请", "明天", "截止", "修复", "上线", "@"]
                    .iter()
                    .any(|k| m.content.contains(k))
                {
                    has_action = true;
                }

                // Check +-2 neighbors for images/files/videos
                let lo_i = idx.saturating_sub(2);
                let hi_i = (idx + 2).min(chat.messages.len().saturating_sub(1));
                for nb in lo_i..=hi_i {
                    if matches!(chat.messages[nb].type_code, 3 | 43)
                        || chat.messages[nb].appmsg_type == Some(6)
                    {
                        adjacent_attachments += 1;
                    }
                }

                let q_key: String = m.content.chars().take(24).collect();
                if seen_quote_prefix.insert(q_key) {
                    let q_score = (m.content.chars().count().min(160) as f64) / 40.0
                        + if m.url.is_some() { 1.5 } else { 0.0 }
                        + if m.is_self { 0.5 } else { 0.0 };
                    quotes.push((
                        q_score,
                        json!({
                            "time": m.time,
                            "sender": m.sender,
                            "content": truncate_chars(&m.content, 180),
                            "local_id": m.local_id,
                        }),
                    ));
                }
            }

            let score = (indices.len() as f64).ln_1p() * 2.0
                + (thread_speakers.len() as f64) * 1.2
                + if has_url { 1.5 } else { 0.0 }
                + if has_focus_hit { 3.0 } else { 0.0 }
                + if has_action { 2.0 } else { 0.0 }
                + if is_promoted_project { 2.5 } else { 0.0 };

            if score > max_thread_score {
                max_thread_score = score;
            }

            let attention = if is_promoted_project || has_focus_hit || (has_action && score >= 7.0)
            {
                "立即处理"
            } else if score >= 5.0 || (thread_speakers.len() >= 3 && indices.len() >= 4) {
                "值得关注"
            } else {
                "背景动态"
            };

            quotes.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
            let top_quotes: Vec<Value> = quotes.into_iter().take(3).map(|(_, q)| q).collect();

            let start_m = &chat.messages[indices[0]];
            let end_m = &chat.messages[*indices.last().unwrap()];
            threads_json.push(json!({
                "topic": topic,
                "attention": attention,
                "score": (score * 10.0).round() / 10.0,
                "message_count": indices.len(),
                "speaker_count": thread_speakers.len(),
                "start_time": start_m.time,
                "end_time": end_m.time,
                "has_url": has_url,
                "adjacent_attachment_alert": adjacent_attachments > 0,
                "evidence_quotes": top_quotes,
            }));
        }

        threads_json.sort_by(|a, b| {
            b["score"]
                .as_f64()
                .unwrap_or(0.0)
                .partial_cmp(&a["score"].as_f64().unwrap_or(0.0))
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        let activity_tier = if raw_total >= 100 {
            "高频活跃"
        } else if raw_total >= 20 {
            "中频活跃"
        } else if raw_total > 0 {
            "低频静默"
        } else {
            "无消息"
        };

        let value_score = max_thread_score
            + substantive_ratio * 4.0
            + if is_promoted_project { 4.0 } else { 0.0 };

        matrix_rows.push(json!({
            "chat": chat.chat,
            "username": chat.username,
            "activity_tier": activity_tier,
            "raw_messages": raw_total,
            "substantive_messages": substantive_indices.len(),
            "substantive_ratio": (substantive_ratio * 100.0).round() / 100.0,
            "speakers": speakers.len(),
            "promoted_project_group": is_promoted_project,
            "thread_count": threads_json.len(),
            "value_score": (value_score * 10.0).round() / 10.0,
        }));

        if !threads_json.is_empty() {
            group_reports.push(json!({
                "chat": chat.chat,
                "username": chat.username,
                "promoted_project_group": is_promoted_project,
                "raw_messages": raw_total,
                "substantive_messages": substantive_indices.len(),
                "speakers": speakers.len(),
                "recaps_excluded": recap_excluded,
                "boosts_isolated": boost_isolated,
                "value_score": (value_score * 10.0).round() / 10.0,
                "threads": threads_json,
            }));
        }
    }

    group_reports.sort_by(|a, b| {
        b["value_score"]
            .as_f64()
            .unwrap_or(0.0)
            .partial_cmp(&a["value_score"].as_f64().unwrap_or(0.0))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    matrix_rows.sort_by(|a, b| {
        b["value_score"]
            .as_f64()
            .unwrap_or(0.0)
            .partial_cmp(&a["value_score"].as_f64().unwrap_or(0.0))
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    let link_radar = analyze_links(dataset);
    let total_omitted: usize = dataset
        .chats
        .iter()
        .filter(|c| c.is_group)
        .map(|c| c.total_fetched.saturating_sub(c.messages.len()))
        .sum();

    json!({
        "schema": "wx-group-digest/v1",
        "generated_at": Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        "coverage": {
            "groups_analyzed": matrix_rows.len(),
            "total_messages_read": total_msgs_all,
            "omitted_by_cap": total_omitted,
            "filtered_noise_messages": total_filtered_all,
            "recaps_excluded": total_recaps_excluded,
            "boosts_isolated": total_boosts_isolated,
            "covered_since": earliest_covered.map(fmt_ts),
        },
        "group_value_matrix": matrix_rows,
        "groups": group_reports,
        "link_radar": link_radar,
    })
}

pub fn render_group_digest_markdown(digest: &Value) -> String {
    let mut md = String::new();
    let gen = digest["generated_at"].as_str().unwrap_or("");
    let cov = &digest["coverage"];
    md.push_str(&format!("# 微信群聊情报简报\n\n> 生成时间：{} · 覆盖群聊：{} 个 · 读取消息：{} 条（过滤噪音 {} 条，排除群日报 {} 条）\n\n",
        gen,
        cov["groups_analyzed"].as_u64().unwrap_or(0),
        cov["total_messages_read"].as_u64().unwrap_or(0),
        cov["filtered_noise_messages"].as_u64().unwrap_or(0),
        cov["recaps_excluded"].as_u64().unwrap_or(0),
    ));

    if let Some(groups) = digest["groups"].as_array() {
        md.push_str("## 核心群聊线程\n\n");
        for g in groups.iter().take(20) {
            let promoted = if g["promoted_project_group"].as_bool().unwrap_or(false) {
                " `[交付/项目群]`"
            } else {
                ""
            };
            md.push_str(&format!(
                "### {}{}（{} 条实质消息 / {} 位发言人）\n\n",
                g["chat"].as_str().unwrap_or(""),
                promoted,
                g["substantive_messages"].as_u64().unwrap_or(0),
                g["speakers"].as_u64().unwrap_or(0),
            ));
            if let Some(threads) = g["threads"].as_array() {
                for t in threads.iter().take(5) {
                    md.push_str(&format!(
                        "- **[{} · {}]** {} ~ {}（{} 条 / {} 人）\n",
                        t["attention"].as_str().unwrap_or(""),
                        t["topic"].as_str().unwrap_or(""),
                        t["start_time"].as_str().unwrap_or(""),
                        t["end_time"].as_str().unwrap_or(""),
                        t["message_count"].as_u64().unwrap_or(0),
                        t["speaker_count"].as_u64().unwrap_or(0),
                    ));
                    if let Some(quotes) = t["evidence_quotes"].as_array() {
                        for q in quotes {
                            md.push_str(&format!(
                                "  > [{}] **{}**: {}\n",
                                q["time"].as_str().unwrap_or(""),
                                q["sender"].as_str().unwrap_or(""),
                                q["content"].as_str().unwrap_or("").replace('\n', " "),
                            ));
                        }
                    }
                }
            }
            md.push('\n');
        }
    }

    if let Some(links) = digest["link_radar"]["links"].as_array() {
        if !links.is_empty() {
            md.push_str("## 跨群链接雷达\n\n| 信号分级 | 提及群数 | 次数 | 链接 |\n|---|---:|---:|---|\n");
            for l in links.iter().take(20) {
                md.push_str(&format!(
                    "| {} | {} | {} | {} |\n",
                    l["signal_tier"].as_str().unwrap_or(""),
                    l["group_count"].as_u64().unwrap_or(0),
                    l["mentions"].as_u64().unwrap_or(0),
                    l["canonical_url"].as_str().unwrap_or(""),
                ));
            }
            md.push('\n');
        }
    }
    md
}

// ─── Contact Action Queue & 30-Day Scoped Unclosed Promise Tracker ───────────

fn is_owner_promise(text: &str) -> bool {
    const PROMISE_CUES: &[&str] = &[
        "我发你", "发给你", "明天给你", "晚点给你", "晚点发", "回头发", "回头同步", "稍后发",
        "马上发", "我来跟进", "我来处理", "我改一下", "我查一下", "我看一下然后", "整理好发",
        "晚上发你", "明天发你", "周末发你", "下周给你", "我确认一下", "我写好发",
    ];
    const NOT_PROMISE: &[&str] = &[
        "如果我发你", "不用我发", "已经发你了", "刚发你了", "发你了", "已发送", "已同步",
    ];
    if NOT_PROMISE.iter().any(|k| text.contains(k)) {
        return false;
    }
    PROMISE_CUES.iter().any(|k| text.contains(k))
}

fn is_owner_delivery(text: &str, type_code: i64, appmsg_type: Option<i64>) -> bool {
    if appmsg_type == Some(6) || type_code == 3 {
        return true;
    }
    const DELIVER_CUES: &[&str] = &[
        "发你了", "已发", "已同步", "已更新", "已提交", "已修改", "看下这个", "链接在这里",
        "附件", "做好了", "弄好了", "搞定了", "发过去了",
    ];
    DELIVER_CUES.iter().any(|k| text.contains(k))
}

fn is_partner_chase(text: &str) -> bool {
    const CHASE: &[&str] = &[
        "进度", "怎么样了", "好了吗", "发了吗", "有消息吗", "催一下", "方便看一下", "能发我吗",
    ];
    CHASE.iter().any(|k| text.contains(k))
}

fn is_partner_ack_only(text: &str) -> bool {
    let t = text
        .trim()
        .trim_matches(|c: char| matches!(c, '!' | '！' | '。' | '.' | '~' | ' '));
    matches!(
        t.to_lowercase().as_str(),
        "好的" | "好" | "收到" | "ok" | "okay" | "谢谢" | "感谢" | "辛苦了" | "嗯" | "嗯嗯" | "没问题"
    )
}

pub fn analyze_contacts_and_promises(dataset: &BatchDataset, now_ts: i64) -> Value {
    let mut display_counts: HashMap<String, usize> = HashMap::new();
    for c in &dataset.chats {
        if !c.is_group {
            *display_counts.entry(c.chat.clone()).or_insert(0) += 1;
        }
    }

    let mut queue = Vec::new();
    let mut open_promises = Vec::new();
    let mut delivered_promises = Vec::new();

    for chat in &dataset.chats {
        if chat.is_group || chat.messages.is_empty() {
            continue;
        }
        let identity_ambiguous = display_counts.get(&chat.chat).copied().unwrap_or(0) > 1;

        // Track scoped commitments within this chat chronologically
        struct PromiseRec {
            ts: i64,
            time: String,
            quote: String,
            local_id: i64,
            state: &'static str, // open | delivered | acked | chased
            followup_quote: Option<String>,
        }
        let mut chat_promises: Vec<PromiseRec> = Vec::new();

        for m in &chat.messages {
            if m.is_self {
                if is_owner_delivery(&m.content, m.type_code, m.appmsg_type) {
                    // Close only when there is a single unambiguous open promise (or most recent matching)
                    let open_idxs: Vec<usize> = chat_promises
                        .iter()
                        .enumerate()
                        .filter(|(_, p)| matches!(p.state, "open" | "chased"))
                        .map(|(i, _)| i)
                        .collect();
                    if open_idxs.len() == 1 {
                        let p = &mut chat_promises[open_idxs[0]];
                        p.state = "delivered";
                        p.followup_quote = Some(truncate_chars(&m.content, 100));
                    }
                }
                if is_owner_promise(&m.content) {
                    chat_promises.push(PromiseRec {
                        ts: m.timestamp,
                        time: m.time.clone(),
                        quote: truncate_chars(&m.content, 140),
                        local_id: m.local_id,
                        state: "open",
                        followup_quote: None,
                    });
                }
            } else {
                // Partner messages: ack NEVER closes an undelivered open promise; only upgrades delivered -> acked
                if is_partner_chase(&m.content) {
                    for p in &mut chat_promises {
                        if p.state == "open" {
                            p.state = "chased";
                            p.followup_quote = Some(truncate_chars(&m.content, 100));
                        }
                    }
                } else if is_partner_ack_only(&m.content) {
                    for p in &mut chat_promises {
                        if p.state == "delivered" {
                            p.state = "acked";
                        }
                    }
                }
            }
        }

        let mut chat_open_count = 0usize;
        for p in chat_promises {
            let age_hours = ((now_ts - p.ts).max(0) as f64 / 360.0).round() / 10.0;
            let rec = json!({
                "chat": chat.chat,
                "username": chat.username,
                "identity_ambiguous": identity_ambiguous,
                "state": p.state,
                "age_hours": age_hours,
                "time": p.time,
                "timestamp": p.ts,
                "local_id": p.local_id,
                "quote": p.quote,
                "followup": p.followup_quote,
            });
            if matches!(p.state, "open" | "chased") {
                chat_open_count += 1;
                open_promises.push(rec);
            } else {
                delivered_promises.push(rec);
            }
        }

        let last = chat.messages.last().unwrap();
        let waiting_hours = ((now_ts - last.timestamp).max(0) as f64 / 360.0).round() / 10.0;
        let last_is_question = last.content.contains('?')
            || last.content.contains('？')
            || last.content.contains("吗")
            || last.content.contains("方便");

        // 5-state priority: 待兑现 > 待回复 > 等待对方 > 留意 > 无需立即回复
        let (state, rank) = if chat_open_count > 0 {
            ("待兑现", 1u8)
        } else if !last.is_self && !is_partner_ack_only(&last.content) && !is_low_value_filler(&last.content) {
            if last_is_question || chat.unread > 0 || waiting_hours <= 72.0 {
                ("待回复", 2u8)
            } else {
                ("留意", 4u8)
            }
        } else if last.is_self && last_is_question {
            ("等待对方", 3u8)
        } else if chat.unread > 0 {
            ("留意", 4u8)
        } else {
            ("无需立即回复", 5u8)
        };

        queue.push(json!({
            "chat": chat.chat,
            "username": chat.username,
            "state": state,
            "priority_rank": rank,
            "identity_ambiguous": identity_ambiguous,
            "open_promises": chat_open_count,
            "unread": chat.unread,
            "waiting_hours": waiting_hours,
            "last_from_self": last.is_self,
            "last_time": last.time,
            "last_timestamp": last.timestamp,
            "last_content": truncate_chars(&last.content, 120),
        }));
    }

    queue.sort_by(|a, b| {
        a["priority_rank"]
            .as_u64()
            .unwrap_or(9)
            .cmp(&b["priority_rank"].as_u64().unwrap_or(9))
            .then_with(|| {
                b["last_timestamp"]
                    .as_i64()
                    .unwrap_or(0)
                    .cmp(&a["last_timestamp"].as_i64().unwrap_or(0))
            })
    });
    open_promises.sort_by_key(|p| std::cmp::Reverse(p["timestamp"].as_i64().unwrap_or(0)));

    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for item in &queue {
        if let Some(st) = item["state"].as_str() {
            *counts.entry(st).or_insert(0) += 1;
        }
    }

    json!({
        "schema": "wx-contacts-digest/v1",
        "total_contacts": queue.len(),
        "state_counts": counts,
        "open_promise_count": open_promises.len(),
        "open_promises": open_promises,
        "delivered_promises": delivered_promises,
        "queue": queue,
    })
}

// ─── Relations: Awaiting, Bonds, Silence/Reactivation Radar, Commercial Leads ─

pub fn analyze_awaiting(dataset: &BatchDataset, now_ts: i64) -> Value {
    let mut items = Vec::new();
    for chat in &dataset.chats {
        if chat.is_group || chat.messages.is_empty() {
            continue;
        }
        if chat.username == "filehelper" || chat.username.starts_with("gh_") {
            continue;
        }
        let last = chat.messages.last().unwrap();
        if last.is_self || is_partner_ack_only(&last.content) || is_low_value_filler(&last.content) {
            continue;
        }
        let hours = ((now_ts - last.timestamp).max(0) as f64 / 360.0).round() / 10.0;
        let urgent = last.content.contains('?')
            || last.content.contains('？')
            || last.content.contains("急")
            || last.content.contains("尽快")
            || last.content.contains("确认");
        items.push(json!({
            "chat": chat.chat,
            "username": chat.username,
            "waiting_hours": hours,
            "urgent": urgent,
            "unread": chat.unread,
            "last_time": last.time,
            "last_timestamp": last.timestamp,
            "last_content": truncate_chars(&last.content, 140),
        }));
    }
    items.sort_by(|a, b| {
        b["urgent"]
            .as_bool()
            .unwrap_or(false)
            .cmp(&a["urgent"].as_bool().unwrap_or(false))
            .then_with(|| {
                b["last_timestamp"]
                    .as_i64()
                    .unwrap_or(0)
                    .cmp(&a["last_timestamp"].as_i64().unwrap_or(0))
            })
    });
    json!({
        "count": items.len(),
        "awaiting": items,
    })
}

pub fn analyze_bonds(dataset: &BatchDataset, now_ts: i64) -> Value {
    let mut heating = Vec::new();
    let mut cooling = Vec::new();
    let mut only_wechat = Vec::new();
    let mut dropped = Vec::new();

    for chat in &dataset.chats {
        if chat.is_group {
            continue;
        }
        if chat.username == "filehelper"
            || chat.username.starts_with("gh_")
            || chat.username.starts_with('@')
        {
            dropped.push(json!({ "chat": chat.chat, "reason": "system_or_official" }));
            continue;
        }
        if chat.messages.len() < 5 {
            dropped.push(json!({ "chat": chat.chat, "reason": "too_few_messages" }));
            continue;
        }

        let total = chat.messages.len();
        let last_ts = chat.messages.last().map(|m| m.timestamp).unwrap_or(0);
        let first_ts = chat.messages.first().map(|m| m.timestamp).unwrap_or(last_ts);
        let silent_days = ((now_ts - last_ts).max(0) as f64 / 86400.0 * 10.0).round() / 10.0;

        let recent_7d = chat
            .messages
            .iter()
            .filter(|m| now_ts - m.timestamp <= 7 * 86400)
            .count();
        let span_days = ((now_ts - first_ts).max(7 * 86400) as f64) / 86400.0;
        let baseline_7d = (total as f64 / span_days) * 7.0;
        let change_ratio = if baseline_7d > 0.1 {
            (recent_7d as f64 / baseline_7d * 100.0).round() / 100.0
        } else {
            0.0
        };

        let last_text = chat
            .messages
            .last()
            .map(|m| truncate_chars(&m.content, 100))
            .unwrap_or_default();

        if recent_7d >= 6 && change_ratio >= 1.8 {
            heating.push(json!({
                "chat": chat.chat,
                "username": chat.username,
                "total_messages": total,
                "recent_7d": recent_7d,
                "change_ratio": change_ratio,
                "last_time": fmt_ts(last_ts),
            }));
        }

        if total >= 20 && silent_days >= 30.0 {
            let drift_score = (total as f64 * silent_days).round();
            cooling.push(json!({
                "chat": chat.chat,
                "username": chat.username,
                "total_messages": total,
                "silent_days": silent_days,
                "drift_score": drift_score,
                "last_time": fmt_ts(last_ts),
                "last_content": last_text,
            }));
        }

        let has_offline_contact = chat.messages.iter().any(|m| {
            m.content.contains('@')
                || m.content.contains("手机")
                || m.content.contains("电话")
                || m.content.contains("邮箱")
                || m.content.contains("见面")
                || m.content.contains("吃饭")
        });
        if total >= 30 && !has_offline_contact {
            only_wechat.push(json!({
                "chat": chat.chat,
                "username": chat.username,
                "total_messages": total,
                "silent_days": silent_days,
            }));
        }
    }

    heating.sort_by(|a, b| {
        b["change_ratio"]
            .as_f64()
            .unwrap_or(0.0)
            .partial_cmp(&a["change_ratio"].as_f64().unwrap_or(0.0))
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    cooling.sort_by(|a, b| {
        b["drift_score"]
            .as_f64()
            .unwrap_or(0.0)
            .partial_cmp(&a["drift_score"].as_f64().unwrap_or(0.0))
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    json!({
        "schema": "wx-bonds/v1",
        "heating": heating,
        "cooling": cooling,
        "only_wechat": only_wechat,
        "dropped_count": dropped.len(),
        "dropped": dropped,
    })
}

/// Chronological silence/reactivation radar (later success overrides earlier rejection;
/// classifies handoff / defer / repeat_warmth / fixable_failure / self_abandoned).
pub fn analyze_reactivation(dataset: &BatchDataset, now_ts: i64) -> Value {
    let mut candidates = Vec::new();

    for chat in &dataset.chats {
        if chat.is_group || chat.messages.len() < 3 {
            continue;
        }
        let last_ts = chat.messages.last().map(|m| m.timestamp).unwrap_or(0);
        let silent_days = (now_ts - last_ts).max(0) / 86400;
        if silent_days < 7 {
            continue;
        }

        let mut latest_signal: Option<(&'static str, i64, String, u32)> = None; // (kind, ts, quote, suggested_days)
        let mut closed_successfully = false;
        let mut hard_rejected = false;

        for m in &chat.messages {
            let t = &m.content;
            // Ignore hypotheticals / third-party mentions
            if t.contains("如果") || t.contains("假设") || t.contains("听说别人") {
                continue;
            }
            if ["已签约", "已付款", "成交了", "已到账", "合作愉快", "上线成功"]
                .iter()
                .any(|k| t.contains(k))
            {
                closed_successfully = true;
                hard_rejected = false;
                continue;
            }
            if ["不再需要", "不需要了", "暂不考虑", "预算取消", "别联系"]
                .iter()
                .any(|k| t.contains(k))
            {
                hard_rejected = true;
                continue;
            }
            if ["下个月再", "过段时间", "节后再", "下季度", "等忙完", "回头再聊", "改天"]
                .iter()
                .any(|k| t.contains(k))
            {
                latest_signal = Some(("defer", m.timestamp, truncate_chars(t, 120), 14));
                hard_rejected = false;
            } else if ["拉群", "介绍给", "转给同事", "对接一下", "负责人"]
                .iter()
                .any(|k| t.contains(k))
            {
                latest_signal = Some(("handoff", m.timestamp, truncate_chars(t, 120), 7));
            } else if ["报错", "打不开", "用不了", "太贵", "缺功能", "不支持"]
                .iter()
                .any(|k| t.contains(k))
            {
                latest_signal = Some(("fixable_failure", m.timestamp, truncate_chars(t, 120), 21));
            } else if ["不错", "感兴趣", "挺好用", "很有帮助", "可以试试"]
                .iter()
                .any(|k| t.contains(k))
            {
                latest_signal = Some(("repeat_warmth", m.timestamp, truncate_chars(t, 120), 10));
            }
        }

        if closed_successfully || hard_rejected {
            continue;
        }

        if let Some((kind, sig_ts, quote, suggest_days)) = latest_signal {
            candidates.push(json!({
                "chat": chat.chat,
                "username": chat.username,
                "category": kind,
                "silent_days": silent_days,
                "suggested_followup_days": suggest_days,
                "signal_time": fmt_ts(sig_ts),
                "evidence_quote": quote,
            }));
        } else if !chat.messages.last().unwrap().is_self && silent_days >= 14 {
            candidates.push(json!({
                "chat": chat.chat,
                "username": chat.username,
                "category": "self_abandoned",
                "silent_days": silent_days,
                "suggested_followup_days": 7,
                "signal_time": fmt_ts(last_ts),
                "evidence_quote": truncate_chars(&chat.messages.last().unwrap().content, 120),
            }));
        }
    }

    candidates.sort_by_key(|c| std::cmp::Reverse(c["silent_days"].as_i64().unwrap_or(0)));
    json!({
        "count": candidates.len(),
        "candidates": candidates,
    })
}

/// Zero-AI commercial / sales lead signal radar with 1-hour merge window & follow-up status.
pub fn analyze_leads(dataset: &BatchDataset) -> Value {
    static PHONE_RE: OnceLock<Regex> = OnceLock::new();
    let phone_re = PHONE_RE.get_or_init(|| Regex::new(r"(?<!\d)1[3-9]\d{9}(?!\d)").unwrap_or_else(|_| Regex::new(r"1[3-9]\d{9}").unwrap()));

    let mut leads = Vec::new();
    for chat in &dataset.chats {
        let mut last_hit_ts = 0i64;
        for (i, m) in chat.messages.iter().enumerate() {
            if m.is_self || is_low_value_filler(&m.content) {
                continue;
            }
            // Strip URLs and @mentions before checking phone/commercial cues
            let cleaned = url_regex().replace_all(&m.content, " ").into_owned();
            let mut tags = Vec::new();
            let mut score = 0u32;

            if ["报价", "多少钱", "费用", "价格", "套餐", "收费"]
                .iter()
                .any(|k| cleaned.contains(k))
            {
                tags.push("quote");
                score += 3;
            }
            if ["采购", "下单", "签约", "合同", "发票", "试用", "买"]
                .iter()
                .any(|k| cleaned.contains(k))
            {
                tags.push("procurement");
                score += 3;
            }
            if ["合作", "赞助", "商务", "推广", "联名", "代理", "分销"]
                .iter()
                .any(|k| cleaned.contains(k))
            {
                tags.push("collab");
                score += 2;
            }
            if ["需求", "想做", "有没有方案", "能定制吗", "能接入吗"]
                .iter()
                .any(|k| cleaned.contains(k))
            {
                tags.push("demand");
                score += 2;
            }
            if phone_re.is_match(&cleaned) || cleaned.contains("邮箱") || cleaned.contains("微信号") {
                tags.push("contact");
                score += 2;
            }

            if score < 3 {
                continue;
            }
            // 1-hour merge window within same chat
            if m.timestamp - last_hit_ts <= 3600 {
                continue;
            }
            last_hit_ts = m.timestamp;

            // Check follow-up status in subsequent messages
            let followup_state = if chat.messages[i + 1..].iter().any(|x| x.is_self) {
                "我回过"
            } else {
                "没回"
            };

            leads.push(json!({
                "chat": chat.chat,
                "username": chat.username,
                "is_group": chat.is_group,
                "sender": m.sender,
                "score": score,
                "categories": tags,
                "followup_state": followup_state,
                "time": m.time,
                "timestamp": m.timestamp,
                "quote": truncate_chars(&m.content, 160),
            }));
        }
    }

    leads.sort_by(|a, b| {
        b["score"]
            .as_u64()
            .unwrap_or(0)
            .cmp(&a["score"].as_u64().unwrap_or(0))
            .then_with(|| {
                b["timestamp"]
                    .as_i64()
                    .unwrap_or(0)
                    .cmp(&a["timestamp"].as_i64().unwrap_or(0))
            })
    });
    json!({
        "count": leads.len(),
        "leads": leads,
    })
}

// ─── Local Reply Style Profiler (`wx style`) ─────────────────────────────────

pub fn analyze_style(dataset: &BatchDataset, target_chat: Option<&str>) -> Value {
    let mut global_texts: Vec<&str> = Vec::new();
    let mut target_texts: Vec<&str> = Vec::new();
    let target_low = target_chat.map(|s| s.to_lowercase());

    for chat in &dataset.chats {
        if chat.is_group {
            continue;
        }
        let is_target = target_low.as_ref().map(|tl| {
            chat.chat.to_lowercase().contains(tl) || chat.username.to_lowercase() == *tl
        }).unwrap_or(false);

        for m in &chat.messages {
            if !m.is_self || m.type_code != 1 {
                continue;
            }
            let t = m.content.trim();
            if t.is_empty() {
                continue;
            }
            global_texts.push(t);
            if is_target {
                target_texts.push(t);
            }
        }
    }

    let global_profile = compute_style_metrics(&global_texts);
    let target_profile = if target_chat.is_some() {
        Some(if target_texts.len() >= 5 {
            compute_style_metrics(&target_texts)
        } else {
            json!({
                "sample_count": target_texts.len(),
                "insufficient_samples": true,
                "note": "与该联系人的私聊发出文本不足 5 条，建议参考全局风格画像。",
            })
        })
    } else {
        None
    };

    json!({
        "schema": "wx-style/v1",
        "global": global_profile,
        "target_chat": target_chat,
        "target": target_profile,
    })
}

fn compute_style_metrics(texts: &[&str]) -> Value {
    if texts.is_empty() {
        return json!({ "sample_count": 0 });
    }
    let mut lens: Vec<usize> = texts.iter().map(|t| t.chars().count()).collect();
    lens.sort_unstable();
    let n = lens.len();
    let p50 = lens[n / 2];
    let p80 = lens[(n * 80 / 100).min(n - 1)];
    let avg = (lens.iter().sum::<usize>() as f64 / n as f64 * 10.0).round() / 10.0;
    let pct_le20 = (lens.iter().filter(|&&l| l <= 20).count() as f64 / n as f64 * 100.0).round();
    let pct_multiline = (texts.iter().filter(|t| t.contains('\n')).count() as f64 / n as f64 * 100.0).round();
    let pct_final_period = (texts
        .iter()
        .filter(|t| t.ends_with('。') || t.ends_with('.'))
        .count() as f64
        / n as f64
        * 100.0)
        .round();

    let mut cue_counts: HashMap<&str, usize> = HashMap::new();
    for cue in ["好", "好的", "可以", "嗯", "哈哈", "哈哈哈", "啊", "吧", "行", "ok", "没问题", "收到"] {
        let c = texts.iter().filter(|t| t.to_lowercase().contains(cue)).count();
        if c > 0 {
            cue_counts.insert(cue, c);
        }
    }
    let mut top_cues: Vec<(&str, usize)> = cue_counts.into_iter().collect();
    top_cues.sort_by_key(|x| std::cmp::Reverse(x.1));
    top_cues.truncate(8);

    let register = if pct_le20 >= 70.0 && pct_final_period <= 15.0 {
        "极简口语短句"
    } else if pct_final_period >= 40.0 || p80 >= 60 {
        "书面完整句式"
    } else {
        "自然平衡口吻"
    };

    json!({
        "sample_count": n,
        "register": register,
        "avg_chars": avg,
        "p50_chars": p50,
        "p80_chars": p80,
        "pct_le20": pct_le20,
        "pct_multiline": pct_multiline,
        "pct_final_period": pct_final_period,
        "top_cues": top_cues.into_iter().map(|(k, v)| json!({ "token": k, "count": v })).collect::<Vec<_>>(),
    })
}

// ─── Structured Extras (`wx extras {money, files, mini}`) ────────────────────

pub fn analyze_extras(dataset: &BatchDataset, kind: &str) -> Value {
    match kind {
        "money" => analyze_extras_money(dataset),
        "files" => analyze_extras_files(dataset),
        "mini" => analyze_extras_mini(dataset),
        _ => json!({
            "money": analyze_extras_money(dataset),
            "files": analyze_extras_files(dataset),
            "mini": analyze_extras_mini(dataset),
        }),
    }
}

fn analyze_extras_money(dataset: &BatchDataset) -> Value {
    // Merge transfer records by `transfer_id` so initiated + received pairs don't double-count
    let mut transfers: HashMap<String, Value> = HashMap::new();
    let mut hongbao = Vec::new();

    for chat in &dataset.chats {
        for m in &chat.messages {
            let Some(ref ex) = m.extra else { continue };
            match ex["kind"].as_str() {
                Some("transfer") => {
                    let tid = ex["transfer_id"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| format!("{}_{}", chat.username, m.local_id));
                    let subtype = ex["pay_subtype"].as_i64().unwrap_or(0);
                    let status = match subtype {
                        1 => "已发起",
                        3 => "已收款",
                        4 => "已退还",
                        _ => "其他",
                    };
                    let entry = transfers.entry(tid.clone()).or_insert_with(|| {
                        json!({
                            "transfer_id": tid,
                            "chat": chat.chat,
                            "username": chat.username,
                            "direction": if m.is_self { "out" } else { "in" },
                            "amount_yuan": ex["amount_yuan"],
                            "amount_text": ex["amount_text"],
                            "memo": ex["memo"],
                            "status": status,
                            "time": m.time,
                            "timestamp": m.timestamp,
                        })
                    });
                    if subtype == 3 || subtype == 4 {
                        entry["status"] = json!(status);
                    }
                }
                Some("hongbao") => {
                    hongbao.push(json!({
                        "chat": chat.chat,
                        "username": chat.username,
                        "direction": if m.is_self { "out" } else { "in" },
                        "title": ex["title"],
                        "time": m.time,
                        "timestamp": m.timestamp,
                    }));
                }
                _ => {}
            }
        }
    }

    let mut tx_list: Vec<Value> = transfers.into_values().collect();
    tx_list.sort_by_key(|v| std::cmp::Reverse(v["timestamp"].as_i64().unwrap_or(0)));
    let total_in: f64 = tx_list
        .iter()
        .filter(|v| v["direction"] == "in")
        .filter_map(|v| v["amount_yuan"].as_f64())
        .sum();
    let total_out: f64 = tx_list
        .iter()
        .filter(|v| v["direction"] == "out")
        .filter_map(|v| v["amount_yuan"].as_f64())
        .sum();

    json!({
        "schema": "wx-money/v1",
        "transfer_count": tx_list.len(),
        "hongbao_count": hongbao.len(),
        "total_in_yuan": (total_in * 100.0).round() / 100.0,
        "total_out_yuan": (total_out * 100.0).round() / 100.0,
        "transfers": tx_list,
        "hongbao": hongbao,
    })
}

fn analyze_extras_files(dataset: &BatchDataset) -> Value {
    let mut files = Vec::new();
    let mut by_ext: BTreeMap<String, (usize, u64)> = BTreeMap::new();
    let mut total_bytes = 0u64;

    for chat in &dataset.chats {
        for m in &chat.messages {
            let Some(ref ex) = m.extra else { continue };
            if ex["kind"].as_str() != Some("file") {
                continue;
            }
            let sz = ex["size_bytes"].as_u64().unwrap_or(0);
            let ext = ex["ext"].as_str().unwrap_or("unknown").to_ascii_lowercase();
            let entry = by_ext.entry(ext.clone()).or_insert((0, 0));
            entry.0 += 1;
            entry.1 = entry.1.saturating_add(sz);
            total_bytes = total_bytes.saturating_add(sz);
            files.push(json!({
                "chat": chat.chat,
                "username": chat.username,
                "sender": m.sender,
                "file_name": ex["file_name"],
                "ext": ext,
                "size_bytes": sz,
                "size_human": crate::storage::format_bytes(sz),
                "md5": ex["md5"],
                "local_id": m.local_id,
                "time": m.time,
                "timestamp": m.timestamp,
            }));
        }
    }
    files.sort_by_key(|v| std::cmp::Reverse(v["timestamp"].as_i64().unwrap_or(0)));
    let ext_summary: Vec<Value> = by_ext
        .into_iter()
        .map(|(ext, (cnt, sz))| {
            json!({ "ext": ext, "count": cnt, "bytes": sz, "human": crate::storage::format_bytes(sz) })
        })
        .collect();

    json!({
        "schema": "wx-files/v1",
        "count": files.len(),
        "total_bytes": total_bytes,
        "total_human": crate::storage::format_bytes(total_bytes),
        "by_ext": ext_summary,
        "files": files,
    })
}

fn analyze_extras_mini(dataset: &BatchDataset) -> Value {
    let mut apps: HashMap<String, usize> = HashMap::new();
    let mut items = Vec::new();

    for chat in &dataset.chats {
        for m in &chat.messages {
            let Some(ref ex) = m.extra else { continue };
            if ex["kind"].as_str() != Some("mini_program") {
                continue;
            }
            let app = ex["app_name"].as_str().unwrap_or("未知小程序").to_string();
            *apps.entry(app.clone()).or_insert(0) += 1;
            items.push(json!({
                "chat": chat.chat,
                "username": chat.username,
                "sender": m.sender,
                "app_name": app,
                "title": ex["title"],
                "app_id": ex["app_id"],
                "time": m.time,
                "timestamp": m.timestamp,
            }));
        }
    }
    let mut top_apps: Vec<Value> = apps
        .into_iter()
        .map(|(app, cnt)| json!({ "app_name": app, "count": cnt }))
        .collect();
    top_apps.sort_by_key(|v| std::cmp::Reverse(v["count"].as_u64().unwrap_or(0)));
    items.sort_by_key(|v| std::cmp::Reverse(v["timestamp"].as_i64().unwrap_or(0)));

    json!({
        "schema": "wx-mini/v1",
        "count": items.len(),
        "top_apps": top_apps,
        "items": items,
    })
}

// ─── Quantitative Annual / Window Report (`wx report`) ───────────────────────

pub fn analyze_report(dataset: &BatchDataset) -> Value {
    let mut heatmap = [[0u64; 24]; 7]; // weekday 0=Mon..6=Sun x hour 0..23
    let mut active_days: HashSet<i64> = HashSet::new();
    let mut night_owl_msgs = 0u64;
    let mut total_msgs = 0u64;
    let mut self_msgs = 0u64;
    let mut reply_latencies_sec: Vec<i64> = Vec::new();
    let mut reply_buckets = [0u64; 4]; // <1m, 1-5m, 5-30m, 30m-4h
    let mut sticker_counts: HashMap<String, u64> = HashMap::new();
    let mut chat_rankings: Vec<Value> = Vec::new();
    let mut lurked_groups: Vec<Value> = Vec::new();

    for chat in &dataset.chats {
        let mut c_self = 0u64;
        let mut c_other = 0u64;
        let mut prev_other_ts: Option<i64> = None;

        for m in &chat.messages {
            total_msgs += 1;
            if m.is_self {
                self_msgs += 1;
                c_self += 1;
                if let Some(ot) = prev_other_ts.take() {
                    let delta = m.timestamp - ot;
                    if delta > 0 && delta <= 4 * 3600 {
                        reply_latencies_sec.push(delta);
                        if delta < 60 {
                            reply_buckets[0] += 1;
                        } else if delta < 300 {
                            reply_buckets[1] += 1;
                        } else if delta < 1800 {
                            reply_buckets[2] += 1;
                        } else {
                            reply_buckets[3] += 1;
                        }
                    }
                }
                if let Some(ref ex) = m.extra {
                    if ex["kind"].as_str() == Some("sticker") {
                        if let Some(md5) = ex["md5"].as_str() {
                            *sticker_counts.entry(md5.to_string()).or_insert(0) += 1;
                        }
                    }
                }
            } else {
                c_other += 1;
                if !chat.is_group {
                    prev_other_ts = Some(m.timestamp);
                }
            }

            if let Some(dt) = Local.timestamp_opt(m.timestamp, 0).single() {
                let wd = dt.weekday().num_days_from_monday() as usize;
                let hr = dt.hour() as usize;
                heatmap[wd][hr] += 1;
                if hr < 5 {
                    night_owl_msgs += 1;
                }
                let day_ord = dt.date_naive().num_days_from_ce() as i64;
                active_days.insert(day_ord);
            }
        }

        let c_tot = c_self + c_other;
        if c_tot > 0 {
            chat_rankings.push(json!({
                "chat": chat.chat,
                "username": chat.username,
                "is_group": chat.is_group,
                "total": c_tot,
                "self_msgs": c_self,
                "other_msgs": c_other,
            }));
            if chat.is_group && c_tot >= 20 && (c_self as f64 / c_tot as f64) <= 0.05 {
                lurked_groups.push(json!({
                    "chat": chat.chat,
                    "username": chat.username,
                    "total": c_tot,
                    "self_msgs": c_self,
                    "speak_ratio": ((c_self as f64 / c_tot as f64) * 1000.0).round() / 1000.0,
                }));
            }
        }
    }

    // Longest consecutive active-day streak
    let mut sorted_days: Vec<i64> = active_days.into_iter().collect();
    sorted_days.sort_unstable();
    let mut best_streak = 0usize;
    let mut cur_streak = 0usize;
    let mut prev_day: Option<i64> = None;
    for d in &sorted_days {
        if prev_day == Some(d - 1) {
            cur_streak += 1;
        } else {
            cur_streak = 1;
        }
        best_streak = best_streak.max(cur_streak);
        prev_day = Some(*d);
    }

    reply_latencies_sec.sort_unstable();
    let reply_median = if reply_latencies_sec.is_empty() {
        None
    } else {
        Some(reply_latencies_sec[reply_latencies_sec.len() / 2])
    };
    let reply_avg = if reply_latencies_sec.is_empty() {
        None
    } else {
        Some(reply_latencies_sec.iter().sum::<i64>() / reply_latencies_sec.len() as i64)
    };

    chat_rankings.sort_by_key(|v| std::cmp::Reverse(v["total"].as_u64().unwrap_or(0)));
    chat_rankings.truncate(20);
    lurked_groups.sort_by_key(|v| std::cmp::Reverse(v["total"].as_u64().unwrap_or(0)));
    lurked_groups.truncate(15);

    let mut top_stickers: Vec<Value> = sticker_counts
        .into_iter()
        .map(|(md5, count)| json!({ "md5": md5, "count": count }))
        .collect();
    top_stickers.sort_by_key(|v| std::cmp::Reverse(v["count"].as_u64().unwrap_or(0)));
    top_stickers.truncate(10);

    let night_owl_ratio = if total_msgs == 0 {
        0.0
    } else {
        ((night_owl_msgs as f64 / total_msgs as f64) * 1000.0).round() / 10.0
    };

    json!({
        "schema": "wx-report/v1",
        "chats_analyzed": dataset.chats.len(),
        "total_messages": total_msgs,
        "self_messages": self_msgs,
        "other_messages": total_msgs.saturating_sub(self_msgs),
        "active_days": sorted_days.len(),
        "longest_streak_days": best_streak,
        "night_owl_messages": night_owl_msgs,
        "night_owl_pct": night_owl_ratio,
        "reply_time": {
            "samples": reply_latencies_sec.len(),
            "median_sec": reply_median,
            "avg_sec": reply_avg,
            "buckets": {
                "lt_1m": reply_buckets[0],
                "1m_to_5m": reply_buckets[1],
                "5m_to_30m": reply_buckets[2],
                "30m_to_4h": reply_buckets[3],
            }
        },
        "heatmap_7x24": heatmap,
        "top_chats": chat_rankings,
        "top_lurked_groups": lurked_groups,
        "top_sent_stickers": top_stickers,
    })
}

fn truncate_chars(s: &str, max: usize) -> String {
    let mut out: String = s.chars().take(max).collect();
    if s.chars().count() > max {
        out.push('…');
    }
    out
}

fn fmt_ts(ts: i64) -> String {
    Local
        .timestamp_opt(ts, 0)
        .single()
        .map(|d| d.format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|| ts.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_msg(ts: i64, sender: &str, is_self: bool, content: &str) -> ChatMessage {
        ChatMessage {
            local_id: ts,
            timestamp: ts,
            time: fmt_ts(ts),
            sender: sender.into(),
            sender_username: sender.into(),
            is_self,
            type_code: 1,
            type_id: "text".into(),
            appmsg_type: None,
            content: content.into(),
            url: None,
            extra: None,
        }
    }

    #[test]
    fn canonicalize_url_normalizes_twitter_and_strips_tracking() {
        let u = canonicalize_url(
            "http://www.twitter.com/jackwener/status/123?utm_source=wechat&s=20&foo=bar#rd",
        )
        .unwrap();
        assert_eq!(u, "https://x.com/jackwener/status/123?foo=bar");
        assert!(canonicalize_url("https://mmbiz.qpic.cn/img/123.jpg").is_none());
    }

    #[test]
    fn group_digest_filters_noise_excludes_recaps_and_splits_threads() {
        let base = 1_766_300_000i64;
        let ds = BatchDataset {
            owner_wxid: "wxid_me".into(),
            chats: vec![ChatDataset {
                chat: "Rust 核心群".into(),
                username: "1001@chatroom".into(),
                chat_type: "group".into(),
                is_group: true,
                messages: vec![
                    mk_msg(base, "Alice", false, "收到"),
                    mk_msg(base + 10, "Bot", false, "群聊日报\n1. 今日讨论了 Rust MCP 与数据库优化的完整方案，详情见链接和会议记录，这是自动生成的长摘要文本超过八十字用来测试反递归过滤逻辑防止总结套娃。"),
                    mk_msg(base + 20, "Bob", false, "我们的 Rust MCP 服务器上线排期定在周五，谁来评审 PR？ https://github.com/example/repo?utm_source=wx"),
                    mk_msg(base + 60, "Carol", false, "我可以负责评审 MCP 协议层和 SQLCipher 测试"),
                    // 60 minutes later -> new thread
                    mk_msg(base + 3700, "Dave", false, "顺便问下 DeepSeek 新模型推理速度提升多少？"),
                ],
                ..Default::default()
            }],
        };

        let digest = analyze_groups(&ds, &GroupDigestOpts::default());
        assert_eq!(digest["coverage"]["recaps_excluded"], 1);
        let threads = digest["groups"][0]["threads"].as_array().unwrap();
        assert_eq!(threads.len(), 2);
        assert_eq!(digest["groups"][0]["promoted_project_group"], true);
        assert_eq!(digest["link_radar"]["total_unique_links"], 1);
    }

    #[test]
    fn promise_tracker_does_not_close_on_partner_ack_alone() {
        let base = 1_766_300_000i64;
        let ds = BatchDataset {
            owner_wxid: "wxid_me".into(),
            chats: vec![ChatDataset {
                chat: "张三".into(),
                username: "wxid_zhang".into(),
                chat_type: "private".into(),
                is_group: false,
                messages: vec![
                    mk_msg(base, "张三", false, "文档什么时候能发我？"),
                    mk_msg(base + 60, "我", true, "明天给你整理好发你"),
                    mk_msg(base + 120, "张三", false, "好的"),
                ],
                ..Default::default()
            }],
        };

        let res = analyze_contacts_and_promises(&ds, base + 86400);
        assert_eq!(res["open_promise_count"], 1);
        assert_eq!(res["queue"][0]["state"], "待兑现");
    }

    #[test]
    fn report_and_style_and_money_extras_compute_accurately() {
        let base = 1_766_300_000i64;
        let mut m_tx1 = mk_msg(base + 100, "我", true, "[转账]");
        m_tx1.type_code = 49;
        m_tx1.appmsg_type = Some(2000);
        m_tx1.extra = Some(json!({"kind":"transfer","transfer_id":"t1","amount_yuan":50.0,"amount_text":"￥50.00","pay_subtype":1,"memo":"咖啡"}));
        let mut m_tx2 = m_tx1.clone();
        m_tx2.timestamp = base + 120;
        m_tx2.extra = Some(json!({"kind":"transfer","transfer_id":"t1","amount_yuan":50.0,"amount_text":"￥50.00","pay_subtype":3,"memo":"咖啡"}));

        let ds = BatchDataset {
            owner_wxid: "wxid_me".into(),
            chats: vec![ChatDataset {
                chat: "李四".into(),
                username: "wxid_li".into(),
                chat_type: "private".into(),
                is_group: false,
                messages: vec![
                    mk_msg(base, "李四", false, "在吗"),
                    mk_msg(base + 45, "我", true, "在啊"),
                    mk_msg(base + 50, "我", true, "啥事"),
                    m_tx1,
                    m_tx2,
                ],
                ..Default::default()
            }],
        };

        let rep = analyze_report(&ds);
        assert_eq!(rep["total_messages"], 5);
        assert_eq!(rep["reply_time"]["samples"], 1);
        assert_eq!(rep["reply_time"]["median_sec"], 45);
        assert_eq!(rep["reply_time"]["buckets"]["lt_1m"], 1);

        let money = analyze_extras(&ds, "money");
        // Merged by transfer_id -> 1 unique transfer with status "已收款"
        assert_eq!(money["transfer_count"], 1);
        assert_eq!(money["transfers"][0]["status"], "已收款");
        assert_eq!(money["total_out_yuan"], 50.0);

        let style = analyze_style(&ds, None);
        assert_eq!(style["global"]["sample_count"], 2);
        assert_eq!(style["global"]["pct_le20"], 100.0);
    }

    #[test]
    fn relations_awaiting_bonds_reactivation_and_leads_work() {
        let now = 1_766_300_000i64;
        let old = now - 40 * 86400;
        let ds = BatchDataset {
            owner_wxid: "wxid_me".into(),
            chats: vec![
                ChatDataset {
                    chat: "商务王总".into(),
                    username: "wxid_wang".into(),
                    chat_type: "private".into(),
                    is_group: false,
                    messages: vec![
                        mk_msg(now - 20 * 86400, "商务王总", false, "这个产品报价多少钱？想采购合作"),
                        mk_msg(now - 19 * 86400, "我", true, "我发你报价单"),
                        mk_msg(now - 18 * 86400, "商务王总", false, "节后再聊，下个月再定"),
                    ],
                    ..Default::default()
                },
                ChatDataset {
                    chat: "老朋友".into(),
                    username: "wxid_old".into(),
                    chat_type: "private".into(),
                    is_group: false,
                    messages: (0..25)
                        .map(|i| mk_msg(old - i * 3600, "老朋友", i % 2 == 0, "最近怎么样？"))
                        .collect(),
                    ..Default::default()
                },
            ],
        };

        let awaiting = analyze_awaiting(&ds, now);
        assert!(awaiting["count"].as_u64().unwrap() >= 1);

        let bonds = analyze_bonds(&ds, now);
        assert_eq!(bonds["cooling"].as_array().unwrap().len(), 1);
        assert_eq!(bonds["cooling"][0]["chat"], "老朋友");

        let react = analyze_reactivation(&ds, now);
        assert!(react["candidates"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["chat"] == "商务王总" && c["category"] == "defer"));

        let leads = analyze_leads(&ds);
        assert_eq!(leads["count"], 1);
        assert_eq!(leads["leads"][0]["followup_state"], "我回过");
    }
}
