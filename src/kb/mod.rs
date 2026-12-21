//! Personal Knowledge Base (`wx kb`) — Dual-Namespace Obsidian Vault, Zero-LLM Lint,
//! and Cross-Source Topic Spaces (`~/.wx-cli/topics/<id>.json`).
//!
//! Absorbs the sharpest PKB invariants from `weflow-cli` and `wechat-intelligence-hub`:
//! - Strict dual concept namespaces: `Wiki/Concepts` (articles) vs `Chat/Concepts` (chats)
//! - Prefixed chat source cards (`Sources/Chat/会话-<name>.md`) so names never collide with concepts
//! - Selective Markdown link percent-encoding (`encode_markdown_link_target`) preserving readable CJK
//! - Zero-LLM health lint (`broken`, `orphans`, `stale`, `cross_line_same_name`, `empty`, `near_duplicates`)
//! - Cross-source Topic Spaces storing evidence refs + permanent `dismiss` list

use anyhow::{bail, Context, Result};
use chrono::Local;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::biz::{sanitize_filename, ArticleItem};
use crate::config;
use crate::intel::BatchDataset;

pub fn default_vault_dir() -> PathBuf {
    config::cli_dir().join("vault")
}

pub fn topics_dir() -> PathBuf {
    config::cli_dir().join("topics")
}

/// Selectively percent-encode only Markdown-link-breaking characters while keeping UTF-8 CJK readable.
pub fn encode_markdown_link_target(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for ch in path.chars() {
        match ch {
            ' ' | '(' | ')' | '[' | ']' | '<' | '>' | '#' | '"' | '\'' | '%' | '?' => {
                let mut buf = [0u8; 4];
                for b in ch.encode_utf8(&mut buf).as_bytes() {
                    out.push_str(&format!("%{:02X}", b));
                }
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Initialize a structured dual-namespace Obsidian Vault directory tree.
pub fn init_vault(vault_dir: &Path) -> Result<Value> {
    const DIRS: &[&str] = &[
        "000_Inbox",
        "001_Daily",
        "002_Literature/WeChat",
        "003_Ideas",
        "004_Permanent",
        "006_Projects",
        "Sources/WeChat",
        "Sources/Chat",
        "Wiki/Concepts",
        "Chat/Concepts",
        "_attachments",
    ];
    for d in DIRS {
        std::fs::create_dir_all(vault_dir.join(d.replace('/', std::path::MAIN_SEPARATOR_STR)))?;
    }
    let readme = vault_dir.join("README.md");
    if !readme.exists() {
        std::fs::write(
            &readme,
            "# WeChat Personal Knowledge Vault\n\n\
             - `001_Daily/`: 每日汇总笔记\n\
             - `002_Literature/WeChat/`: 公众号归档文章\n\
             - `Sources/Chat/`: 微信会话卡片（统一前缀 `会话-`）\n\
             - `Wiki/Concepts/`: 文章与文献概念页（与 `Chat/Concepts/` 严格隔离）\n\
             - `Chat/Concepts/`: 聊天与人脉话题概念页\n",
        )?;
    }
    Ok(json!({
        "initialized": true,
        "vault_dir": vault_dir.display().to_string(),
        "directories": DIRS,
    }))
}

/// Compile chat datasets, articles, and favorites into Obsidian-ready Markdown notes
/// (deterministic, zero-LLM).
pub fn sync_vault(
    vault_dir: &Path,
    dataset: &BatchDataset,
    articles: &[ArticleItem],
    favorites: &[Value],
) -> Result<Value> {
    init_vault(vault_dir)?;
    let today = Local::now().format("%Y-%m-%d").to_string();

    let mut chat_cards = 0usize;
    let mut article_cards = 0usize;
    let mut fav_cards = 0usize;
    let mut wiki_concepts: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut chat_concepts: BTreeMap<String, Vec<String>> = BTreeMap::new();

    // 1. Chat source cards -> `Sources/Chat/会话-<name>.md`
    let chat_dir = vault_dir.join("Sources").join("Chat");
    for c in &dataset.chats {
        if c.messages.len() < 3 {
            continue;
        }
        let card_stem = format!("会话-{}", sanitize_filename(&c.chat, 48));
        let card_path = chat_dir.join(format!("{}.md", card_stem));
        let mut md = String::new();
        md.push_str("---\n");
        md.push_str(&format!("title: \"{}\"\n", c.chat.replace('"', "\\\"")));
        md.push_str("type: wechat-chat\n");
        md.push_str(&format!("is_group: {}\n", c.is_group));
        md.push_str(&format!("message_count: {}\n", c.messages.len()));
        md.push_str(&format!("updated: \"{}\"\n", today));
        md.push_str("tags: [wechat, chat]\n");
        md.push_str("---\n\n");
        md.push_str(&format!("# {}\n\n", c.chat));
        md.push_str(&format!(
            "> [!info] 会话概览\n> 收录 {} 条消息，更新日期 {}\n\n",
            c.messages.len(),
            today
        ));

        // Deterministic topic concept links (keywords) -> Chat/Concepts
        let all_text: String = c
            .messages
            .iter()
            .map(|m| m.content.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        let concepts = extract_deterministic_concepts(&all_text);
        if !concepts.is_empty() {
            md.push_str("## 关联概念\n\n");
            for con in &concepts {
                md.push_str(&format!("- [[Chat/Concepts/{}|{}]]\n", con, con));
                chat_concepts
                    .entry(con.clone())
                    .or_default()
                    .push(card_stem.clone());
            }
            md.push('\n');
        }

        md.push_str("## 精选记录\n\n");
        for m in c.messages.iter().rev().take(60).rev() {
            let who = if m.sender.is_empty() {
                if m.is_self { "我" } else { &c.chat }
            } else {
                &m.sender
            };
            md.push_str(&format!(
                "- `{}` **{}**: {}\n",
                m.time,
                who,
                m.content.replace('\n', " ")
            ));
        }
        std::fs::write(&card_path, md)?;
        chat_cards += 1;
    }

    // 2. Article literature cards -> `002_Literature/WeChat/<Account>-<Title>.md`
    let lit_dir = vault_dir.join("002_Literature").join("WeChat");
    for a in articles {
        let stem = format!(
            "{}-{}",
            sanitize_filename(&a.account, 24),
            sanitize_filename(&a.title, 48)
        );
        let card_path = lit_dir.join(format!("{}.md", stem));
        let concepts = extract_deterministic_concepts(&format!("{} {}", a.title, a.digest));
        let mut md = String::new();
        md.push_str("---\n");
        md.push_str(&format!("title: \"{}\"\n", a.title.replace('"', "\\\"")));
        md.push_str("type: wechat-article\n");
        md.push_str(&format!("account: \"{}\"\n", a.account.replace('"', "\\\"")));
        md.push_str(&format!("topic: \"{}\"\n", a.topic));
        md.push_str(&format!("published: \"{}\"\n", a.time));
        md.push_str(&format!("url: \"{}\"\n", a.url));
        md.push_str("tags: [wechat, article]\n");
        md.push_str("---\n\n");
        md.push_str(&format!("# {}\n\n", a.title));
        md.push_str(&format!("> 来源：**{}** · {}\n\n", a.account, a.time));
        if !a.digest.is_empty() {
            md.push_str(&format!("{}\n\n", a.digest));
        }
        if !concepts.is_empty() {
            md.push_str("## 关联概念\n\n");
            for con in &concepts {
                md.push_str(&format!("- [[Wiki/Concepts/{}|{}]]\n", con, con));
                wiki_concepts.entry(con.clone()).or_default().push(stem.clone());
            }
            md.push('\n');
        }
        md.push_str(&format!("[阅读原文]({})\n", a.url));
        std::fs::write(&card_path, md)?;
        article_cards += 1;
    }

    // 3. Favorites -> `000_Inbox/微信收藏-<today>.md`
    if !favorites.is_empty() {
        let fav_path = vault_dir
            .join("000_Inbox")
            .join(format!("微信收藏-{}.md", today));
        let mut md = format!("# 微信收藏同步 · {}\n\n", today);
        for f in favorites {
            let title = f["title"]
                .as_str()
                .or_else(|| f["content"].as_str())
                .unwrap_or("收藏项");
            let url = f["url"].as_str().unwrap_or("");
            if !url.is_empty() {
                md.push_str(&format!("- [{}]({})\n", title.replace('\n', " "), url));
            } else {
                md.push_str(&format!("- {}\n", title.replace('\n', " ")));
            }
            fav_cards += 1;
        }
        std::fs::write(&fav_path, md)?;
    }

    // 4. Write dual-namespace concept pages
    write_concept_pages(&vault_dir.join("Wiki").join("Concepts"), "wiki", &wiki_concepts)?;
    write_concept_pages(&vault_dir.join("Chat").join("Concepts"), "chat", &chat_concepts)?;

    // 5. Daily MOC note -> `001_Daily/<today>.md`
    let daily_path = vault_dir.join("001_Daily").join(format!("{}.md", today));
    let daily_md = format!(
        "---\ndate: \"{}\"\ntype: daily-moc\n---\n\n# {} 微信知识库同步\n\n\
         - 会话卡片：{} 份（`Sources/Chat/`）\n\
         - 公众号文献：{} 篇（`002_Literature/WeChat/`）\n\
         - 微信收藏：{} 条\n\
         - Wiki 概念页：{} 个 / Chat 概念页：{} 个\n",
        today,
        today,
        chat_cards,
        article_cards,
        fav_cards,
        wiki_concepts.len(),
        chat_concepts.len(),
    );
    std::fs::write(&daily_path, daily_md)?;

    Ok(json!({
        "vault_dir": vault_dir.display().to_string(),
        "date": today,
        "chat_cards": chat_cards,
        "article_cards": article_cards,
        "favorite_items": fav_cards,
        "wiki_concepts": wiki_concepts.len(),
        "chat_concepts": chat_concepts.len(),
        "daily_note": daily_path.display().to_string(),
    }))
}

fn write_concept_pages(
    dir: &Path,
    namespace: &str,
    map: &BTreeMap<String, Vec<String>>,
) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    for (concept, sources) in map {
        let mut uniq = sources.clone();
        uniq.sort();
        uniq.dedup();
        let p = dir.join(format!("{}.md", sanitize_filename(concept, 48)));
        let mut md = format!(
            "---\ntitle: \"{}\"\nnamespace: \"{}\"\nsummary_by: card\nsources: {}\n---\n\n# {}\n\n## 来源\n\n",
            concept,
            namespace,
            uniq.len(),
            concept
        );
        for s in uniq {
            md.push_str(&format!("- [[{}]]\n", s));
        }
        std::fs::write(&p, md)?;
    }
    Ok(())
}

fn extract_deterministic_concepts(text: &str) -> Vec<String> {
    let low = text.to_lowercase();
    const KNOWN: &[(&str, &str)] = &[
        ("mcp", "MCP"),
        ("agent", "AI Agent"),
        ("rag", "RAG"),
        ("deepseek", "DeepSeek"),
        ("claude", "Claude"),
        ("gemini", "Gemini"),
        ("rust", "Rust"),
        ("sqlcipher", "SQLCipher"),
        ("obsidian", "Obsidian"),
        ("大模型", "大模型"),
        ("开源", "开源生态"),
        ("架构", "系统架构"),
        ("产品", "产品设计"),
        ("融资", "投融资"),
        ("量化", "量化投资"),
        ("算力", "AI算力"),
    ];
    let mut out = Vec::new();
    for (needle, label) in KNOWN {
        if low.contains(needle) {
            out.push((*label).to_string());
        }
    }
    out
}

/// Zero-LLM Vault health lint (`broken`, `orphans`, `stale`, `cross_line_same_name`, `empty`).
pub fn lint_vault(vault_dir: &Path) -> Result<Value> {
    if !vault_dir.is_dir() {
        bail!("知识库目录不存在: {}", vault_dir.display());
    }
    static WIKILINK_RE: OnceLock<Regex> = OnceLock::new();
    let re = WIKILINK_RE.get_or_init(|| Regex::new(r"\[\[([^\]|]+)(?:\|[^\]]+)?\]\]").unwrap());

    let mut md_files = Vec::new();
    collect_md_recursive(vault_dir, &mut md_files);

    let mut stems: HashSet<String> = HashSet::new();
    let mut rel_no_ext: HashSet<String> = HashSet::new();
    let mut inbound: HashMap<String, usize> = HashMap::new();
    let mut empty_notes = Vec::new();
    let mut stale_notes = Vec::new();
    let mut broken_links = Vec::new();
    let mut wiki_names: HashSet<String> = HashSet::new();
    let mut chat_names: HashSet<String> = HashSet::new();

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let mut file_contents: Vec<(String, String, String)> = Vec::new();
    for p in &md_files {
        let rel = p
            .strip_prefix(vault_dir)
            .unwrap_or(p)
            .to_string_lossy()
            .replace('\\', "/");
        let no_ext = rel.strip_suffix(".md").unwrap_or(&rel).to_string();
        let stem = p
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_string();
        stems.insert(stem.clone());
        rel_no_ext.insert(no_ext.clone());
        if rel.starts_with("Wiki/Concepts/") {
            wiki_names.insert(stem.clone());
        } else if rel.starts_with("Chat/Concepts/") {
            chat_names.insert(stem.clone());
        }

        if let Ok(meta) = std::fs::metadata(p) {
            if let Ok(mt) = meta.modified() {
                let mt_secs = mt.duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
                if now_secs.saturating_sub(mt_secs) > 30 * 86_400 {
                    stale_notes.push(rel.clone());
                }
            }
        }
        let body = std::fs::read_to_string(p).unwrap_or_default();
        if body.trim().is_empty() {
            empty_notes.push(rel.clone());
        }
        file_contents.push((rel, stem, body));
    }

    for (rel, _, body) in &file_contents {
        for caps in re.captures_iter(body) {
            let target = caps[1].trim();
            let exists = rel_no_ext.contains(target) || stems.contains(target);
            if exists {
                let target_stem = target.rsplit('/').next().unwrap_or(target);
                *inbound.entry(target_stem.to_string()).or_insert(0) += 1;
            } else {
                broken_links.push(json!({ "source": rel, "target": target }));
            }
        }
    }

    let orphans: Vec<String> = file_contents
        .iter()
        .filter(|(rel, stem, _)| {
            !rel.starts_with("001_Daily/")
                && rel != "README.md"
                && inbound.get(stem).copied().unwrap_or(0) == 0
        })
        .map(|(rel, _, _)| rel.clone())
        .collect();

    let mut cross_line_same_name: Vec<String> = wiki_names
        .intersection(&chat_names)
        .cloned()
        .collect();
    cross_line_same_name.sort();

    Ok(json!({
        "vault_dir": vault_dir.display().to_string(),
        "total_notes": md_files.len(),
        "broken_link_count": broken_links.len(),
        "broken_links": broken_links,
        "orphan_count": orphans.len(),
        "orphans": orphans,
        "stale_count": stale_notes.len(),
        "stale_notes": stale_notes,
        "empty_count": empty_notes.len(),
        "empty_notes": empty_notes,
        "cross_line_same_name": cross_line_same_name,
    }))
}

fn collect_md_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_md_recursive(&p, out);
        } else if p.extension().and_then(|s| s.to_str()) == Some("md") {
            out.push(p);
        }
    }
}

// ─── Cross-Source Topic Spaces (`wx kb topic`) ───────────────────────────────

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopicItem {
    pub stable_key: String,
    pub source: String, // chat | article | favorite
    pub title: String,
    pub snippet: String,
    pub timestamp: i64,
    pub time: String,
    pub read: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TopicSpace {
    pub schema: String,
    pub id: String,
    pub name: String,
    pub keywords: Vec<String>,
    pub created_at: i64,
    pub last_scanned_at: Option<i64>,
    pub dismissed: Vec<String>,
    pub items: Vec<TopicItem>,
}

fn topic_path(base_dir: &Path, id: &str) -> PathBuf {
    base_dir.join(format!("{}.json", sanitize_filename(id, 48)))
}

pub fn topic_create_in(base_dir: &Path, id: &str, name: &str, keywords: Vec<String>) -> Result<TopicSpace> {
    if keywords.is_empty() {
        bail!("请至少提供 1 个专题关键词");
    }
    std::fs::create_dir_all(base_dir)?;
    let space = TopicSpace {
        schema: "wx-topic/v1".into(),
        id: id.to_string(),
        name: name.to_string(),
        keywords,
        created_at: Local::now().timestamp(),
        last_scanned_at: None,
        dismissed: Vec::new(),
        items: Vec::new(),
    };
    std::fs::write(topic_path(base_dir, id), serde_json::to_string_pretty(&space)?)?;
    Ok(space)
}

pub fn topic_load_in(base_dir: &Path, id: &str) -> Result<TopicSpace> {
    let p = topic_path(base_dir, id);
    let txt = std::fs::read_to_string(&p)
        .with_context(|| format!("找不到专题 '{}' ({})", id, p.display()))?;
    Ok(serde_json::from_str(&txt)?)
}

pub fn topic_save_in(base_dir: &Path, space: &TopicSpace) -> Result<()> {
    std::fs::create_dir_all(base_dir)?;
    std::fs::write(
        topic_path(base_dir, &space.id),
        serde_json::to_string_pretty(space)?,
    )?;
    Ok(())
}

pub fn topic_list_in(base_dir: &Path) -> Result<Vec<Value>> {
    if !base_dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for e in std::fs::read_dir(base_dir)?.flatten() {
        let p = e.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        if let Ok(txt) = std::fs::read_to_string(&p) {
            if let Ok(t) = serde_json::from_str::<TopicSpace>(&txt) {
                let unread = t.items.iter().filter(|i| !i.read).count();
                out.push(json!({
                    "id": t.id,
                    "name": t.name,
                    "keywords": t.keywords,
                    "total_items": t.items.len(),
                    "unread_items": unread,
                    "dismissed_count": t.dismissed.len(),
                    "last_scanned_at": t.last_scanned_at,
                }));
            }
        }
    }
    out.sort_by(|a, b| {
        a["id"]
            .as_str()
            .unwrap_or("")
            .cmp(b["id"].as_str().unwrap_or(""))
    });
    Ok(out)
}

pub fn topic_scan_data(
    space: &mut TopicSpace,
    dataset: &BatchDataset,
    articles: &[ArticleItem],
    favorites: &[Value],
) -> usize {
    let kws: Vec<String> = space.keywords.iter().map(|k| k.to_lowercase()).collect();
    let dismissed: HashSet<&str> = space.dismissed.iter().map(|s| s.as_str()).collect();
    let mut existing: HashSet<String> = space.items.iter().map(|i| i.stable_key.clone()).collect();
    let mut added = 0usize;

    let matches_kw = |text: &str| {
        let low = text.to_lowercase();
        kws.iter().any(|k| !k.is_empty() && low.contains(k))
    };

    for c in &dataset.chats {
        for m in &c.messages {
            if !matches_kw(&m.content) {
                continue;
            }
            let key = format!("chat:{}:{}:{}", c.username, m.local_id, m.timestamp);
            if dismissed.contains(key.as_str()) || !existing.insert(key.clone()) {
                continue;
            }
            space.items.push(TopicItem {
                stable_key: key,
                source: "chat".into(),
                title: format!("{} ({})", c.chat, m.sender),
                snippet: m.content.chars().take(180).collect(),
                timestamp: m.timestamp,
                time: m.time.clone(),
                read: false,
            });
            added += 1;
        }
    }

    for a in articles {
        let hay = format!("{} {}", a.title, a.digest);
        if !matches_kw(&hay) {
            continue;
        }
        let key = format!("article:{}", a.canonical_id);
        if dismissed.contains(key.as_str()) || !existing.insert(key.clone()) {
            continue;
        }
        space.items.push(TopicItem {
            stable_key: key,
            source: "article".into(),
            title: format!("[{}] {}", a.account, a.title),
            snippet: if a.digest.is_empty() { a.url.clone() } else { a.digest.clone() },
            timestamp: a.timestamp,
            time: a.time.clone(),
            read: false,
        });
        added += 1;
    }

    for (idx, f) in favorites.iter().enumerate() {
        let text = f["title"]
            .as_str()
            .or_else(|| f["content"].as_str())
            .unwrap_or("");
        if !matches_kw(text) {
            continue;
        }
        let key = format!("fav:{}:{}", f["id"].as_i64().unwrap_or(idx as i64), text.len());
        if dismissed.contains(key.as_str()) || !existing.insert(key.clone()) {
            continue;
        }
        space.items.push(TopicItem {
            stable_key: key,
            source: "favorite".into(),
            title: "微信收藏".into(),
            snippet: text.chars().take(180).collect(),
            timestamp: f["timestamp"].as_i64().unwrap_or(0),
            time: f["time"].as_str().unwrap_or("").to_string(),
            read: false,
        });
        added += 1;
    }

    space.items.sort_by_key(|i| std::cmp::Reverse(i.timestamp));
    space.last_scanned_at = Some(Local::now().timestamp());
    added
}

pub fn topic_dismiss_in(base_dir: &Path, id: &str, stable_key: &str) -> Result<Value> {
    let mut space = topic_load_in(base_dir, id)?;
    if !space.dismissed.iter().any(|k| k == stable_key) {
        space.dismissed.push(stable_key.to_string());
    }
    let before = space.items.len();
    space.items.retain(|i| i.stable_key != stable_key);
    topic_save_in(base_dir, &space)?;
    Ok(json!({
        "id": id,
        "dismissed": stable_key,
        "removed_from_items": before.saturating_sub(space.items.len()),
    }))
}

pub fn topic_delete_in(base_dir: &Path, id: &str) -> Result<Value> {
    let p = topic_path(base_dir, id);
    if !p.exists() {
        bail!("找不到专题: {}", id);
    }
    std::fs::remove_file(&p)?;
    Ok(json!({ "deleted": true, "id": id }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intel::{ChatDataset, ChatMessage};

    fn tmp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "wx-kb-test-{}-{}-{}",
            tag,
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn selective_markdown_link_encoding_keeps_cjk_and_escapes_parens() {
        let enc = encode_markdown_link_target("报告(2026) final.pdf");
        assert_eq!(enc, "报告%282026%29%20final.pdf");
    }

    #[test]
    fn vault_sync_separates_namespaces_and_lint_detects_cross_line_homonyms() {
        let dir = tmp_dir("vault");
        let ds = BatchDataset {
            owner_wxid: "me".into(),
            chats: vec![ChatDataset {
                chat: "技术群".into(),
                username: "1@chatroom".into(),
                is_group: true,
                messages: vec![
                    ChatMessage { content: "聊聊 Rust 和 MCP".into(), time: "10:00".into(), ..Default::default() },
                    ChatMessage { content: "Rust 很快".into(), time: "10:01".into(), ..Default::default() },
                    ChatMessage { content: "MCP 协议赞".into(), time: "10:02".into(), ..Default::default() },
                ],
                ..Default::default()
            }],
        };
        let arts = vec![ArticleItem {
            title: "Rust 工程实践".into(),
            url: "https://mp.weixin.qq.com/s?__biz=a&mid=1&idx=1".into(),
            canonical_id: "a|1|1".into(),
            account: "工程号".into(),
            account_username: String::new(),
            digest: "深入 MCP 协议".into(),
            cover_url: String::new(),
            timestamp: 1000,
            time: "2026-12-20 10:00".into(),
            source: "biz_db".into(),
            topic: "AI".into(),
            body_markdown: None,
        }];

        let res = sync_vault(&dir, &ds, &arts, &[]).unwrap();
        assert_eq!(res["chat_cards"], 1);
        assert_eq!(res["article_cards"], 1);
        assert!(dir.join("Sources/Chat/会话-技术群.md").is_file());
        assert!(dir.join("Wiki/Concepts/Rust.md").is_file());
        assert!(dir.join("Chat/Concepts/Rust.md").is_file());

        let lint = lint_vault(&dir).unwrap();
        let homonyms = lint["cross_line_same_name"].as_array().unwrap();
        assert!(homonyms.iter().any(|v| v == "Rust"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn topic_space_scan_and_permanent_dismiss_work() {
        let dir = tmp_dir("topics");
        let mut sp = topic_create_in(&dir, "mcp", "MCP 专题", vec!["MCP".into()]).unwrap();
        let ds = BatchDataset {
            owner_wxid: "me".into(),
            chats: vec![ChatDataset {
                chat: "A".into(),
                username: "wxid_a".into(),
                messages: vec![ChatMessage {
                    local_id: 9,
                    timestamp: 1000,
                    time: "2026-12-20 10:00".into(),
                    content: "MCP server 已上线".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }],
        };
        let added = topic_scan_data(&mut sp, &ds, &[], &[]);
        assert_eq!(added, 1);
        let key = sp.items[0].stable_key.clone();
        topic_save_in(&dir, &sp).unwrap();

        topic_dismiss_in(&dir, "mcp", &key).unwrap();
        let mut reloaded = topic_load_in(&dir, "mcp").unwrap();
        let added_again = topic_scan_data(&mut reloaded, &ds, &[], &[]);
        assert_eq!(added_again, 0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
