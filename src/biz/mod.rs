//! Official Account (公众号) content curation engine (`wx articles` / enhanced `wx biz-articles`).
//!
//! Absorbs `weflow-cli`'s best Official Account engineering ideas in pure Rust:
//! - Multi-source ingestion: `biz_message_*.db` (via daemon) + read-only WeChat embedded Chromium
//!   `History` (WebKit 1601-01-01 µs epoch) + RSS / Atom / OPML feeds + protocol-neutral JSON
//! - Canonical `__biz|mid|idx` deduplication & 7-day rolling median low-volume anomaly detection
//! - SSRF-hardened full-article fetcher (`https://mp.weixin.qq.com` host allowlist, max 3 hops,
//!   gzip + mobile MicroMessenger UA, content-addressed cache, honest anti-bot detection)
//! - Clean HTML -> Markdown extraction (`js_content` / `rich_media_content`, `data-src` rewrite)
//! - Deterministic 6-topic categorization (`AI`/`学术`/`投资`/`产品`/`文学`/`新闻`),
//!   grouped daily Markdown archive + incremental `.articles.json` merge + offline HTML import + archive search

use anyhow::{bail, Context, Result};
use chrono::{Local, TimeZone};
use regex::Regex;
use roxmltree::Document;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use crate::config;
use crate::daemon::query::canonical_biz_article_id;

const WEBKIT_EPOCH_OFFSET_SECS: i64 = 11_644_473_600;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArticleItem {
    pub title: String,
    pub url: String,
    pub canonical_id: String,
    pub account: String,
    #[serde(default)]
    pub account_username: String,
    #[serde(default)]
    pub digest: String,
    #[serde(default)]
    pub cover_url: String,
    pub timestamp: i64,
    pub time: String,
    #[serde(default = "default_source_db")]
    pub source: String,
    #[serde(default)]
    pub topic: String,
    #[serde(default)]
    pub body_markdown: Option<String>,
}

fn default_source_db() -> String {
    "biz_db".to_string()
}

pub fn articles_cache_dir() -> PathBuf {
    config::cli_dir().join("cache").join("articles")
}

/// Strict SSRF validation for WeChat Official Account article fetches:
/// only allows `https://mp.weixin.qq.com/...` or `http://mp.weixin.qq.com/...` (no userinfo, control chars, or other hosts).
pub fn validate_mp_article_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("文章 URL 包含非法空白或控制字符");
    }
    let rest = if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else {
        bail!("仅允许抓取 http(s)://mp.weixin.qq.com 链接，拒绝: {}", trimmed);
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.contains('@') {
        bail!("URL 不允许包含 userinfo (@)");
    }
    let host = authority.split(':').next().unwrap_or("").to_ascii_lowercase();
    if host != "mp.weixin.qq.com" {
        bail!(
            "SSRF 安全拦截：仅允许 mp.weixin.qq.com 域名，拒绝 host={}",
            host
        );
    }
    Ok(trimmed.to_string())
}

/// Deterministic 6-topic classifier (`AI`, `学术`, `投资`, `产品`, `文学`, `新闻`).
pub fn classify_topic(title: &str, digest: &str, account: &str) -> &'static str {
    let hay = format!("{} {} {}", title, digest, account).to_lowercase();
    const RULES: &[(&str, &[&str])] = &[
        (
            "AI",
            &[
                "ai", "llm", "gpt", "claude", "gemini", "deepseek", "qwen", "agent", "mcp",
                "大模型", "人工智能", "机器学习", "深度学习", "神经网络", "开源模型", "算力",
                "推理", "微调", "rag", "embedding", "openai", "anthropic",
            ],
        ),
        (
            "学术",
            &[
                "论文", "arxiv", "neurips", "icml", "iclr", "cvpr", "acl", "nature", "science",
                "期刊", "实验", "综述", "研究", "课题组", "博士", "教授", "学术",
            ],
        ),
        (
            "投资",
            &[
                "财报", "估值", "股票", "a股", "港股", "美股", "基金", "融资", "ipo", "投资",
                "宏观", "通胀", "降息", "美联储", "营收", "利润", "市值", "vc", "pe", "并购",
            ],
        ),
        (
            "产品",
            &[
                "产品", "架构", "工程", "rust", "python", "typescript", "cli", "开源", "工具",
                "设计", "增长", "创业", "独立开发", "saas", "效率", "部署", "性能优化",
            ],
        ),
        (
            "文学",
            &[
                "读书", "书评", "小说", "诗歌", "随笔", "电影", "历史", "哲学", "人文", "艺术",
                "传记", "散文", "文化",
            ],
        ),
    ];

    let mut best_topic = "新闻";
    let mut best_hits = 0usize;
    for (topic, kws) in RULES {
        let hits = kws.iter().filter(|kw| hay.contains(**kw)).count();
        if hits > best_hits {
            best_hits = hits;
            best_topic = topic;
        }
    }
    best_topic
}

/// Deduplicate articles across sources by canonical `__biz|mid|idx`, preserving richest metadata.
pub fn merge_and_dedup_articles(lists: Vec<Vec<ArticleItem>>) -> Vec<ArticleItem> {
    let mut by_id: HashMap<String, ArticleItem> = HashMap::new();
    for list in lists {
        for mut item in list {
            if item.canonical_id.is_empty() {
                item.canonical_id = canonical_biz_article_id(&item.url);
            }
            if item.topic.is_empty() {
                item.topic = classify_topic(&item.title, &item.digest, &item.account).to_string();
            }
            by_id
                .entry(item.canonical_id.clone())
                .and_modify(|cur| {
                    if cur.digest.is_empty() && !item.digest.is_empty() {
                        cur.digest = item.digest.clone();
                    }
                    if cur.cover_url.is_empty() && !item.cover_url.is_empty() {
                        cur.cover_url = item.cover_url.clone();
                    }
                    if cur.account.is_empty() && !item.account.is_empty() {
                        cur.account = item.account.clone();
                    }
                    if cur.body_markdown.is_none() && item.body_markdown.is_some() {
                        cur.body_markdown = item.body_markdown.clone();
                    }
                    if item.timestamp > cur.timestamp {
                        cur.timestamp = item.timestamp;
                        cur.time = item.time.clone();
                    }
                })
                .or_insert(item);
        }
    }
    let mut out: Vec<ArticleItem> = by_id.into_values().collect();
    out.sort_by_key(|a| std::cmp::Reverse(a.timestamp));
    out
}

/// Detect low-volume push anomaly against 7-day rolling daily median (`<30%` when median >= 10).
pub fn detect_low_volume_anomaly(today_count: usize, prior_daily_counts: &[usize]) -> Option<Value> {
    if prior_daily_counts.len() < 3 {
        return None;
    }
    let mut sorted = prior_daily_counts.to_vec();
    sorted.sort_unstable();
    let median = sorted[sorted.len() / 2];
    if median >= 10 && (today_count as f64) < (median as f64) * 0.30 {
        Some(json!({
            "today_count": today_count,
            "baseline_median": median,
            "ratio": (today_count as f64 / median as f64),
            "warning": format!(
                "当日抓取篇数 ({}) 低于近 7 日中位数 ({}) 的 30%，可能因为微信客户端离线或 4.2+ 信息流未写入 biz_message.db（可补充 --browser-history 或 --rss）。",
                today_count, median
            ),
        }))
    } else {
        None
    }
}

/// Parse RSS 2.0 / Atom XML string into `ArticleItem` list.
pub fn parse_rss_or_atom(xml: &str, fallback_account: &str) -> Result<Vec<ArticleItem>> {
    let doc = Document::parse(xml).context("解析 RSS/Atom XML 失败")?;
    let mut out = Vec::new();
    let root = doc.root_element();
    let feed_title = root
        .descendants()
        .find(|n| n.tag_name().name() == "title")
        .and_then(|n| n.text())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| fallback_account.to_string());

    // RSS <item>
    for item in root.descendants().filter(|n| n.tag_name().name() == "item") {
        let title = child_text(item, "title").unwrap_or_default();
        let url = child_text(item, "link").unwrap_or_default();
        if title.is_empty() || url.is_empty() {
            continue;
        }
        let digest = child_text(item, "description")
            .map(|s| strip_html_tags(&s))
            .unwrap_or_default();
        let ts = child_text(item, "pubDate")
            .and_then(|d| parse_rss_date(&d))
            .unwrap_or_else(|| Local::now().timestamp());
        let acc = child_text(item, "author").unwrap_or_else(|| feed_title.clone());
        let cid = canonical_biz_article_id(&url);
        let topic = classify_topic(&title, &digest, &acc).to_string();
        out.push(ArticleItem {
            title,
            url,
            canonical_id: cid,
            account: acc,
            account_username: String::new(),
            digest: truncate_chars(&digest, 240),
            cover_url: String::new(),
            timestamp: ts,
            time: fmt_ts(ts),
            source: "rss".to_string(),
            topic,
            body_markdown: None,
        });
    }

    // Atom <entry>
    if out.is_empty() {
        for entry in root.descendants().filter(|n| n.tag_name().name() == "entry") {
            let title = child_text(entry, "title").unwrap_or_default();
            let url = entry
                .children()
                .find(|n| n.tag_name().name() == "link")
                .and_then(|n| n.attribute("href"))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            if title.is_empty() || url.is_empty() {
                continue;
            }
            let digest = child_text(entry, "summary")
                .or_else(|| child_text(entry, "content"))
                .map(|s| strip_html_tags(&s))
                .unwrap_or_default();
            let ts = child_text(entry, "published")
                .or_else(|| child_text(entry, "updated"))
                .and_then(|d| chrono::DateTime::parse_from_rfc3339(&d).ok().map(|dt| dt.timestamp()))
                .unwrap_or_else(|| Local::now().timestamp());
            let cid = canonical_biz_article_id(&url);
            let topic = classify_topic(&title, &digest, &feed_title).to_string();
            out.push(ArticleItem {
                title,
                url,
                canonical_id: cid,
                account: feed_title.clone(),
                account_username: String::new(),
                digest: truncate_chars(&digest, 240),
                cover_url: String::new(),
                timestamp: ts,
                time: fmt_ts(ts),
                source: "atom".to_string(),
                topic,
                body_markdown: None,
            });
        }
    }

    Ok(out)
}

/// Extract feed URLs from an OPML XML file.
pub fn parse_opml_urls(xml: &str) -> Result<Vec<String>> {
    let doc = Document::parse(xml).context("解析 OPML 失败")?;
    let mut urls = Vec::new();
    for node in doc.descendants() {
        if node.tag_name().name().eq_ignore_ascii_case("outline") {
            if let Some(u) = node.attribute("xmlUrl").or_else(|| node.attribute("xmlurl")) {
                let t = u.trim();
                if t.starts_with("http://") || t.starts_with("https://") {
                    urls.push(t.to_string());
                }
            }
        }
    }
    Ok(urls)
}

/// Read WeChat's embedded Chromium `History` SQLite (read-only) for `mp.weixin.qq.com` articles.
pub fn read_embedded_browser_history(since: Option<i64>, until: Option<i64>) -> Vec<ArticleItem> {
    #[allow(unused_mut)]
    let mut history_files: Vec<PathBuf> = Vec::new();
    #[cfg(target_os = "windows")]
    if let Ok(appdata) = std::env::var("APPDATA") {
        let profiles = PathBuf::from(appdata).join("Tencent/xwechat/radium/web/profiles");
        if let Ok(entries) = std::fs::read_dir(&profiles) {
            for e in entries.flatten() {
                let h = e.path().join("History");
                if h.is_file() {
                    history_files.push(h);
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    if let Some(home) = dirs::home_dir() {
        let profiles = home.join(
            "Library/Containers/com.tencent.xinWeChat/Data/Library/Application Support/com.tencent.xinWeChat/radium/web/profiles",
        );
        if let Ok(entries) = std::fs::read_dir(&profiles) {
            for e in entries.flatten() {
                let h = e.path().join("History");
                if h.is_file() {
                    history_files.push(h);
                }
            }
        }
    }

    let mut out = Vec::new();
    for path in history_files {
        // Copy to temp file so live Chromium lock never blocks read
        let tmp = std::env::temp_dir().join(format!("wx-chromium-hist-{}.db", std::process::id()));
        if std::fs::copy(&path, &tmp).is_err() {
            continue;
        }
        if let Ok(conn) = Connection::open_with_flags(&tmp, OpenFlags::SQLITE_OPEN_READ_ONLY) {
            if let Ok(mut st) = conn.prepare(
                "SELECT url, title, last_visit_time FROM urls
                 WHERE url LIKE '%mp.weixin.qq.com/s%'
                 ORDER BY last_visit_time DESC LIMIT 500",
            ) {
                if let Ok(rows) = st.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0).unwrap_or_default(),
                        r.get::<_, String>(1).unwrap_or_default(),
                        r.get::<_, i64>(2).unwrap_or(0),
                    ))
                }) {
                    for (url, title, webkit_us) in rows.flatten() {
                        let unix_ts = (webkit_us / 1_000_000) - WEBKIT_EPOCH_OFFSET_SECS;
                        if let Some(s) = since {
                            if unix_ts < s {
                                continue;
                            }
                        }
                        if let Some(u) = until {
                            if unix_ts > u {
                                continue;
                            }
                        }
                        if title.trim().is_empty() {
                            continue;
                        }
                        let cid = canonical_biz_article_id(&url);
                        let topic = classify_topic(&title, "", "").to_string();
                        out.push(ArticleItem {
                            title: title.trim().to_string(),
                            url,
                            canonical_id: cid,
                            account: "微信内置浏览器".to_string(),
                            account_username: String::new(),
                            digest: String::new(),
                            cover_url: String::new(),
                            timestamp: unix_ts,
                            time: fmt_ts(unix_ts),
                            source: "browser_history".to_string(),
                            topic,
                            body_markdown: None,
                        });
                    }
                }
            }
        }
        let _ = std::fs::remove_file(&tmp);
    }
    out
}

/// Fetch a single `mp.weixin.qq.com` article with SSRF allowlist, per-hop redirect validation,
/// content-addressed cache, honest captcha/verification detection, and HTML -> Markdown conversion.
pub fn fetch_mp_article_markdown(url: &str, force_refresh: bool) -> Result<Value> {
    let valid_url = validate_mp_article_url(url)?;
    let cid = canonical_biz_article_id(&valid_url);
    let cache_key = format!("{:x}", md5::compute(cid.as_bytes()));
    let cache_dir = articles_cache_dir();
    let cache_file = cache_dir.join(format!("{}.md", cache_key));

    if !force_refresh && cache_file.is_file() {
        let md = std::fs::read_to_string(&cache_file)?;
        return Ok(json!({
            "url": valid_url,
            "canonical_id": cid,
            "cached": true,
            "cache_path": cache_file.display().to_string(),
            "markdown": md,
        }));
    }

    // Fetch via curl with strict redirect cap (manual per-hop validation up to 3 hops)
    let html = fetch_mp_html_checked(&valid_url, 3)?;
    let parsed = extract_mp_article_from_html(&html, &valid_url)?;

    if parsed.blocked_by_verification {
        bail!(
            "微信文章页面触发访问验证/环境异常检测，已停止抓取（不绕过反爬验证）。请在浏览器打开查看: {}",
            valid_url
        );
    }

    std::fs::create_dir_all(&cache_dir)?;
    std::fs::write(&cache_file, &parsed.markdown)?;

    Ok(json!({
        "url": valid_url,
        "canonical_id": cid,
        "cached": false,
        "cache_path": cache_file.display().to_string(),
        "title": parsed.title,
        "account": parsed.account,
        "char_count": parsed.markdown.chars().count(),
        "markdown": parsed.markdown,
    }))
}

fn fetch_mp_html_checked(start_url: &str, max_redirects: usize) -> Result<String> {
    let mut current = validate_mp_article_url(start_url)?;
    for _hop in 0..=max_redirects {
        let mut cmd = std::process::Command::new("curl");
        cmd.args([
            "-sS",
            "--compressed",
            "--proto",
            "=http,https",
            "--max-time",
            "25",
            "-D",
            "-",
            "-H",
            "Referer: https://mp.weixin.qq.com/",
            "-A",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 MicroMessenger/8.0.48",
            "--",
            &current,
        ])
        .stdin(std::process::Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        let out = cmd.output().context("调用 curl 抓取公众号文章失败")?;
        if !out.status.success() {
            bail!(
                "抓取公众号文章失败: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let raw = String::from_utf8_lossy(&out.stdout);
        let (headers, body) = split_http_headers_body(&raw);
        let status = parse_http_status(headers);
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = find_header(headers, "location") {
                current = validate_mp_article_url(loc)?;
                continue;
            }
        }
        return Ok(body.to_string());
    }
    bail!("抓取公众号文章超过最大重定向次数 ({})", max_redirects)
}

fn split_http_headers_body(raw: &str) -> (&str, &str) {
    if let Some((h, b)) = raw.split_once("\r\n\r\n") {
        (h, b)
    } else if let Some((h, b)) = raw.split_once("\n\n") {
        (h, b)
    } else {
        ("", raw)
    }
}

fn parse_http_status(headers: &str) -> u16 {
    headers
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(200)
}

fn find_header<'a>(headers: &'a str, key: &str) -> Option<&'a str> {
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(key) {
                return Some(v.trim());
            }
        }
    }
    None
}

#[derive(Debug, Clone)]
pub struct ParsedMpHtml {
    pub title: String,
    pub account: String,
    pub markdown: String,
    pub blocked_by_verification: bool,
}

/// Extract title, account, and clean Markdown from a WeChat Official Account HTML page
/// (also used by `wx articles import-html` for offline saved HTML files).
pub fn extract_mp_article_from_html(html: &str, url: &str) -> Result<ParsedMpHtml> {
    let blocked = html.contains("环境异常")
        || html.contains("去验证")
        || html.contains("wappoc_appmsgcaptcha")
        || html.contains("secitptpage/verify");
    if blocked && !html.contains("js_content") {
        return Ok(ParsedMpHtml {
            title: String::new(),
            account: String::new(),
            markdown: String::new(),
            blocked_by_verification: true,
        });
    }

    let title = extract_meta_content(html, "og:title")
        .or_else(|| extract_between(html, "var msg_title = '", "'"))
        .or_else(|| extract_between(html, "var msg_title = \"", "\""))
        .or_else(|| extract_between(html, "<title>", "</title>"))
        .map(|s| decode_html_entities(s.trim()))
        .unwrap_or_else(|| "无标题文章".to_string());

    let account = extract_between(html, "var nickname = htmlDecode(\"", "\")")
        .or_else(|| extract_between(html, "var nickname = \"", "\""))
        .or_else(|| extract_meta_content(html, "og:site_name"))
        .map(|s| decode_html_entities(s.trim()))
        .unwrap_or_default();

    let content_html = extract_js_content_div(html).unwrap_or(html);
    let body_md = html_to_clean_markdown(content_html);

    let mut md = String::new();
    md.push_str("---\n");
    md.push_str(&format!("title: \"{}\"\n", title.replace('"', "\\\"")));
    if !account.is_empty() {
        md.push_str(&format!("account: \"{}\"\n", account.replace('"', "\\\"")));
    }
    if !url.is_empty() {
        md.push_str(&format!("url: \"{}\"\n", url));
        md.push_str(&format!("canonical_id: \"{}\"\n", canonical_biz_article_id(url)));
    }
    md.push_str(&format!(
        "archived_at: \"{}\"\n",
        Local::now().format("%Y-%m-%d %H:%M:%S")
    ));
    md.push_str("---\n\n");
    md.push_str(&format!("# {}\n\n", title));
    if !account.is_empty() {
        md.push_str(&format!("> 来源公众号：**{}**\n\n", account));
    }
    md.push_str(&body_md);
    md.push('\n');

    Ok(ParsedMpHtml {
        title,
        account,
        markdown: md,
        blocked_by_verification: false,
    })
}

fn extract_js_content_div(html: &str) -> Option<&str> {
    let start_marker = html
        .find("id=\"js_content\"")
        .or_else(|| html.find("class=\"rich_media_content\""))?;
    let tag_end = html[start_marker..].find('>')? + start_marker + 1;
    let tail = &html[tag_end..];
    // Find matching closing </div> by tracking nested <div ...> / </div>
    let mut depth = 1usize;
    let mut pos = 0usize;
    while pos < tail.len() {
        let next_open = tail[pos..].find("<div").map(|i| pos + i);
        let next_close = tail[pos..].find("</div>").map(|i| pos + i);
        match (next_open, next_close) {
            (Some(o), Some(c)) if o < c => {
                depth += 1;
                pos = o + 4;
            }
            (_, Some(c)) => {
                depth -= 1;
                if depth == 0 {
                    return Some(&tail[..c]);
                }
                pos = c + 6;
            }
            _ => break,
        }
    }
    Some(tail)
}

pub fn html_to_clean_markdown(html: &str) -> String {
    static SCRIPT_RE: OnceLock<Regex> = OnceLock::new();
    static IMG_RE: OnceLock<Regex> = OnceLock::new();
    static LINK_RE: OnceLock<Regex> = OnceLock::new();
    static HEAD_RE: OnceLock<Regex> = OnceLock::new();
    static TAG_RE: OnceLock<Regex> = OnceLock::new();
    static BLANK_RE: OnceLock<Regex> = OnceLock::new();

    let script_re = SCRIPT_RE.get_or_init(|| {
        Regex::new(r"(?is)<(script|style|noscript)[^>]*>.*?</(script|style|noscript)>").unwrap()
    });
    let img_re = IMG_RE.get_or_init(|| {
        Regex::new(r#"(?is)<img[^>]+(?:data-src|src)=["']([^"']+)["'][^>]*>"#).unwrap()
    });
    let link_re = LINK_RE
        .get_or_init(|| Regex::new(r#"(?is)<a[^>]+href=["']([^"']+)["'][^>]*>(.*?)</a>"#).unwrap());
    let head_re = HEAD_RE.get_or_init(|| Regex::new(r"(?is)<h([1-6])[^>]*>(.*?)</h[1-6]>").unwrap());
    let tag_re = TAG_RE.get_or_init(|| Regex::new(r"(?is)<[^>]+>").unwrap());
    let blank_re = BLANK_RE.get_or_init(|| Regex::new(r"\n{3,}").unwrap());

    let mut s = script_re.replace_all(html, "").into_owned();
    s = img_re.replace_all(&s, "\n\n![]($1)\n\n").into_owned();
    s = head_re
        .replace_all(&s, |caps: &regex::Captures| {
            let lvl = caps[1].parse::<usize>().unwrap_or(2).clamp(1, 6);
            let txt = tag_re.replace_all(&caps[2], "");
            format!("\n\n{} {}\n\n", "#".repeat(lvl), txt.trim())
        })
        .into_owned();
    s = link_re
        .replace_all(&s, |caps: &regex::Captures| {
            let href = &caps[1];
            let txt = tag_re.replace_all(&caps[2], "");
            let t = txt.trim();
            if t.is_empty() {
                href.to_string()
            } else {
                format!("[{}]({})", t, href)
            }
        })
        .into_owned();

    // Structural line breaks
    for pat in ["<br>", "<br/>", "<br />", "</p>", "</div>", "</li>", "</tr>", "</blockquote>"] {
        s = s.replace(pat, "\n");
    }
    s = s.replace("<li", "\n- <li");
    s = tag_re.replace_all(&s, "").into_owned();
    s = decode_html_entities(&s);

    let cleaned_lines: Vec<&str> = s.lines().map(|l| l.trim()).collect();
    let joined = cleaned_lines.join("\n");
    blank_re.replace_all(&joined, "\n\n").trim().to_string()
}

/// Write a structured daily Markdown digest (`README.md` + per-topic `.md` cards + merged `.articles.json`).
pub fn write_article_digest(
    articles: &[ArticleItem],
    out_dir: &Path,
    date_label: &str,
    fetch_bodies: bool,
) -> Result<Value> {
    let day_dir = out_dir.join(date_label);
    std::fs::create_dir_all(&day_dir)?;

    // Merge with existing `.articles.json` in `day_dir` (incremental multi-run safe!)
    let index_path = day_dir.join(".articles.json");
    let existing: Vec<ArticleItem> = if index_path.is_file() {
        std::fs::read_to_string(&index_path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut merged = merge_and_dedup_articles(vec![existing, articles.to_vec()]);

    let mut fetched_count = 0usize;
    let mut fetch_errors = Vec::new();
    if fetch_bodies {
        for art in &mut merged {
            if art.body_markdown.is_some() {
                continue;
            }
            if validate_mp_article_url(&art.url).is_err() {
                continue;
            }
            match fetch_mp_article_markdown(&art.url, false) {
                Ok(v) => {
                    if let Some(md) = v["markdown"].as_str() {
                        art.body_markdown = Some(md.to_string());
                        fetched_count += 1;
                    }
                }
                Err(e) => {
                    if fetch_errors.len() < 20 {
                        fetch_errors.push(json!({ "title": art.title, "error": e.to_string() }));
                    }
                }
            }
        }
    }

    // Group by topic
    let mut by_topic: BTreeMap<String, Vec<&ArticleItem>> = BTreeMap::new();
    for art in &merged {
        let t = if art.topic.is_empty() {
            classify_topic(&art.title, &art.digest, &art.account).to_string()
        } else {
            art.topic.clone()
        };
        by_topic.entry(t).or_default().push(art);
    }

    // Write per-article Markdown cards under `<day_dir>/<Topic>/<Account>-<Title>.md`
    let mut written_cards = 0usize;
    for (topic, list) in &by_topic {
        let topic_dir = day_dir.join(sanitize_filename(topic, 32));
        std::fs::create_dir_all(&topic_dir)?;
        for art in list {
            let fname = format!(
                "{}-{}.md",
                sanitize_filename(&art.account, 24),
                sanitize_filename(&art.title, 48)
            );
            let card_path = topic_dir.join(fname);
            let body = if let Some(ref full_md) = art.body_markdown {
                full_md.clone()
            } else {
                format!(
                    "---\ntitle: \"{}\"\naccount: \"{}\"\ntopic: \"{}\"\ntime: \"{}\"\nurl: \"{}\"\ncanonical_id: \"{}\"\nsource: \"{}\"\n---\n\n# {}\n\n> 公众号：**{}** · 发布时间：{}\n\n{}\n\n[查看原文]({})\n",
                    art.title.replace('"', "\\\""),
                    art.account.replace('"', "\\\""),
                    topic,
                    art.time,
                    art.url,
                    art.canonical_id,
                    art.source,
                    art.title,
                    art.account,
                    art.time,
                    if art.digest.is_empty() { "（无摘要）" } else { &art.digest },
                    art.url,
                )
            };
            std::fs::write(&card_path, body)?;
            written_cards += 1;
        }
    }

    // Write `README.md` digest overview
    let mut readme = String::new();
    readme.push_str(&format!("# 公众号文章日报 · {}\n\n", date_label));
    readme.push_str(&format!(
        "> 共收录 **{}** 篇文章，覆盖 **{}** 个主题。\n\n",
        merged.len(),
        by_topic.len()
    ));
    for (topic, list) in &by_topic {
        readme.push_str(&format!("## {}（{} 篇）\n\n", topic, list.len()));
        readme.push_str("| 公众号 | 标题 | 时间 | 摘要 |\n|---|---|---|---|\n");
        for art in list {
            let dig = truncate_chars(&art.digest.replace('|', "\\|").replace('\n', " "), 60);
            let ttl = art.title.replace('|', "\\|");
            readme.push_str(&format!(
                "| {} | [{}]({}) | {} | {} |\n",
                art.account.replace('|', "\\|"),
                ttl,
                art.url,
                art.time,
                dig
            ));
        }
        readme.push('\n');
    }
    let readme_path = day_dir.join("README.md");
    std::fs::write(&readme_path, &readme)?;
    std::fs::write(&index_path, serde_json::to_string_pretty(&merged)?)?;

    // Check 7-day rolling median anomaly from sibling date dirs in `out_dir`
    let mut prior_counts = Vec::new();
    if let Ok(entries) = std::fs::read_dir(out_dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name == date_label || !e.path().is_dir() {
                continue;
            }
            let p = e.path().join(".articles.json");
            if let Ok(txt) = std::fs::read_to_string(&p) {
                if let Ok(arr) = serde_json::from_str::<Vec<Value>>(&txt) {
                    prior_counts.push(arr.len());
                }
            }
        }
    }
    let anomaly = detect_low_volume_anomaly(merged.len(), &prior_counts);

    Ok(json!({
        "date": date_label,
        "output_dir": day_dir.display().to_string(),
        "readme": readme_path.display().to_string(),
        "articles_json": index_path.display().to_string(),
        "total_articles": merged.len(),
        "written_cards": written_cards,
        "fetched_bodies": fetched_count,
        "fetch_errors": fetch_errors,
        "anomaly": anomaly,
        "topics": by_topic.iter().map(|(k, v)| (k.clone(), v.len())).collect::<BTreeMap<_, _>>(),
    }))
}

/// Search archived Markdown / `.articles.json` files under `archive_dir`.
pub fn search_archive(archive_dir: &Path, keyword: &str, limit: usize) -> Result<Value> {
    if !archive_dir.exists() {
        return Ok(json!({ "keyword": keyword, "count": 0, "hits": [] }));
    }
    let low = keyword.to_lowercase();
    let mut hits = Vec::new();
    let mut stack = vec![archive_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            if p.extension().and_then(|s| s.to_str()) != Some("md") {
                continue;
            }
            if p.file_name().and_then(|s| s.to_str()) == Some("README.md") {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&p) else {
                continue;
            };
            if text.to_lowercase().contains(&low) {
                let snippet = text
                    .lines()
                    .find(|l| l.to_lowercase().contains(&low))
                    .unwrap_or("")
                    .trim()
                    .to_string();
                hits.push(json!({
                    "path": p.display().to_string(),
                    "file": p.file_name().and_then(|s| s.to_str()).unwrap_or(""),
                    "snippet": truncate_chars(&snippet, 160),
                }));
                if hits.len() >= limit {
                    return Ok(json!({ "keyword": keyword, "count": hits.len(), "hits": hits }));
                }
            }
        }
    }
    Ok(json!({ "keyword": keyword, "count": hits.len(), "hits": hits }))
}

/// Import one or more offline saved HTML files into clean Markdown archive cards.
pub fn import_offline_html(input_path: &Path, out_dir: &Path) -> Result<Value> {
    std::fs::create_dir_all(out_dir)?;
    let mut files = Vec::new();
    if input_path.is_file() {
        files.push(input_path.to_path_buf());
    } else if input_path.is_dir() {
        for e in std::fs::read_dir(input_path)?.flatten() {
            let p = e.path();
            if matches!(
                p.extension().and_then(|s| s.to_str()).map(|s| s.to_ascii_lowercase()).as_deref(),
                Some("html" | "htm")
            ) {
                files.push(p);
            }
        }
    } else {
        bail!("输入路径不存在: {}", input_path.display());
    }

    let mut imported = Vec::new();
    for f in files {
        let html = std::fs::read_to_string(&f)?;
        let parsed = extract_mp_article_from_html(&html, "")?;
        let fname = format!("{}.md", sanitize_filename(&parsed.title, 60));
        let dst = out_dir.join(fname);
        std::fs::write(&dst, &parsed.markdown)?;
        imported.push(json!({
            "source": f.display().to_string(),
            "output": dst.display().to_string(),
            "title": parsed.title,
            "account": parsed.account,
        }));
    }
    Ok(json!({
        "count": imported.len(),
        "imported": imported,
    }))
}

pub fn sanitize_filename(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\x7f' => '_',
            c if (c as u32) < 0x20 => '_',
            other => other,
        })
        .collect::<String>()
        .trim()
        .trim_matches('.')
        .to_string();
    // 截断后再反复去掉末尾点号与空白（Windows 创建文件时会静默剥离末尾 '.' 和空格）
    let mut trimmed: String = cleaned.chars().take(max_chars).collect();
    loop {
        let next = trimmed.trim_end_matches(|c: char| c.is_whitespace() || c == '.');
        if next.len() == trimmed.len() {
            break;
        }
        trimmed = next.to_string();
    }
    let trimmed = trimmed.trim_start().to_string();
    // Windows 保留设备名同时约束第一个 '.' 之前的 stem（如 CON.txt / NUL.json / COM¹）
    let stem = trimmed.split('.').next().unwrap_or(&trimmed);
    let upper = stem.to_ascii_uppercase();
    let reserved = matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "CONIN$"
            | "CONOUT$"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "COM\u{00B9}"
            | "COM\u{00B2}"
            | "COM\u{00B3}"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
            | "LPT\u{00B9}"
            | "LPT\u{00B2}"
            | "LPT\u{00B3}"
    );
    if trimmed.is_empty() {
        "untitled".to_string()
    } else if reserved {
        format!("_{}", trimmed)
    } else {
        trimmed
    }
}

fn child_text(node: roxmltree::Node<'_, '_>, name: &str) -> Option<String> {
    node.children()
        .find(|n| n.tag_name().name().eq_ignore_ascii_case(name))
        .and_then(|n| n.text())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn parse_rss_date(s: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc2822(s)
        .or_else(|_| chrono::DateTime::parse_from_rfc3339(s))
        .ok()
        .map(|dt| dt.timestamp())
}

fn strip_html_tags(s: &str) -> String {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"(?is)<[^>]+>").unwrap());
    decode_html_entities(&re.replace_all(s, " "))
}

fn extract_meta_content(html: &str, prop: &str) -> Option<String> {
    let needle = format!("property=\"{}\"", prop);
    let idx = html.find(&needle)?;
    let window = &html[idx..html.len().min(idx + 500)];
    extract_between(window, "content=\"", "\"")
}

fn extract_between(hay: &str, start: &str, end: &str) -> Option<String> {
    let s = hay.find(start)? + start.len();
    let e = hay[s..].find(end)?;
    Some(hay[s..s + e].to_string())
}

fn decode_html_entities(s: &str) -> String {
    s.replace("&nbsp;", " ")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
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

    #[test]
    fn ssrf_allowlist_only_permits_mp_weixin_qq_com() {
        assert!(validate_mp_article_url("https://mp.weixin.qq.com/s?__biz=MzA=&mid=1&idx=1").is_ok());
        assert!(validate_mp_article_url("https://127.0.0.1/admin").is_err());
        assert!(validate_mp_article_url("https://evil.com/?mp.weixin.qq.com").is_err());
        assert!(validate_mp_article_url("https://mp.weixin.qq.com@evil.com/s").is_err());
        assert!(validate_mp_article_url("file:///etc/passwd").is_err());
    }

    #[test]
    fn canonical_dedup_merges_volatile_query_params() {
        let a = ArticleItem {
            title: "Rust MCP 实战".into(),
            url: "https://mp.weixin.qq.com/s?__biz=MzA1&mid=100&idx=1&chksm=aaa&scene=21#rd".into(),
            canonical_id: String::new(),
            account: "工程周刊".into(),
            account_username: String::new(),
            digest: "简短摘要".into(),
            cover_url: String::new(),
            timestamp: 1000,
            time: "2026-12-20 10:00".into(),
            source: "biz_db".into(),
            topic: String::new(),
            body_markdown: None,
        };
        let b = ArticleItem {
            url: "https://mp.weixin.qq.com/s?__biz=MzA1&mid=100&idx=1&chksm=bbb&scene=0".into(),
            digest: String::new(),
            timestamp: 1005,
            ..a.clone()
        };
        let merged = merge_and_dedup_articles(vec![vec![a], vec![b]]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].canonical_id, "MzA1|100|1");
        assert_eq!(merged[0].digest, "简短摘要");
        assert_eq!(merged[0].topic, "产品");
    }

    #[test]
    fn anomaly_detector_and_opml_parser_work() {
        let warn = detect_low_volume_anomaly(2, &[30, 35, 28, 40, 32]);
        assert!(warn.is_some());
        assert!(detect_low_volume_anomaly(25, &[30, 35, 28, 40, 32]).is_none());

        let opml = r#"<opml><body><outline text="AI" xmlUrl="https://example.com/rss.xml"/></body></opml>"#;
        let urls = parse_opml_urls(opml).unwrap();
        assert_eq!(urls, vec!["https://example.com/rss.xml"]);
    }

    #[test]
    fn parses_rss_and_extracts_mp_html() {
        let rss = r#"<?xml version="1.0"?><rss><channel><title>AI Weekly</title><item><title>DeepSeek V4 发布</title><link>https://mp.weixin.qq.com/s?__biz=x&amp;mid=1&amp;idx=1</link><description>开源大模型推理提速</description></item></channel></rss>"#;
        let items = parse_rss_or_atom(rss, "fallback").unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].topic, "AI");

        let html = r#"<html><head><meta property="og:title" content="测试文章"></head><body><div id="js_content"><h2>章节一</h2><p>正文内容</p><img data-src="https://mmbiz.qpic.cn/a.jpg"/></div></body></html>"#;
        let parsed = extract_mp_article_from_html(html, "https://mp.weixin.qq.com/s?__biz=x&mid=1&idx=1").unwrap();
        assert!(!parsed.blocked_by_verification);
        assert_eq!(parsed.title, "测试文章");
        assert!(parsed.markdown.contains("## 章节一"));
        assert!(parsed.markdown.contains("![](https://mmbiz.qpic.cn/a.jpg)"));
    }

    #[test]
    fn sanitize_filename_guards_windows_reserved_names() {
        assert_eq!(sanitize_filename("CON", 20), "_CON");
        assert_eq!(sanitize_filename("con.txt", 20), "_con.txt");
        assert_eq!(sanitize_filename("CONIN$", 20), "_CONIN$");
        assert_eq!(sanitize_filename("COM¹.md", 20), "_COM¹.md");
        assert_eq!(sanitize_filename("a/b:c?d", 20), "a_b_c_d");
        assert_eq!(sanitize_filename("abc\x07def .", 6), "abc_de");
        assert_eq!(sanitize_filename("hello . world", 7), "hello");
    }
}
