//! CLI handlers for all new subcommands:
//! `labels`, `common-groups`, `announcements`, `context`, `revoked`, `index`, `storage`,
//! `emoji`, `articles`, `digest`, `links`, `relations`, `extras`, `report`, `style`, `kb`, `mcp`.

use anyhow::{bail, Result};
use chrono::Local;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

use super::history::{parse_time, parse_time_end};
use super::output::{print_value, resolve};
use super::transport;
use crate::biz::{self, ArticleItem};
use crate::html_report;
use crate::index;
use crate::intel::{self, GroupDigestOpts};
use crate::ipc::Request;
use crate::kb;
use crate::mcp::{self, McpConfig};
use crate::media;
use crate::storage;

pub fn cmd_labels(json_out: bool) -> Result<()> {
    let resp = transport::send(Request::Labels)?;
    print_value(&resp.data, &resolve(json_out))
}

pub fn cmd_common_groups(
    chats: Vec<String>,
    intro_for: Option<String>,
    json_out: bool,
) -> Result<()> {
    let resp = transport::send(Request::CommonGroups { chats, intro_for })?;
    print_value(&resp.data, &resolve(json_out))
}

pub fn cmd_announcements(chat: Option<String>, limit: usize, json_out: bool) -> Result<()> {
    let resp = transport::send(Request::Announcements { chat, limit })?;
    print_value(&resp.data, &resolve(json_out))
}

pub fn cmd_context(
    chat: String,
    local_id: Option<i64>,
    timestamp: Option<i64>,
    before: usize,
    after: usize,
    json_out: bool,
) -> Result<()> {
    let resp = transport::send(Request::Context {
        chat,
        local_id,
        timestamp,
        before,
        after,
    })?;
    print_value(&resp.data, &resolve(json_out))
}

pub fn cmd_record(
    chat: String,
    local_id: Option<i64>,
    list: bool,
    limit: usize,
    format: String,
    output: Option<String>,
    json_out: bool,
) -> Result<()> {
    let mut resp = transport::send(Request::Record {
        chat,
        local_id,
        list,
        limit,
    })?;
    if super::output::is_global_redact() {
        crate::privacy::redact_value(&mut resp.data);
    }

    if list {
        let content = if json_out || format == "json" {
            serde_json::to_string_pretty(&resp.data)?
        } else {
            serde_yaml::to_string(&resp.data)?
        };
        if let Some(ref path) = output {
            if let Some(parent) = Path::new(path).parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(path, &content)?;
            println!("已写入合并转发列表到 {}", path);
        } else {
            print!("{}", content);
            if !content.ends_with('\n') {
                println!();
            }
        }
        return Ok(());
    }

    let eff_format = if json_out { "json" } else { format.as_str() };
    let rendered = match eff_format {
        "json" => serde_json::to_string_pretty(&resp.data)?,
        "yaml" => serde_yaml::to_string(&resp.data)?,
        "txt" | "markdown" => {
            let parsed = crate::daemon::record::ParsedRecord {
                title: resp.data["title"].as_str().unwrap_or("").to_string(),
                desc: resp.data["desc"].as_str().unwrap_or("").to_string(),
                item_count: resp.data["item_count"].as_u64().unwrap_or(0) as usize,
                truncated: resp.data["truncated"].as_bool().unwrap_or(false),
                items: serde_json::from_value(resp.data["items"].clone()).unwrap_or_default(),
            };
            if eff_format == "txt" {
                parsed.format_text()
            } else {
                let raw_sender = resp.data["sender"].as_str().unwrap_or("");
                let sender_display = if raw_sender.is_empty()
                    && resp.data["is_self"].as_bool() == Some(true)
                {
                    "我"
                } else {
                    raw_sender
                };
                parsed.format_markdown(
                    resp.data["chat"].as_str().unwrap_or(""),
                    sender_display,
                    resp.data["time"].as_str().unwrap_or(""),
                    resp.data["local_id"].as_i64().unwrap_or(0),
                )
            }
        }
        _ => serde_json::to_string_pretty(&resp.data)?,
    };

    if let Some(ref path) = output {
        if let Some(parent) = Path::new(path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(path, &rendered)?;
        let count = resp.data["item_count"].as_u64().unwrap_or(0);
        println!("已完整导出 {} 条合并聊天记录到 {}", count, path);
    } else {
        println!("{}", rendered);
    }
    Ok(())
}

pub fn cmd_revoked(
    chat: Option<String>,
    since: Option<String>,
    until: Option<String>,
    limit: usize,
    json_out: bool,
) -> Result<()> {
    let since_ts = since.as_deref().map(parse_time).transpose()?;
    let until_ts = until.as_deref().map(parse_time_end).transpose()?;
    let resp = transport::send(Request::Revoked {
        chat,
        since: since_ts,
        until: until_ts,
        limit,
    })?;
    print_value(&resp.data, &resolve(json_out))
}

pub fn cmd_calls(
    chat: Option<String>,
    missed_only: bool,
    since: Option<String>,
    until: Option<String>,
    limit: usize,
    json_out: bool,
) -> Result<()> {
    let since_ts = since.as_deref().map(parse_time).transpose()?;
    let until_ts = until.as_deref().map(parse_time_end).transpose()?;
    let resp = transport::send(Request::Calls {
        chat,
        missed_only,
        since: since_ts,
        until: until_ts,
        limit,
    })?;
    print_value(&resp.data, &resolve(json_out))
}

pub fn cmd_solitaires(
    chat: Option<String>,
    query: Option<String>,
    since: Option<String>,
    until: Option<String>,
    limit: usize,
    json_out: bool,
) -> Result<()> {
    let since_ts = since.as_deref().map(parse_time).transpose()?;
    let until_ts = until.as_deref().map(parse_time_end).transpose()?;
    let resp = transport::send(Request::Solitaires {
        chat,
        query,
        since: since_ts,
        until: until_ts,
        limit,
    })?;
    print_value(&resp.data, &resolve(json_out))
}

pub fn cmd_friend_requests(
    direction: Option<String>,
    query: Option<String>,
    since: Option<String>,
    until: Option<String>,
    limit: usize,
    json_out: bool,
) -> Result<()> {
    let since_ts = since.as_deref().map(parse_time).transpose()?;
    let until_ts = until.as_deref().map(parse_time_end).transpose()?;
    let resp = transport::send(Request::FriendRequests {
        direction,
        query,
        since: since_ts,
        until: until_ts,
        limit,
    })?;
    print_value(&resp.data, &resolve(json_out))
}

// ─── Local FTS5 Index (`wx index`) ───────────────────────────────────────────

pub fn cmd_index_status(json_out: bool) -> Result<()> {
    let st = index::status()?;
    print_value(&serde_json::to_value(st)?, &resolve(json_out))
}

pub fn cmd_index_build(rebuild: bool, max_per_table: Option<usize>, json_out: bool) -> Result<()> {
    let res = index::build(rebuild, max_per_table)?;
    print_value(&res, &resolve(json_out))
}

pub fn cmd_index_search(
    keyword: String,
    chats: Vec<String>,
    since: Option<String>,
    until: Option<String>,
    msg_type: Option<String>,
    limit: usize,
    json_out: bool,
) -> Result<()> {
    let since_ts = since.as_deref().map(parse_time).transpose()?;
    let until_ts = until.as_deref().map(parse_time_end).transpose()?;
    let type_val = msg_type
        .as_deref()
        .map(super::history::parse_msg_type_required)
        .transpose()?;
    let chats_opt = if chats.is_empty() { None } else { Some(chats) };
    let res = index::search(
        &keyword,
        chats_opt.as_deref(),
        since_ts,
        until_ts,
        type_val,
        limit,
    )?;
    print_value(&serde_json::to_value(res)?, &resolve(json_out))
}

pub fn cmd_index_clear(json_out: bool) -> Result<()> {
    let res = index::clear()?;
    print_value(&res, &resolve(json_out))
}

// ─── Media & Emoji (`wx media decrypt/voice-list`, `wx emoji`) ───────────────

pub fn cmd_media_decrypt(
    input: String,
    output: String,
    limit: Option<usize>,
    json_out: bool,
) -> Result<()> {
    let res = media::batch_decrypt_dat_dir(Path::new(&input), Path::new(&output), limit)?;
    print_value(&res, &resolve(json_out))
}

pub fn cmd_media_voice_list(chat: Option<String>, limit: usize, json_out: bool) -> Result<()> {
    let res = media::list_voices(chat.as_deref(), limit)?;
    print_value(&res, &resolve(json_out))
}

pub fn cmd_emoji_list(category: Option<String>, limit: usize, json_out: bool) -> Result<()> {
    let res = media::list_stickers(category.as_deref(), limit)?;
    print_value(&res, &resolve(json_out))
}

pub fn cmd_emoji_export(
    output: String,
    category: Option<String>,
    limit: usize,
    kvcomm: Option<String>,
    json_out: bool,
) -> Result<()> {
    let res = media::export_stickers(
        Path::new(&output),
        category.as_deref(),
        limit,
        kvcomm.as_deref(),
    )?;
    print_value(&res, &resolve(json_out))
}

// ─── Storage Audit & Quarantine (`wx storage`) ───────────────────────────────

pub fn cmd_storage_summary(top: usize, with_dbstat: bool, json_out: bool) -> Result<()> {
    let res = storage::summary(top, with_dbstat)?;
    print_value(&res, &resolve(json_out))
}

pub fn cmd_storage_files(
    min_mb: u64,
    limit: usize,
    scope: Option<String>,
    json_out: bool,
) -> Result<()> {
    let res = storage::large_files(min_mb, limit, scope.as_deref())?;
    print_value(&res, &resolve(json_out))
}

pub fn cmd_storage_snapshot(top: usize, json_out: bool) -> Result<()> {
    let snap = storage::save_snapshot(top)?;
    print_value(&serde_json::to_value(snap)?, &resolve(json_out))
}

pub fn cmd_storage_snapshots(json_out: bool) -> Result<()> {
    let list = storage::list_snapshots()?;
    print_value(&json!({ "count": list.len(), "snapshots": list }), &resolve(json_out))
}

pub fn cmd_storage_diff(from: Option<String>, to: Option<String>, json_out: bool) -> Result<()> {
    let res = storage::diff_snapshots(from.as_deref(), to.as_deref())?;
    print_value(&res, &resolve(json_out))
}

pub fn cmd_storage_clean_plan(
    scopes: Vec<String>,
    min_age_days: u64,
    json_out: bool,
) -> Result<()> {
    let plan = storage::create_clean_plan(&scopes, min_age_days)?;
    print_value(&serde_json::to_value(plan)?, &resolve(json_out))
}

pub fn cmd_storage_clean_apply(
    plan_id: String,
    yes: bool,
    allow_running: bool,
    json_out: bool,
) -> Result<()> {
    if !yes {
        bail!("安全确认：执行隔离清理必须显式传 --yes（先用 `wx storage clean-plan` 预览计划）");
    }
    let plan = storage::load_plan(&plan_id)?;
    let manifest = storage::apply_clean_plan(&plan, allow_running)?;
    print_value(&serde_json::to_value(manifest)?, &resolve(json_out))
}

pub fn cmd_storage_clean_restore(batch_id: String, json_out: bool) -> Result<()> {
    let acct = storage::account_dir_for_cli()?;
    let res = storage::restore_quarantine(&acct, &batch_id)?;
    print_value(&res, &resolve(json_out))
}

pub fn cmd_storage_clean_verify(batch_id: String, json_out: bool) -> Result<()> {
    let acct = storage::account_dir_for_cli()?;
    let res = storage::verify_quarantine(&acct, &batch_id)?;
    print_value(&res, &resolve(json_out))
}

pub fn cmd_storage_clean_gc(batch_id: String, force: bool, json_out: bool) -> Result<()> {
    if !force {
        bail!("永久删除隔离批次必须显式传 --force（此操作不可撤销）");
    }
    let acct = storage::account_dir_for_cli()?;
    let res = storage::gc_quarantine(&acct, &batch_id)?;
    print_value(&res, &resolve(json_out))
}

// ─── Official Accounts Curation (`wx articles`) ──────────────────────────────

fn collect_articles(
    limit: usize,
    account: Option<String>,
    since: Option<i64>,
    until: Option<i64>,
    unread: bool,
    browser_history: bool,
    rss_files: &[String],
) -> Result<Vec<ArticleItem>> {
    let mut lists: Vec<Vec<ArticleItem>> = Vec::new();

    // 1. Local biz_message_*.db via daemon
    if let Ok(resp) = transport::send(Request::BizArticles {
        limit,
        account,
        since,
        until,
        unread,
    }) {
        let mut db_items = Vec::new();
        for a in resp.data["articles"].as_array().cloned().unwrap_or_default() {
            let url = a["url"].as_str().unwrap_or("").to_string();
            let title = a["title"].as_str().unwrap_or("").to_string();
            let acc = a["account"].as_str().unwrap_or("").to_string();
            let digest = a["digest"].as_str().unwrap_or("").to_string();
            let ts = a["timestamp"].as_i64().unwrap_or(0);
            db_items.push(ArticleItem {
                canonical_id: crate::daemon::query::canonical_biz_article_id(&url),
                topic: biz::classify_topic(&title, &digest, &acc).to_string(),
                title,
                url,
                account: acc,
                account_username: a["account_username"].as_str().unwrap_or("").to_string(),
                digest,
                cover_url: a["cover_url"].as_str().unwrap_or("").to_string(),
                timestamp: ts,
                time: a["time"].as_str().unwrap_or("").to_string(),
                source: "biz_db".to_string(),
                body_markdown: None,
            });
        }
        lists.push(db_items);
    }

    // 2. Optional WeChat embedded Chromium History
    if browser_history {
        lists.push(biz::read_embedded_browser_history(since, until));
    }

    // 3. Optional local RSS/Atom XML or OPML files
    for path_str in rss_files {
        if let Ok(xml) = std::fs::read_to_string(path_str) {
            if path_str.to_ascii_lowercase().ends_with(".opml") {
                if let Ok(urls) = biz::parse_opml_urls(&xml) {
                    eprintln!("[articles] OPML 解析出 {} 个订阅源 URL", urls.len());
                }
            } else if let Ok(items) = biz::parse_rss_or_atom(&xml, path_str) {
                lists.push(items);
            }
        }
    }

    let mut merged = biz::merge_and_dedup_articles(lists);
    merged.truncate(limit);
    Ok(merged)
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_articles_list(
    limit: usize,
    account: Option<String>,
    since: Option<String>,
    until: Option<String>,
    unread: bool,
    browser_history: bool,
    rss_files: Vec<String>,
    json_out: bool,
) -> Result<()> {
    let since_ts = since.as_deref().map(parse_time).transpose()?;
    let until_ts = until.as_deref().map(parse_time_end).transpose()?;
    let merged = collect_articles(
        limit,
        account,
        since_ts,
        until_ts,
        unread,
        browser_history,
        &rss_files,
    )?;
    print_value(
        &json!({ "count": merged.len(), "articles": merged }),
        &resolve(json_out),
    )
}

pub fn cmd_articles_fetch(
    url: String,
    output: Option<String>,
    force_refresh: bool,
    json_out: bool,
) -> Result<()> {
    let res = biz::fetch_mp_article_markdown(&url, force_refresh)?;
    if let Some(ref out) = output {
        if let Some(md) = res["markdown"].as_str() {
            if let Some(parent) = Path::new(out).parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            std::fs::write(out, md)?;
        }
    }
    print_value(&res, &resolve(json_out))
}

#[allow(clippy::too_many_arguments)]
pub fn cmd_articles_digest(
    since: Option<String>,
    until: Option<String>,
    account: Option<String>,
    limit: usize,
    output_dir: String,
    fetch_bodies: bool,
    browser_history: bool,
    rss_files: Vec<String>,
    json_out: bool,
) -> Result<()> {
    let since_ts = match since.as_deref() {
        Some(s) => Some(parse_time(s)?),
        None => Some(parse_time("24h")?),
    };
    let until_ts = until.as_deref().map(parse_time_end).transpose()?;
    let articles = collect_articles(
        limit,
        account,
        since_ts,
        until_ts,
        false,
        browser_history,
        &rss_files,
    )?;
    let date_label = Local::now().format("%Y-%m-%d").to_string();
    let res = biz::write_article_digest(&articles, Path::new(&output_dir), &date_label, fetch_bodies)?;
    print_value(&res, &resolve(json_out))
}

pub fn cmd_articles_search(
    keyword: String,
    dir: String,
    limit: usize,
    json_out: bool,
) -> Result<()> {
    let res = biz::search_archive(Path::new(&dir), &keyword, limit)?;
    print_value(&res, &resolve(json_out))
}

pub fn cmd_articles_import_html(input: String, output_dir: String, json_out: bool) -> Result<()> {
    let res = biz::import_offline_html(Path::new(&input), Path::new(&output_dir))?;
    print_value(&res, &resolve(json_out))
}

// ─── Intelligence, Relations, Extras, Report & Style ─────────────────────────

#[allow(clippy::too_many_arguments)]
pub fn cmd_digest_group(
    since: Option<String>,
    until: Option<String>,
    chats: Vec<String>,
    focus: Vec<String>,
    recap_senders: Vec<String>,
    max_chats: usize,
    per_chat: usize,
    md_out: Option<String>,
    html_out: Option<String>,
    json_out: bool,
) -> Result<()> {
    let since_ts = match since.as_deref() {
        Some(s) => Some(parse_time(s)?),
        None => Some(parse_time("24h")?),
    };
    let until_ts = until.as_deref().map(parse_time_end).transpose()?;
    let raw = transport::send(Request::BatchHistory {
        chats: if chats.is_empty() { None } else { Some(chats) },
        chat_types: Some(vec!["group".into()]),
        since: since_ts,
        until: until_ts,
        max_chats,
        per_chat_limit: per_chat,
    })?;
    let ds = intel::parse_batch_dataset(&raw.data);
    let opts = GroupDigestOpts {
        focus_keywords: focus,
        recap_senders,
        owner_mentions: Vec::new(),
    };
    let digest = intel::analyze_groups(&ds, &opts);

    if let Some(ref mp) = md_out {
        let md = intel::render_group_digest_markdown(&digest);
        std::fs::write(mp, md)?;
        eprintln!("已写出 Markdown 群聊简报 → {}", mp);
    }
    if let Some(ref hp) = html_out {
        let html = html_report::render_intelligence_brief_html(
            "微信群聊情报简报",
            &digest,
            &json!({ "open_promise_count": 0, "open_promises": [], "queue": [] }),
            &[],
        );
        std::fs::write(hp, html)?;
        eprintln!("已写出交互式 HTML 简报 → {}", hp);
    }
    print_value(&digest, &resolve(json_out))
}

pub fn cmd_digest_contacts(
    since: Option<String>,
    max_chats: usize,
    json_out: bool,
) -> Result<()> {
    let since_ts = match since.as_deref() {
        Some(s) => Some(parse_time(s)?),
        None => Some(parse_time("30d")?),
    };
    let raw = transport::send(Request::BatchHistory {
        chats: None,
        chat_types: Some(vec!["private".into()]),
        since: since_ts,
        until: None,
        max_chats,
        per_chat_limit: 250,
    })?;
    let ds = intel::parse_batch_dataset(&raw.data);
    let res = intel::analyze_contacts_and_promises(&ds, Local::now().timestamp());
    print_value(&res, &resolve(json_out))
}

pub fn cmd_links(
    since: Option<String>,
    until: Option<String>,
    chats: Vec<String>,
    max_chats: usize,
    json_out: bool,
) -> Result<()> {
    let since_ts = match since.as_deref() {
        Some(s) => Some(parse_time(s)?),
        None => Some(parse_time("7d")?),
    };
    let until_ts = until.as_deref().map(parse_time_end).transpose()?;
    let raw = transport::send(Request::BatchHistory {
        chats: if chats.is_empty() { None } else { Some(chats) },
        chat_types: Some(vec!["group".into(), "private".into()]),
        since: since_ts,
        until: until_ts,
        max_chats,
        per_chat_limit: 300,
    })?;
    let ds = intel::parse_batch_dataset(&raw.data);
    print_value(&intel::analyze_links(&ds), &resolve(json_out))
}

pub fn cmd_relations(
    mode: &str,
    since: Option<String>,
    max_chats: usize,
    json_out: bool,
) -> Result<()> {
    let since_ts = match since.as_deref() {
        Some(s) => Some(parse_time(s)?),
        None => Some(parse_time("30d")?),
    };
    let chat_types = if mode == "leads" {
        Some(vec!["private".into(), "group".into()])
    } else {
        Some(vec!["private".into()])
    };
    let raw = transport::send(Request::BatchHistory {
        chats: None,
        chat_types,
        since: since_ts,
        until: None,
        max_chats,
        per_chat_limit: 250,
    })?;
    let ds = intel::parse_batch_dataset(&raw.data);
    let now_ts = Local::now().timestamp();
    let res = match mode {
        "bonds" => intel::analyze_bonds(&ds, now_ts),
        "reactivation" => intel::analyze_reactivation(&ds, now_ts),
        "leads" => intel::analyze_leads(&ds),
        _ => intel::analyze_awaiting(&ds, now_ts),
    };
    print_value(&res, &resolve(json_out))
}

pub fn cmd_extras(
    kind: &str,
    since: Option<String>,
    until: Option<String>,
    max_chats: usize,
    json_out: bool,
) -> Result<()> {
    let since_ts = match since.as_deref() {
        Some(s) => Some(parse_time(s)?),
        None => Some(parse_time("30d")?),
    };
    let until_ts = until.as_deref().map(parse_time_end).transpose()?;
    let raw = transport::send(Request::BatchHistory {
        chats: None,
        chat_types: Some(vec!["private".into(), "group".into()]),
        since: since_ts,
        until: until_ts,
        max_chats,
        per_chat_limit: 350,
    })?;
    let ds = intel::parse_batch_dataset(&raw.data);
    print_value(&intel::analyze_extras(&ds, kind), &resolve(json_out))
}

pub fn cmd_report(
    chat: Option<String>,
    since: Option<String>,
    until: Option<String>,
    max_chats: usize,
    html_out: Option<String>,
    json_out: bool,
) -> Result<()> {
    let since_ts = match since.as_deref() {
        Some(s) => Some(parse_time(s)?),
        None => Some(parse_time("30d")?),
    };
    let until_ts = until.as_deref().map(parse_time_end).transpose()?;
    let raw = transport::send(Request::BatchHistory {
        chats: chat.map(|c| vec![c]),
        chat_types: Some(vec!["private".into(), "group".into()]),
        since: since_ts,
        until: until_ts,
        max_chats,
        per_chat_limit: 500,
    })?;
    let ds = intel::parse_batch_dataset(&raw.data);
    let rep = intel::analyze_report(&ds);
    if let Some(ref hp) = html_out {
        std::fs::write(hp, html_report::render_report_html(&rep))?;
        eprintln!("已写出定量互动报告 HTML → {}", hp);
    }
    print_value(&rep, &resolve(json_out))
}

pub fn cmd_style(chat: Option<String>, since: Option<String>, json_out: bool) -> Result<()> {
    let since_ts = match since.as_deref() {
        Some(s) => Some(parse_time(s)?),
        None => Some(parse_time("30d")?),
    };
    let raw = transport::send(Request::BatchHistory {
        chats: None,
        chat_types: Some(vec!["private".into()]),
        since: since_ts,
        until: None,
        max_chats: 50,
        per_chat_limit: 200,
    })?;
    let ds = intel::parse_batch_dataset(&raw.data);
    print_value(&intel::analyze_style(&ds, chat.as_deref()), &resolve(json_out))
}

// ─── Personal Knowledge Base (`wx kb`) ───────────────────────────────────────

pub fn cmd_kb_init(dir: Option<String>, json_out: bool) -> Result<()> {
    let vault = dir.map(PathBuf::from).unwrap_or_else(kb::default_vault_dir);
    let res = kb::init_vault(&vault)?;
    print_value(&res, &resolve(json_out))
}

pub fn cmd_kb_sync(
    vault: Option<String>,
    since: Option<String>,
    max_chats: usize,
    include_articles: bool,
    include_favorites: bool,
    json_out: bool,
) -> Result<()> {
    let vault_dir = vault.map(PathBuf::from).unwrap_or_else(kb::default_vault_dir);
    let since_ts = match since.as_deref() {
        Some(s) => Some(parse_time(s)?),
        None => Some(parse_time("7d")?),
    };
    let raw = transport::send(Request::BatchHistory {
        chats: None,
        chat_types: Some(vec!["private".into(), "group".into()]),
        since: since_ts,
        until: None,
        max_chats,
        per_chat_limit: 200,
    })?;
    let ds = intel::parse_batch_dataset(&raw.data);

    let articles = if include_articles {
        collect_articles(100, None, since_ts, None, false, false, &[]).unwrap_or_default()
    } else {
        Vec::new()
    };
    let favs = if include_favorites {
        transport::send(Request::Favorites {
            limit: 100,
            fav_type: None,
            query: None,
        })
        .ok()
        .and_then(|r| r.data["favorites"].as_array().cloned())
        .unwrap_or_default()
    } else {
        Vec::new()
    };

    let res = kb::sync_vault(&vault_dir, &ds, &articles, &favs)?;
    print_value(&res, &resolve(json_out))
}

pub fn cmd_kb_lint(vault: Option<String>, json_out: bool) -> Result<()> {
    let vault_dir = vault.map(PathBuf::from).unwrap_or_else(kb::default_vault_dir);
    let res = kb::lint_vault(&vault_dir)?;
    print_value(&res, &resolve(json_out))
}

pub fn cmd_kb_report(
    since: Option<String>,
    output: String,
    max_chats: usize,
    json_out: bool,
) -> Result<()> {
    let since_ts = match since.as_deref() {
        Some(s) => Some(parse_time(s)?),
        None => Some(parse_time("7d")?),
    };
    let raw = transport::send(Request::BatchHistory {
        chats: None,
        chat_types: Some(vec!["private".into(), "group".into()]),
        since: since_ts,
        until: None,
        max_chats,
        per_chat_limit: 300,
    })?;
    let ds = intel::parse_batch_dataset(&raw.data);
    let group_digest = intel::analyze_groups(&ds, &GroupDigestOpts::default());
    let contacts_digest = intel::analyze_contacts_and_promises(&ds, Local::now().timestamp());
    let articles: Vec<Value> = transport::send(Request::BizArticles {
        limit: 80,
        account: None,
        since: since_ts,
        until: None,
        unread: false,
    })
    .ok()
    .and_then(|r| r.data["articles"].as_array().cloned())
    .unwrap_or_default();

    let title = format!("微信个人情报与知识库简报 · {}", Local::now().format("%Y-%m-%d"));
    let html = html_report::render_intelligence_brief_html(
        &title,
        &group_digest,
        &contacts_digest,
        &articles,
    );
    if let Some(parent) = Path::new(&output).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(&output, &html)?;
    print_value(
        &json!({
            "output": output,
            "bytes": html.len(),
            "groups_analyzed": group_digest["coverage"]["groups_analyzed"],
            "open_promises": contacts_digest["open_promise_count"],
            "articles": articles.len(),
        }),
        &resolve(json_out),
    )
}

pub fn cmd_kb_topic_create(id: String, name: String, keywords: Vec<String>, json_out: bool) -> Result<()> {
    let sp = kb::topic_create_in(&kb::topics_dir(), &id, &name, keywords)?;
    print_value(&serde_json::to_value(sp)?, &resolve(json_out))
}

pub fn cmd_kb_topic_list(json_out: bool) -> Result<()> {
    let list = kb::topic_list_in(&kb::topics_dir())?;
    print_value(&json!({ "count": list.len(), "topics": list }), &resolve(json_out))
}

pub fn cmd_kb_topic_show(id: String, unread_only: bool, json_out: bool) -> Result<()> {
    let mut sp = kb::topic_load_in(&kb::topics_dir(), &id)?;
    if unread_only {
        sp.items.retain(|i| !i.read);
    }
    print_value(&serde_json::to_value(sp)?, &resolve(json_out))
}

pub fn cmd_kb_topic_scan(id: String, since: Option<String>, json_out: bool) -> Result<()> {
    let dir = kb::topics_dir();
    let mut sp = kb::topic_load_in(&dir, &id)?;
    let since_ts = match since.as_deref() {
        Some(s) => Some(parse_time(s)?),
        None => Some(parse_time("30d")?),
    };
    let raw = transport::send(Request::BatchHistory {
        chats: None,
        chat_types: Some(vec!["private".into(), "group".into()]),
        since: since_ts,
        until: None,
        max_chats: 50,
        per_chat_limit: 200,
    })?;
    let ds = intel::parse_batch_dataset(&raw.data);
    let articles = collect_articles(100, None, since_ts, None, false, false, &[]).unwrap_or_default();
    let favs = transport::send(Request::Favorites {
        limit: 100,
        fav_type: None,
        query: None,
    })
    .ok()
    .and_then(|r| r.data["favorites"].as_array().cloned())
    .unwrap_or_default();

    let added = kb::topic_scan_data(&mut sp, &ds, &articles, &favs);
    kb::topic_save_in(&dir, &sp)?;
    print_value(
        &json!({
            "id": sp.id,
            "newly_added": added,
            "total_items": sp.items.len(),
        }),
        &resolve(json_out),
    )
}

pub fn cmd_kb_topic_dismiss(id: String, stable_key: String, json_out: bool) -> Result<()> {
    let res = kb::topic_dismiss_in(&kb::topics_dir(), &id, &stable_key)?;
    print_value(&res, &resolve(json_out))
}

pub fn cmd_kb_topic_delete(id: String, json_out: bool) -> Result<()> {
    let res = kb::topic_delete_in(&kb::topics_dir(), &id)?;
    print_value(&res, &resolve(json_out))
}

// ─── Native MCP (`wx mcp`) ───────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
pub fn cmd_mcp(
    http: Option<String>,
    token: Option<String>,
    max_bytes: usize,
    tool_prefix: String,
    tool_sep: String,
    toolsets: Vec<String>,
    strip_wxid: bool,
    redact: bool,
    print_config: bool,
) -> Result<()> {
    let normalized_toolsets = mcp::validate_toolsets(&toolsets)?;
    let cfg = McpConfig {
        max_bytes: max_bytes.max(8192),
        tool_prefix,
        tool_sep,
        strip_wxid,
        redact,
        toolsets: normalized_toolsets,
    };
    if print_config {
        return mcp::print_client_config(http.as_deref(), &cfg);
    }
    if let Some(addr) = http {
        let tok = token
            .or_else(|| std::env::var("WX_MCP_TOKEN").ok())
            .unwrap_or_default();
        mcp::run_http(&addr, &tok, cfg)
    } else {
        mcp::run_stdio(cfg)
    }
}
