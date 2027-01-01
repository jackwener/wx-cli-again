//! Upgraded chat exporter (`wx export` & `wx export-batch`):
//! Supports `markdown`, `obsidian`, `html` (zero-dep interactive single-file viewer),
//! `txt`, `json`, `jsonl`, `yaml`, `csv` (UTF-8 BOM + RFC 4180 + CRLF for Excel),
//! plus `--with-media` (shared manifest v2 keyed by `local_id:create_time`) and `--incremental`!

use super::history::{parse_time, parse_time_end};
use super::output::{emit_warnings, warning_block_markdown, warning_block_text, OutputOpts};
use super::transport;
use crate::biz::sanitize_filename;
use crate::html_report::render_chat_export_html;
use crate::ipc::Request;
use crate::kb::encode_markdown_link_target;
use anyhow::{bail, Result};
use chrono::Local;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

#[allow(clippy::too_many_arguments)]
pub fn cmd_export(
    chat: String,
    since: Option<String>,
    until: Option<String>,
    limit: usize,
    format: String,
    output: Option<String>,
    with_media: bool,
    incremental: bool,
    opts: OutputOpts,
) -> Result<()> {
    let mut since_ts = since.as_deref().map(parse_time).transpose()?;
    let until_ts = until.as_deref().map(parse_time_end).transpose()?;
    let (with_meta, debug_source) = opts.request_flags();

    // Incremental checkpoint support: load previous latest timestamp from `<output>.state.json`
    let state_path = if incremental {
        output
            .as_ref()
            .map(|o| PathBuf::from(format!("{}.state.json", o)))
    } else {
        None
    };
    let mut seen_keys: std::collections::HashSet<String> = std::collections::HashSet::new();
    if let Some(ref sp) = state_path {
        if let Ok(txt) = std::fs::read_to_string(sp) {
            if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                if let Some(last_ts) = v["last_timestamp"].as_i64() {
                    // 300s overlap window for safe incremental dedup
                    let overlap_since = last_ts.saturating_sub(300);
                    since_ts = Some(since_ts.map_or(overlap_since, |s| s.max(overlap_since)));
                }
                if let Some(arr) = v["seen_keys"].as_array() {
                    for k in arr {
                        if let Some(ks) = k.as_str() {
                            seen_keys.insert(ks.to_string());
                        }
                    }
                }
            }
        }
    }

    let req = Request::History {
        chat: chat.clone(),
        limit,
        offset: 0,
        since: since_ts,
        until: until_ts,
        after_ts: None,
        after_local_id: None,
        before_ts: None,
        before_local_id: None,
        msg_type: None,
        with_meta,
        debug_source,
    };

    let mut resp = transport::send(req)?;
    emit_warnings(&resp.data);
    if opts.should_redact() {
        crate::privacy::redact_value(&mut resp.data);
    }
    let mut messages = resp.data["messages"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let chat_name = resp.data["chat"].as_str().unwrap_or(&chat).to_string();
    let is_group = resp.data["is_group"].as_bool().unwrap_or(false);

    if incremental && !seen_keys.is_empty() {
        messages.retain(|m| {
            let key = format!(
                "{}:{}",
                m["local_id"].as_i64().unwrap_or(0),
                m["timestamp"].as_i64().unwrap_or(0)
            );
            !seen_keys.contains(&key)
        });
    }

    // Optional `--with-media` extraction into `<prefix>_assets/` + `manifest.json` (keyed by local_id:create_time)
    let mut media_links: HashMap<String, String> = HashMap::new();
    if with_media {
        let Some(ref out_file) = output else {
            bail!("使用 --with-media 时请同时指定 -o <输出文件路径>");
        };
        let assets_dir = assets_dir_for(Path::new(out_file));
        media_links = extract_chat_media_manifest(&chat, since_ts, until_ts, &assets_dir)?;
    }

    let count = messages.len();
    let text = format_export_payload(
        &format,
        &chat_name,
        is_group,
        &messages,
        &resp.data,
        &media_links,
    )?;

    match output {
        Some(ref path) => {
            if let Some(parent) = Path::new(path).parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent)?;
                }
            }
            if incremental
                && Path::new(path).exists()
                && matches!(format.as_str(), "jsonl" | "txt" | "markdown" | "obsidian")
            {
                use std::io::Write;
                let mut f = std::fs::OpenOptions::new().append(true).open(path)?;
                if !text.is_empty() {
                    writeln!(f, "\n{}", text)?;
                }
            } else {
                std::fs::write(path, &text)?;
            }
            if let Some(ref sp) = state_path {
                let max_ts = messages
                    .iter()
                    .filter_map(|m| m["timestamp"].as_i64())
                    .max()
                    .unwrap_or(0);
                for m in &messages {
                    seen_keys.insert(format!(
                        "{}:{}",
                        m["local_id"].as_i64().unwrap_or(0),
                        m["timestamp"].as_i64().unwrap_or(0)
                    ));
                }
                let mut recent_keys: Vec<String> = seen_keys.into_iter().collect();
                if recent_keys.len() > 2000 {
                    recent_keys.sort();
                    recent_keys = recent_keys.split_off(recent_keys.len() - 2000);
                }
                let _ = std::fs::write(
                    sp,
                    serde_json::to_string_pretty(&json!({
                        "chat": chat_name,
                        "last_timestamp": max_ts,
                        "seen_keys": recent_keys,
                        "updated_at": Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                    }))?,
                );
            }
            println!(
                "已导出 {} 条消息到 {}{}",
                count,
                path,
                if with_media {
                    format!("（附 {} 个媒体资产）", media_links.len())
                } else {
                    String::new()
                }
            );
        }
        None => println!("{}", text),
    }

    Ok(())
}

/// Batch export multiple chats into a target directory with per-chat failure isolation.
#[allow(clippy::too_many_arguments)]
pub fn cmd_export_batch(
    chats: Vec<String>,
    top: Option<usize>,
    since: Option<String>,
    until: Option<String>,
    limit: usize,
    format: String,
    output_dir: String,
    with_media: bool,
    opts: OutputOpts,
) -> Result<()> {
    let target_dir = PathBuf::from(&output_dir);
    std::fs::create_dir_all(&target_dir)?;

    let mut chat_list = chats;
    if chat_list.is_empty() {
        let n = top.unwrap_or(10);
        let resp = transport::send(Request::Sessions {
            limit: n,
            with_meta: false,
            debug_source: false,
        })?;
        for s in resp.data["sessions"]
            .as_array()
            .cloned()
            .unwrap_or_default()
        {
            if let Some(u) = s["username"].as_str() {
                chat_list.push(u.to_string());
            }
        }
    }

    let ext = match format.as_str() {
        "html" => "html",
        "json" => "json",
        "jsonl" => "jsonl",
        "yaml" => "yaml",
        "csv" => "csv",
        "txt" => "txt",
        _ => "md",
    };

    let mut succeeded = Vec::new();
    let mut failed = Vec::new();
    for c in chat_list {
        let fname = format!("{}.{}", sanitize_filename(&c, 48), ext);
        let out_path = target_dir.join(fname).display().to_string();
        match cmd_export(
            c.clone(),
            since.clone(),
            until.clone(),
            limit,
            format.clone(),
            Some(out_path.clone()),
            with_media,
            false,
            opts,
        ) {
            Ok(_) => succeeded.push(json!({ "chat": c, "output": out_path })),
            Err(e) => {
                eprintln!("[export-batch] 跳过 '{}': {}", c, e);
                failed.push(json!({ "chat": c, "error": e.to_string() }));
            }
        }
    }

    println!(
        "批量导出完成：成功 {} 个，失败 {} 个 → {}",
        succeeded.len(),
        failed.len(),
        target_dir.display()
    );
    Ok(())
}

pub fn format_export_payload(
    format: &str,
    chat_name: &str,
    is_group: bool,
    messages: &[Value],
    raw_resp: &Value,
    media_links: &HashMap<String, String>,
) -> Result<String> {
    let count = messages.len();
    match format {
        "json" => Ok(serde_json::to_string_pretty(&json!({
            "schema": "wx-message/v1",
            "chat": chat_name,
            "is_group": is_group,
            "count": count,
            "messages": messages,
            "meta": raw_resp.get("meta"),
        }))?),
        "jsonl" => {
            let mut out = String::new();
            for m in messages {
                out.push_str(&serde_json::to_string(m)?);
                out.push('\n');
            }
            Ok(out)
        }
        "yaml" => Ok(serde_yaml::to_string(raw_resp)?),
        "html" => Ok(render_chat_export_html(chat_name, is_group, messages)),
        "csv" => Ok(render_csv_rfc4180(chat_name, messages)),
        "obsidian" => Ok(render_obsidian_markdown(
            chat_name,
            is_group,
            messages,
            raw_resp,
            media_links,
        )),
        "txt" => {
            let group_str = if is_group { "[群]" } else { "" };
            let mut lines = vec![format!(
                "=== {}{} ({} 条) ===\n",
                chat_name, group_str, count
            )];
            if let Some(warn) = warning_block_text(raw_resp) {
                lines.push(warn);
                lines.push(String::new());
            }
            for m in messages {
                let time = m["time"].as_str().unwrap_or("");
                let sender = m["sender"].as_str().unwrap_or("");
                let content = m["content"].as_str().unwrap_or("");
                let sender_str = if !sender.is_empty() {
                    format!("{}: ", sender)
                } else {
                    String::new()
                };
                lines.push(format!("[{}] {}{}", time, sender_str, content));
            }
            Ok(lines.join("\n"))
        }
        _ => {
            // markdown (default)
            let group_str = if is_group { "（群聊）" } else { "" };
            let mut lines = vec![
                format!("# {}{}", chat_name, group_str),
                format!("\n> 导出 {} 条消息\n", count),
            ];
            if let Some(warn) = warning_block_markdown(raw_resp) {
                lines.push(warn);
            }
            for m in messages {
                let time = m["time"].as_str().unwrap_or("");
                let sender = m["sender"].as_str().unwrap_or("");
                let content = m["content"].as_str().unwrap_or("").replace('\n', "\n> ");
                let sender_md = if !sender.is_empty() {
                    format!("**{}**: ", sender)
                } else {
                    String::new()
                };
                let key = format!(
                    "{}:{}",
                    m["local_id"].as_i64().unwrap_or(0),
                    m["timestamp"].as_i64().unwrap_or(0)
                );
                let media_md = media_links
                    .get(&key)
                    .map(|rel| format!("\n\n![attachment]({})", encode_markdown_link_target(rel)))
                    .unwrap_or_default();
                lines.push(format!(
                    "### {}\n\n{}{}{}\n",
                    time, sender_md, content, media_md
                ));
            }
            Ok(lines.join("\n"))
        }
    }
}

/// Excel-compatible UTF-8 BOM + RFC 4180 quoting + CRLF CSV renderer.
pub fn render_csv_rfc4180(chat_name: &str, messages: &[Value]) -> String {
    let mut out = String::from("\u{FEFF}chat,time,timestamp,local_id,sender,type,content,url\r\n");
    for m in messages {
        let fields = [
            chat_name.to_string(),
            m["time"].as_str().unwrap_or("").to_string(),
            m["timestamp"].as_i64().unwrap_or(0).to_string(),
            m["local_id"].as_i64().unwrap_or(0).to_string(),
            m["sender"].as_str().unwrap_or("").to_string(),
            m["type"].as_str().unwrap_or("").to_string(),
            m["content"].as_str().unwrap_or("").to_string(),
            m["url"].as_str().unwrap_or("").to_string(),
        ];
        let row: Vec<String> = fields.into_iter().map(|f| csv_quote(&f)).collect();
        out.push_str(&row.join(","));
        out.push_str("\r\n");
    }
    out
}

fn csv_quote(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn render_obsidian_markdown(
    chat_name: &str,
    is_group: bool,
    messages: &[Value],
    raw_resp: &Value,
    media_links: &HashMap<String, String>,
) -> String {
    let today = Local::now().format("%Y-%m-%d").to_string();
    let mut out = String::new();
    out.push_str("---\n");
    out.push_str(&format!("title: \"{}\"\n", chat_name.replace('"', "\\\"")));
    out.push_str("type: wechat-chat\n");
    out.push_str(&format!("is_group: {}\n", is_group));
    out.push_str(&format!("exported_at: \"{}\"\n", today));
    out.push_str(&format!("message_count: {}\n", messages.len()));
    out.push_str("tags: [wechat, chat]\n");
    out.push_str("---\n\n");
    out.push_str(&format!("# {}\n\n", chat_name));
    if let Some(warn) = warning_block_markdown(raw_resp) {
        out.push_str(&warn);
        out.push('\n');
    }
    out.push_str(&format!(
        "> [!info] 导出摘要\n> 共 {} 条消息 · 导出日期 {}\n\n",
        messages.len(),
        today
    ));

    let mut current_day = String::new();
    for m in messages {
        let time = m["time"].as_str().unwrap_or("");
        let day = time.split_whitespace().next().unwrap_or("");
        if !day.is_empty() && day != current_day {
            out.push_str(&format!("## {}\n\n", day));
            current_day = day.to_string();
        }
        let sender = m["sender"].as_str().unwrap_or("消息");
        let content = m["content"].as_str().unwrap_or("");
        out.push_str(&format!(
            "- `{}` **{}**: {}\n",
            time,
            sender,
            content.replace('\n', "\n  ")
        ));
        let key = format!(
            "{}:{}",
            m["local_id"].as_i64().unwrap_or(0),
            m["timestamp"].as_i64().unwrap_or(0)
        );
        if let Some(rel) = media_links.get(&key) {
            out.push_str(&format!("  ![]({})\n", encode_markdown_link_target(rel)));
        }
    }
    out
}

fn assets_dir_for(output_file: &Path) -> PathBuf {
    let stem = output_file
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("chat");
    let parent = output_file.parent().unwrap_or(Path::new("."));
    parent.join(format!("{}_assets", stem))
}

/// Extract attachments for the exported window into `<prefix>_assets/` and merge into `manifest.json` v2
/// keyed by `local_id:create_time` (prevents cross-shard local_id collisions!).
fn extract_chat_media_manifest(
    chat: &str,
    since: Option<i64>,
    until: Option<i64>,
    assets_dir: &Path,
) -> Result<HashMap<String, String>> {
    std::fs::create_dir_all(assets_dir)?;
    let manifest_path = assets_dir.join("manifest.json");
    let mut manifest_entries: BTreeMap<String, Value> = if manifest_path.is_file() {
        std::fs::read_to_string(&manifest_path)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok())
            .and_then(|v| v["entries"].as_object().cloned())
            .map(|m| m.into_iter().collect())
            .unwrap_or_default()
    } else {
        BTreeMap::new()
    };

    let att_resp = transport::send(Request::Attachments {
        chat: chat.to_string(),
        kinds: Some(vec!["all".into()]),
        limit: 200,
        offset: 0,
        since,
        until,
        with_meta: false,
        debug_source: false,
    })?;

    let dir_name = assets_dir
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("assets");
    let mut links = HashMap::new();

    for att in att_resp.data["attachments"]
        .as_array()
        .cloned()
        .unwrap_or_default()
    {
        let lid = att["local_id"].as_i64().unwrap_or(0);
        let ts = att["timestamp"].as_i64().unwrap_or(0);
        let kind = att["kind"].as_str().unwrap_or("image");
        let Some(att_id) = att["attachment_id"].as_str() else {
            continue;
        };
        let key = format!("{}:{}", lid, ts);
        let ext_guess = match kind {
            "image" => "jpg",
            "video" => "mp4",
            "voice" => "silk",
            _ => "bin",
        };
        let target = assets_dir.join(format!("{}_{}.{}", lid, ts, ext_guess));
        if let Ok(ex_resp) = transport::send(Request::Extract {
            attachment_id: att_id.to_string(),
            output: target.display().to_string(),
            overwrite: true,
        }) {
            let real_fmt = ex_resp.data["format"].as_str().unwrap_or(ext_guess);
            let final_name = format!("{}_{}.{}", lid, ts, real_fmt);
            let final_path = assets_dir.join(&final_name);
            if final_path != target && target.exists() {
                let _ = std::fs::rename(&target, &final_path);
            }
            let rel = format!("{}/{}", dir_name, final_name);
            manifest_entries.insert(
                key.clone(),
                json!({
                    "kind": kind,
                    "format": real_fmt,
                    "rel_path": rel,
                    "local_id": lid,
                    "timestamp": ts,
                }),
            );
            links.insert(key, rel);
        }
    }

    let _ = std::fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&json!({
            "schema": "wx-media-manifest/v2",
            "updated_at": Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
            "count": manifest_entries.len(),
            "entries": manifest_entries,
        }))?,
    );

    Ok(links)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_has_utf8_bom_crlf_and_rfc4180_escaping() {
        let msgs = vec![json!({
            "time": "2026-12-20 10:00",
            "timestamp": 100,
            "local_id": 1,
            "sender": "Alice",
            "type": "文本",
            "content": "hello, \"world\"\nline2",
            "url": ""
        })];
        let csv = render_csv_rfc4180("群A", &msgs);
        assert!(csv.starts_with('\u{FEFF}'));
        assert!(csv.contains("\r\n"));
        assert!(csv.contains("\"hello, \"\"world\"\"\nline2\""));
    }

    #[test]
    fn jsonl_and_obsidian_format_cleanly() {
        let msgs = vec![json!({
            "time": "2026-12-20 10:00",
            "timestamp": 100,
            "local_id": 1,
            "sender": "Alice",
            "type": "文本",
            "content": "测试内容"
        })];
        let jsonl =
            format_export_payload("jsonl", "测试", false, &msgs, &json!({}), &HashMap::new())
                .unwrap();
        assert_eq!(jsonl.lines().count(), 1);
        let obs = format_export_payload(
            "obsidian",
            "测试",
            false,
            &msgs,
            &json!({}),
            &HashMap::new(),
        )
        .unwrap();
        assert!(obs.contains("type: wechat-chat"));
        assert!(obs.contains("## 2026-12-20"));
    }
}
