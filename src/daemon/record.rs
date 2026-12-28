//! Full-fidelity, fault-tolerant parser and renderer for WeChat merged-forward
//! chat records (`local_type == 49`, `appmsg_type == 19`, `<recorditem>`).
//!
//! Design goals:
//! 1. Never degrade valid merged-forward messages into `[链接] ...` when strict
//!    `roxmltree::Document::parse` fails due to control characters, bare `&`,
//!    non-XML prefixes, or malformed sibling tags.
//! 2. Properly handle nested `<dataitem>` / `<recordxml>` trees using balanced
//!    tag scanning (no premature `</dataitem>` truncation).
//! 3. Do NOT cap output at 10 items or 100 chars; expand all entries cleanly up
//!    to generous safety bounds (`DEFAULT_MAX_DEPTH = 12`, `DEFAULT_MAX_ITEMS = 5000`).

use roxmltree::{Document, Node};
use serde::Serialize;
use serde_json::{json, Value};

use super::query::{format_byte_size, fmt_time};

pub const DEFAULT_MAX_DEPTH: usize = 12;
pub const DEFAULT_MAX_ITEMS: usize = 5000;

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct RecordItem {
    pub index: usize,
    pub depth: usize,
    pub datatype: String,
    #[serde(rename = "type")]
    pub type_name: String,
    pub sender: String,
    pub time: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    pub content: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ext: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

#[derive(Debug, Clone, Serialize, serde::Deserialize)]
pub struct ParsedRecord {
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub desc: String,
    pub item_count: usize,
    pub truncated: bool,
    pub items: Vec<RecordItem>,
}

impl ParsedRecord {
    /// Format into human-readable multi-line text with NO 10-item cap and NO 100-char text cap.
    pub fn format_text(&self) -> String {
        let mut header = if !self.title.is_empty() {
            format!("[合并聊天记录] {}", self.title)
        } else {
            "[合并聊天记录]".to_string()
        };
        if self.item_count > 0 {
            header.push_str(&format!(" ({}条)", self.item_count));
        }

        let mut lines = vec![header];
        if self.items.is_empty() {
            if !self.desc.is_empty() {
                for line in self.desc.lines() {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        lines.push(format!("  {}", trimmed));
                    }
                }
            }
            return lines.join("\n");
        }

        for item in &self.items {
            let indent = "  ".repeat(item.depth + 1);
            let cont_indent = format!("{}  ", indent);
            let mut prefix = String::new();
            if !item.time.is_empty() {
                prefix.push('[');
                prefix.push_str(&item.time);
                prefix.push_str("] ");
            }
            if !item.sender.is_empty() {
                prefix.push_str(&item.sender);
                prefix.push_str(": ");
            }

            let normalized = normalize_multiline(&item.content);
            let mut content_lines = normalized.lines();
            let first = content_lines.next().unwrap_or("");
            lines.push(format!("{}- {}{}", indent, prefix, first));
            for extra in content_lines {
                lines.push(format!("{}{}", cont_indent, extra));
            }
        }

        if self.truncated {
            lines.push("  - ... (达到嵌套深度或安全条数上限，后续条目已截断)".to_string());
        }

        lines.join("\n")
    }

    /// Format into standalone Markdown document (used by `wx record -f markdown`).
    pub fn format_markdown(&self, chat: &str, sender: &str, time: &str, local_id: i64) -> String {
        let heading = if self.title.is_empty() {
            "合并聊天记录".to_string()
        } else {
            self.title.clone()
        };
        let mut out = Vec::new();
        out.push(format!("# {}", heading));
        out.push(String::new());
        out.push(format!(
            "> 会话: {} · 发送人: {} · 时间: {} · local_id: {} · 共 {} 条",
            chat,
            if sender.is_empty() { "未知" } else { sender },
            time,
            local_id,
            self.item_count
        ));
        out.push(String::new());

        if self.items.is_empty() {
            if !self.desc.is_empty() {
                out.push(self.desc.clone());
            } else {
                out.push("_（未解析出聊天记录子项）_".to_string());
            }
            return out.join("\n");
        }

        for item in &self.items {
            let indent = "  ".repeat(item.depth);
            let mut meta = Vec::new();
            if !item.time.is_empty() {
                meta.push(format!("`{}`", item.time));
            }
            if !item.sender.is_empty() {
                meta.push(format!("**{}**", item.sender));
            }
            let head = if meta.is_empty() {
                format!("{}.", item.index)
            } else {
                format!("{}. {}:", item.index, meta.join(" "))
            };
            let normalized = normalize_multiline(&item.content);
            let mut lines = normalized.lines();
            let first = lines.next().unwrap_or("");
            out.push(format!("{}- {} {}", indent, head, first));
            for extra in lines {
                out.push(format!("{}  > {}", indent, extra));
            }
        }

        if self.truncated {
            out.push(String::new());
            out.push("> 提示：达到安全嵌套深度或最大条目上限，后续记录已截断。".to_string());
        }

        out.join("\n")
    }

    pub fn file_count(&self) -> usize {
        self.items.iter().filter(|i| i.datatype == "8").count()
    }

    pub fn image_count(&self) -> usize {
        self.items.iter().filter(|i| i.datatype == "2").count()
    }

    /// Compact summary metadata attached to `history` / `context` messages without duplicating full item lists.
    pub fn to_summary_json(&self) -> Value {
        json!({
            "title": self.title,
            "item_count": self.item_count,
            "file_count": self.file_count(),
            "image_count": self.image_count(),
            "truncated": self.truncated,
        })
    }
}

/// Parse a WeChat merged-forward message (`appmsg_type == 19`) with default generous limits.
pub fn parse_record_appmsg(raw: &str) -> Option<ParsedRecord> {
    parse_record_appmsg_with_limits(raw, DEFAULT_MAX_DEPTH, DEFAULT_MAX_ITEMS)
}

/// Parse a WeChat merged-forward message with explicit depth & item limits.
pub fn parse_record_appmsg_with_limits(
    raw: &str,
    max_depth: usize,
    max_items: usize,
) -> Option<ParsedRecord> {
    let xml = strip_to_xml_start(raw);
    if !xml.contains("<appmsg") && !xml.contains("<recorditem") && !xml.contains("<recordinfo") {
        return None;
    }

    let mut title = String::new();
    let mut desc = String::new();
    let mut record_inner_xml: Option<String> = None;
    let mut items: Vec<RecordItem> = Vec::new();
    let mut truncated = false;

    // Strategy 1: try sanitized roxmltree DOM parse on the outer <msg>/<appmsg>.
    let sanitized_outer = sanitize_xml(xml);
    if let Ok(doc) = Document::parse(&sanitized_outer) {
        if let Some(appmsg) = doc.descendants().find(|n| n.has_tag_name("appmsg")) {
            title = direct_child_text(appmsg, "title").unwrap_or_default();
            desc = direct_child_text(appmsg, "des").unwrap_or_default();

            if let Some(rec_node) = direct_child(appmsg, "recorditem") {
                // Case 1a: <recorditem> contains direct nested <recordinfo>/<datalist>/<dataitem> elements.
                let has_child_elem = rec_node.children().any(|c| c.is_element());
                if has_child_elem {
                    collect_dom_record_items(
                        rec_node,
                        0,
                        max_depth,
                        max_items,
                        &mut items,
                        &mut truncated,
                    );
                }
                // Case 1b: <recorditem> contains escaped XML or CDATA text.
                if items.is_empty() {
                    let combined = collect_all_text_children(rec_node);
                    if !combined.is_empty() {
                        record_inner_xml = Some(combined);
                    }
                }
            }
        }
    }

    // Strategy 2: outer DOM failed or missed fields -> balanced tag extraction fallback.
    let scope = extract_balanced_tag_inner(xml, "appmsg").unwrap_or(xml);
    let outer_scope = strip_balanced_tag(scope, "recorditem");
    if title.is_empty() {
        if let Some(t) = extract_direct_tag_text(&outer_scope, "title") {
            title = clean_field_text(&t);
        }
    }
    if desc.is_empty() {
        if let Some(d) = extract_direct_tag_text(&outer_scope, "des") {
            desc = clean_field_text(&d);
        }
    }
    if items.is_empty() && record_inner_xml.is_none() {
        if let Some(inner) = extract_balanced_tag_inner(scope, "recorditem")
            .or_else(|| extract_balanced_tag_inner(xml, "recorditem"))
        {
            record_inner_xml = Some(inner.to_string());
        } else if xml.contains("<recordinfo") || xml.contains("<dataitem") {
            record_inner_xml = Some(xml.to_string());
        }
    }

    if items.is_empty() {
        if let Some(raw_inner) = record_inner_xml {
            let decoded = decode_nested_record_xml(&raw_inner);
            parse_recordinfo_payload(
                &decoded,
                0,
                max_depth,
                max_items,
                &mut items,
                &mut truncated,
            );
        }
    }

    // Re-index sequentially 1..=N
    for (idx, item) in items.iter_mut().enumerate() {
        item.index = idx + 1;
    }

    if title.is_empty() && desc.is_empty() && items.is_empty() {
        return None;
    }

    Some(ParsedRecord {
        title,
        desc,
        item_count: items.len(),
        truncated,
        items,
    })
}

/// Convert `ParsedRecord` into the legacy `Vec<Value>` shape expected by `query_ext::parse_forward_record`.
pub fn parse_forward_record_values(
    raw: &str,
    max_depth: usize,
    max_nodes: usize,
) -> (Vec<Value>, bool) {
    let Some(parsed) = parse_record_appmsg_with_limits(raw, max_depth, max_nodes) else {
        return (Vec::new(), false);
    };
    let vals = parsed
        .items
        .into_iter()
        .map(|it| serde_json::to_value(it).unwrap_or_else(|_| json!({})))
        .collect();
    (vals, parsed.truncated)
}

/// Decode `<recorditem>` payload: strip CDATA wrapper and unescape XML entities
/// until raw `<dataitem` / `<recordinfo` tags are visible (at most 2 passes).
fn decode_nested_record_xml(raw: &str) -> String {
    let mut current = strip_cdata(raw.trim()).trim().to_string();
    for _ in 0..2 {
        if current.contains("<dataitem") || current.contains("<recordinfo") {
            break;
        }
        if current.contains("&lt;") {
            current = unescape_xml_once(&current);
            current = strip_cdata(current.trim()).trim().to_string();
        } else {
            break;
        }
    }
    current
}

/// Parse `<recordinfo>...</recordinfo>` payload via sanitized DOM first, then
/// fall back to balanced tag scanning if strict XML parsing fails.
fn parse_recordinfo_payload(
    payload: &str,
    depth: usize,
    max_depth: usize,
    max_items: usize,
    out: &mut Vec<RecordItem>,
    truncated: &mut bool,
) {
    if depth > max_depth {
        *truncated = true;
        return;
    }
    if out.len() >= max_items {
        *truncated = true;
        return;
    }

    let trimmed = strip_to_xml_start(payload);
    if trimmed.is_empty() {
        return;
    }

    let before_len = out.len();
    let sanitized = sanitize_xml(trimmed);
    if let Ok(doc) = Document::parse(&sanitized) {
        collect_dom_record_items(
            doc.root_element(),
            depth,
            max_depth,
            max_items,
            out,
            truncated,
        );
        if out.len() > before_len {
            return;
        }
    }

    // Fallback: balanced tag scanner that never breaks on stray `<`, unescaped `&`, or bad sibling tags.
    parse_dataitems_tolerant(trimmed, depth, max_depth, max_items, out, truncated);
}

/// Recursively walk DOM `<datalist>` -> `<dataitem>` preserving nested depth and order.
fn collect_dom_record_items<'a, 'input>(
    container: Node<'a, 'input>,
    depth: usize,
    max_depth: usize,
    max_items: usize,
    out: &mut Vec<RecordItem>,
    truncated: &mut bool,
) {
    if depth > max_depth {
        *truncated = true;
        return;
    }

    // Locate immediate <dataitem> nodes: either under <datalist> or directly under <recordinfo>/<recorditem>.
    let mut direct_items: Vec<Node<'a, 'input>> = Vec::new();
    collect_immediate_dataitems(container, &mut direct_items);

    for item_node in direct_items {
        if out.len() >= max_items {
            *truncated = true;
            return;
        }
        if let Some(entry) = build_item_from_dom(item_node, depth) {
            out.push(entry);
        }

        // Check for nested forwarded records inside <recordxml> or nested <datalist> or escaped <datadesc>.
        if let Some(rec_xml_node) = direct_child(item_node, "recordxml") {
            let has_elem = rec_xml_node.children().any(|c| c.is_element());
            if has_elem {
                collect_dom_record_items(
                    rec_xml_node,
                    depth + 1,
                    max_depth,
                    max_items,
                    out,
                    truncated,
                );
            } else {
                let text = collect_all_text_children(rec_xml_node);
                if !text.is_empty() {
                    let decoded = decode_nested_record_xml(&text);
                    parse_recordinfo_payload(
                        &decoded,
                        depth + 1,
                        max_depth,
                        max_items,
                        out,
                        truncated,
                    );
                }
            }
        } else if let Some(nested_list) = direct_child(item_node, "datalist") {
            collect_dom_record_items(
                nested_list,
                depth + 1,
                max_depth,
                max_items,
                out,
                truncated,
            );
        } else if item_node.attribute("datatype") == Some("17") {
            if let Some(desc_raw) = direct_child_text(item_node, "datadesc") {
                if desc_raw.contains("<recordinfo")
                    || desc_raw.contains("&lt;recordinfo")
                    || desc_raw.contains("<dataitem")
                {
                    let decoded = decode_nested_record_xml(&desc_raw);
                    parse_recordinfo_payload(
                        &decoded,
                        depth + 1,
                        max_depth,
                        max_items,
                        out,
                        truncated,
                    );
                }
            }
        }
    }
}

fn collect_immediate_dataitems<'a, 'input>(
    node: Node<'a, 'input>,
    acc: &mut Vec<Node<'a, 'input>>,
) {
    for child in node.children().filter(|c| c.is_element()) {
        if child.has_tag_name("dataitem") {
            acc.push(child);
        } else if matches!(
            child.tag_name().name(),
            "recordinfo" | "datalist" | "recorditem" | "recordxml" | "favitem"
        ) {
            collect_immediate_dataitems(child, acc);
        }
    }
}

fn build_item_from_dom<'a, 'input>(item: Node<'a, 'input>, depth: usize) -> Option<RecordItem> {
    let datatype = item.attribute("datatype").unwrap_or("").trim().to_string();
    let data_id = item
        .attribute("dataid")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let sender = first_direct_child_text(item, &["sourcename", "datasrcname", "sourceusername"])
        .or_else(|| {
            direct_child(item, "dataitemsource").and_then(|src| {
                first_direct_child_text(src, &["sourcename", "realchatname", "fromusr"])
            })
        })
        .unwrap_or_default();
    let raw_time = first_direct_child_text(item, &["sourcetime", "srcMsgCreateTime"])
        .or_else(|| {
            direct_child(item, "dataitemsource")
                .and_then(|src| first_direct_child_text(src, &["sourcetime", "create_time"]))
        })
        .unwrap_or_default();
    let time = normalize_source_time(&raw_time);

    let title = direct_child_text(item, "datatitle")
        .or_else(|| {
            direct_child(item, "weburlitem").and_then(|n| direct_child_text(n, "title"))
        })
        .or_else(|| {
            direct_child(item, "appbranditem").and_then(|n| direct_child_text(n, "title"))
        })
        .unwrap_or_default();
    let datadesc = direct_child_text(item, "datadesc").unwrap_or_default();
    let ext = direct_child_text(item, "datafmt");
    let size_bytes = first_direct_child_text(item, &["datasize", "fullsize"])
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&n| n > 0);
    let md5 = first_direct_child_text(item, &["fullmd5", "thumbfullmd5"]);
    let duration = direct_child_text(item, "duration").and_then(|s| s.parse::<u64>().ok());

    let url = first_direct_child_text(item, &["link", "streamweburl", "streamdataurl"])
        .or_else(|| {
            direct_child(item, "weburlitem").and_then(|n| direct_child_text(n, "link"))
        });

    let loc_label = direct_child(item, "locitem")
        .and_then(|n| first_direct_child_text(n, &["poiname", "label"]));
    let web_desc = direct_child(item, "weburlitem").and_then(|n| direct_child_text(n, "desc"));
    let appbrand_name = direct_child(item, "appbranditem")
        .and_then(|n| first_direct_child_text(n, &["sourcedisplayname", "username"]));
    let finder_nick = direct_child(item, "finderFeed")
        .or_else(|| direct_child(item, "finderLive"))
        .and_then(|n| first_direct_child_text(n, &["nickname", "finderNickname"]));
    let finder_desc = direct_child(item, "finderFeed")
        .or_else(|| direct_child(item, "finderLive"))
        .and_then(|n| first_direct_child_text(n, &["desc", "description"]));

    build_record_item(RecordFields {
        depth,
        datatype,
        data_id,
        sender,
        time,
        title,
        datadesc,
        ext,
        size_bytes,
        md5,
        duration,
        url,
        loc_label,
        web_desc,
        appbrand_name,
        finder_nick,
        finder_desc,
    })
}

struct RecordFields {
    depth: usize,
    datatype: String,
    data_id: Option<String>,
    sender: String,
    time: String,
    title: String,
    datadesc: String,
    ext: Option<String>,
    size_bytes: Option<u64>,
    md5: Option<String>,
    duration: Option<u64>,
    url: Option<String>,
    loc_label: Option<String>,
    web_desc: Option<String>,
    appbrand_name: Option<String>,
    finder_nick: Option<String>,
    finder_desc: Option<String>,
}

fn build_record_item(f: RecordFields) -> Option<RecordItem> {
    let type_name = record_datatype_name(&f.datatype).to_string();

    let content = match f.datatype.as_str() {
        "1" => {
            if !f.datadesc.is_empty() {
                f.datadesc.clone()
            } else if !f.title.is_empty() {
                f.title.clone()
            } else {
                "[文本]".to_string()
            }
        }
        "2" => {
            let mut meta = Vec::new();
            if let Some(sz) = f.size_bytes {
                meta.push(format_byte_size(sz));
            }
            if let Some(ref e) = f.ext {
                if !e.is_empty() && e != "图片" {
                    meta.push(e.clone());
                }
            }
            let base = if !f.datadesc.is_empty() && f.datadesc != "[图片]" {
                format!("[图片] {}", f.datadesc)
            } else {
                "[图片]".to_string()
            };
            if meta.is_empty() {
                base
            } else {
                format!("{} ({})", base, meta.join(", "))
            }
        }
        "3" => match f.duration {
            Some(ms) if ms > 0 => {
                let secs = (ms + 500) / 1000;
                format!("[语音 {}s]", secs.max(1))
            }
            _ => "[语音]".to_string(),
        },
        "4" => {
            let mut meta = Vec::new();
            if let Some(d) = f.duration.filter(|&d| d > 0) {
                meta.push(format!("{}s", d));
            }
            if let Some(sz) = f.size_bytes {
                meta.push(format_byte_size(sz));
            }
            if meta.is_empty() {
                "[视频]".to_string()
            } else {
                format!("[视频] ({})", meta.join(", "))
            }
        }
        "5" => {
            let t = if !f.title.is_empty() {
                f.title.clone()
            } else if !f.datadesc.is_empty() {
                f.datadesc.clone()
            } else {
                f.web_desc.clone().unwrap_or_default()
            };
            match (t.is_empty(), f.url.as_deref().filter(|u| !u.is_empty())) {
                (false, Some(u)) => format!("[链接] {} ({})", t, u),
                (false, None) => format!("[链接] {}", t),
                (true, Some(u)) => format!("[链接] {}", u),
                (true, None) => "[链接]".to_string(),
            }
        }
        "6" => {
            let loc = f
                .loc_label
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| (!f.title.is_empty()).then_some(f.title.as_str()))
                .or_else(|| (!f.datadesc.is_empty()).then_some(f.datadesc.as_str()));
            match loc {
                Some(l) => format!("[位置] {}", l),
                None => "[位置]".to_string(),
            }
        }
        "8" => {
            let name = if !f.title.is_empty() {
                f.title.clone()
            } else {
                f.datadesc.clone()
            };
            let mut meta = Vec::new();
            if let Some(sz) = f.size_bytes {
                meta.push(format_byte_size(sz));
            }
            if let Some(ref e) = f.ext {
                if !e.is_empty() {
                    meta.push(e.clone());
                }
            }
            let base = if name.is_empty() {
                "[文件]".to_string()
            } else {
                format!("[文件] {}", name)
            };
            if meta.is_empty() {
                base
            } else {
                format!("{} ({})", base, meta.join(", "))
            }
        }
        "17" => {
            let t = if !f.title.is_empty() {
                f.title.clone()
            } else {
                "聊天记录".to_string()
            };
            format!("[合并聊天记录] {}", t)
        }
        "19" => {
            let app = f.appbrand_name.as_deref().unwrap_or("");
            match (app.is_empty(), f.title.is_empty()) {
                (false, false) => format!("[小程序] {}: {}", app, f.title),
                (false, true) => format!("[小程序] {}", app),
                (true, false) => format!("[小程序] {}", f.title),
                (true, true) => "[小程序]".to_string(),
            }
        }
        "22" | "23" => {
            let prefix = if f.datatype == "23" {
                "[视频号直播]"
            } else {
                "[视频号]"
            };
            let nick = f.finder_nick.as_deref().unwrap_or("");
            let desc = f
                .finder_desc
                .as_deref()
                .filter(|s| !s.is_empty())
                .or_else(|| (!f.datadesc.is_empty()).then_some(f.datadesc.as_str()))
                .unwrap_or("");
            match (nick.is_empty(), desc.is_empty()) {
                (false, false) => format!("{} {}: {}", prefix, nick, desc),
                (false, true) => format!("{} {}", prefix, nick),
                (true, false) => format!("{} {}", prefix, desc),
                (true, true) => prefix.to_string(),
            }
        }
        _ => {
            if !f.datadesc.is_empty() && !f.datadesc.starts_with("<recordinfo") {
                f.datadesc.clone()
            } else if !f.title.is_empty() {
                format!("[{}] {}", type_name, f.title)
            } else if let Some(ref e) = f.ext {
                format!("[{}]", e)
            } else if !f.datatype.is_empty() {
                format!("[{}]", type_name)
            } else {
                return None;
            }
        }
    };

    if content.is_empty() && f.sender.is_empty() {
        return None;
    }

    Some(RecordItem {
        index: 0,
        depth: f.depth,
        datatype: f.datatype,
        type_name,
        sender: f.sender,
        time: f.time,
        title: f.title,
        content,
        size_bytes: f.size_bytes,
        ext: f.ext,
        md5: f.md5,
        data_id: f.data_id,
        url: f.url,
    })
}

fn record_datatype_name(datatype: &str) -> &'static str {
    match datatype {
        "1" => "文本",
        "2" => "图片",
        "3" => "语音",
        "4" => "视频",
        "5" => "链接",
        "6" => "位置",
        "7" => "音乐",
        "8" => "文件",
        "10" | "11" => "商品",
        "16" => "名片",
        "17" => "合并聊天记录",
        "19" => "小程序",
        "21" => "笔记",
        "22" => "视频号",
        "23" => "视频号直播",
        "24" | "29" | "32" => "表情",
        _ => "消息",
    }
}

/// Fault-tolerant balanced `<dataitem ...>...</dataitem>` scanner for malformed XML.
fn parse_dataitems_tolerant(
    xml: &str,
    depth: usize,
    max_depth: usize,
    max_items: usize,
    out: &mut Vec<RecordItem>,
    truncated: &mut bool,
) {
    if depth > max_depth {
        *truncated = true;
        return;
    }

    let mut pos = 0usize;
    while let Some((_, open_attrs, body, next_pos)) = find_next_balanced_tag(xml, "dataitem", pos) {
        pos = next_pos;
        if out.len() >= max_items {
            *truncated = true;
            return;
        }

        // Separate any nested <recordxml> or <datalist> before reading own fields so
        // child <sourcename>/<datadesc> tags never shadow the parent item.
        let nested_recordxml = extract_balanced_tag_inner(body, "recordxml").map(str::to_string);
        let nested_datalist = if nested_recordxml.is_none() {
            extract_balanced_tag_inner(body, "datalist").map(str::to_string)
        } else {
            None
        };
        let own_body = strip_balanced_tag(body, "recordxml");
        let own_body = strip_balanced_tag(&own_body, "datalist");

        let datatype = extract_attr_from_open_tag(open_attrs, "datatype").unwrap_or_default();
        let data_id = extract_attr_from_open_tag(open_attrs, "dataid");
        let src_block = extract_balanced_tag_inner(&own_body, "dataitemsource").unwrap_or("");
        let sender =
            first_tag_text_tolerant(&own_body, &["sourcename", "datasrcname", "sourceusername"])
                .or_else(|| {
                    first_tag_text_tolerant(src_block, &["sourcename", "realchatname", "fromusr"])
                })
                .unwrap_or_default();
        let raw_time = first_tag_text_tolerant(&own_body, &["sourcetime", "srcMsgCreateTime"])
            .or_else(|| first_tag_text_tolerant(src_block, &["sourcetime", "create_time"]))
            .unwrap_or_default();
        let time = normalize_source_time(&raw_time);

        let web_block = extract_balanced_tag_inner(&own_body, "weburlitem").unwrap_or("");
        let appbrand_block = extract_balanced_tag_inner(&own_body, "appbranditem").unwrap_or("");
        let loc_block = extract_balanced_tag_inner(&own_body, "locitem").unwrap_or("");
        let finder_block = extract_balanced_tag_inner(&own_body, "finderFeed")
            .or_else(|| extract_balanced_tag_inner(&own_body, "finderLive"))
            .unwrap_or("");

        let title = extract_direct_tag_text(&own_body, "datatitle")
            .or_else(|| extract_direct_tag_text(web_block, "title"))
            .or_else(|| extract_direct_tag_text(appbrand_block, "title"))
            .map(|s| clean_field_text(&s))
            .unwrap_or_default();
        let datadesc = extract_direct_tag_text(&own_body, "datadesc")
            .map(|s| clean_field_text(&s))
            .unwrap_or_default();
        let ext = extract_direct_tag_text(&own_body, "datafmt").map(|s| clean_field_text(&s));
        let size_bytes = first_tag_text_tolerant(&own_body, &["datasize", "fullsize"])
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&n| n > 0);
        let md5 = first_tag_text_tolerant(&own_body, &["fullmd5", "thumbfullmd5"]);
        let duration = extract_direct_tag_text(&own_body, "duration")
            .and_then(|s| clean_field_text(&s).parse::<u64>().ok());
        let url = first_tag_text_tolerant(&own_body, &["link", "streamweburl", "streamdataurl"])
            .or_else(|| extract_direct_tag_text(web_block, "link").map(|s| clean_field_text(&s)));
        let loc_label = first_tag_text_tolerant(loc_block, &["poiname", "label"]);
        let web_desc = extract_direct_tag_text(web_block, "desc").map(|s| clean_field_text(&s));
        let appbrand_name =
            first_tag_text_tolerant(appbrand_block, &["sourcedisplayname", "username"]);
        let finder_nick = first_tag_text_tolerant(finder_block, &["nickname", "finderNickname"]);
        let finder_desc = first_tag_text_tolerant(finder_block, &["desc", "description"]);

        let desc_for_nested = if datatype == "17"
            && (datadesc.contains("<recordinfo")
                || datadesc.contains("&lt;recordinfo")
                || datadesc.contains("<dataitem"))
        {
            Some(datadesc.clone())
        } else {
            None
        };

        if let Some(entry) = build_record_item(RecordFields {
            depth,
            datatype,
            data_id,
            sender,
            time,
            title,
            datadesc,
            ext,
            size_bytes,
            md5,
            duration,
            url,
            loc_label,
            web_desc,
            appbrand_name,
            finder_nick,
            finder_desc,
        }) {
            out.push(entry);
        }

        if let Some(nested) = nested_recordxml
            .or(nested_datalist)
            .or(desc_for_nested)
        {
            let decoded = decode_nested_record_xml(&nested);
            parse_recordinfo_payload(
                &decoded,
                depth + 1,
                max_depth,
                max_items,
                out,
                truncated,
            );
        }
    }
}

// ─── XML Helpers & Sanitization ──────────────────────────────────────────────

fn strip_to_xml_start(s: &str) -> &str {
    let s = s.trim_start_matches('\u{FEFF}').trim();
    if s.starts_with('<') {
        return s;
    }
    for marker in ["<?xml", "<msg", "<appmsg", "<recordinfo", "<datalist", "<dataitem"] {
        if let Some(idx) = s.find(marker) {
            return &s[idx..];
        }
    }
    s
}

/// Sanitize WeChat XML for strict `roxmltree::Document::parse`:
/// - Strip UTF-8 BOM and XML 1.0 illegal control chars (preserving `\t`, `\n`, `\r`).
/// - Preserve `<![CDATA[...]]>` verbatim.
/// - Escape bare `&` outside CDATA so URLs/text with `&foo=1` don't fail DOM parsing.
pub(crate) fn sanitize_xml(input: &str) -> String {
    let input = input.trim_start_matches('\u{FEFF}').trim();
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len() + 32);
    let mut i = 0usize;

    while i < bytes.len() {
        // Preserve CDATA sections verbatim (only stripping illegal XML 1.0 control chars).
        if input[i..].starts_with("<![CDATA[") {
            let cdata_end = input[i + 9..]
                .find("]]>")
                .map(|rel| i + 9 + rel + 3)
                .unwrap_or(bytes.len());
            for ch in input[i..cdata_end].chars() {
                if is_valid_xml_char(ch) {
                    out.push(ch);
                }
            }
            i = cdata_end;
            continue;
        }

        let ch = input[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        if !is_valid_xml_char(ch) {
            i += ch_len;
            continue;
        }

        if ch == '&' {
            if is_valid_xml_entity(&input[i..]) {
                out.push('&');
            } else {
                out.push_str("&amp;");
            }
        } else {
            out.push(ch);
        }
        i += ch_len;
    }

    out
}

fn is_valid_xml_char(c: char) -> bool {
    let cp = c as u32;
    matches!(
        cp,
        0x09 | 0x0A | 0x0D | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF
    )
}

fn is_valid_xml_entity(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('&') else {
        return false;
    };
    let Some(semi) = rest.find(';') else {
        return false;
    };
    if semi == 0 || semi > 12 {
        return false;
    }
    let body = &rest[..semi];
    if matches!(body, "amp" | "lt" | "gt" | "quot" | "apos") {
        return true;
    }
    if let Some(hex) = body.strip_prefix("#x").or_else(|| body.strip_prefix("#X")) {
        return !hex.is_empty()
            && hex.bytes().all(|b| b.is_ascii_hexdigit())
            && u32::from_str_radix(hex, 16)
                .ok()
                .and_then(char::from_u32)
                .map(is_valid_xml_char)
                .unwrap_or(false);
    }
    if let Some(dec) = body.strip_prefix('#') {
        return !dec.is_empty()
            && dec.bytes().all(|b| b.is_ascii_digit())
            && dec
                .parse::<u32>()
                .ok()
                .and_then(char::from_u32)
                .map(is_valid_xml_char)
                .unwrap_or(false);
    }
    false
}

/// Single-pass XML entity decoder: decodes `&lt;`, `&gt;`, `&quot;`, `&apos;`,
/// `&amp;`, `&#NNN;`, `&#xHHH;` exactly ONCE (never double-unescapes `&amp;lt;`).
pub(crate) fn unescape_xml_once(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after = &rest[amp_idx + 1..];
        let mut decoded = None;
        if let Some(semi) = after.find(';') {
            if semi > 0 && semi <= 12 {
                let ent = &after[..semi];
                let ch_opt = match ent {
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "amp" => Some('&'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "nbsp" => Some(' '),
                    _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                        u32::from_str_radix(&ent[2..], 16)
                            .ok()
                            .and_then(char::from_u32)
                    }
                    _ if ent.starts_with('#') => {
                        ent[1..].parse::<u32>().ok().and_then(char::from_u32)
                    }
                    _ => None,
                };
                if let Some(c) = ch_opt {
                    decoded = Some((c, semi + 1));
                }
            }
        }
        if let Some((c, consumed)) = decoded {
            out.push(c);
            rest = &after[consumed..];
        } else {
            out.push('&');
            rest = after;
        }
    }
    out.push_str(rest);
    out
}

fn strip_cdata(s: &str) -> &str {
    s.strip_prefix("<![CDATA[")
        .and_then(|inner| inner.strip_suffix("]]>"))
        .unwrap_or(s)
}

fn clean_field_text(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some(inner) = trimmed
        .strip_prefix("<![CDATA[")
        .and_then(|s| s.strip_suffix("]]>"))
    {
        return inner.trim().to_string();
    }
    unescape_xml_once(trimmed).trim().to_string()
}

fn normalize_multiline(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n").trim().to_string()
}

fn normalize_source_time(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() {
        return String::new();
    }
    // 10-digit Unix seconds or 13-digit Unix milliseconds
    if t.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(v) = t.parse::<i64>() {
            if v >= 1_000_000_000_000 {
                return fmt_time(v / 1000, "%Y-%m-%d %H:%M:%S");
            } else if v >= 1_000_000_000 {
                return fmt_time(v, "%Y-%m-%d %H:%M:%S");
            }
        }
    }
    t.to_string()
}

fn direct_child<'a, 'input>(node: Node<'a, 'input>, tag: &str) -> Option<Node<'a, 'input>> {
    node.children()
        .find(|c| c.is_element() && c.has_tag_name(tag))
}

fn collect_all_text_children(node: Node<'_, '_>) -> String {
    let mut buf = String::new();
    for child in node.children() {
        if child.is_text() {
            if let Some(t) = child.text() {
                buf.push_str(t);
            }
        }
    }
    buf.trim().to_string()
}

fn direct_child_text(node: Node<'_, '_>, tag: &str) -> Option<String> {
    let child = direct_child(node, tag)?;
    let s = collect_all_text_children(child);
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn first_direct_child_text(node: Node<'_, '_>, tags: &[&str]) -> Option<String> {
    tags.iter().find_map(|tag| direct_child_text(node, tag))
}

/// Find byte offset of ASCII needle inside `haystack`.
fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Find next balanced `<tag ...>body</tag>` starting at byte offset `from`,
/// skipping `<![CDATA[...]]>` sections and respecting nested `<tag>` elements.
/// Uses byte-level ASCII scanning so it is 100% UTF-8 safe (never slices mid-char).
/// Returns `(open_start_offset, open_tag_attrs, body_slice, next_byte_offset)`.
fn find_next_balanced_tag<'a>(
    xml: &'a str,
    tag: &str,
    from: usize,
) -> Option<(usize, &'a str, &'a str, usize)> {
    let bytes = xml.as_bytes();
    let tag_bytes = tag.as_bytes();
    let tag_len = tag_bytes.len();
    let mut i = from;

    while i < bytes.len() {
        if bytes[i] == b'<' {
            if bytes[i..].starts_with(b"<![CDATA[") {
                i = find_bytes(&bytes[i + 9..], b"]]>")
                    .map(|r| i + 9 + r + 3)
                    .unwrap_or(bytes.len());
                continue;
            }
            if bytes[i + 1..].starts_with(tag_bytes) {
                let after_name = i + 1 + tag_len;
                if after_name < bytes.len()
                    && matches!(bytes[after_name], b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/')
                {
                    let gt_rel = find_tag_close_gt(&bytes[after_name..])?;
                    let open_end = after_name + gt_rel;
                    let open_attrs = &xml[after_name..open_end];
                    // Self-closing <tag .../>
                    if open_attrs.trim_end().ends_with('/') {
                        i = open_end + 1;
                        continue;
                    }
                    let body_start = open_end + 1;
                    // Scan forward tracking nesting depth for `<tag` vs `</tag>`
                    let mut depth = 1usize;
                    let mut j = body_start;
                    while j < bytes.len() {
                        if bytes[j] == b'<' {
                            if bytes[j..].starts_with(b"<![CDATA[") {
                                j = find_bytes(&bytes[j + 9..], b"]]>")
                                    .map(|r| j + 9 + r + 3)
                                    .unwrap_or(bytes.len());
                                continue;
                            }
                            // Closing tag `</tag>`
                            if bytes[j + 1..].starts_with(b"/")
                                && bytes[j + 2..].starts_with(tag_bytes)
                            {
                                let after_close = j + 2 + tag_len;
                                if after_close < bytes.len()
                                    && matches!(
                                        bytes[after_close],
                                        b'>' | b' ' | b'\t' | b'\r' | b'\n'
                                    )
                                {
                                    if let Some(cgt) = bytes[after_close..]
                                        .iter()
                                        .position(|&b| b == b'>')
                                    {
                                        depth -= 1;
                                        let close_end = after_close + cgt + 1;
                                        if depth == 0 {
                                            return Some((
                                                i,
                                                open_attrs,
                                                &xml[body_start..j],
                                                close_end,
                                            ));
                                        }
                                        j = close_end;
                                        continue;
                                    }
                                }
                            } else if bytes[j + 1..].starts_with(tag_bytes) {
                                let after_nested = j + 1 + tag_len;
                                if after_nested < bytes.len()
                                    && matches!(
                                        bytes[after_nested],
                                        b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/'
                                    )
                                {
                                    if let Some(ngt) = find_tag_close_gt(&bytes[after_nested..]) {
                                        let nested_attrs = &xml[after_nested..after_nested + ngt];
                                        if !nested_attrs.trim_end().ends_with('/') {
                                            depth += 1;
                                        }
                                        j = after_nested + ngt + 1;
                                        continue;
                                    }
                                }
                            }
                        }
                        j += 1;
                    }
                    // Unclosed tag fallback: take rest of string
                    return Some((i, open_attrs, &xml[body_start..], bytes.len()));
                }
            }
        }
        i += 1;
    }
    None
}

/// Find `>` closing an opening tag, skipping quoted attribute values.
fn find_tag_close_gt(bytes: &[u8]) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (idx, &b) in bytes.iter().enumerate() {
        match quote {
            Some(q) => {
                if b == q {
                    quote = None;
                }
            }
            None => {
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'>' {
                    return Some(idx);
                }
            }
        }
    }
    None
}

fn extract_balanced_tag_inner<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    find_next_balanced_tag(xml, tag, 0).map(|(_, _, body, _)| body)
}

fn strip_balanced_tag(xml: &str, tag: &str) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut pos = 0usize;
    while pos < xml.len() {
        if let Some((open_start, _, _, next_pos)) = find_next_balanced_tag(xml, tag, pos) {
            out.push_str(&xml[pos..open_start]);
            pos = next_pos;
        } else {
            out.push_str(&xml[pos..]);
            break;
        }
    }
    out
}

fn extract_direct_tag_text(xml: &str, tag: &str) -> Option<String> {
    let inner = extract_balanced_tag_inner(xml, tag)?;
    let trimmed = inner.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn first_tag_text_tolerant(xml: &str, tags: &[&str]) -> Option<String> {
    tags.iter()
        .find_map(|tag| extract_direct_tag_text(xml, tag))
        .map(|s| clean_field_text(&s))
        .filter(|s| !s.is_empty())
}

fn extract_attr_from_open_tag(attrs: &str, name: &str) -> Option<String> {
    let bytes = attrs.as_bytes();
    for quote in ['"', '\''] {
        let pat = format!("{}={}", name, quote);
        let mut start = 0usize;
        while let Some(rel) = attrs[start..].find(&pat) {
            let pos = start + rel;
            let at_boundary = pos == 0 || bytes[pos - 1].is_ascii_whitespace();
            let val_start = pos + pat.len();
            if at_boundary {
                if let Some(end_rel) = attrs[val_start..].find(quote) {
                    let val = attrs[val_start..val_start + end_rel].trim();
                    if !val.is_empty() {
                        return Some(unescape_xml_once(val));
                    }
                }
            }
            start = val_start;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_more_than_ten_items_without_truncation() {
        let mut inner = String::from("<recordinfo><datalist count=\"25\">");
        for i in 1..=25 {
            inner.push_str(&format!(
                "<dataitem datatype=\"1\" dataid=\"id_{i}\"><sourcename>成员{i}</sourcename><sourcetime>2026-10-10 10:{i:02}:00</sourcetime><datadesc>第{i}条消息内容，这是一段超过100个字符的长文本测试：0123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890123456789END</datadesc></dataitem>"
            ));
        }
        inner.push_str("</datalist></recordinfo>");
        let escaped = inner
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;");
        let xml = format!(
            "<msg><appmsg><title>群聊的聊天记录</title><type>19</type><recorditem>{}</recorditem></appmsg></msg>",
            escaped
        );

        let parsed = parse_record_appmsg(&xml).expect("should parse 25 items");
        assert_eq!(parsed.item_count, 25);
        assert!(!parsed.truncated);
        assert!(parsed.items[24].content.ends_with("END"));
        let formatted = parsed.format_text();
        assert!(formatted.contains("群聊的聊天记录 (25条)"));
        assert!(formatted.contains("成员25: 第25条消息内容"));
        assert!(formatted.contains("END"));
        assert!(!formatted.contains("还有"));
    }

    #[test]
    fn recovers_from_bare_ampersand_control_chars_and_broken_outer_xml() {
        let xml = "wxid_sender:\n\u{FEFF}<?xml version=\"1.0\"?>\n<msg>\n  <broken_tag attr=1&2>\n  <appmsg appid=\"\" sdkver=\"0\">\n    <title>群聊的聊天记录</title>\n    <type>19</type>\n    <url>https://example.com/?a=1&b=2</url>\n    <recorditem><![CDATA[<recordinfo><datalist count=\"3\"><dataitem datatype=\"8\" dataid=\"d0\"><sourcename>Alice</sourcename><sourcetime>2026-10-10 09:00</sourcetime><datatitle>design_pack.zip</datatitle><datasize>1572864</datasize><datafmt>zip</datafmt></dataitem><dataitem datatype=\"1\"><sourcename>Bob</sourcename><sourcetime>2026-10-10 09:05</sourcetime><datadesc>A & B \x07测试 &lt;tag&gt;</datadesc></dataitem><dataitem datatype=\"2\"><sourcename>Alice</sourcename><datasize>120400</datasize><datafmt>jpg</datafmt></dataitem></datalist></recordinfo>]]></recorditem>\n  </appmsg>\n</msg>";

        let parsed = parse_record_appmsg(xml).expect("should recover from malformed XML");
        assert_eq!(parsed.title, "群聊的聊天记录");
        assert_eq!(parsed.item_count, 3);
        assert_eq!(parsed.items[0].datatype, "8");
        assert!(parsed.items[0].content.contains("[文件] design_pack.zip"));
        assert!(parsed.items[0].content.contains("1.5 MB"));
        assert_eq!(parsed.items[0].size_bytes, Some(1572864));
        assert_eq!(parsed.items[1].sender, "Bob");
        assert!(parsed.items[1].content.contains("A & B"));
        assert!(parsed.items[1].content.contains("<tag>"));
        assert_eq!(parsed.items[2].type_name, "图片");
    }

    #[test]
    fn preserves_nested_forward_records_without_premature_close() {
        let xml = r#"<msg><appmsg><title>外层合集</title><type>19</type><recorditem><![CDATA[
<recordinfo><datalist>
  <dataitem datatype="1"><sourcename>甲</sourcename><datadesc>外层第一条</datadesc></dataitem>
  <dataitem datatype="17">
    <sourcename>乙</sourcename>
    <datatitle>内层合集</datatitle>
    <recordxml>
      <recordinfo><datalist>
        <dataitem datatype="1"><sourcename>丙</sourcename><datadesc>内层消息1</datadesc></dataitem>
        <dataitem datatype="1"><sourcename>丁</sourcename><datadesc>内层消息2</datadesc></dataitem>
      </datalist></recordinfo>
    </recordxml>
  </dataitem>
  <dataitem datatype="1"><sourcename>甲</sourcename><datadesc>外层最后一条</datadesc></dataitem>
</datalist></recordinfo>
]]></recorditem></appmsg></msg>"#;

        let parsed = parse_record_appmsg(xml).expect("nested forward should parse");
        assert_eq!(parsed.item_count, 5);
        assert_eq!(parsed.items[0].depth, 0);
        assert_eq!(parsed.items[1].depth, 0);
        assert_eq!(parsed.items[1].content, "[合并聊天记录] 内层合集");
        assert_eq!(parsed.items[2].depth, 1);
        assert_eq!(parsed.items[2].sender, "丙");
        assert_eq!(parsed.items[3].depth, 1);
        assert_eq!(parsed.items[3].sender, "丁");
        assert_eq!(parsed.items[4].depth, 0);
        assert_eq!(parsed.items[4].content, "外层最后一条");
    }

    #[test]
    fn single_pass_unescape_does_not_double_decode() {
        assert_eq!(
            unescape_xml_once("a &amp;lt; b &lt;c&gt; &#10;"),
            "a &lt; b <c> \n"
        );
    }

    #[test]
    fn tolerant_fallback_handles_multibyte_utf8_and_malformed_inner_xml() {
        // Broken <unclosed tag inside inner <recordinfo> forces balanced fallback path with CJK + emoji.
        let xml = "<msg><appmsg><title>中文合集🚀</title><type>19</type><recorditem><![CDATA[<recordinfo><broken attr=1><datalist><dataitem datatype=\"1\"><sourcename>张三🎉</sourcename><sourcetime>2026-12-04 10:00</sourcetime><datadesc>中文内容 &amp; emoji 🚀</datadesc></dataitem><dataitem datatype=\"8\"><sourcename>李四</sourcename><datatitle>sample_v2.pdf</datatitle><datasize>2048</datasize><datafmt>pdf</datafmt></dataitem></datalist></recordinfo>]]></recorditem></appmsg></msg>";
        let parsed = parse_record_appmsg(xml).expect("fallback scanner must handle UTF-8 cleanly");
        assert_eq!(parsed.title, "中文合集🚀");
        assert_eq!(parsed.item_count, 2);
        assert_eq!(parsed.file_count(), 1);
        assert_eq!(parsed.items[0].sender, "张三🎉");
        assert_eq!(parsed.items[0].content, "中文内容 & emoji 🚀");
        assert_eq!(parsed.items[1].content, "[文件] sample_v2.pdf (2 KB, pdf)");
    }

    #[test]
    fn strip_balanced_tag_preserves_similar_prefix_and_cdata_before_real_tag() {
        let xml = "<datalist_extra>keep1</datalist_extra><![CDATA[<datalist>keep2</datalist>]]><datalist>drop</datalist><tail>keep3</tail>";
        let stripped = strip_balanced_tag(xml, "datalist");
        assert!(stripped.contains("<datalist_extra>keep1</datalist_extra>"));
        assert!(stripped.contains("<![CDATA[<datalist>keep2</datalist>]]>"));
        assert!(!stripped.contains("drop"));
        assert!(stripped.contains("<tail>keep3</tail>"));
    }

    #[test]
    fn extract_attr_respects_attribute_name_boundaries() {
        assert_eq!(
            extract_attr_from_open_tag(r#" custom_datatype="99" datatype="8""#, "datatype")
                .as_deref(),
            Some("8")
        );
        assert_eq!(
            extract_attr_from_open_tag(r#"datatype="1""#, "datatype").as_deref(),
            Some("1")
        );
    }

    #[test]
    fn fallback_outer_title_does_not_leak_nested_recorditem_title() {
        // Broken outer XML with NO outer <title>, while inner <recorditem> has a <title> inside <weburlitem>.
        let xml = r#"<msg><broken attr=1&2><appmsg><type>19</type><recorditem><recordinfo><datalist><dataitem datatype="5"><sourcename>Alice</sourcename><weburlitem><title>内嵌文章标题</title><link>https://example.com</link></weburlitem></dataitem></datalist></recordinfo></recorditem></appmsg></msg>"#;
        let parsed = parse_record_appmsg(xml).expect("should parse");
        assert_eq!(parsed.title, "");
        assert_eq!(parsed.item_count, 1);
        assert!(parsed.items[0].content.contains("内嵌文章标题"));
    }
}
