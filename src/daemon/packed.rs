//! Pure-Rust, zero-dependency parsers for WeChat 4.x optional binary/XML fields:
//! - `packed_info_data` protobuf field `5.2`: client-cached voice-to-text transcripts (`local_type == 34`)
//! - `FMessageTable.fmessage_detail_buf_` protobuf field `1.2`: friend-request verification text
//! - `<voicemsg voicelength="...">`: voice message duration in seconds
//! - `local_type == 50` VoIP XML: structured call metadata (voice/video, outcome, duration)

use rusqlite::Connection;
use serde_json::{json, Value};

/// Maximum `packed_info_data` / `fmessage_detail_buf_` BLOB size we will inspect (64 KiB).
pub const MAX_PACKED_BYTES: usize = 65_536;

/// Maximum UTF-8 bytes returned for an extracted voice transcript.
pub const MAX_TRANSCRIPT_BYTES: usize = 16_384;

/// Probe whether `table` has a `packed_info_data` column and return a safe SQL expression
/// that only materializes voice-message (`lo32 == 34`) BLOBs within `MAX_PACKED_BYTES`.
pub fn voice_packed_select_expr(conn: &Connection, table: &str) -> &'static str {
    let sql = format!("PRAGMA table_info([{}])", table);
    let has_col = conn
        .prepare(&sql)
        .and_then(|mut stmt| {
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                if let Ok(name) = r.get::<_, String>(1) {
                    if name.eq_ignore_ascii_case("packed_info_data") {
                        return Ok(true);
                    }
                }
            }
            Ok(false)
        })
        .unwrap_or(false);

    if has_col {
        "CASE WHEN (local_type & 4294967295) = 34 AND typeof(packed_info_data) = 'blob' AND length(packed_info_data) <= 65536 THEN packed_info_data END"
    } else {
        "NULL"
    }
}

/// Strictly decode a single length-delimited protobuf field (`wire_type == 2`) while
/// validating the framing of the entire enclosing message (rejects truncated/malformed/ambiguous blobs).
pub fn extract_protobuf_bytes_field(data: &[u8], target_field: u32) -> Option<&[u8]> {
    let mut pos = 0usize;
    let mut found: Option<&[u8]> = None;

    while pos < data.len() {
        let tag = read_varint_strict(data, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;
        if field_num == 0 || field_num >= (1u64 << 29) {
            return None;
        }
        match wire_type {
            0 => {
                let _ = read_varint_strict(data, &mut pos)?;
            }
            1 => {
                pos = pos.checked_add(8)?;
                if pos > data.len() {
                    return None;
                }
            }
            2 => {
                let len = usize::try_from(read_varint_strict(data, &mut pos)?).ok()?;
                let end = pos.checked_add(len)?;
                if end > data.len() {
                    return None;
                }
                if field_num == target_field as u64 {
                    if found.is_some() {
                        // Ambiguous duplicate field
                        return None;
                    }
                    found = Some(&data[pos..end]);
                }
                pos = end;
            }
            5 => {
                pos = pos.checked_add(4)?;
                if pos > data.len() {
                    return None;
                }
            }
            _ => return None,
        }
    }

    if pos != data.len() {
        return None;
    }
    found
}

fn read_varint_strict(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0u32;
    while shift < 64 {
        let b = *data.get(*pos)?;
        *pos += 1;
        if (shift == 63 && b > 1) || (shift > 0 && b == 0) {
            return None;
        }
        value |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some(value);
        }
        shift += 7;
    }
    None
}

fn clean_extracted_text(raw: &[u8], max_bytes: usize) -> Option<String> {
    let s = std::str::from_utf8(raw).ok()?;
    let cleaned: String = s
        .chars()
        .filter(|&c| c == '\n' || c == '\t' || !c.is_control())
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= max_bytes {
        return Some(trimmed.to_string());
    }
    let mut end = max_bytes;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let cut = trimmed[..end].trim_end();
    if cut.is_empty() {
        None
    } else {
        Some(cut.to_string())
    }
}

/// Extract WeChat client-cached voice-to-text transcript from `packed_info_data` (protobuf `5.2`).
pub fn extract_voice_transcript(blob: &[u8]) -> Option<String> {
    if blob.is_empty() || blob.len() > MAX_PACKED_BYTES {
        return None;
    }
    let outer = extract_protobuf_bytes_field(blob, 5)?;
    let inner = extract_protobuf_bytes_field(outer, 2)?;
    clean_extracted_text(inner, MAX_TRANSCRIPT_BYTES)
}

/// Extract friend-request verification text from `FMessageTable.fmessage_detail_buf_` (protobuf `1.2`).
pub fn extract_fmessage_detail_text(blob: &[u8]) -> Option<String> {
    if blob.is_empty() || blob.len() > MAX_PACKED_BYTES {
        return None;
    }
    let outer = extract_protobuf_bytes_field(blob, 1)?;
    let inner = extract_protobuf_bytes_field(outer, 2)?;
    clean_extracted_text(inner, MAX_TRANSCRIPT_BYTES)
}

/// Parse voice duration (rounded seconds, >= 1) from `<voicemsg ... voicelength="12340" .../>`.
pub fn parse_voice_duration_secs(xml: &str) -> Option<u64> {
    let idx = xml.find("voicelength=")?;
    let rest = &xml[idx + "voicelength=".len()..];
    let quote = rest.as_bytes().first().copied()?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    let after_q = &rest[1..];
    let end = after_q.find(quote as char)?;
    let ms: u64 = after_q[..end].trim().parse().ok()?;
    if ms == 0 {
        return None;
    }
    Some(((ms + 500) / 1000).max(1))
}

/// Render human-readable voice content combining duration and cached client transcript when present.
pub fn format_voice_content(xml: &str, transcript: Option<&str>) -> String {
    let label = match parse_voice_duration_secs(xml) {
        Some(secs) => format!("[语音 {}s]", secs),
        None => "[语音]".to_string(),
    };
    match transcript.map(str::trim).filter(|s| !s.is_empty()) {
        Some(text) => format!("{} {}", label, text),
        None => label,
    }
}

/// Attach optional `voice_transcript` / `voice_duration_sec` fields onto a voice message JSON object.
pub fn attach_voice_fields(msg: &mut Value, xml: &str, transcript: Option<&str>) {
    let Some(obj) = msg.as_object_mut() else {
        return;
    };
    if let Some(secs) = parse_voice_duration_secs(xml) {
        obj.insert("voice_duration_sec".into(), json!(secs));
    }
    if let Some(t) = transcript.map(str::trim).filter(|s| !s.is_empty()) {
        obj.insert("voice_transcript".into(), Value::String(t.to_string()));
    }
}

/// Structured metadata parsed from WeChat VoIP call messages (`local_type == 50`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallMeta {
    pub kind: &'static str,    // "voice" | "video"
    pub outcome: &'static str, // "answered" | "missed" | "cancelled" | "declined" | "busy" | "unknown"
    pub duration_sec: Option<u64>,
    pub status_text: String,
}

impl CallMeta {
    pub fn to_json(&self) -> Value {
        let mut obj = json!({
            "kind": self.kind,
            "outcome": self.outcome,
            "status_text": self.status_text,
        });
        if let Some(d) = self.duration_sec {
            obj["duration_sec"] = json!(d);
        }
        obj
    }

    pub fn format_text(&self) -> String {
        let prefix = if self.kind == "video" {
            "[视频通话]"
        } else {
            "[语音通话]"
        };
        if self.status_text.is_empty() {
            prefix.to_string()
        } else {
            format!("{} {}", prefix, self.status_text)
        }
    }
}

fn extract_tag_inner<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{}", tag);
    let close = format!("</{}>", tag);
    let mut search_from = 0usize;
    while let Some(rel) = xml[search_from..].find(&open) {
        let start = search_from + rel;
        let after_name = start + open.len();
        let next_b = xml.as_bytes().get(after_name).copied()?;
        if !matches!(next_b, b'>' | b' ' | b'\t' | b'\n' | b'\r') {
            search_from = after_name;
            continue;
        }
        let gt_rel = xml[after_name..].find('>')?;
        let gt_pos = after_name + gt_rel;
        // Skip self-closing tag like `<msg/>`
        if gt_pos > after_name && xml.as_bytes()[gt_pos - 1] == b'/' {
            search_from = gt_pos + 1;
            continue;
        }
        let body_start = gt_pos + 1;
        let body_end = xml[body_start..].find(&close)? + body_start;
        let body = xml[body_start..body_end].trim();
        if body.is_empty() {
            search_from = body_end + close.len();
            continue;
        }
        return Some(body);
    }
    None
}

fn strip_cdata(s: &str) -> &str {
    s.trim()
        .strip_prefix("<![CDATA[")
        .and_then(|v| v.strip_suffix("]]>"))
        .unwrap_or(s.trim())
        .trim()
}

fn parse_hms_duration(text: &str) -> Option<u64> {
    // Match HH:MM:SS or MM:SS (ASCII digits separated by ':')
    for token in text.split(|c: char| !c.is_ascii_digit() && c != ':') {
        if !token.contains(':') {
            continue;
        }
        let parts: Vec<&str> = token.split(':').filter(|p| !p.is_empty()).collect();
        if parts.len() == 2 {
            if let (Ok(m), Ok(s)) = (parts[0].parse::<u64>(), parts[1].parse::<u64>()) {
                if s < 60 {
                    return Some(m.saturating_mul(60).saturating_add(s));
                }
            }
        } else if parts.len() == 3 {
            if let (Ok(h), Ok(m), Ok(s)) = (
                parts[0].parse::<u64>(),
                parts[1].parse::<u64>(),
                parts[2].parse::<u64>(),
            ) {
                if m < 60 && s < 60 {
                    return Some(
                        h.saturating_mul(3600)
                            .saturating_add(m.saturating_mul(60))
                            .saturating_add(s),
                    );
                }
            }
        }
    }
    None
}

/// Parse structured call metadata from WeChat `local_type == 50` content.
pub fn parse_call_metadata(raw: &str) -> Option<CallMeta> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Strip optional group sender prefix (`wxid_xxx:\n`)
    let body = if let Some(idx) = trimmed.find(":\n") {
        let head = &trimmed[..idx];
        if !head.contains('<') && !head.contains(' ') {
            trimmed[idx + 2..].trim()
        } else {
            trimmed
        }
    } else {
        trimmed
    };

    let room_type = extract_tag_inner(body, "roomtype")
        .or_else(|| extract_tag_inner(body, "invitetype"))
        .map(strip_cdata)
        .unwrap_or("");

    let bubble_block = extract_tag_inner(body, "voipbubblemsg").unwrap_or(body);
    let status_text = extract_tag_inner(bubble_block, "msg")
        .or_else(|| extract_tag_inner(body, "voipmsg"))
        .map(strip_cdata)
        .filter(|s| !s.contains('<'))
        .map(|s| s.to_string())
        .unwrap_or_else(|| {
            if !body.contains('<') {
                body.to_string()
            } else {
                String::new()
            }
        });

    let probe = format!("{} {}", status_text, body).to_lowercase();
    let kind = if room_type == "0" || probe.contains("视频") || probe.contains("video") {
        "video"
    } else {
        "voice"
    };

    let duration_sec = parse_hms_duration(&status_text);
    let st_lower = status_text.to_lowercase();
    let outcome = if duration_sec.is_some()
        || status_text.contains("通话时长")
        || st_lower.contains("duration")
        || status_text.contains("已接听")
    {
        "answered"
    } else if status_text.contains("忙线") || st_lower.contains("busy") {
        "busy"
    } else if status_text.contains("未接")
        || status_text.contains("无应答")
        || st_lower.contains("missed")
        || st_lower.contains("no answer")
    {
        "missed"
    } else if status_text.contains("取消") || st_lower.contains("cancel") {
        "cancelled"
    } else if status_text.contains("拒绝")
        || st_lower.contains("declin")
        || st_lower.contains("reject")
    {
        "declined"
    } else {
        "unknown"
    };

    Some(CallMeta {
        kind,
        outcome,
        duration_sec,
        status_text,
    })
}

/// Format WeChat `local_type == 50` content for readable output.
pub fn format_call_content(raw: &str) -> String {
    parse_call_metadata(raw)
        .map(|m| m.format_text())
        .unwrap_or_else(|| "[通话]".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_varint(mut v: u64, out: &mut Vec<u8>) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    fn encode_bytes_field(field: u32, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        encode_varint(((field as u64) << 3) | 2, &mut out);
        encode_varint(payload.len() as u64, &mut out);
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn extracts_voice_transcript_from_packed_info_5_2() {
        let inner = encode_bytes_field(2, "明天下午三点开会".as_bytes());
        let mut outer = encode_bytes_field(1, b"noise");
        outer.extend_from_slice(&encode_bytes_field(5, &inner));

        assert_eq!(
            extract_voice_transcript(&outer).as_deref(),
            Some("明天下午三点开会")
        );
    }

    #[test]
    fn rejects_malformed_or_duplicate_protobuf_fields() {
        // Truncated payload
        assert!(extract_voice_transcript(&[0x2a, 0x10, b'a']).is_none());
        // Duplicate field 5 -> ambiguous, reject
        let inner = encode_bytes_field(2, b"hello");
        let mut dup = encode_bytes_field(5, &inner);
        dup.extend_from_slice(&encode_bytes_field(5, &inner));
        assert!(extract_voice_transcript(&dup).is_none());
    }

    #[test]
    fn extracts_fmessage_detail_1_2() {
        let inner = encode_bytes_field(2, "你好，我是会议上认识的张三".as_bytes());
        let outer = encode_bytes_field(1, &inner);
        assert_eq!(
            extract_fmessage_detail_text(&outer).as_deref(),
            Some("你好，我是会议上认识的张三")
        );
    }

    #[test]
    fn formats_voice_duration_and_transcript() {
        let xml = r#"<msg><voicemsg endflag="1" voicelength="12400" voiceformat="4"/></msg>"#;
        assert_eq!(parse_voice_duration_secs(xml), Some(12));
        assert_eq!(format_voice_content(xml, None), "[语音 12s]");
        assert_eq!(
            format_voice_content(xml, Some("收到，马上处理")),
            "[语音 12s] 收到，马上处理"
        );
    }

    #[test]
    fn parses_voice_and_video_call_metadata() {
        let xml_voice = r#"<voipmsg><voipinvitemsg><roomtype>1</roomtype></voipinvitemsg><voipbubblemsg><msg><![CDATA[通话时长 02:35]]></msg></voipbubblemsg></voipmsg>"#;
        let meta = parse_call_metadata(xml_voice).expect("voice call meta");
        assert_eq!(meta.kind, "voice");
        assert_eq!(meta.outcome, "answered");
        assert_eq!(meta.duration_sec, Some(155));
        assert_eq!(meta.format_text(), "[语音通话] 通话时长 02:35");

        let xml_video_missed = r#"<voipmsg><voipinvitemsg><roomtype>0</roomtype></voipinvitemsg><voipbubblemsg><msgtype>50</msgtype><msg>对方无应答</msg></voipbubblemsg></voipmsg>"#;
        let meta2 = parse_call_metadata(xml_video_missed).expect("video call meta");
        assert_eq!(meta2.kind, "video");
        assert_eq!(meta2.outcome, "missed");
        assert_eq!(meta2.duration_sec, None);
        assert_eq!(meta2.format_text(), "[视频通话] 对方无应答");
    }
}
