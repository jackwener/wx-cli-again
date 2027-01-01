use super::output::{emit_warnings, print_response, OutputOpts};
use super::transport;
use crate::ipc::Request;
use anyhow::Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryCursor {
    pub ts: i64,
    pub local_id: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineCursor {
    pub ts: i64,
    pub username: Option<String>,
    pub local_id: Option<i64>,
}

/// 解析单会话 `history` 游标：兼容 `<ts>:<local_id>` 复合游标、纯 Unix 秒时间戳及日期字符串。
pub fn parse_history_cursor(s: &str) -> Result<HistoryCursor> {
    let trimmed = s.trim();
    if let Some((ts_part, lid_part)) = trimmed.split_once(':') {
        if let (Ok(ts), Ok(lid)) = (ts_part.parse::<i64>(), lid_part.parse::<i64>()) {
            return Ok(HistoryCursor {
                ts,
                local_id: Some(lid),
            });
        }
    }
    Ok(HistoryCursor {
        ts: parse_time_or_unix(trimmed)?,
        local_id: None,
    })
}

/// 解析跨会话 `timeline` 游标：兼容 `<ts>:<username>:<local_id>` 复合游标、纯 Unix 秒时间戳及日期字符串。
pub fn parse_timeline_cursor(s: &str) -> Result<TimelineCursor> {
    let trimmed = s.trim();
    if let Some((ts_part, rest)) = trimmed.split_once(':') {
        if let Ok(ts) = ts_part.parse::<i64>() {
            if let Some((uname, lid_part)) = rest.rsplit_once(':') {
                if !uname.is_empty() {
                    if let Ok(lid) = lid_part.parse::<i64>() {
                        return Ok(TimelineCursor {
                            ts,
                            username: Some(uname.to_string()),
                            local_id: Some(lid),
                        });
                    }
                }
            }
            anyhow::bail!(
                "无效的 timeline 复合游标 '{}'，期望格式为 '<timestamp>:<username>:<local_id>' 或时间字符串",
                trimmed
            );
        }
    }
    Ok(TimelineCursor {
        ts: parse_time_or_unix(trimmed)?,
        username: None,
        local_id: None,
    })
}

pub fn cmd_history(
    chat: String,
    limit: usize,
    offset: usize,
    since: Option<String>,
    until: Option<String>,
    after: Option<String>,
    before: Option<String>,
    msg_type: Option<String>,
    opts: OutputOpts,
) -> Result<()> {
    let since_ts = since.as_deref().map(parse_time).transpose()?;
    let until_ts = until.as_deref().map(parse_time_end).transpose()?;
    let after_cur = after.as_deref().map(parse_history_cursor).transpose()?;
    let before_cur = before.as_deref().map(parse_history_cursor).transpose()?;
    let type_val = match msg_type.as_deref() {
        Some(s) => Some(parse_msg_type_required(s)?),
        None => None,
    };
    let (with_meta, debug_source) = opts.request_flags();

    let req = Request::History {
        chat,
        limit,
        offset,
        since: since_ts,
        until: until_ts,
        after_ts: after_cur.map(|c| c.ts),
        after_local_id: after_cur.and_then(|c| c.local_id),
        before_ts: before_cur.map(|c| c.ts),
        before_local_id: before_cur.and_then(|c| c.local_id),
        msg_type: type_val,
        with_meta,
        debug_source,
    };
    let resp = transport::send(req)?;
    emit_warnings(&resp.data);
    print_response(&resp.data, &opts)
}

/// 支持 Unix 秒时间戳数字，或与 parse_time 相同的日期/相对时间字符串。
pub fn parse_time_or_unix(s: &str) -> Result<i64> {
    crate::time_parse::parse_time_or_unix(s)
}

pub fn parse_time(s: &str) -> Result<i64> {
    crate::time_parse::parse_time(s)
}

pub fn parse_time_end(s: &str) -> Result<i64> {
    crate::time_parse::parse_time_end(s)
}

/// 将消息类型字符串转为 local_type 整数，未知类型返回 None
pub fn parse_msg_type(s: &str) -> Option<i64> {
    match s {
        "text" => Some(1),
        "image" => Some(3),
        "voice" => Some(34),
        "video" => Some(43),
        "card" => Some(42),
        "sticker" => Some(47),
        "location" => Some(48),
        // appmsg 总类（链接/文件/引用…）；与 type_id "appmsg" 对齐
        "link" | "file" | "appmsg" => Some(49),
        "call" => Some(50),
        "system" => Some(10000),
        "revoke" => Some(10002),
        // 允许 agent 直接传数字 type_code
        other if other.chars().all(|c| c.is_ascii_digit()) => other.parse().ok(),
        _ => None,
    }
}

/// Agent-first：未知 `--type` 必须失败，禁止静默忽略过滤器。
pub fn parse_msg_type_required(s: &str) -> Result<i64> {
    parse_msg_type(s).ok_or_else(|| {
        anyhow::anyhow!(
            "未知消息类型 '{}'。支持: text, image, voice, video, card, sticker, location, \
             link|file|appmsg, call, system, revoke，或数字 type_code",
            s
        )
    })
}

#[cfg(test)]
mod msg_type_tests {
    use super::*;

    #[test]
    fn parse_msg_type_accepts_slugs_and_codes() {
        assert_eq!(parse_msg_type("text"), Some(1));
        assert_eq!(parse_msg_type("appmsg"), Some(49));
        assert_eq!(parse_msg_type("49"), Some(49));
        assert_eq!(parse_msg_type("revoke"), Some(10002));
        assert!(parse_msg_type("not-a-type").is_none());
    }

    #[test]
    fn parse_msg_type_required_errors_on_unknown() {
        assert!(parse_msg_type_required("nope").is_err());
        assert_eq!(parse_msg_type_required("image").unwrap(), 3);
    }

    #[test]
    fn parse_cursors_support_composite_unix_and_datetime_strings() {
        assert_eq!(
            parse_history_cursor("1700000100:4195").unwrap(),
            HistoryCursor {
                ts: 1_700_000_100,
                local_id: Some(4195),
            }
        );
        assert_eq!(
            parse_history_cursor("1700000100").unwrap(),
            HistoryCursor {
                ts: 1_700_000_100,
                local_id: None,
            }
        );
        let dt = parse_history_cursor("2026-12-31 12:30").unwrap();
        assert_eq!(dt.local_id, None);
        assert!(dt.ts > 1_700_000_000);

        assert_eq!(
            parse_timeline_cursor("1700000100:12345@chatroom:4195").unwrap(),
            TimelineCursor {
                ts: 1_700_000_100,
                username: Some("12345@chatroom".into()),
                local_id: Some(4195),
            }
        );
        assert_eq!(
            parse_timeline_cursor("1700000100").unwrap(),
            TimelineCursor {
                ts: 1_700_000_100,
                username: None,
                local_id: None,
            }
        );
        assert!(parse_timeline_cursor("1700000100:4195").is_err());
    }
}
