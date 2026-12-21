//! Unified date / relative-time parser shared across CLI commands and MCP tools.
//!
//! Supports:
//! - Absolute dates & timestamps: `YYYY-MM-DD`, `YYYY-MM-DD HH:MM`, `YYYY-MM-DD HH:MM:SS`,
//!   ISO-8601 (`2026-12-20T08:30:00`, `2026-12-20T08:30:00+08:00`, `2026-12-20T08:30:00Z`)
//! - Unix epoch seconds (`1700000000`)
//! - Relative offsets: `30m`, `12h`, `7d`, `2w`, `1mo` / `30d`
//! - Natural English / Chinese shorthands:
//!   `today` / `今天`, `yesterday` / `昨天`, `前天`, `大前天`, `上周` (`7d`), `上个月` (`30d`),
//!   `N天前`, `N小时前`, `N分钟前`, `N周前`

use anyhow::{bail, Result};
use chrono::{DateTime, Duration, Local, NaiveDate, NaiveDateTime, TimeZone};

pub fn parse_time(s: &str) -> Result<i64> {
    parse_time_at(s, Local::now(), false)
}

pub fn parse_time_end(s: &str) -> Result<i64> {
    parse_time_at(s, Local::now(), true)
}

pub fn parse_time_or_unix(s: &str) -> Result<i64> {
    let trimmed = s.trim();
    if let Ok(n) = trimmed.parse::<i64>() {
        if n > 1_000_000_000 {
            return Ok(n);
        }
    }
    parse_time(trimmed)
}

pub(crate) fn parse_time_at(s: &str, now: DateTime<Local>, is_end: bool) -> Result<i64> {
    let raw = s.trim();
    if raw.is_empty() {
        bail!("时间参数不能为空");
    }

    // 1. Unix seconds (10+ digits)
    if raw.len() >= 10 && raw.chars().all(|c| c.is_ascii_digit()) {
        if let Ok(n) = raw.parse::<i64>() {
            if n > 1_000_000_000 {
                return Ok(n);
            }
        }
    }

    // 2. RFC 3339 / ISO 8601 with timezone offset
    if let Ok(dt) = DateTime::parse_from_rfc3339(raw) {
        return Ok(dt.timestamp());
    }

    // 3. Explicit NaiveDateTime formats
    for fmt in &[
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M",
        "%Y/%m/%d %H:%M:%S",
        "%Y/%m/%d %H:%M",
    ] {
        if let Ok(dt) = NaiveDateTime::parse_from_str(raw, fmt) {
            return local_naive_ts(dt, raw);
        }
    }

    // 4. Explicit date-only (`YYYY-MM-DD` / `YYYY/MM/DD`)
    for fmt in &["%Y-%m-%d", "%Y/%m/%d"] {
        if let Ok(d) = NaiveDate::parse_from_str(raw, fmt) {
            return day_boundary_ts(d, is_end, raw);
        }
    }

    let low = raw.to_ascii_lowercase();
    let today = now.date_naive();

    // 5. Natural English / Chinese keywords (strip optional time-of-day suffixes like "昨天下午")
    let cleaned_zh = raw
        .trim_end_matches("早上")
        .trim_end_matches("上午")
        .trim_end_matches("中午")
        .trim_end_matches("下午")
        .trim_end_matches("晚上")
        .trim_end_matches("傍晚")
        .trim();

    match low.as_str() {
        "now" | "现在" => return Ok(now.timestamp()),
        "today" => return day_boundary_ts(today, is_end, raw),
        "yesterday" => {
            return day_boundary_ts(today - Duration::days(1), is_end, raw);
        }
        "last-week" | "last_week" => return Ok((now - Duration::days(7)).timestamp()),
        "last-month" | "last_month" => return Ok((now - Duration::days(30)).timestamp()),
        _ => {}
    }

    match cleaned_zh {
        "今天" | "今日" => return day_boundary_ts(today, is_end, raw),
        "昨天" | "昨日" => return day_boundary_ts(today - Duration::days(1), is_end, raw),
        "前天" => return day_boundary_ts(today - Duration::days(2), is_end, raw),
        "大前天" => return day_boundary_ts(today - Duration::days(3), is_end, raw),
        "本周" | "这周" | "上周" | "近一周" => return Ok((now - Duration::days(7)).timestamp()),
        "本月" | "这月" | "上个月" | "近一月" | "近一个月" => {
            return Ok((now - Duration::days(30)).timestamp())
        }
        _ => {}
    }

    // 6. Chinese relative `<N>天前` / `<N>小时前` / `<N>分钟前` / `<N>周前`
    if let Some(num) = cleaned_zh.strip_suffix("天前") {
        if let Ok(n) = num.trim().parse::<i64>() {
            if n >= 0 {
                return day_boundary_ts(today - Duration::days(n), is_end, raw);
            }
        }
    }
    if let Some(num) = cleaned_zh.strip_suffix("日前") {
        if let Ok(n) = num.trim().parse::<i64>() {
            if n >= 0 {
                return day_boundary_ts(today - Duration::days(n), is_end, raw);
            }
        }
    }
    if let Some(num) = cleaned_zh.strip_suffix("小时前") {
        if let Ok(n) = num.trim().parse::<i64>() {
            if n >= 0 {
                return Ok((now - Duration::hours(n)).timestamp());
            }
        }
    }
    if let Some(num) = cleaned_zh.strip_suffix("分钟前") {
        if let Ok(n) = num.trim().parse::<i64>() {
            if n >= 0 {
                return Ok((now - Duration::minutes(n)).timestamp());
            }
        }
    }
    if let Some(num) = cleaned_zh.strip_suffix("周前") {
        if let Ok(n) = num.trim().parse::<i64>() {
            if n >= 0 {
                return Ok((now - Duration::weeks(n)).timestamp());
            }
        }
    }

    // 7. Compact relative duration: `30m`, `24h`, `7d`, `2w`, `3mo`
    if let Some(num) = low.strip_suffix("mo") {
        if let Ok(n) = num.parse::<i64>() {
            if n > 0 {
                return Ok((now - Duration::days(n * 30)).timestamp());
            }
        }
    }
    if let Some((num_part, unit)) = split_compact_duration(&low) {
        if let Ok(n) = num_part.parse::<i64>() {
            if n >= 0 {
                let dur = match unit {
                    'm' => Duration::minutes(n),
                    'h' => Duration::hours(n),
                    'd' => Duration::days(n),
                    'w' => Duration::weeks(n),
                    _ => unreachable!(),
                };
                return Ok((now - dur).timestamp());
            }
        }
    }

    bail!(
        "无法解析时间 '{}'，支持 YYYY-MM-DD[ HH:MM[:SS]] / ISO8601 / 相对时间(24h, 7d, 2w, 30m) / 今天 / 昨天 / 前天 / N天前",
        raw
    )
}

fn split_compact_duration(s: &str) -> Option<(&str, char)> {
    let unit = s.chars().last()?;
    if !matches!(unit, 'm' | 'h' | 'd' | 'w') {
        return None;
    }
    let num = &s[..s.len() - unit.len_utf8()];
    if num.is_empty() || !num.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some((num, unit))
}

fn day_boundary_ts(d: NaiveDate, is_end: bool, raw: &str) -> Result<i64> {
    let dt = if is_end {
        d.and_hms_opt(23, 59, 59).unwrap()
    } else {
        d.and_hms_opt(0, 0, 0).unwrap()
    };
    local_naive_ts(dt, raw)
}

fn local_naive_ts(dt: NaiveDateTime, raw: &str) -> Result<i64> {
    Local
        .from_local_datetime(&dt)
        .earliest()
        .map(|d| d.timestamp())
        .ok_or_else(|| anyhow::anyhow!("本地时间歧义: {}", raw))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed_now() -> DateTime<Local> {
        Local.with_ymd_and_hms(2026, 12, 21, 15, 30, 0).unwrap()
    }

    #[test]
    fn parses_absolute_and_iso_dates() {
        let now = fixed_now();
        let d_start = parse_time_at("2026-12-20", now, false).unwrap();
        let d_end = parse_time_at("2026-12-20", now, true).unwrap();
        assert_eq!(d_end - d_start, 86_399);

        let dt = parse_time_at("2026-12-20 08:15:30", now, false).unwrap();
        let dt_iso = parse_time_at("2026-12-20T08:15:30", now, false).unwrap();
        assert_eq!(dt, dt_iso);

        let rfc = parse_time_at("2026-12-20T00:00:00Z", now, false).unwrap();
        assert_eq!(rfc, 1_797_724_800);
    }

    #[test]
    fn parses_relative_durations() {
        let now = fixed_now();
        assert_eq!(
            parse_time_at("24h", now, false).unwrap(),
            now.timestamp() - 24 * 3600
        );
        assert_eq!(
            parse_time_at("7d", now, false).unwrap(),
            now.timestamp() - 7 * 86400
        );
        assert_eq!(
            parse_time_at("2w", now, false).unwrap(),
            now.timestamp() - 14 * 86400
        );
        assert_eq!(
            parse_time_at("30m", now, false).unwrap(),
            now.timestamp() - 30 * 60
        );
        assert_eq!(
            parse_time_at("2mo", now, false).unwrap(),
            now.timestamp() - 60 * 86400
        );
    }

    #[test]
    fn parses_chinese_and_english_natural_dates() {
        let now = fixed_now();
        let today0 = Local.with_ymd_and_hms(2026, 12, 21, 0, 0, 0).unwrap().timestamp();
        let yest0 = Local.with_ymd_and_hms(2026, 12, 20, 0, 0, 0).unwrap().timestamp();
        let yest_end = Local
            .with_ymd_and_hms(2026, 12, 20, 23, 59, 59)
            .unwrap()
            .timestamp();

        assert_eq!(parse_time_at("today", now, false).unwrap(), today0);
        assert_eq!(parse_time_at("今天", now, false).unwrap(), today0);
        assert_eq!(parse_time_at("yesterday", now, false).unwrap(), yest0);
        assert_eq!(parse_time_at("昨天下午", now, false).unwrap(), yest0);
        assert_eq!(parse_time_at("昨天", now, true).unwrap(), yest_end);
        assert_eq!(
            parse_time_at("3天前", now, false).unwrap(),
            Local.with_ymd_and_hms(2026, 12, 18, 0, 0, 0).unwrap().timestamp()
        );
        assert_eq!(
            parse_time_at("6小时前", now, false).unwrap(),
            now.timestamp() - 6 * 3600
        );
    }

    #[test]
    fn rejects_invalid_strings() {
        let now = fixed_now();
        assert!(parse_time_at("", now, false).is_err());
        assert!(parse_time_at("not-a-date", now, false).is_err());
        assert!(parse_time_at("7x", now, false).is_err());
    }
}
