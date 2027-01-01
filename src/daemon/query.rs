use anyhow::{Context, Result};
use chrono::{Local, TimeZone, Timelike};
use regex::Regex;
use roxmltree::{Document, Node};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, OnceLock};

use super::cache::{CacheMode, DbCache};
use super::meta::{derive_status, discover_unknown_shards, Meta};

/// 静态编译的 Msg 表名正则，避免在热路径中重复编译
fn msg_table_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^Msg_[0-9a-f]{32}$").unwrap())
}

/// 判定会话类型。返回值固定为 `group` / `official_account` / `folded` / `private` 之一。
///
/// 判据次序：
/// 1. `@chatroom` / 折叠入口特殊 username
/// 2. `contact.verify_flag` 非 0 —— 覆盖所有被微信官方打了认证标的账号，
///    包括 username 为 `wxid_*` 但实为公众号的情况（如"人物"），
///    以及品牌服务号 `cmb4008205555`、系统号 `qqsafe` / `mphelper` 等
/// 3. username 前缀兜底（`gh_*` / `biz_*` / `@*` 等）—— 在 contact 表未加载或没记录时
///    仍能给出正确结果
pub fn chat_type_of(username: &str, names: &Names) -> &'static str {
    if username.contains("@chatroom") {
        return "group";
    }
    if username == "brandsessionholder" || username == "@placeholder_foldgroup" {
        return "folded";
    }
    if names.is_verified(username) {
        return "official_account";
    }
    if username.starts_with("gh_") || username.starts_with("biz_") {
        return "official_account";
    }
    // `@` 开头的剩余 username（如 `@opencustomerservicemsg`）是微信内部系统账号，
    // 通常不落在 contact 表里，verify_flag 兜不住，按前缀兜底。
    if username.starts_with('@') {
        return "official_account";
    }
    "private"
}

/// 联系人名称缓存
#[derive(Clone)]
pub struct Names {
    /// username -> display_name
    pub map: HashMap<String, String>,
    /// md5(username) -> username（用于从 Msg_<md5> 表名反推联系人）
    pub md5_to_uname: HashMap<String, String>,
    /// 消息 DB 的相对路径列表（message/message_N.db）
    pub msg_db_keys: Vec<String>,
    /// 公众号推送 DB 的相对路径列表（message/biz_message_N.db）
    pub biz_msg_db_keys: Vec<String>,
    /// username -> contact.verify_flag（0=真人，非 0 通常为公众号/服务号/认证账号）
    pub verify_flags: HashMap<String, i64>,
}

#[derive(Debug, Clone)]
pub(crate) struct MessageShard {
    pub(crate) rel_key: String,
    pub(crate) path: std::path::PathBuf,
    pub(crate) table: String,
    pub(crate) max_ts: i64,
    pub(crate) cache_mode: CacheMode,
}

impl Names {
    pub fn display(&self, username: &str) -> String {
        self.map
            .get(username)
            .cloned()
            .unwrap_or_else(|| username.to_string())
    }

    /// 是否被微信官方标了认证/服务号 flag。未在 contact 表中的 username 返回 false。
    pub fn is_verified(&self, username: &str) -> bool {
        self.verify_flags.get(username).copied().unwrap_or(0) != 0
    }
}

fn current_unknown_shards(db: &DbCache, names: &Names) -> Vec<String> {
    discover_unknown_shards(db.db_dir(), &names.msg_db_keys)
}

fn meta_for_shards(
    scanned: usize,
    shards: &[MessageShard],
    shard_hits: usize,
    unknown_shards: Vec<String>,
    session_last_timestamp: Option<i64>,
    windowed: bool,
    with_meta: bool,
    debug_source: bool,
) -> Meta {
    let latest = shards.first();
    let chat_latest_timestamp = latest.map(|s| s.max_ts);
    Meta {
        chat_latest_timestamp,
        chat_latest_db: latest.map(|s| s.rel_key.clone()),
        session_last_timestamp,
        shards_scanned: scanned,
        shards_hit: shard_hits,
        unknown_shards: unknown_shards.clone(),
        status: derive_status(
            chat_latest_timestamp,
            session_last_timestamp,
            &unknown_shards,
            windowed,
        ),
        per_shard_latest: if with_meta || debug_source {
            Some(
                shards
                    .iter()
                    .map(|s| (s.rel_key.clone(), s.max_ts))
                    .collect(),
            )
        } else {
            None
        },
        cache_mode_per_shard: if with_meta || debug_source {
            Some(
                shards
                    .iter()
                    .map(|s| (s.rel_key.clone(), s.cache_mode.as_str().to_string()))
                    .collect(),
            )
        } else {
            None
        },
        shard_paths: if debug_source {
            Some(
                shards
                    .iter()
                    .map(|s| (s.rel_key.clone(), s.path.to_string_lossy().into_owned()))
                    .collect(),
            )
        } else {
            None
        },
    }
}

fn meta_for_global_query(
    scanned: usize,
    hit: usize,
    unknown_shards: Vec<String>,
    windowed: bool,
    with_meta: bool,
    debug_source: bool,
    cache_modes: Option<HashMap<String, String>>,
    shard_paths: Option<HashMap<String, String>>,
) -> Meta {
    Meta {
        chat_latest_timestamp: None,
        chat_latest_db: None,
        session_last_timestamp: None,
        shards_scanned: scanned,
        shards_hit: hit,
        unknown_shards: unknown_shards.clone(),
        status: derive_status(None, None, &unknown_shards, windowed),
        per_shard_latest: if with_meta || debug_source {
            Some(HashMap::new())
        } else {
            None
        },
        cache_mode_per_shard: if with_meta || debug_source {
            cache_modes
        } else {
            None
        },
        shard_paths: if debug_source { shard_paths } else { None },
    }
}

async fn session_exists(db: &DbCache, username: &str) -> bool {
    let Ok(Some(path)) = db.get("session/session.db").await else {
        return false;
    };
    let username = username.to_string();
    tokio::task::spawn_blocking(move || -> bool {
        let Ok(conn) = Connection::open(&path) else {
            return false;
        };
        conn.query_row(
            "SELECT 1 FROM SessionTable WHERE username = ?1 LIMIT 1",
            [&username],
            |row| row.get::<_, i64>(0),
        )
        .is_ok()
    })
    .await
    .unwrap_or(false)
}

async fn session_last_timestamp(db: &DbCache, username: &str) -> Option<i64> {
    let path = match db.get("session/session.db").await {
        Ok(Some(path)) => path,
        Ok(None) => return None,
        Err(e) => {
            eprintln!(
                "[freshness] skip session_last_timestamp {}: {}",
                username, e
            );
            return None;
        }
    };

    let username = username.to_string();
    let username_for_query = username.clone();
    match tokio::task::spawn_blocking(move || -> Result<Option<i64>> {
        let conn = Connection::open(&path)?;
        let ts = conn
            .query_row(
                "SELECT last_timestamp FROM SessionTable WHERE username = ?",
                [&username_for_query],
                |row| row.get::<_, i64>(0),
            )
            .ok();
        Ok(ts)
    })
    .await
    {
        Ok(Ok(ts)) => ts,
        Ok(Err(e)) => {
            eprintln!(
                "[freshness] skip session_last_timestamp {}: {}",
                username, e
            );
            None
        }
        Err(e) => {
            eprintln!(
                "[freshness] task error session_last_timestamp {}: {}",
                username, e
            );
            None
        }
    }
}

/// 加载联系人缓存（从 contact/contact.db）
pub async fn load_names(db: &DbCache) -> Result<Names> {
    let path = db.get("contact/contact.db").await?;
    let mut map = HashMap::new();
    let mut verify_flags: HashMap<String, i64> = HashMap::new();
    if let Some(p) = path {
        let p2 = p.clone();
        let rows: Vec<(String, String, String, i64)> = tokio::task::spawn_blocking(move || {
            let conn = Connection::open(&p2).context("打开 contact.db 失败")?;
            let mut stmt =
                conn.prepare("SELECT username, nick_name, remark, verify_flag FROM contact")?;
            let rows = stmt
                .query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1).unwrap_or_default(),
                        row.get::<_, String>(2).unwrap_or_default(),
                        row.get::<_, i64>(3).unwrap_or(0),
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, anyhow::Error>(rows)
        })
        .await??;

        for (uname, nick, remark, vf) in rows {
            let display = if !remark.is_empty() {
                remark
            } else if !nick.is_empty() {
                nick
            } else {
                uname.clone()
            };
            verify_flags.insert(uname.clone(), vf);
            map.insert(uname, display);
        }
    }

    // Fallback titles for unnamed groups from session.db:SessionNoContactInfoTable
    if let Ok(Some(sess_p)) = db.get("session/session.db").await {
        let sess_p2 = sess_p.clone();
        let extra_titles: Vec<(String, String)> = tokio::task::spawn_blocking(move || {
            let Ok(conn) = Connection::open(&sess_p2) else {
                return Vec::new();
            };
            let Ok(mut stmt) = conn.prepare(
                "SELECT username, session_title FROM SessionNoContactInfoTable
                 WHERE session_title IS NOT NULL AND session_title != ''",
            ) else {
                return Vec::new();
            };
            stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0).unwrap_or_default(),
                    r.get::<_, String>(1).unwrap_or_default(),
                ))
            })
            .ok()
            .map(|it| it.filter_map(|x| x.ok()).collect())
            .unwrap_or_default()
        })
        .await
        .unwrap_or_default();

        for (u, title) in extra_titles {
            if u.is_empty() || title.is_empty() {
                continue;
            }
            let should_insert = match map.get(&u) {
                None => true,
                Some(cur) => cur.is_empty() || cur == &u,
            };
            if should_insert {
                map.insert(u, title);
            }
        }
    }

    let md5_to_uname: HashMap<String, String> = map
        .keys()
        .map(|u| (format!("{:x}", md5::compute(u.as_bytes())), u.clone()))
        .collect();

    Ok(Names {
        map,
        md5_to_uname,
        msg_db_keys: Vec::new(),
        biz_msg_db_keys: Vec::new(),
        verify_flags,
    })
}

/// 查询最近会话列表
pub async fn q_sessions(
    db: &DbCache,
    names: &Names,
    limit: usize,
    with_meta: bool,
    debug_source: bool,
) -> Result<Value> {
    let path = db
        .get("session/session.db")
        .await?
        .context("无法解密 session.db")?;

    let path2 = path.clone();
    let limit_val = limit;
    let rows: Vec<(String, i64, Vec<u8>, i64, i64, String, String)> =
        tokio::task::spawn_blocking(move || {
            let conn = Connection::open(&path2)?;
            let mut stmt = conn.prepare(
                "SELECT username, unread_count, summary, last_timestamp,
                    last_msg_type, last_msg_sender, last_sender_display_name
             FROM SessionTable
             WHERE last_timestamp > 0
             ORDER BY last_timestamp DESC LIMIT ?",
            )?;
            let rows = stmt
                .query_map([limit_val as i64], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1).unwrap_or(0),
                        get_content_bytes(row, 2),
                        row.get::<_, i64>(3).unwrap_or(0),
                        row.get::<_, i64>(4).unwrap_or(0),
                        row.get::<_, String>(5).unwrap_or_default(),
                        row.get::<_, String>(6).unwrap_or_default(),
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok::<_, anyhow::Error>(rows)
        })
        .await??;

    let mut results = Vec::new();
    let mut group_nickname_cache: HashMap<String, HashMap<String, String>> = HashMap::new();
    for (username, unread, summary_bytes, ts, msg_type, sender, sender_name) in rows {
        let display = names.display(&username);
        let chat_type = chat_type_of(&username, names);
        let is_group = chat_type == "group";

        // 尝试 zstd 解压 summary
        let summary = decompress_or_str(&summary_bytes);
        let summary = strip_group_prefix(&summary);

        let sender_display = if is_group && !sender.is_empty() {
            if !group_nickname_cache.contains_key(&username) {
                let nicknames = load_group_nicknames(db, &username)
                    .await
                    .unwrap_or_default();
                group_nickname_cache.insert(username.clone(), nicknames);
            }
            let empty = HashMap::new();
            let group_nicknames = group_nickname_cache.get(&username).unwrap_or(&empty);
            sender_display(&sender, &sender_name, &names.map, group_nicknames)
        } else {
            String::new()
        };

        results.push(json!({
            "chat": display,
            "username": username,
            "is_group": is_group,
            "chat_type": chat_type,
            "unread": unread,
            "last_msg_type": fmt_type(msg_type),
            "last_sender": sender_display,
            "summary": summary,
            "timestamp": ts,
            "time": fmt_time(ts, "%m-%d %H:%M"),
        }));
    }
    let latest_ts = results
        .first()
        .and_then(|v| v.get("timestamp"))
        .and_then(|v| v.as_i64());
    let unknown_shards = current_unknown_shards(db, names);
    let meta = Meta {
        chat_latest_timestamp: latest_ts,
        chat_latest_db: latest_ts.map(|_| "session/session.db".to_string()),
        session_last_timestamp: None,
        shards_scanned: 0,
        shards_hit: 0,
        unknown_shards: unknown_shards.clone(),
        status: derive_status(latest_ts, None, &unknown_shards, false),
        per_shard_latest: if with_meta || debug_source {
            Some(HashMap::new())
        } else {
            None
        },
        cache_mode_per_shard: None,
        shard_paths: None,
    };
    Ok(json!({ "sessions": results, "meta": meta }))
}

/// 查询聊天记录（兼容纯秒级游标）
#[allow(clippy::too_many_arguments)]
pub async fn q_history(
    db: &DbCache,
    names: &Names,
    chat: &str,
    limit: usize,
    offset: usize,
    since: Option<i64>,
    until: Option<i64>,
    after_ts: Option<i64>,
    before_ts: Option<i64>,
    msg_type: Option<i64>,
    with_meta: bool,
    debug_source: bool,
) -> Result<Value> {
    q_history_with_cursors(
        db,
        names,
        chat,
        limit,
        offset,
        since,
        until,
        after_ts,
        None,
        before_ts,
        None,
        msg_type,
        with_meta,
        debug_source,
    )
    .await
}

/// 查询聊天记录（支持 `(create_time, local_id)` 复合游标）
#[allow(clippy::too_many_arguments)]
pub async fn q_history_with_cursors(
    db: &DbCache,
    names: &Names,
    chat: &str,
    limit: usize,
    offset: usize,
    since: Option<i64>,
    until: Option<i64>,
    after_ts: Option<i64>,
    after_local_id: Option<i64>,
    before_ts: Option<i64>,
    before_local_id: Option<i64>,
    msg_type: Option<i64>,
    with_meta: bool,
    debug_source: bool,
) -> Result<Value> {
    let username = resolve_chat_strict(db, names, chat, true).await?;
    let owner_wxid = super::query_ext::infer_owner_wxid(db, names);
    let display = names.display(&username);
    let chat_type = chat_type_of(&username, names);
    let is_group = chat_type == "group";

    // after_ts/before_ts 收紧时间窗；当存在 local_id 次级游标时保留同秒边界分片
    let before_bound = before_ts.map(|b| {
        if before_local_id.is_some() {
            b
        } else {
            b.saturating_add(1)
        }
    });
    let eff_since = match (since, before_bound) {
        (Some(s), Some(b)) => Some(s.max(b)),
        (s, None) => s,
        (None, b) => b,
    };
    let after_bound = after_ts.map(|a| {
        if after_local_id.is_some() {
            a
        } else {
            a.saturating_sub(1)
        }
    });
    let eff_until = match (until, after_bound) {
        (Some(u), Some(a)) => Some(u.min(a)),
        (u, None) => u,
        (None, a) => a,
    };

    let (shards, scanned) = find_msg_shards(db, names, &username, eff_since, eff_until).await?;
    if shards.is_empty() {
        let windowed = offset > 0
            || since.is_some()
            || until.is_some()
            || after_ts.is_some()
            || before_ts.is_some()
            || msg_type.is_some();
        let unknown_shards = current_unknown_shards(db, names);
        let session_ts = session_last_timestamp(db, &username).await;
        let meta = meta_for_shards(
            scanned,
            &shards,
            0,
            unknown_shards,
            session_ts,
            windowed,
            with_meta,
            debug_source,
        );
        return Ok(json!({
            "chat": display,
            "username": username,
            "is_group": is_group,
            "chat_type": chat_type,
            "count": 0,
            "has_more": false,
            "next_cursor": Value::Null,
            "messages": [],
            "meta": meta,
        }));
    }

    let mut all_msgs: Vec<Value> = Vec::new();
    let mut shard_hits = 0usize;
    let group_nicknames = if is_group {
        load_group_nicknames(db, &username)
            .await
            .unwrap_or_default()
    } else {
        HashMap::new()
    };
    let needed = offset.saturating_add(limit);
    let fetch_cap = needed.saturating_add(1);
    let allow_early_stop = since.is_none()
        && until.is_none()
        && before_ts.is_none()
        && after_ts.is_none()
        && msg_type.is_none();
    for (idx, shard) in shards.iter().enumerate() {
        let rel = shard.rel_key.clone();
        let tname = shard.table.clone();
        let uname = username.clone();
        let owner2 = owner_wxid.clone();
        let is_group2 = is_group;
        let names_map = names.map.clone();
        let group_nicknames2 = group_nicknames.clone();
        let since2 = eff_since;
        let until2 = eff_until;
        let after_cur = after_ts.map(|a| (a, after_local_id));
        let before_cur = before_ts.map(|b| (b, before_local_id));
        let per_db_cap = fetch_cap;

        let opened = match db.open_query_conn(&rel).await? {
            Some(v) => v,
            None => continue,
        };
        let (conn, _mode) = opened;

        let msgs: Vec<Value> = tokio::task::spawn_blocking(move || {
            query_messages_conn_with_cursors(
                &conn,
                &tname,
                &uname,
                &owner2,
                is_group2,
                &names_map,
                &group_nicknames2,
                since2,
                until2,
                after_cur,
                before_cur,
                msg_type,
                per_db_cap,
                0,
            )
        })
        .await??;

        if !msgs.is_empty() {
            shard_hits += 1;
        }
        all_msgs.extend(msgs);

        if allow_early_stop {
            all_msgs.sort_by_key(|m| {
                std::cmp::Reverse((
                    m["timestamp"].as_i64().unwrap_or(0),
                    m["local_id"].as_i64().unwrap_or(0),
                ))
            });
            all_msgs.truncate(fetch_cap.max(1));
            let top_min = all_msgs
                .iter()
                .filter_map(|m| m["timestamp"].as_i64())
                .min();
            let next_max = shards.get(idx + 1).map(|s| s.max_ts);
            if history_can_early_stop(fetch_cap, all_msgs.len(), top_min, next_max) {
                break;
            }
        }
    }

    all_msgs.sort_by_key(|m| {
        std::cmp::Reverse((
            m["timestamp"].as_i64().unwrap_or(0),
            m["local_id"].as_i64().unwrap_or(0),
        ))
    });
    let has_more = all_msgs.len() > offset.saturating_add(limit);
    let mut paged: Vec<Value> = all_msgs.into_iter().skip(offset).take(limit).collect();
    paged.sort_by_key(|m| {
        (
            m["timestamp"].as_i64().unwrap_or(0),
            m["local_id"].as_i64().unwrap_or(0),
        )
    });
    let next_cursor = paged.first().and_then(|m| {
        Some(format!(
            "{}:{}",
            m["timestamp"].as_i64()?,
            m["local_id"].as_i64()?
        ))
    });
    let windowed = offset > 0
        || since.is_some()
        || until.is_some()
        || after_ts.is_some()
        || before_ts.is_some()
        || msg_type.is_some();
    let unknown_shards = current_unknown_shards(db, names);
    let session_ts = session_last_timestamp(db, &username).await;
    let meta = meta_for_shards(
        scanned,
        &shards,
        shard_hits,
        unknown_shards,
        session_ts,
        windowed,
        with_meta,
        debug_source,
    );

    Ok(json!({
        "chat": display,
        "username": username,
        "is_group": is_group,
        "chat_type": chat_type,
        "count": paged.len(),
        "has_more": has_more,
        "next_cursor": next_cursor,
        "messages": paged,
        "meta": meta,
    }))
}

/// history 跨分片早停：堆已满 `needed` 且下一分片 max_ts 严格小于堆内最旧消息。
///
/// 若 `next_shard_max_ts` 为 None（无更多分片），可停。
/// 重叠时间窗时禁止「凑够条数就停」，否则会丢掉仍可能进入 top-N 的消息。
pub(crate) fn history_can_early_stop(
    needed: usize,
    collected_count: usize,
    collected_top_min_ts: Option<i64>,
    next_shard_max_ts: Option<i64>,
) -> bool {
    if collected_count < needed {
        return false;
    }
    let Some(min_ts) = collected_top_min_ts else {
        return false;
    };
    match next_shard_max_ts {
        None => true,
        Some(next_max) => next_max < min_ts,
    }
}

/// timeline 最多拉多少会话（按 last_timestamp 降序），避免 200×history。
pub(crate) fn timeline_session_cap(needed: usize) -> usize {
    needed.saturating_mul(2).clamp(8, 48)
}

/// 每个会话最多取几条（history limit）。
pub(crate) fn timeline_per_chat(needed: usize) -> usize {
    (needed / 2).clamp(10, 80)
}

/// 全局堆已满 `needed` 条，且剩余会话的 last_timestamp 都严格小于堆内最旧消息 → 可早停。
pub(crate) fn timeline_can_early_stop(
    needed: usize,
    collected_count: usize,
    top_needed_min_ts: Option<i64>,
    remaining_sessions_max_last_ts: i64,
) -> bool {
    if collected_count < needed {
        return false;
    }
    let Some(min_ts) = top_needed_min_ts else {
        return false;
    };
    // 更冷会话不可能再贡献进 top-needed（按 create_time 排序）
    remaining_sessions_max_last_ts < min_ts
}

/// 从已收集消息中取时间最新的 `needed` 条的最小 timestamp（用于早停判定）。
pub(crate) fn timeline_top_needed_min_ts(timestamps: &[i64], needed: usize) -> Option<i64> {
    if needed == 0 || timestamps.is_empty() {
        return None;
    }
    let mut ts: Vec<i64> = timestamps.to_vec();
    ts.sort_by_key(|t| std::cmp::Reverse(*t));
    if ts.len() < needed {
        return None;
    }
    ts.into_iter().take(needed).min()
}

/// 跨会话时间线：按时间合并多会话消息（兼容纯秒级游标）。
#[allow(clippy::too_many_arguments)]
pub async fn q_timeline(
    db: &DbCache,
    names: &Names,
    limit: usize,
    offset: usize,
    since: Option<i64>,
    until: Option<i64>,
    after_ts: Option<i64>,
    msg_type: Option<i64>,
    with_meta: bool,
    debug_source: bool,
) -> Result<Value> {
    q_timeline_with_cursor(
        db,
        names,
        limit,
        offset,
        since,
        until,
        after_ts,
        None,
        None,
        msg_type,
        with_meta,
        debug_source,
    )
    .await
}

/// 跨会话时间线（支持 `(create_time, username, local_id)` 复合游标，避免跨会话 `local_id` 碰撞）。
#[allow(clippy::too_many_arguments)]
pub async fn q_timeline_with_cursor(
    db: &DbCache,
    names: &Names,
    limit: usize,
    offset: usize,
    since: Option<i64>,
    until: Option<i64>,
    after_ts: Option<i64>,
    after_username: Option<&str>,
    after_local_id: Option<i64>,
    msg_type: Option<i64>,
    with_meta: bool,
    debug_source: bool,
) -> Result<Value> {
    let needed = offset.saturating_add(limit).max(limit);
    let needed_plus_one = needed.saturating_add(1);
    let sess_cap = timeline_session_cap(needed);
    let per_chat = timeline_per_chat(needed);

    let sess = q_sessions(db, names, sess_cap, false, false).await?;
    let mut sessions = sess
        .get("sessions")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    sessions.sort_by(|a, b| {
        let ka = (
            a.get("timestamp").and_then(|v| v.as_i64()).unwrap_or(0),
            a.get("username").and_then(|v| v.as_str()).unwrap_or(""),
        );
        let kb = (
            b.get("timestamp").and_then(|v| v.as_i64()).unwrap_or(0),
            b.get("username").and_then(|v| v.as_str()).unwrap_or(""),
        );
        kb.cmp(&ka)
    });
    if sessions.len() > sess_cap {
        sessions.truncate(sess_cap);
    }

    let mut all: Vec<Value> = Vec::new();
    let mut sessions_queried = 0usize;

    for (idx, s) in sessions.iter().enumerate() {
        let uname = s.get("username").and_then(|v| v.as_str()).unwrap_or("");
        if uname.is_empty() {
            continue;
        }
        let last = s.get("timestamp").and_then(|v| v.as_i64()).unwrap_or(0);
        if let Some(s0) = since {
            if last > 0 && last < s0 {
                continue;
            }
        }
        if let Some(u0) = until {
            let _ = u0;
        }

        let (sess_after_ts, sess_after_lid) = match (after_ts, after_username, after_local_id) {
            (Some(ts), Some(cur_u), Some(cur_lid)) => {
                if uname > cur_u {
                    (Some(ts), None)
                } else if uname == cur_u {
                    (Some(ts), Some(cur_lid))
                } else {
                    (Some(ts.saturating_add(1)), None)
                }
            }
            (Some(ts), _, _) => (Some(ts), None),
            (None, _, _) => (None, None),
        };

        sessions_queried += 1;
        match q_history_with_cursors(
            db,
            names,
            uname,
            per_chat,
            0,
            since,
            until,
            sess_after_ts,
            sess_after_lid,
            None,
            None,
            msg_type,
            false,
            false,
        )
        .await
        {
            Ok(hist) => {
                let chat = hist
                    .get("chat")
                    .and_then(|v| v.as_str())
                    .unwrap_or(uname)
                    .to_string();
                let is_group = hist
                    .get("is_group")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if let Some(msgs) = hist.get("messages").and_then(|m| m.as_array()) {
                    for m in msgs {
                        let mut row = m.clone();
                        if let Some(obj) = row.as_object_mut() {
                            obj.insert("chat".into(), json!(chat.clone()));
                            obj.insert("username".into(), json!(uname));
                            obj.insert("is_group".into(), json!(is_group));
                            obj.insert("chat_type".into(), json!(chat_type_of(uname, names)));
                        }
                        all.push(row);
                    }
                }
            }
            Err(_) => continue,
        }

        let ts: Vec<i64> = all.iter().filter_map(|m| m["timestamp"].as_i64()).collect();
        let top_min = timeline_top_needed_min_ts(&ts, needed_plus_one);
        let remaining_max = sessions
            .iter()
            .skip(idx + 1)
            .filter_map(|s| s.get("timestamp").and_then(|v| v.as_i64()))
            .max()
            .unwrap_or(0);
        if timeline_can_early_stop(needed_plus_one, ts.len(), top_min, remaining_max) {
            break;
        }
    }

    all.sort_by(|a, b| {
        let ka = (
            a["timestamp"].as_i64().unwrap_or(0),
            a["username"].as_str().unwrap_or(""),
            a["local_id"].as_i64().unwrap_or(0),
        );
        let kb = (
            b["timestamp"].as_i64().unwrap_or(0),
            b["username"].as_str().unwrap_or(""),
            b["local_id"].as_i64().unwrap_or(0),
        );
        kb.cmp(&ka)
    });
    let has_more = all.len() > offset.saturating_add(limit);
    let mut paged: Vec<Value> = all.into_iter().skip(offset).take(limit).collect();
    paged.sort_by(|a, b| {
        let ka = (
            a["timestamp"].as_i64().unwrap_or(0),
            a["username"].as_str().unwrap_or(""),
            a["local_id"].as_i64().unwrap_or(0),
        );
        let kb = (
            b["timestamp"].as_i64().unwrap_or(0),
            b["username"].as_str().unwrap_or(""),
            b["local_id"].as_i64().unwrap_or(0),
        );
        ka.cmp(&kb)
    });
    let next_cursor = paged.first().and_then(|m| {
        Some(format!(
            "{}:{}:{}",
            m["timestamp"].as_i64()?,
            m["username"].as_str()?,
            m["local_id"].as_i64()?
        ))
    });

    let mut out = json!({
        "count": paged.len(),
        "has_more": has_more,
        "next_cursor": next_cursor,
        "messages": paged,
    });
    if with_meta || debug_source {
        out["meta"] = json!({
            "source": "timeline",
            "sessions_considered": sessions.len(),
            "sessions_queried": sessions_queried,
            "session_cap": sess_cap,
            "per_chat": per_chat,
        });
    }
    Ok(out)
}

/// 通过 message_fts.db 的 `*_content` 表做关键词搜索（不依赖 MMFtsTokenizer）。
///
/// 列布局：c0=acontent, c1=message_local_id, c2=sort_seq, c3=local_type,
/// c4=session_id, c5=sender_id, c6=create_time
async fn search_via_fts(
    db: &DbCache,
    names: &Names,
    keyword: &str,
    chats: Option<&Vec<String>>,
    limit: usize,
    since: Option<i64>,
    until: Option<i64>,
) -> Result<Option<Value>> {
    const FTS_REL: &str = "message/message_fts.db";
    if db.key_hex(FTS_REL).is_none() {
        return Ok(None);
    }
    let Some((conn, _mode)) = db.open_query_conn(FTS_REL).await? else {
        return Ok(None);
    };

    // 预先把 --in CHAT 解析成 username（多命中明确报错，拒绝静默猜错）
    let filter_unames: Option<Vec<String>> = if let Some(list) = chats {
        let mut u = Vec::new();
        for chat in list {
            let uname = resolve_chat_strict(db, names, chat, true).await?;
            u.push(uname);
        }
        if u.is_empty() {
            return Ok(Some(json!({
                "keyword": keyword,
                "count": 0,
                "results": [],
            })));
        }
        Some(u)
    } else {
        None
    };

    let kw = keyword.to_string();
    let since2 = since;
    let until2 = until;
    let limit2 = limit;
    let names_map = names.map.clone();

    let results: Vec<Value> = tokio::task::spawn_blocking(move || {
        // name2id: rowid -> username 与 username -> rowid（session filter）
        let mut id2name: HashMap<i64, String> = HashMap::new();
        let mut name2id: HashMap<String, i64> = HashMap::new();
        {
            let mut stmt = conn.prepare("SELECT rowid, username FROM name2id")?;
            let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
            for row in rows.flatten() {
                name2id.insert(row.1.clone(), row.0);
                id2name.insert(row.0, row.1);
            }
        }

        let session_filter: Option<HashSet<i64>> = if let Some(ref unames) = filter_unames {
            let mut ids = HashSet::new();
            for uname in unames {
                if let Some(id) = name2id.get(uname) {
                    ids.insert(*id);
                }
            }
            if ids.is_empty() {
                return Ok(Vec::new());
            }
            Some(ids)
        } else {
            None
        };

        let like = format!("%{}%", escape_like_pattern(&kw));
        let content_tables = [
            "message_fts_v4_0_content",
            "message_fts_v4_1_content",
            "message_fts_v4_2_content",
            "message_fts_v4_3_content",
        ];
        let mut hits: Vec<(i64, i64, i64, i64, i64, String)> = Vec::new();
        // (create_time, sort_seq, session_id, sender_id, local_type, snippet)

        // session filter 必须进 SQL：LIMIT 在 filter 之前会导致 --in CHAT 结果不全
        let session_ids: Option<Vec<i64>> =
            session_filter.as_ref().map(|s| s.iter().copied().collect());

        for table in content_tables {
            let exists: bool = conn
                .query_row(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                    [table],
                    |r| r.get::<_, i64>(0),
                )
                .is_ok();
            if !exists {
                continue;
            }
            let mut clauses = vec!["c0 LIKE ? ESCAPE '\\'".to_string()];
            let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();
            params.push(Box::new(like.clone()));
            if let Some(s) = since2 {
                clauses.push("c6 >= ?".into());
                params.push(Box::new(s));
            }
            if let Some(u) = until2 {
                clauses.push("c6 <= ?".into());
                params.push(Box::new(u));
            }
            if let Some(ref ids) = session_ids {
                if ids.is_empty() {
                    continue;
                }
                let ph: Vec<&str> = ids.iter().map(|_| "?").collect();
                clauses.push(format!("c4 IN ({})", ph.join(",")));
                for id in ids {
                    params.push(Box::new(*id));
                }
            }
            let sql = format!(
                "SELECT c0, c1, c2, c3, c4, c5, c6 FROM [{}] WHERE {} ORDER BY c6 DESC LIMIT ?",
                table,
                clauses.join(" AND ")
            );
            // 多 content 表时多取一些，最终再 truncate
            params.push(Box::new((limit2 * 4) as i64));
            let params_ref: Vec<&dyn rusqlite::types::ToSql> =
                params.iter().map(|p| p.as_ref()).collect();
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(params_ref.as_slice(), |r| {
                Ok((
                    r.get::<_, String>(0).unwrap_or_default(),
                    r.get::<_, i64>(1).unwrap_or(0),
                    r.get::<_, i64>(2).unwrap_or(0),
                    r.get::<_, i64>(3).unwrap_or(0),
                    r.get::<_, i64>(4).unwrap_or(0),
                    r.get::<_, i64>(5).unwrap_or(0),
                    r.get::<_, i64>(6).unwrap_or(0),
                ))
            })?;
            for row in rows.flatten() {
                let (snippet, _local_id, sort_seq, local_type, session_id, sender_id, create_time) =
                    row;
                hits.push((
                    create_time,
                    sort_seq,
                    session_id,
                    sender_id,
                    local_type,
                    snippet,
                ));
            }
        }

        hits.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
        hits.truncate(limit2);

        let mut out = Vec::new();
        for (ts, _sort_seq, session_id, sender_id, local_type, snippet) in hits {
            let talker = id2name
                .get(&session_id)
                .cloned()
                .unwrap_or_else(|| format!("session:{}", session_id));
            let sender_u = id2name.get(&sender_id).cloned().unwrap_or_default();
            let display = names_map
                .get(&talker)
                .cloned()
                .unwrap_or_else(|| talker.clone());
            let sender_display = if sender_u.is_empty() {
                String::new()
            } else {
                names_map
                    .get(&sender_u)
                    .cloned()
                    .unwrap_or_else(|| sender_u.clone())
            };
            let mut row = json!({
                "timestamp": ts,
                "time": fmt_time(ts, "%Y-%m-%d %H:%M"),
                "chat": display,
                "username": talker,
                "sender": sender_display,
                "content": snippet,
                "type": fmt_type(local_type),
                "source": "message_fts",
            });
            // FTS 片段无完整 XML 时 appmsg_type 可能缺失；type_code/type_id 仍可机读
            attach_type_fields(&mut row, local_type, &snippet);
            out.push(row);
        }
        Ok::<_, anyhow::Error>(out)
    })
    .await??;

    Ok(Some(json!({
        "keyword": keyword,
        "count": results.len(),
        "results": results,
    })))
}

/// 搜索消息
pub async fn q_search(
    db: &DbCache,
    names: &Names,
    keyword: &str,
    chats: Option<Vec<String>>,
    limit: usize,
    since: Option<i64>,
    until: Option<i64>,
    msg_type: Option<i64>,
    with_meta: bool,
    debug_source: bool,
) -> Result<Value> {
    // 优先走 message_fts.db 的 content 表（LIKE），避免解密/扫描所有 message_N
    // 自定义 tokenizer 的 MATCH 路径需要 MMFtsTokenizer，这里用 content 表兜底。
    if msg_type.is_none() {
        match search_via_fts(db, names, keyword, chats.as_ref(), limit, since, until).await {
            Ok(Some(mut v)) => {
                // Agent-first：与 history/new_messages 一样始终带完整 freshness meta，
                // 避免 FTS 快路径静默丢掉 unknown_shards / status。
                let unknown_shards = current_unknown_shards(db, names);
                let windowed = since.is_some() || until.is_some() || chats.is_some();
                let hit = v.get("count").and_then(|c| c.as_u64()).unwrap_or(0) as usize;
                let meta = meta_for_global_query(
                    1,
                    if hit > 0 { 1 } else { 0 },
                    unknown_shards,
                    windowed,
                    with_meta,
                    debug_source,
                    Some(HashMap::from([(
                        "message/message_fts.db".into(),
                        "online_or_cache".into(),
                    )])),
                    None,
                );
                if let Some(obj) = v.as_object_mut() {
                    let mut meta_v = serde_json::to_value(&meta).unwrap_or(json!({}));
                    if let Some(m) = meta_v.as_object_mut() {
                        m.insert("source".into(), json!("message_fts"));
                        m.insert("mode".into(), json!("fts_content_like"));
                    }
                    obj.insert("meta".into(), meta_v);
                }
                return Ok(v);
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("[search] FTS 路径失败，回退全库扫描: {:#}", e);
            }
        }
    }

    let mut targets: Vec<(String, String, String, String, String)> = Vec::new(); // (rel_key, path, table, display, uname)
    let mut scanned_rel_keys: HashSet<String> = HashSet::new();
    let mut cache_modes: HashMap<String, String> = HashMap::new();
    let mut shard_paths: HashMap<String, String> = HashMap::new();

    if let Some(chat_names) = chats {
        for chat_name in &chat_names {
            let uname = resolve_chat_strict(db, names, chat_name, true).await?;
            let (shards, _) = find_msg_shards(db, names, &uname, None, None).await?;
            for shard in shards {
                scanned_rel_keys.insert(shard.rel_key.clone());
                cache_modes.insert(shard.rel_key.clone(), shard.cache_mode.as_str().to_string());
                shard_paths.insert(
                    shard.rel_key.clone(),
                    shard.path.to_string_lossy().into_owned(),
                );
                targets.push((
                    shard.rel_key,
                    shard.path.to_string_lossy().into_owned(),
                    shard.table,
                    names.display(&uname),
                    uname.clone(),
                ));
            }
        }
    } else {
        // 全局搜索回退：遍历所有消息 DB（优先 online open）
        for rel_key in &names.msg_db_keys {
            let opened = match db.open_query_conn(rel_key).await? {
                Some(v) => v,
                None => continue,
            };
            let (conn, mode) = opened;
            scanned_rel_keys.insert(rel_key.clone());
            cache_modes.insert(rel_key.clone(), mode.as_str().to_string());
            let path_label = db.source_path(rel_key).to_string_lossy().into_owned();
            shard_paths.insert(rel_key.clone(), path_label.clone());
            let md5_lookup = names.md5_to_uname.clone();
            let names_map = names.map.clone();
            let rel_key2 = rel_key.clone();
            let path_label2 = path_label.clone();

            let table_targets: Vec<(String, String, String, String, String)> =
                match tokio::task::spawn_blocking(move || {
                    let mut stmt = conn.prepare(
                        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg_%'",
                    )?;
                    let table_names: Vec<String> = stmt
                        .query_map([], |row| row.get(0))?
                        .filter_map(|r| r.ok())
                        .collect();

                    let re = msg_table_re();
                    let mut result = Vec::new();
                    for tname in table_names {
                        if !re.is_match(&tname) {
                            continue;
                        }
                        let hash = &tname[4..];
                        let uname = md5_lookup.get(hash).cloned().unwrap_or_default();
                        let display = if uname.is_empty() {
                            String::new()
                        } else {
                            names_map
                                .get(&uname)
                                .cloned()
                                .unwrap_or_else(|| uname.clone())
                        };
                        result.push((rel_key2.clone(), path_label2.clone(), tname, display, uname));
                    }
                    Ok::<_, anyhow::Error>(result)
                })
                .await
                {
                    Ok(Ok(v)) => v,
                    Ok(Err(e)) => {
                        eprintln!("[search] skip DB {}: {}", rel_key, e);
                        continue;
                    }
                    Err(e) => {
                        eprintln!("[search] task error {}: {}", rel_key, e);
                        continue;
                    }
                };

            targets.extend(table_targets);
        }
    }

    // 按 db_path 分组
    let mut by_path: HashMap<String, Vec<(String, String, String)>> = HashMap::new();
    let mut path_to_rel_key: HashMap<String, String> = HashMap::new();
    for (rel_key, p, t, d, u) in targets {
        path_to_rel_key.insert(p.clone(), rel_key);
        by_path.entry(p).or_default().push((t, d, u));
    }

    let mut group_usernames = HashSet::new();
    for table_list in by_path.values() {
        for (_, _, uname) in table_list {
            if uname.contains("@chatroom") {
                group_usernames.insert(uname.clone());
            }
        }
    }
    let group_nicknames_by_chat = load_group_nickname_maps(db, group_usernames)
        .await
        .unwrap_or_default();
    let group_nicknames_by_chat = Arc::new(group_nicknames_by_chat);

    // 多个 message_*.db 之间没有数据依赖，并发解密 + 查询。每个 DB 内部仍按
    // table 串行（共享同一 sqlite Connection 不能跨线程移动）。原版本是 N 个 DB
    // 串行 await，活跃账号上 N 个分片要轮 N 次磁盘 IO；现在 JoinSet 把它们一次
    // 全部 dispatch 到 blocking pool，整体 latency 退化为单 DB 慢路径。
    let kw = keyword.to_string();
    let mut join_set: tokio::task::JoinSet<Result<(String, Vec<Value>)>> =
        tokio::task::JoinSet::new();
    for (db_path, table_list) in by_path {
        let Some(rel_key) = path_to_rel_key.get(&db_path).cloned() else {
            continue;
        };
        let Some((conn, _)) = db.open_query_conn(&rel_key).await? else {
            continue;
        };
        let kw2 = kw.clone();
        let since2 = since;
        let until2 = until;
        let limit2 = limit * 3;
        let names_map2 = names.map.clone();
        let owner_wxid = super::query_ext::infer_owner_wxid(db, names);
        let group_nicknames_by_chat2 = Arc::clone(&group_nicknames_by_chat);
        let db_path_for_log = db_path.clone();

        join_set.spawn_blocking(move || {
            let mut all = Vec::new();
            let empty_group_nicknames = HashMap::new();
            for (tname, display, uname) in &table_list {
                let is_group = uname.contains("@chatroom");
                let group_nicknames = group_nicknames_by_chat2
                    .get(uname)
                    .unwrap_or(&empty_group_nicknames);
                match search_in_table_with_owner(
                    &conn,
                    tname,
                    &uname,
                    &owner_wxid,
                    is_group,
                    &names_map2,
                    group_nicknames,
                    &kw2,
                    since2,
                    until2,
                    msg_type,
                    limit2,
                ) {
                    Ok(rows) => {
                        for mut row in rows {
                            if row
                                .get("chat")
                                .map(|v| v.as_str().unwrap_or(""))
                                .unwrap_or("")
                                .is_empty()
                            {
                                if let Some(obj) = row.as_object_mut() {
                                    obj.insert(
                                        "chat".into(),
                                        serde_json::Value::String(if display.is_empty() {
                                            tname.clone()
                                        } else {
                                            display.clone()
                                        }),
                                    );
                                }
                            }
                            all.push(row);
                        }
                    }
                    Err(e) => eprintln!(
                        "[search] skip table {} (db={}): {}",
                        tname, db_path_for_log, e
                    ),
                }
            }
            Ok((db_path_for_log, all))
        });
    }

    let mut results: Vec<Value> = Vec::new();
    let mut hit_rel_keys: HashSet<String> = HashSet::new();
    while let Some(joined) = join_set.join_next().await {
        match joined {
            Ok(Ok((db_path, rows))) => {
                if !rows.is_empty() {
                    if let Some(rel_key) = path_to_rel_key.get(&db_path) {
                        hit_rel_keys.insert(rel_key.clone());
                    }
                }
                results.extend(rows)
            }
            Ok(Err(e)) => eprintln!("[search] skip DB: {}", e),
            Err(e) => eprintln!("[search] task error: {}", e),
        }
    }

    results.sort_by_key(|r| std::cmp::Reverse(r["timestamp"].as_i64().unwrap_or(0)));
    let paged: Vec<Value> = results.into_iter().take(limit).collect();
    let unknown_shards = current_unknown_shards(db, names);
    // 全局搜索 / keyword 过滤天然是窗口化结果，没有稳定的 chat-level latest baseline，
    // 不参与 stale 推导；这里只保留 unknown_shards 这类 daemon 全局健康信号。
    let meta = meta_for_global_query(
        scanned_rel_keys.len(),
        hit_rel_keys.len(),
        unknown_shards,
        true,
        with_meta,
        debug_source,
        Some(cache_modes),
        Some(shard_paths),
    );
    Ok(json!({ "keyword": keyword, "count": paged.len(), "results": paged, "meta": meta }))
}

/// 查询联系人
///
/// 只返回真实联系人（`chat_type_of == "private"`）。`names.map` 是从 `contact` 表
/// 全量加载的，里面同时包含群（`@chatroom`）、公众号（`gh_*` / `biz_*` / verify_flag != 0）、
/// 折叠入口（`brandsessionholder` / `@placeholder_foldgroup`）以及微信内部 `@xxx` 系统账号。
/// 这些都不应该出现在 `wx contacts` 输出里，统一走 `chat_type_of` 这条同样的真相判定。
#[allow(dead_code)]
pub async fn q_contacts(names: &Names, query: Option<&str>, limit: usize) -> Result<Value> {
    let mut contacts: Vec<Value> = names
        .map
        .iter()
        .filter(|(u, _)| chat_type_of(u, names) == "private")
        .map(|(u, d)| json!({ "username": u, "display": d }))
        .collect();

    if let Some(q) = query {
        let low = q.to_lowercase();
        contacts.retain(|c| {
            c["display"]
                .as_str()
                .map(|s| s.to_lowercase().contains(&low))
                .unwrap_or(false)
                || c["username"]
                    .as_str()
                    .map(|s| s.to_lowercase().contains(&low))
                    .unwrap_or(false)
        });
    }

    contacts.sort_by(|a, b| {
        a["display"]
            .as_str()
            .unwrap_or("")
            .cmp(b["display"].as_str().unwrap_or(""))
    });

    let total = contacts.len();
    contacts.truncate(limit);
    Ok(json!({ "contacts": contacts, "total": total }))
}

// ─── 内部辅助函数 ────────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ResolveOutcome {
    Matched(String),
    NotFound,
    /// 命中多个候选：(username, display_name)
    Ambiguous(Vec<(String, String)>),
}

/// 严格联系人解析：
/// - 精确 username（或在 `names.map` / `@chatroom` / `wxid_`）直接命中；
/// - 显示名精确匹配唯一 → 命中；精确匹配多人 → 返回 `Ambiguous`；
/// - 模糊包含匹配唯一 → 命中；模糊匹配多人 → 返回 `Ambiguous`（拒绝静默猜人）。
pub(crate) fn resolve_username_checked(chat_name: &str, names: &Names) -> ResolveOutcome {
    if names.map.contains_key(chat_name)
        || chat_name.contains("@chatroom")
        || chat_name.starts_with("wxid_")
    {
        return ResolveOutcome::Matched(chat_name.to_string());
    }
    let low = chat_name.to_lowercase();
    let mut exact: Vec<(String, String)> = names
        .map
        .iter()
        .filter(|(_, display)| display.to_lowercase() == low)
        .map(|(uname, display)| (uname.clone(), display.clone()))
        .collect();
    exact.sort_by(|a, b| a.0.cmp(&b.0));
    if exact.len() == 1 {
        return ResolveOutcome::Matched(exact.into_iter().next().unwrap().0);
    }
    if exact.len() > 1 {
        return ResolveOutcome::Ambiguous(exact);
    }

    let mut candidates: Vec<(String, String)> = names
        .map
        .iter()
        .filter(|(_, display)| display.to_lowercase().contains(&low))
        .map(|(uname, display)| (uname.clone(), display.clone()))
        .collect();
    candidates.sort_by(|a, b| a.1.len().cmp(&b.1.len()).then_with(|| a.0.cmp(&b.0)));
    match candidates.len() {
        0 => ResolveOutcome::NotFound,
        1 => ResolveOutcome::Matched(candidates.into_iter().next().unwrap().0),
        _ => ResolveOutcome::Ambiguous(candidates),
    }
}

/// 严格解析联系人：多命中时结合 `session.db` 最近活跃时间排序，明确报错并列出候选。
pub(crate) async fn resolve_chat_strict(
    db: &DbCache,
    names: &Names,
    chat: &str,
    allow_session_fallback: bool,
) -> Result<String> {
    match resolve_username_checked(chat, names) {
        ResolveOutcome::Matched(u) => Ok(u),
        ResolveOutcome::NotFound => {
            if allow_session_fallback && session_exists(db, chat).await {
                return Ok(chat.to_string());
            }
            anyhow::bail!("找不到联系人: {}", chat)
        }
        ResolveOutcome::Ambiguous(candidates) => {
            let activity = load_session_timestamps_map(db).await;
            let mut ranked: Vec<(i64, usize, String, String)> = candidates
                .into_iter()
                .map(|(uname, display)| {
                    let ts = activity.get(&uname).copied().unwrap_or(0);
                    let len = display.chars().count();
                    (ts, len, uname, display)
                })
                .collect();
            ranked.sort_by(|a, b| {
                b.0.cmp(&a.0)
                    .then_with(|| a.1.cmp(&b.1))
                    .then_with(|| a.2.cmp(&b.2))
            });
            let total = ranked.len();
            let mut lines = Vec::new();
            for (ts, _, uname, display) in ranked.into_iter().take(10) {
                if ts > 0 {
                    lines.push(format!(
                        "  - {} ({}, 最近活跃 {})",
                        display,
                        uname,
                        fmt_time(ts, "%Y-%m-%d %H:%M")
                    ));
                } else {
                    lines.push(format!("  - {} ({})", display, uname));
                }
            }
            if total > 10 {
                lines.push(format!("  ... 共 {} 个匹配项", total));
            }
            anyhow::bail!(
                "匹配到 {} 个包含 \"{}\" 的联系人，请改用精确 username（如 wxid_... 或 ...@chatroom）重试：\n{}",
                total,
                chat,
                lines.join("\n")
            )
        }
    }
}

async fn load_session_timestamps_map(db: &DbCache) -> HashMap<String, i64> {
    let Ok(Some((conn, _))) = db.open_query_conn("session/session.db").await else {
        return HashMap::new();
    };
    tokio::task::spawn_blocking(move || {
        let mut map = HashMap::new();
        if let Ok(mut stmt) = conn.prepare("SELECT username, last_timestamp FROM SessionTable") {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1).unwrap_or(0)))
            }) {
                for (u, ts) in rows.flatten() {
                    map.insert(u, ts);
                }
            }
        }
        map
    })
    .await
    .unwrap_or_default()
}

#[allow(dead_code)]
pub(crate) fn resolve_username(chat_name: &str, names: &Names) -> Option<String> {
    match resolve_username_checked(chat_name, names) {
        ResolveOutcome::Matched(u) => Some(u),
        ResolveOutcome::Ambiguous(mut cands) => cands.drain(..1).next().map(|(u, _)| u),
        ResolveOutcome::NotFound => None,
    }
}

/// 定位 talker 所在消息分片。
///
/// 优化点（对齐 other-wx-cli / 用户反馈）：
/// 1. 加密源 mtime 降序：优先热分片，避免先解密冷库
/// 2. `shard-meta.json` **按表** 时间窗过滤：since/until 可跳过不重叠分片
/// 3. 打开后写回 per-table min/max create_time + Timestamp 表
pub(crate) async fn find_msg_shards(
    db: &DbCache,
    names: &Names,
    username: &str,
    since: Option<i64>,
    until: Option<i64>,
) -> Result<(Vec<MessageShard>, usize)> {
    let table_name = format!("Msg_{:x}", md5::compute(username.as_bytes()));
    if !msg_table_re().is_match(&table_name) {
        return Ok((Vec::new(), 0));
    }

    let mut meta_file = super::shard_meta::load();
    let ordered = super::shard_meta::sort_rel_keys_by_mtime(db.db_dir(), &names.msg_db_keys);

    let mut scanned = 0usize;
    let mut results: Vec<MessageShard> = Vec::new();
    let mut meta_dirty = false;

    // 两趟：先用 meta 快速路由；若整趟都没命中，则忽略时间元数据强制重扫一遍。
    // 元数据只是加速手段，不能因为滞后导致「有消息却报找不到」。
    for attempt in 0..2 {
        let force = attempt == 1;
        if force {
            eprintln!(
                "[shard] 时间元数据未命中表 {}，强制重扫 {} 个消息分片",
                table_name,
                ordered.len()
            );
        }

        for rel_key in &ordered {
            let src_path = db
                .db_dir()
                .join(rel_key.replace('/', std::path::MAIN_SEPARATOR_STR));
            let (src_mtime, wal_mtime) = super::shard_meta::source_mtimes(&src_path);
            let entry = meta_file.shards.get(rel_key);
            if !force
                && !super::shard_meta::may_overlap(
                    entry,
                    src_mtime,
                    wal_mtime,
                    &table_name,
                    since,
                    until,
                )
            {
                continue;
            }
            if !force
                && entry
                    .map(|e| e.missing_tables.iter().any(|t| t == &table_name))
                    .unwrap_or(false)
                && entry
                    .map(|e| {
                        (e.source_mtime_ns == src_mtime || e.source_mtime_ns == 0)
                            && e.wal_mtime_ns == wal_mtime
                    })
                    .unwrap_or(false)
            {
                // 上次确认该 talker 表不在此分片，且主库/WAL 都未变
                continue;
            }

            let opened = match db.open_query_conn(rel_key).await? {
                Some(v) => v,
                None => continue,
            };
            scanned += 1;
            let (conn, cache_mode) = opened;
            let tname = table_name.clone();
            let stats: (bool, Option<i64>, Option<i64>, Option<i64>) =
                tokio::task::spawn_blocking(move || {
                    let table_exists: bool = conn
                        .query_row(
                            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                            [&tname],
                            |row| row.get::<_, i64>(0),
                        )
                        .is_ok();
                    if !table_exists {
                        return Ok::<_, anyhow::Error>((false, None, None, None));
                    }
                    let max_ts: Option<i64> = conn
                        .query_row(
                            &format!("SELECT MAX(create_time) FROM [{}]", tname),
                            [],
                            |row| row.get(0),
                        )
                        .ok()
                        .flatten();
                    let min_ts: Option<i64> = conn
                        .query_row(
                            &format!("SELECT MIN(create_time) FROM [{}]", tname),
                            [],
                            |row| row.get(0),
                        )
                        .ok()
                        .flatten();
                    let shard_start: Option<i64> = conn
                        .query_row("SELECT timestamp FROM Timestamp LIMIT 1", [], |row| {
                            row.get(0)
                        })
                        .ok();
                    Ok((true, min_ts, max_ts, shard_start))
                })
                .await??;

            let (exists, min_ts, max_ts, shard_start) = stats;
            if !exists {
                let e = meta_file.shards.entry(rel_key.clone()).or_default();
                if !e.missing_tables.iter().any(|t| t == &table_name) {
                    e.missing_tables.push(table_name.clone());
                }
                e.source_mtime_ns = src_mtime;
                meta_dirty = true;
                continue;
            }

            super::shard_meta::record_open(
                &mut meta_file,
                rel_key,
                &src_path,
                &table_name,
                min_ts,
                max_ts,
                shard_start,
            );
            meta_dirty = true;

            // 打开后二次时间窗过滤（meta 可能首次建立）
            if let (Some(s), Some(hi)) = (since, max_ts) {
                if hi < s {
                    continue;
                }
            }
            if let (Some(u), Some(lo)) = (until, min_ts.or(shard_start)) {
                if lo > u {
                    continue;
                }
            }

            if let Some(ts) = max_ts {
                results.push(MessageShard {
                    rel_key: rel_key.clone(),
                    path: src_path.clone(),
                    table: table_name.clone(),
                    max_ts: ts,
                    cache_mode,
                });
            }
        }

        // 有命中就结束；第二趟（force）无论结果如何都结束
        if !results.is_empty() || force {
            break;
        }
    }

    if meta_dirty {
        super::shard_meta::save(&meta_file);
    }

    // 按最大时间戳降序排列（最新的优先）
    results.sort_by_key(|s| std::cmp::Reverse(s.max_ts));
    Ok((results, scanned))
}

#[allow(dead_code)] // tests still open by path
fn query_messages(
    db_path: &std::path::Path,
    table: &str,
    chat_username: &str,
    is_group: bool,
    names_map: &HashMap<String, String>,
    group_nicknames: &HashMap<String, String>,
    since: Option<i64>,
    until: Option<i64>,
    msg_type: Option<i64>,
    limit: usize,
    offset: usize,
) -> Result<Vec<Value>> {
    let conn = Connection::open(db_path)?;
    query_messages_conn(
        &conn,
        table,
        chat_username,
        is_group,
        names_map,
        group_nicknames,
        since,
        until,
        None,
        None,
        msg_type,
        limit,
        offset,
    )
}

#[allow(dead_code)]
fn query_messages_conn(
    conn: &Connection,
    table: &str,
    chat_username: &str,
    is_group: bool,
    names_map: &HashMap<String, String>,
    group_nicknames: &HashMap<String, String>,
    since: Option<i64>,
    until: Option<i64>,
    after_ts: Option<i64>,
    before_ts: Option<i64>,
    msg_type: Option<i64>,
    limit: usize,
    offset: usize,
) -> Result<Vec<Value>> {
    query_messages_conn_with_owner(
        conn,
        table,
        chat_username,
        "",
        is_group,
        names_map,
        group_nicknames,
        since,
        until,
        after_ts,
        before_ts,
        msg_type,
        limit,
        offset,
    )
}

#[allow(dead_code, clippy::too_many_arguments)]
fn query_messages_conn_with_owner(
    conn: &Connection,
    table: &str,
    chat_username: &str,
    owner_wxid: &str,
    is_group: bool,
    names_map: &HashMap<String, String>,
    group_nicknames: &HashMap<String, String>,
    since: Option<i64>,
    until: Option<i64>,
    after_ts: Option<i64>,
    before_ts: Option<i64>,
    msg_type: Option<i64>,
    limit: usize,
    offset: usize,
) -> Result<Vec<Value>> {
    query_messages_conn_with_cursors(
        conn,
        table,
        chat_username,
        owner_wxid,
        is_group,
        names_map,
        group_nicknames,
        since,
        until,
        after_ts.map(|a| (a, None)),
        before_ts.map(|b| (b, None)),
        msg_type,
        limit,
        offset,
    )
}

#[allow(clippy::too_many_arguments)]
fn query_messages_conn_with_cursors(
    conn: &Connection,
    table: &str,
    chat_username: &str,
    owner_wxid: &str,
    is_group: bool,
    names_map: &HashMap<String, String>,
    group_nicknames: &HashMap<String, String>,
    since: Option<i64>,
    until: Option<i64>,
    after_cursor: Option<(i64, Option<i64>)>,
    before_cursor: Option<(i64, Option<i64>)>,
    msg_type: Option<i64>,
    limit: usize,
    offset: usize,
) -> Result<Vec<Value>> {
    let id2u = load_id2u(conn);

    let mut clauses: Vec<String> = Vec::new();
    let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();
    if let Some(s) = since {
        clauses.push("create_time >= ?".into());
        params.push(Box::new(s));
    }
    if let Some(u) = until {
        clauses.push("create_time <= ?".into());
        params.push(Box::new(u));
    }
    if let Some((a, after_lid)) = after_cursor {
        if let Some(lid) = after_lid {
            clauses.push("(create_time < ? OR (create_time = ? AND local_id < ?))".into());
            params.push(Box::new(a));
            params.push(Box::new(a));
            params.push(Box::new(lid));
        } else {
            clauses.push("create_time < ?".into());
            params.push(Box::new(a));
        }
    }
    if let Some((b, before_lid)) = before_cursor {
        if let Some(lid) = before_lid {
            clauses.push("(create_time > ? OR (create_time = ? AND local_id > ?))".into());
            params.push(Box::new(b));
            params.push(Box::new(b));
            params.push(Box::new(lid));
        } else {
            clauses.push("create_time > ?".into());
            params.push(Box::new(b));
        }
    }
    if let Some(t) = msg_type {
        push_msg_type_filter(&mut clauses, &mut params, t);
    }
    let where_clause = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };

    let packed_expr = super::packed::voice_packed_select_expr(conn, table);
    let sql = format!(
        "SELECT local_id, local_type, create_time, real_sender_id,
                message_content, WCDB_CT_message_content, {}
         FROM [{}] {} ORDER BY create_time DESC, local_id DESC LIMIT ? OFFSET ?",
        packed_expr, table, where_clause
    );

    params.push(Box::new(limit as i64));
    params.push(Box::new(offset as i64));

    let params_ref: Vec<&dyn rusqlite::types::ToSql> = params.iter().map(|p| p.as_ref()).collect();
    let mut stmt = conn.prepare(&sql)?;
    let mut rows_iter = stmt.query_map(params_ref.as_slice(), |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
            row.get::<_, i64>(3)?,
            get_content_bytes(row, 4),
            row.get::<_, i64>(5).unwrap_or(0),
            row.get::<_, Option<Vec<u8>>>(6).unwrap_or(None),
        ))
    })?;

    // 流式逐行消费，避免 appmsg 分支将整表 BLOB 一次性 collect 进内存导致峰值暴涨
    let mut result = Vec::new();
    for row in rows_iter.by_ref() {
        let (local_id, local_type, ts, real_sender_id, content_bytes, ct, packed_blob) = match row {
            Ok(r) => r,
            Err(_) => continue,
        };
        let content = decompress_message(&content_bytes, ct);
        let voice_transcript = if type_code(local_type) == 34 {
            packed_blob
                .as_deref()
                .and_then(super::packed::extract_voice_transcript)
        } else {
            None
        };
        let (resolved_sender_uname, is_self) = resolve_message_sender(
            real_sender_id,
            &content,
            is_group,
            chat_username,
            owner_wxid,
            &id2u,
        );
        let group_sender_uname =
            sender_username(real_sender_id, &content, is_group, chat_username, &id2u);
        let sender = sender_label(
            real_sender_id,
            &content,
            is_group,
            chat_username,
            &id2u,
            names_map,
            group_nicknames,
        );
        let (text, truncated) = truncate_raw_xml_if_needed(fmt_content_with_voice(
            local_id,
            local_type,
            &content,
            is_group,
            voice_transcript.as_deref(),
        ));
        let url = appmsg_url_for_message(local_type, &content);

        let mut msg = json!({
            "timestamp": ts,
            "time": fmt_time(ts, "%Y-%m-%d %H:%M"),
            "sender": sender,
            "is_self": is_self,
            "content": text,
            "type": fmt_type(local_type),
            "local_id": local_id,
        });
        if !resolved_sender_uname.is_empty() {
            msg["sender_username"] = Value::String(resolved_sender_uname);
        }
        if truncated {
            msg["truncated"] = Value::Bool(true);
        }
        attach_type_fields(&mut msg, local_type, &content);
        if type_code(local_type) == 34 {
            super::packed::attach_voice_fields(&mut msg, &content, voice_transcript.as_deref());
        }
        add_sender_identity(
            &mut msg,
            is_group,
            &group_sender_uname,
            names_map,
            group_nicknames,
        );
        if let Some(u) = url {
            msg["url"] = serde_json::Value::String(u);
        }
        result.push(msg);
    }
    Ok(result)
}

#[allow(dead_code)]
fn search_in_table(
    conn: &Connection,
    table: &str,
    chat_username: &str,
    is_group: bool,
    names_map: &HashMap<String, String>,
    group_nicknames: &HashMap<String, String>,
    keyword: &str,
    since: Option<i64>,
    until: Option<i64>,
    msg_type: Option<i64>,
    limit: usize,
) -> Result<Vec<Value>> {
    search_in_table_with_owner(
        conn,
        table,
        chat_username,
        "",
        is_group,
        names_map,
        group_nicknames,
        keyword,
        since,
        until,
        msg_type,
        limit,
    )
}

#[allow(clippy::too_many_arguments)]
fn search_in_table_with_owner(
    conn: &Connection,
    table: &str,
    chat_username: &str,
    owner_wxid: &str,
    is_group: bool,
    names_map: &HashMap<String, String>,
    group_nicknames: &HashMap<String, String>,
    keyword: &str,
    since: Option<i64>,
    until: Option<i64>,
    msg_type: Option<i64>,
    limit: usize,
) -> Result<Vec<Value>> {
    let id2u = load_id2u(conn);
    // 转义 LIKE 通配符，使用 '\' 作为 ESCAPE 字符
    let escaped_kw = keyword
        .replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_");
    let search_decoded_content = matches!(msg_type, Some(49) | Some(34));
    let keyword_lower = keyword.to_lowercase();
    let packed_expr = super::packed::voice_packed_select_expr(conn, table);
    let has_packed_col = packed_expr != "NULL";
    let voice_blob_clause = !search_decoded_content && msg_type.is_none() && has_packed_col;
    let mut clauses: Vec<String> = Vec::new();
    let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();
    if !search_decoded_content {
        if voice_blob_clause {
            clauses.push(
                "(message_content LIKE ? ESCAPE '\\' OR ((local_type & 4294967295) = 34 AND typeof(packed_info_data) = 'blob' AND length(packed_info_data) <= 65536 AND (instr(packed_info_data, ?) > 0 OR instr(packed_info_data, ?) > 0)))"
                    .to_string(),
            );
            params.push(Box::new(format!("%{}%", escaped_kw)));
            params.push(Box::new(keyword.as_bytes().to_vec()));
            params.push(Box::new(keyword_lower.as_bytes().to_vec()));
        } else {
            clauses.push("message_content LIKE ? ESCAPE '\\'".to_string());
            params.push(Box::new(format!("%{}%", escaped_kw)));
        }
    }
    if let Some(s) = since {
        clauses.push("create_time >= ?".into());
        params.push(Box::new(s));
    }
    if let Some(u) = until {
        clauses.push("create_time <= ?".into());
        params.push(Box::new(u));
    }
    if let Some(t) = msg_type {
        push_msg_type_filter(&mut clauses, &mut params, t);
    }
    let where_clause = if clauses.is_empty() {
        String::new()
    } else {
        format!("WHERE {}", clauses.join(" AND "))
    };
    let limit_clause = if search_decoded_content {
        ""
    } else {
        " LIMIT ?"
    };
    let sql = format!(
        "SELECT local_id, local_type, create_time, real_sender_id,
                message_content, WCDB_CT_message_content, {}
         FROM [{}] {} ORDER BY create_time DESC{}",
        packed_expr, table, where_clause, limit_clause
    );
    if !search_decoded_content {
        let sql_limit = if voice_blob_clause {
            limit.saturating_mul(2).max(limit)
        } else {
            limit
        };
        params.push(Box::new(sql_limit as i64));
    }

    let params_ref: Vec<&dyn rusqlite::types::ToSql> = params.iter().map(|p| p.as_ref()).collect();
    let mut stmt = conn.prepare(&sql)?;
    let mut rows_iter = stmt.query_map(params_ref.as_slice(), |row| {
        Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, i64>(1)?,
            row.get::<_, i64>(2)?,
            row.get::<_, i64>(3)?,
            get_content_bytes(row, 4),
            row.get::<_, i64>(5).unwrap_or(0),
            row.get::<_, Option<Vec<u8>>>(6).unwrap_or(None),
        ))
    })?;

    // 流式逐行消费，避免 appmsg 分支将整表 BLOB 一次性 collect 进内存导致峰值暴涨
    let mut result = Vec::new();
    for row in rows_iter.by_ref() {
        let (local_id, local_type, ts, real_sender_id, content_bytes, ct, packed_blob) = match row {
            Ok(r) => r,
            Err(_) => continue,
        };
        let content = decompress_message(&content_bytes, ct);
        let voice_transcript = if type_code(local_type) == 34 {
            packed_blob
                .as_deref()
                .and_then(super::packed::extract_voice_transcript)
        } else {
            None
        };
        let (resolved_sender_uname, is_self) = resolve_message_sender(
            real_sender_id,
            &content,
            is_group,
            chat_username,
            owner_wxid,
            &id2u,
        );
        let group_sender_uname =
            sender_username(real_sender_id, &content, is_group, chat_username, &id2u);
        let sender = sender_label(
            real_sender_id,
            &content,
            is_group,
            chat_username,
            &id2u,
            names_map,
            group_nicknames,
        );
        let raw_text = fmt_content_with_voice(
            local_id,
            local_type,
            &content,
            is_group,
            voice_transcript.as_deref(),
        );
        if (search_decoded_content || type_code(local_type) == 34)
            && !matches_search_text(&content, &raw_text, keyword, &keyword_lower)
        {
            continue;
        }
        let (text, truncated) = truncate_raw_xml_if_needed(raw_text);
        let url = appmsg_url_for_message(local_type, &content);

        let mut msg = json!({
            "timestamp": ts,
            "time": fmt_time(ts, "%Y-%m-%d %H:%M"),
            "chat": "",
            "sender": sender,
            "is_self": is_self,
            "content": text,
            "type": fmt_type(local_type),
        });
        if !resolved_sender_uname.is_empty() {
            msg["sender_username"] = Value::String(resolved_sender_uname);
        }
        if truncated {
            msg["truncated"] = Value::Bool(true);
        }
        attach_type_fields(&mut msg, local_type, &content);
        if type_code(local_type) == 34 {
            super::packed::attach_voice_fields(&mut msg, &content, voice_transcript.as_deref());
        }
        add_sender_identity(
            &mut msg,
            is_group,
            &group_sender_uname,
            names_map,
            group_nicknames,
        );
        if let Some(u) = url {
            msg["url"] = serde_json::Value::String(u);
        }
        result.push(msg);
        if (search_decoded_content || voice_blob_clause) && result.len() >= limit {
            break;
        }
    }
    Ok(result)
}

fn push_msg_type_filter(
    clauses: &mut Vec<String>,
    params: &mut Vec<Box<dyn rusqlite::types::ToSql>>,
    msg_type: i64,
) {
    clauses.push("(local_type & 4294967295) = ?".into());
    params.push(Box::new(msg_type));
}

fn matches_search_text(raw: &str, formatted: &str, keyword: &str, keyword_lower: &str) -> bool {
    contains_search_text(raw, keyword, keyword_lower)
        || contains_search_text(formatted, keyword, keyword_lower)
}

fn contains_search_text(haystack: &str, keyword: &str, keyword_lower: &str) -> bool {
    haystack.contains(keyword)
        || (!keyword_lower.is_empty() && haystack.to_lowercase().contains(keyword_lower))
}

pub(crate) fn load_id2u(conn: &Connection) -> HashMap<i64, String> {
    let mut map = HashMap::new();
    if let Ok(mut stmt) = conn.prepare("SELECT rowid, user_name FROM Name2Id") {
        let _ = stmt
            .query_map([], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, String>(1)?))
            })
            .map(|rows| {
                for r in rows.flatten() {
                    map.insert(r.0, r.1);
                }
            });
    }
    map
}

pub(crate) async fn load_group_nicknames(
    db: &DbCache,
    chat_username: &str,
) -> Result<HashMap<String, String>> {
    if !chat_username.contains("@chatroom") {
        return Ok(HashMap::new());
    }
    let Some(contact_p) = db.get("contact/contact.db").await? else {
        return Ok(HashMap::new());
    };
    let chat = chat_username.to_string();
    tokio::task::spawn_blocking(move || {
        let conn = Connection::open(&contact_p)?;
        Ok::<_, anyhow::Error>(load_group_nickname_map_from_conn(&conn, &chat, None))
    })
    .await?
}

async fn load_group_nickname_maps(
    db: &DbCache,
    chat_usernames: HashSet<String>,
) -> Result<HashMap<String, HashMap<String, String>>> {
    if chat_usernames.is_empty() {
        return Ok(HashMap::new());
    }
    let Some(contact_p) = db.get("contact/contact.db").await? else {
        return Ok(HashMap::new());
    };
    tokio::task::spawn_blocking(move || {
        let conn = Connection::open(&contact_p)?;
        let mut out = HashMap::new();
        for chat in chat_usernames {
            let nicknames = load_group_nickname_map_from_conn(&conn, &chat, None);
            if !nicknames.is_empty() {
                out.insert(chat, nicknames);
            }
        }
        Ok::<_, anyhow::Error>(out)
    })
    .await?
}

fn load_group_nickname_map_from_conn(
    conn: &Connection,
    chat_username: &str,
    targets: Option<&HashSet<String>>,
) -> HashMap<String, String> {
    if !chat_username.contains("@chatroom") {
        return HashMap::new();
    }
    let ext = load_group_ext_buffer(conn, chat_username);

    let owned_targets = if targets.is_none() {
        load_group_member_username_set(conn, chat_username)
    } else {
        None
    };
    let targets = targets.or(owned_targets.as_ref());

    ext.as_deref()
        .map(|buf| parse_group_nickname_map(buf, targets))
        .unwrap_or_default()
}

fn load_group_ext_buffer(conn: &Connection, chat_username: &str) -> Option<Vec<u8>> {
    [
        "SELECT ext_buffer FROM chat_room WHERE username = ? LIMIT 1",
        "SELECT ext_buffer FROM chat_room WHERE chat_room_name = ? LIMIT 1",
        "SELECT ext_buffer FROM chat_room WHERE name = ? LIMIT 1",
        "SELECT room_data FROM chat_room WHERE username = ? LIMIT 1",
        "SELECT room_data FROM chat_room WHERE chat_room_name = ? LIMIT 1",
    ]
    .iter()
    .find_map(|sql| {
        conn.query_row(sql, [chat_username], |row| row.get::<_, Option<Vec<u8>>>(0))
            .ok()
            .flatten()
            .filter(|b| !b.is_empty())
    })
}

fn load_group_member_username_set(
    conn: &Connection,
    chat_username: &str,
) -> Option<HashSet<String>> {
    let room_id: i64 = [
        "SELECT id FROM chat_room WHERE username = ?",
        "SELECT id FROM chat_room WHERE chat_room_name = ?",
        "SELECT id FROM chat_room WHERE name = ?",
    ]
    .iter()
    .find_map(|sql| {
        conn.query_row(sql, [chat_username], |row| row.get::<_, i64>(0))
            .ok()
    })
    .unwrap_or(0);

    if room_id == 0 {
        return None;
    }

    let mut stmt = conn
        .prepare(
            "SELECT c.username
         FROM chatroom_member cm
         LEFT JOIN contact c ON c.id = cm.member_id
         WHERE cm.room_id = ?",
        )
        .ok()?;
    let usernames: HashSet<String> = stmt
        .query_map([room_id], |row| row.get::<_, String>(0))
        .ok()?
        .filter_map(|r| r.ok())
        .filter(|uid| !uid.is_empty())
        .collect();

    if usernames.is_empty() {
        None
    } else {
        Some(usernames)
    }
}

fn decode_proto_varint(raw: &[u8], offset: usize) -> Option<(u64, usize)> {
    let mut value = 0u64;
    let mut shift = 0u32;
    let mut pos = offset;
    while pos < raw.len() {
        let byte = raw[pos];
        pos += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some((value, pos));
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
    None
}

fn proto_len_fields<'a>(raw: &'a [u8]) -> Vec<(u64, &'a [u8])> {
    let mut fields = Vec::new();
    let mut idx = 0usize;
    while idx < raw.len() {
        let Some((tag, next)) = decode_proto_varint(raw, idx) else {
            break;
        };
        if next <= idx {
            break;
        }
        idx = next;
        let field_no = tag >> 3;
        let wire_type = tag & 0x07;
        match wire_type {
            0 => {
                let Some((_, next)) = decode_proto_varint(raw, idx) else {
                    break;
                };
                if next <= idx {
                    break;
                }
                idx = next;
            }
            1 => {
                let Some(next) = idx.checked_add(8) else {
                    break;
                };
                if next > raw.len() {
                    break;
                }
                idx = next;
            }
            2 => {
                let Some((size, next)) = decode_proto_varint(raw, idx) else {
                    break;
                };
                if next <= idx {
                    break;
                }
                idx = next;
                let Ok(size) = usize::try_from(size) else {
                    break;
                };
                let Some(end) = idx.checked_add(size) else {
                    break;
                };
                if end > raw.len() {
                    break;
                }
                fields.push((field_no, &raw[idx..end]));
                idx = end;
            }
            5 => {
                let Some(next) = idx.checked_add(4) else {
                    break;
                };
                if next > raw.len() {
                    break;
                }
                idx = next;
            }
            _ => break,
        }
    }
    fields
}

fn proto_string_fields(raw: &[u8]) -> Vec<(u64, String)> {
    proto_len_fields(raw)
        .into_iter()
        .filter_map(|(field_no, value)| {
            if value.is_empty() || value.len() > 256 {
                return None;
            }
            let text = std::str::from_utf8(value).ok()?.trim().to_string();
            if text.is_empty() || text.chars().any(char::is_control) {
                return None;
            }
            Some((field_no, text))
        })
        .collect()
}

fn is_strong_username_hint(value: &str) -> bool {
    value.starts_with("wxid_")
        || value.ends_with("@chatroom")
        || value.starts_with("gh_")
        || value.contains('@')
}

fn looks_like_username(value: &str) -> bool {
    let value = value.trim();
    if value.is_empty() {
        return false;
    }
    if is_strong_username_hint(value) {
        return true;
    }
    if value.len() < 6 || value.len() > 32 || value.chars().any(char::is_whitespace) {
        return false;
    }
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic() && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

fn pick_member_username(
    strings: &[(u64, String)],
    targets: Option<&HashSet<String>>,
) -> Option<String> {
    if let Some(targets) = targets {
        return strings
            .iter()
            .find(|(_, value)| targets.contains(value))
            .map(|(_, value)| value.clone());
    }

    for field_no in [1u64, 4u64] {
        if let Some((_, value)) = strings
            .iter()
            .find(|(f, value)| *f == field_no && looks_like_username(value))
        {
            return Some(value.clone());
        }
    }

    strings
        .iter()
        .find(|(_, value)| is_strong_username_hint(value))
        .or_else(|| strings.iter().find(|(_, value)| looks_like_username(value)))
        .map(|(_, value)| value.clone())
}

fn pick_group_nickname(strings: &[(u64, String)], username: &str) -> Option<String> {
    let mut best_score = i64::MIN;
    let mut best = String::new();

    for (idx, (field_no, value)) in strings.iter().enumerate() {
        // In current WeChat 4.x ext_buffer member chunks, field 2 is the group
        // card/nickname. Field 4 is often another username-like value such as an
        // inviter/owner and must not be promoted to a nickname.
        if *field_no != 2 {
            continue;
        }
        let value = value.trim();
        if value.is_empty()
            || value == username
            || is_strong_username_hint(value)
            || value.contains('\n')
            || value.contains('\r')
            || value.len() > 64
        {
            continue;
        }

        let mut score = 0i64;
        if !looks_like_username(value) {
            score += 20;
        }
        score += (32usize.saturating_sub(value.len())) as i64;
        score = score * 1000 - idx as i64;

        if score > best_score {
            best_score = score;
            best = value.to_string();
        }
    }

    if best.is_empty() {
        None
    } else {
        Some(best)
    }
}

fn parse_group_nickname_map(
    ext_buffer: &[u8],
    targets: Option<&HashSet<String>>,
) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if ext_buffer.is_empty() {
        return out;
    }

    for (_, chunk) in proto_len_fields(ext_buffer) {
        let strings = proto_string_fields(chunk);
        if strings.is_empty() {
            continue;
        }
        let Some(username) = pick_member_username(&strings, targets) else {
            continue;
        };
        if out.contains_key(&username) {
            continue;
        }
        if let Some(nickname) = pick_group_nickname(&strings, &username) {
            out.insert(username, nickname);
        }
    }

    out
}

fn contact_display(
    uid: &str,
    nick: &str,
    remark: &str,
    names_map: &HashMap<String, String>,
) -> String {
    if !remark.is_empty() {
        remark.to_string()
    } else if !nick.is_empty() {
        nick.to_string()
    } else {
        names_map
            .get(uid)
            .cloned()
            .unwrap_or_else(|| uid.to_string())
    }
}

fn sender_display(
    username: &str,
    fallback_sender_name: &str,
    names: &HashMap<String, String>,
    group_nicknames: &HashMap<String, String>,
) -> String {
    if username.is_empty() {
        return String::new();
    }
    group_nicknames
        .get(username)
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| names.get(username).cloned())
        .or_else(|| {
            if fallback_sender_name.is_empty() {
                None
            } else {
                Some(fallback_sender_name.to_string())
            }
        })
        .unwrap_or_else(|| username.to_string())
}

fn group_top_senders(
    sender_counts: &HashMap<String, i64>,
    names: &HashMap<String, String>,
    group_nicknames: &HashMap<String, String>,
    limit: usize,
) -> Vec<Value> {
    let mut top_senders: Vec<Value> = sender_counts
        .iter()
        .map(|(username, count)| {
            let mut row = json!({
                "sender": sender_display(username, "", names, group_nicknames),
                "count": count,
            });
            add_sender_identity(&mut row, true, username, names, group_nicknames);
            row
        })
        .collect();
    top_senders.sort_by(|a, b| {
        b["count"]
            .as_i64()
            .unwrap_or(0)
            .cmp(&a["count"].as_i64().unwrap_or(0))
            .then_with(|| {
                a["sender"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(b["sender"].as_str().unwrap_or(""))
            })
    });
    top_senders.truncate(limit);
    top_senders
}

/// 解析全场景（私聊+群聊）稳定发送者身份 `(sender_username, is_self)`。
pub(crate) fn resolve_message_sender(
    real_sender_id: i64,
    content: &str,
    is_group: bool,
    chat_username: &str,
    owner_wxid: &str,
    id2u: &HashMap<i64, String>,
) -> (String, bool) {
    let raw = id2u.get(&real_sender_id).cloned().unwrap_or_default();
    if is_group {
        let uname = if !raw.is_empty() && raw != chat_username {
            raw
        } else if content.contains(":\n") {
            content.splitn(2, ":\n").next().unwrap_or("").to_string()
        } else {
            String::new()
        };
        let is_self = !owner_wxid.is_empty() && !uname.is_empty() && uname == owner_wxid;
        return (uname, is_self);
    }

    // 1:1 私聊：保留真实发送者 username（对方或本人），并明确判定 is_self
    if !raw.is_empty() {
        let is_self = if !owner_wxid.is_empty() {
            raw == owner_wxid
        } else {
            raw != chat_username
        };
        return (raw, is_self);
    }
    // 私聊中 real_sender_id=0 / Name2Id 缺失通常为本人发出
    (owner_wxid.to_string(), true)
}

pub(crate) fn sender_username(
    real_sender_id: i64,
    content: &str,
    is_group: bool,
    chat_username: &str,
    id2u: &HashMap<i64, String>,
) -> String {
    let sender_uname = id2u.get(&real_sender_id).cloned().unwrap_or_default();
    if !is_group {
        if !sender_uname.is_empty() && sender_uname != chat_username {
            return sender_uname;
        }
        return String::new();
    }
    if !sender_uname.is_empty() && sender_uname != chat_username {
        return sender_uname;
    }
    if content.contains(":\n") {
        return content.splitn(2, ":\n").next().unwrap_or("").to_string();
    }
    String::new()
}

pub(crate) fn add_sender_identity(
    row: &mut Value,
    is_group: bool,
    username: &str,
    names: &HashMap<String, String>,
    group_nicknames: &HashMap<String, String>,
) {
    if !is_group || username.is_empty() {
        return;
    }
    row["sender_username"] = Value::String(username.to_string());
    row["sender_contact_display"] = Value::String(
        names
            .get(username)
            .cloned()
            .unwrap_or_else(|| username.to_string()),
    );
    row["sender_group_nickname"] =
        Value::String(group_nicknames.get(username).cloned().unwrap_or_default());
}

pub(crate) fn sender_label(
    real_sender_id: i64,
    content: &str,
    is_group: bool,
    chat_username: &str,
    id2u: &HashMap<i64, String>,
    names: &HashMap<String, String>,
    group_nicknames: &HashMap<String, String>,
) -> String {
    let sender_uname = id2u.get(&real_sender_id).cloned().unwrap_or_default();
    if is_group {
        if !sender_uname.is_empty() && sender_uname != chat_username {
            return sender_display(&sender_uname, "", names, group_nicknames);
        }
        if content.contains(":\n") {
            let raw = content.splitn(2, ":\n").next().unwrap_or("");
            return sender_display(raw, "", names, group_nicknames);
        }
        return String::new();
    }
    if !sender_uname.is_empty() && sender_uname != chat_username {
        return names.get(&sender_uname).cloned().unwrap_or(sender_uname);
    }
    String::new()
}

/// 读取消息内容列（兼容 TEXT 和 BLOB 两种存储类型）
///
/// SQLite 中 message_content 在未压缩时为 TEXT，zstd 压缩后为 BLOB。
/// rusqlite 的 Vec<u8> FromSql 只接受 BLOB，读 TEXT 会静默返回空。
pub(crate) fn get_content_bytes(row: &rusqlite::Row<'_>, idx: usize) -> Vec<u8> {
    // 先尝试 BLOB，再 fallback 到 TEXT→bytes
    row.get::<_, Vec<u8>>(idx)
        .or_else(|_| row.get::<_, String>(idx).map(|s| s.into_bytes()))
        .unwrap_or_default()
}

const MAX_ZSTD_DECOMPRESS_BYTES: u64 = 16 * 1024 * 1024;

fn decompress_zstd_bounded(data: &[u8]) -> Option<Vec<u8>> {
    use std::io::Read;
    let decoder = zstd::stream::read::Decoder::new(data).ok()?;
    let mut out = Vec::new();
    decoder
        .take(MAX_ZSTD_DECOMPRESS_BYTES)
        .read_to_end(&mut out)
        .ok()?;
    Some(out)
}

pub(crate) fn decompress_message(data: &[u8], ct: i64) -> String {
    if ct == 4 && !data.is_empty() {
        // zstd 压缩（带 16 MiB 上界防解压炸弹）
        if let Some(dec) = decompress_zstd_bounded(data) {
            return String::from_utf8_lossy(&dec).into_owned();
        }
    }
    String::from_utf8_lossy(data).into_owned()
}

fn decompress_or_str(data: &[u8]) -> String {
    if data.is_empty() {
        return String::new();
    }
    if let Some(dec) = decompress_zstd_bounded(data) {
        if let Ok(s) = String::from_utf8(dec) {
            return s;
        }
    }
    String::from_utf8_lossy(data).into_owned()
}

/// Extract clean searchable text for local FTS5 index (covers plain text, cached voice transcripts, appmsg, calls).
pub(crate) fn extract_indexable_text_with_packed(
    lo32: i64,
    data: &[u8],
    ct: i64,
    is_group: bool,
    packed_blob: Option<&[u8]>,
) -> String {
    if lo32 == 34 {
        return packed_blob
            .and_then(super::packed::extract_voice_transcript)
            .unwrap_or_default();
    }
    let raw = decompress_message(data, ct);
    match lo32 {
        1 => {
            if is_group {
                strip_group_prefix(&raw)
            } else {
                raw
            }
        }
        49 => fmt_content(0, lo32, &raw, is_group),
        48 | 42 | 50 | 10000 | 10002 => fmt_content(0, lo32, &raw, is_group),
        _ => String::new(),
    }
}

fn strip_group_prefix(s: &str) -> String {
    if s.contains(":\n") {
        s.splitn(2, ":\n").nth(1).unwrap_or(s).to_string()
    } else {
        s.to_string()
    }
}

/// WeChat `local_type` 低 32 位（高位常是 WCDB/业务 flag）。
pub fn type_code(t: i64) -> i64 {
    (t as u64 & 0xFFFFFFFF) as i64
}

/// Agent 稳定英文 slug（与 CLI `--type` 对齐）；未知类型为 `type_<code>`。
pub fn type_id(t: i64) -> String {
    match type_code(t) {
        1 => "text".into(),
        3 => "image".into(),
        34 => "voice".into(),
        42 => "card".into(),
        43 => "video".into(),
        47 => "sticker".into(),
        48 => "location".into(),
        49 => "appmsg".into(), // 链接/文件/引用/合并… 见 appmsg_type
        50 => "call".into(),
        10000 => "system".into(),
        10002 => "revoke".into(),
        n => format!("type_{}", n),
    }
}

pub fn fmt_type(t: i64) -> String {
    let base = type_code(t);
    match base {
        1 => "文本".into(),
        3 => "图片".into(),
        34 => "语音".into(),
        42 => "名片".into(),
        43 => "视频".into(),
        47 => "表情".into(),
        48 => "位置".into(),
        49 => "链接/文件".into(),
        50 => "通话".into(),
        10000 => "系统".into(),
        10002 => "撤回".into(),
        _ => format!("type={}", base),
    }
}

/// 从 appmsg XML 提取 `<type>` 子类型（57=引用, 6=文件, 5=链接, 19=合并转发…）。
pub fn appmsg_type_code(content: &str) -> Option<i64> {
    let xml = strip_group_prefix(content);
    let appmsg_idx = xml.find("<appmsg")?;
    let scope = &xml[appmsg_idx..];
    extract_xml_text(scope, "type")
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|&n| n > 0)
}

/// 写入 Agent 友好的类型字段（不覆盖已有 `type` 显示名）。
pub fn attach_type_fields(msg: &mut Value, local_type: i64, content: &str) {
    let code = type_code(local_type);
    if let Some(obj) = msg.as_object_mut() {
        obj.insert("type_code".into(), json!(code));
        obj.insert("type_id".into(), json!(type_id(local_type)));
        if code == 48 {
            if let Some(loc) = parse_location_metadata(content) {
                obj.insert("location".into(), loc);
            }
        } else if code == 50 {
            if let Some(call) = super::packed::parse_call_metadata(content) {
                obj.insert("call".into(), call.to_json());
            }
        } else if code == 49 {
            if let Some(at) = appmsg_type_code(content) {
                obj.insert("appmsg_type".into(), json!(at));
                match at {
                    51 | 63 | 88 => {
                        if let Some(finder) = parse_finder_metadata(content) {
                            obj.insert("finder".into(), finder);
                        }
                    }
                    57 => {
                        if let Some(quote) = parse_quote_metadata(content) {
                            obj.insert("quote".into(), quote);
                        }
                    }
                    6 => {
                        if let Some(file) = parse_file_metadata(content) {
                            obj.insert("file".into(), file);
                        }
                    }
                    5 => {
                        if let Some(link) = parse_link_metadata(content) {
                            obj.insert("link".into(), link);
                        }
                    }
                    19 => {
                        if let Some(rec) = super::record::parse_record_appmsg(content) {
                            obj.insert("record".into(), rec.to_summary_json());
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

const RAW_XML_MAX_CHARS: usize = 1000;

/// 若格式化后的正文依然是未识别的长裸 XML，则安全截断并标记 `truncated: true`，
/// 避免单条几 KB 微信协议 XML 撑爆 Agent 上下文。
pub(crate) fn truncate_raw_xml_if_needed(text: String) -> (String, bool) {
    let trimmed = text.trim_start();
    if trimmed.starts_with('<')
        && trimmed.contains("</")
        && text.chars().count() > RAW_XML_MAX_CHARS
    {
        let cut: String = text.chars().take(RAW_XML_MAX_CHARS).collect();
        return (format!("{}…", cut), true);
    }
    (text, false)
}

fn parse_location_metadata(content: &str) -> Option<Value> {
    let xml = strip_group_prefix(content);
    let doc = Document::parse(&xml).ok()?;
    let loc = doc
        .descendants()
        .find(|n| n.tag_name().name().eq_ignore_ascii_case("location"))?;
    let label = loc.attribute("label").unwrap_or("").trim().to_string();
    let poi_name = loc.attribute("poiname").unwrap_or("").trim().to_string();
    let lat = loc
        .attribute("x")
        .and_then(|s| s.trim().parse::<f64>().ok());
    let lng = loc
        .attribute("y")
        .and_then(|s| s.trim().parse::<f64>().ok());
    if label.is_empty() && poi_name.is_empty() && lat.is_none() && lng.is_none() {
        return None;
    }
    Some(json!({
        "label": label,
        "poi_name": poi_name,
        "lat": lat,
        "lng": lng,
    }))
}

fn format_location_content(content: &str) -> Option<String> {
    let meta = parse_location_metadata(content)?;
    let poi = meta["poi_name"].as_str().unwrap_or("").trim();
    let label = meta["label"].as_str().unwrap_or("").trim();
    let lat = meta["lat"].as_f64();
    let lng = meta["lng"].as_f64();
    if !poi.is_empty() && !label.is_empty() && poi != label {
        Some(format!("[位置] {} ({})", poi, label))
    } else if !poi.is_empty() {
        Some(format!("[位置] {}", poi))
    } else if !label.is_empty() {
        Some(format!("[位置] {}", label))
    } else if let (Some(x), Some(y)) = (lat, lng) {
        Some(format!("[位置] ({:.6}, {:.6})", x, y))
    } else {
        Some("[位置]".into())
    }
}

fn parse_quote_metadata(content: &str) -> Option<Value> {
    let xml = strip_group_prefix(content);
    let refer = extract_xml_text(&xml, "refermsg")?;
    let quoted_sender = extract_xml_text(&refer, "displayname")
        .map(|s| unescape_html(&s).trim().to_string())
        .unwrap_or_default();
    let quoted_content = extract_xml_text(&refer, "content")
        .and_then(|s| quote_content_text(&s, 200))
        .or_else(|| {
            extract_xml_text(&refer, "type")
                .and_then(|t| quote_refermsg_type_label(&t).map(str::to_string))
        })
        .unwrap_or_default();
    if quoted_sender.is_empty() && quoted_content.is_empty() {
        return None;
    }
    Some(json!({
        "sender": quoted_sender,
        "content": quoted_content,
    }))
}

fn parse_file_metadata(content: &str) -> Option<Value> {
    let xml = strip_group_prefix(content);
    let title = extract_xml_text(&xml, "title")
        .map(|s| unescape_html(&s).trim().to_string())
        .unwrap_or_default();
    let size = extract_xml_text(&xml, "totallen").and_then(|s| s.trim().parse::<u64>().ok());
    let ext = extract_xml_text(&xml, "fileext")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    if title.is_empty() && size.is_none() {
        return None;
    }
    Some(json!({
        "title": title,
        "size": size,
        "ext": ext,
    }))
}

fn parse_link_metadata(content: &str) -> Option<Value> {
    let xml = strip_group_prefix(content);
    let title = extract_xml_text(&xml, "title")
        .map(|s| unescape_html(&s).trim().to_string())
        .unwrap_or_default();
    let url = extract_xml_text(&xml, "url")
        .map(|s| unescape_html(&s).trim().to_string())
        .unwrap_or_default();
    let des = extract_xml_text(&xml, "des")
        .map(|s| collapse_text(&unescape_html(&s), 160))
        .unwrap_or_default();
    if title.is_empty() && url.is_empty() {
        return None;
    }
    Some(json!({
        "title": title,
        "url": url,
        "description": des,
    }))
}

pub(crate) fn fmt_content(local_id: i64, local_type: i64, content: &str, is_group: bool) -> String {
    fmt_content_with_voice(local_id, local_type, content, is_group, None)
}

pub(crate) fn fmt_content_with_voice(
    local_id: i64,
    local_type: i64,
    content: &str,
    is_group: bool,
    voice_transcript: Option<&str>,
) -> String {
    let base = (local_type as u64 & 0xFFFFFFFF) as i64;
    match base {
        3 => return format!("[图片] local_id={}", local_id),
        34 => return super::packed::format_voice_content(content, voice_transcript),
        43 => return "[视频]".into(),
        47 => return "[表情]".into(),
        48 => return format_location_content(content).unwrap_or_else(|| "[位置]".into()),
        50 => return super::packed::format_call_content(content),
        10000 => return parse_sysmsg(content).unwrap_or_else(|| "[系统消息]".into()),
        10002 => return parse_revoke(content).unwrap_or_else(|| "[撤回了一条消息]".into()),
        _ => {}
    }

    let text = if is_group && content.contains(":\n") {
        content.splitn(2, ":\n").nth(1).unwrap_or(content)
    } else {
        content
    };

    if base == 49 && text.contains("<appmsg") {
        if let Some(parsed) = parse_appmsg(text) {
            return parsed;
        }
    }
    text.to_string()
}

/// 解析撤回消息 XML，提取被撤回的内容摘要
/// `<sysmsg type="revokemsg"><revokemsg><content>...</content></revokemsg></sysmsg>`
fn parse_revoke(xml: &str) -> Option<String> {
    let inner = extract_xml_text(xml, "content")?;
    // 有时 content 是 "xxx recalled a message" 英文，有时是中文
    if inner.is_empty() {
        return Some("[撤回了一条消息]".into());
    }
    // 尝试简化：如果是 XML 格式的撤回内容，直接显示摘要
    Some(format!(
        "[撤回] {}",
        inner.chars().take(30).collect::<String>()
    ))
}

/// 解析系统消息 XML（群通知等）
fn parse_sysmsg(xml: &str) -> Option<String> {
    // 常见格式：<sysmsg type="...">...</sysmsg>
    // 尝试提取 content 标签
    if let Some(s) = extract_xml_text(xml, "content") {
        if !s.is_empty() {
            return Some(format!("[系统] {}", s.chars().take(50).collect::<String>()));
        }
    }
    // 纯文本系统消息（无 XML）
    if !xml.starts_with('<') {
        return Some(format!(
            "[系统] {}",
            xml.chars().take(50).collect::<String>()
        ));
    }
    Some("[系统消息]".into())
}

fn parse_appmsg(text: &str) -> Option<String> {
    if appmsg_type_code(text) == Some(19) {
        if let Some(parsed) = super::record::parse_record_appmsg(text) {
            return Some(parsed.format_text());
        }
    }
    if let Some(parsed) = parse_appmsg_dom(text) {
        return Some(parsed);
    }
    parse_appmsg_legacy(text)
}

fn parse_appmsg_dom(text: &str) -> Option<String> {
    let sanitized = super::record::sanitize_xml(text);
    let doc = Document::parse(&sanitized).ok()?;
    let appmsg = doc.descendants().find(|node| node.has_tag_name("appmsg"))?;
    let title = xml_text(xml_child(appmsg, "title")).unwrap_or_default();
    let atype = xml_text(xml_child(appmsg, "type")).unwrap_or_default();
    match atype.as_str() {
        "6" => Some(format_file_appmsg(appmsg, &title)),
        "19" => super::record::parse_record_appmsg(text).map(|r| r.format_text()),
        "51" => Some(format_finder_appmsg(&doc, "[视频号]", "finderFeed")),
        "63" | "88" => Some(format_finder_appmsg(&doc, "[视频号直播]", "finderLive")),
        _ => None,
    }
}

fn format_finder_appmsg(doc: &Document<'_>, prefix: &str, scope_tag: &str) -> String {
    let scope = doc
        .descendants()
        .find(|n| n.tag_name().name().eq_ignore_ascii_case(scope_tag));
    let mut nickname = String::new();
    let mut desc = String::new();
    if let Some(node) = scope {
        for child in node.descendants() {
            let name = child.tag_name().name();
            if nickname.is_empty()
                && (name.eq_ignore_ascii_case("nickname")
                    || name.eq_ignore_ascii_case("finderNickname"))
            {
                if let Some(t) = xml_text(Some(child)) {
                    nickname = t;
                }
            } else if desc.is_empty()
                && (name.eq_ignore_ascii_case("desc") || name.eq_ignore_ascii_case("description"))
            {
                if let Some(t) = xml_text(Some(child)) {
                    desc = t;
                }
            }
        }
    }
    match (nickname.is_empty(), desc.is_empty()) {
        (false, false) => format!("{} {}: {}", prefix, nickname, collapse_text(&desc, 80)),
        (false, true) => format!("{} {}", prefix, nickname),
        (true, false) => format!("{} {}", prefix, collapse_text(&desc, 80)),
        (true, true) => prefix.to_string(),
    }
}

fn parse_appmsg_legacy(text: &str) -> Option<String> {
    let title = extract_xml_text(text, "title")?;
    let atype = extract_xml_text(text, "type").unwrap_or_default();
    match atype.as_str() {
        "6" => Some(if !title.is_empty() {
            format!("[文件] {}", title)
        } else {
            "[文件]".into()
        }),
        "57" => {
            let ref_content = quote_refermsg_content(text)
                .or_else(|| {
                    extract_xml_text(text, "content").and_then(|s| quote_content_text(&s, 40))
                })
                .unwrap_or_default();
            let quote = if !title.is_empty() {
                format!("[引用] {}", title)
            } else {
                "[引用]".into()
            };
            if !ref_content.is_empty() {
                Some(format!("{}\n  \u{21b3} {}", quote, ref_content))
            } else {
                Some(quote)
            }
        }
        "19" => {
            if let Some(parsed) = super::record::parse_record_appmsg(text) {
                Some(parsed.format_text())
            } else {
                Some(if !title.is_empty() {
                    format!("[合并聊天记录] {}", title)
                } else {
                    "[合并聊天记录]".into()
                })
            }
        }
        "33" | "36" | "44" => Some(if !title.is_empty() {
            format!("[小程序] {}", title)
        } else {
            "[小程序]".into()
        }),
        _ => Some(if !title.is_empty() {
            format!("[链接] {}", title)
        } else {
            "[链接/文件]".into()
        }),
    }
}

fn format_file_appmsg<'a, 'input>(appmsg: Node<'a, 'input>, title: &str) -> String {
    let mut meta = Vec::new();
    if let Some(size) = xml_child(appmsg, "appattach")
        .and_then(|attach| xml_text(xml_child(attach, "totallen")))
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|size| *size > 0)
    {
        meta.push(format_byte_size(size));
    }
    if let Some(ext) = xml_child(appmsg, "appattach")
        .and_then(|attach| xml_text(xml_child(attach, "fileext")))
        .filter(|ext| !ext.is_empty())
    {
        meta.push(ext);
    }

    let base = if !title.is_empty() {
        format!("[文件] {}", title)
    } else {
        "[文件]".into()
    };
    if meta.is_empty() {
        base
    } else {
        format!("{} ({})", base, meta.join(", "))
    }
}

fn quote_refermsg_content(text: &str) -> Option<String> {
    let refer = extract_xml_text(text, "refermsg")?;
    let content = extract_xml_text(&refer, "content")
        .and_then(|s| quote_content_text(&s, 80))
        .or_else(|| {
            extract_xml_text(&refer, "type")
                .and_then(|t| quote_refermsg_type_label(&t).map(str::to_string))
        })?;
    match extract_xml_text(&refer, "displayname") {
        Some(name) if !name.is_empty() => Some(format!("{}: {}", name, content)),
        _ => Some(content),
    }
}

fn quote_content_text(raw: &str, max_chars: usize) -> Option<String> {
    let unescaped = unescape_html(raw);
    if unescaped.contains("<appmsg") {
        if let Some(parsed) = parse_appmsg(&unescaped) {
            return Some(parsed);
        }
    }
    let collapsed = collapse_text(&unescaped, max_chars);
    if collapsed.is_empty() {
        None
    } else {
        Some(collapsed)
    }
}

fn quote_refermsg_type_label(t: &str) -> Option<&'static str> {
    match t {
        "1" => None,
        "3" => Some("[图片]"),
        "34" => Some("[语音]"),
        "43" => Some("[视频]"),
        "47" => Some("[表情]"),
        "49" => Some("[链接/文件]"),
        _ => None,
    }
}

fn collapse_text(text: &str, max_chars: usize) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.chars().count() > max_chars {
        format!(
            "{}...",
            collapsed.chars().take(max_chars).collect::<String>()
        )
    } else {
        collapsed
    }
}

pub(crate) fn format_byte_size(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let bytes_f = bytes as f64;
    if bytes_f >= GB {
        format_decimal_unit(bytes_f / GB, "GB")
    } else if bytes_f >= MB {
        format_decimal_unit(bytes_f / MB, "MB")
    } else if bytes_f >= KB {
        format_decimal_unit(bytes_f / KB, "KB")
    } else {
        format!("{} B", bytes)
    }
}

fn format_decimal_unit(value: f64, unit: &str) -> String {
    let mut s = format!("{:.1}", value);
    if s.ends_with(".0") {
        s.truncate(s.len() - 2);
    }
    format!("{} {}", s, unit)
}

fn extract_xml_text(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let start = xml.find(&open)?;
    let content_start = start + open.len();
    let end = xml[content_start..].find(&close)?;
    Some(xml[content_start..content_start + end].trim().to_string())
}

pub(crate) fn appmsg_url_for_message(local_type: i64, content: &str) -> Option<String> {
    if (local_type as u64 & 0xFFFFFFFF) != 49 {
        return None;
    }
    extract_appmsg_url(content)
}

fn extract_favorite_url(content: &str) -> Option<String> {
    let url = extract_xml_text(content, "link").map(|s| unescape_html(strip_xml_cdata(&s)))?;
    if url.is_empty() || !(url.starts_with("http://") || url.starts_with("https://")) {
        return None;
    }
    Some(url)
}

fn strip_xml_cdata(s: &str) -> &str {
    s.strip_prefix("<![CDATA[")
        .and_then(|inner| inner.strip_suffix("]]>"))
        .unwrap_or(s)
}

/// 从 appmsg XML 中提取链接 URL（优先取 <url>，fallback 到 <url1>；视频号从 finderFeed/finderLive 提取）
fn extract_appmsg_url(text: &str) -> Option<String> {
    let xml = strip_group_prefix(text);
    if !xml.contains("<appmsg") {
        return None;
    }
    let atype = extract_xml_text(&xml, "type");
    if atype.as_deref() == Some("57") {
        return None;
    }
    if matches!(atype.as_deref(), Some("51" | "63" | "88")) {
        return extract_finder_url(&xml);
    }
    let url = extract_xml_text(&xml, "url")
        .or_else(|| extract_xml_text(&xml, "url1"))
        .map(|s| unescape_html(strip_xml_cdata(&s)))?;
    if url.is_empty() || !(url.starts_with("http://") || url.starts_with("https://")) {
        return None;
    }
    Some(url)
}

fn extract_finder_url(xml: &str) -> Option<String> {
    let candidate_tags = ["url", "playUrl", "dataUrl", "coverUrl"];
    if let Ok(doc) = Document::parse(xml) {
        if let Some(scope) = doc.descendants().find(|n| {
            let name = n.tag_name().name();
            name.eq_ignore_ascii_case("finderFeed") || name.eq_ignore_ascii_case("finderLive")
        }) {
            for tag in candidate_tags {
                if let Some(val) = scope
                    .descendants()
                    .find(|n| n.tag_name().name().eq_ignore_ascii_case(tag))
                    .and_then(|n| xml_text(Some(n)))
                    .map(|s| unescape_html(strip_xml_cdata(&s)))
                    .filter(|u| {
                        (u.starts_with("http://") || u.starts_with("https://"))
                            && !u.contains("support.weixin.qq.com/update")
                    })
                {
                    return Some(val);
                }
            }
        }
    }
    for scope_tag in ["finderFeed", "finderLive"] {
        if let Some(block) = extract_xml_text(xml, scope_tag) {
            for tag in candidate_tags {
                if let Some(val) = extract_xml_text(&block, tag)
                    .map(|s| unescape_html(strip_xml_cdata(&s)))
                    .filter(|u| {
                        (u.starts_with("http://") || u.starts_with("https://"))
                            && !u.contains("support.weixin.qq.com/update")
                    })
                {
                    return Some(val);
                }
            }
        }
    }
    None
}

fn extract_xml_attr(xml: &str, tag: &str, attr: &str) -> Option<String> {
    let open = format!("<{}", tag);
    let start = xml.find(&open)?;
    let tag_end = start + xml[start..].find('>')?;
    let attr_pat = format!(r#"{}=""#, attr);
    let attr_start = start + xml[start..tag_end].find(&attr_pat)? + attr_pat.len();
    let attr_end = attr_start + xml[attr_start..tag_end].find('"')?;
    let value = xml[attr_start..attr_end].trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

fn unescape_html(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

fn parse_finder_metadata(content: &str) -> Option<Value> {
    let xml = strip_group_prefix(content);
    let doc = Document::parse(&xml).ok()?;
    let scope = doc.descendants().find(|n| {
        let name = n.tag_name().name();
        name.eq_ignore_ascii_case("finderFeed") || name.eq_ignore_ascii_case("finderLive")
    })?;

    let first_tag = |tags: &[&str]| -> Option<String> {
        for tag in tags {
            if let Some(val) = scope
                .descendants()
                .find(|n| n.tag_name().name().eq_ignore_ascii_case(tag))
                .and_then(|n| xml_text(Some(n)))
                .map(|s| unescape_html(strip_xml_cdata(&s)))
                .filter(|s| !s.is_empty())
            {
                return Some(val);
            }
        }
        None
    };

    let mut map = serde_json::Map::new();
    if let Some(v) = first_tag(&["objectId"]) {
        map.insert("object_id".into(), json!(v));
    }
    if let Some(v) = first_tag(&["objectNonceId"]) {
        map.insert("object_nonce_id".into(), json!(v));
    }
    if let Some(v) = first_tag(&["username", "finderUsername"]) {
        map.insert("username".into(), json!(v));
    }
    if let Some(v) = first_tag(&["nickname", "finderNickname"]) {
        map.insert("nickname".into(), json!(v));
    }
    if let Some(v) = first_tag(&["desc", "description"]) {
        map.insert("desc".into(), json!(v));
    }
    if let Some(v) = first_tag(&["avatar", "headUrl"]) {
        map.insert("avatar".into(), json!(v));
    }
    if let Some(v) = first_tag(&["coverUrl", "thumbUrl"]) {
        map.insert("cover_url".into(), json!(v));
    }
    if let Some(v) = extract_finder_url(&xml) {
        map.insert("url".into(), json!(v));
    }
    if let Some(v) = first_tag(&["videoPlayDuration"]).and_then(|s| s.parse::<u64>().ok()) {
        map.insert("duration".into(), json!(v));
    }
    if let Some(v) = first_tag(&["width"]).and_then(|s| s.parse::<u64>().ok()) {
        map.insert("width".into(), json!(v));
    }
    if let Some(v) = first_tag(&["height"]).and_then(|s| s.parse::<u64>().ok()) {
        map.insert("height".into(), json!(v));
    }
    if let Some(v) = first_tag(&["feedType"]) {
        map.insert("feed_type".into(), json!(v));
    }
    if let Some(v) = first_tag(&["liveId", "finderLiveId"]).filter(|s| s != "0") {
        map.insert("live_id".into(), json!(v));
    }

    if map.is_empty() {
        None
    } else {
        Some(Value::Object(map))
    }
}

#[cfg(test)]
mod finder_appmsg_tests {
    use super::{attach_type_fields, extract_appmsg_url, parse_appmsg};
    use serde_json::json;

    #[test]
    fn finder_feed_extracts_rich_metadata_and_media_url() {
        let xml = r#"<?xml version="1.0"?>
<msg>
  <appmsg>
    <title>当前微信版本不支持展示该内容，请升级至最新版本。</title>
    <type>51</type>
    <url>https://support.weixin.qq.com/update/</url>
    <finderFeed>
      <objectId><![CDATA[15069107109584504915]]></objectId>
      <feedType><![CDATA[4]]></feedType>
      <nickname><![CDATA[测试视频号]]></nickname>
      <username><![CDATA[v2_test@finder]]></username>
      <desc><![CDATA[测试文案 &amp; 教程]]></desc>
      <objectNonceId><![CDATA[nonce-123]]></objectNonceId>
      <liveId><![CDATA[0]]></liveId>
      <mediaList>
        <media>
          <videoPlayDuration><![CDATA[22]]></videoPlayDuration>
          <width><![CDATA[1080]]></width>
          <height><![CDATA[1920]]></height>
          <url><![CDATA[http://wxapp.tc.qq.com/251/20302/stodownload?encfilekey=abc&amp;idx=1]]></url>
          <coverUrl><![CDATA[https://wxapp.tc.qq.com/cover.jpg]]></coverUrl>
        </media>
      </mediaList>
    </finderFeed>
  </appmsg>
</msg>"#;
        let parsed = parse_appmsg(xml).expect("should parse finderFeed");
        assert!(parsed.starts_with("[视频号] 测试视频号: 测试文案"));
        let url = extract_appmsg_url(xml).expect("should extract finder media url");
        assert_eq!(
            url,
            "http://wxapp.tc.qq.com/251/20302/stodownload?encfilekey=abc&idx=1"
        );

        let mut msg = json!({});
        attach_type_fields(&mut msg, 49, xml);
        assert_eq!(msg["appmsg_type"], 51);
        assert_eq!(msg["finder"]["object_id"], "15069107109584504915");
        assert_eq!(msg["finder"]["object_nonce_id"], "nonce-123");
        assert_eq!(msg["finder"]["username"], "v2_test@finder");
        assert_eq!(msg["finder"]["nickname"], "测试视频号");
        assert_eq!(msg["finder"]["duration"], 22);
        assert_eq!(msg["finder"]["width"], 1080);
        assert_eq!(msg["finder"]["height"], 1920);
        assert_eq!(
            msg["finder"]["cover_url"],
            "https://wxapp.tc.qq.com/cover.jpg"
        );
        assert!(msg["finder"].get("live_id").is_none());
    }
}

#[cfg(test)]
mod type_fields_tests {
    use super::{appmsg_type_code, attach_type_fields, type_code, type_id};
    use serde_json::json;

    #[test]
    fn type_code_masks_high_bits() {
        // high flags set (common WCDB pattern)
        let raw = 1i64 | (1i64 << 32);
        assert_eq!(type_code(raw), 1);
        assert_eq!(type_id(raw), "text");
    }

    #[test]
    fn type_id_matches_cli_slugs() {
        assert_eq!(type_id(49), "appmsg");
        assert_eq!(type_id(10002), "revoke");
        assert_eq!(type_id(999), "type_999");
    }

    #[test]
    fn appmsg_type_from_xml() {
        let xml = r#"<msg><appmsg><type>57</type><title>hi</title></appmsg></msg>"#;
        assert_eq!(appmsg_type_code(xml), Some(57));
        assert_eq!(appmsg_type_code("plain text"), None);
    }

    #[test]
    fn attach_type_fields_sets_agent_keys() {
        let mut msg = json!({"type": "链接/文件"});
        let xml = r#"wxid_x:\n<msg><appmsg><type>6</type></appmsg></msg>"#;
        attach_type_fields(&mut msg, 49, xml);
        assert_eq!(msg["type_code"], 49);
        assert_eq!(msg["type_id"], "appmsg");
        assert_eq!(msg["appmsg_type"], 6);
    }
}

#[cfg(test)]
mod timeline_helpers_tests {
    use super::{
        history_can_early_stop, timeline_can_early_stop, timeline_per_chat, timeline_session_cap,
        timeline_top_needed_min_ts,
    };

    #[test]
    fn history_early_stop_requires_next_shard_colder_than_heap_floor() {
        // needed=2, heap full, next shard max still hot → must NOT stop
        assert!(!history_can_early_stop(2, 2, Some(10), Some(99)));
        // next shard strictly colder → safe
        assert!(history_can_early_stop(2, 2, Some(100), Some(99)));
        // no more shards → stop
        assert!(history_can_early_stop(2, 2, Some(100), None));
        // heap not full → never
        assert!(!history_can_early_stop(3, 2, Some(100), Some(1)));
    }

    #[test]
    fn session_cap_bounds_and_scales_with_needed() {
        assert_eq!(timeline_session_cap(1), 8);
        assert_eq!(timeline_session_cap(10), 20);
        assert_eq!(timeline_session_cap(1000), 48);
        assert!(timeline_session_cap(50) <= 48);
        assert!(timeline_session_cap(50) >= 8);
    }

    #[test]
    fn per_chat_bounds() {
        assert_eq!(timeline_per_chat(1), 10);
        assert_eq!(timeline_per_chat(40), 20);
        assert_eq!(timeline_per_chat(1000), 80);
    }

    #[test]
    fn top_needed_min_ts_requires_full_heap() {
        let ts = [100, 90, 80, 70];
        assert_eq!(timeline_top_needed_min_ts(&ts, 3), Some(80));
        assert_eq!(timeline_top_needed_min_ts(&ts, 5), None);
        assert_eq!(timeline_top_needed_min_ts(&[], 1), None);
    }

    #[test]
    fn early_stop_only_when_heap_full_and_remaining_colder() {
        assert!(!timeline_can_early_stop(10, 5, Some(100), 50));
        assert!(!timeline_can_early_stop(10, 10, None, 50));
        // remaining session still as hot as heap min → cannot stop
        assert!(!timeline_can_early_stop(10, 10, Some(100), 100));
        // remaining strictly colder than heap floor → stop
        assert!(timeline_can_early_stop(10, 10, Some(100), 99));
    }
}

#[cfg(test)]
mod history_empty_tests {
    use super::*;

    async fn setup_session_cache(
        tag: &str,
        session_usernames: &[&str],
    ) -> (DbCache, std::path::PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "wx-cli-history-test-{}-{}-{:?}",
            tag,
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let db_dir = root.join("db_storage");
        let cache_dir = root.join("cache");
        std::fs::create_dir_all(db_dir.join("session")).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();

        let rel_key = "session/session.db".to_string();
        let src_path = db_dir.join(&rel_key);
        std::fs::write(&src_path, b"fake encrypted session db").unwrap();

        let cached_hash = format!("{:x}", md5::compute(rel_key.as_bytes()));
        let dec_path = cache_dir.join(format!("{}.db", cached_hash));
        {
            let conn = Connection::open(&dec_path).unwrap();
            conn.execute_batch(
                "CREATE TABLE SessionTable (username TEXT, last_timestamp INTEGER);",
            )
            .unwrap();
            for uname in session_usernames {
                conn.execute(
                    "INSERT INTO SessionTable (username, last_timestamp) VALUES (?1, ?2)",
                    rusqlite::params![uname, 1_700_000_000i64],
                )
                .unwrap();
            }
        }

        let db_mt = std::fs::metadata(&src_path)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64;
        let mtime_file = cache_dir.join("_mtimes.json");
        std::fs::write(
            &mtime_file,
            serde_json::json!({
                &rel_key: {
                    "db_mt": db_mt,
                    "wal_mt": 0u64,
                    "path": dec_path.display().to_string(),
                }
            })
            .to_string(),
        )
        .unwrap();

        let mut all_keys = HashMap::new();
        all_keys.insert(rel_key, "00".repeat(32));
        let db = DbCache::with_dirs(db_dir, cache_dir, mtime_file, all_keys)
            .await
            .unwrap();
        (db, root)
    }

    fn empty_names() -> Names {
        Names {
            map: HashMap::new(),
            md5_to_uname: HashMap::new(),
            msg_db_keys: Vec::new(),
            biz_msg_db_keys: Vec::new(),
            verify_flags: HashMap::new(),
        }
    }

    #[tokio::test]
    async fn q_history_returns_empty_result_when_contact_has_no_shards() {
        let (db, root) = setup_session_cache("no-shards", &["wxid_alice"]).await;
        let mut names = empty_names();
        names.map.insert("wxid_alice".into(), "Alice".into());

        let res = q_history(
            &db,
            &names,
            "Alice",
            20,
            10,
            Some(1_700_000_000),
            None,
            None,
            None,
            None,
            true,
            false,
        )
        .await
        .expect("empty shard result should succeed");

        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(res["chat"], "Alice");
        assert_eq!(res["username"], "wxid_alice");
        assert_eq!(res["count"], 0);
        assert_eq!(res["messages"].as_array().unwrap().len(), 0);
        assert_eq!(res["meta"]["status"], "windowed");
    }

    #[tokio::test]
    async fn q_history_returns_empty_result_for_session_table_placeholder_without_contact() {
        let (db, root) = setup_session_cache(
            "session-placeholder",
            &["brandservicesessionholder", "12345@qy_g"],
        )
        .await;
        let names = empty_names();

        for uname in ["brandservicesessionholder", "12345@qy_g"] {
            let res = q_history(
                &db, &names, uname, 20, 0, None, None, None, None, None, false, false,
            )
            .await
            .expect("known session placeholder should succeed");
            assert_eq!(res["username"], uname);
            assert_eq!(res["count"], 0);
            assert!(res["messages"].as_array().unwrap().is_empty());
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn q_history_errors_for_unknown_contact_not_in_sessions() {
        let (db, root) =
            setup_session_cache("unknown-contact", &["brandservicesessionholder"]).await;
        let names = empty_names();

        let err = q_history(
            &db,
            &names,
            "nonexistent_typo",
            20,
            0,
            None,
            None,
            None,
            None,
            None,
            false,
            false,
        )
        .await
        .expect_err("unknown contact should still fail");

        let _ = std::fs::remove_dir_all(&root);
        assert!(err.to_string().contains("找不到联系人"));
    }
}

#[cfg(test)]
mod appmsg_tests {
    use super::*;

    #[test]
    fn parse_forwarded_chat_record_expands_record_items() {
        let xml = r#"
<msg>
  <appmsg appid="" sdkver="0">
    <title>群聊的聊天记录</title>
    <des>张三: 早上好
李四: 收到</des>
    <type>19</type>
    <recorditem>&lt;recordinfo&gt;&lt;datalist count="2"&gt;&lt;dataitem datatype="1"&gt;&lt;sourcename&gt;张三&lt;/sourcename&gt;&lt;sourcetime&gt;1710000000&lt;/sourcetime&gt;&lt;datadesc&gt;早上好 &amp;amp; coffee&lt;/datadesc&gt;&lt;/dataitem&gt;&lt;dataitem datatype="2"&gt;&lt;sourcename&gt;李四&lt;/sourcename&gt;&lt;sourcetime&gt;1710000060&lt;/sourcetime&gt;&lt;datafmt&gt;图片&lt;/datafmt&gt;&lt;datadesc&gt;[图片]&lt;/datadesc&gt;&lt;/dataitem&gt;&lt;/datalist&gt;&lt;/recordinfo&gt;</recorditem>
  </appmsg>
</msg>
        "#;

        let parsed = parse_appmsg(xml).expect("should parse record appmsg");
        assert!(parsed.starts_with("[合并聊天记录] 群聊的聊天记录 (2条)\n"));
        assert!(parsed.contains("张三: 早上好 & coffee"));
        assert!(parsed.contains("李四: [图片]"));
    }

    #[test]
    fn parse_file_appmsg_includes_attachment_metadata() {
        let xml = r#"
<msg>
  <appmsg appid="" sdkver="0">
    <title>report.pdf</title>
    <type>6</type>
    <appattach>
      <totallen>1536</totallen>
      <fileext>pdf</fileext>
    </appattach>
    <md5>abcdef123456</md5>
  </appmsg>
</msg>
        "#;

        assert_eq!(
            parse_appmsg(xml).as_deref(),
            Some("[文件] report.pdf (1.5 KB, pdf)")
        );
    }

    #[test]
    fn parse_quote_appmsg_reads_refermsg_content() {
        let xml = r#"
<msg>
  <appmsg appid="" sdkver="0">
    <title>我也没有用ai啊</title>
    <type>57</type>
    <content />
    <refermsg>
      <type>1</type>
      <displayname>不再熬夜</displayname>
      <content>昨天用 claude 爬小红书数据来着</content>
    </refermsg>
  </appmsg>
</msg>
        "#;

        assert_eq!(
            parse_appmsg(xml).as_deref(),
            Some("[引用] 我也没有用ai啊\n  \u{21b3} 不再熬夜: 昨天用 claude 爬小红书数据来着")
        );
    }

    #[test]
    fn query_messages_filters_appmsg_by_base_type() {
        let path = temp_db_path("query_messages_filters_appmsg_by_base_type");
        {
            let conn = Connection::open(&path).expect("open temp db");
            conn.execute(
                "CREATE TABLE Msg_test (
                    local_id INTEGER,
                    local_type INTEGER,
                    create_time INTEGER,
                    real_sender_id INTEGER,
                    message_content TEXT,
                    WCDB_CT_message_content INTEGER
                )",
                [],
            )
            .expect("create message table");
            conn.execute(
                "INSERT INTO Msg_test VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![
                    1_i64,
                    ((57_i64) << 32) | 49_i64,
                    1775146911_i64,
                    0_i64,
                    r#"<msg><appmsg><title>我也没有用ai啊</title><type>57</type><content /><refermsg><displayname>不再熬夜</displayname><content>昨天用 claude 爬小红书数据来着</content></refermsg></appmsg></msg>"#,
                    0_i64
                ],
            )
            .expect("insert quote message");
        }

        let rows = query_messages(
            &path,
            "Msg_test",
            "wxid_r605h38n08mv22",
            false,
            &HashMap::new(),
            &HashMap::new(),
            None,
            None,
            Some(49),
            10,
            0,
        )
        .expect("query messages");

        let _ = std::fs::remove_file(&path);

        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0]["content"].as_str(),
            Some("[引用] 我也没有用ai啊\n  \u{21b3} 不再熬夜: 昨天用 claude 爬小红书数据来着")
        );
    }

    #[test]
    fn query_messages_includes_stable_group_sender_identity() {
        let path = temp_db_path("query_messages_includes_stable_group_sender_identity");
        {
            let conn = Connection::open(&path).expect("open temp db");
            conn.execute(
                "CREATE TABLE Name2Id (
                    user_name TEXT
                )",
                [],
            )
            .expect("create Name2Id table");
            conn.execute(
                "INSERT INTO Name2Id(rowid, user_name) VALUES (?1, ?2)",
                rusqlite::params![42_i64, "wxid_alice"],
            )
            .expect("insert Name2Id row");
            conn.execute(
                "CREATE TABLE Msg_test (
                    local_id INTEGER,
                    local_type INTEGER,
                    create_time INTEGER,
                    real_sender_id INTEGER,
                    message_content TEXT,
                    WCDB_CT_message_content INTEGER
                )",
                [],
            )
            .expect("create message table");
            conn.execute(
                "INSERT INTO Msg_test VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![1_i64, 1_i64, 1775146911_i64, 42_i64, "hello", 0_i64],
            )
            .expect("insert text message");
        }

        let names = HashMap::from([("wxid_alice".to_string(), "Alice Contact".to_string())]);
        let group_nicknames = HashMap::from([("wxid_alice".to_string(), "同名".to_string())]);
        let rows = query_messages(
            &path,
            "Msg_test",
            "123@chatroom",
            true,
            &names,
            &group_nicknames,
            None,
            None,
            None,
            10,
            0,
        )
        .expect("query messages");

        let _ = std::fs::remove_file(&path);

        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["sender"].as_str(), Some("同名"));
        assert_eq!(rows[0]["sender_username"].as_str(), Some("wxid_alice"));
        assert_eq!(
            rows[0]["sender_contact_display"].as_str(),
            Some("Alice Contact")
        );
        assert_eq!(rows[0]["sender_group_nickname"].as_str(), Some("同名"));
    }

    #[test]
    fn search_in_table_includes_stable_group_sender_identity() {
        let conn = Connection::open_in_memory().expect("open in-memory db");
        conn.execute(
            "CREATE TABLE Name2Id (
                user_name TEXT
            )",
            [],
        )
        .expect("create Name2Id table");
        conn.execute(
            "INSERT INTO Name2Id(rowid, user_name) VALUES (?1, ?2)",
            rusqlite::params![42_i64, "wxid_alice"],
        )
        .expect("insert Name2Id row");
        conn.execute(
            "CREATE TABLE Msg_test (
                local_id INTEGER,
                local_type INTEGER,
                create_time INTEGER,
                real_sender_id INTEGER,
                message_content TEXT,
                WCDB_CT_message_content INTEGER
            )",
            [],
        )
        .expect("create message table");
        conn.execute(
            "INSERT INTO Msg_test VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![1_i64, 1_i64, 1775146911_i64, 42_i64, "needle", 0_i64],
        )
        .expect("insert text message");

        let names = HashMap::from([("wxid_alice".to_string(), "Alice Contact".to_string())]);
        let group_nicknames = HashMap::from([("wxid_alice".to_string(), "同名".to_string())]);
        let rows = search_in_table(
            &conn,
            "Msg_test",
            "123@chatroom",
            true,
            &names,
            &group_nicknames,
            "needle",
            None,
            None,
            None,
            10,
        )
        .expect("search messages");

        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["sender"].as_str(), Some("同名"));
        assert_eq!(rows[0]["sender_username"].as_str(), Some("wxid_alice"));
        assert_eq!(
            rows[0]["sender_contact_display"].as_str(),
            Some("Alice Contact")
        );
        assert_eq!(rows[0]["sender_group_nickname"].as_str(), Some("同名"));
    }

    /// q_attachments 是异步 + 依赖 DbCache，无法直接 unit-test 整条 pipeline。
    /// 这里锁住 attachment row 复用 `add_sender_identity` 后的最终 JSON 形状：
    /// 两个 group nickname 同为 "同名" 的成员，attachment 行可以通过 sender_username 区分。
    #[test]
    fn attachment_row_gets_stable_group_sender_identity_via_helper() {
        let names: HashMap<String, String> = HashMap::from([
            ("wxid_alice".to_string(), "Alice Contact".to_string()),
            ("wxid_bob".to_string(), "Bob Contact".to_string()),
        ]);
        let group_nicknames: HashMap<String, String> = HashMap::from([
            ("wxid_alice".to_string(), "同名".to_string()),
            ("wxid_bob".to_string(), "同名".to_string()),
        ]);

        let mut alice_row = json!({
            "attachment_id": "abc",
            "kind": "image",
            "type": "Image",
            "local_id": 1,
            "timestamp": 1775146911,
            "time": "2026-04-30 12:00",
            "sender": "同名",
        });
        add_sender_identity(&mut alice_row, true, "wxid_alice", &names, &group_nicknames);
        assert_eq!(alice_row["sender"].as_str(), Some("同名"));
        assert_eq!(alice_row["sender_username"].as_str(), Some("wxid_alice"));
        assert_eq!(
            alice_row["sender_contact_display"].as_str(),
            Some("Alice Contact")
        );
        assert_eq!(alice_row["sender_group_nickname"].as_str(), Some("同名"));

        let mut bob_row = json!({
            "attachment_id": "def",
            "kind": "image",
            "type": "Image",
            "local_id": 2,
            "timestamp": 1775146922,
            "time": "2026-04-30 12:00",
            "sender": "同名",
        });
        add_sender_identity(&mut bob_row, true, "wxid_bob", &names, &group_nicknames);
        assert_eq!(bob_row["sender_username"].as_str(), Some("wxid_bob"));
        // 同样 sender_group_nickname 都是 "同名"，但 sender_username 能区分
        assert_ne!(
            alice_row["sender_username"], bob_row["sender_username"],
            "sender_username 必须区分两位同名成员"
        );

        // 非群 chat 不该追加 identity 字段（行为对齐 history/search/new-messages）
        let mut private_row = json!({"attachment_id": "ghi", "sender": ""});
        add_sender_identity(
            &mut private_row,
            false,
            "wxid_alice",
            &names,
            &group_nicknames,
        );
        assert!(private_row.get("sender_username").is_none());
        assert!(private_row.get("sender_contact_display").is_none());
        assert!(private_row.get("sender_group_nickname").is_none());

        // group 但 sender_username 解析为空（非常老的格式、id2u 没命中、content 也没 wxid_xxx:\n 前缀）：
        // 不要伪造空字段，整段 identity 也不追加
        let mut unknown_row = json!({"attachment_id": "jkl", "sender": ""});
        add_sender_identity(&mut unknown_row, true, "", &names, &group_nicknames);
        assert!(unknown_row.get("sender_username").is_none());
        assert!(unknown_row.get("sender_contact_display").is_none());
        assert!(unknown_row.get("sender_group_nickname").is_none());
    }

    #[test]
    fn search_in_table_filters_appmsg_by_base_type() {
        let conn = Connection::open_in_memory().expect("open in-memory db");
        conn.execute(
            "CREATE TABLE Msg_test (
                local_id INTEGER,
                local_type INTEGER,
                create_time INTEGER,
                real_sender_id INTEGER,
                message_content TEXT,
                WCDB_CT_message_content INTEGER
            )",
            [],
        )
        .expect("create message table");
        conn.execute(
            "INSERT INTO Msg_test VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                1_i64,
                ((57_i64) << 32) | 49_i64,
                1775146911_i64,
                0_i64,
                r#"<msg><appmsg><title>我也没有用ai啊</title><type>57</type><content /><refermsg><displayname>不再熬夜</displayname><content>昨天用 claude 爬小红书数据来着</content></refermsg></appmsg></msg>"#,
                0_i64
            ],
        )
        .expect("insert quote message");

        let rows = search_in_table(
            &conn,
            "Msg_test",
            "wxid_r605h38n08mv22",
            false,
            &HashMap::new(),
            &HashMap::new(),
            "claude",
            None,
            None,
            Some(49),
            10,
        )
        .expect("search messages");

        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0]["content"].as_str(),
            Some("[引用] 我也没有用ai啊\n  \u{21b3} 不再熬夜: 昨天用 claude 爬小红书数据来着")
        );
    }

    #[test]
    fn search_in_table_matches_decompressed_formatted_appmsg_content() {
        let conn = Connection::open_in_memory().expect("open in-memory db");
        conn.execute(
            "CREATE TABLE Msg_test (
                local_id INTEGER,
                local_type INTEGER,
                create_time INTEGER,
                real_sender_id INTEGER,
                message_content BLOB,
                WCDB_CT_message_content INTEGER
            )",
            [],
        )
        .expect("create message table");
        let xml = r#"<msg><appmsg><title>我也没有用ai啊</title><type>57</type><content /><refermsg><displayname>不再熬夜</displayname><content>昨天用 claude 爬小红书数据来着</content></refermsg></appmsg></msg>"#;
        let compressed = zstd::encode_all(xml.as_bytes(), 0).expect("compress appmsg xml");
        conn.execute(
            "INSERT INTO Msg_test VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![
                1_i64,
                ((57_i64) << 32) | 49_i64,
                1775146911_i64,
                0_i64,
                compressed,
                4_i64
            ],
        )
        .expect("insert compressed quote message");

        let rows = search_in_table(
            &conn,
            "Msg_test",
            "wxid_r605h38n08mv22",
            false,
            &HashMap::new(),
            &HashMap::new(),
            "claude",
            None,
            None,
            Some(49),
            10,
        )
        .expect("search messages");

        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0]["content"].as_str(),
            Some("[引用] 我也没有用ai啊\n  \u{21b3} 不再熬夜: 昨天用 claude 爬小红书数据来着")
        );
    }

    fn temp_db_path(name: &str) -> std::path::PathBuf {
        let unique = format!(
            "wx-cli-{}-{}-{}.db",
            name,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock before unix epoch")
                .as_nanos()
        );
        std::env::temp_dir().join(unique)
    }
}

pub(crate) fn fmt_time(ts: i64, fmt: &str) -> String {
    Local
        .timestamp_opt(ts, 0)
        .single()
        .map(|dt| dt.format(fmt).to_string())
        .unwrap_or_else(|| ts.to_string())
}

// ─── 新增命令查询函数 ──────────────────────────────────────────────────────────

/// 查询有未读消息的会话
///
/// `filter`：按 chat_type 过滤，None 或空 Vec 等价于 "all"。
/// 可选值：`private` / `group` / `official` / `folded` / `all`。
/// 多选支持在 CLI 层用逗号分隔后传入多个元素。
pub async fn q_unread(
    db: &DbCache,
    names: &Names,
    limit: usize,
    filter: Option<Vec<String>>,
    with_meta: bool,
    debug_source: bool,
) -> Result<Value> {
    let path = db
        .get("session/session.db")
        .await?
        .context("无法解密 session.db")?;

    // 归一化 filter：小写 + 去除别名。返回 None 代表"不过滤"。
    let filter_set: Option<std::collections::HashSet<&'static str>> = filter.and_then(|v| {
        let mut set = std::collections::HashSet::new();
        for raw in v {
            match raw.trim().to_lowercase().as_str() {
                "" | "all" => return None,
                "private" => {
                    set.insert("private");
                }
                "group" => {
                    set.insert("group");
                }
                "official" | "official_account" => {
                    set.insert("official_account");
                }
                "folded" | "fold" => {
                    set.insert("folded");
                }
                _ => {} // 未知值忽略，避免拼错导致什么都不返回
            }
        }
        if set.is_empty() {
            None
        } else {
            Some(set)
        }
    });

    // 有 filter 时必须全表扫：SQL LIMIT 会把想要的公众号先筛掉。
    // 无 filter 时保留 LIMIT，避免重度用户的大量未读会话拖慢默认路径。
    let has_filter = filter_set.is_some();
    let limit_val = limit;
    let (rows, total_rows, unread_svr_map): (
        Vec<(String, i64, Vec<u8>, i64, i64, String, String)>,
        i64,
        HashMap<String, Vec<i64>>,
    ) = tokio::task::spawn_blocking(move || {
        let conn = Connection::open(&path)?;
        let sql = if has_filter {
            "SELECT username, unread_count, summary, last_timestamp,
                    last_msg_type, last_msg_sender, last_sender_display_name
             FROM SessionTable WHERE unread_count > 0
             ORDER BY last_timestamp DESC"
        } else {
            "SELECT username, unread_count, summary, last_timestamp,
                    last_msg_type, last_msg_sender, last_sender_display_name
             FROM SessionTable WHERE unread_count > 0
             ORDER BY last_timestamp DESC LIMIT ?"
        };
        let mut stmt = conn.prepare(sql)?;
        let map_row = |row: &rusqlite::Row<'_>| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1).unwrap_or(0),
                get_content_bytes(row, 2),
                row.get::<_, i64>(3).unwrap_or(0),
                row.get::<_, i64>(4).unwrap_or(0),
                row.get::<_, String>(5).unwrap_or_default(),
                row.get::<_, String>(6).unwrap_or_default(),
            ))
        };
        let rows = if has_filter {
            stmt.query_map([], map_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        } else {
            stmt.query_map([limit_val as i64], map_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?
        };
        // 无 filter 时用 COUNT(*) 拿真实未读总数；有 filter 时在下方全量计数。
        let total: i64 = if has_filter {
            0
        } else {
            conn.query_row(
                "SELECT COUNT(*) FROM SessionTable WHERE unread_count > 0",
                [],
                |r| r.get::<_, i64>(0),
            )?
        };
        // 可选读取 SessionUnreadListTable_1 + Name2Id 拿精确未读 server_id 列表
        let mut unread_svr_map: HashMap<String, Vec<i64>> = HashMap::new();
        if let Ok(mut ustmt) = conn.prepare(
            "SELECT n.user_name, u.server_id
             FROM SessionUnreadListTable_1 u
             JOIN Name2Id n ON n.rowid = u.name_id
             ORDER BY u.rowid DESC LIMIT 500",
        ) {
            if let Ok(urows) =
                ustmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            {
                for (uname, svrid) in urows.flatten() {
                    let list = unread_svr_map.entry(uname).or_default();
                    if list.len() < 20 {
                        list.push(svrid);
                    }
                }
            }
        }
        Ok::<_, anyhow::Error>((rows, total, unread_svr_map))
    })
    .await??;

    let mut matched_total = total_rows;
    let mut results = Vec::new();
    let mut group_nickname_cache: HashMap<String, HashMap<String, String>> = HashMap::new();
    for (username, unread, summary_bytes, ts, msg_type, sender, sender_name) in rows {
        let chat_type = chat_type_of(&username, names);
        if let Some(ref set) = filter_set {
            if !set.contains(chat_type) {
                continue;
            }
            matched_total += 1;
        }
        if results.len() >= limit {
            if has_filter {
                continue;
            }
            break;
        }

        let display = names.display(&username);
        let is_group = chat_type == "group";
        let summary = decompress_or_str(&summary_bytes);
        let summary = strip_group_prefix(&summary);
        let sender_display = if is_group && !sender.is_empty() {
            if !group_nickname_cache.contains_key(&username) {
                let nicknames = load_group_nicknames(db, &username)
                    .await
                    .unwrap_or_default();
                group_nickname_cache.insert(username.clone(), nicknames);
            }
            let empty = HashMap::new();
            let group_nicknames = group_nickname_cache.get(&username).unwrap_or(&empty);
            sender_display(&sender, &sender_name, &names.map, group_nicknames)
        } else {
            String::new()
        };
        let mut row = json!({
            "chat": display,
            "username": username,
            "is_group": is_group,
            "chat_type": chat_type,
            "unread": unread,
            "last_msg_type": fmt_type(msg_type),
            "last_sender": sender_display,
            "summary": summary,
            "timestamp": ts,
            "time": fmt_time(ts, "%m-%d %H:%M"),
        });
        if let Some(svr_ids) = unread_svr_map.get(&username) {
            if !svr_ids.is_empty() {
                row["unread_svr_ids"] = json!(svr_ids);
            }
        }
        results.push(row);
    }
    let total = matched_total;
    let latest_ts = results
        .first()
        .and_then(|v| v.get("timestamp"))
        .and_then(|v| v.as_i64());
    let unknown_shards = current_unknown_shards(db, names);
    let meta = Meta {
        chat_latest_timestamp: latest_ts,
        chat_latest_db: latest_ts.map(|_| "session/session.db".to_string()),
        session_last_timestamp: None,
        shards_scanned: 0,
        shards_hit: 0,
        unknown_shards: unknown_shards.clone(),
        status: derive_status(latest_ts, None, &unknown_shards, false),
        per_shard_latest: if with_meta || debug_source {
            Some(HashMap::new())
        } else {
            None
        },
        cache_mode_per_shard: None,
        shard_paths: None,
    };
    Ok(json!({ "sessions": results, "total": total, "meta": meta }))
}

/// 查询群成员：优先从 contact.db 的 chatroom_member/chat_room 表获取完整列表，
/// 若表不存在则退化为从消息记录聚合有发言记录的成员
pub async fn q_members(db: &DbCache, names: &Names, chat: &str) -> Result<Value> {
    let username = resolve_chat_strict(db, names, chat, false).await?;

    if !username.contains("@chatroom") {
        anyhow::bail!("'{}' 不是群聊，无法查看群成员", names.display(&username));
    }

    let display = names.display(&username);
    let names_map = names.map.clone();

    // 优先路径：contact.db → chatroom_member + chat_room（完整成员列表）
    if let Some(contact_p) = db.get("contact/contact.db").await? {
        let uname2 = username.clone();
        let names_map2 = names_map.clone();

        let members_opt: Option<Vec<Value>> = tokio::task::spawn_blocking(move || {
            let conn = Connection::open(&contact_p)?;

            let has_table: bool = conn
                .query_row(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='chatroom_member'",
                    [],
                    |_| Ok(true),
                )
                .unwrap_or(false);

            if !has_table {
                return Ok::<_, anyhow::Error>(None);
            }

            // 从 chat_room 表获取整数 room_id 和群主
            // WeChat 不同版本列名可能不同：username / chat_room_name / name
            let (room_id, owner): (i64, String) = [
                "SELECT id, owner FROM chat_room WHERE username = ?",
                "SELECT id, owner FROM chat_room WHERE chat_room_name = ?",
                "SELECT id, owner FROM chat_room WHERE name = ?",
            ]
            .iter()
            .find_map(|sql| {
                conn.query_row(sql, [&uname2], |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, String>(1).unwrap_or_default(),
                    ))
                })
                .ok()
            })
            .unwrap_or((0, String::new()));

            if room_id == 0 {
                return Ok::<_, anyhow::Error>(None);
            }

            let mut stmt = conn.prepare(
                "SELECT c.username, c.nick_name, c.remark
                 FROM chatroom_member cm
                 LEFT JOIN contact c ON c.id = cm.member_id
                 WHERE cm.room_id = ?",
            )?;
            let raw: Vec<(String, String, String)> = stmt
                .query_map([room_id], |row| {
                    Ok((
                        row.get::<_, String>(0).unwrap_or_default(),
                        row.get::<_, String>(1).unwrap_or_default(),
                        row.get::<_, String>(2).unwrap_or_default(),
                    ))
                })?
                .filter_map(|r| r.ok())
                .filter(|(uid, _, _)| !uid.is_empty())
                .collect();

            if raw.is_empty() {
                return Ok(None);
            }

            let target_usernames: HashSet<String> =
                raw.iter().map(|(uid, _, _)| uid.clone()).collect();
            let group_nicknames =
                load_group_nickname_map_from_conn(&conn, &uname2, Some(&target_usernames));

            let mut members: Vec<Value> = raw
                .iter()
                .map(|(uid, nick, remark)| {
                    let contact_display = contact_display(uid, nick, remark, &names_map2);
                    let group_nickname = group_nicknames.get(uid).cloned().unwrap_or_default();
                    let disp = if group_nickname.is_empty() {
                        contact_display.clone()
                    } else {
                        group_nickname.clone()
                    };
                    let is_owner = uid == &owner && !owner.is_empty();
                    json!({
                        "username": uid,
                        "display": disp,
                        "contact_display": contact_display,
                        "group_nickname": group_nickname,
                        "is_owner": is_owner,
                    })
                })
                .collect();

            // 群主排首位，其余按 display 字典序
            members.sort_by(|a, b| {
                let ao = a["is_owner"].as_bool().unwrap_or(false);
                let bo = b["is_owner"].as_bool().unwrap_or(false);
                if ao != bo {
                    return bo.cmp(&ao);
                }
                a["display"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(b["display"].as_str().unwrap_or(""))
            });

            Ok(Some(members))
        })
        .await??;

        if let Some(members) = members_opt {
            return Ok(json!({
                "chat": display,
                "username": username,
                "count": members.len(),
                "members": members,
            }));
        }
    }

    // 降级路径：从消息记录中聚合发言过的成员（必须 open_query_conn，path 是加密源）
    let (shards, _) = find_msg_shards(db, names, &username, None, None).await?;
    if shards.is_empty() {
        return Ok(json!({
            "chat": display,
            "username": username,
            "count": 0,
            "members": [],
        }));
    }

    let mut sender_set: std::collections::HashSet<String> = std::collections::HashSet::new();
    for shard in &shards {
        let Some((conn, _)) = db.open_query_conn(&shard.rel_key).await? else {
            continue;
        };
        let tname = shard.table.clone();
        let uname = username.clone();

        let senders: Vec<String> = tokio::task::spawn_blocking(move || {
            let id2u = load_id2u(&conn);
            let mut stmt = conn.prepare(&format!(
                "SELECT DISTINCT real_sender_id FROM [{}] WHERE real_sender_id > 0",
                tname
            ))?;
            let ids: Vec<i64> = stmt
                .query_map([], |row| row.get(0))?
                .filter_map(|r| r.ok())
                .collect();
            let senders: Vec<String> = ids
                .iter()
                .filter_map(|id| id2u.get(id))
                .filter(|u| *u != &uname)
                .cloned()
                .collect();
            Ok::<_, anyhow::Error>(senders)
        })
        .await??;

        sender_set.extend(senders);
    }

    let group_nicknames = load_group_nicknames(db, &username)
        .await
        .unwrap_or_default();
    let mut members: Vec<Value> = sender_set
        .iter()
        .map(|u| {
            let contact_display = names_map.get(u).cloned().unwrap_or_else(|| u.clone());
            let group_nickname = group_nicknames.get(u).cloned().unwrap_or_default();
            let display = if group_nickname.is_empty() {
                contact_display.clone()
            } else {
                group_nickname.clone()
            };
            json!({
                "username": u,
                "display": display,
                "contact_display": contact_display,
                "group_nickname": group_nickname,
                "is_owner": false,
            })
        })
        .collect();
    members.sort_by(|a, b| {
        a["display"]
            .as_str()
            .unwrap_or("")
            .cmp(b["display"].as_str().unwrap_or(""))
    });

    Ok(json!({
        "chat": display,
        "username": username,
        "count": members.len(),
        "members": members,
    }))
}

fn parse_new_msg_cursors(cursors: &Option<HashMap<String, String>>) -> HashMap<String, (i64, i64)> {
    let mut out = HashMap::new();
    if let Some(map) = cursors {
        for (uname, raw) in map {
            if let Some((ts_str, lid_str)) = raw.trim().split_once(':') {
                if let (Ok(ts), Ok(lid)) = (ts_str.parse::<i64>(), lid_str.parse::<i64>()) {
                    out.insert(uname.clone(), (ts, lid));
                }
            }
        }
    }
    out
}

/// 查询新消息（兼容旧 `state` 接口）
pub async fn q_new_messages(
    db: &DbCache,
    names: &Names,
    state: Option<HashMap<String, i64>>,
    limit: usize,
    with_meta: bool,
    debug_source: bool,
) -> Result<Value> {
    q_new_messages_with_cursors(db, names, state, None, limit, with_meta, debug_source).await
}

/// 查询新消息：支持 per-session `(create_time, local_id)` 复合游标，
/// 避免同秒多条新消息或全局 `limit` 截断导致同秒消息永久丢失。
pub async fn q_new_messages_with_cursors(
    db: &DbCache,
    names: &Names,
    state: Option<HashMap<String, i64>>,
    cursors: Option<HashMap<String, String>>,
    limit: usize,
    with_meta: bool,
    debug_source: bool,
) -> Result<Value> {
    let fallback_ts = chrono::Utc::now().timestamp() - 86400;
    let parsed_cursors = parse_new_msg_cursors(&cursors);

    let session_path = db
        .get("session/session.db")
        .await?
        .context("无法解密 session.db")?;

    let all_sessions: Vec<(String, i64)> = tokio::task::spawn_blocking(move || {
        let conn = Connection::open(&session_path)?;
        let mut stmt = conn.prepare(
            "SELECT username, last_timestamp FROM SessionTable WHERE last_timestamp > 0",
        )?;
        let rows = stmt
            .query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1).unwrap_or(0)))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok::<_, anyhow::Error>(rows)
    })
    .await??;

    let session_ts_map: HashMap<String, i64> = all_sessions
        .iter()
        .map(|(u, ts)| (u.clone(), *ts))
        .collect();

    let changed: Vec<(String, i64)> = all_sessions
        .into_iter()
        .filter(|(uname, ts)| {
            let last_known = state
                .as_ref()
                .and_then(|m| m.get(uname))
                .copied()
                .unwrap_or(fallback_ts);
            *ts > last_known
                || parsed_cursors
                    .get(uname)
                    .is_some_and(|(cts, _)| *ts >= *cts && *cts >= last_known)
        })
        .collect();

    let unknown_shards = current_unknown_shards(db, names);
    let mut base_cursors: HashMap<String, String> = parsed_cursors
        .iter()
        .map(|(k, (ts, lid))| (k.clone(), format!("{}:{}", ts, lid)))
        .collect();

    if changed.is_empty() {
        let meta = meta_for_global_query(
            0,
            0,
            unknown_shards,
            true,
            with_meta,
            debug_source,
            Some(HashMap::new()),
            Some(HashMap::new()),
        );
        return Ok(json!({
            "count": 0,
            "messages": [],
            "new_state": session_ts_map,
            "new_cursors": base_cursors,
            "meta": meta,
        }));
    }

    // 4. 只查询有新消息的会话的消息表
    // per_table_limit 取 limit*5 防止单表截断，最终由全局 truncate 收尾
    let per_table_limit = limit.saturating_mul(5).max(200);
    let mut all_msgs: Vec<Value> = Vec::new();
    let mut scanned_rel_keys: HashSet<String> = HashSet::new();
    let mut hit_rel_keys: HashSet<String> = HashSet::new();
    let mut cache_modes: HashMap<String, String> = HashMap::new();
    let mut shard_paths: HashMap<String, String> = HashMap::new();

    for (uname, _) in &changed {
        let since_ts = state
            .as_ref()
            .and_then(|m| m.get(uname))
            .copied()
            .unwrap_or(fallback_ts);
        let chat_cursor = parsed_cursors
            .get(uname)
            .copied()
            .filter(|(cts, _)| *cts >= since_ts);
        let since_for_route = Some(match chat_cursor {
            Some((cts, _)) => cts,
            None => since_ts.saturating_add(1),
        });
        let (shards, _) = find_msg_shards(db, names, uname, since_for_route, None).await?;
        if shards.is_empty() {
            continue;
        }
        for shard in &shards {
            scanned_rel_keys.insert(shard.rel_key.clone());
            cache_modes.insert(shard.rel_key.clone(), shard.cache_mode.as_str().to_string());
            shard_paths.insert(
                shard.rel_key.clone(),
                shard.path.to_string_lossy().into_owned(),
            );
        }

        let display = names.display(uname);
        let chat_type = chat_type_of(uname, names);
        let is_group = chat_type == "group";
        let group_nicknames = if is_group {
            load_group_nicknames(db, uname).await.unwrap_or_default()
        } else {
            HashMap::new()
        };

        for shard in &shards {
            let rel = shard.rel_key.clone();
            let tname = shard.table.clone();
            let uname2 = uname.clone();
            let owner2 = super::query_ext::infer_owner_wxid(db, names);
            let display2 = display.clone();
            let names_map = names.map.clone();
            let group_nicknames2 = group_nicknames.clone();
            let tname_for_log = tname.clone();
            let rel_key_for_hit = shard.rel_key.clone();

            let Some((conn, _)) = db.open_query_conn(&rel).await? else {
                eprintln!("[new-messages] open failed for {}", rel);
                continue;
            };

            let chat_cursor2 = chat_cursor;
            let msgs: Vec<Value> = match tokio::task::spawn_blocking(move || {
                let id2u = load_id2u(&conn);
                let packed_expr = super::packed::voice_packed_select_expr(&conn, &tname);

                let map_nm_row = |row: &rusqlite::Row<'_>| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                        get_content_bytes(row, 4),
                        row.get::<_, i64>(5).unwrap_or(0),
                        row.get::<_, Option<Vec<u8>>>(6).unwrap_or(None),
                    ))
                };

                let rows: Vec<_> = if let Some((cts, clid)) = chat_cursor2 {
                    let sql = format!(
                        "SELECT local_id, local_type, create_time, real_sender_id,
                                message_content, WCDB_CT_message_content, {}
                         FROM [{}]
                         WHERE (create_time > ? OR (create_time = ? AND local_id > ?))
                         ORDER BY create_time ASC, local_id ASC LIMIT ?",
                        packed_expr, tname
                    );
                    conn.prepare(&sql)
                        .and_then(|mut stmt| {
                            stmt.query_map(
                                rusqlite::params![cts, cts, clid, per_table_limit as i64],
                                map_nm_row,
                            )
                            .map(|it| it.filter_map(|r| r.ok()).collect())
                        })
                        .unwrap_or_default()
                } else {
                    let sql = format!(
                        "SELECT local_id, local_type, create_time, real_sender_id,
                                message_content, WCDB_CT_message_content, {}
                         FROM [{}] WHERE create_time > ? ORDER BY create_time ASC, local_id ASC LIMIT ?",
                        packed_expr, tname
                    );
                    conn.prepare(&sql)
                        .and_then(|mut stmt| {
                            stmt.query_map(
                                rusqlite::params![since_ts, per_table_limit as i64],
                                map_nm_row,
                            )
                            .map(|it| it.filter_map(|r| r.ok()).collect())
                        })
                        .unwrap_or_default()
                };

                let mut result = Vec::new();
                for (local_id, local_type, ts, real_sender_id, content_bytes, ct, packed_blob) in
                    rows
                {
                    let content = decompress_message(&content_bytes, ct);
                    let voice_transcript = if type_code(local_type) == 34 {
                        packed_blob
                            .as_deref()
                            .and_then(super::packed::extract_voice_transcript)
                    } else {
                        None
                    };
                    let (resolved_sender_uname, is_self) = resolve_message_sender(
                        real_sender_id,
                        &content,
                        is_group,
                        &uname2,
                        &owner2,
                        &id2u,
                    );
                    let group_sender_uname =
                        sender_username(real_sender_id, &content, is_group, &uname2, &id2u);
                    let sender = sender_label(
                        real_sender_id,
                        &content,
                        is_group,
                        &uname2,
                        &id2u,
                        &names_map,
                        &group_nicknames2,
                    );
                    let (text, truncated) = truncate_raw_xml_if_needed(fmt_content_with_voice(
                        local_id,
                        local_type,
                        &content,
                        is_group,
                        voice_transcript.as_deref(),
                    ));
                    let url = appmsg_url_for_message(local_type, &content);
                    let mut msg = json!({
                        "chat": display2,
                        "username": uname2,
                        "is_group": is_group,
                        "chat_type": chat_type,
                        "local_id": local_id,
                        "timestamp": ts,
                        "time": fmt_time(ts, "%Y-%m-%d %H:%M"),
                        "sender": sender,
                        "is_self": is_self,
                        "content": text,
                        "type": fmt_type(local_type),
                    });
                    if !resolved_sender_uname.is_empty() {
                        msg["sender_username"] = Value::String(resolved_sender_uname);
                    }
                    if truncated {
                        msg["truncated"] = Value::Bool(true);
                    }
                    attach_type_fields(&mut msg, local_type, &content);
                    if type_code(local_type) == 34 {
                        super::packed::attach_voice_fields(
                            &mut msg,
                            &content,
                            voice_transcript.as_deref(),
                        );
                    }
                    add_sender_identity(
                        &mut msg,
                        is_group,
                        &group_sender_uname,
                        &names_map,
                        &group_nicknames2,
                    );
                    if let Some(u) = url {
                        msg["url"] = serde_json::Value::String(u);
                    }
                    result.push(msg);
                }
                Ok::<_, anyhow::Error>(result)
            })
            .await
            {
                Ok(Ok(v)) => v,
                Ok(Err(e)) => {
                    eprintln!("[new-messages] skip {}: {}", tname_for_log, e);
                    continue;
                }
                Err(e) => {
                    eprintln!("[new-messages] task error: {}", e);
                    continue;
                }
            };

            if !msgs.is_empty() {
                hit_rel_keys.insert(rel_key_for_hit);
            }
            all_msgs.extend(msgs);
        }
    }

    all_msgs.sort_by(|a, b| {
        let ka = (
            a["timestamp"].as_i64().unwrap_or(0),
            a["username"].as_str().unwrap_or(""),
            a["local_id"].as_i64().unwrap_or(0),
        );
        let kb = (
            b["timestamp"].as_i64().unwrap_or(0),
            b["username"].as_str().unwrap_or(""),
            b["local_id"].as_i64().unwrap_or(0),
        );
        ka.cmp(&kb)
    });
    all_msgs.truncate(limit);

    let returned_max_pos: HashMap<String, (i64, i64)> = {
        let mut m: HashMap<String, (i64, i64)> = HashMap::new();
        for msg in &all_msgs {
            if let (Some(u), Some(ts), Some(lid)) = (
                msg["username"].as_str(),
                msg["timestamp"].as_i64(),
                msg["local_id"].as_i64(),
            ) {
                let e = m.entry(u.to_string()).or_insert((i64::MIN, i64::MIN));
                if (ts, lid) > *e {
                    *e = (ts, lid);
                }
            }
        }
        m
    };
    let mut new_state = session_ts_map;
    for (uname, _) in &changed {
        let prev = state.as_ref().and_then(|m| m.get(uname)).copied();
        let next_ts = match (returned_max_pos.get(uname), prev) {
            (Some(&(max_ts, max_lid)), _) => {
                base_cursors.insert(uname.clone(), format!("{}:{}", max_ts, max_lid));
                max_ts
            }
            (None, Some(prev)) => prev,
            (None, None) => new_state.get(uname).copied().unwrap_or(fallback_ts),
        };
        new_state.insert(uname.clone(), next_ts);
    }

    let meta = meta_for_global_query(
        scanned_rel_keys.len(),
        hit_rel_keys.len(),
        unknown_shards,
        true,
        with_meta,
        debug_source,
        Some(cache_modes),
        Some(shard_paths),
    );

    Ok(json!({
        "count": all_msgs.len(),
        "messages": all_msgs,
        "new_state": new_state,
        "new_cursors": base_cursors,
        "meta": meta,
    }))
}

/// 查询收藏内容（favorite/favorite.db 的 fav_db_item 表）
pub async fn q_favorites(
    db: &DbCache,
    limit: usize,
    fav_type: Option<i64>,
    query: Option<String>,
) -> Result<Value> {
    let path = db
        .get("favorite/favorite.db")
        .await?
        .context("找不到 favorite.db，请确认微信数据目录")?;

    let rows: Vec<Value> = tokio::task::spawn_blocking(move || {
        let conn = Connection::open(&path)?;

        let mut clauses: Vec<&'static str> = Vec::new();
        let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();

        if let Some(t) = fav_type {
            clauses.push("type = ?");
            params.push(Box::new(t));
        }
        let like_str: Option<String> = query.map(|q| {
            let esc = q
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            format!("%{}%", esc)
        });
        if let Some(ref s) = like_str {
            clauses.push("content LIKE ? ESCAPE '\\'");
            params.push(Box::new(s.clone()));
        }

        let where_clause = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        params.push(Box::new(limit as i64));

        let sql = format!(
            "SELECT local_id, type, update_time, content, fromusr, realchatname
             FROM fav_db_item {} ORDER BY update_time DESC LIMIT ?",
            where_clause
        );

        let params_ref: Vec<&dyn rusqlite::types::ToSql> =
            params.iter().map(|p| p.as_ref()).collect();
        let mut stmt = conn.prepare(&sql)?;
        let rows: Vec<Value> = stmt
            .query_map(params_ref.as_slice(), |row| {
                Ok((
                    row.get::<_, i64>(0).unwrap_or(0),
                    row.get::<_, i64>(1).unwrap_or(0),
                    row.get::<_, i64>(2).unwrap_or(0),
                    row.get::<_, String>(3).unwrap_or_default(),
                    row.get::<_, String>(4).unwrap_or_default(),
                    row.get::<_, String>(5).unwrap_or_default(),
                ))
            })?
            .filter_map(|r| r.ok())
            .map(|(local_id, ftype, ts, content, fromusr, chatname)| {
                let type_str = match ftype {
                    1 => "文本",
                    2 => "图片",
                    5 => "文章",
                    19 => "名片",
                    20 => "视频",
                    _ => "其他",
                };
                // 安全截断（按 Unicode 字符而非字节）
                let preview: String = content.chars().take(100).collect();
                let preview = if content.chars().count() > 100 {
                    format!("{}...", preview)
                } else {
                    preview
                };
                // WeChat 部分版本的 update_time 为毫秒，10位以上判定为毫秒后转秒
                let ts_secs = if ts > 9_999_999_999 { ts / 1000 } else { ts };
                let mut item = json!({
                    "id": local_id,
                    "type": type_str,
                    "type_num": ftype,
                    "time": fmt_time(ts_secs, "%Y-%m-%d %H:%M"),
                    "timestamp": ts_secs,
                    "preview": preview,
                    "from": fromusr,
                    "chat": chatname,
                });
                if ftype == 5 {
                    if let Some(url) = extract_favorite_url(&content) {
                        item["url"] = Value::String(url);
                    }
                }
                item
            })
            .collect();

        Ok::<_, anyhow::Error>(rows)
    })
    .await??;

    Ok(json!({
        "count": rows.len(),
        "items": rows,
    }))
}

/// 聊天统计：消息总数、类型分布、发言排行、24小时分布
pub async fn q_stats(
    db: &DbCache,
    names: &Names,
    chat: &str,
    since: Option<i64>,
    until: Option<i64>,
    with_meta: bool,
    debug_source: bool,
) -> Result<Value> {
    let username = resolve_chat_strict(db, names, chat, true).await?;
    let display = names.display(&username);
    let chat_type = chat_type_of(&username, names);
    let is_group = chat_type == "group";

    let (shards, scanned) = find_msg_shards(db, names, &username, None, None).await?;
    if shards.is_empty() {
        anyhow::bail!("找不到 {} 的消息记录", display);
    }

    // 跨所有分片 DB 累计统计
    let mut total: i64 = 0;
    let mut type_counts: HashMap<String, i64> = HashMap::new();
    let mut sender_counts: HashMap<String, i64> = HashMap::new();
    let mut hour_counts = [0i64; 24];
    let group_nicknames = if is_group {
        load_group_nicknames(db, &username)
            .await
            .unwrap_or_default()
    } else {
        HashMap::new()
    };
    let mut shard_hits = 0usize;

    for shard in &shards {
        let rel = shard.rel_key.clone();
        let tname = shard.table.clone();
        let uname = username.clone();
        let is_group2 = is_group;

        let Some((conn, _)) = db.open_query_conn(&rel).await? else {
            continue;
        };

        // 用 SQL GROUP BY 在数据库侧聚合，避免把全量消息内容加载进内存
        let result: (i64, HashMap<String, i64>, HashMap<String, i64>, [i64; 24]) =
            tokio::task::spawn_blocking(move || {
                let id2u = load_id2u(&conn);

                let mut clauses = Vec::new();
                let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();
                if let Some(s) = since {
                    clauses.push("create_time >= ?");
                    params.push(Box::new(s));
                }
                if let Some(u) = until {
                    clauses.push("create_time <= ?");
                    params.push(Box::new(u));
                }
                let where_clause = if clauses.is_empty() {
                    String::new()
                } else {
                    format!("WHERE {}", clauses.join(" AND "))
                };
                let params_ref: Vec<&dyn rusqlite::types::ToSql> =
                    params.iter().map(|p| p.as_ref()).collect();

                // 1. 总数
                let count: i64 = conn.query_row(
                    &format!("SELECT COUNT(*) FROM [{}] {}", tname, where_clause),
                    params_ref.as_slice(),
                    |row| row.get(0),
                ).unwrap_or(0);

                // 2. 类型分布：SQL GROUP BY，不加载消息内容
                let type_sql = format!(
                    "SELECT (local_type & 0xFFFFFFFF), COUNT(*) FROM [{}] {} GROUP BY (local_type & 0xFFFFFFFF)",
                    tname, where_clause
                );
                let mut type_c: HashMap<String, i64> = HashMap::new();
                if let Ok(mut stmt) = conn.prepare(&type_sql) {
                    let _ = stmt.query_map(params_ref.as_slice(), |row| {
                        Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
                    }).map(|rows| {
                        for r in rows.flatten() {
                            *type_c.entry(fmt_type(r.0)).or_insert(0) += r.1;
                        }
                    });
                }

                // 3. 小时分布：只取时间戳，不加载消息内容
                let hour_sql = format!(
                    "SELECT create_time FROM [{}] {}",
                    tname, where_clause
                );
                let mut hour_c = [0i64; 24];
                if let Ok(mut stmt) = conn.prepare(&hour_sql) {
                    let _ = stmt.query_map(params_ref.as_slice(), |row| row.get::<_, i64>(0))
                        .map(|rows| {
                            for ts in rows.flatten() {
                                if let Some(dt) = Local.timestamp_opt(ts, 0).single() {
                                    let h = dt.hour() as usize;
                                    if h < 24 { hour_c[h] += 1; }
                                }
                            }
                        });
                }

                // 4. 发言排行：只取 real_sender_id，不加载消息内容
                // where_clause 可能已含 WHERE，用 AND 追加而非重复写 WHERE
                let sender_filter = if where_clause.is_empty() {
                    "WHERE real_sender_id > 0".to_string()
                } else {
                    format!("{} AND real_sender_id > 0", where_clause)
                };
                let sender_sql = format!(
                    "SELECT real_sender_id, COUNT(*) FROM [{}] {} GROUP BY real_sender_id",
                    tname, sender_filter
                );
                let mut sender_c: HashMap<String, i64> = HashMap::new();
                if is_group2 {
                    if let Ok(mut stmt) = conn.prepare(&sender_sql) {
                        let _ = stmt.query_map(params_ref.as_slice(), |row| {
                            Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
                        }).map(|rows| {
                            for (id, cnt) in rows.flatten() {
                                if let Some(u) = id2u.get(&id) {
                                    if u != &uname {
                                        *sender_c.entry(u.clone()).or_insert(0) += cnt;
                                    }
                                }
                            }
                        });
                    }
                }

                Ok::<_, anyhow::Error>((count, type_c, sender_c, hour_c))
            }).await??;

        let (count, type_c, sender_c, hour_c) = result;
        if count > 0 {
            shard_hits += 1;
        }
        total += count;
        for (k, v) in type_c {
            *type_counts.entry(k).or_insert(0) += v;
        }
        for (k, v) in sender_c {
            *sender_counts.entry(k).or_insert(0) += v;
        }
        for i in 0..24 {
            hour_counts[i] += hour_c[i];
        }
    }

    // 类型分布，按数量降序
    let mut by_type: Vec<Value> = type_counts
        .iter()
        .map(|(t, c)| json!({ "type": t, "count": c }))
        .collect();
    by_type.sort_by_key(|v| std::cmp::Reverse(v["count"].as_i64().unwrap_or(0)));

    // 发言排行，Top 10
    let top_senders = group_top_senders(&sender_counts, &names.map, &group_nicknames, 10);

    // 24小时分布
    let by_hour: Vec<Value> = hour_counts
        .iter()
        .enumerate()
        .map(|(h, c)| json!({ "hour": h, "count": c }))
        .collect();
    let windowed = since.is_some() || until.is_some();
    let unknown_shards = current_unknown_shards(db, names);
    let session_ts = session_last_timestamp(db, &username).await;
    let meta = meta_for_shards(
        scanned,
        &shards,
        shard_hits,
        unknown_shards,
        session_ts,
        windowed,
        with_meta,
        debug_source,
    );

    Ok(json!({
        "chat": display,
        "username": username,
        "is_group": is_group,
        "chat_type": chat_type,
        "total": total,
        "by_type": by_type,
        "top_senders": top_senders,
        "by_hour": by_hour,
        "meta": meta,
    }))
}

/// 查询朋友圈互动通知（点赞 + 评论），对应微信 app 右上角的红点入口。
/// 空 `content` 是点赞，非空是评论正文。
pub async fn q_sns_notifications(
    db: &DbCache,
    names: &Names,
    limit: usize,
    since: Option<i64>,
    until: Option<i64>,
    include_read: bool,
) -> Result<Value> {
    let path = db.get("sns/sns.db").await?.context("无法解密 sns.db")?;

    let path2 = path.clone();
    type Row = (i64, i64, i64, i64, String, String, String);
    let rows: Vec<Row> = tokio::task::spawn_blocking(move || {
        let conn = Connection::open(&path2)?;
        let mut clauses: Vec<&str> = Vec::new();
        let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();
        if !include_read {
            clauses.push("is_unread = 1");
        }
        if let Some(s) = since {
            clauses.push("create_time >= ?");
            params.push(Box::new(s));
        }
        if let Some(u) = until {
            clauses.push("create_time <= ?");
            params.push(Box::new(u));
        }
        let where_clause = if clauses.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", clauses.join(" AND "))
        };
        let sql = format!(
            "SELECT local_id, create_time, type, feed_id, from_username, from_nickname, content
             FROM SnsMessage_tmp3 {} ORDER BY create_time DESC LIMIT ?",
            where_clause
        );
        params.push(Box::new(limit as i64));
        let params_ref: Vec<&dyn rusqlite::types::ToSql> =
            params.iter().map(|p| p.as_ref()).collect();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params_ref.as_slice(), |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2).unwrap_or(0),
                    row.get::<_, i64>(3).unwrap_or(0),
                    row.get::<_, String>(4).unwrap_or_default(),
                    row.get::<_, String>(5).unwrap_or_default(),
                    row.get::<_, String>(6).unwrap_or_default(),
                ))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok::<_, anyhow::Error>(rows)
    })
    .await??;

    // 一次性取出涉及的 feed 原帖，避免 N+1 查询
    let feed_ids: Vec<i64> = {
        let mut v: Vec<i64> = rows.iter().map(|r| r.3).collect();
        v.sort_unstable();
        v.dedup();
        v
    };
    let path3 = path.clone();
    let feed_ids_clone = feed_ids.clone();
    let feeds: HashMap<i64, (String, String)> = tokio::task::spawn_blocking(move || {
        if feed_ids_clone.is_empty() {
            return Ok::<_, anyhow::Error>(HashMap::new());
        }
        let conn = Connection::open(&path3)?;
        let placeholders = std::iter::repeat("?")
            .take(feed_ids_clone.len())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "SELECT tid, user_name, content FROM SnsTimeLine WHERE tid IN ({})",
            placeholders
        );
        let params: Vec<&dyn rusqlite::types::ToSql> = feed_ids_clone
            .iter()
            .map(|id| id as &dyn rusqlite::types::ToSql)
            .collect();
        let mut stmt = conn.prepare(&sql)?;
        let mut map = HashMap::new();
        let mut rows2 = stmt.query(params.as_slice())?;
        while let Some(row) = rows2.next()? {
            let tid: i64 = row.get(0)?;
            let author: String = row.get::<_, String>(1).unwrap_or_default();
            let content: String = row.get::<_, String>(2).unwrap_or_default();
            let preview = extract_xml_text(&content, "contentDesc")
                .map(|s| s.chars().take(60).collect::<String>())
                .unwrap_or_default();
            // 原帖 user_name 偶尔为空（转发帖），再从 XML 兜一下
            let author = if author.is_empty() {
                extract_xml_text(&content, "username").unwrap_or_default()
            } else {
                author
            };
            map.insert(tid, (author, preview));
        }
        Ok(map)
    })
    .await??;

    let mut out = Vec::with_capacity(rows.len());
    for (_local_id, ct, _typ, fid, from_u, from_nick, content) in rows {
        let kind = if content.trim().is_empty() {
            "like"
        } else {
            "comment"
        };
        let display = if !from_nick.is_empty() {
            from_nick.clone()
        } else {
            names.display(&from_u)
        };
        let (feed_author_u, feed_preview) = feeds.get(&fid).cloned().unwrap_or_default();
        let feed_author_display = if feed_author_u.is_empty() {
            String::new()
        } else {
            names.display(&feed_author_u)
        };
        out.push(json!({
            "type": kind,
            "time": fmt_time(ct, "%m-%d %H:%M"),
            "timestamp": ct,
            "from_username": from_u,
            "from_nickname": display,
            "content": content,
            "feed_id": fid,
            "feed_author_username": feed_author_u,
            "feed_author": feed_author_display,
            "feed_preview": feed_preview,
        }));
    }
    let total = out.len();
    Ok(json!({ "notifications": out, "total": total }))
}

// 朋友圈扫描的硬上限：单次查询最多解析这么多行 SnsTimeLine，
// 防止用户传超大 limit 或者底层数据异常时把 daemon 卡住。
// 当前账号 ~10k+ 帖子，5w 上限留足缓冲。
const SNS_MAX_LIMIT: usize = 10_000;
const SNS_MAX_SCAN: usize = 50_000;

/// 转义 SQL LIKE 模式中的元字符。配合 `ESCAPE '\\'` 使用。
/// 反斜杠必须最先转义，否则后续替换出的 `\%` / `\_` 会被再次吞掉。
fn escape_like_pattern(s: &str) -> String {
    s.replace('\\', r"\\")
        .replace('%', r"\%")
        .replace('_', r"\_")
}

fn xml_child<'a, 'input>(node: Node<'a, 'input>, tag: &str) -> Option<Node<'a, 'input>> {
    node.children()
        .find(|child| child.is_element() && child.has_tag_name(tag))
}

fn xml_text<'a, 'input>(node: Option<Node<'a, 'input>>) -> Option<String> {
    node.and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn xml_attr<'a, 'input>(node: Option<Node<'a, 'input>>, attr: &str) -> Option<String> {
    node.and_then(|n| n.attribute(attr))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn insert_media_string(out: &mut serde_json::Map<String, Value>, key: &str, value: Option<String>) {
    if let Some(value) = value {
        out.insert(key.to_string(), Value::String(value));
    }
}

fn insert_media_i64(out: &mut serde_json::Map<String, Value>, key: &str, value: Option<i64>) {
    if let Some(value) = value {
        out.insert(key.to_string(), Value::from(value));
    }
}

/// 从已经定位到的 `<TimelineObject>` 节点里抽 `<mediaList>/<media>` 数组。
/// 字段名与 artifacts 仓库 `wechat_sns_dump.py::_parse_media` 对齐，
/// 便于跨实现 diff。缺失字段直接省略（不输出 null），供下游代理图片 / 离线渲染。
fn parse_media_from_timeline(timeline: Node) -> Vec<Value> {
    let Some(media_list) =
        xml_child(timeline, "ContentObject").and_then(|node| xml_child(node, "mediaList"))
    else {
        return Vec::new();
    };

    media_list
        .children()
        .filter(|node| node.is_element() && node.has_tag_name("media"))
        .map(|media| {
            let url_el = xml_child(media, "url");
            let thumb_el = xml_child(media, "thumb");
            let size_el = xml_child(media, "size");
            let mut out = serde_json::Map::new();

            insert_media_string(&mut out, "type", xml_text(xml_child(media, "type")));
            insert_media_string(&mut out, "sub_type", xml_text(xml_child(media, "sub_type")));
            insert_media_string(&mut out, "url", xml_text(url_el));
            insert_media_string(&mut out, "thumb", xml_text(thumb_el));
            insert_media_string(&mut out, "md5", xml_attr(url_el, "md5"));
            insert_media_string(&mut out, "url_key", xml_attr(url_el, "key"));
            insert_media_string(&mut out, "url_token", xml_attr(url_el, "token"));
            insert_media_string(&mut out, "url_enc_idx", xml_attr(url_el, "enc_idx"));
            insert_media_string(&mut out, "thumb_key", xml_attr(thumb_el, "key"));
            insert_media_string(&mut out, "thumb_token", xml_attr(thumb_el, "token"));
            insert_media_string(&mut out, "thumb_enc_idx", xml_attr(thumb_el, "enc_idx"));
            insert_media_i64(
                &mut out,
                "width",
                xml_attr(size_el, "width").and_then(|v| v.parse::<i64>().ok()),
            );
            insert_media_i64(
                &mut out,
                "height",
                xml_attr(size_el, "height").and_then(|v| v.parse::<i64>().ok()),
            );
            insert_media_i64(
                &mut out,
                "total_size",
                xml_attr(size_el, "totalSize").and_then(|v| v.parse::<i64>().ok()),
            );
            insert_media_string(
                &mut out,
                "video_md5",
                xml_text(xml_child(media, "videomd5")),
            );
            insert_media_string(
                &mut out,
                "enc_key",
                xml_attr(xml_child(media, "enc"), "key"),
            );
            insert_media_i64(
                &mut out,
                "video_duration",
                xml_text(xml_child(media, "videoDuration")).and_then(|v| v.parse::<i64>().ok()),
            );

            Value::Object(out)
        })
        .collect()
}

/// 从 `SnsTimeLine.content` 整段 XML 抽 media[]。仅供单测使用 —— 生产路径走
/// `parse_post_xml`，那边已经把整份 doc parse 一次直接复用 timeline 节点。
#[cfg(test)]
fn parse_post_media(xml: &str) -> Vec<Value> {
    let Ok(doc) = Document::parse(xml) else {
        return Vec::new();
    };
    let Some(timeline) = doc.descendants().find(|n| n.has_tag_name("TimelineObject")) else {
        return Vec::new();
    };
    parse_media_from_timeline(timeline)
}

/// SnsTimeLine 行解析产物。不含 display name（依赖 Names，需要出 spawn_blocking 再补）。
struct ParsedPost {
    tid: i64,
    create_time: i64,
    author_username: String,
    content: String,
    media: Vec<Value>,
    location: String,
    content_type: Option<String>,
    title: Option<String>,
    url: Option<String>,
    article: Option<Value>,
    link: Option<Value>,
    finder: Option<Value>,
    weapp: Option<Value>,
}

fn parse_post_xml_fallback(tid: i64, user_name_column: &str, content: &str) -> ParsedPost {
    let create_time = extract_xml_text(content, "createTime")
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    let text = extract_xml_text(content, "contentDesc")
        .map(|s| unescape_html(&s))
        .unwrap_or_default();
    let author_username = if user_name_column.is_empty() {
        extract_xml_text(content, "username")
            .map(|s| unescape_html(&s))
            .unwrap_or_default()
    } else {
        user_name_column.to_string()
    };
    let location = extract_xml_attr(content, "location", "poiName")
        .map(|s| unescape_html(&s))
        .unwrap_or_default();

    ParsedPost {
        tid,
        create_time,
        author_username,
        content: text,
        media: Vec::new(),
        location,
        content_type: None,
        title: extract_xml_text(content, "title")
            .map(|s| unescape_html(&s))
            .filter(|s| !s.is_empty() && !s.contains("当前微信版本不支持展示该内容")),
        url: extract_xml_text(content, "contentUrl")
            .map(|s| unescape_html(&s))
            .filter(|s| !s.is_empty() && !s.starts_with("https://support.weixin.qq.com/")),
        article: None,
        link: None,
        finder: None,
        weapp: None,
    }
}

/// 纯 XML 解析，无 Names 依赖，可以在 spawn_blocking 里跑。
/// user_name_column 为空时从 TimelineObject/<username> 兜底（转发帖）。
///
/// 单 roxmltree DOM 解析一次出全部字段（createTime / contentDesc / username / media / location），
/// 取代旧版 regex + DOM 双解析。XML entity 解码（`&lt;` / `&amp;` 等）由 roxmltree 自动处理，
/// 旧版 `extract_xml_text` 是字符串扫描不解码 —— 因此 `content` / `location` / `username` 字段
/// 现在会输出解码后的文本，对下游是更正确的语义。
/// 如果 XML 已损坏到无法 DOM parse，或缺少 `TimelineObject`，则退回轻量 string
/// fallback，尽量保住 createTime / contentDesc / username / location，避免一条帖子
/// 因为局部坏 XML 被整体打成零值，影响排序 / 搜索 / 作者过滤语义。
fn parse_post_xml(tid: i64, user_name_column: &str, content: &str) -> ParsedPost {
    let Ok(doc) = Document::parse(content) else {
        return parse_post_xml_fallback(tid, user_name_column, content);
    };
    let Some(timeline) = doc.descendants().find(|n| n.has_tag_name("TimelineObject")) else {
        return parse_post_xml_fallback(tid, user_name_column, content);
    };

    let create_time = xml_text(xml_child(timeline, "createTime"))
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    let text = xml_text(xml_child(timeline, "contentDesc")).unwrap_or_default();
    let author_username = if user_name_column.is_empty() {
        xml_text(xml_child(timeline, "username")).unwrap_or_default()
    } else {
        user_name_column.to_string()
    };
    let media = parse_media_from_timeline(timeline);
    let location = xml_child(timeline, "location")
        .and_then(|n| n.attribute("poiName"))
        .map(str::to_string)
        .unwrap_or_default();

    let content_obj = xml_child(timeline, "ContentObject");
    let content_type = content_obj
        .and_then(|co| xml_text(xml_child(co, "type")))
        .filter(|s| !s.is_empty());
    let raw_title = content_obj
        .and_then(|co| xml_text(xml_child(co, "title")))
        .filter(|s| !s.is_empty() && !s.contains("当前微信版本不支持展示该内容"));
    let raw_desc = content_obj
        .and_then(|co| xml_text(xml_child(co, "description")))
        .filter(|s| !s.is_empty());
    let raw_url = content_obj
        .and_then(|co| xml_text(xml_child(co, "contentUrl")))
        .filter(|s| !s.is_empty() && !s.starts_with("https://support.weixin.qq.com/"));
    let source_nick = xml_text(xml_child(timeline, "sourceNickName")).filter(|s| !s.is_empty());
    let public_user = xml_text(xml_child(timeline, "publicUserName")).filter(|s| !s.is_empty());
    let app_name = xml_child(timeline, "appInfo")
        .and_then(|ai| xml_text(xml_child(ai, "appName")))
        .filter(|s| !s.is_empty());

    let finder = parse_finder_metadata(content);
    let weapp = timeline
        .descendants()
        .find(|n| n.tag_name().name().eq_ignore_ascii_case("weappInfo"))
        .and_then(|wi| {
            let mut m = serde_json::Map::new();
            for (dst, tag) in [
                ("username", "appUserName"),
                ("page_path", "pagePath"),
                ("appid", "appId"),
            ] {
                if let Some(v) = wi
                    .descendants()
                    .find(|n| n.tag_name().name().eq_ignore_ascii_case(tag))
                    .and_then(|n| xml_text(Some(n)))
                    .filter(|s| !s.is_empty())
                {
                    m.insert(dst.into(), Value::String(v));
                }
            }
            if m.is_empty() {
                None
            } else {
                Some(Value::Object(m))
            }
        });

    let is_mp_article = public_user.is_some()
        || source_nick.is_some()
        || raw_url
            .as_deref()
            .is_some_and(|u| u.contains("mp.weixin.qq.com/"));

    let (article, link) = if finder.is_none() && (raw_url.is_some() || is_mp_article) {
        if is_mp_article {
            let mut m = serde_json::Map::new();
            if let Some(v) = source_nick {
                m.insert("account_name".into(), Value::String(v));
            }
            if let Some(v) = public_user {
                m.insert("account_username".into(), Value::String(v));
            }
            if let Some(v) = raw_title.as_ref() {
                m.insert("title".into(), Value::String(v.clone()));
            }
            if let Some(v) = raw_desc.as_ref() {
                m.insert("description".into(), Value::String(v.clone()));
            }
            if let Some(v) = raw_url.as_ref() {
                m.insert("url".into(), Value::String(v.clone()));
            }
            (
                if m.is_empty() {
                    None
                } else {
                    Some(Value::Object(m))
                },
                None,
            )
        } else {
            let mut m = serde_json::Map::new();
            if let Some(v) = raw_title.as_ref() {
                m.insert("title".into(), Value::String(v.clone()));
            }
            if let Some(v) = raw_desc.as_ref() {
                m.insert("description".into(), Value::String(v.clone()));
            }
            if let Some(v) = raw_url.as_ref() {
                m.insert("url".into(), Value::String(v.clone()));
            }
            if let Some(v) = app_name {
                m.insert("source".into(), Value::String(v));
            }
            (
                None,
                if m.is_empty() {
                    None
                } else {
                    Some(Value::Object(m))
                },
            )
        }
    } else {
        (None, None)
    };

    let url = raw_url.or_else(|| {
        finder
            .as_ref()
            .and_then(|f| f.get("url").and_then(|v| v.as_str()).map(str::to_string))
    });
    let title = raw_title.or_else(|| {
        finder.as_ref().and_then(|f| {
            let nick = f.get("nickname").and_then(|v| v.as_str()).unwrap_or("");
            let desc = f.get("desc").and_then(|v| v.as_str()).unwrap_or("");
            match (nick.is_empty(), desc.is_empty()) {
                (false, false) => Some(format!("[视频号] {}: {}", nick, desc)),
                (false, true) => Some(format!("[视频号] {}", nick)),
                (true, false) => Some(format!("[视频号] {}", desc)),
                (true, true) => None,
            }
        })
    });

    ParsedPost {
        tid,
        create_time,
        author_username,
        content: text,
        media,
        location,
        content_type,
        title,
        url,
        article,
        link,
        finder,
        weapp,
    }
}

fn post_to_value(p: ParsedPost, names: &Names) -> Value {
    let author = if p.author_username.is_empty() {
        String::new()
    } else {
        names.display(&p.author_username)
    };
    let mut obj = json!({
        "tid": p.tid,
        "timestamp": p.create_time,
        "time": fmt_time(p.create_time, "%Y-%m-%d %H:%M"),
        "author_username": p.author_username,
        "author": author,
        "content": p.content,
        "media_count": p.media.len() as i64,
        "media": p.media,
        "location": p.location,
    });
    if let Some(map) = obj.as_object_mut() {
        if let Some(v) = p.content_type {
            map.insert("content_type".into(), Value::String(v));
        }
        if let Some(v) = p.title {
            map.insert("title".into(), Value::String(v));
        }
        if let Some(v) = p.url {
            map.insert("url".into(), Value::String(v));
        }
        if let Some(v) = p.article {
            map.insert("article".into(), v);
        }
        if let Some(v) = p.link {
            map.insert("link".into(), v);
        }
        if let Some(v) = p.finder {
            map.insert("finder".into(), v);
        }
        if let Some(v) = p.weapp {
            map.insert("weapp".into(), v);
        }
    }
    obj
}

/// 查询朋友圈时间线：按时间/作者筛选。用于浏览自己或好友的朋友圈。
pub async fn q_sns_feed(
    db: &DbCache,
    names: &Names,
    limit: usize,
    since: Option<i64>,
    until: Option<i64>,
    user: Option<&str>,
) -> Result<Value> {
    let path = db.get("sns/sns.db").await?.context("无法解密 sns.db")?;

    let limit = limit.min(SNS_MAX_LIMIT);
    let user_uname = match user {
        Some(q) => Some(resolve_chat_strict(db, names, q, false).await?),
        None => None,
    };

    // user 过滤不在 SQL 层做：SnsTimeLine.user_name 列对部分（转发）帖子是空，
    // 真正作者只在 XML <username> 里。SQL 层 `user_name = ?` 会把这部分提前漏掉，
    // 让 parse_post_xml 的 fallback 失效。所以扫全表 → parse → 用 ParsedPost.author_username 过滤。
    // (createTime 也不是列，本来就要扫全表 parse XML 才能正确按时间排序。)
    let path2 = path.clone();
    let parsed: Vec<ParsedPost> = tokio::task::spawn_blocking(move || {
        let conn = Connection::open(&path2)?;
        let sql = "SELECT tid, user_name, content FROM SnsTimeLine ORDER BY tid DESC";
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map([], |row| Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1).unwrap_or_default(),
            row.get::<_, String>(2).unwrap_or_default(),
        )))?;

        let mut scanned = 0usize;
        let mut out: Vec<ParsedPost> = Vec::new();
        for row in rows {
            scanned += 1;
            if scanned > SNS_MAX_SCAN {
                eprintln!(
                    "[sns_feed] scan 超过硬上限 {}，结果可能不完整。建议加 --user / --since 缩小范围。",
                    SNS_MAX_SCAN
                );
                break;
            }
            let (tid, uname, content) = row?;
            let p = parse_post_xml(tid, &uname, &content);
            if let Some(u) = user_uname.as_ref() { if &p.author_username != u { continue; } }
            if let Some(s) = since { if p.create_time < s { continue; } }
            if let Some(u) = until { if p.create_time > u { continue; } }
            out.push(p);
        }
        // tid DESC 不严格等于 createTime DESC（不同账号 tid 生成算法不同），
        // 所以要先收齐全部匹配的、按 create_time 排序，再 truncate —— 否则会丢帖。
        out.sort_by_key(|p| std::cmp::Reverse(p.create_time));
        out.truncate(limit);
        Ok::<_, anyhow::Error>(out)
    }).await??;

    let posts: Vec<Value> = parsed
        .into_iter()
        .map(|p| post_to_value(p, names))
        .collect();
    let total = posts.len();
    Ok(json!({ "posts": posts, "total": total }))
}

/// 搜索朋友圈全文：在 contentDesc（正文）里匹配 keyword，可叠加时间 / 作者过滤。
pub async fn q_sns_search(
    db: &DbCache,
    names: &Names,
    keyword: &str,
    limit: usize,
    since: Option<i64>,
    until: Option<i64>,
    user: Option<&str>,
) -> Result<Value> {
    if keyword.trim().is_empty() {
        anyhow::bail!("搜索关键词不能为空");
    }
    let path = db.get("sns/sns.db").await?.context("无法解密 sns.db")?;

    let limit = limit.min(SNS_MAX_LIMIT);
    let user_uname = match user {
        Some(q) => Some(resolve_chat_strict(db, names, q, false).await?),
        None => None,
    };

    // SQL LIKE 在 content 上粗筛 keyword（这步省掉绝大多数行的 XML parse 开销）。
    // user 不在 SQL 层过滤，原因同 q_sns_feed：SnsTimeLine.user_name 列对部分（转发）
    // 帖子为空，真实作者只在 XML <username> 里。
    let like_pattern = format!("%{}%", escape_like_pattern(keyword));
    let keyword_owned = keyword.to_string();

    let path2 = path.clone();
    let parsed: Vec<ParsedPost> = tokio::task::spawn_blocking(move || {
        let conn = Connection::open(&path2)?;
        let sql = "SELECT tid, user_name, content FROM SnsTimeLine \
                   WHERE content LIKE ? ESCAPE '\\' ORDER BY tid DESC";
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map([&like_pattern], |row| Ok((
            row.get::<_, i64>(0)?,
            row.get::<_, String>(1).unwrap_or_default(),
            row.get::<_, String>(2).unwrap_or_default(),
        )))?;

        let needle = keyword_owned.to_lowercase();
        let mut scanned = 0usize;
        let mut out: Vec<ParsedPost> = Vec::new();
        for row in rows {
            scanned += 1;
            if scanned > SNS_MAX_SCAN {
                eprintln!(
                    "[sns_search] scan 超过硬上限 {}，结果可能不完整。建议缩小 keyword 或加 --user / --since。",
                    SNS_MAX_SCAN
                );
                break;
            }
            let (tid, uname, content) = row?;
            let desc = extract_xml_text(&content, "contentDesc").unwrap_or_default();
            if !desc.to_lowercase().contains(&needle) { continue; }

            let p = parse_post_xml(tid, &uname, &content);
            if let Some(u) = user_uname.as_ref() { if &p.author_username != u { continue; } }
            if let Some(s) = since { if p.create_time < s { continue; } }
            if let Some(u) = until { if p.create_time > u { continue; } }
            out.push(p);
        }
        out.sort_by_key(|p| std::cmp::Reverse(p.create_time));
        out.truncate(limit);
        Ok::<_, anyhow::Error>(out)
    }).await??;

    let posts: Vec<Value> = parsed
        .into_iter()
        .map(|p| post_to_value(p, names))
        .collect();
    let total = posts.len();
    Ok(json!({ "keyword": keyword, "posts": posts, "total": total }))
}

// ─── 公众号文章查询 ───────────────────────────────────────────────────────────

/// 一条公众号文章的解析产物
#[derive(Debug)]
struct BizArticle {
    /// 接收该推送的时间戳（即消息的 create_time）
    recv_time: i64,
    /// 公众号 username
    account_username: String,
    /// 文章标题
    title: String,
    /// 文章链接
    url: String,
    /// 摘要
    digest: String,
    /// 封面图
    cover: String,
    /// 文章发布时间（pub_time，单位秒）
    pub_time: i64,
}

/// Canonical identity for a WeChat Official Account article URL:
/// extracts `__biz|mid|idx` (or `__biz|mid||sn`), stripping volatile `chksm`/`scene`/`xtrack`/`#rd`.
pub fn canonical_biz_article_id(url: &str) -> String {
    let trimmed = url.trim().split('#').next().unwrap_or(url).trim();
    let Some((_, query)) = trimmed.split_once('?') else {
        return trimmed.to_string();
    };
    let mut biz = "";
    let mut mid = "";
    let mut idx = "";
    let mut sn = "";
    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        match k {
            "__biz" => biz = v,
            "mid" | "appmsgid" => mid = v,
            "idx" | "itemidx" => idx = v,
            "sn" => sn = v,
            _ => {}
        }
    }
    if !biz.is_empty() && !mid.is_empty() {
        if !idx.is_empty() {
            return format!("{}|{}|{}", biz, mid, idx);
        }
        if !sn.is_empty() {
            return format!("{}|{}||{}", biz, mid, sn);
        }
    }
    trimmed.to_string()
}

fn is_biz_system_account(username: &str) -> bool {
    matches!(
        username,
        "notifymessage" | "brandprivatemsg@hardcode" | "weixinguanhaozhushou" | "weixin"
    )
}

/// 从 biz_message 表的单条 XML 解析出全部 article items（含顶层 `<appmsg>` + 多图文 `<item>`）
fn parse_biz_xml_items(recv_time: i64, account_username: &str, xml: &str) -> Vec<BizArticle> {
    if is_biz_system_account(account_username) {
        return Vec::new();
    }
    let mut items = Vec::new();
    let mut seen_ids = HashSet::new();
    let mut search_from = 0;
    loop {
        let Some(item_start) = xml[search_from..].find("<item>") else {
            break;
        };
        let abs_start = search_from + item_start;
        let Some(item_end) = xml[abs_start..].find("</item>") else {
            break;
        };
        let abs_end = abs_start + item_end + 7;
        let item_xml = &xml[abs_start..abs_end];

        let title = extract_cdata(item_xml, "title").unwrap_or_default();
        let url = extract_cdata(item_xml, "url").unwrap_or_default();
        // Skip items with no URL or empty title (e.g. payment entries)
        if url.is_empty() || title.is_empty() {
            search_from = abs_end;
            continue;
        }
        let digest = extract_cdata(item_xml, "digest").unwrap_or_default();
        let cover = extract_cdata(item_xml, "cover").unwrap_or_default();
        let pub_time = extract_xml_text(item_xml, "pub_time")
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(recv_time);

        let cid = canonical_biz_article_id(&url);
        if seen_ids.insert(cid) {
            items.push(BizArticle {
                recv_time,
                account_username: account_username.to_string(),
                title,
                url,
                digest,
                cover,
                pub_time,
            });
        }
        search_from = abs_end;
    }

    // Also parse top-level `<appmsg>` if it wasn't inside an `<item>` block (recovers single-card pushes)
    if let Some(app_start) = xml.find("<appmsg") {
        let top_slice = match xml[app_start..].find("<mmreader") {
            Some(mm) => &xml[app_start..app_start + mm],
            None => &xml[app_start..],
        };
        let title = extract_cdata(top_slice, "title").unwrap_or_default();
        let url = extract_cdata(top_slice, "url").unwrap_or_default();
        if !title.is_empty() && (url.starts_with("http://") || url.starts_with("https://")) {
            let cid = canonical_biz_article_id(&url);
            if seen_ids.insert(cid) {
                let digest = extract_cdata(top_slice, "des").unwrap_or_default();
                let cover = extract_cdata(top_slice, "thumburl").unwrap_or_default();
                items.push(BizArticle {
                    recv_time,
                    account_username: account_username.to_string(),
                    title,
                    url,
                    digest,
                    cover,
                    pub_time: recv_time,
                });
            }
        }
    }
    items
}

/// 提取 CDATA 或普通文本内容： `<tag><![CDATA[...]]></tag>` 或 `<tag>...</tag>`
///
/// 注意: 内容匹配到 `</tag>` 之前的内容。CDATA 块中的 "]]"已在 "]]\x3e" 之前，
/// 所以 inner 为 `<![CDATA[content]]>` 或 `<![CDATA[content]]` （如果 ">" 被 close tag 吸掉）
fn extract_cdata(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    let inner = xml[start..start + end].trim();
    if inner.starts_with("<![CDATA[") {
        // inner = `<![CDATA[content]]>` → strip 9-char `<![CDATA[` prefix + 3-char `]]>` suffix
        let body = &inner[9..];
        // Strip `]]>` (normal) or `]]` (edge case)
        let cdata_end = b"]]>";
        let cdata_end2 = b"]]";
        let content: &str = if body.as_bytes().ends_with(cdata_end) {
            &body[..body.len() - 3]
        } else if body.as_bytes().ends_with(cdata_end2) {
            &body[..body.len() - 2]
        } else {
            body
        };
        let content = content.trim();
        if content.is_empty() {
            None
        } else {
            Some(content.to_string())
        }
    } else if inner.is_empty() {
        None
    } else {
        Some(unescape_html(inner))
    }
}

/// 查询公众号文章推送（biz_message_*.db 分片）
///
/// 每条消息可能包含多篇文章（多图文推送）。返回所有文章展开就的平底列表。
pub async fn q_biz_articles(
    db: &DbCache,
    names: &Names,
    limit: usize,
    account: Option<String>,
    since: Option<i64>,
    until: Option<i64>,
    unread: bool,
) -> Result<Value> {
    let mut biz_paths = Vec::new();
    for rel_key in &names.biz_msg_db_keys {
        if let Some(path) = db.get(rel_key).await? {
            biz_paths.push(path);
        }
    }
    if biz_paths.is_empty() {
        return Err(anyhow::anyhow!(
            "无法解密任何 biz_message_*.db，请确认 all_keys.json 包含对应密钥"
        ));
    }

    // 开启 --unread：从 session.db 拿“公众号 + unread_count>0”的 username 子集，
    // 作为合集过滤（与 --account 取交集），后续结果按 account_username 去重取顶 1 篇。
    let unread_usernames: Option<std::collections::HashSet<String>> = if unread {
        let session_path = db
            .get("session/session.db")
            .await?
            .context("无法解密 session.db")?;
        let session_path2 = session_path.clone();
        let unread_rows: Vec<String> = tokio::task::spawn_blocking(move || {
            let conn = Connection::open(&session_path2)?;
            let mut stmt =
                conn.prepare("SELECT username FROM SessionTable WHERE unread_count > 0")?;
            let rows: Vec<String> = stmt
                .query_map([], |row| row.get::<_, String>(0))?
                .filter_map(|r| r.ok())
                .collect();
            Ok::<_, anyhow::Error>(rows)
        })
        .await??;
        // 仅保留公众号类型的未读会话
        let set: std::collections::HashSet<String> = unread_rows
            .into_iter()
            .filter(|u| chat_type_of(u, names) == "official_account")
            .collect();
        if set.is_empty() {
            // 没有未读公众号 → 直接空返回，避免打 biz 表扫描
            return Ok(json!({ "count": 0, "articles": [] }));
        }
        Some(set)
    } else {
        None
    };

    // 1. 从全部 biz shard 的 Name2Id 表收集 username，再推导 md5 -> username
    let biz_paths2 = biz_paths.clone();
    let biz_usernames: HashSet<String> = tokio::task::spawn_blocking(move || {
        let mut usernames = HashSet::new();
        for biz_path in biz_paths2 {
            let conn = Connection::open(&biz_path)?;
            let mut stmt = conn.prepare(
                "SELECT DISTINCT user_name FROM Name2Id \
                 WHERE user_name IS NOT NULL AND user_name != ''",
            )?;
            let rows: Vec<String> = stmt
                .query_map([], |row| row.get::<_, String>(0))?
                .filter_map(|r| r.ok())
                .collect();
            usernames.extend(rows);
        }
        Ok::<_, anyhow::Error>(usernames)
    })
    .await??;

    // 构建 md5(username) -> username 映射
    let md5_to_uname: HashMap<String, String> = biz_usernames
        .iter()
        .map(|u| (format!("{:x}", md5::compute(u.as_bytes())), u.clone()))
        .collect();

    // 2. 如果 指定了 --account，找到匹配的 username 列表
    let account_low = account.as_deref().map(|s| s.to_lowercase());
    let mut target_usernames: Option<Vec<String>> = account_low.as_ref().map(|low| {
        biz_usernames
            .iter()
            .filter(|u| {
                let display = names.display(u);
                display.to_lowercase().contains(low.as_str())
                    || u.to_lowercase().contains(low.as_str())
            })
            .cloned()
            .collect()
    });

    // --unread 与 --account 取交集（进一步缩小范围）
    if let Some(ref unread_set) = unread_usernames {
        target_usernames = Some(match target_usernames.take() {
            Some(acc_list) => acc_list
                .into_iter()
                .filter(|u| unread_set.contains(u))
                .collect(),
            None => unread_set.iter().cloned().collect(),
        });
        // 交集为空 → 提前返回
        if target_usernames
            .as_ref()
            .map(|v| v.is_empty())
            .unwrap_or(false)
        {
            return Ok(json!({ "count": 0, "articles": [] }));
        }
    }

    // 3. 进行数据库查询（流式解压解析，避免全部分片全部行的 BLOB 同时驻留内存）
    let biz_paths3 = biz_paths;
    let since2 = since;
    let until2 = until;
    let target_hashes: Option<Vec<String>> = target_usernames.as_ref().map(|unames| {
        unames
            .iter()
            .map(|u| format!("{:x}", md5::compute(u.as_bytes())))
            .collect()
    });

    let mut articles: Vec<BizArticle> = tokio::task::spawn_blocking(move || {
        let re = regex::Regex::new(r"^Msg_[0-9a-f]{32}$").unwrap();
        let mut articles: Vec<BizArticle> = Vec::new();

        for biz_path in biz_paths3 {
            let conn = Connection::open(&biz_path)?;
            let mut stmt = conn.prepare(
                "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg_%'",
            )?;
            let table_names: Vec<String> = stmt
                .query_map([], |row| row.get(0))?
                .filter_map(|r| r.ok())
                .collect();

            for tname in &table_names {
                if !re.is_match(tname) {
                    continue;
                }
                let hash = &tname[4..];

                // account 过滤
                if let Some(ref hashes) = target_hashes {
                    if !hashes.iter().any(|h| h == hash) {
                        continue;
                    }
                }

                let username = md5_to_uname.get(hash).cloned().unwrap_or_default();

                // 构建过滤条件
                let mut clauses: Vec<String> = Vec::new();
                let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();
                // local_type & 0xFFFFFFFF = 49 是 appmsg（公众号文章）
                clauses.push("(local_type & 4294967295) = 49".to_string());
                if let Some(s) = since2 {
                    clauses.push("create_time >= ?".to_string());
                    params.push(Box::new(s));
                }
                if let Some(u) = until2 {
                    clauses.push("create_time <= ?".to_string());
                    params.push(Box::new(u));
                }
                let where_clause = format!("WHERE {}", clauses.join(" AND "));

                let sql = format!(
                    "SELECT create_time, WCDB_CT_message_content, message_content \
                     FROM [{}] {} ORDER BY create_time DESC",
                    tname, where_clause
                );

                let params_ref: Vec<&dyn rusqlite::types::ToSql> =
                    params.iter().map(|p| p.as_ref()).collect();
                if let Ok(mut inner_stmt) = conn.prepare(&sql) {
                    if let Ok(rows) = inner_stmt.query_map(params_ref.as_slice(), |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, i64>(1).unwrap_or(0),
                            get_content_bytes(row, 2),
                        ))
                    }) {
                        // 逐行流式解压解析，避免把整表 message_content BLOB 全部物化进内存
                        for row in rows {
                            let (recv_time, ct, content_bytes) = match row {
                                Ok(r) => r,
                                Err(_) => continue,
                            };
                            let content = decompress_message(&content_bytes, ct);
                            if content.is_empty() {
                                continue;
                            }
                            let items = parse_biz_xml_items(recv_time, &username, &content);
                            articles.extend(items);
                        }
                    }
                }
            }
        }
        Ok::<_, anyhow::Error>(articles)
    })
    .await??;

    // 4. 按 pub_time DESC 排序，并按规范身份 (__biz|mid|idx) 跨分片去重
    articles.sort_by_key(|a| std::cmp::Reverse(a.pub_time));
    let mut seen_canonical = HashSet::<String>::new();
    articles.retain(|a| seen_canonical.insert(canonical_biz_article_id(&a.url)));

    // --unread 语义 A：每个公众号只保留最新 1 篇（已按 pub_time 排序，取首条即可）
    if unread {
        let mut seen = std::collections::HashSet::<String>::new();
        articles.retain(|a| seen.insert(a.account_username.clone()));
    }

    articles.truncate(limit);

    let results: Vec<Value> = articles
        .into_iter()
        .map(|a| {
            let account_display = names.display(&a.account_username);
            json!({
                "time": fmt_time(a.pub_time, "%Y-%m-%d %H:%M"),
                "timestamp": a.pub_time,
                "recv_time": a.recv_time,
                "recv_time_str": fmt_time(a.recv_time, "%Y-%m-%d %H:%M"),
                "account": account_display,
                "account_username": a.account_username,
                "title": a.title,
                "url": a.url,
                "digest": a.digest,
                "cover_url": a.cover,
            })
        })
        .collect();

    Ok(json!({ "count": results.len(), "articles": results }))
}

// ─── 附件（当前先支持图片）查询与提取 ─────────────────────────────────
//
// 设计要点：
// - `q_attachments` 只走 `Msg_<chat_md5>` 表，按 `local_type & 0xFFFFFFFF IN (...)` 过滤
//   出附件消息行，再编出 `attachment_id`。**不**去翻 `message_resource.db`，因为列出动作
//   要可枚举几千条；resource lookup 留到 `q_extract` 才做。
// - `q_extract` 走完整链：`AttachmentId` → `message_resource.db` 查 md5 →
//   `<wxchat_base>/msg/attach/...` 找 .dat → 按 magic 分发到 v1/v2 decoder → 写盘。
// - V2 image AES key 通过 `image_key::default_provider()` 拿（codex 后续填实现）。
//   缺 key 时 V2 解码会返回明确错误，CLI 直接抛给用户。

/// 列出某会话内的附件消息（当前仅 image）。返回每条的 `attachment_id`，
/// 后续传给 `Extract` 才真正读 message_resource.db + 解密 .dat。
pub async fn q_attachments(
    db: &DbCache,
    names: &Names,
    chat: &str,
    kinds: Option<Vec<String>>,
    limit: usize,
    offset: usize,
    since: Option<i64>,
    until: Option<i64>,
    with_meta: bool,
    debug_source: bool,
) -> Result<Value> {
    use crate::attachment::{AttachmentId, AttachmentKind};

    let username = resolve_chat_strict(db, names, chat, true).await?;
    let display = names.display(&username);
    let chat_type = chat_type_of(&username, names);
    let is_group = chat_type == "group";

    // 解析 kinds → 低 32 bit local_type 集合
    let kind_filters: Vec<(AttachmentKind, i64)> = parse_attachment_kinds(kinds.as_deref())?;
    if kind_filters.is_empty() {
        anyhow::bail!("kinds 为空 — 当前至少传一种 image");
    }
    let lo32_types: Vec<i64> = kind_filters.iter().map(|(_, t)| *t).collect();
    // local_type → AttachmentKind 反查（mask 完后定 kind）
    let type_to_kind: HashMap<i64, AttachmentKind> =
        kind_filters.iter().map(|(k, t)| (*t, *k)).collect();

    let (shards, scanned) = find_msg_shards(db, names, &username, None, None).await?;
    if shards.is_empty() {
        anyhow::bail!("找不到 {} 的消息记录", display);
    }

    // 群聊需要 sender 显示名
    let group_nicknames = if is_group {
        load_group_nicknames(db, &username)
            .await
            .unwrap_or_default()
    } else {
        HashMap::new()
    };

    let mut all_rows: Vec<(i64, i64, i64, i64, String, String, i64, i64)> = Vec::new();
    let mut shard_hits = 0usize;
    // 元组：(local_id, local_type_lo32, create_time, real_sender_id, sender_label,
    //        sender_username, ts_for_sort, db_idx)
    // sender_username 是稳定 wxid，用来让 sender_contact_display / sender_group_nickname
    // 落在 attachment row 上（消除"两个同名成员的图分不清谁发的"歧义）。
    for (db_idx, shard) in shards.iter().enumerate() {
        let rel = shard.rel_key.clone();
        let tname = shard.table.clone();
        let uname = username.clone();
        let is_group2 = is_group;
        let names_map = names.map.clone();
        let group_nicknames2 = group_nicknames.clone();
        let lo32_types2 = lo32_types.clone();
        let since2 = since;
        let until2 = until;
        // per-DB 软上限避免巨群全量加载
        let per_db_cap = (offset + limit).max(limit) * 2;
        let db_idx2 = db_idx as i64;

        let Some((conn, _)) = db.open_query_conn(&rel).await? else {
            continue;
        };

        let rows: Vec<(i64, i64, i64, i64, String, String, i64, i64)> =
            tokio::task::spawn_blocking(move || {
                let id2u = load_id2u(&conn);

                // local_type 在 DB 里可能带高位 flag，过滤要 mask 低 32 bit
                let placeholders = lo32_types2
                    .iter()
                    .map(|_| "?")
                    .collect::<Vec<_>>()
                    .join(",");
                let mut clauses: Vec<String> =
                    vec![format!("(local_type & 4294967295) IN ({})", placeholders)];
                let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = lo32_types2
                    .iter()
                    .map(|t| Box::new(*t) as Box<dyn rusqlite::types::ToSql>)
                    .collect();
                if let Some(s) = since2 {
                    clauses.push("create_time >= ?".into());
                    params.push(Box::new(s));
                }
                if let Some(u) = until2 {
                    clauses.push("create_time <= ?".into());
                    params.push(Box::new(u));
                }
                let where_clause = format!("WHERE {}", clauses.join(" AND "));

                let sql = format!(
                    "SELECT local_id, local_type, create_time, real_sender_id,
                            message_content, WCDB_CT_message_content
                     FROM [{}] {} ORDER BY create_time DESC LIMIT ?",
                    tname, where_clause
                );
                params.push(Box::new(per_db_cap as i64));

                let params_ref: Vec<&dyn rusqlite::types::ToSql> =
                    params.iter().map(|p| p.as_ref()).collect();
                let mut stmt = conn.prepare(&sql)?;
                let rows: Vec<(i64, i64, i64, i64, String, String, i64, i64)> = stmt
                    .query_map(params_ref.as_slice(), |row| {
                        let local_id: i64 = row.get(0)?;
                        let raw_type: i64 = row.get(1)?;
                        let lo32 = (raw_type as u64 & 0xFFFFFFFF) as i64;
                        let ts: i64 = row.get(2)?;
                        let real_sender_id: i64 = row.get(3)?;
                        let content_bytes = get_content_bytes(row, 4);
                        let ct: i64 = row.get::<_, i64>(5).unwrap_or(0);
                        let content = decompress_message(&content_bytes, ct);
                        // For appmsg (49), keep only file attachments (subtype=6)
                        if lo32 == 49 && appmsg_type_code(&content) != Some(6) {
                            return Ok(None);
                        }
                        let (sender, sender_uname) = if is_group2 {
                            (
                                sender_label(
                                    real_sender_id,
                                    &content,
                                    true,
                                    &uname,
                                    &id2u,
                                    &names_map,
                                    &group_nicknames2,
                                ),
                                sender_username(real_sender_id, &content, true, &uname, &id2u),
                            )
                        } else {
                            (String::new(), String::new())
                        };
                        Ok(Some((
                            local_id,
                            lo32,
                            ts,
                            real_sender_id,
                            sender,
                            sender_uname,
                            ts,
                            db_idx2,
                        )))
                    })?
                    .filter_map(|r| r.ok().flatten())
                    .collect();
                Ok::<_, anyhow::Error>(rows)
            })
            .await??;
        if !rows.is_empty() {
            shard_hits += 1;
        }
        all_rows.extend(rows);
    }

    // 全局按 ts DESC 排序后分页（ts_for_sort 在 tuple index 6）
    all_rows.sort_by_key(|r| std::cmp::Reverse(r.6));
    let paged: Vec<_> = all_rows.into_iter().skip(offset).take(limit).collect();

    // 翻成 JSON
    let mut results: Vec<Value> = Vec::with_capacity(paged.len());
    for (local_id, lo32, ts, _real_sender_id, sender, sender_uname, _ts2, _db_idx) in paged {
        let kind = type_to_kind
            .get(&lo32)
            .copied()
            .unwrap_or(AttachmentKind::Image); // 理论不会 fallthrough
        let id = AttachmentId {
            v: 1,
            chat: username.clone(),
            local_id,
            create_time: ts,
            kind,
            db: None,
        };
        let id_str = id.encode()?;

        let mut row = json!({
            "attachment_id": id_str,
            "kind": kind.as_str(),
            "type": fmt_type(lo32),
            "local_id": local_id,
            "timestamp": ts,
            "time": fmt_time(ts, "%Y-%m-%d %H:%M"),
        });
        if is_group && !sender.is_empty() {
            row["sender"] = Value::String(sender);
        }
        add_sender_identity(
            &mut row,
            is_group,
            &sender_uname,
            &names.map,
            &group_nicknames,
        );
        results.push(row);
    }
    let unknown_shards = current_unknown_shards(db, names);
    let session_ts = session_last_timestamp(db, &username).await;
    let meta = meta_for_shards(
        scanned,
        &shards,
        shard_hits,
        unknown_shards,
        session_ts,
        true,
        with_meta,
        debug_source,
    );

    Ok(json!({
        "chat": display,
        "username": username,
        "is_group": is_group,
        "chat_type": chat_type,
        "count": results.len(),
        "attachments": results,
        "meta": meta,
    }))
}

/// 解码 attachment_id → 查 message_resource.db → 找本地 .dat → 解密 → 写盘。
pub async fn q_extract(
    db: &DbCache,
    _names: &Names,
    attachment_id: &str,
    output: &str,
    overwrite: bool,
) -> Result<Value> {
    use crate::attachment::{
        attachment_id::AttachmentId,
        decoder::{self, V2KeyMaterial},
        image_key, resolver,
    };

    let id = AttachmentId::decode(attachment_id)
        .context("解析 attachment_id 失败（不是合法 base64url(json)？）")?;

    let output_path = std::path::PathBuf::from(output);
    if output_path.exists() && !overwrite {
        anyhow::bail!(
            "目标已存在：{}（加 --overwrite 覆盖）",
            output_path.display()
        );
    }
    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("创建输出目录失败：{}", parent.display()))?;
        }
    }

    // Voice attachments live in message/media_*.db (VoiceInfo), not message_resource.db
    if id.kind == crate::attachment::AttachmentKind::Voice {
        let mut media_paths = Vec::new();
        for n in 0..4 {
            let rel = format!("message/media_{}.db", n);
            if let Ok(Some((conn, _))) = db.open_query_conn(&rel).await {
                media_paths.push((rel, conn));
            }
        }
        let chat_u = id.chat.clone();
        let lid = id.local_id;
        let ts = id.create_time;
        let out_p = output_path.clone();
        let report = tokio::task::spawn_blocking(move || -> Result<Value> {
            for (rel, conn) in media_paths {
                let chat_id: Option<i64> = conn
                    .query_row(
                        "SELECT rowid FROM Name2Id WHERE user_name = ?1 LIMIT 1",
                        [&chat_u],
                        |r| r.get(0),
                    )
                    .ok();
                let blob: Option<Vec<u8>> = if let Some(cid) = chat_id {
                    conn.query_row(
                        "SELECT voice_data FROM VoiceInfo WHERE chat_name_id = ?1 AND (local_id = ?2 OR create_time = ?3) ORDER BY ABS(create_time - ?3) ASC LIMIT 1",
                        rusqlite::params![cid, lid, ts],
                        |r| r.get(0),
                    )
                    .ok()
                } else {
                    conn.query_row(
                        "SELECT voice_data FROM VoiceInfo WHERE local_id = ?1 AND create_time = ?2 LIMIT 1",
                        rusqlite::params![lid, ts],
                        |r| r.get(0),
                    )
                    .ok()
                };
                if let Some(data) = blob {
                    if !data.is_empty() {
                        std::fs::write(&out_p, &data)?;
                        return Ok(json!({
                            "kind": "voice",
                            "source_db": rel,
                            "output": out_p.display().to_string(),
                            "output_size": data.len(),
                            "format": "silk",
                            "decoder": "voice_blob",
                        }));
                    }
                }
            }
            anyhow::bail!(
                "在 message/media_*.db 中找不到 chat={} local_id={} create_time={} 的语音数据",
                chat_u,
                lid,
                ts
            )
        })
        .await??;
        return Ok(report);
    }

    // 1) 拿 message_resource.db + 可选 hardlink.db
    let resource_path = db
        .get("message/message_resource.db")
        .await?
        .context("无法解密 message_resource.db（请确认 all_keys.json 包含该 DB 的密钥）")?;
    let hardlink_path = db.get("hardlink/hardlink.db").await.ok().flatten();

    // 2) 推 wxchat_base = db_dir.parent()
    let wxchat_base = db
        .db_dir()
        .parent()
        .ok_or_else(|| anyhow::anyhow!("db_dir 没有 parent，无法推断 xwechat_files 根目录"))?
        .to_path_buf();

    // 3) blocking pool 跑 resolver + 读盘 + 解码/复制
    let id_for_task = id.clone();
    let resource_path2 = resource_path.clone();
    let hardlink_path2 = hardlink_path.clone();
    let wxchat_base2 = wxchat_base.clone();
    let output_path2 = output_path.clone();

    let report: Value = tokio::task::spawn_blocking(move || -> Result<Value> {
        let resolved = resolver::resolve_with_hardlink_blocking(
            &id_for_task,
            &resource_path2,
            hardlink_path2.as_deref(),
            &wxchat_base2,
            None,
        )?;

        if id_for_task.kind != crate::attachment::AttachmentKind::Image {
            std::fs::copy(&resolved.dat_path, &output_path2).with_context(|| {
                format!(
                    "复制附件失败：{} → {}",
                    resolved.dat_path.display(),
                    output_path2.display()
                )
            })?;
            let ext = resolved
                .dat_path
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("bin")
                .to_lowercase();
            return Ok(json!({
                "kind": id_for_task.kind.as_str(),
                "md5": resolved.md5,
                "filename": resolved.filename,
                "source_path": resolved.dat_path.display().to_string(),
                "output": output_path2.display().to_string(),
                "output_size": resolved.size,
                "format": ext,
                "decoder": "direct_copy",
            }));
        }

        let dat_bytes = std::fs::read(&resolved.dat_path)
            .with_context(|| format!("读取 .dat 失败：{}", resolved.dat_path.display()))?;

        // V2 image key — 平台相关。`ImageKeyMaterial` 同时给 aes_key + xor_key。
        // xor_key 不能硬编码 0x88：实测 macOS 真实账号上是 `uin & 0xff` 派生的（0xa2 等），
        // 所以这里桥接时必须把 provider 的 xor_key 透传给 V2KeyMaterial。
        // 缺 key 时让 decoder 自己抛带诊断的错。
        let provider = image_key::default_provider();
        let key_material = if let Some(p) = provider.as_ref() {
            // 从 wxchat_base 末段拿 wxid
            let wxid = wxchat_base2
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_string();
            if wxid.is_empty() {
                None
            } else {
                match p.get_key(&wxid) {
                    Ok(km) => Some(km),
                    Err(e) => {
                        eprintln!(
                            "[extract] image key 提取失败 (wxid={}): {} — V2 文件将无法解码",
                            wxid, e
                        );
                        None
                    }
                }
            }
        } else {
            None
        };
        let v2_key = match key_material.as_ref() {
            Some(km) => V2KeyMaterial {
                aes_key: Some(&km.aes_key),
                xor_key: km.xor_key,
            },
            None => V2KeyMaterial::default(),
        };

        let decoded = decoder::dispatch(&dat_bytes, v2_key)?;

        // 写盘
        std::fs::write(&output_path2, &decoded.data)
            .with_context(|| format!("写出文件失败：{}", output_path2.display()))?;

        // 注意：不要在这里塞 `ok: true`。dispatch 会用 Response::ok(v) 包一层，
        // Response 的 `data: Value` 字段是 #[serde(flatten)] 写出的，本 payload
        // 的 `ok` 会和 Response 自带的 `ok` 在线上拼成两个同名 key，CLI 反序列化时
        // serde_json 直接报 "duplicate field"，业务请求看上去像 daemon 解析失败。
        Ok(json!({
            "kind": id_for_task.kind.as_str(),
            "md5": resolved.md5,
            "dat_path": resolved.dat_path.display().to_string(),
            "dat_size": resolved.size,
            "output": output_path2.display().to_string(),
            "output_size": decoded.data.len(),
            "format": decoded.format,
            "decoder": decoded.decoder,
        }))
    })
    .await??;

    Ok(report)
}

fn validate_sns_media_url(raw: &str) -> Result<()> {
    let trimmed = raw.trim();
    if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
        anyhow::bail!("朋友圈媒体 URL 仅支持 http:// 或 https://: {}", trimmed);
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        anyhow::bail!("朋友圈媒体 URL 包含非法空白或控制字符");
    }
    Ok(())
}

fn detect_sns_media_format(data: &[u8]) -> &'static str {
    if data.starts_with(b"\xff\xd8\xff") {
        "jpg"
    } else if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        "png"
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        "gif"
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        "webp"
    } else if data.len() >= 8 && &data[4..8] == b"ftyp" {
        "mp4"
    } else {
        "bin"
    }
}

pub async fn q_sns_media_extract(
    db: &DbCache,
    tid: Option<i64>,
    index: usize,
    url: Option<String>,
    key: Option<String>,
    is_video: bool,
    output: &str,
    overwrite: bool,
) -> Result<Value> {
    let output_path = std::path::PathBuf::from(output);
    if output_path.exists() && !overwrite {
        anyhow::bail!(
            "目标已存在：{}（加 --overwrite 覆盖）",
            output_path.display()
        );
    }
    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            tokio::fs::create_dir_all(parent)
                .await
                .with_context(|| format!("创建输出目录失败：{}", parent.display()))?;
        }
    }

    let (download_url, seed, video_mode, expected_md5) = if let Some(post_tid) = tid {
        let Some((conn, _mode)) = db.open_query_conn("sns/sns.db").await? else {
            anyhow::bail!("sns/sns.db 未打开或缺少密钥（请 sudo wx key extract）");
        };
        let media_item = tokio::task::spawn_blocking(move || -> Result<Value> {
            let row: (String, String) = conn
                .query_row(
                    "SELECT COALESCE(user_name, ''), content FROM SnsTimeLine WHERE tid = ?1 LIMIT 1",
                    [post_tid],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .with_context(|| format!("sns.db 中找不到 tid={}", post_tid))?;
            let parsed = parse_post_xml(post_tid, &row.0, &row.1);
            let item = parsed
                .media
                .get(index)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("tid={} 不存在 media[{}]（共 {} 项）", post_tid, index, parsed.media.len()))?;
            Ok(item)
        })
        .await??;

        let raw_url = media_item
            .get("url")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow::anyhow!("media[{}] 缺少 url", index))?
            .to_string();
        let token = media_item
            .get("url_token")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let enc_idx = media_item
            .get("url_enc_idx")
            .and_then(|v| v.as_str())
            .unwrap_or("1");
        let full_url = if !token.is_empty() && !raw_url.contains("token=") {
            let sep = if raw_url.contains('?') { '&' } else { '?' };
            format!("{}{}token={}&idx={}", raw_url, sep, token, enc_idx)
        } else {
            raw_url
        };

        let mtype = media_item
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let vid = is_video || mtype == "6";
        let key_str = if vid {
            media_item
                .get("enc_key")
                .or_else(|| media_item.get("url_key"))
                .and_then(|v| v.as_str())
        } else {
            media_item
                .get("url_key")
                .or_else(|| media_item.get("enc_key"))
                .and_then(|v| v.as_str())
        }
        .unwrap_or("0");
        let seed_val = key_str.parse::<u64>().unwrap_or(0);
        let md5_str = media_item
            .get("md5")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        (full_url, seed_val, vid, md5_str)
    } else {
        let raw_url = url.ok_or_else(|| anyhow::anyhow!("请提供 --tid 或 --url"))?;
        let seed_val = key
            .as_deref()
            .unwrap_or("0")
            .trim()
            .parse::<u64>()
            .context("--key 必须是无符号整数")?;
        (raw_url, seed_val, is_video, String::new())
    };

    let download_url = download_url.trim().to_string();
    validate_sns_media_url(&download_url)?;

    let output_path2 = output_path.clone();
    let report = tokio::task::spawn_blocking(move || -> Result<Value> {
        let out = std::process::Command::new("curl")
            .args([
                "-fsSL",
                "--proto",
                "=http,https",
                "--proto-redir",
                "=http,https",
                "--max-time",
                "60",
                "-A",
                "MicroMessenger Client",
                "--",
                &download_url,
            ])
            .output()
            .context("调用 curl 下载失败")?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            anyhow::bail!("下载朋友圈媒体失败 ({}): {}", out.status, err.trim());
        }
        let mut data = out.stdout;
        if seed != 0 {
            let limit = if video_mode {
                Some(crate::crypto::isaac64::SNS_VIDEO_ENCRYPT_LEN)
            } else {
                None
            };
            crate::crypto::isaac64::decrypt_sns_media_in_place(&mut data, seed, limit);
        }
        std::fs::write(&output_path2, &data)
            .with_context(|| format!("写出文件失败：{}", output_path2.display()))?;
        let fmt = detect_sns_media_format(&data);
        let actual_md5 = format!("{:x}", md5::compute(&data));
        let md5_out = if expected_md5.is_empty() {
            actual_md5.clone()
        } else {
            expected_md5
        };
        Ok(json!({
            "kind": if video_mode { "video" } else { "image" },
            "tid": tid,
            "index": index,
            "encrypted": seed != 0,
            "format": fmt,
            "output": output_path2.display().to_string(),
            "output_size": data.len(),
            "md5": md5_out,
            "actual_md5": actual_md5,
        }))
    })
    .await??;

    Ok(report)
}

/// 解析 `kinds` 参数到 `(AttachmentKind, lo32_local_type)` 列表。
/// 支持 image / video / file / voice / all。
fn parse_attachment_kinds(
    kinds: Option<&[String]>,
) -> Result<Vec<(crate::attachment::AttachmentKind, i64)>> {
    use crate::attachment::AttachmentKind;
    let raw = kinds.unwrap_or(&[]);
    if raw.is_empty() {
        return Ok(vec![(AttachmentKind::Image, 3)]);
    }
    let mut out: Vec<(AttachmentKind, i64)> = Vec::with_capacity(raw.len());
    let mut seen = HashSet::<&'static str>::new();
    for k in raw {
        let lower = k.to_ascii_lowercase();
        if lower == "all" {
            for (kind, code) in [
                (AttachmentKind::Image, 3),
                (AttachmentKind::Video, 43),
                (AttachmentKind::File, 49),
                (AttachmentKind::Voice, 34),
            ] {
                if seen.insert(kind.as_str()) {
                    out.push((kind, code));
                }
            }
            continue;
        }
        let (kind, t): (AttachmentKind, i64) = match lower.as_str() {
            "image" | "img" => (AttachmentKind::Image, 3),
            "voice" | "audio" => (AttachmentKind::Voice, 34),
            "video" => (AttachmentKind::Video, 43),
            "file" | "doc" => (AttachmentKind::File, 49),
            other => anyhow::bail!(
                "未知附件类型：{}（支持 image, video, file, voice, all）",
                other
            ),
        };
        if seen.insert(kind.as_str()) {
            out.push((kind, t));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod biz_tests {
    use super::*;

    #[test]
    fn extract_cdata_normal() {
        let xml = "<title><![CDATA[TencentResearch]]></title>";
        assert_eq!(extract_cdata(xml, "title"), Some("TencentResearch".into()));
    }

    #[test]
    fn extract_cdata_empty() {
        let xml = "<cover><![CDATA[]]></cover>";
        assert_eq!(extract_cdata(xml, "cover"), None);
    }

    #[test]
    fn extract_cdata_url() {
        let xml = "<url><![CDATA[http://mp.weixin.qq.com/s?__biz=abc&mid=123]]></url>";
        let result = extract_cdata(xml, "url");
        assert!(result.is_some());
        let url = result.unwrap();
        assert!(url.starts_with("http://mp.weixin.qq.com"));
        assert!(!url.contains("CDATA"));
    }

    #[test]
    fn extract_cdata_no_cdata_wrapper() {
        let xml = "<pub_time>1700000000</pub_time>";
        assert_eq!(extract_cdata(xml, "pub_time"), Some("1700000000".into()));
    }

    #[test]
    fn parse_biz_xml_items_single_article() {
        let xml = r#"<msg><appmsg><mmreader><category><item>
            <title><![CDATA[Test Article Title]]></title>
            <url><![CDATA[http://mp.weixin.qq.com/s?test=1]]></url>
            <digest><![CDATA[Test Digest]]></digest>
            <cover><![CDATA[https://example.com/cover.jpg]]></cover>
            <pub_time>1700000000</pub_time>
        </item></category></mmreader></appmsg></msg>"#;

        let items = parse_biz_xml_items(1699999999, "gh_test123", xml);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].title, "Test Article Title");
        assert_eq!(items[0].url, "http://mp.weixin.qq.com/s?test=1");
        assert_eq!(items[0].digest, "Test Digest");
        assert_eq!(items[0].pub_time, 1700000000);
        assert_eq!(items[0].account_username, "gh_test123");
    }

    #[test]
    fn parse_biz_xml_items_skips_no_url() {
        let xml = r#"<msg><mmreader><category><item>
            <title><![CDATA[Has Title No URL]]></title>
            <url><![CDATA[]]></url>
            <pub_time>1700000001</pub_time>
        </item></category></mmreader></msg>"#;
        let items = parse_biz_xml_items(1700000001, "gh_test", xml);
        assert_eq!(items.len(), 0);
    }

    #[test]
    fn parse_biz_xml_items_multi_article() {
        let xml = r#"<msg><mmreader><category>
        <item>
            <title><![CDATA[Article 1]]></title>
            <url><![CDATA[http://mp.weixin.qq.com/s?a=1]]></url>
            <pub_time>1700000010</pub_time>
        </item>
        <item>
            <title><![CDATA[Article 2]]></title>
            <url><![CDATA[http://mp.weixin.qq.com/s?a=2]]></url>
            <pub_time>1700000020</pub_time>
        </item>
        </category></mmreader></msg>"#;
        let items = parse_biz_xml_items(1700000000, "gh_multi", xml);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].title, "Article 1");
        assert_eq!(items[1].title, "Article 2");
    }

    #[test]
    fn parse_biz_xml_items_pub_time_fallback() {
        // When pub_time is missing, should fall back to recv_time
        let xml = r#"<item>
            <title><![CDATA[No PubTime]]></title>
            <url><![CDATA[http://mp.weixin.qq.com/s?x=1]]></url>
        </item>"#;
        let items = parse_biz_xml_items(1700000099, "gh_fallback", xml);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].pub_time, 1700000099); // falls back to recv_time
    }
}

#[cfg(test)]
mod group_nickname_tests {
    use super::*;

    fn varint(mut value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut byte = (value & 0x7f) as u8;
            value >>= 7;
            if value != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if value == 0 {
                return out;
            }
        }
    }

    fn len_field(field_no: u64, bytes: &[u8]) -> Vec<u8> {
        let mut out = varint((field_no << 3) | 2);
        out.extend(varint(bytes.len() as u64));
        out.extend(bytes);
        out
    }

    fn string_field(field_no: u64, value: &str) -> Vec<u8> {
        len_field(field_no, value.as_bytes())
    }

    fn member_chunk(username: &str, group_nickname: &str) -> Vec<u8> {
        let mut member = Vec::new();
        member.extend(string_field(1, username));
        member.extend(string_field(2, group_nickname));
        len_field(1, &member)
    }

    #[test]
    fn parses_group_nickname_member_chunks() {
        let mut ext_buffer = Vec::new();
        ext_buffer.extend(member_chunk("wxid_alice", "Alice In Group"));
        ext_buffer.extend(member_chunk("bob_123456", "Bob Card"));

        let nicknames = parse_group_nickname_map(&ext_buffer, None);

        assert_eq!(
            nicknames.get("wxid_alice").map(String::as_str),
            Some("Alice In Group")
        );
        assert_eq!(
            nicknames.get("bob_123456").map(String::as_str),
            Some("Bob Card")
        );
    }

    #[test]
    fn target_filter_anchors_member_username_choice() {
        let mut member = Vec::new();
        member.extend(string_field(3, "candidate_name"));
        member.extend(string_field(4, "wxid_target"));
        member.extend(string_field(2, "Target Card"));
        let ext_buffer = len_field(1, &member);
        let targets = HashSet::from(["wxid_target".to_string()]);

        let nicknames = parse_group_nickname_map(&ext_buffer, Some(&targets));

        assert_eq!(
            nicknames.get("wxid_target").map(String::as_str),
            Some("Target Card")
        );
        assert!(!nicknames.contains_key("candidate_name"));
    }

    #[test]
    fn ignores_non_card_string_fields_as_group_nicknames() {
        let mut ext_buffer = Vec::new();

        let mut member_without_card = Vec::new();
        member_without_card.extend(string_field(1, "wxid_alice"));
        member_without_card.extend(string_field(4, "owner_or_inviter"));
        ext_buffer.extend(len_field(1, &member_without_card));

        let mut member_with_card = Vec::new();
        member_with_card.extend(string_field(1, "wxid_bob"));
        member_with_card.extend(string_field(2, "Bob In Group"));
        member_with_card.extend(string_field(4, "owner_or_inviter"));
        ext_buffer.extend(len_field(1, &member_with_card));

        let nicknames = parse_group_nickname_map(&ext_buffer, None);

        assert!(!nicknames.contains_key("wxid_alice"));
        assert_eq!(
            nicknames.get("wxid_bob").map(String::as_str),
            Some("Bob In Group")
        );
    }

    #[test]
    fn group_top_senders_keeps_duplicate_display_names_separate() {
        let sender_counts =
            HashMap::from([("wxid_alice".to_string(), 7), ("wxid_bob".to_string(), 3)]);
        let names = HashMap::from([
            ("wxid_alice".to_string(), "Alice Contact".to_string()),
            ("wxid_bob".to_string(), "Bob Contact".to_string()),
        ]);
        let group_nicknames = HashMap::from([
            ("wxid_alice".to_string(), "同名".to_string()),
            ("wxid_bob".to_string(), "同名".to_string()),
        ]);

        let top = group_top_senders(&sender_counts, &names, &group_nicknames, 10);

        assert_eq!(top.len(), 2);
        assert_eq!(top[0]["sender"].as_str(), Some("同名"));
        assert_eq!(top[0]["sender_username"].as_str(), Some("wxid_alice"));
        assert_eq!(
            top[0]["sender_contact_display"].as_str(),
            Some("Alice Contact")
        );
        assert_eq!(top[0]["sender_group_nickname"].as_str(), Some("同名"));
        assert_eq!(top[0]["count"].as_i64(), Some(7));
        assert_eq!(top[1]["sender"].as_str(), Some("同名"));
        assert_eq!(top[1]["sender_username"].as_str(), Some("wxid_bob"));
        assert_eq!(
            top[1]["sender_contact_display"].as_str(),
            Some("Bob Contact")
        );
        assert_eq!(top[1]["sender_group_nickname"].as_str(), Some("同名"));
        assert_eq!(top[1]["count"].as_i64(), Some(3));
    }
}

#[cfg(test)]
mod sns_tests {
    use super::*;

    fn make_post_xml(
        create_time: &str,
        desc: &str,
        username_tag: Option<&str>,
        media: usize,
        location: Option<&str>,
    ) -> String {
        let username = username_tag
            .map(|u| format!("<username>{}</username>", u))
            .unwrap_or_default();
        let media_tags = "<media><type>2</type></media>".repeat(media);
        let content_object = if media > 0 {
            format!(
                "<ContentObject><mediaList>{}</mediaList></ContentObject>",
                media_tags
            )
        } else {
            String::new()
        };
        let loc = location
            .map(|p| format!(r#"<location poiName="{}" longitude="0" latitude="0" />"#, p))
            .unwrap_or_default();
        format!(
            "<TimelineObject>{}<createTime>{}</createTime><contentDesc>{}</contentDesc>{}{}</TimelineObject>",
            username, create_time, desc, content_object, loc
        )
    }

    #[test]
    fn parse_uses_user_name_column_when_present() {
        let xml = make_post_xml("1700000000", "hello", Some("wxid_xml"), 0, None);
        let p = parse_post_xml(1, "wxid_column", &xml);
        assert_eq!(p.author_username, "wxid_column");
        assert_eq!(p.create_time, 1700000000);
        assert_eq!(p.content, "hello");
        assert_eq!(p.media.len(), 0);
        assert_eq!(p.location, "");
    }

    #[test]
    fn parse_falls_back_to_xml_username_when_column_empty() {
        let xml = make_post_xml("1700000001", "world", Some("wxid_xml_only"), 0, None);
        let p = parse_post_xml(2, "", &xml);
        assert_eq!(p.author_username, "wxid_xml_only");
    }

    #[test]
    fn parse_handles_missing_create_time() {
        let xml = "<TimelineObject><contentDesc>x</contentDesc></TimelineObject>";
        let p = parse_post_xml(3, "wxid", xml);
        assert_eq!(p.create_time, 0);
        assert_eq!(p.content, "x");
    }

    #[test]
    fn parse_counts_media_and_extracts_location() {
        let xml = make_post_xml("1700000002", "post", None, 3, Some("Wuxi"));
        let p = parse_post_xml(4, "wxid", &xml);
        assert_eq!(p.media.len(), 3);
        assert_eq!(p.location, "Wuxi");
    }

    #[test]
    fn parse_when_both_column_and_xml_username_empty_returns_empty_author() {
        let xml = "<TimelineObject><createTime>1700000003</createTime><contentDesc>orphan</contentDesc></TimelineObject>";
        let p = parse_post_xml(5, "", xml);
        assert_eq!(p.author_username, "");
    }

    #[test]
    fn parse_decodes_xml_entities_in_content() {
        // 单 DOM 解析的副作用：roxmltree 自动把 &lt; / &amp; / &quot; 等还原成原字符；
        // 旧版 extract_xml_text 字符串扫描不解码，会把 "&lt;world&gt;" 原样输出。
        // 新版语义对下游更正确（拿到的就是用户真实内容），把这个行为锁进测试。
        let xml = "<TimelineObject><contentDesc>Hello &lt;world&gt; &amp; friends</contentDesc></TimelineObject>";
        let p = parse_post_xml(6, "wxid", xml);
        assert_eq!(p.content, "Hello <world> & friends");
    }

    #[test]
    fn parse_malformed_xml_falls_back_to_string_fields_when_column_present() {
        let xml = "<TimelineObject><createTime>1700000007</createTime><contentDesc>A &amp; B</contentDesc><location poiName=\"Wuxi &amp; Lake\" /><not valid xml";
        let p = parse_post_xml(7, "wxid_fallback", xml);
        assert_eq!(p.create_time, 1700000007);
        assert_eq!(p.content, "A & B");
        assert_eq!(p.author_username, "wxid_fallback");
        assert!(p.media.is_empty());
        assert_eq!(p.location, "Wuxi & Lake");
    }

    #[test]
    fn parse_malformed_xml_can_still_use_xml_username_when_column_empty() {
        let xml = "<TimelineObject><createTime>1700000008</createTime><contentDesc>broken</contentDesc><username>wxid_xml_only</username><not valid xml";
        let p = parse_post_xml(8, "", xml);
        assert_eq!(p.create_time, 1700000008);
        assert_eq!(p.content, "broken");
        assert_eq!(p.author_username, "wxid_xml_only");
        assert!(p.media.is_empty());
    }

    #[test]
    fn parse_without_timeline_object_falls_back_to_string_fields() {
        let xml = "<SnsDataItem><createTime>1700000009</createTime><contentDesc>still here</contentDesc><username>wxid_outer</username></SnsDataItem>";
        let p = parse_post_xml(9, "", xml);
        assert_eq!(p.create_time, 1700000009);
        assert_eq!(p.content, "still here");
        assert_eq!(p.author_username, "wxid_outer");
        assert!(p.media.is_empty());
    }

    #[test]
    fn escape_like_pattern_escapes_backslash_first() {
        // 反斜杠必须在 % / _ 之前转义；否则后面塞进去的 \% / \_ 会被再次双转义吃掉
        assert_eq!(escape_like_pattern("a\\b"), "a\\\\b");
        assert_eq!(escape_like_pattern("100%"), "100\\%");
        assert_eq!(escape_like_pattern("foo_bar"), "foo\\_bar");
    }

    #[test]
    fn escape_like_pattern_combined() {
        // \%_ 三个元字符同时出现
        let escaped = escape_like_pattern("a\\b%c_d");
        assert_eq!(escaped, "a\\\\b\\%c\\_d");
    }

    #[test]
    fn escape_like_pattern_no_special_chars_unchanged() {
        assert_eq!(escape_like_pattern("hello world"), "hello world");
        assert_eq!(escape_like_pattern("中文关键词"), "中文关键词");
        assert_eq!(escape_like_pattern(""), "");
    }

    #[test]
    fn extract_appmsg_url_unescapes_html_entities() {
        let xml = concat!(
            "<appmsg>",
            "<type>5</type>",
            "<url>https://mp.weixin.qq.com/s?__biz=MzI4&amp;mid=2247&amp;idx=1</url>",
            "</appmsg>"
        );
        assert_eq!(
            extract_appmsg_url(xml).as_deref(),
            Some("https://mp.weixin.qq.com/s?__biz=MzI4&mid=2247&idx=1")
        );
    }

    #[test]
    fn extract_appmsg_url_strips_group_prefix_and_cdata() {
        let xml = concat!(
            "wxid_sender:\n",
            "<appmsg>",
            "<type>5</type>",
            "<url><![CDATA[https://example.com/x?a=1&b=2]]></url>",
            "</appmsg>"
        );
        assert_eq!(
            extract_appmsg_url(xml).as_deref(),
            Some("https://example.com/x?a=1&b=2")
        );
    }

    #[test]
    fn extract_appmsg_url_falls_back_to_url1() {
        let xml = concat!(
            "<appmsg>",
            "<type>5</type>",
            "<url1>https://example.com/fallback</url1>",
            "</appmsg>"
        );
        assert_eq!(
            extract_appmsg_url(xml).as_deref(),
            Some("https://example.com/fallback")
        );
    }

    #[test]
    fn extract_appmsg_url_ignores_non_http_values() {
        let xml = concat!(
            "<appmsg>",
            "<type>5</type>",
            "<url>weixin://bizmsgmenu?msgmenucontent=foo</url>",
            "</appmsg>"
        );
        assert_eq!(extract_appmsg_url(xml), None);
    }

    #[test]
    fn extract_appmsg_url_ignores_refermsg() {
        let xml = concat!(
            "<appmsg>",
            "<type>57</type>",
            "<url>https://example.com/nested</url>",
            "</appmsg>"
        );
        assert_eq!(extract_appmsg_url(xml), None);
    }

    #[test]
    fn extract_favorite_url_reads_link_tag() {
        let xml = concat!(
            "<favitem>",
            "<type>5</type>",
            "<link><![CDATA[https://mp.weixin.qq.com/s?__biz=foo&mid=1]]></link>",
            "</favitem>"
        );
        assert_eq!(
            extract_favorite_url(xml).as_deref(),
            Some("https://mp.weixin.qq.com/s?__biz=foo&mid=1")
        );
    }

    #[test]
    fn extract_favorite_url_ignores_non_http_values() {
        let xml = concat!(
            "<favitem>",
            "<type>5</type>",
            "<link>weixin://favorites/item/1</link>",
            "</favitem>"
        );
        assert_eq!(extract_favorite_url(xml), None);
    }

    fn media_object(value: &Value) -> &serde_json::Map<String, Value> {
        value.as_object().expect("media entry should be an object")
    }

    #[test]
    fn single_image_media() {
        let xml = r#"
<SnsDataItem>
  <TimelineObject>
    <ContentObject>
      <mediaList>
        <media>
          <type>2</type>
          <url enc_idx="1" key="placeholder-key" token="placeholder-token" md5="placeholder-md5">https://szmmsns.qpic.cn/&lt;redacted&gt;/image.jpg</url>
          <thumb enc_idx="0" key="placeholder-thumb-key" token="placeholder-thumb-token">https://szmmsns.qpic.cn/&lt;redacted&gt;/thumb.jpg</thumb>
          <size width="1440" height="1080" totalSize="123456" />
        </media>
      </mediaList>
    </ContentObject>
  </TimelineObject>
</SnsDataItem>
        "#;

        let media = parse_post_media(xml);
        assert_eq!(media.len(), 1);

        let item = media_object(&media[0]);
        assert_eq!(item.get("type").and_then(Value::as_str), Some("2"));
        assert_eq!(
            item.get("url").and_then(Value::as_str),
            Some("https://szmmsns.qpic.cn/<redacted>/image.jpg")
        );
        assert_eq!(
            item.get("thumb").and_then(Value::as_str),
            Some("https://szmmsns.qpic.cn/<redacted>/thumb.jpg")
        );
        assert_eq!(item.get("url_enc_idx").and_then(Value::as_str), Some("1"));
        assert_eq!(
            item.get("url_key").and_then(Value::as_str),
            Some("placeholder-key")
        );
        assert_eq!(
            item.get("url_token").and_then(Value::as_str),
            Some("placeholder-token")
        );
        assert_eq!(
            item.get("md5").and_then(Value::as_str),
            Some("placeholder-md5")
        );
        assert_eq!(item.get("width").and_then(Value::as_i64), Some(1440));
        assert_eq!(item.get("height").and_then(Value::as_i64), Some(1080));
        assert_eq!(item.get("total_size").and_then(Value::as_i64), Some(123456));
    }

    #[test]
    fn three_images_media() {
        let xml = r#"
<SnsDataItem>
  <TimelineObject>
    <ContentObject>
      <mediaList>
        <media>
          <type>2</type>
          <sub_type>10</sub_type>
          <url enc_idx="1" key="placeholder-key-1" token="placeholder-token-1">https://szmmsns.qpic.cn/&lt;redacted&gt;/image-1.jpg</url>
          <thumb>https://szmmsns.qpic.cn/&lt;redacted&gt;/thumb-1.jpg</thumb>
          <size width="100" height="200" totalSize="111" />
        </media>
        <media>
          <type>2</type>
          <sub_type>11</sub_type>
          <url enc_idx="0" key="placeholder-key-2" token="placeholder-token-2">https://szmmsns.qpic.cn/&lt;redacted&gt;/image-2.jpg</url>
          <thumb>https://szmmsns.qpic.cn/&lt;redacted&gt;/thumb-2.jpg</thumb>
          <size width="300" height="400" totalSize="222" />
        </media>
        <media>
          <type>6</type>
          <url>https://szmmsns.qpic.cn/&lt;redacted&gt;/image-3.jpg</url>
          <thumb enc_idx="1" key="placeholder-thumb-key-3" token="placeholder-thumb-token-3">https://szmmsns.qpic.cn/&lt;redacted&gt;/thumb-3.jpg</thumb>
          <size width="500" height="600" totalSize="333" />
        </media>
      </mediaList>
    </ContentObject>
  </TimelineObject>
</SnsDataItem>
        "#;

        let media = parse_post_media(xml);
        assert_eq!(media.len(), 3);

        let first = media_object(&media[0]);
        assert_eq!(first.get("sub_type").and_then(Value::as_str), Some("10"));
        assert_eq!(
            first.get("url_key").and_then(Value::as_str),
            Some("placeholder-key-1")
        );

        let second = media_object(&media[1]);
        assert_eq!(second.get("sub_type").and_then(Value::as_str), Some("11"));
        assert_eq!(second.get("width").and_then(Value::as_i64), Some(300));

        let third = media_object(&media[2]);
        assert_eq!(third.get("type").and_then(Value::as_str), Some("6"));
        assert_eq!(
            third.get("thumb_key").and_then(Value::as_str),
            Some("placeholder-thumb-key-3")
        );
    }

    #[test]
    fn video_media() {
        let xml = r#"
<SnsDataItem>
  <TimelineObject>
    <ContentObject>
      <mediaList>
        <media>
          <type>15</type>
          <url enc_idx="1" key="placeholder-video-key" token="placeholder-video-token">https://szmmsns.qpic.cn/&lt;redacted&gt;/video.mp4</url>
          <thumb>https://szmmsns.qpic.cn/&lt;redacted&gt;/video-thumb.jpg</thumb>
          <size width="720" height="1280" />
          <videomd5>&lt;placeholder-video-md5&gt;</videomd5>
          <videoDuration>37</videoDuration>
        </media>
      </mediaList>
    </ContentObject>
  </TimelineObject>
</SnsDataItem>
        "#;

        let media = parse_post_media(xml);
        assert_eq!(media.len(), 1);

        let item = media_object(&media[0]);
        assert_eq!(
            item.get("video_md5").and_then(Value::as_str),
            Some("<placeholder-video-md5>")
        );
        assert_eq!(item.get("video_duration").and_then(Value::as_i64), Some(37));
        assert!(!item.contains_key("total_size"));
    }

    #[test]
    fn text_only_post() {
        let without_media_list = r#"
<SnsDataItem>
  <TimelineObject>
    <ContentObject>
      <type>1</type>
    </ContentObject>
  </TimelineObject>
</SnsDataItem>
        "#;
        let empty_media_list = r#"
<SnsDataItem>
  <TimelineObject>
    <ContentObject>
      <mediaList />
    </ContentObject>
  </TimelineObject>
</SnsDataItem>
        "#;

        assert!(parse_post_media(without_media_list).is_empty());
        assert!(parse_post_media(empty_media_list).is_empty());
    }

    #[test]
    fn malformed_xml() {
        let xml = r#"
<SnsDataItem>
  <TimelineObject>
    <ContentObject>
      <mediaList>
        <media>
          <type>2</type>
      </mediaList>
    </ContentObject>
  </TimelineObject>
</SnsDataItem>
        "#;

        assert!(parse_post_media(xml).is_empty());
    }

    #[test]
    fn size_without_total_size_omits_total_size_key() {
        let xml = r#"
<SnsDataItem>
  <TimelineObject>
    <ContentObject>
      <mediaList>
        <media>
          <type>2</type>
          <size width="640" height="480" />
        </media>
      </mediaList>
    </ContentObject>
  </TimelineObject>
</SnsDataItem>
        "#;

        let media = parse_post_media(xml);
        assert_eq!(media.len(), 1);
        let item = media_object(&media[0]);
        assert_eq!(item.get("width").and_then(Value::as_i64), Some(640));
        assert_eq!(item.get("height").and_then(Value::as_i64), Some(480));
        assert!(!item.contains_key("total_size"));
    }

    #[test]
    fn sns_post_parses_article_and_video_enc_key() {
        let xml = r#"<SnsDataItem><TimelineObject>
          <id>1</id><username>wxid_u</username><createTime>1796745160</createTime>
          <contentDesc>配文</contentDesc>
          <publicUserName>gh_abc</publicUserName>
          <sourceNickName>某公众号</sourceNickName>
          <ContentObject>
            <title>文章标题</title>
            <description>摘要</description>
            <contentUrl>https://mp.weixin.qq.com/s/test</contentUrl>
            <type>3</type>
            <mediaList><media>
              <type>6</type>
              <url md5="deadbeef">http://shzjwxsns.video.qq.com/102/20202/snsvideodownload?encfilekey=abc</url>
              <enc key="1949994344">1</enc>
            </media></mediaList>
          </ContentObject>
        </TimelineObject></SnsDataItem>"#;
        let p = parse_post_xml(1, "wxid_u", xml);
        assert_eq!(p.content_type.as_deref(), Some("3"));
        assert_eq!(p.article.as_ref().unwrap()["account_name"], "某公众号");
        assert_eq!(p.article.as_ref().unwrap()["account_username"], "gh_abc");
        assert_eq!(
            p.article.as_ref().unwrap()["url"],
            "https://mp.weixin.qq.com/s/test"
        );
        assert_eq!(p.media[0]["enc_key"], "1949994344");
    }

    #[test]
    fn sns_media_url_validation_restricts_to_http_https() {
        assert!(validate_sns_media_url("https://szmmsns.qpic.cn/test.jpg").is_ok());
        assert!(validate_sns_media_url("http://shzjwxsns.video.qq.com/v").is_ok());
        assert!(validate_sns_media_url("file:///etc/passwd").is_err());
        assert!(validate_sns_media_url("--output=/tmp/pwn").is_err());
        assert!(validate_sns_media_url("https://example.com/a b").is_err());
    }

    #[test]
    fn sns_media_format_detection_covers_common_headers() {
        assert_eq!(detect_sns_media_format(b"\xff\xd8\xff\xe0"), "jpg");
        assert_eq!(detect_sns_media_format(b"\x89PNG\r\n\x1a\n"), "png");
        assert_eq!(detect_sns_media_format(b"GIF89a"), "gif");
        assert_eq!(detect_sns_media_format(b"RIFF\x00\x00\x00\x00WEBP"), "webp");
        assert_eq!(detect_sns_media_format(b"\x00\x00\x00\x20ftypisom"), "mp4");
        assert_eq!(detect_sns_media_format(b"unknown"), "bin");
    }

    #[test]
    fn resolve_username_checked_rejects_ambiguous_fuzzy_matches() {
        let names = Names {
            map: HashMap::from([
                ("wxid_ding".into(), "丁文杰".into()),
                ("wxid_hust".into(), "华科 文杰".into()),
                ("wxid_unique".into(), "张三".into()),
            ]),
            md5_to_uname: HashMap::new(),
            msg_db_keys: Vec::new(),
            biz_msg_db_keys: Vec::new(),
            verify_flags: HashMap::new(),
        };

        // 模糊命中多个联系人必须返回 Ambiguous，绝不静默挑名字最短的
        match resolve_username_checked("文杰", &names) {
            ResolveOutcome::Ambiguous(cands) => {
                assert_eq!(cands.len(), 2);
                assert!(cands.iter().any(|(u, _)| u == "wxid_ding"));
                assert!(cands.iter().any(|(u, _)| u == "wxid_hust"));
            }
            other => panic!("expected Ambiguous, got {other:?}"),
        }

        // 精确显示名唯一命中
        assert_eq!(
            resolve_username_checked("丁文杰", &names),
            ResolveOutcome::Matched("wxid_ding".into())
        );
        // 精确 wxid 直接命中
        assert_eq!(
            resolve_username_checked("wxid_hust", &names),
            ResolveOutcome::Matched("wxid_hust".into())
        );
        // 唯一模糊命中
        assert_eq!(
            resolve_username_checked("张", &names),
            ResolveOutcome::Matched("wxid_unique".into())
        );
    }

    #[test]
    fn resolve_message_sender_identifies_self_and_peer_in_private_and_group() {
        let id2u = HashMap::from([
            (1_i64, "wxid_me".to_string()),
            (2_i64, "wxid_peer".to_string()),
        ]);

        // 1:1 私聊：对方消息
        assert_eq!(
            resolve_message_sender(2, "hi", false, "wxid_peer", "wxid_me", &id2u),
            ("wxid_peer".to_string(), false)
        );
        // 1:1 私聊：本人消息（Name2Id 有本人）
        assert_eq!(
            resolve_message_sender(1, "hello", false, "wxid_peer", "wxid_me", &id2u),
            ("wxid_me".to_string(), true)
        );
        // 1:1 私聊：real_sender_id=0（未在 Name2Id）归为本人
        assert_eq!(
            resolve_message_sender(0, "self", false, "wxid_peer", "wxid_me", &id2u),
            ("wxid_me".to_string(), true)
        );
        // 群聊：本人消息
        assert_eq!(
            resolve_message_sender(1, "group self", true, "123@chatroom", "wxid_me", &id2u),
            ("wxid_me".to_string(), true)
        );
        // 群聊：他人消息
        assert_eq!(
            resolve_message_sender(2, "wxid_peer:\nhi", true, "123@chatroom", "wxid_me", &id2u),
            ("wxid_peer".to_string(), false)
        );
    }

    #[test]
    fn location_quote_file_link_and_raw_xml_truncation_work() {
        // 1) 位置消息（type 48）
        let loc_xml = r#"<msg><location x="23.135308" y="113.341234" scale="15" label="广州市天河区中山大道西" poiname="岗顶1站广场" /></msg>"#;
        let loc_text = fmt_content(1, 48, loc_xml, false);
        assert_eq!(loc_text, "[位置] 岗顶1站广场 (广州市天河区中山大道西)");
        let mut loc_msg = json!({});
        attach_type_fields(&mut loc_msg, 48, loc_xml);
        assert_eq!(loc_msg["location"]["poi_name"], "岗顶1站广场");
        assert_eq!(loc_msg["location"]["label"], "广州市天河区中山大道西");
        assert_eq!(loc_msg["location"]["lat"], 23.135308);
        assert_eq!(loc_msg["location"]["lng"], 113.341234);

        // 2) 引用消息（type 49, subtype 57）
        let quote_xml = r#"<msg><appmsg><title>收到</title><type>57</type><refermsg><displayname>肖博文</displayname><content>明早10点开会</content></refermsg></appmsg></msg>"#;
        let mut quote_msg = json!({});
        attach_type_fields(&mut quote_msg, 49, quote_xml);
        assert_eq!(quote_msg["quote"]["sender"], "肖博文");
        assert_eq!(quote_msg["quote"]["content"], "明早10点开会");

        // 3) 文件（subtype 6）与链接（subtype 5）
        let file_xml = r#"<msg><appmsg><title>report.pdf</title><type>6</type><appattach><totallen>2048</totallen><fileext>pdf</fileext></appattach></appmsg></msg>"#;
        let mut file_msg = json!({});
        attach_type_fields(&mut file_msg, 49, file_xml);
        assert_eq!(file_msg["file"]["title"], "report.pdf");
        assert_eq!(file_msg["file"]["size"], 2048);
        assert_eq!(file_msg["file"]["ext"], "pdf");

        let link_xml = r#"<msg><appmsg><title>GitHub</title><des>Open source</des><type>5</type><url>https://github.com/jackwener/wx-cli-again</url></appmsg></msg>"#;
        let mut link_msg = json!({});
        attach_type_fields(&mut link_msg, 49, link_xml);
        assert_eq!(link_msg["link"]["title"], "GitHub");
        assert_eq!(
            link_msg["link"]["url"],
            "https://github.com/jackwener/wx-cli-again"
        );

        // 4) 未识别超长裸 XML 自动截断，普通长文本不截断
        let long_xml = format!("<msg><unknown>{}</unknown></msg>", "x".repeat(1500));
        let (cut_xml, is_trunc) = truncate_raw_xml_if_needed(long_xml);
        assert!(is_trunc);
        assert!(cut_xml.ends_with('…'));
        assert!(cut_xml.chars().count() <= 1001);

        let long_plain = "普通长文本".repeat(300);
        let (kept_plain, plain_trunc) = truncate_raw_xml_if_needed(long_plain.clone());
        assert!(!plain_trunc);
        assert_eq!(kept_plain, long_plain);
    }

    #[test]
    fn voice_transcript_in_packed_info_data_works_in_history_and_search() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE Name2Id (rowid INTEGER PRIMARY KEY, user_name TEXT);
             INSERT INTO Name2Id (rowid, user_name) VALUES (1, 'wxid_alice');
             CREATE TABLE Msg_test (
                 local_id INTEGER,
                 local_type INTEGER,
                 create_time INTEGER,
                 real_sender_id INTEGER,
                 message_content TEXT,
                 WCDB_CT_message_content INTEGER,
                 packed_info_data BLOB
             );",
        )
        .unwrap();

        // Build protobuf: field 1 = [0x00, 0x01] (tests NUL byte before field 5!), field 5 -> field 2 = UTF-8 transcript
        let transcript = "今晚七点一起吃火锅".as_bytes();
        let mut inner = vec![(2u8 << 3) | 2, transcript.len() as u8];
        inner.extend_from_slice(transcript);
        let mut packed = vec![
            (1u8 << 3) | 2,
            2,
            0x00,
            0x01,
            (5u8 << 3) | 2,
            inner.len() as u8,
        ];
        packed.extend_from_slice(&inner);

        conn.execute(
            "INSERT INTO Msg_test VALUES (10, 34, 1735500000, 1, '<msg><voicemsg voicelength=\"8200\"/></msg>', 0, ?1)",
            rusqlite::params![packed],
        )
        .unwrap();

        let mut names_map = HashMap::new();
        names_map.insert("wxid_alice".into(), "Alice".into());
        let gnick = HashMap::new();

        // 1) History query surfaces duration + transcript
        let hist = query_messages_conn_with_owner(
            &conn,
            "Msg_test",
            "wxid_alice",
            "wxid_me",
            false,
            &names_map,
            &gnick,
            None,
            None,
            None,
            None,
            None,
            10,
            0,
        )
        .unwrap();
        assert_eq!(hist.len(), 1);
        assert_eq!(hist[0]["voice_duration_sec"], 8);
        assert_eq!(hist[0]["voice_transcript"], "今晚七点一起吃火锅");
        assert_eq!(hist[0]["content"], "[语音 8s] 今晚七点一起吃火锅");

        // 2) Unfiltered search (`msg_type = None`) finds voice transcript even past 0x00 bytes
        let hits_all = search_in_table_with_owner(
            &conn,
            "Msg_test",
            "wxid_alice",
            "wxid_me",
            false,
            &names_map,
            &gnick,
            "火锅",
            None,
            None,
            None,
            10,
        )
        .unwrap();
        assert_eq!(hits_all.len(), 1);
        assert_eq!(hits_all[0]["voice_transcript"], "今晚七点一起吃火锅");

        // 3) `--type voice` search finds voice transcript too
        let hits_voice = search_in_table_with_owner(
            &conn,
            "Msg_test",
            "wxid_alice",
            "wxid_me",
            false,
            &names_map,
            &gnick,
            "火锅",
            None,
            None,
            Some(34),
            10,
        )
        .unwrap();
        assert_eq!(hits_voice.len(), 1);

        // 4) Non-matching keyword returns 0 hits
        let hits_miss = search_in_table_with_owner(
            &conn,
            "Msg_test",
            "wxid_alice",
            "wxid_me",
            false,
            &names_map,
            &gnick,
            "烤肉",
            None,
            None,
            None,
            10,
        )
        .unwrap();
        assert!(hits_miss.is_empty());
    }
}

#[cfg(test)]
mod composite_cursor_tests {
    use super::*;

    async fn setup_multi_chat_cache(
        tag: &str,
        chats: &[(&str, &str, i64, &[(i64, i64, &str)])],
    ) -> (DbCache, Names, std::path::PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "wx-cli-cursor-test-{}-{}-{:?}",
            tag,
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let db_dir = root.join("db_storage");
        let cache_dir = root.join("cache");
        std::fs::create_dir_all(db_dir.join("session")).unwrap();
        std::fs::create_dir_all(db_dir.join("message")).unwrap();
        std::fs::create_dir_all(&cache_dir).unwrap();

        let sess_rel = "session/session.db".to_string();
        let msg_rel = "message/message_0.db".to_string();
        let sess_src = db_dir.join(&sess_rel);
        let msg_src = db_dir.join(&msg_rel);
        std::fs::write(&sess_src, b"fake session").unwrap();
        std::fs::write(&msg_src, b"fake msg").unwrap();

        let sess_dec = cache_dir.join(format!("{:x}.db", md5::compute(sess_rel.as_bytes())));
        let msg_dec = cache_dir.join(format!("{:x}.db", md5::compute(msg_rel.as_bytes())));

        let mut names = Names {
            map: HashMap::new(),
            md5_to_uname: HashMap::new(),
            msg_db_keys: vec![msg_rel.clone()],
            biz_msg_db_keys: Vec::new(),
            verify_flags: HashMap::new(),
        };

        {
            let sconn = Connection::open(&sess_dec).unwrap();
            sconn
                .execute_batch(
                    "CREATE TABLE SessionTable (
                        username TEXT,
                        unread_count INTEGER DEFAULT 0,
                        summary TEXT DEFAULT '',
                        last_timestamp INTEGER DEFAULT 0,
                        last_msg_type INTEGER DEFAULT 1,
                        last_msg_sender TEXT DEFAULT '',
                        last_sender_display_name TEXT DEFAULT ''
                    );",
                )
                .unwrap();

            let mconn = Connection::open(&msg_dec).unwrap();
            for (uname, display, last_ts, rows) in chats {
                names
                    .map
                    .insert((*uname).to_string(), (*display).to_string());
                let hash = format!("{:x}", md5::compute(uname.as_bytes()));
                names
                    .md5_to_uname
                    .insert(hash.clone(), (*uname).to_string());
                sconn
                    .execute(
                        "INSERT INTO SessionTable (username, last_timestamp) VALUES (?1, ?2)",
                        rusqlite::params![uname, last_ts],
                    )
                    .unwrap();
                let tname = format!("Msg_{}", hash);
                mconn
                    .execute(
                        &format!(
                            "CREATE TABLE [{}] (
                                local_id INTEGER,
                                local_type INTEGER,
                                create_time INTEGER,
                                real_sender_id INTEGER,
                                message_content TEXT,
                                WCDB_CT_message_content INTEGER
                            )",
                            tname
                        ),
                        [],
                    )
                    .unwrap();
                for (lid, ts, txt) in *rows {
                    mconn
                        .execute(
                            &format!("INSERT INTO [{}] VALUES (?1, 1, ?2, 0, ?3, 0)", tname),
                            rusqlite::params![lid, ts, txt],
                        )
                        .unwrap();
                }
            }
        }

        let mt_of = |p: &std::path::Path| -> u64 {
            std::fs::metadata(p)
                .unwrap()
                .modified()
                .unwrap()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos() as u64
        };
        let mtime_file = cache_dir.join("_mtimes.json");
        std::fs::write(
            &mtime_file,
            serde_json::json!({
                &sess_rel: { "db_mt": mt_of(&sess_src), "wal_mt": 0u64, "path": sess_dec.display().to_string() },
                &msg_rel: { "db_mt": mt_of(&msg_src), "wal_mt": 0u64, "path": msg_dec.display().to_string() },
            })
            .to_string(),
        )
        .unwrap();

        let mut all_keys = HashMap::new();
        all_keys.insert(sess_rel, "00".repeat(32));
        all_keys.insert(msg_rel, "00".repeat(32));
        let db = DbCache::with_dirs(db_dir, cache_dir, mtime_file, all_keys)
            .await
            .unwrap();
        (db, names, root)
    }

    #[tokio::test]
    async fn q_history_composite_cursor_preserves_same_second_messages() {
        let ts = 1_700_000_100_i64;
        let (db, names, root) = setup_multi_chat_cache(
            "history-same-sec",
            &[(
                "123@chatroom",
                "TestGroup",
                ts,
                &[
                    (4193, ts - 1, "older"),
                    (4194, ts, "same-sec-1"),
                    (4195, ts, "same-sec-2"),
                ],
            )],
        )
        .await;

        let p1 = q_history_with_cursors(
            &db,
            &names,
            "TestGroup",
            1,
            0,
            None,
            Some(ts),
            None,
            None,
            None,
            None,
            None,
            false,
            false,
        )
        .await
        .unwrap();
        assert_eq!(p1["messages"][0]["local_id"], 4195);
        assert_eq!(p1["has_more"], true);
        assert_eq!(p1["next_cursor"], format!("{}:4195", ts));

        let cur1 =
            crate::cli::history::parse_history_cursor(p1["next_cursor"].as_str().unwrap()).unwrap();
        let p2 = q_history_with_cursors(
            &db,
            &names,
            "TestGroup",
            1,
            0,
            None,
            Some(ts),
            Some(cur1.ts),
            cur1.local_id,
            None,
            None,
            None,
            false,
            false,
        )
        .await
        .unwrap();
        assert_eq!(p2["messages"][0]["local_id"], 4194);
        assert_eq!(p2["has_more"], true);
        assert_eq!(p2["next_cursor"], format!("{}:4194", ts));

        let cur2 =
            crate::cli::history::parse_history_cursor(p2["next_cursor"].as_str().unwrap()).unwrap();
        let p3 = q_history_with_cursors(
            &db,
            &names,
            "TestGroup",
            1,
            0,
            None,
            Some(ts),
            Some(cur2.ts),
            cur2.local_id,
            None,
            None,
            None,
            false,
            false,
        )
        .await
        .unwrap();
        assert_eq!(p3["messages"][0]["local_id"], 4193);
        assert_eq!(p3["has_more"], false);

        // Verify forward --before composite cursor from 4194 returns 4195
        let forward = q_history_with_cursors(
            &db,
            &names,
            "TestGroup",
            5,
            0,
            None,
            None,
            None,
            None,
            Some(cur2.ts),
            cur2.local_id,
            None,
            false,
            false,
        )
        .await
        .unwrap();
        assert_eq!(forward["count"], 1);
        assert_eq!(forward["messages"][0]["local_id"], 4195);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn q_timeline_composite_cursor_handles_cross_chat_local_id_collisions() {
        let ts = 1_700_000_200_i64;
        let (db, names, root) = setup_multi_chat_cache(
            "timeline-same-sec",
            &[
                (
                    "wxid_alice",
                    "Alice",
                    ts,
                    &[(10, ts, "alice-10"), (11, ts, "alice-11")],
                ),
                ("wxid_bob", "Bob", ts, &[(10, ts, "bob-10")]),
            ],
        )
        .await;

        let mut seen = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..3 {
            let parsed = cursor
                .as_deref()
                .map(|s| crate::cli::history::parse_timeline_cursor(s).unwrap());
            let page = q_timeline_with_cursor(
                &db,
                &names,
                1,
                0,
                None,
                None,
                parsed.as_ref().map(|c| c.ts),
                parsed.as_ref().and_then(|c| c.username.as_deref()),
                parsed.as_ref().and_then(|c| c.local_id),
                None,
                false,
                false,
            )
            .await
            .unwrap();
            assert_eq!(page["count"], 1);
            seen.push((
                page["messages"][0]["username"]
                    .as_str()
                    .unwrap()
                    .to_string(),
                page["messages"][0]["local_id"].as_i64().unwrap(),
            ));
            cursor = page["next_cursor"].as_str().map(str::to_string);
        }

        assert_eq!(
            seen,
            vec![
                ("wxid_bob".to_string(), 10),
                ("wxid_alice".to_string(), 11),
                ("wxid_alice".to_string(), 10),
            ]
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn q_new_messages_composite_cursor_preserves_truncated_same_second_messages() {
        let ts = 1_700_000_300_i64;
        let (db, names, root) = setup_multi_chat_cache(
            "new-msg-same-sec",
            &[(
                "123@chatroom",
                "TestGroup",
                ts,
                &[(4194, ts, "msg-1"), (4195, ts, "msg-2")],
            )],
        )
        .await;

        let init_state = HashMap::from([("123@chatroom".to_string(), ts - 1)]);
        let r1 = q_new_messages_with_cursors(&db, &names, Some(init_state), None, 1, false, false)
            .await
            .unwrap();
        assert_eq!(r1["count"], 1);
        assert_eq!(r1["messages"][0]["local_id"], 4194);

        let st1: HashMap<String, i64> = serde_json::from_value(r1["new_state"].clone()).unwrap();
        let cur1: HashMap<String, String> =
            serde_json::from_value(r1["new_cursors"].clone()).unwrap();

        let r2 = q_new_messages_with_cursors(&db, &names, Some(st1), Some(cur1), 1, false, false)
            .await
            .unwrap();
        assert_eq!(r2["count"], 1);
        assert_eq!(r2["messages"][0]["local_id"], 4195);

        let st2: HashMap<String, i64> = serde_json::from_value(r2["new_state"].clone()).unwrap();
        let cur2: HashMap<String, String> =
            serde_json::from_value(r2["new_cursors"].clone()).unwrap();

        let r3 = q_new_messages_with_cursors(&db, &names, Some(st2), Some(cur2), 1, false, false)
            .await
            .unwrap();
        assert_eq!(r3["count"], 0);

        let _ = std::fs::remove_dir_all(&root);
    }
}
