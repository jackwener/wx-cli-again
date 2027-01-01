//! Local CJK-capable FTS5 search index (`~/.wx-cli/search_index.db`).
//!
//! Uses a Unicode-scalar hex-gram FTS5 column (`u{:x} `) so stock bundled SQLite FTS5
//! delivers exact arbitrary 1–2 char CJK substring recall alongside ASCII/punctuation tokens
//! (`C++`, `PM2.5`, filenames, appmsg titles) in milliseconds across full chat history.

use anyhow::{Context, Result};
use chrono::{Local, TimeZone};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::config;
use crate::crypto::sqlcipher;

const SCHEMA_VERSION: i64 = 1;

pub fn index_db_path() -> PathBuf {
    config::cli_dir().join("search_index.db")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexStatus {
    pub path: String,
    pub exists: bool,
    pub schema_version: i64,
    pub indexed_messages: i64,
    pub indexed_shards: usize,
    pub total_known_shards: usize,
    pub stale_shards: Vec<String>,
    pub missing_shards: Vec<String>,
    pub db_size_bytes: u64,
    pub last_built_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexHit {
    pub chat: String,
    pub username: String,
    pub is_group: bool,
    pub local_id: i64,
    pub timestamp: i64,
    pub time: String,
    pub sender: String,
    pub type_code: i64,
    pub content: String,
    pub shard: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IndexSearchResult {
    pub keyword: String,
    pub count: usize,
    pub hits: Vec<IndexHit>,
    pub coverage: Value,
}

/// Encode text into space-separated Unicode scalar hex tokens (`u4e2d u6587 ...`)
/// so standard FTS5 `unicode61` tokenizer can match arbitrary CJK/punctuation substrings
/// via phrase queries (`"u4e2d u6587"`).
pub fn encode_unicode_grams(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 3);
    for ch in text.chars() {
        for lc in ch.to_lowercase() {
            if lc.is_whitespace() || lc.is_control() {
                continue;
            }
            if !out.is_empty() {
                out.push(' ');
            }
            use std::fmt::Write;
            let _ = write!(&mut out, "u{:x}", lc as u32);
        }
    }
    out
}

/// Build an FTS5 MATCH expression over `grams` for a query (whitespace-separated terms are ANDed).
pub fn build_fts_query(query: &str) -> Option<String> {
    let mut phrases = Vec::new();
    for term in query.split_whitespace() {
        let encoded = encode_unicode_grams(term);
        if !encoded.is_empty() {
            phrases.push(format!("\"{}\"", encoded));
        }
    }
    if phrases.is_empty() {
        None
    } else {
        Some(phrases.join(" AND "))
    }
}

pub fn init_index_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         CREATE TABLE IF NOT EXISTS meta (
             key TEXT PRIMARY KEY,
             value TEXT NOT NULL
         );
         CREATE TABLE IF NOT EXISTS shard_state (
             shard TEXT PRIMARY KEY,
             mtime_ns INTEGER NOT NULL,
             size_bytes INTEGER NOT NULL,
             row_count INTEGER NOT NULL,
             indexed_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS msg_docs (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             shard TEXT NOT NULL,
             username TEXT NOT NULL,
             chat TEXT NOT NULL,
             is_group INTEGER NOT NULL,
             local_id INTEGER NOT NULL,
             timestamp INTEGER NOT NULL,
             sender TEXT NOT NULL,
             type_code INTEGER NOT NULL,
             content TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_msg_docs_shard ON msg_docs(shard);
         CREATE INDEX IF NOT EXISTS idx_msg_docs_ts ON msg_docs(timestamp DESC);
         CREATE INDEX IF NOT EXISTS idx_msg_docs_user_ts ON msg_docs(username, timestamp DESC);
         CREATE VIRTUAL TABLE IF NOT EXISTS msg_fts USING fts5(
             grams,
             content='',
             tokenize='ascii'
         );",
    )?;
    conn.execute(
        "INSERT OR REPLACE INTO meta(key, value) VALUES ('schema_version', ?1)",
        [SCHEMA_VERSION.to_string()],
    )?;
    Ok(())
}

/// Insert a single normalized message document into the FTS5 index (usable in prod & tests).
#[allow(clippy::too_many_arguments)]
pub fn insert_doc(
    conn: &Connection,
    shard: &str,
    username: &str,
    chat: &str,
    is_group: bool,
    local_id: i64,
    timestamp: i64,
    sender: &str,
    type_code: i64,
    content: &str,
) -> Result<()> {
    let grams = encode_unicode_grams(content);
    if grams.is_empty() {
        return Ok(());
    }
    conn.execute(
        "INSERT INTO msg_docs(shard, username, chat, is_group, local_id, timestamp, sender, type_code, content)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            shard,
            username,
            chat,
            if is_group { 1i64 } else { 0i64 },
            local_id,
            timestamp,
            sender,
            type_code,
            content
        ],
    )?;
    let rowid = conn.last_insert_rowid();
    conn.execute(
        "INSERT INTO msg_fts(rowid, grams) VALUES (?1, ?2)",
        params![rowid, grams],
    )?;
    Ok(())
}

/// Delete all rows belonging to a shard from both `msg_docs` and `msg_fts`.
pub fn delete_shard_docs(conn: &Connection, shard: &str) -> Result<()> {
    let mut stmt = conn.prepare("SELECT id, content FROM msg_docs WHERE shard = ?1")?;
    let rows: Vec<(i64, String)> = stmt
        .query_map([shard], |r| Ok((r.get(0)?, r.get(1)?)))?
        .filter_map(|r| r.ok())
        .collect();
    for (rowid, content) in rows {
        let grams = encode_unicode_grams(&content);
        let _ = conn.execute(
            "INSERT INTO msg_fts(msg_fts, rowid, grams) VALUES('delete', ?1, ?2)",
            params![rowid, grams],
        );
    }
    conn.execute("DELETE FROM msg_docs WHERE shard = ?1", [shard])?;
    conn.execute("DELETE FROM shard_state WHERE shard = ?1", [shard])?;
    Ok(())
}

/// Query an existing index connection.
pub fn search_index_conn(
    conn: &Connection,
    keyword: &str,
    chats: Option<&[String]>,
    since: Option<i64>,
    until: Option<i64>,
    msg_type: Option<i64>,
    limit: usize,
) -> Result<Vec<IndexHit>> {
    let Some(match_expr) = build_fts_query(keyword) else {
        return Ok(Vec::new());
    };

    let mut clauses = vec!["msg_fts MATCH ?".to_string()];
    let mut param_vals: Vec<Box<dyn rusqlite::types::ToSql>> = vec![Box::new(match_expr)];

    if let Some(s) = since {
        clauses.push("d.timestamp >= ?".to_string());
        param_vals.push(Box::new(s));
    }
    if let Some(u) = until {
        clauses.push("d.timestamp <= ?".to_string());
        param_vals.push(Box::new(u));
    }
    if let Some(t) = msg_type {
        clauses.push("d.type_code = ?".to_string());
        param_vals.push(Box::new(t));
    }
    if let Some(chat_filters) = chats {
        if !chat_filters.is_empty() {
            let mut sub = Vec::new();
            for c in chat_filters {
                sub.push("(LOWER(d.chat) LIKE ? OR LOWER(d.username) LIKE ?)");
                let pat = format!("%{}%", c.to_lowercase());
                param_vals.push(Box::new(pat.clone()));
                param_vals.push(Box::new(pat));
            }
            clauses.push(format!("({})", sub.join(" OR ")));
        }
    }

    let sql = format!(
        "SELECT d.chat, d.username, d.is_group, d.local_id, d.timestamp,
                d.sender, d.type_code, d.content, d.shard
         FROM msg_fts
         JOIN msg_docs d ON d.id = msg_fts.rowid
         WHERE {}
         ORDER BY d.timestamp DESC
         LIMIT ?",
        clauses.join(" AND ")
    );
    param_vals.push(Box::new(limit.max(1) as i64));

    let refs: Vec<&dyn rusqlite::types::ToSql> = param_vals.iter().map(|b| b.as_ref()).collect();
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(refs.as_slice(), |r| {
            let ts: i64 = r.get(4)?;
            Ok(IndexHit {
                chat: r.get(0)?,
                username: r.get(1)?,
                is_group: r.get::<_, i64>(2)? != 0,
                local_id: r.get(3)?,
                timestamp: ts,
                time: fmt_ts(ts),
                sender: r.get(5)?,
                type_code: r.get(6)?,
                content: r.get(7)?,
                shard: r.get(8)?,
            })
        })?
        .filter_map(|r| r.ok())
        .collect();
    Ok(rows)
}

fn fmt_ts(ts: i64) -> String {
    Local
        .timestamp_opt(ts, 0)
        .single()
        .map(|dt| dt.format("%Y-%m-%d %H:%M").to_string())
        .unwrap_or_else(|| ts.to_string())
}

fn file_sig(path: &Path) -> (i64, i64) {
    let wal = {
        let mut s = path.file_name().unwrap_or_default().to_os_string();
        s.push("-wal");
        path.with_file_name(s)
    };
    let (m1, s1) = single_sig(path);
    let (m2, s2) = single_sig(&wal);
    (m1.max(m2), s1.saturating_add(s2))
}

fn single_sig(path: &Path) -> (i64, i64) {
    match std::fs::metadata(path) {
        Ok(m) => {
            let mt = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos() as i64)
                .unwrap_or(0);
            (mt, m.len() as i64)
        }
        Err(_) => (0, 0),
    }
}

fn load_keys_and_shards() -> Result<(config::Config, HashMap<String, String>, Vec<String>)> {
    let cfg = config::load_config().context("请先运行 wx init 初始化")?;
    let content = std::fs::read_to_string(&cfg.keys_file)
        .with_context(|| format!("读取密钥文件失败: {}", cfg.keys_file.display()))?;
    let raw: Value = serde_json::from_str(&content)?;
    let all_keys = crate::daemon::extract_keys(&raw);
    let shards = crate::daemon::collect_db_keys(&all_keys, crate::daemon::is_msg_db_key);
    Ok((cfg, all_keys, shards))
}

fn load_contact_names_direct(db_dir: &Path, all_keys: &HashMap<String, String>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(key) = all_keys.get("contact/contact.db") else {
        return map;
    };
    let path = db_dir.join("contact").join("contact.db");
    let Ok(conn) = sqlcipher::open_encrypted_readonly_with_wal_fallback(&path, key) else {
        return map;
    };
    if let Ok(mut stmt) = conn.prepare("SELECT username, nick_name, remark FROM contact") {
        if let Ok(rows) = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1).unwrap_or_default(),
                r.get::<_, String>(2).unwrap_or_default(),
            ))
        }) {
            for r in rows.flatten() {
                let disp = if !r.2.is_empty() {
                    r.2
                } else if !r.1.is_empty() {
                    r.1
                } else {
                    r.0.clone()
                };
                map.insert(r.0, disp);
            }
        }
    }
    map
}

pub fn status() -> Result<IndexStatus> {
    let path = index_db_path();
    let exists = path.exists();
    let db_size_bytes = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    let (cfg_opt, shards) = match load_keys_and_shards() {
        Ok((cfg, _, s)) => (Some(cfg), s),
        Err(_) => (None, Vec::new()),
    };

    if !exists {
        return Ok(IndexStatus {
            path: path.display().to_string(),
            exists: false,
            schema_version: SCHEMA_VERSION,
            indexed_messages: 0,
            indexed_shards: 0,
            total_known_shards: shards.len(),
            stale_shards: Vec::new(),
            missing_shards: shards,
            db_size_bytes: 0,
            last_built_at: None,
        });
    }

    let conn = Connection::open(&path)?;
    init_index_schema(&conn)?;
    let indexed_messages: i64 = conn
        .query_row("SELECT COUNT(*) FROM msg_docs", [], |r| r.get(0))
        .unwrap_or(0);
    let last_built_at: Option<i64> = conn
        .query_row("SELECT MAX(indexed_at) FROM shard_state", [], |r| r.get(0))
        .ok()
        .flatten();

    let mut state_map: HashMap<String, (i64, i64)> = HashMap::new();
    if let Ok(mut stmt) = conn.prepare("SELECT shard, mtime_ns, size_bytes FROM shard_state") {
        if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get(1)?, r.get(2)?)))
        {
            for r in rows.flatten() {
                state_map.insert(r.0, (r.1, r.2));
            }
        }
    }

    let mut stale = Vec::new();
    let mut missing = Vec::new();
    for s in &shards {
        match state_map.get(s) {
            None => missing.push(s.clone()),
            Some((old_mt, old_sz)) => {
                if let Some(ref cfg) = cfg_opt {
                    let src = cfg.db_dir.join(s.replace('/', std::path::MAIN_SEPARATOR_STR));
                    let (mt, sz) = file_sig(&src);
                    if mt != *old_mt || sz != *old_sz {
                        stale.push(s.clone());
                    }
                }
            }
        }
    }

    Ok(IndexStatus {
        path: path.display().to_string(),
        exists: true,
        schema_version: SCHEMA_VERSION,
        indexed_messages,
        indexed_shards: state_map.len(),
        total_known_shards: shards.len(),
        stale_shards: stale,
        missing_shards: missing,
        db_size_bytes,
        last_built_at,
    })
}

pub fn build(rebuild: bool, max_per_table: Option<usize>) -> Result<Value> {
    let (cfg, all_keys, shards) = load_keys_and_shards()?;
    let path = index_db_path();
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p)?;
    }
    if rebuild && path.exists() {
        let _ = std::fs::remove_file(&path);
    }

    let mut idx = Connection::open(&path)?;
    init_index_schema(&idx)?;
    let names_map = load_contact_names_direct(&cfg.db_dir, &all_keys);
    let md5_to_uname: HashMap<String, String> = names_map
        .keys()
        .map(|u| (format!("{:x}", md5::compute(u.as_bytes())), u.clone()))
        .collect();

    let mut existing: HashMap<String, (i64, i64)> = HashMap::new();
    if let Ok(mut stmt) = idx.prepare("SELECT shard, mtime_ns, size_bytes FROM shard_state") {
        if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get(1)?, r.get(2)?)))
        {
            for r in rows.flatten() {
                existing.insert(r.0, (r.1, r.2));
            }
        }
    }

    let msg_re = regex::Regex::new(r"^Msg_[0-9a-f]{32}$").unwrap();
    let mut updated_shards = 0usize;
    let mut skipped_shards = 0usize;
    let mut indexed_rows = 0usize;
    let mut errors: Vec<String> = Vec::new();
    let now_ts = Local::now().timestamp();

    for shard in &shards {
        let Some(key_hex) = all_keys.get(shard) else {
            continue;
        };
        let src = cfg
            .db_dir
            .join(shard.replace('/', std::path::MAIN_SEPARATOR_STR));
        if !src.exists() {
            continue;
        }
        let (mt, sz) = file_sig(&src);
        if !rebuild && existing.get(shard).copied() == Some((mt, sz)) {
            skipped_shards += 1;
            continue;
        }

        let src_conn = match sqlcipher::open_encrypted_readonly_with_wal_fallback(&src, key_hex) {
            Ok(c) => c,
            Err(e) => {
                errors.push(format!("{}: {}", shard, e));
                continue;
            }
        };

        // Load Name2Id inside shard for reverse username lookup
        let mut id2u: HashMap<i64, String> = HashMap::new();
        let mut local_md5_map = md5_to_uname.clone();
        if let Ok(mut st) = src_conn.prepare("SELECT rowid, user_name FROM Name2Id") {
            if let Ok(rows) = st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
            {
                for (id, u) in rows.flatten() {
                    let h = format!("{:x}", md5::compute(u.as_bytes()));
                    local_md5_map.entry(h).or_insert_with(|| u.clone());
                    id2u.insert(id, u);
                }
            }
        }

        let tables: Vec<String> = src_conn
            .prepare("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg_%'")
            .and_then(|mut s| {
                s.query_map([], |r| r.get::<_, String>(0))
                    .map(|it| it.filter_map(|x| x.ok()).collect())
            })
            .unwrap_or_default();

        let tx = idx.transaction()?;
        delete_shard_docs(&tx, shard)?;
        let mut shard_rows = 0usize;

        for tname in tables {
            if !msg_re.is_match(&tname) {
                continue;
            }
            let hash = &tname[4..];
            let username = local_md5_map
                .get(hash)
                .cloned()
                .unwrap_or_else(|| tname.clone());
            let chat = names_map
                .get(&username)
                .cloned()
                .unwrap_or_else(|| username.clone());
            let is_group = username.contains("@chatroom");

            let packed_expr = crate::daemon::packed::voice_packed_select_expr(&src_conn, &tname);
            let sql = if let Some(cap) = max_per_table {
                format!(
                    "SELECT local_id, local_type, create_time, real_sender_id,
                            message_content, WCDB_CT_message_content, {}
                     FROM [{}] ORDER BY create_time DESC LIMIT {}",
                    packed_expr, tname, cap
                )
            } else {
                format!(
                    "SELECT local_id, local_type, create_time, real_sender_id,
                            message_content, WCDB_CT_message_content, {}
                     FROM [{}]",
                    packed_expr, tname
                )
            };

            let Ok(mut st) = src_conn.prepare(&sql) else {
                continue;
            };
            let Ok(rows) = st.query_map([], |r| {
                let bytes = r
                    .get::<_, Vec<u8>>(4)
                    .or_else(|_| r.get::<_, String>(4).map(|s| s.into_bytes()))
                    .unwrap_or_default();
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3).unwrap_or(0),
                    bytes,
                    r.get::<_, i64>(5).unwrap_or(0),
                    r.get::<_, Option<Vec<u8>>>(6).unwrap_or(None),
                ))
            }) else {
                continue;
            };

            for row in rows.flatten() {
                let (local_id, raw_type, ts, real_sender_id, bytes, ct, packed_blob) = row;
                let lo32 = (raw_type as u64 & 0xFFFF_FFFF) as i64;
                let text = crate::daemon::query::extract_indexable_text_with_packed(
                    lo32,
                    &bytes,
                    ct,
                    is_group,
                    packed_blob.as_deref(),
                );
                if text.trim().is_empty() {
                    continue;
                }
                let sender = id2u
                    .get(&real_sender_id)
                    .and_then(|u| names_map.get(u).cloned().or_else(|| Some(u.clone())))
                    .unwrap_or_default();
                insert_doc(
                    &tx, shard, &username, &chat, is_group, local_id, ts, &sender, lo32, &text,
                )?;
                shard_rows += 1;
            }
        }

        tx.execute(
            "INSERT OR REPLACE INTO shard_state(shard, mtime_ns, size_bytes, row_count, indexed_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![shard, mt, sz, shard_rows as i64, now_ts],
        )?;
        tx.commit()?;
        updated_shards += 1;
        indexed_rows += shard_rows;
    }

    // Remove state for shards that no longer exist
    let known_set: HashSet<&str> = shards.iter().map(|s| s.as_str()).collect();
    let stale_keys: Vec<String> = existing
        .keys()
        .filter(|k| !known_set.contains(k.as_str()))
        .cloned()
        .collect();
    for k in stale_keys {
        let tx = idx.transaction()?;
        delete_shard_docs(&tx, &k)?;
        tx.commit()?;
    }

    let st = status()?;
    Ok(json!({
        "built": true,
        "updated_shards": updated_shards,
        "skipped_shards": skipped_shards,
        "newly_indexed_messages": indexed_rows,
        "total_indexed_messages": st.indexed_messages,
        "errors": errors,
        "status": st,
    }))
}

pub fn search(
    keyword: &str,
    chats: Option<&[String]>,
    since: Option<i64>,
    until: Option<i64>,
    msg_type: Option<i64>,
    limit: usize,
) -> Result<IndexSearchResult> {
    let path = index_db_path();
    if !path.exists() {
        anyhow::bail!("本地 FTS5 索引尚未构建，请先运行 `wx index build`");
    }
    let st = status()?;
    let conn = Connection::open(&path)?;
    init_index_schema(&conn)?;
    let hits = search_index_conn(&conn, keyword, chats, since, until, msg_type, limit)?;
    let coverage = json!({
        "source": "local_fts5_index",
        "indexed_messages": st.indexed_messages,
        "indexed_shards": st.indexed_shards,
        "total_known_shards": st.total_known_shards,
        "stale_shards": st.stale_shards,
        "missing_shards": st.missing_shards,
        "note": if st.stale_shards.is_empty() && st.missing_shards.is_empty() {
            "本地 FTS5 索引已覆盖全部已知分片；纯图片/未转写语音不含文本。"
        } else {
            "部分分片未索引或已更新，运行 `wx index build` 补全；0 命中不代表历史中未出现。"
        },
    });
    Ok(IndexSearchResult {
        keyword: keyword.to_string(),
        count: hits.len(),
        hits,
        coverage,
    })
}

pub fn clear() -> Result<Value> {
    let path = index_db_path();
    let mut removed = false;
    for suffix in ["", "-wal", "-shm"] {
        let p = if suffix.is_empty() {
            path.clone()
        } else {
            let mut s = path.as_os_str().to_os_string();
            s.push(suffix);
            PathBuf::from(s)
        };
        if p.exists() {
            std::fs::remove_file(&p)?;
            removed = true;
        }
    }
    Ok(json!({ "cleared": removed, "path": path.display().to_string() }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cjk_and_punctuation_substring_search_via_fts5_grams() {
        let conn = Connection::open_in_memory().unwrap();
        init_index_schema(&conn).unwrap();

        insert_doc(
            &conn,
            "message/message_0.db",
            "wxid_alice",
            "Alice",
            false,
            1,
            1_700_000_100,
            "Alice",
            1,
            "周末去吃火锅，顺便聊聊 C++ 和 PM2.5 空气质量",
        )
        .unwrap();
        insert_doc(
            &conn,
            "message/message_0.db",
            "123@chatroom",
            "AI技术群",
            true,
            2,
            1_700_000_200,
            "Bob",
            49,
            "[文件] 2026年Q4产品路线图.pdf",
        )
        .unwrap();

        // 2-char CJK substring match
        let hits = search_index_conn(&conn, "火锅", None, None, None, None, 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].chat, "Alice");

        // 1-char CJK match
        let hits = search_index_conn(&conn, "锅", None, None, None, None, 10).unwrap();
        assert_eq!(hits.len(), 1);

        // Punctuation tokens (`C++`, `PM2.5`) match case-insensitively
        let hits = search_index_conn(&conn, "c++ pm2.5", None, None, None, None, 10).unwrap();
        assert_eq!(hits.len(), 1);

        // Non-text file title + chat filter
        let hits = search_index_conn(
            &conn,
            "路线图",
            Some(&["AI技术".to_string()]),
            None,
            None,
            Some(49),
            10,
        )
        .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].local_id, 2);

        // Delete shard docs cleanly removes FTS entries
        delete_shard_docs(&conn, "message/message_0.db").unwrap();
        let after = search_index_conn(&conn, "火锅", None, None, None, None, 10).unwrap();
        assert!(after.is_empty());
    }
}
