//! WeChat local storage audit & safe quarantine cleanup (`wx storage`).
//!
//! Absorbs the strongest design invariants from `wxkit` and `weflow-cli`:
//! - Full directory taxonomy (`chat_media`, `transient`, `business`, `db_storage`, `misc`)
//! - Unix inode deduplication (`(dev, ino)`) so shared hardlinks aren't double-counted
//! - Per-chat SQLite DB bytes via `SELECT name, sum(pgsize) FROM dbstat GROUP BY name`
//! - Reverse attribution of `msg/attach/<md5(chat)>` + DB shards back to chat display names
//! - Point-in-time snapshots (`~/.wx-cli/storage_snapshots/`) and snapshot diffs
//! - Safe multi-step quarantine cleanup (`plan` -> `apply --yes` -> `restore` / `verify` / `gc --force`):
//!   - Strict path fence under `<wxchat_base>` (blocks traversal & symlinks)
//!   - Never touches `db_storage/`, files modified within 24h, or shared hardlinks (`nlink > 1`)
//!   - Refuses mutation if WeChat process is running (unless `--allow-running`)
//!   - Same-volume atomic `rename()` into `<wxchat_base>/.wx-cli-quarantine/<batch_id>/` with SHA-256 manifest v2

use anyhow::{bail, Context, Result};
use chrono::Local;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config;
use crate::crypto::sqlcipher;

const QUARANTINE_DIR_NAME: &str = ".wx-cli-quarantine";
const RECENT_GUARD_SECS: u64 = 24 * 3600;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryUsage {
    pub category: String,
    pub bytes: u64,
    pub human: String,
    pub files: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatStorageEntry {
    pub username: String,
    pub chat: String,
    pub md5: String,
    pub db_bytes: u64,
    pub media_bytes: u64,
    pub total_bytes: u64,
    pub total_human: String,
    pub media_files: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageSnapshot {
    pub id: String,
    pub created_at: i64,
    pub created_time: String,
    pub account_dir: String,
    pub total_bytes: u64,
    pub total_human: String,
    pub total_files: u64,
    pub categories: Vec<CategoryUsage>,
    pub top_chats: Vec<ChatStorageEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineItem {
    pub rel_path: String,
    pub category: String,
    pub size_bytes: u64,
    pub mtime_secs: u64,
    pub sha256: String,
    pub quarantine_rel: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanPlan {
    pub schema: String,
    pub plan_id: String,
    pub created_at: i64,
    pub account_dir: String,
    pub scopes: Vec<String>,
    pub min_age_days: u64,
    pub candidate_count: usize,
    pub reclaimable_bytes: u64,
    pub reclaimable_human: String,
    pub skipped_recent: usize,
    pub skipped_hardlinks: usize,
    pub skipped_protected: usize,
    pub items: Vec<QuarantineItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineManifest {
    pub schema: String,
    pub batch_id: String,
    pub created_at: i64,
    pub account_dir: String,
    pub moved_count: usize,
    pub total_bytes: u64,
    pub items: Vec<QuarantineItem>,
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut n = bytes as f64;
    for unit in UNITS {
        if n < 1024.0 || unit == "TB" {
            return if unit == "B" {
                format!("{} B", bytes)
            } else {
                format!("{:.1} {}", n, unit)
            };
        }
        n /= 1024.0;
    }
    format!("{} B", bytes)
}

pub fn classify_top_dir(name: &str) -> &'static str {
    let low = name.to_ascii_lowercase();
    match low.as_str() {
        "db_storage" => "db_storage",
        "msg" => "chat_media",
        "cache" | "temp" | "tmp" | "log" | "logs" | "xlog" | "crash" | "wmpf" => "transient",
        "applet" | "biz" | "fav" | "sns" | "emoticon" | "kvcomm" | "config" => "business",
        _ => "misc",
    }
}

fn snapshots_dir() -> PathBuf {
    config::cli_dir().join("storage_snapshots")
}

fn plans_dir() -> PathBuf {
    config::cli_dir().join("storage_plans")
}

fn resolve_account_dir() -> Result<(PathBuf, config::Config)> {
    let cfg = config::load_config().context("请先运行 wx init 初始化")?;
    let acct = cfg
        .db_dir
        .parent()
        .ok_or_else(|| anyhow::anyhow!("无法从 db_dir 推导微信账号根目录"))?
        .to_path_buf();
    if !acct.is_dir() {
        bail!("微信账号目录不存在: {}", acct.display());
    }
    Ok((acct, cfg))
}

#[derive(Default)]
struct WalkAcc {
    bytes: u64,
    files: u64,
    seen_inodes: HashSet<(u64, u64)>,
}

fn walk_dir_dedup(root: &Path, acc: &mut WalkAcc) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        let name = e.file_name();
        if name == QUARANTINE_DIR_NAME {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_dir_dedup(&p, acc);
        } else if meta.is_file() {
            acc.files += 1;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let key = (meta.dev(), meta.ino());
                if acc.seen_inodes.insert(key) {
                    acc.bytes = acc.bytes.saturating_add(meta.len());
                }
            }
            #[cfg(not(unix))]
            {
                acc.bytes = acc.bytes.saturating_add(meta.len());
            }
        }
    }
}

fn dir_size_simple(root: &Path) -> (u64, u64) {
    let mut acc = WalkAcc::default();
    walk_dir_dedup(root, &mut acc);
    (acc.bytes, acc.files)
}

/// Query SQLite `dbstat` across decrypted/encrypted message shards to compute per-chat DB bytes.
fn collect_dbstat_by_md5(cfg: &config::Config) -> HashMap<String, u64> {
    let mut by_md5: HashMap<String, u64> = HashMap::new();
    let Ok(text) = std::fs::read_to_string(&cfg.keys_file) else {
        return by_md5;
    };
    let Ok(raw) = serde_json::from_str::<Value>(&text) else {
        return by_md5;
    };
    let all_keys = crate::daemon::extract_keys(&raw);
    let shards = crate::daemon::collect_db_keys(&all_keys, crate::daemon::is_msg_db_key);
    for shard in shards {
        let Some(key) = all_keys.get(&shard) else {
            continue;
        };
        let path = cfg
            .db_dir
            .join(shard.replace('/', std::path::MAIN_SEPARATOR_STR));
        let Ok(conn) = sqlcipher::open_encrypted_readonly(&path, key) else {
            continue;
        };
        if let Ok(mut stmt) =
            conn.prepare("SELECT name, SUM(pgsize) FROM dbstat WHERE name LIKE 'Msg_%' GROUP BY name")
        {
            if let Ok(rows) =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            {
                for (name, sz) in rows.flatten() {
                    if let Some(hash) = name.strip_prefix("Msg_") {
                        if hash.len() == 32 {
                            *by_md5.entry(hash.to_ascii_lowercase()).or_insert(0) += sz.max(0) as u64;
                        }
                    }
                }
            }
        };
    }
    by_md5
}

fn load_contact_maps(cfg: &config::Config) -> (HashMap<String, String>, HashMap<String, String>) {
    let mut md5_to_uname = HashMap::new();
    let mut uname_to_disp = HashMap::new();
    let Ok(text) = std::fs::read_to_string(&cfg.keys_file) else {
        return (md5_to_uname, uname_to_disp);
    };
    let Ok(raw) = serde_json::from_str::<Value>(&text) else {
        return (md5_to_uname, uname_to_disp);
    };
    let all_keys = crate::daemon::extract_keys(&raw);
    if let Some(key) = all_keys.get("contact/contact.db") {
        let p = cfg.db_dir.join("contact").join("contact.db");
        if let Ok(conn) = sqlcipher::open_encrypted_readonly(&p, key) {
            if let Ok(mut st) = conn.prepare("SELECT username, nick_name, remark FROM contact") {
                if let Ok(rows) = st.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1).unwrap_or_default(),
                        r.get::<_, String>(2).unwrap_or_default(),
                    ))
                }) {
                    for (u, nick, remark) in rows.flatten() {
                        let disp = if !remark.is_empty() {
                            remark
                        } else if !nick.is_empty() {
                            nick
                        } else {
                            u.clone()
                        };
                        let h = format!("{:x}", md5::compute(u.as_bytes()));
                        md5_to_uname.insert(h, u.clone());
                        uname_to_disp.insert(u, disp);
                    }
                }
            }
        }
    }
    (md5_to_uname, uname_to_disp)
}

/// Core storage audit on an arbitrary account directory (also unit-testable without live config).
pub fn audit_account_dir(
    acct_dir: &Path,
    dbstat_by_md5: &HashMap<String, u64>,
    md5_to_uname: &HashMap<String, String>,
    uname_to_disp: &HashMap<String, String>,
    top_chats_n: usize,
) -> Result<Value> {
    let mut cat_bytes: HashMap<&'static str, (u64, u64)> = HashMap::new();
    let mut top_dirs: Vec<Value> = Vec::new();
    let mut global_acc = WalkAcc::default();

    if let Ok(entries) = std::fs::read_dir(acct_dir) {
        for e in entries.flatten() {
            let p = e.path();
            let name = e.file_name().to_string_lossy().into_owned();
            if name == QUARANTINE_DIR_NAME {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            let (sz, cnt) = if meta.is_dir() {
                let before_b = global_acc.bytes;
                let before_f = global_acc.files;
                walk_dir_dedup(&p, &mut global_acc);
                (global_acc.bytes - before_b, global_acc.files - before_f)
            } else {
                let len = meta.len();
                global_acc.bytes = global_acc.bytes.saturating_add(len);
                global_acc.files += 1;
                (len, 1)
            };
            let cat = classify_top_dir(&name);
            let entry = cat_bytes.entry(cat).or_insert((0, 0));
            entry.0 = entry.0.saturating_add(sz);
            entry.1 = entry.1.saturating_add(cnt);
            top_dirs.push(json!({
                "name": name,
                "category": cat,
                "bytes": sz,
                "human": format_bytes(sz),
                "files": cnt,
            }));
        }
    }
    top_dirs.sort_by_key(|v| std::cmp::Reverse(v["bytes"].as_u64().unwrap_or(0)));

    let mut categories: Vec<CategoryUsage> = cat_bytes
        .into_iter()
        .map(|(cat, (b, f))| CategoryUsage {
            category: cat.to_string(),
            bytes: b,
            human: format_bytes(b),
            files: f,
        })
        .collect();
    categories.sort_by_key(|c| std::cmp::Reverse(c.bytes));

    // Subdirectory breakdown for `msg/` and `db_storage/`
    let mut sub_detail: HashMap<String, Vec<Value>> = HashMap::new();
    for sub in ["msg", "db_storage"] {
        let base = acct_dir.join(sub);
        if base.is_dir() {
            let mut rows = Vec::new();
            if let Ok(entries) = std::fs::read_dir(&base) {
                for e in entries.flatten() {
                    let p = e.path();
                    let name = e.file_name().to_string_lossy().into_owned();
                    let (sz, cnt) = if p.is_dir() {
                        dir_size_simple(&p)
                    } else {
                        (std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0), 1)
                    };
                    rows.push(json!({
                        "name": name,
                        "bytes": sz,
                        "human": format_bytes(sz),
                        "files": cnt,
                    }));
                }
            }
            rows.sort_by_key(|v| std::cmp::Reverse(v["bytes"].as_u64().unwrap_or(0)));
            sub_detail.insert(sub.to_string(), rows);
        }
    }

    // Per-chat combined ranking (msg/attach/<md5> + SQLite dbstat bytes)
    let mut chat_map: HashMap<String, (u64, u64, u64)> = HashMap::new(); // md5 -> (db_b, media_b, media_files)
    let attach_dir = acct_dir.join("msg").join("attach");
    if attach_dir.is_dir() {
        if let Ok(entries) = std::fs::read_dir(&attach_dir) {
            for e in entries.flatten() {
                let p = e.path();
                if !p.is_dir() {
                    continue;
                }
                let hash = e.file_name().to_string_lossy().to_ascii_lowercase();
                let (sz, cnt) = dir_size_simple(&p);
                let rec = chat_map.entry(hash).or_insert((0, 0, 0));
                rec.1 = rec.1.saturating_add(sz);
                rec.2 = rec.2.saturating_add(cnt);
            }
        }
    }
    for (hash, db_b) in dbstat_by_md5 {
        let rec = chat_map.entry(hash.clone()).or_insert((0, 0, 0));
        rec.0 = rec.0.saturating_add(*db_b);
    }

    let mut top_chats: Vec<ChatStorageEntry> = chat_map
        .into_iter()
        .map(|(hash, (db_b, med_b, med_f))| {
            let uname = md5_to_uname
                .get(&hash)
                .cloned()
                .unwrap_or_else(|| hash.clone());
            let disp = uname_to_disp
                .get(&uname)
                .cloned()
                .unwrap_or_else(|| uname.clone());
            let tot = db_b.saturating_add(med_b);
            ChatStorageEntry {
                username: uname,
                chat: disp,
                md5: hash,
                db_bytes: db_b,
                media_bytes: med_b,
                total_bytes: tot,
                total_human: format_bytes(tot),
                media_files: med_f,
            }
        })
        .collect();
    top_chats.sort_by_key(|c| std::cmp::Reverse(c.total_bytes));
    if top_chats_n > 0 {
        top_chats.truncate(top_chats_n);
    }

    Ok(json!({
        "schema": "wx-storage/v1",
        "account_dir": acct_dir.display().to_string(),
        "total_bytes": global_acc.bytes,
        "total_human": format_bytes(global_acc.bytes),
        "total_files": global_acc.files,
        "categories": categories,
        "top_dirs": top_dirs,
        "detail": sub_detail,
        "top_chats": top_chats,
    }))
}

pub fn summary(top_chats: usize, with_dbstat: bool) -> Result<Value> {
    let (acct, cfg) = resolve_account_dir()?;
    let (md5_to_uname, uname_to_disp) = load_contact_maps(&cfg);
    let dbstat = if with_dbstat {
        collect_dbstat_by_md5(&cfg)
    } else {
        HashMap::new()
    };
    audit_account_dir(&acct, &dbstat, &md5_to_uname, &uname_to_disp, top_chats)
}

/// List largest individual files under the WeChat account directory.
pub fn large_files(min_mb: u64, limit: usize, scope: Option<&str>) -> Result<Value> {
    let (acct, _) = resolve_account_dir()?;
    let min_bytes = min_mb.saturating_mul(1024 * 1024);
    let mut files = Vec::new();
    collect_large_files(&acct, &acct, min_bytes, scope, &mut files);
    files.sort_by_key(|v| std::cmp::Reverse(v["bytes"].as_u64().unwrap_or(0)));
    files.truncate(limit);
    Ok(json!({
        "account_dir": acct.display().to_string(),
        "min_mb": min_mb,
        "count": files.len(),
        "files": files,
    }))
}

fn collect_large_files(
    root: &Path,
    cur: &Path,
    min_bytes: u64,
    scope: Option<&str>,
    out: &mut Vec<Value>,
) {
    let Ok(entries) = std::fs::read_dir(cur) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if e.file_name() == QUARANTINE_DIR_NAME {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_large_files(root, &p, min_bytes, scope, out);
        } else if meta.is_file() && meta.len() >= min_bytes {
            let rel = p.strip_prefix(root).unwrap_or(&p);
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            let top = rel_str.split('/').next().unwrap_or("");
            let cat = classify_top_dir(top);
            if let Some(sc) = scope {
                if !sc.eq_ignore_ascii_case("all") && !cat.eq_ignore_ascii_case(sc) {
                    continue;
                }
            }
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            out.push(json!({
                "rel_path": rel_str,
                "category": cat,
                "bytes": meta.len(),
                "human": format_bytes(meta.len()),
                "mtime": mtime,
            }));
        }
    }
}

pub fn save_snapshot(top_chats: usize) -> Result<StorageSnapshot> {
    let val = summary(top_chats, true)?;
    let now = Local::now();
    let id = now.format("%Y%m%d-%H%M%S").to_string();
    let snap = StorageSnapshot {
        id: id.clone(),
        created_at: now.timestamp(),
        created_time: now.format("%Y-%m-%d %H:%M:%S").to_string(),
        account_dir: val["account_dir"].as_str().unwrap_or("").to_string(),
        total_bytes: val["total_bytes"].as_u64().unwrap_or(0),
        total_human: val["total_human"].as_str().unwrap_or("").to_string(),
        total_files: val["total_files"].as_u64().unwrap_or(0),
        categories: serde_json::from_value(val["categories"].clone()).unwrap_or_default(),
        top_chats: serde_json::from_value(val["top_chats"].clone()).unwrap_or_default(),
    };
    let dir = snapshots_dir();
    std::fs::create_dir_all(&dir)?;
    std::fs::write(
        dir.join(format!("{}.json", id)),
        serde_json::to_string_pretty(&snap)?,
    )?;
    Ok(snap)
}

pub fn list_snapshots() -> Result<Vec<Value>> {
    let dir = snapshots_dir();
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    for e in std::fs::read_dir(&dir)?.flatten() {
        let p = e.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        if let Ok(txt) = std::fs::read_to_string(&p) {
            if let Ok(s) = serde_json::from_str::<StorageSnapshot>(&txt) {
                items.push(json!({
                    "id": s.id,
                    "created_time": s.created_time,
                    "total_bytes": s.total_bytes,
                    "total_human": s.total_human,
                    "total_files": s.total_files,
                }));
            }
        }
    }
    items.sort_by(|a, b| {
        b["id"]
            .as_str()
            .unwrap_or("")
            .cmp(a["id"].as_str().unwrap_or(""))
    });
    Ok(items)
}

pub fn diff_snapshots(from_id: Option<&str>, to_id: Option<&str>) -> Result<Value> {
    let dir = snapshots_dir();
    let list = list_snapshots()?;
    if list.len() < 2 && (from_id.is_none() || to_id.is_none()) {
        bail!("需要至少 2 份快照才能做对比，请先运行 `wx storage snapshot`");
    }
    let id_b = to_id
        .map(|s| s.to_string())
        .or_else(|| list.first().and_then(|v| v["id"].as_str()).map(|s| s.to_string()))
        .context("找不到最新快照")?;
    let id_a = from_id
        .map(|s| s.to_string())
        .or_else(|| list.get(1).and_then(|v| v["id"].as_str()).map(|s| s.to_string()))
        .context("找不到历史快照")?;

    let a: StorageSnapshot =
        serde_json::from_str(&std::fs::read_to_string(dir.join(format!("{}.json", id_a)))?)?;
    let b: StorageSnapshot =
        serde_json::from_str(&std::fs::read_to_string(dir.join(format!("{}.json", id_b)))?)?;

    let delta_bytes = b.total_bytes as i128 - a.total_bytes as i128;
    let delta_files = b.total_files as i128 - a.total_files as i128;

    let map_a: HashMap<&str, u64> = a
        .categories
        .iter()
        .map(|c| (c.category.as_str(), c.bytes))
        .collect();
    let mut cat_deltas = Vec::new();
    for c in &b.categories {
        let prev = map_a.get(c.category.as_str()).copied().unwrap_or(0);
        let d = c.bytes as i128 - prev as i128;
        cat_deltas.push(json!({
            "category": c.category,
            "before": prev,
            "after": c.bytes,
            "delta_bytes": d,
            "delta_human": format_signed_bytes(d),
        }));
    }

    Ok(json!({
        "from": a.id,
        "to": b.id,
        "before_bytes": a.total_bytes,
        "after_bytes": b.total_bytes,
        "delta_bytes": delta_bytes,
        "delta_human": format_signed_bytes(delta_bytes),
        "delta_files": delta_files,
        "categories": cat_deltas,
    }))
}

fn format_signed_bytes(d: i128) -> String {
    if d >= 0 {
        format!("+{}", format_bytes(d as u64))
    } else {
        format!("-{}", format_bytes((-d) as u64))
    }
}

/// Build a dry-run safe cleanup plan (never deletes or modifies any WeChat file).
pub fn build_clean_plan(
    acct_dir: &Path,
    scopes: &[String],
    min_age_days: u64,
    save_dir: Option<&Path>,
) -> Result<CleanPlan> {
    let allowed_scopes: HashSet<String> = if scopes.is_empty() {
        ["transient".to_string()].into_iter().collect()
    } else {
        scopes.iter().map(|s| s.to_ascii_lowercase()).collect()
    };

    if allowed_scopes.contains("db_storage") {
        bail!("出于数据安全考虑，禁止将 db_storage 纳入清理范围");
    }

    let now = SystemTime::now();
    let min_age_secs = (min_age_days.saturating_mul(86_400)).max(RECENT_GUARD_SECS);
    let mut items = Vec::new();
    let mut skipped_recent = 0usize;
    let mut skipped_hardlinks = 0usize;
    let mut skipped_protected = 0usize;

    let mut stack = vec![acct_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if e.file_name() == QUARANTINE_DIR_NAME {
                continue;
            }
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                skipped_protected += 1;
                continue;
            }
            let Ok(rel) = p.strip_prefix(acct_dir) else {
                continue;
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            let top = rel_str.split('/').next().unwrap_or("");
            let cat = classify_top_dir(top);
            if cat == "db_storage" {
                skipped_protected += 1;
                continue;
            }
            if meta.is_dir() {
                if allowed_scopes.contains(cat) || dir == acct_dir {
                    stack.push(p);
                }
                continue;
            }
            if !allowed_scopes.contains(cat) {
                continue;
            }
            // Guard 1: never touch shared hardlinks (`nlink > 1`)
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() > 1 {
                    skipped_hardlinks += 1;
                    continue;
                }
            }
            // Guard 2: never touch files modified within 24h / min_age_days
            let mtime_secs = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let age_secs = now
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs().saturating_sub(mtime_secs))
                .unwrap_or(0);
            if age_secs < min_age_secs {
                skipped_recent += 1;
                continue;
            }
            let hash = sha256_file(&p)?;
            items.push(QuarantineItem {
                quarantine_rel: rel_str.clone(),
                rel_path: rel_str,
                category: cat.to_string(),
                size_bytes: meta.len(),
                mtime_secs,
                sha256: hash,
            });
        }
    }

    items.sort_by_key(|i| std::cmp::Reverse(i.size_bytes));
    let reclaimable: u64 = items.iter().map(|i| i.size_bytes).sum();
    let plan_id = format!("plan-{}", Local::now().format("%Y%m%d-%H%M%S"));
    let plan = CleanPlan {
        schema: "wx-clean-plan/v2".to_string(),
        plan_id: plan_id.clone(),
        created_at: Local::now().timestamp(),
        account_dir: acct_dir.display().to_string(),
        scopes: allowed_scopes.into_iter().collect(),
        min_age_days,
        candidate_count: items.len(),
        reclaimable_bytes: reclaimable,
        reclaimable_human: format_bytes(reclaimable),
        skipped_recent,
        skipped_hardlinks,
        skipped_protected,
        items,
    };

    if let Some(pdir) = save_dir {
        std::fs::create_dir_all(pdir)?;
        std::fs::write(
            pdir.join(format!("{}.json", plan_id)),
            serde_json::to_string_pretty(&plan)?,
        )?;
    }

    Ok(plan)
}

pub fn create_clean_plan(scopes: &[String], min_age_days: u64) -> Result<CleanPlan> {
    let (acct, _) = resolve_account_dir()?;
    let pdir = plans_dir();
    build_clean_plan(&acct, scopes, min_age_days, Some(&pdir))
}

/// Apply a saved plan by atomically moving verified files into same-volume quarantine.
pub fn apply_clean_plan(plan: &CleanPlan, allow_running: bool) -> Result<QuarantineManifest> {
    let acct_dir = PathBuf::from(&plan.account_dir);
    if !acct_dir.is_dir() {
        bail!("账号目录不存在: {}", acct_dir.display());
    }
    if !allow_running && is_wechat_running() {
        bail!("检测到微信正在运行，请先退出微信再执行清理（或显式加 --allow-running，仍会阻止 db_storage 操作）");
    }

    let batch_id = format!("q-{}", Local::now().format("%Y%m%d-%H%M%S"));
    let q_root = acct_dir.join(QUARANTINE_DIR_NAME).join(&batch_id);
    std::fs::create_dir_all(&q_root)?;

    let mut moved = Vec::new();
    let mut total_bytes = 0u64;

    for item in &plan.items {
        let src = safe_join_fenced(&acct_dir, &item.rel_path)?;
        if !src.is_file() {
            continue;
        }
        // Re-validate fingerprint before moving
        let meta = std::fs::symlink_metadata(&src)?;
        if meta.file_type().is_symlink() || meta.len() != item.size_bytes {
            continue;
        }
        if sha256_file(&src)? != item.sha256 {
            continue;
        }
        let dest = safe_join_fenced(&q_root, &item.quarantine_rel)?;
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::rename(&src, &dest).with_context(|| {
            format!("隔离移动失败: {} -> {}", src.display(), dest.display())
        })?;
        total_bytes = total_bytes.saturating_add(item.size_bytes);
        moved.push(item.clone());
    }

    let manifest = QuarantineManifest {
        schema: "wx-quarantine-manifest/v2".to_string(),
        batch_id: batch_id.clone(),
        created_at: Local::now().timestamp(),
        account_dir: plan.account_dir.clone(),
        moved_count: moved.len(),
        total_bytes,
        items: moved,
    };
    std::fs::write(
        q_root.join("manifest.json"),
        serde_json::to_string_pretty(&manifest)?,
    )?;
    Ok(manifest)
}

pub fn load_plan(plan_id: &str) -> Result<CleanPlan> {
    let p = plans_dir().join(format!("{}.json", plan_id));
    let txt = std::fs::read_to_string(&p)
        .with_context(|| format!("找不到清理计划: {}", p.display()))?;
    Ok(serde_json::from_str(&txt)?)
}

pub fn restore_quarantine(acct_dir: &Path, batch_id: &str) -> Result<Value> {
    let q_root = safe_join_fenced(&acct_dir.join(QUARANTINE_DIR_NAME), batch_id)?;
    let manifest: QuarantineManifest =
        serde_json::from_str(&std::fs::read_to_string(q_root.join("manifest.json"))?)?;
    let mut restored = 0usize;
    for item in &manifest.items {
        let src = safe_join_fenced(&q_root, &item.quarantine_rel)?;
        let dst = safe_join_fenced(acct_dir, &item.rel_path)?;
        if !src.is_file() {
            continue;
        }
        if let Some(parent) = dst.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::rename(&src, &dst)?;
        restored += 1;
    }
    Ok(json!({
        "batch_id": batch_id,
        "restored": restored,
        "total_in_manifest": manifest.items.len(),
    }))
}

pub fn verify_quarantine(acct_dir: &Path, batch_id: &str) -> Result<Value> {
    let q_root = safe_join_fenced(&acct_dir.join(QUARANTINE_DIR_NAME), batch_id)?;
    let manifest: QuarantineManifest =
        serde_json::from_str(&std::fs::read_to_string(q_root.join("manifest.json"))?)?;
    let mut ok_count = 0usize;
    let mut corrupted = Vec::new();
    for item in &manifest.items {
        let src = safe_join_fenced(&q_root, &item.quarantine_rel)?;
        if !src.is_file() || sha256_file(&src).unwrap_or_default() != item.sha256 {
            corrupted.push(item.rel_path.clone());
        } else {
            ok_count += 1;
        }
    }
    Ok(json!({
        "batch_id": batch_id,
        "verified": ok_count,
        "corrupted_count": corrupted.len(),
        "corrupted": corrupted,
    }))
}

pub fn gc_quarantine(acct_dir: &Path, batch_id: &str) -> Result<Value> {
    let q_root = safe_join_fenced(&acct_dir.join(QUARANTINE_DIR_NAME), batch_id)?;
    if !q_root.is_dir() {
        bail!("找不到隔离批次: {}", batch_id);
    }
    let (bytes, files) = dir_size_simple(&q_root);
    std::fs::remove_dir_all(&q_root)?;
    Ok(json!({
        "batch_id": batch_id,
        "deleted": true,
        "freed_bytes": bytes,
        "freed_human": format_bytes(bytes),
        "deleted_files": files,
    }))
}

pub fn account_dir_for_cli() -> Result<PathBuf> {
    resolve_account_dir().map(|(a, _)| a)
}

fn safe_join_fenced(base: &Path, rel: &str) -> Result<PathBuf> {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute() {
        bail!("路径安全拦截：禁止绝对路径 {}", rel);
    }
    for comp in rel_path.components() {
        match comp {
            std::path::Component::ParentDir
            | std::path::Component::RootDir
            | std::path::Component::Prefix(_) => {
                bail!("路径安全拦截：禁止路径穿越 {}", rel);
            }
            _ => {}
        }
    }
    Ok(base.join(rel_path))
}

fn sha256_file(path: &Path) -> Result<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn is_wechat_running() -> bool {
    #[cfg(unix)]
    {
        std::process::Command::new("pgrep")
            .args(["-x", "WeChat"])
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
            || std::process::Command::new("pgrep")
                .args(["-x", "wechat"])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        std::process::Command::new("tasklist")
            .args(["/FI", "IMAGENAME eq Weixin.exe"])
            .stdin(std::process::Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("Weixin.exe"))
            .unwrap_or(false)
    }
    #[cfg(not(any(unix, windows)))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_root(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "wx-storage-test-{}-{}-{}",
            tag,
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn audit_counts_categories_and_attributes_chats() {
        let root = tmp_root("audit");
        std::fs::create_dir_all(root.join("db_storage/message")).unwrap();
        std::fs::create_dir_all(root.join("cache/tmp")).unwrap();
        let alice_md5 = format!("{:x}", md5::compute(b"wxid_alice"));
        std::fs::create_dir_all(root.join("msg/attach").join(&alice_md5)).unwrap();

        std::fs::write(root.join("db_storage/message/message_0.db"), vec![1u8; 4096]).unwrap();
        std::fs::write(root.join("cache/tmp/junk.bin"), vec![2u8; 2048]).unwrap();
        std::fs::write(
            root.join("msg/attach").join(&alice_md5).join("pic.dat"),
            vec![3u8; 1024],
        )
        .unwrap();

        let mut dbstat = HashMap::new();
        dbstat.insert(alice_md5.clone(), 8192);
        let mut m2u = HashMap::new();
        m2u.insert(alice_md5.clone(), "wxid_alice".to_string());
        let mut u2d = HashMap::new();
        u2d.insert("wxid_alice".to_string(), "Alice".to_string());

        let rep = audit_account_dir(&root, &dbstat, &m2u, &u2d, 10).unwrap();
        assert_eq!(rep["total_bytes"], 4096 + 2048 + 1024);
        assert_eq!(rep["top_chats"][0]["chat"], "Alice");
        assert_eq!(rep["top_chats"][0]["total_bytes"], 8192 + 1024);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn clean_plan_blocks_db_storage_and_recent_files_and_path_traversal() {
        let root = tmp_root("clean");
        std::fs::create_dir_all(root.join("db_storage")).unwrap();
        std::fs::create_dir_all(root.join("cache")).unwrap();
        std::fs::write(root.join("db_storage/contact.db"), b"secret").unwrap();
        std::fs::write(root.join("cache/recent.tmp"), b"new").unwrap();

        assert!(build_clean_plan(&root, &["db_storage".to_string()], 0, None).is_err());

        // Recent file (<24h) is skipped by guard
        let plan = build_clean_plan(&root, &["transient".to_string()], 0, None).unwrap();
        assert_eq!(plan.candidate_count, 0);
        assert_eq!(plan.skipped_recent, 1);

        assert!(safe_join_fenced(&root, "../escape").is_err());
        assert!(safe_join_fenced(&root, "/etc/passwd").is_err());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn quarantine_apply_verify_restore_roundtrip() {
        let root = tmp_root("qround");
        let file = root.join("cache/old.bin");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"hello-quarantine-data").unwrap();
        let hash = sha256_file(&file).unwrap();

        let plan = CleanPlan {
            schema: "wx-clean-plan/v2".into(),
            plan_id: "plan-test".into(),
            created_at: 0,
            account_dir: root.display().to_string(),
            scopes: vec!["transient".into()],
            min_age_days: 7,
            candidate_count: 1,
            reclaimable_bytes: 21,
            reclaimable_human: "21 B".into(),
            skipped_recent: 0,
            skipped_hardlinks: 0,
            skipped_protected: 0,
            items: vec![QuarantineItem {
                rel_path: "cache/old.bin".into(),
                category: "transient".into(),
                size_bytes: 21,
                mtime_secs: 0,
                sha256: hash,
                quarantine_rel: "cache/old.bin".into(),
            }],
        };

        let manifest = apply_clean_plan(&plan, true).unwrap();
        assert_eq!(manifest.moved_count, 1);
        assert!(!file.exists());

        let v = verify_quarantine(&root, &manifest.batch_id).unwrap();
        assert_eq!(v["verified"], 1);
        assert_eq!(v["corrupted_count"], 0);

        let r = restore_quarantine(&root, &manifest.batch_id).unwrap();
        assert_eq!(r["restored"], 1);
        assert_eq!(std::fs::read(&file).unwrap(), b"hello-quarantine-data");

        let _ = std::fs::remove_dir_all(&root);
    }
}
