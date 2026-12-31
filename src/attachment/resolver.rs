//! 把 `AttachmentId` 翻译成本地 `.dat` 路径。
//!
//! 流程：
//!   1. `chat` username → `ChatName2Id.rowid`（资源库）
//!   2. `(chat_id, local_id)` + `ORDER BY message_create_time DESC LIMIT 1` →
//!      `MessageResourceInfo.packed_info`
//!   3. 从 `packed_info` (protobuf) 提取 32 字节 ASCII hex MD5
//!   4. 在 `<wxchat_base>/msg/attach/<md5(chat)>/<YYYY-MM>/Img/<md5>[_t|_h].dat`
//!      下找对应文件，按 full > _h > _t 优先级选一个
//!
//! `<wxchat_base>` 由 daemon 已知（同 `db_dir` 的父目录），路径 layout 平台差异：
//! - Linux: `~/Documents/xwechat_files/<wxid>`
//! - macOS: `~/Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files/<wxid>`
//!   ⚠️  msg/attach/... 子树 layout 待我用真实账号验证；上游 docstring 只写了 Windows
//! - Windows: `<root>\xwechat_files\<wxid>`（root 从 `%APPDATA%\Tencent\xwechat\config\*.ini` 读）

use anyhow::{anyhow, Context, Result};
use chrono::TimeZone;
use rusqlite::Connection;
use std::path::{Path, PathBuf};

use super::AttachmentId;

/// 单条 attachment 在资源库 + 本地 attach 树下的解析结果。
#[derive(Debug, Clone)]
pub struct ResolvedAttachment {
    pub id: AttachmentId,
    /// 从 `packed_info` 提取出的资源 MD5（小写 hex）
    pub md5: String,
    /// 命中的本地路径（图片为 .dat，视频/文件为原生媒体路径）
    pub dat_path: PathBuf,
    /// 文件 size（字节）
    pub size: u64,
    /// 可选原始文件名（文件/视频类附件）
    pub filename: Option<String>,
}

/// 仅 schema lookup（不去找本地 .dat）。
/// 用于 `wx attachments` 列表时填 `md5` / `filename` 字段——文件可能根本不在本地。
#[derive(Debug, Clone)]
pub struct AttachmentMetadata {
    pub md5: String,
    pub filename: Option<String>,
}

/// 用 `(chat, local_id)` 查 message_resource.db 拿 file md5。
///
/// 调用方传已经解密好的 `message_resource.db` 路径（由 daemon 的 `DBCache` 准备）。
/// 同步函数 — caller 在 `spawn_blocking` 里跑。
pub fn lookup_md5_blocking(
    resource_db_path: &Path,
    chat: &str,
    local_id: i64,
    create_time: i64,
    msg_local_type_lo32: i64,
) -> Result<Option<AttachmentMetadata>> {
    let conn = Connection::open_with_flags(
        resource_db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_URI,
    )
    .with_context(|| format!("打开 message_resource.db {:?}", resource_db_path))?;

    // 1) ChatName2Id: user_name -> rowid
    let chat_id: Option<i64> = conn
        .query_row(
            "SELECT rowid FROM ChatName2Id WHERE user_name = ?1",
            [chat],
            |row| row.get(0),
        )
        .ok();
    let Some(chat_id) = chat_id else {
        return Ok(None);
    };

    // 2) MessageResourceInfo:
    //    同 chat 内 local_id 会复用，所以先用 create_time 精确命中；
    //    若资源库里的时间戳跟 message_N.db 不完全对齐，再 fallback 到“同 local_id/type 取最新”
    //    message_local_type 高 32 bit 是版本/会话 flag，低 32 bit 才是真实类型
    let packed_exact: Option<Vec<u8>> = conn
        .query_row(
            "SELECT packed_info FROM MessageResourceInfo
             WHERE chat_id = ?1
               AND message_local_id = ?2
               AND (message_local_type = ?3 OR message_local_type % 4294967296 = ?3)
               AND message_create_time = ?4
             ORDER BY rowid DESC
             LIMIT 1",
            rusqlite::params![chat_id, local_id, msg_local_type_lo32, create_time],
            |row| row.get(0),
        )
        .ok();

    let packed: Option<Vec<u8>> = packed_exact.or_else(|| conn
        .query_row(
            "SELECT packed_info FROM MessageResourceInfo
             WHERE chat_id = ?1
               AND message_local_id = ?2
               AND (message_local_type = ?3 OR message_local_type % 4294967296 = ?3)
             ORDER BY message_create_time DESC
             LIMIT 1",
            rusqlite::params![chat_id, local_id, msg_local_type_lo32],
            |row| row.get(0),
        )
        .ok());

    let Some(blob) = packed else {
        return Ok(None);
    };
    let md5 = extract_md5_from_packed_info(&blob);
    let mut filename = extract_filename_from_packed_info(&blob);

    // 3) 可选查 MessageResourceDetail 获取更完整的文件名（文件/视频附件常见）
    if filename.is_none() {
        if let Ok(detail_blob) = conn.query_row(
            "SELECT d.packed_info
             FROM MessageResourceDetail d
             JOIN MessageResourceInfo i ON i.message_id = d.message_id
             WHERE i.chat_id = ?1 AND i.message_local_id = ?2
               AND i.message_create_time = ?3 AND (i.message_local_type & 4294967295) = ?4
             ORDER BY d.rowid DESC LIMIT 1",
            rusqlite::params![chat_id, local_id, create_time, msg_local_type_lo32],
            |row| row.get::<_, Vec<u8>>(0),
        ) {
            filename = extract_filename_from_packed_info(&detail_blob);
        }
    }

    match (md5, filename) {
        (Some(m), f) => Ok(Some(AttachmentMetadata { md5: m, filename: f })),
        (None, Some(f)) => Ok(Some(AttachmentMetadata {
            md5: String::new(),
            filename: Some(f),
        })),
        (None, None) => Ok(None),
    }
}

/// 从 `MessageResourceDetail.packed_info` / `MessageResourceInfo.packed_info` protobuf 提取文件名。
/// 典型结构：`{1: {1: filename, 2: display_name}}` 或顶层可读文件名字符串（含扩展名 `.xxx`）。
pub fn extract_filename_from_packed_info(blob: &[u8]) -> Option<String> {
    fn read_varint(buf: &[u8], mut pos: usize) -> Option<(u64, usize)> {
        let mut val = 0u64;
        let mut shift = 0u32;
        while pos < buf.len() && shift < 64 {
            let b = buf[pos];
            pos += 1;
            val |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Some((val, pos));
            }
            shift += 7;
        }
        None
    }

    fn scan_msg(buf: &[u8], depth: usize) -> Option<String> {
        if depth > 4 {
            return None;
        }
        let mut pos = 0usize;
        let mut fallback = None;
        while pos < buf.len() {
            let Some((tag, next)) = read_varint(buf, pos) else {
                break;
            };
            pos = next;
            let fnum = tag >> 3;
            let wt = tag & 7;
            match wt {
                0 => {
                    let Some((_, n)) = read_varint(buf, pos) else {
                        break;
                    };
                    pos = n;
                }
                1 => pos = pos.saturating_add(8),
                5 => pos = pos.saturating_add(4),
                2 => {
                    let Some((len, n)) = read_varint(buf, pos) else {
                        break;
                    };
                    let len = len as usize;
                    if n.saturating_add(len) > buf.len() {
                        break;
                    }
                    let slice = &buf[n..n + len];
                    pos = n + len;
                    if let Ok(s) = std::str::from_utf8(slice) {
                        let t = s.trim();
                        if looks_like_filename(t) {
                            if fnum == 1 {
                                return Some(t.to_string());
                            }
                            if fallback.is_none() {
                                fallback = Some(t.to_string());
                            }
                        }
                    }
                    if let Some(nested) = scan_msg(slice, depth + 1) {
                        return Some(nested);
                    }
                }
                _ => break,
            }
        }
        fallback
    }

    scan_msg(blob, 0)
}

fn looks_like_filename(s: &str) -> bool {
    if s.len() < 3 || s.len() > 260 {
        return false;
    }
    if s.chars().any(|c| c.is_control() || c == '/' || c == '\\') {
        return false;
    }
    // Reject pure 32-char hex MD5
    if s.len() == 32 && s.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    if let Some((stem, ext)) = s.rsplit_once('.') {
        !stem.is_empty() && !ext.is_empty() && ext.len() <= 12 && ext.chars().all(|c| c.is_ascii_alphanumeric())
    } else {
        false
    }
}

/// 在 `hardlink.db` 中按 MD5 查回实际落盘路径（兼容 WeChat 4.x `image_hardlink_info_v4` / `file_hardlink_info_v4` / `video_hardlink_info_v4`）。
pub fn lookup_hardlink_path(
    hardlink_db_path: &Path,
    wxchat_base: &Path,
    kind: super::AttachmentKind,
    md5: &str,
) -> Option<PathBuf> {
    if md5.is_empty() || !hardlink_db_path.exists() {
        return None;
    }
    let conn = Connection::open_with_flags(
        hardlink_db_path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .ok()?;

    let (table, subroot, has_dir2) = match kind {
        super::AttachmentKind::Image => ("image_hardlink_info_v4", "msg/attach", true),
        super::AttachmentKind::File => ("file_hardlink_info_v4", "msg/file", false),
        super::AttachmentKind::Video => ("video_hardlink_info_v4", "msg/video", false),
        super::AttachmentKind::Voice => return None,
    };

    let sql = format!(
        "SELECT d1.username, COALESCE(d2.username, ''), h.file_name
         FROM {table} h
         LEFT JOIN dir2id d1 ON d1.rowid = h.dir1
         LEFT JOIN dir2id d2 ON d2.rowid = h.dir2
         WHERE LOWER(h.md5) = LOWER(?1)
         ORDER BY h.rowid DESC LIMIT 1"
    );
    let (dir1, dir2, fname): (String, String, String) = conn
        .query_row(&sql, [md5], |r| {
            Ok((
                r.get::<_, String>(0).unwrap_or_default(),
                r.get::<_, String>(1).unwrap_or_default(),
                r.get::<_, String>(2).unwrap_or_default(),
            ))
        })
        .ok()?;
    if fname.is_empty() {
        return None;
    }

    let base = wxchat_base.join(subroot.replace('/', std::path::MAIN_SEPARATOR_STR));
    let candidate = if has_dir2 {
        if !dir1.is_empty() && !dir2.is_empty() {
            let p1 = base.join(&dir1).join(&dir2).join("Img").join(&fname);
            if p1.is_file() {
                return Some(p1);
            }
            base.join(&dir1).join(&dir2).join(&fname)
        } else {
            base.join(&dir1).join(&fname)
        }
    } else if !dir1.is_empty() {
        base.join(&dir1).join(&fname)
    } else {
        base.join(&fname)
    };

    if candidate.is_file() {
        Some(candidate)
    } else {
        None
    }
}

/// 在 `<wxchat_base>/msg/video/<YYYY-MM>/` 或 `<wxchat_base>/msg/attach/<chat_md5>/<YYYY-MM>/Video/` 找视频文件。
pub fn find_video_file(
    wxchat_base: &Path,
    chat: &str,
    file_md5: &str,
    filename: Option<&str>,
    create_time: i64,
) -> Option<PathBuf> {
    let months = three_month_candidates(create_time);
    let video_root = wxchat_base.join("msg").join("video");
    let chat_dir = attach_root_for(wxchat_base).join(format!("{:x}", md5::compute(chat.as_bytes())));

    let mut names = Vec::new();
    if let Some(f) = filename {
        names.push(f.to_string());
    }
    if !file_md5.is_empty() {
        names.push(format!("{}.mp4", file_md5));
        names.push(format!("{}_raw.mp4", file_md5));
        names.push(format!("{}.mov", file_md5));
    }

    // 1. msg/video/<YYYY-MM>/<name>
    for ym in &months {
        let dir = video_root.join(ym);
        for n in &names {
            let p = dir.join(n);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir(&video_root) {
        for e in entries.flatten() {
            let d = e.path();
            if d.is_dir() {
                for n in &names {
                    let p = d.join(n);
                    if p.is_file() {
                        return Some(p);
                    }
                }
            }
        }
    }
    // 2. msg/attach/<chat_md5>/<YYYY-MM>/Video/<name>
    for ym in &months {
        let dir = chat_dir.join(ym).join("Video");
        for n in &names {
            let p = dir.join(n);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// 来自文件消息正文的原始文件名、内容校验值和字节数。
pub struct DocumentInfo {
    pub filename: String,
    pub md5: String,
    pub size: u64,
}

fn matches_document(path: &Path, doc: &DocumentInfo) -> Result<bool> {
    let meta = match path.symlink_metadata() {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file() || meta.len() != doc.size {
        return Ok(false);
    }
    let mut digest = md5::Context::new();
    std::io::copy(&mut std::fs::File::open(path)?, &mut digest)?;
    Ok(format!("{:x}", digest.compute()) == doc.md5)
}

fn find_doc_file(
    base: &Path,
    id: &AttachmentId,
    doc: &DocumentInfo,
    hardlink: Option<PathBuf>,
) -> Result<PathBuf> {
    if let Some(p) = hardlink {
        if p.canonicalize().is_ok_and(|real| real.starts_with(base)) && matches_document(&p, doc)? {
            return Ok(p);
        }
    }
    let root = base.join("msg/file");
    let chat = attach_root_for(base).join(format!("{:x}", md5::compute(id.chat.as_bytes())));
    let mut dirs = Vec::new();
    for month in three_month_candidates(id.create_time) {
        dirs.push(root.join(&month));
        dirs.push(chat.join(month).join("File"));
    }
    if let Ok(entries) = std::fs::read_dir(&root) {
        for entry in entries.flatten() {
            let dir = entry.path();
            if dir.is_dir() && !dirs.contains(&dir) {
                dirs.push(dir);
            }
        }
    }
    // 同名附件会被微信改为“文件(1).ext”。不能直接返回同名的旧版本。
    let name = Path::new(&doc.filename);
    let stem = name
        .file_stem()
        .and_then(|s| s.to_str())
        .context("文档文件名无效")?;
    for dir in dirs {
        if dir.is_symlink() {
            continue;
        }
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        };
        for entry in entries {
            let path = entry?.path();
            if path.extension() != name.extension() {
                continue;
            }
            let Some(candidate) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let numbered = candidate
                .strip_prefix(stem)
                .and_then(|s| s.trim_start().strip_prefix('('))
                .and_then(|s| s.strip_suffix(')'))
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|v| v.is_ascii_digit()));
            if (candidate == stem || numbered) && matches_document(&path, doc)? {
                return Ok(path);
            }
        }
    }
    Err(anyhow!(
        "本地未找到与消息大小及 MD5 一致的文档：{}",
        doc.filename
    ))
}

/// 从 `MessageResourceInfo.packed_info` (protobuf) 提取 32 字节 ASCII hex md5。
///
/// 主路径：搜 4 字节 marker `12 22 0a 20`（field=2 LEN, length=34, sub field=1 LEN, length=32），
/// 紧跟 32 字节 ASCII hex。
/// Fallback：扫整个 blob 找连续 32 字节合法 hex 字符。
pub fn extract_md5_from_packed_info(blob: &[u8]) -> Option<String> {
    const MARKER: &[u8; 4] = &[0x12, 0x22, 0x0A, 0x20];

    // 主路径
    if let Some(pos) = find_subslice(blob, MARKER) {
        let start = pos + MARKER.len();
        if start + 32 <= blob.len() {
            if let Ok(s) = std::str::from_utf8(&blob[start..start + 32]) {
                if s.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Some(s.to_ascii_lowercase());
                }
            }
        }
    }

    // Fallback：连续 32 字节合法 hex
    if blob.len() >= 32 {
        for start in 0..=blob.len() - 32 {
            let chunk = &blob[start..start + 32];
            if let Ok(s) = std::str::from_utf8(chunk) {
                if s.chars().all(|c| c.is_ascii_hexdigit()) {
                    return Some(s.to_ascii_lowercase());
                }
            }
        }
    }
    None
}

/// 简单的子串扫描（避免拉 memchr/memmem 依赖；blob 通常 < 1KB）
fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}

/// 在 `<attach_root>/<md5(chat)>/<YYYY-MM>/Img/<md5>[_t|_h].dat` 下找文件。
///
/// 优先级：full > `_h`（HD thumbnail）> `_t`（thumbnail）。返回最优的一个；
/// 找不到返回 None。
///
/// `attach_root` = `<wxchat_base>/msg/attach`。
/// `create_time` 用于先定位 `<YYYY-MM>` 子目录；找不到时再 fallback 全月份扫描，
/// 因为 WeChat 的 `YYYY-MM` 目录有时跟消息时间差 1 个月（按收到时间归档）。
pub fn find_dat_file(
    attach_root: &Path,
    chat: &str,
    file_md5: &str,
    create_time: i64,
) -> Option<PathBuf> {
    let chat_hash = format!("{:x}", md5::compute(chat.as_bytes()));
    let chat_dir = attach_root.join(&chat_hash);
    if !chat_dir.is_dir() {
        return None;
    }

    // 第一步：试 create_time 当月 + 前后各一个月（共 3 个候选目录）
    let candidates_ym: Vec<String> = three_month_candidates(create_time);
    for ym in &candidates_ym {
        let img_dir = chat_dir.join(ym).join("Img");
        if let Some(p) = pick_best_in_img_dir(&img_dir, file_md5) {
            return Some(p);
        }
    }

    // 第二步 fallback：扫整个 chat_dir 的所有月份子目录
    let entries = std::fs::read_dir(&chat_dir).ok()?;
    let mut all_months: Vec<PathBuf> = entries
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    // 已经试过的 3 个候选可以跳过，但成本极小；保留全量扫
    all_months.sort();
    for month_dir in all_months {
        let img_dir = month_dir.join("Img");
        if let Some(p) = pick_best_in_img_dir(&img_dir, file_md5) {
            return Some(p);
        }
    }
    None
}

fn pick_best_in_img_dir(img_dir: &Path, file_md5: &str) -> Option<PathBuf> {
    if !img_dir.is_dir() {
        return None;
    }
    let full = img_dir.join(format!("{}.dat", file_md5));
    if full.is_file() {
        return Some(full);
    }
    let hd = img_dir.join(format!("{}_h.dat", file_md5));
    if hd.is_file() {
        return Some(hd);
    }
    let thumb = img_dir.join(format!("{}_t.dat", file_md5));
    if thumb.is_file() {
        return Some(thumb);
    }
    None
}

fn three_month_candidates(unix_ts: i64) -> Vec<String> {
    use chrono::{Datelike, Duration};
    let dt = match chrono::Local.timestamp_opt(unix_ts, 0).single() {
        Some(d) => d,
        None => return Vec::new(),
    };
    let prev = dt - Duration::days(31);
    let next = dt + Duration::days(31);
    [prev, dt, next]
        .iter()
        .map(|d| format!("{:04}-{:02}", d.year(), d.month()))
        .collect()
}

/// 把 `<wxchat_base>` （即 `db_storage` 父目录）拼成 `<base>/msg/attach`。
pub fn attach_root_for(wxchat_base: &Path) -> PathBuf {
    wxchat_base.join("msg").join("attach")
}

/// 完整流程：用 `attachment_id` 拿 md5 + 找 .dat。失败返回带具体诊断信息的 `Err`。
///
/// `resource_db_path` 由 daemon 提供（DBCache 已经解密好）；
/// `attach_root` 由 caller 拼好（`attach_root_for(wxchat_base)`）。
/// 同步函数 — caller 在 `spawn_blocking` 里跑。
pub fn resolve_blocking(
    id: &AttachmentId,
    resource_db_path: &Path,
    attach_root: &Path,
) -> Result<ResolvedAttachment> {
    let wxchat_base = attach_root
        .parent()
        .and_then(|p| p.parent())
        .unwrap_or(attach_root);
    resolve_with_hardlink_blocking(id, resource_db_path, None, wxchat_base, None)
}

/// 完整解析（支持 image / video / file，兼容 message_resource.db + hardlink.db + 消息正文校验）。
pub fn resolve_with_hardlink_blocking(
    id: &AttachmentId,
    resource_db_path: &Path,
    hardlink_db_path: Option<&Path>,
    wxchat_base: &Path,
    document: Option<&DocumentInfo>,
) -> Result<ResolvedAttachment> {
    let attach_root = attach_root_for(wxchat_base);
    let lo32_type: i64 = match id.kind {
        super::AttachmentKind::Image => 3,
        super::AttachmentKind::Voice => 34,
        super::AttachmentKind::Video => 43,
        super::AttachmentKind::File => 49,
    };

    let meta = lookup_md5_blocking(
        resource_db_path,
        &id.chat,
        id.local_id,
        id.create_time,
        lo32_type,
    )?;

    let md5 = document
        .map(|d| d.md5.clone())
        .or_else(|| meta.as_ref().map(|m| m.md5.clone()))
        .unwrap_or_default();
    let filename = document
        .map(|d| d.filename.clone())
        .or_else(|| meta.as_ref().and_then(|m| m.filename.clone()));

    let hardlink_hit = hardlink_db_path
        .and_then(|hl| lookup_hardlink_path(hl, wxchat_base, id.kind, &md5));

    let found_path = match id.kind {
        super::AttachmentKind::Image => {
            if md5.is_empty() && hardlink_hit.is_none() {
                return Err(anyhow!(
                    "message_resource.db 中找不到 chat={} local_id={} type=3 的图片资源行",
                    id.chat,
                    id.local_id
                ));
            }
            find_dat_file(&attach_root, &id.chat, &md5, id.create_time)
                .or(hardlink_hit)
                .ok_or_else(|| {
                    anyhow!(
                        "找不到本地图片 .dat（md5={} chat={} create_time={}）— 微信可能尚未下载或已清理",
                        md5,
                        id.chat,
                        id.create_time
                    )
                })?
        }
        super::AttachmentKind::Video => find_video_file(
            wxchat_base,
            &id.chat,
            &md5,
            filename.as_deref(),
            id.create_time,
        )
        .or(hardlink_hit)
        .ok_or_else(|| {
            anyhow!(
                "找不到本地视频文件（md5={} filename={:?} chat={}）— 微信可能尚未下载该视频",
                md5,
                filename,
                id.chat
            )
        })?,
        super::AttachmentKind::File => find_doc_file(
            wxchat_base,
            id,
            document.context("缺少文档消息校验信息")?,
            hardlink_hit,
        )?,
        super::AttachmentKind::Voice => {
            return Err(anyhow!(
                "语音附件存储在 message/media_*.db 中，请走语音导出路径"
            ));
        }
    };

    let size = std::fs::metadata(&found_path).map(|m| m.len()).unwrap_or(0);
    Ok(ResolvedAttachment {
        id: id.clone(),
        md5,
        dat_path: found_path,
        size,
        filename,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn document_detail_join_and_duplicate_file_versions() {
        let dir = tempdir_for_test();
        let db = dir.join("resource.db");
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch("
            CREATE TABLE ChatName2Id(user_name TEXT);
            INSERT INTO ChatName2Id VALUES ('room');
            CREATE TABLE MessageResourceInfo(message_id INTEGER, chat_id INTEGER,
                message_local_id INTEGER, message_local_type INTEGER,
                message_create_time INTEGER, packed_info BLOB);
            CREATE TABLE MessageResourceDetail(resource_id INTEGER, message_id INTEGER, packed_info BLOB);
            INSERT INTO MessageResourceInfo VALUES (11,1,7,49,1000,x''),(12,1,7,49,2000,x'');
            INSERT INTO MessageResourceDetail VALUES (41,11,x'0a05612e747874'),(42,12,x'0a05622e747874');
        ").unwrap();
        let found = lookup_md5_blocking(&db, "room", 7, 1000, 49)
            .unwrap()
            .unwrap();
        assert_eq!(found.filename.as_deref(), Some("a.txt"));
        let id = AttachmentId {
            v: 1,
            chat: "room".into(),
            local_id: 7,
            create_time: 1000,
            kind: super::super::AttachmentKind::File,
            db: None,
        };
        let doc = DocumentInfo {
            filename: "a.txt".into(),
            size: 3,
            md5: format!("{:x}", md5::compute(b"new")),
        };
        let files = dir.join("msg/file/2026-12");
        std::fs::create_dir_all(&files).unwrap();
        std::fs::write(files.join("a.txt"), b"old").unwrap();
        assert!(find_doc_file(&dir, &id, &doc, None).is_err());
        std::fs::write(files.join("a(other).txt"), b"new").unwrap();
        assert!(find_doc_file(&dir, &id, &doc, None).is_err());
        let expected = files.join("a(2).txt");
        std::fs::write(&expected, b"new").unwrap();
        assert_eq!(find_doc_file(&dir, &id, &doc, None).unwrap(), expected);
        drop(conn);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn extract_md5_main_path() {
        // 构造一段含 12 22 0a 20 marker 的 blob
        let mut blob = vec![0xAA, 0xBB, 0xCC];
        blob.extend_from_slice(&[0x12, 0x22, 0x0A, 0x20]);
        blob.extend_from_slice(b"deadbeefcafebabe1234567890abcdef");
        blob.extend_from_slice(&[0xFF, 0xFF]);
        assert_eq!(
            extract_md5_from_packed_info(&blob),
            Some("deadbeefcafebabe1234567890abcdef".to_string())
        );
    }

    #[test]
    fn extract_md5_fallback_no_marker() {
        // 没有 marker，但 blob 里有合法 32 字节 hex
        let mut blob = vec![0xFF, 0x00];
        blob.extend_from_slice(b"00112233445566778899aabbccddeeff");
        blob.extend_from_slice(&[0x01]);
        assert_eq!(
            extract_md5_from_packed_info(&blob),
            Some("00112233445566778899aabbccddeeff".to_string())
        );
    }

    #[test]
    fn extract_md5_uppercase_normalized_to_lower() {
        let mut blob = vec![0x12, 0x22, 0x0A, 0x20];
        blob.extend_from_slice(b"DEADBEEFCAFEBABE1234567890ABCDEF");
        // 上游/CI/本地 file md5 都是 lowercase；强制小写化避免大小写不一致导致命中失败
        assert_eq!(
            extract_md5_from_packed_info(&blob),
            Some("deadbeefcafebabe1234567890abcdef".to_string())
        );
    }

    #[test]
    fn extract_md5_returns_none_on_garbage() {
        let blob = vec![0; 16];
        assert!(extract_md5_from_packed_info(&blob).is_none());
    }

    #[test]
    fn lookup_md5_prefers_exact_create_time_over_latest_reuse() {
        let dir = tempdir_for_test();
        let db_path = dir.join("message_resource.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute(
            "CREATE TABLE ChatName2Id (user_name TEXT)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO ChatName2Id (rowid, user_name) VALUES (1, 'room@chatroom')",
            [],
        )
        .unwrap();
        conn.execute(
            "CREATE TABLE MessageResourceInfo (
                chat_id INTEGER,
                message_local_id INTEGER,
                message_local_type INTEGER,
                message_create_time INTEGER,
                packed_info BLOB
            )",
            [],
        )
        .unwrap();

        let old_blob = {
            let mut blob = vec![0x12, 0x22, 0x0A, 0x20];
            blob.extend_from_slice(b"11111111111111111111111111111111");
            blob
        };
        let new_blob = {
            let mut blob = vec![0x12, 0x22, 0x0A, 0x20];
            blob.extend_from_slice(b"22222222222222222222222222222222");
            blob
        };

        conn.execute(
            "INSERT INTO MessageResourceInfo
             (chat_id, message_local_id, message_local_type, message_create_time, packed_info)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![1i64, 7i64, 3i64, 1000i64, old_blob],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO MessageResourceInfo
             (chat_id, message_local_id, message_local_type, message_create_time, packed_info)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            rusqlite::params![1i64, 7i64, 3i64, 2000i64, new_blob],
        )
        .unwrap();

        let old = lookup_md5_blocking(&db_path, "room@chatroom", 7, 1000, 3)
            .unwrap()
            .unwrap();
        let new = lookup_md5_blocking(&db_path, "room@chatroom", 7, 2000, 3)
            .unwrap()
            .unwrap();
        assert_eq!(old.md5, "11111111111111111111111111111111");
        assert_eq!(new.md5, "22222222222222222222222222222222");
    }

    #[test]
    fn three_month_candidates_includes_prev_curr_next() {
        // 2025-08-15 (mid-month) → 2025-07, 2025-08, 2025-09
        let ts = chrono::Local
            .with_ymd_and_hms(2025, 8, 15, 12, 0, 0)
            .unwrap()
            .timestamp();
        let v = three_month_candidates(ts);
        assert!(v.contains(&"2025-07".to_string()));
        assert!(v.contains(&"2025-08".to_string()));
        assert!(v.contains(&"2025-09".to_string()));
    }

    #[test]
    fn pick_best_prefers_full_then_h_then_t() {
        let tmp = tempdir_for_test();
        let img = tmp.join("Img");
        std::fs::create_dir_all(&img).unwrap();
        let md5 = "abcd1234";
        std::fs::write(img.join(format!("{}_t.dat", md5)), b"thumb").unwrap();
        std::fs::write(img.join(format!("{}_h.dat", md5)), b"hd").unwrap();
        // 只有 _t / _h 时取 _h
        assert_eq!(
            pick_best_in_img_dir(&img, md5).unwrap().file_name().unwrap(),
            format!("{}_h.dat", md5).as_str()
        );
        // 加 full 后取 full
        std::fs::write(img.join(format!("{}.dat", md5)), b"full").unwrap();
        assert_eq!(
            pick_best_in_img_dir(&img, md5).unwrap().file_name().unwrap(),
            format!("{}.dat", md5).as_str()
        );
    }

    #[test]
    fn extract_filename_and_hardlink_v4_lookup_work() {
        // Nested protobuf {1: {1: "quarterly_report.pdf"}}
        let name = b"quarterly_report.pdf";
        let mut inner = vec![0x0A, name.len() as u8];
        inner.extend_from_slice(name);
        let mut blob = vec![0x0A, inner.len() as u8];
        blob.extend_from_slice(&inner);
        assert_eq!(
            extract_filename_from_packed_info(&blob),
            Some("quarterly_report.pdf".to_string())
        );

        let root = tempdir_for_test();
        let hl_db = root.join("hardlink.db");
        let conn = Connection::open(&hl_db).unwrap();
        conn.execute_batch(
            "CREATE TABLE dir2id(username TEXT);
             INSERT INTO dir2id(rowid, username) VALUES (1, '2026-12');
             CREATE TABLE file_hardlink_info_v4(md5 TEXT, dir1 INTEGER, dir2 INTEGER, file_name TEXT);
             INSERT INTO file_hardlink_info_v4 VALUES ('abcdef0123456789abcdef0123456789', 1, 0, 'spec.pdf');",
        )
        .unwrap();
        let target = root.join("msg/file/2026-12/spec.pdf");
        std::fs::create_dir_all(target.parent().unwrap()).unwrap();
        std::fs::write(&target, b"%PDF-1.7").unwrap();

        let found = lookup_hardlink_path(
            &hl_db,
            &root,
            super::super::AttachmentKind::File,
            "abcdef0123456789abcdef0123456789",
        );
        assert_eq!(found, Some(target));
        let _ = std::fs::remove_dir_all(&root);
    }

    fn tempdir_for_test() -> PathBuf {
        let pid = std::process::id();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("wx-cli-attach-test-{}-{}", pid, nanos));
        std::fs::create_dir_all(&p).unwrap();
        p
    }
}
