//! Media & Emoticon tools:
//! - Batch `.dat` image decryption (including deleted-chat `msg/attach/<hash>` recovery)
//! - Voice listing, SILK `0x02` prefix stripping, and optional WAV decoding via `silk_v3_decoder` / `ffmpeg`
//! - Emoticon/Sticker catalog (`emoticon/emoticon.db`) and offline AES-128-CBC sticker cache decryption

use aes::Aes128;
use anyhow::{bail, Context, Result};
use cbc::cipher::{BlockDecryptMut, KeyIvInit};
use cbc::Decryptor;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::attachment::{decoder, image_key};
use crate::config;
use crate::crypto::sqlcipher;

type Aes128CbcDec = Decryptor<Aes128>;
type Block128 = aes::cipher::Block<Aes128>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StickerEntry {
    pub md5: String,
    pub category: String,
    pub product_id: String,
    pub package_name: String,
    pub cdn_url: String,
    pub thumb_url: String,
    pub local_cache_path: Option<String>,
}

/// Strip WeChat's leading `0x02` byte before `#!SILK_V3` if present.
pub fn strip_wechat_silk_prefix(data: &[u8]) -> &[u8] {
    if data.len() > 10 && data[0] == 0x02 && &data[1..10] == b"#!SILK_V3" {
        &data[1..]
    } else {
        data
    }
}

/// Detect standard image/media format from magic bytes.
pub fn sniff_media_ext(data: &[u8]) -> &'static str {
    if data.starts_with(b"\xff\xd8\xff") {
        "jpg"
    } else if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        "png"
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        "gif"
    } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        "webp"
    } else if data.starts_with(b"wxgf") {
        "wxgf"
    } else if data.len() >= 12 && &data[4..8] == b"ftyp" {
        "mp4"
    } else if data.starts_with(b"BM") {
        "bmp"
    } else {
        "bin"
    }
}

/// Derive WeChat 4.x offline sticker local cache key: `md5("{kvcomm_code}{clean_wxid}EMOTICON")` (16 bytes).
pub fn derive_emoticon_aes_key(kvcomm_code: &str, wxid: &str) -> [u8; 16] {
    let clean_wxid = strip_wxid_suffix(wxid);
    let seed = format!("{}{}EMOTICON", kvcomm_code, clean_wxid);
    md5::compute(seed.as_bytes()).0
}

fn strip_wxid_suffix(wxid: &str) -> &str {
    if let Some((prefix, suffix)) = wxid.rsplit_once('_') {
        if suffix.len() == 4 && suffix.chars().all(|c| c.is_ascii_hexdigit()) && !prefix.is_empty()
        {
            return prefix;
        }
    }
    wxid
}

/// Decrypt AES-128-CBC sticker blob with `IV = key` and strip PKCS#7 padding if valid.
pub fn decrypt_emoticon_aes_cbc(cipher: &[u8], key: &[u8; 16]) -> Option<Vec<u8>> {
    if cipher.len() < 16 || cipher.len() % 16 != 0 {
        return None;
    }
    let mut blocks: Vec<Block128> = cipher
        .chunks_exact(16)
        .map(Block128::clone_from_slice)
        .collect();
    Aes128CbcDec::new(key.into(), key.into()).decrypt_blocks_mut(&mut blocks);
    let mut out: Vec<u8> = blocks.iter().flat_map(|b| b.iter().copied()).collect();
    if let Some(&pad) = out.last() {
        let p = pad as usize;
        if p >= 1 && p <= 16 && out.len() >= p && out[out.len() - p..].iter().all(|&b| b == pad) {
            out.truncate(out.len() - p);
        }
    }
    let ext = sniff_media_ext(&out);
    if matches!(ext, "gif" | "png" | "jpg" | "webp" | "wxgf") {
        Some(out)
    } else {
        None
    }
}

/// Collect candidate `kvcomm` numeric/hex codes from `<wxchat_base>/kvcomm` filenames for offline sticker decryption.
fn collect_kvcomm_codes(wxchat_base: &Path) -> Vec<String> {
    let mut codes = Vec::new();
    let mut seen = HashSet::new();
    let kv_dir = wxchat_base.join("kvcomm");
    if let Ok(entries) = std::fs::read_dir(&kv_dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            // Filenames often look like `key_1234567890_...` or `1234567890.dat`
            for token in name.split(|c: char| !c.is_ascii_alphanumeric()) {
                if token.len() >= 4 && token.len() <= 20 && token.chars().all(|c| c.is_ascii_digit())
                {
                    if seen.insert(token.to_string()) {
                        codes.push(token.to_string());
                    }
                }
            }
        }
    }
    codes
}

/// Batch decrypt all `.dat` files in `input_dir` into `output_dir`, writing a manifest JSON.
pub fn batch_decrypt_dat_dir(
    input_dir: &Path,
    output_dir: &Path,
    limit: Option<usize>,
) -> Result<Value> {
    if !input_dir.exists() {
        bail!("输入路径不存在: {}", input_dir.display());
    }
    std::fs::create_dir_all(output_dir)?;

    // Attempt to load V2 image key from config if available
    let v2_material = load_optional_v2_key();

    let mut dat_files = Vec::new();
    if input_dir.is_file() {
        dat_files.push(input_dir.to_path_buf());
    } else {
        collect_dat_recursive(input_dir, &mut dat_files);
    }
    dat_files.sort();
    if let Some(max_n) = limit {
        dat_files.truncate(max_n);
    }

    let mut decoded_count = 0usize;
    let mut failed_count = 0usize;
    let mut items = Vec::new();
    let mut errors = Vec::new();

    for path in &dat_files {
        let raw = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) => {
                failed_count += 1;
                errors.push(json!({ "path": path.display().to_string(), "error": e.to_string() }));
                continue;
            }
        };
        let v2_ref = match v2_material.as_ref() {
            Some(km) => decoder::V2KeyMaterial {
                aes_key: Some(&km.aes_key),
                xor_key: km.xor_key,
            },
            None => decoder::V2KeyMaterial::default(),
        };
        match decoder::dispatch(&raw, v2_ref) {
            Ok(dec) => {
                let rel = path.strip_prefix(input_dir).unwrap_or(path);
                let stem = rel
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("image");
                let ext = if dec.format.is_empty() || dec.format == "bin" {
                    sniff_media_ext(&dec.data)
                } else {
                    dec.format
                };
                let rel_parent = rel.parent().unwrap_or(Path::new(""));
                let dest_dir = output_dir.join(rel_parent);
                let _ = std::fs::create_dir_all(&dest_dir);
                let dest = dest_dir.join(format!("{}.{}", stem, ext));
                if let Err(e) = std::fs::write(&dest, &dec.data) {
                    failed_count += 1;
                    errors.push(json!({ "path": path.display().to_string(), "error": e.to_string() }));
                    continue;
                }
                decoded_count += 1;
                items.push(json!({
                    "source": path.display().to_string(),
                    "output": dest.display().to_string(),
                    "format": ext,
                    "decoder": dec.decoder,
                    "bytes": dec.data.len(),
                }));
            }
            Err(e) => {
                failed_count += 1;
                if errors.len() < 50 {
                    errors.push(json!({ "path": path.display().to_string(), "error": e.to_string() }));
                }
            }
        }
    }

    let manifest = json!({
        "input_dir": input_dir.display().to_string(),
        "output_dir": output_dir.display().to_string(),
        "total_scanned": dat_files.len(),
        "decoded": decoded_count,
        "failed": failed_count,
        "items": items,
        "errors": errors,
    });
    let _ = std::fs::write(
        output_dir.join("decrypt_manifest.json"),
        serde_json::to_string_pretty(&manifest)?,
    );
    Ok(manifest)
}

fn collect_dat_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            collect_dat_recursive(&p, out);
        } else if p
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.eq_ignore_ascii_case("dat"))
            .unwrap_or(false)
        {
            out.push(p);
        }
    }
}

fn load_optional_v2_key() -> Option<image_key::ImageKeyMaterial> {
    let cfg = config::load_config().ok()?;
    let wxchat_base = cfg.db_dir.parent()?;
    let wxid = wxchat_base.file_name()?.to_str()?;
    let provider = image_key::default_provider()?;
    provider.get_key(wxid).ok()
}

/// Optional SILK -> 16kHz mono WAV decode using external `silk_v3_decoder` + `ffmpeg` if installed.
pub fn decode_silk_to_wav(silk_bytes: &[u8], out_wav: &Path) -> Result<String> {
    let stripped = strip_wechat_silk_prefix(silk_bytes);
    let tmp_dir = std::env::temp_dir().join(format!("wx-silk-{}", std::process::id()));
    std::fs::create_dir_all(&tmp_dir)?;
    let silk_tmp = tmp_dir.join("input.silk");
    let pcm_tmp = tmp_dir.join("output.pcm");
    std::fs::write(&silk_tmp, stripped)?;

    // Try silk_v3_decoder (or decoder) -> pcm -> ffmpeg -> wav
    let mut decoded_pcm = false;
    for bin in ["silk_v3_decoder", "silk-decoder"] {
        let mut cmd = std::process::Command::new(bin);
        cmd.args([
            silk_tmp.to_string_lossy().as_ref(),
            pcm_tmp.to_string_lossy().as_ref(),
        ])
        .stdin(std::process::Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        if let Ok(status) = cmd.status() {
            if status.success() && pcm_tmp.exists() {
                decoded_pcm = true;
                break;
            }
        }
    }

    if decoded_pcm {
        let mut cmd = std::process::Command::new("ffmpeg");
        cmd.args([
            "-y",
            "-f",
            "s16le",
            "-ar",
            "24000",
            "-ac",
            "1",
            "-i",
            pcm_tmp.to_string_lossy().as_ref(),
            out_wav.to_string_lossy().as_ref(),
        ])
        .stdin(std::process::Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000);
        }
        let status = cmd.status();
        let _ = std::fs::remove_dir_all(&tmp_dir);
        if let Ok(st) = status {
            if st.success() {
                return Ok("silk_v3_decoder+ffmpeg".to_string());
            }
        }
    }

    // Fallback: direct ffmpeg (some builds ship libsilk / silk demuxer)
    let mut cmd = std::process::Command::new("ffmpeg");
    cmd.args([
        "-y",
        "-i",
        silk_tmp.to_string_lossy().as_ref(),
        "-ar",
        "16000",
        "-ac",
        "1",
        out_wav.to_string_lossy().as_ref(),
    ])
    .stdin(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let status = cmd.status();
    let _ = std::fs::remove_dir_all(&tmp_dir);
    if let Ok(st) = status {
        if st.success() {
            return Ok("ffmpeg".to_string());
        }
    }

    bail!(
        "无法将 SILK 解码为 WAV：未找到可用的 silk_v3_decoder + ffmpeg。\n\
         请先不加 --decode-wav 导出原始 .silk 文件，或安装 silk_v3_decoder 与 ffmpeg 后重试。"
    )
}

/// List voice messages in `message/media_*.db` (optionally filtered by chat username).
pub fn list_voices(chat: Option<&str>, limit: usize) -> Result<Value> {
    let cfg = config::load_config().context("请先 wx init")?;
    let keys_raw: Value =
        serde_json::from_str(&std::fs::read_to_string(&cfg.keys_file).context("读取密钥失败")?)?;
    let all_keys = crate::daemon::extract_keys(&keys_raw);

    let mut rows_out: Vec<Value> = Vec::new();
    for idx in 0..8 {
        let rel = format!("message/media_{}.db", idx);
        let Some(key) = all_keys.get(&rel) else {
            continue;
        };
        let path = cfg
            .db_dir
            .join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
        if !path.exists() {
            continue;
        }
        let Ok(conn) = sqlcipher::open_encrypted_readonly(&path, key) else {
            continue;
        };
        let mut id2u: HashMap<i64, String> = HashMap::new();
        if let Ok(mut st) = conn.prepare("SELECT rowid, user_name FROM Name2Id") {
            if let Ok(it) = st.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))
            {
                for (id, u) in it.flatten() {
                    id2u.insert(id, u);
                }
            }
        }
        let Ok(mut stmt) = conn.prepare(
            "SELECT chat_name_id, local_id, svr_id, create_time, length(voice_data)
             FROM VoiceInfo
             ORDER BY create_time DESC LIMIT ?1",
        ) else {
            continue;
        };
        let chat_low = chat.map(|c| c.to_lowercase());
        if let Ok(it) = stmt.query_map([(limit * 3).max(100) as i64], |r| {
            Ok((
                r.get::<_, i64>(0).unwrap_or(0),
                r.get::<_, i64>(1).unwrap_or(0),
                r.get::<_, i64>(2).unwrap_or(0),
                r.get::<_, i64>(3).unwrap_or(0),
                r.get::<_, i64>(4).unwrap_or(0),
            ))
        }) {
            for (cid, lid, svrid, ts, bytes) in it.flatten() {
                let uname = id2u.get(&cid).cloned().unwrap_or_default();
                if let Some(ref cf) = chat_low {
                    if !uname.to_lowercase().contains(cf) {
                        continue;
                    }
                }
                rows_out.push(json!({
                    "source_db": rel,
                    "username": uname,
                    "local_id": lid,
                    "svr_id": svrid,
                    "timestamp": ts,
                    "time": crate::daemon::query::fmt_time(ts, "%Y-%m-%d %H:%M"),
                    "bytes": bytes,
                }));
            }
        };
    }

    rows_out.sort_by_key(|v| std::cmp::Reverse(v["timestamp"].as_i64().unwrap_or(0)));
    rows_out.truncate(limit);
    Ok(json!({
        "count": rows_out.len(),
        "voices": rows_out,
    }))
}

/// List stickers from `emoticon/emoticon.db` and correlate local cached files.
pub fn list_stickers(category: Option<&str>, limit: usize) -> Result<Value> {
    let cfg = config::load_config().context("请先 wx init")?;
    let keys_raw: Value =
        serde_json::from_str(&std::fs::read_to_string(&cfg.keys_file).context("读取密钥失败")?)?;
    let all_keys = crate::daemon::extract_keys(&keys_raw);
    let key = all_keys
        .get("emoticon/emoticon.db")
        .context("all_keys.json 缺少 emoticon/emoticon.db 密钥，请先运行 sudo wx key extract")?;
    let db_path = cfg.db_dir.join("emoticon").join("emoticon.db");
    let conn = sqlcipher::open_encrypted_readonly(&db_path, key)?;

    let wxchat_base = cfg.db_dir.parent().unwrap_or(&cfg.db_dir);
    let cache_index = index_local_emoticon_files(wxchat_base);
    let entries = load_stickers_from_conn(&conn, &cache_index, category, limit);

    Ok(json!({
        "count": entries.len(),
        "cached_local_files": cache_index.len(),
        "stickers": entries,
    }))
}

/// Load sticker metadata from an open `emoticon.db` connection (shared by prod & tests).
pub fn load_stickers_from_conn(
    conn: &Connection,
    cache_index: &HashMap<String, PathBuf>,
    category_filter: Option<&str>,
    limit: usize,
) -> Vec<StickerEntry> {
    let mut pkg_names: HashMap<String, String> = HashMap::new();
    for sql in [
        "SELECT product_id, name FROM kStoreEmoticonPackageTable",
        "SELECT product_id, panel_name FROM kStoreEmoticonPackageTable",
    ] {
        if let Ok(mut st) = conn.prepare(sql) {
            if let Ok(rows) = st.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0).unwrap_or_default(),
                    r.get::<_, String>(1).unwrap_or_default(),
                ))
            }) {
                for (pid, name) in rows.flatten() {
                    if !pid.is_empty() && !name.is_empty() {
                        pkg_names.insert(pid, name);
                    }
                }
                break;
            }
        }
    }

    let mut fav_set: HashSet<String> = HashSet::new();
    for table in ["kFavEmoticonOrderTable", "kCustomEmoticonOrderTable"] {
        if let Ok(mut st) = conn.prepare(&format!("SELECT md5 FROM {}", table)) {
            if let Ok(rows) = st.query_map([], |r| r.get::<_, String>(0)) {
                for m in rows.flatten() {
                    fav_set.insert(m.to_lowercase());
                }
            }
        }
    }

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let filter_low = category_filter.map(|s| s.to_lowercase());

    // 1. Non-store (custom/favorite) emoticons
    if let Ok(mut st) = conn.prepare(
        "SELECT md5, COALESCE(cdn_url, ''), COALESCE(thumb_url, ''), COALESCE(product_id, '')
         FROM kNonStoreEmoticonTable",
    ) {
        if let Ok(rows) = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0).unwrap_or_default(),
                r.get::<_, String>(1).unwrap_or_default(),
                r.get::<_, String>(2).unwrap_or_default(),
                r.get::<_, String>(3).unwrap_or_default(),
            ))
        }) {
            for (md5, cdn, thumb, pid) in rows.flatten() {
                let m = md5.to_lowercase();
                if m.is_empty() || !seen.insert(m.clone()) {
                    continue;
                }
                let cat = if fav_set.contains(&m) {
                    "favorite"
                } else {
                    "custom"
                };
                if let Some(ref f) = filter_low {
                    if f != "all" && f != cat {
                        continue;
                    }
                }
                let pkg = pkg_names.get(&pid).cloned().unwrap_or_default();
                out.push(StickerEntry {
                    local_cache_path: cache_index.get(&m).map(|p| p.display().to_string()),
                    md5: m,
                    category: cat.to_string(),
                    product_id: pid,
                    package_name: pkg,
                    cdn_url: cdn,
                    thumb_url: thumb,
                });
                if out.len() >= limit {
                    return out;
                }
            }
        }
    }

    // 2. Store emoticons
    if let Ok(mut st) = conn.prepare(
        "SELECT md5, COALESCE(product_id, '') FROM kStoreEmoticonFilesTable",
    ) {
        if let Ok(rows) = st.query_map([], |r| {
            Ok((
                r.get::<_, String>(0).unwrap_or_default(),
                r.get::<_, String>(1).unwrap_or_default(),
            ))
        }) {
            for (md5, pid) in rows.flatten() {
                let m = md5.to_lowercase();
                if m.is_empty() || !seen.insert(m.clone()) {
                    continue;
                }
                let cat = "store";
                if let Some(ref f) = filter_low {
                    if f != "all" && f != cat {
                        continue;
                    }
                }
                let pkg = pkg_names.get(&pid).cloned().unwrap_or_default();
                out.push(StickerEntry {
                    local_cache_path: cache_index.get(&m).map(|p| p.display().to_string()),
                    md5: m,
                    category: cat.to_string(),
                    product_id: pid,
                    package_name: pkg,
                    cdn_url: String::new(),
                    thumb_url: String::new(),
                });
                if out.len() >= limit {
                    break;
                }
            }
        }
    }

    out
}

fn index_local_emoticon_files(wxchat_base: &Path) -> HashMap<String, PathBuf> {
    let mut map = HashMap::new();
    for rel in ["cache/emoticon", "msg/emoticon", "emoticon"] {
        let root = wxchat_base.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
        if root.is_dir() {
            scan_emoticon_dir(&root, &mut map);
        }
    }
    map
}

fn scan_emoticon_dir(dir: &Path, out: &mut HashMap<String, PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        if p.is_dir() {
            scan_emoticon_dir(&p, out);
        } else if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
            let clean = stem.trim_end_matches("_thumb").to_lowercase();
            if clean.len() == 32 && clean.chars().all(|c| c.is_ascii_hexdigit()) {
                out.entry(clean).or_insert(p);
            }
        }
    }
}

/// Export local cached stickers (decrypting AES-128-CBC cache blobs offline when encrypted).
pub fn export_stickers(
    output_dir: &Path,
    category: Option<&str>,
    limit: usize,
    kvcomm_override: Option<&str>,
) -> Result<Value> {
    let cfg = config::load_config().context("请先 wx init")?;
    let wxchat_base = cfg.db_dir.parent().unwrap_or(&cfg.db_dir);
    let wxid = wxchat_base
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or_default();

    let mut candidate_keys: Vec<[u8; 16]> = Vec::new();
    if let Some(code) = kvcomm_override {
        candidate_keys.push(derive_emoticon_aes_key(code, wxid));
    }
    for code in collect_kvcomm_codes(wxchat_base) {
        candidate_keys.push(derive_emoticon_aes_key(&code, wxid));
    }

    let list_val = list_stickers(category, limit)?;
    let stickers: Vec<StickerEntry> =
        serde_json::from_value(list_val["stickers"].clone()).unwrap_or_default();

    std::fs::create_dir_all(output_dir)?;
    let mut exported = 0usize;
    let mut missing_local = 0usize;
    let mut decrypt_failed = 0usize;
    let mut outputs = Vec::new();

    for st in &stickers {
        let Some(ref src_str) = st.local_cache_path else {
            missing_local += 1;
            continue;
        };
        let Ok(raw) = std::fs::read(src_str) else {
            missing_local += 1;
            continue;
        };

        let plain = if matches!(sniff_media_ext(&raw), "gif" | "png" | "jpg" | "webp") {
            Some(raw)
        } else {
            candidate_keys
                .iter()
                .find_map(|k| decrypt_emoticon_aes_cbc(&raw, k))
        };

        match plain {
            Some(bytes) => {
                let ext = sniff_media_ext(&bytes);
                let dest = output_dir.join(format!("{}.{}", st.md5, ext));
                std::fs::write(&dest, &bytes)?;
                exported += 1;
                outputs.push(json!({
                    "md5": st.md5,
                    "category": st.category,
                    "package_name": st.package_name,
                    "format": ext,
                    "bytes": bytes.len(),
                    "output": dest.display().to_string(),
                }));
            }
            None => {
                decrypt_failed += 1;
            }
        }
    }

    Ok(json!({
        "output_dir": output_dir.display().to_string(),
        "total_listed": stickers.len(),
        "exported": exported,
        "missing_local": missing_local,
        "decrypt_failed": decrypt_failed,
        "items": outputs,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use cbc::cipher::BlockEncryptMut;
    use cbc::Encryptor;

    #[test]
    fn strip_silk_prefix_handles_wechat_header() {
        let with_prefix = b"\x02#!SILK_V3payload";
        assert_eq!(strip_wechat_silk_prefix(with_prefix), b"#!SILK_V3payload");
        let plain = b"#!SILK_V3payload";
        assert_eq!(strip_wechat_silk_prefix(plain), b"#!SILK_V3payload");
    }

    #[test]
    fn emoticon_key_derivation_and_aes_cbc_roundtrip() {
        let key = derive_emoticon_aes_key("123456", "wxid_demo_abcd");
        let key_clean = derive_emoticon_aes_key("123456", "wxid_demo");
        assert_eq!(key, key_clean);

        // Encrypt a synthetic GIF header + PKCS7 padding using AES-128-CBC (IV=key)
        let mut plain = b"GIF89a\x01\x00\x01\x00\x80\x00\x00".to_vec(); // 13 bytes
        let pad_len = 16 - (plain.len() % 16);
        plain.extend(std::iter::repeat(pad_len as u8).take(pad_len));

        let mut blocks: Vec<Block128> = plain
            .chunks_exact(16)
            .map(Block128::clone_from_slice)
            .collect();
        Encryptor::<Aes128>::new((&key).into(), (&key).into()).encrypt_blocks_mut(&mut blocks);
        let cipher: Vec<u8> = blocks.iter().flat_map(|b| b.iter().copied()).collect();

        let dec = decrypt_emoticon_aes_cbc(&cipher, &key).expect("must decrypt GIF");
        assert_eq!(&dec[..6], b"GIF89a");
        assert_eq!(sniff_media_ext(&dec), "gif");
    }

    #[test]
    fn load_stickers_reads_emoticon_schema() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE kStoreEmoticonPackageTable(product_id TEXT, name TEXT);
             CREATE TABLE kFavEmoticonOrderTable(md5 TEXT);
             CREATE TABLE kCustomEmoticonOrderTable(md5 TEXT);
             CREATE TABLE kNonStoreEmoticonTable(md5 TEXT, cdn_url TEXT, thumb_url TEXT, product_id TEXT);
             CREATE TABLE kStoreEmoticonFilesTable(md5 TEXT, product_id TEXT);
             INSERT INTO kStoreEmoticonPackageTable VALUES ('pkg1', '猫猫表情');
             INSERT INTO kFavEmoticonOrderTable VALUES ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa');
             INSERT INTO kNonStoreEmoticonTable VALUES ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'https://x/a', '', '');
             INSERT INTO kStoreEmoticonFilesTable VALUES ('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'pkg1');",
        )
        .unwrap();

        let all = load_stickers_from_conn(&conn, &HashMap::new(), None, 50);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].category, "favorite");
        assert_eq!(all[1].category, "store");
        assert_eq!(all[1].package_name, "猫猫表情");
    }
}
