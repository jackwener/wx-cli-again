//! Windows V2 image AES key 离线提取（零进程触碰）。
//!
//! 安全边界：daemon 与查询路径绝不调用 `OpenProcess` / `ReadProcessMemory` 接触 `Weixin.exe`。
//!
//! 两级纯离线策略：
//! 1. **主路径（磁盘 `kvcomm` 派生）**：扫描 `WX_KVCOMM_DIR`、`%APPDATA%\Tencent\xwechat`、
//!    `%LOCALAPPDATA%\Tencent\xwechat` 及 `db_dir` 邻近目录中的 `key_<uin>_*.statistic` 文件，
//!    按 `md5(str(uin) + wxid).hex()[:16]` 派生 AES key（`xor_key = uin & 0xFF`），
//!    并用 V2 模板密文块反验。
//! 2. **兜底路径（纯离线 CPU 派生）**：当 `wxid` 带 4 位 hex 后缀且本地 V2 样本足够投票出
//!    `xor_key` 时，离线搜索满足 `md5(str(uin))[:4] == suffix` 且 `uin & 0xFF == xor_key`
//!    的 2^24 空间并反验 V2 模板（与 macOS 离线方案一致，全程零进程访问）。

use anyhow::{bail, Result};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};

use crate::config;

use super::{
    attach_root_for_db_dir, configured_db_dir_for_wxid, derive_xor_key_from_v2_dat,
    find_v2_template_ciphertexts, normalize_wxid, verify_aes_key, wxid_from_db_dir,
    ImageKeyMaterial, ImageKeyProvider,
};

const MAX_KVCOMM_DEPTH: usize = 6;

pub struct WindowsImageKeyProvider {
    configured_db_dir: Result<PathBuf, String>,
    cache: Mutex<HashMap<String, ImageKeyMaterial>>,
}

impl WindowsImageKeyProvider {
    pub fn from_current_config() -> Self {
        let configured_db_dir = config::load_config()
            .map(|cfg| cfg.db_dir)
            .map_err(|err| err.to_string());
        Self {
            configured_db_dir,
            cache: Mutex::new(HashMap::new()),
        }
    }
}

impl ImageKeyProvider for WindowsImageKeyProvider {
    fn get_key(&self, wxid: &str) -> Result<ImageKeyMaterial> {
        let cache_key = wxid.trim().to_string();
        if let Some(found) = self.cache.lock().unwrap().get(&cache_key).copied() {
            return Ok(found);
        }

        let configured_db_dir = self
            .configured_db_dir
            .as_ref()
            .map_err(|err| anyhow::anyhow!("读取 config.db_dir 失败: {}", err))?;
        let db_dir = configured_db_dir_for_wxid(configured_db_dir, wxid);
        let attach_dir = attach_root_for_db_dir(&db_dir);
        let key = derive_key_for_paths(&db_dir, &attach_dir, wxid)?;
        self.cache.lock().unwrap().insert(cache_key, key);
        Ok(key)
    }
}

fn derive_key_for_paths(
    db_dir: &Path,
    attach_dir: &Path,
    requested_wxid: &str,
) -> Result<ImageKeyMaterial> {
    let templates = find_v2_template_ciphertexts(attach_dir, 3, 64)?;
    if templates.is_empty() {
        bail!("在 {} 下找不到 V2 模板文件", attach_dir.display());
    }

    // 1) 主路径：通过磁盘 key_<uin>_*.statistic 文件纯离线派生
    if let Some(found) = find_via_kvcomm_windows(db_dir, requested_wxid, &templates) {
        return Ok(found);
    }

    // 2) 兜底路径：纯离线 CPU 派生（不触碰 Weixin.exe 进程）
    if let Some((raw_wxid, norm_wxid, suffix)) = extract_wxid_parts(db_dir) {
        if let Some((xor_key, _, _)) = derive_xor_key_from_v2_dat(attach_dir, 10, 3)? {
            let candidates = if raw_wxid == norm_wxid {
                vec![raw_wxid.as_str()]
            } else {
                vec![norm_wxid.as_str(), raw_wxid.as_str()]
            };
            for wxid in candidates {
                if let Some(aes_key) = bruteforce_aes_key(xor_key, &suffix, wxid, &templates)? {
                    return Ok(ImageKeyMaterial { aes_key, xor_key });
                }
            }
        }
    }

    bail!(
        "Windows V2 图片密钥离线派生失败（未在 kvcomm 中找到匹配记录，且离线后缀推导未命中）。\n{}",
        super::IMAGE_KEY_MISSING_HINT
    )
}

fn find_via_kvcomm_windows(
    db_dir: &Path,
    requested_wxid: &str,
    templates: &[[u8; 16]],
) -> Option<ImageKeyMaterial> {
    let wxids = collect_wxid_candidates(db_dir, requested_wxid);
    if wxids.is_empty() {
        return None;
    }

    let mut checked_codes = BTreeSet::<u32>::new();
    for root in kvcomm_search_roots(db_dir) {
        if !root.is_dir() {
            continue;
        }
        let mut codes = BTreeSet::<u32>::new();
        collect_kvcomm_codes_recursive(&root, 0, &mut codes);
        for &code in &codes {
            if !checked_codes.insert(code) {
                continue;
            }
            for wxid in &wxids {
                let candidate = derive_image_key_material(code, wxid);
                if verify_aes_key(&candidate.aes_key, templates) {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn kvcomm_search_roots(db_dir: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let mut push_unique = |p: PathBuf| {
        if !roots.contains(&p) {
            roots.push(p);
        }
    };
    if let Ok(explicit) = std::env::var("WX_KVCOMM_DIR") {
        let trimmed = explicit.trim();
        if !trimmed.is_empty() {
            push_unique(PathBuf::from(trimmed));
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        let base = PathBuf::from(appdata).join("Tencent");
        push_unique(base.join("xwechat"));
        push_unique(base.join("WeChat"));
    }
    if let Ok(local_appdata) = std::env::var("LOCALAPPDATA") {
        let base = PathBuf::from(local_appdata).join("Tencent");
        push_unique(base.join("xwechat"));
        push_unique(base.join("WeChat"));
    }
    if let Some(config_dir) = dirs::config_dir() {
        push_unique(config_dir.join("Tencent").join("xwechat"));
    }
    if let Some(acct_dir) = db_dir.parent() {
        if let Some(files_root) = acct_dir.parent() {
            if let Some(parent) = files_root.parent() {
                push_unique(parent.join("app_data").join("net").join("kvcomm"));
            }
        }
        push_unique(acct_dir.to_path_buf());
    }
    roots
}

fn is_skipped_kvcomm_dir(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "msg" | "db_storage" | "cache" | "temp" | "file" | "video" | "image" | "voice"
    )
}

fn collect_kvcomm_codes_recursive(dir: &Path, depth: usize, codes: &mut BTreeSet<u32>) {
    if depth > MAX_KVCOMM_DEPTH {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|v| v.to_str()) else {
            continue;
        };
        if file_type.is_dir() {
            if !is_skipped_kvcomm_dir(name) {
                collect_kvcomm_codes_recursive(&path, depth + 1, codes);
            }
            continue;
        }
        if !name.ends_with(".statistic") {
            continue;
        }
        let Some(rest) = name.strip_prefix("key_") else {
            continue;
        };
        let Some((code, _)) = rest.split_once('_') else {
            continue;
        };
        if let Ok(code) = code.parse::<u32>() {
            codes.insert(code);
        }
    }
}

fn collect_wxid_candidates(db_dir: &Path, requested_wxid: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_unique = |s: String| {
        let s = s.trim().to_string();
        if !s.is_empty() && !out.contains(&s) {
            out.push(s);
        }
    };

    if let Some(raw) = wxid_from_db_dir(db_dir) {
        let norm = normalize_wxid(&raw);
        push_unique(norm);
        push_unique(raw);
    }
    if !requested_wxid.trim().is_empty() {
        let norm = normalize_wxid(requested_wxid);
        push_unique(norm);
        push_unique(requested_wxid.to_string());
    }
    out
}

fn extract_wxid_parts(db_dir: &Path) -> Option<(String, String, String)> {
    let raw = wxid_from_db_dir(db_dir)?;
    let idx = raw.rfind('_')?;
    let suffix = &raw[idx + 1..];
    if suffix.len() != 4 || !suffix.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some((raw.clone(), normalize_wxid(&raw), suffix.to_ascii_lowercase()))
}

fn derive_image_key_material(code: u32, wxid: &str) -> ImageKeyMaterial {
    let xor_key = (code & 0xFF) as u8;
    let digest = format!("{:x}", md5::compute(format!("{}{}", code, wxid)));
    let mut aes_key = [0u8; 16];
    aes_key.copy_from_slice(&digest.as_bytes()[..16]);
    ImageKeyMaterial { aes_key, xor_key }
}

fn bruteforce_aes_key(
    xor_key: u8,
    suffix_hex: &str,
    wxid: &str,
    templates: &[[u8; 16]],
) -> Result<Option<[u8; 16]>> {
    let suffix = hex_prefix_to_bytes(suffix_hex)?;
    let workers = std::thread::available_parallelism()
        .map(|count| count.get())
        .unwrap_or(1)
        .max(1);
    let total = 1u32 << 24;
    let chunk = total / workers as u32;
    let stop = Arc::new(AtomicBool::new(false));
    let (tx, rx) = mpsc::channel();
    let wxid = Arc::new(wxid.as_bytes().to_vec());
    let templates = Arc::new(templates.to_vec());

    std::thread::scope(|scope| {
        for idx in 0..workers {
            let start = idx as u32 * chunk;
            let end = if idx + 1 == workers {
                total
            } else {
                (idx as u32 + 1) * chunk
            };
            let stop = Arc::clone(&stop);
            let tx = tx.clone();
            let wxid = Arc::clone(&wxid);
            let templates = Arc::clone(&templates);
            scope.spawn(move || {
                for upper in start..end {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let uin = (upper << 8) | xor_key as u32;
                    let uin_ascii = uin.to_string();
                    let digest = md5::compute(uin_ascii.as_bytes());
                    if digest.0[0] != suffix[0] || digest.0[1] != suffix[1] {
                        continue;
                    }

                    let mut input = Vec::with_capacity(uin_ascii.len() + wxid.len());
                    input.extend_from_slice(uin_ascii.as_bytes());
                    input.extend_from_slice(&wxid);
                    let aes_hex = format!("{:x}", md5::compute(input));
                    let mut aes_key = [0u8; 16];
                    aes_key.copy_from_slice(&aes_hex.as_bytes()[..16]);
                    if verify_aes_key(&aes_key, &templates) {
                        stop.store(true, Ordering::Relaxed);
                        let _ = tx.send(aes_key);
                        break;
                    }
                }
            });
        }
    });
    drop(tx);
    Ok(rx.try_recv().ok())
}

fn hex_prefix_to_bytes(hex: &str) -> Result<[u8; 2]> {
    if hex.len() != 4 {
        bail!("无效的 wxid 4 位 hex 后缀: {}", hex);
    }
    let b0 = u8::from_str_radix(&hex[0..2], 16)?;
    let b1 = u8::from_str_radix(&hex[2..4], 16)?;
    Ok([b0, b1])
}
