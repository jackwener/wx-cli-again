//! Windows V2 image AES key 提取。
//!
//! 主路径（零内存盲扫）：递归扫描 `%APPDATA%\Tencent\xwechat`（及 `db_dir` 上级目录）
//! 下的 `key_<uin>_*.statistic` 文件，提取 `uin` 后按
//! `md5(str(uin) + wxid).hex()[:16]` 派生 AES key（`xor_key = uin & 0xFF`），
//! 并用 V2 模板密文块反验。
//!
//! 兜底路径：扫描所有 `Weixin.exe` / `WeChat.exe` 进程内存（优先可写页，回退到可读页），
//! 支持放宽边界的 ASCII 与 UTF-16LE 字母数字候选。

use anyhow::{bail, Result};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32First, Process32Next, PROCESSENTRY32, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_NOCACHE,
    PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOMBINE, PAGE_WRITECOPY,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

use crate::config;

use super::{
    attach_root_for_db_dir, configured_db_dir_for_wxid, derive_xor_key_from_v2_dat,
    find_v2_template_ciphertexts, normalize_wxid, verify_aes_key, wxid_from_db_dir,
    ImageKeyMaterial, ImageKeyProvider,
};

const CHUNK_SIZE: usize = 2 * 1024 * 1024;
const MAX_REGION_SIZE: usize = 256 * 1024 * 1024;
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

    // 主路径：通过磁盘 key_<uin>_*.statistic 文件派生
    if let Some(found) = find_via_kvcomm_windows(db_dir, requested_wxid, &templates) {
        return Ok(found);
    }

    // 兜底路径：扫描所有微信进程内存
    let xor_key = derive_xor_key_from_v2_dat(attach_dir, 10, 3)?
        .map(|(key, _, _)| key)
        .unwrap_or(0x88);

    let pids = find_wechat_pids();
    if pids.is_empty() {
        bail!("找不到 Weixin.exe 进程，请确认微信正在运行");
    }

    let mut seen = HashSet::<[u8; 16]>::new();
    let mut opened_any = false;
    let mut last_open_err: Option<String> = None;

    for writable_only in [true, false] {
        for &pid in &pids {
            let process = match unsafe {
                OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, false, pid)
            } {
                Ok(handle) => handle,
                Err(err) => {
                    last_open_err = Some(format!("PID {}: {}", pid, err));
                    continue;
                }
            };
            opened_any = true;

            let scan_res = scan_memory_for_key(process, &templates, writable_only, &mut seen);
            unsafe {
                let _ = CloseHandle(process);
            }

            if let Some(aes_key) = scan_res? {
                return Ok(ImageKeyMaterial { aes_key, xor_key });
            }
        }
    }

    if !opened_any {
        bail!(
            "OpenProcess 失败，请以管理员权限运行 ({})",
            last_open_err.unwrap_or_default()
        );
    }

    bail!(
        "Windows 磁盘派生与进程内存里都没有找到可验证的 V2 AES key（已扫描 {} 个微信进程）",
        pids.len()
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
    if let Ok(appdata) = std::env::var("APPDATA") {
        let base = PathBuf::from(appdata).join("Tencent");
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

fn derive_image_key_material(code: u32, wxid: &str) -> ImageKeyMaterial {
    let xor_key = (code & 0xFF) as u8;
    let digest = format!("{:x}", md5::compute(format!("{}{}", code, wxid)));
    let mut aes_key = [0u8; 16];
    aes_key.copy_from_slice(&digest.as_bytes()[..16]);
    ImageKeyMaterial { aes_key, xor_key }
}

fn find_wechat_pids() -> Vec<u32> {
    let Ok(snapshot) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return Vec::new();
    };
    let mut entry = PROCESSENTRY32 {
        dwSize: std::mem::size_of::<PROCESSENTRY32>() as u32,
        ..Default::default()
    };
    let mut pids = Vec::new();
    let mut seen = HashSet::new();

    unsafe {
        if Process32First(snapshot, &mut entry).is_err() {
            let _ = CloseHandle(snapshot);
            return pids;
        }
        loop {
            let name =
                std::ffi::CStr::from_ptr(entry.szExeFile.as_ptr() as *const i8).to_string_lossy();
            if (name.eq_ignore_ascii_case("Weixin.exe") || name.eq_ignore_ascii_case("WeChat.exe"))
                && seen.insert(entry.th32ProcessID)
            {
                pids.push(entry.th32ProcessID);
            }
            if Process32Next(snapshot, &mut entry).is_err() {
                break;
            }
        }
        let _ = CloseHandle(snapshot);
    }
    pids
}

fn scan_memory_for_key(
    process: HANDLE,
    templates: &[[u8; 16]],
    writable_only: bool,
    seen: &mut HashSet<[u8; 16]>,
) -> Result<Option<[u8; 16]>> {
    let mut address = 0usize;

    loop {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        let ret = unsafe {
            VirtualQueryEx(
                process,
                Some(address as *const _),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if ret == 0 {
            break;
        }

        let base = mbi.BaseAddress as usize;
        let size = mbi.RegionSize;
        if mbi.State == MEM_COMMIT
            && is_candidate_page(mbi.Protect.0, writable_only)
            && size <= MAX_REGION_SIZE
        {
            if let Some(aes_key) = scan_region(process, base, size, templates, seen)? {
                return Ok(Some(aes_key));
            }
        }

        if size == 0 {
            break;
        }
        let Some(next) = base.checked_add(size) else {
            break;
        };
        address = next;
    }

    Ok(None)
}

fn scan_region(
    process: HANDLE,
    base: usize,
    size: usize,
    templates: &[[u8; 16]],
    seen: &mut HashSet<[u8; 16]>,
) -> Result<Option<[u8; 16]>> {
    let overlap = 63usize;
    let mut offset = 0usize;

    while offset < size {
        let chunk_size = std::cmp::min(CHUNK_SIZE, size - offset);
        let addr = base + offset;
        let mut buf = vec![0u8; chunk_size];
        let mut bytes_read = 0usize;

        let ok = unsafe {
            ReadProcessMemory(
                process,
                addr as *const _,
                buf.as_mut_ptr() as *mut _,
                chunk_size,
                Some(&mut bytes_read),
            )
            .is_ok()
        };

        if ok && bytes_read > 0 {
            buf.truncate(bytes_read);
            if let Some(key) = scan_candidate_buffer(&buf, templates, seen) {
                return Ok(Some(key));
            }
        }

        offset += if chunk_size > overlap {
            chunk_size - overlap
        } else {
            chunk_size
        };
    }

    Ok(None)
}

fn scan_candidate_buffer(
    buf: &[u8],
    templates: &[[u8; 16]],
    seen: &mut HashSet<[u8; 16]>,
) -> Option<[u8; 16]> {
    // ASCII 字母数字连续段内的滑窗（不强制前后非字母数字边界）
    let mut i = 0usize;
    while i < buf.len() {
        if !buf[i].is_ascii_alphanumeric() {
            i += 1;
            continue;
        }
        let start = i;
        while i < buf.len() && buf[i].is_ascii_alphanumeric() {
            i += 1;
        }
        let run = &buf[start..i];
        if run.len() >= 16 {
            for win in run.windows(16) {
                let mut key = [0u8; 16];
                key.copy_from_slice(win);
                if seen.insert(key) && verify_aes_key(&key, templates) {
                    return Some(key);
                }
            }
        }
    }

    // UTF-16LE ASCII 字母数字连续段
    let mut j = 0usize;
    let mut utf16_run = Vec::<u8>::with_capacity(64);
    while j + 1 < buf.len() {
        if buf[j].is_ascii_alphanumeric() && buf[j + 1] == 0 {
            utf16_run.clear();
            while j + 1 < buf.len() && buf[j].is_ascii_alphanumeric() && buf[j + 1] == 0 {
                utf16_run.push(buf[j]);
                j += 2;
            }
            if utf16_run.len() >= 16 {
                for win in utf16_run.windows(16) {
                    let mut key = [0u8; 16];
                    key.copy_from_slice(win);
                    if seen.insert(key) && verify_aes_key(&key, templates) {
                        return Some(key);
                    }
                }
            }
        } else {
            j += 1;
        }
    }

    None
}

fn is_candidate_page(protect: u32, writable_only: bool) -> bool {
    if protect == PAGE_NOACCESS.0 || (protect & PAGE_GUARD.0) != 0 {
        return false;
    }
    let base = protect & !(PAGE_GUARD.0 | PAGE_NOCACHE.0 | PAGE_WRITECOMBINE.0);
    if base == PAGE_READWRITE.0
        || base == PAGE_WRITECOPY.0
        || base == PAGE_EXECUTE_READWRITE.0
        || base == PAGE_EXECUTE_WRITECOPY.0
    {
        return true;
    }
    if !writable_only && (base == PAGE_READONLY.0 || base == PAGE_EXECUTE_READ.0) {
        return true;
    }
    false
}
