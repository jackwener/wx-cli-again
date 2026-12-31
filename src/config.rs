use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// 产品统一推荐：补齐/重提数据库密钥。
/// 所有用户可见错误/警告应指向此命令，避免 `init --force` 与 `key extract` 分叉。
#[cfg(target_os = "windows")]
pub const RECOMMENDED_KEY_EXTRACT: &str = "wx key extract";

/// 产品统一推荐：补齐/重提数据库密钥（含冷分片 hook）。
/// 所有用户可见错误/警告应指向此命令，避免 `init --force` 与 `key extract` 分叉。
#[cfg(not(target_os = "windows"))]
pub const RECOMMENDED_KEY_EXTRACT: &str = "sudo wx key extract --hook-seconds 90";

/// 带平台操作说明的完整提示（一行或多行均可嵌入）。
#[cfg(target_os = "windows")]
pub const RECOMMENDED_KEY_EXTRACT_HINT: &str =
    "wx key extract（请在管理员 PowerShell 中运行，并保持微信已登录且打开相关聊天）";

/// 带冷分片操作说明的完整提示（一行或多行均可嵌入）。
#[cfg(not(target_os = "windows"))]
pub const RECOMMENDED_KEY_EXTRACT_HINT: &str =
    "sudo wx key extract --hook-seconds 90（等待期间在微信中打开相关聊天以捕获冷分片密钥）";

#[cfg(test)]
mod recommended_cmd_tests {
    use super::*;

    #[test]
    fn recommended_key_extract_is_key_cmd_with_hook() {
        #[cfg(target_os = "windows")]
        {
            assert_eq!(RECOMMENDED_KEY_EXTRACT, "wx key extract");
            assert!(!RECOMMENDED_KEY_EXTRACT.contains("sudo"));
            assert!(!RECOMMENDED_KEY_EXTRACT.contains("--hook-seconds"));
            assert!(RECOMMENDED_KEY_EXTRACT_HINT.contains(RECOMMENDED_KEY_EXTRACT));
        }
        #[cfg(not(target_os = "windows"))]
        {
            assert!(RECOMMENDED_KEY_EXTRACT.starts_with("sudo wx key extract"));
            assert!(RECOMMENDED_KEY_EXTRACT.contains("--hook-seconds"));
            assert!(!RECOMMENDED_KEY_EXTRACT.contains("init --force"));
            assert!(RECOMMENDED_KEY_EXTRACT_HINT.contains(RECOMMENDED_KEY_EXTRACT)
                || RECOMMENDED_KEY_EXTRACT_HINT.starts_with("sudo wx key extract"));
            assert!(!RECOMMENDED_KEY_EXTRACT_HINT.contains("init --force"));
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub db_dir: PathBuf,
    pub keys_file: PathBuf,
    pub decrypted_dir: PathBuf,
    #[serde(default)]
    pub wechat_process: String,
}

/// 从当前工作目录 / <exe_dir> / $HOME/.wx-cli 加载配置
pub fn load_config() -> Result<Config> {
    let config_path = find_config_file()?;
    let content = std::fs::read_to_string(&config_path)
        .with_context(|| format!("读取 config.json 失败: {}", config_path.display()))?;
    let raw: serde_json::Value =
        serde_json::from_str(&content).with_context(|| "config.json 格式错误")?;

    if isolated() {
        let path = raw["db_dir"].as_str().map(Path::new);
        anyhow::ensure!(
            path.is_some_and(|p| p.is_absolute() && p.is_dir()),
            "请在 {} 配置有效的绝对 db_dir 路径",
            config_path.display()
        );
    }
    let db_dir = raw
        .get("db_dir")
        .and_then(|v| v.as_str())
        .map(PathBuf::from)
        .unwrap_or_else(default_db_dir);

    let base_dir = config_path.parent().unwrap_or(Path::new("."));

    let keys_file = raw
        .get("keys_file")
        .and_then(|v| v.as_str())
        .map(|s| {
            let p = PathBuf::from(s);
            if p.is_absolute() {
                p
            } else {
                base_dir.join(p)
            }
        })
        .unwrap_or_else(|| base_dir.join("all_keys.json"));

    let decrypted_dir = raw
        .get("decrypted_dir")
        .and_then(|v| v.as_str())
        .map(|s| {
            let p = PathBuf::from(s);
            if p.is_absolute() {
                p
            } else {
                base_dir.join(p)
            }
        })
        .unwrap_or_else(|| base_dir.join("decrypted"));

    let wechat_process = raw
        .get("wechat_process")
        .and_then(|v| v.as_str())
        .unwrap_or(default_wechat_process())
        .to_string();

    Ok(Config {
        db_dir,
        keys_file,
        decrypted_dir,
        wechat_process,
    })
}

fn find_config_file() -> Result<PathBuf> {
    if crate::config::isolated() {
        return Ok(cli_dir().join("config.json"));
    }
    let cwd_dir = std::env::current_dir().ok();
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(PathBuf::from));
    let cli_home = cli_home_dir();
    let home_dir = (cli_home != PathBuf::from("/tmp")).then_some(cli_home.as_path());

    if let Some(path) = find_existing_config_path(cwd_dir.as_deref(), exe_dir.as_deref(), home_dir)
    {
        return Ok(path);
    }

    Ok(default_config_path(
        cwd_dir.as_deref(),
        exe_dir.as_deref(),
        home_dir,
    ))
}

fn find_existing_config_path(
    cwd_dir: Option<&Path>,
    exe_dir: Option<&Path>,
    home_dir: Option<&Path>,
) -> Option<PathBuf> {
    let candidates = [
        cwd_dir.map(config_path_in_dir),
        exe_dir.map(config_path_in_dir),
        home_dir.map(home_config_path),
    ];
    candidates.into_iter().flatten().find(|path| path.exists())
}

fn default_config_path(
    cwd_dir: Option<&Path>,
    exe_dir: Option<&Path>,
    home_dir: Option<&Path>,
) -> PathBuf {
    cwd_dir
        .map(config_path_in_dir)
        .or_else(|| exe_dir.map(config_path_in_dir))
        .or_else(|| home_dir.map(home_config_path))
        .unwrap_or_else(|| PathBuf::from("config.json"))
}

fn config_path_in_dir(dir: &Path) -> PathBuf {
    dir.join("config.json")
}

fn home_config_path(home_dir: &Path) -> PathBuf {
    home_dir.join(".wx-cli").join("config.json")
}

static PROFILE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

fn valid_profile(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 40
        && !name.ends_with('.')
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        && !matches!(
            name.split('.')
                .next()
                .unwrap()
                .to_ascii_uppercase()
                .as_str(),
            "CON"
                | "AUX"
                | "PRN"
                | "NUL"
                | "COM1"
                | "COM2"
                | "COM3"
                | "COM4"
                | "COM5"
                | "COM6"
                | "COM7"
                | "COM8"
                | "COM9"
                | "LPT1"
                | "LPT2"
                | "LPT3"
                | "LPT4"
                | "LPT5"
                | "LPT6"
                | "LPT7"
                | "LPT8"
                | "LPT9"
        )
}

pub fn isolated() -> bool {
    profile().is_some() || std::env::var_os("WX_CLI_HOME").is_some()
}

pub fn select_profile(name: Option<String>) -> Result<()> {
    if let Some(base) = std::env::var_os("WX_CLI_HOME") {
        anyhow::ensure!(
            Path::new(&base).is_absolute(),
            "WX_CLI_HOME must be absolute"
        );
    }
    if let Some(name) = name {
        anyhow::ensure!(valid_profile(&name), "invalid profile name");
        PROFILE
            .set(name)
            .map_err(|_| anyhow::anyhow!("profile already set"))?;
    }
    Ok(())
}

pub fn profile() -> Option<&'static str> {
    PROFILE.get().map(String::as_str)
}

pub fn cli_dir() -> PathBuf {
    let base = std::env::var_os("WX_CLI_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| cli_home_dir().join(".wx-cli"));
    match profile() {
        Some(name) => base.join("profiles").join(name),
        None => base,
    }
}

fn cli_home_dir() -> PathBuf {
    resolve_cli_home(
        dirs::home_dir().unwrap_or_else(|| PathBuf::from("/tmp")),
        sudo_user_home_dir(),
    )
}

fn resolve_cli_home(default_home: PathBuf, sudo_home: Option<PathBuf>) -> PathBuf {
    sudo_home.unwrap_or(default_home)
}

#[cfg(unix)]
fn sudo_user_home_dir() -> Option<PathBuf> {
    use std::ffi::{CStr, CString};

    let sudo_user = std::env::var("SUDO_USER").ok()?;
    let sudo_user = sudo_user.trim();
    if sudo_user.is_empty() {
        return None;
    }

    let c_user = CString::new(sudo_user).ok()?;
    unsafe {
        let pwd = libc::getpwnam(c_user.as_ptr());
        if pwd.is_null() || (*pwd).pw_dir.is_null() {
            return None;
        }
        let dir = CStr::from_ptr((*pwd).pw_dir).to_str().ok()?;
        Some(PathBuf::from(dir))
    }
}

#[cfg(not(unix))]
fn sudo_user_home_dir() -> Option<PathBuf> {
    None
}

pub fn sock_path() -> PathBuf {
    cli_dir().join("daemon.sock")
}

/// Windows Named Pipe 相对名（按当前用户名哈希隔离，避免多用户互相抢占）。
#[cfg_attr(not(windows), allow(dead_code))]
pub fn windows_pipe_name() -> String {
    let user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if isolated() {
        let name = cli_dir().to_string_lossy().into_owned();
        return format!(
            "wx-cli-daemon-{:x}",
            md5::compute(format!("{user}:{}", name.to_ascii_lowercase()))
        );
    }
    if user.is_empty() {
        "wx-cli-daemon".to_string()
    } else {
        let digest = format!("{:x}", md5::compute(user.as_bytes()));
        format!("wx-cli-daemon-{}", &digest[..8])
    }
}

pub fn pid_path() -> PathBuf {
    cli_dir().join("daemon.pid")
}

pub fn log_path() -> PathBuf {
    cli_dir().join("daemon.log")
}

pub fn cache_dir() -> PathBuf {
    cli_dir().join("cache")
}

pub fn mtime_file() -> PathBuf {
    cache_dir().join("_mtimes.json")
}

fn default_db_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        dirs::home_dir()
            .unwrap_or_default()
            .join("Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files")
    }
    #[cfg(target_os = "linux")]
    {
        dirs::home_dir()
            .unwrap_or_default()
            .join("Documents/xwechat_files")
    }
    #[cfg(target_os = "windows")]
    {
        known_documents_dir()
            .or_else(|| dirs::home_dir().map(|h| h.join("Documents")))
            .unwrap_or_default()
            .join("xwechat_files")
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        PathBuf::from(".")
    }
}

fn default_wechat_process() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "WeChat"
    }
    #[cfg(target_os = "linux")]
    {
        "wechat"
    }
    #[cfg(target_os = "windows")]
    {
        "Weixin.exe"
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        "WeChat"
    }
}

/// 自动检测微信 db_storage 目录
pub fn auto_detect_db_dir() -> Option<PathBuf> {
    detect_db_dir_impl()
}

#[cfg(target_os = "macos")]
fn detect_db_dir_impl() -> Option<PathBuf> {
    let home = sudo_user_home_dir().or_else(dirs::home_dir)?;

    let base = home.join("Library/Containers/com.tencent.xinWeChat/Data/Documents/xwechat_files");
    if !base.exists() {
        return None;
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&base) {
        for entry in entries.flatten() {
            let storage = entry.path().join("db_storage");
            if storage.is_dir() {
                candidates.push(storage);
            }
        }
    }
    // 用 .db 最新 mtime，而不是 db_storage 目录自身 mtime：
    // 多账号时闲置账号目录若被 Finder/备份碰过 mtime，会误选。
    candidates.sort_by_key(|p| latest_db_mtime(p).unwrap_or(std::time::SystemTime::UNIX_EPOCH));
    candidates.into_iter().next_back()
}

#[cfg(target_os = "linux")]
fn detect_db_dir_impl() -> Option<PathBuf> {
    let home = dirs::home_dir()?;
    let sudo_home = sudo_user_home_dir();

    let mut candidates: Vec<PathBuf> = Vec::new();
    for base_home in [Some(home.clone()), sudo_home].into_iter().flatten() {
        let xwechat = base_home.join("Documents/xwechat_files");
        if xwechat.exists() {
            if let Ok(entries) = std::fs::read_dir(&xwechat) {
                for entry in entries.flatten() {
                    let storage = entry.path().join("db_storage");
                    if storage.is_dir() {
                        candidates.push(storage);
                    }
                }
            }
        }
        let old = base_home.join(".local/share/weixin/data/db_storage");
        if old.is_dir() {
            candidates.push(old);
        }
    }
    candidates.sort_by_key(|p| {
        // 排序：取 db_storage 目录下所有 .db 文件的最新 mtime，而非目录自身的 mtime
        // 这样当收到新消息时（只有 .db 文件被更新），能正确识别最新目录
        latest_db_mtime(p).unwrap_or(std::time::SystemTime::UNIX_EPOCH)
    });
    candidates.into_iter().next_back()
}

#[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
/// 递归查找 db_storage 目录下所有 `.db` / `.db-wal` 文件的最新 mtime
fn latest_db_mtime(dir: &Path) -> Option<std::time::SystemTime> {
    let mut latest = None;
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let is_db_or_wal = path
                .file_name()
                .and_then(|s| s.to_str())
                .map(|name| name.ends_with(".db") || name.ends_with(".db-wal"))
                .unwrap_or(false);
            let mtime = if path.is_dir() {
                latest_db_mtime(&path).unwrap_or(std::time::SystemTime::UNIX_EPOCH)
            } else if is_db_or_wal {
                entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::SystemTime::UNIX_EPOCH)
            } else {
                continue;
            };
            latest = Some(latest.map_or(mtime, |cur| if mtime > cur { mtime } else { cur }));
        }
    }
    latest
}

#[cfg(target_os = "windows")]
fn detect_db_dir_impl() -> Option<PathBuf> {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut push_root = |p: PathBuf| {
        if !p.as_os_str().is_empty() && p.is_dir() && !roots.contains(&p) {
            roots.push(p);
        }
    };

    // 1) 主路径：%APPDATA%\Tencent\xwechat\config\*.ini（兼容 UTF-16 BOM / UTF-8 / GBK-ACP）
    if let Ok(appdata) = std::env::var("APPDATA") {
        let config_dir = PathBuf::from(&appdata).join("Tencent").join("xwechat").join("config");
        if let Ok(entries) = std::fs::read_dir(&config_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.eq_ignore_ascii_case("ini"))
                    .unwrap_or(false)
                {
                    if let Ok(bytes) = std::fs::read(&path) {
                        for text in decode_windows_ini_candidates(&bytes) {
                            if let Some(data_root) = resolve_windows_data_root(text.trim()) {
                                if data_root.is_dir() {
                                    push_root(data_root);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // 2) 回退：注册表 FileSavePath（HKCU\Software\Tencent\Weixin / WeChat）
    for subkey in [r"Software\Tencent\Weixin", r"Software\Tencent\WeChat"] {
        if let Some(raw) = read_hkcu_reg_sz(subkey, "FileSavePath") {
            if let Some(data_root) = resolve_windows_data_root(raw.trim()) {
                push_root(data_root);
            }
        }
    }

    // 3) 回退：标准 Documents（含 OneDrive 重定向）及常见目录
    if let Some(docs) = known_documents_dir() {
        push_root(docs);
    }
    if let Some(home) = dirs::home_dir() {
        push_root(home.join("Documents"));
        push_root(home.join("OneDrive").join("Documents"));
        push_root(home.join("OneDrive").join("文档"));
        push_root(home);
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    for data_root in roots {
        let xwechat_dir = if data_root
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n.eq_ignore_ascii_case("xwechat_files"))
            .unwrap_or(false)
        {
            data_root
        } else {
            data_root.join("xwechat_files")
        };
        if let Ok(entries2) = std::fs::read_dir(&xwechat_dir) {
            for entry2 in entries2.flatten() {
                let storage = entry2.path().join("db_storage");
                if storage.is_dir() && !candidates.contains(&storage) {
                    candidates.push(storage);
                }
            }
        }
    }
    candidates.sort_by_key(|p| latest_db_mtime(p).unwrap_or(std::time::SystemTime::UNIX_EPOCH));
    candidates.into_iter().next_back()
}

/// 将 Windows `.ini` 原始字节按 UTF-16 BOM → UTF-8 → 系统 ACP（GBK）依次解码。
#[cfg(target_os = "windows")]
fn decode_windows_ini_candidates(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    if bytes.starts_with(&[0xFF, 0xFE]) && bytes.len() >= 2 {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let s = String::from_utf16_lossy(&units)
            .trim_matches('\0')
            .trim()
            .to_string();
        if !s.is_empty() {
            out.push(s);
        }
        return out;
    }
    if bytes.starts_with(&[0xFE, 0xFF]) && bytes.len() >= 2 {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        let s = String::from_utf16_lossy(&units)
            .trim_matches('\0')
            .trim()
            .to_string();
        if !s.is_empty() {
            out.push(s);
        }
        return out;
    }
    let trimmed = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    if let Ok(s) = std::str::from_utf8(trimmed) {
        let cleaned = s.trim_matches('\0').trim().to_string();
        if !cleaned.is_empty() {
            out.push(cleaned);
        }
    }
    if let Some(acp) = decode_windows_acp(trimmed) {
        let cleaned = acp.trim_matches('\0').trim().to_string();
        if !cleaned.is_empty() && !out.contains(&cleaned) {
            out.push(cleaned);
        }
    }
    out
}

#[cfg(target_os = "windows")]
fn decode_windows_acp(bytes: &[u8]) -> Option<String> {
    use windows::Win32::Globalization::{MultiByteToWideChar, CP_ACP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS};
    if bytes.is_empty() {
        return None;
    }
    unsafe {
        let needed = MultiByteToWideChar(CP_ACP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0), bytes, None);
        if needed <= 0 {
            return None;
        }
        let mut wide = vec![0u16; needed as usize];
        let written = MultiByteToWideChar(
            CP_ACP,
            MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0),
            bytes,
            Some(&mut wide),
        );
        if written <= 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&wide[..written as usize]))
    }
}

#[cfg(target_os = "windows")]
fn read_hkcu_reg_sz(subkey: &str, value_name: &str) -> Option<String> {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_SZ};

    let subkey_w: Vec<u16> = subkey.encode_utf16().chain(Some(0)).collect();
    let value_w: Vec<u16> = value_name.encode_utf16().chain(Some(0)).collect();
    let mut buf = vec![0u16; 2048];
    let mut cb = (buf.len() * 2) as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey_w.as_ptr()),
            PCWSTR(value_w.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut cb),
        )
    };
    if status != ERROR_SUCCESS || cb < 2 {
        return None;
    }
    let units = (cb as usize) / 2;
    let text = String::from_utf16_lossy(&buf[..units]);
    let cleaned = text.trim_end_matches('\0').trim().trim_matches('"').to_string();
    (!cleaned.is_empty()).then_some(cleaned)
}

/// Resolve the data-root path that Weixin writes to its `*.ini` file under
/// `%APPDATA%\Tencent\xwechat\config\`.
///
/// Observed forms in the wild:
///   - A plain absolute path, e.g. `D:\WeChatFiles` or `D:\微信`.
///   - The literal token `MyDocument`, `MyDocument:`, `MyDocument:5`, or
///     `MyDocument:32773` (CSIDL_PERSONAL / CSIDL_FLAG_CREATE, sometimes with a
///     trailing slash).
#[cfg(target_os = "windows")]
fn resolve_windows_data_root(content: &str) -> Option<PathBuf> {
    let trimmed = content.trim();
    if trimmed.is_empty() {
        return None;
    }
    let stripped = trimmed.strip_suffix(['\\', '/']).unwrap_or(trimmed);
    if stripped.eq_ignore_ascii_case("MyDocument")
        || stripped.eq_ignore_ascii_case("MyDocument:")
        || stripped.eq_ignore_ascii_case("MyDocument:5")
        || stripped.eq_ignore_ascii_case("MyDocument:32773")
    {
        return known_documents_dir();
    }
    Some(PathBuf::from(trimmed))
}

#[cfg(target_os = "windows")]
fn known_documents_dir() -> Option<PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{
        FOLDERID_Documents, SHGetKnownFolderPath, KF_FLAG_DEFAULT,
    };

    // SAFETY: standard Win32 known-folder API. SHGetKnownFolderPath either returns
    // a heap-allocated PWSTR that the caller must free with CoTaskMemFree, or an
    // error — in which case the out-pointer is not allocated. We free on every
    // success path. Passing a null token (HANDLE::default()) means "the calling
    // user", which is exactly what we want.
    unsafe {
        let pwstr =
            SHGetKnownFolderPath(&FOLDERID_Documents, KF_FLAG_DEFAULT, HANDLE::default()).ok()?;
        if pwstr.0.is_null() {
            return None;
        }
        // Walk the NUL-terminated wide string to compute its length.
        let mut len = 0usize;
        while *pwstr.0.add(len) != 0 {
            len += 1;
        }
        let slice = std::slice::from_raw_parts(pwstr.0, len);
        let os_str = OsString::from_wide(slice);
        CoTaskMemFree(Some(pwstr.0 as *const _));
        let path = PathBuf::from(os_str);
        if path.as_os_str().is_empty() {
            None
        } else {
            Some(path)
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
fn detect_db_dir_impl() -> Option<PathBuf> {
    None
}

#[cfg(test)]
mod tests {
    use super::{
        config_path_in_dir, default_config_path, find_existing_config_path, home_config_path,
        resolve_cli_home,
    };
    #[cfg(target_os = "windows")]
    use super::{known_documents_dir, resolve_windows_data_root};
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(name: &str) -> PathBuf {
        let unique = format!(
            "wx-cli-config-test-{}-{}-{}",
            name,
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn resolve_cli_home_prefers_sudo_home_when_present() {
        let home = resolve_cli_home(PathBuf::from("/root"), Some(PathBuf::from("/Users/alice")));
        assert_eq!(home, PathBuf::from("/Users/alice"));
    }

    #[test]
    fn resolve_cli_home_falls_back_to_default_home() {
        let home = resolve_cli_home(PathBuf::from("/root"), None);
        assert_eq!(home, PathBuf::from("/root"));
    }

    #[test]
    fn config_path_prefers_cwd_over_exe_and_home() {
        let cwd = temp_dir("cwd");
        let exe = temp_dir("exe");
        let home = temp_dir("home");
        fs::write(config_path_in_dir(&cwd), "{}").unwrap();
        fs::write(config_path_in_dir(&exe), "{}").unwrap();
        fs::create_dir_all(home.join(".wx-cli")).unwrap();
        fs::write(home_config_path(&home), "{}").unwrap();

        let path = find_existing_config_path(Some(&cwd), Some(&exe), Some(&home)).unwrap();
        assert_eq!(path, config_path_in_dir(&cwd));

        fs::remove_dir_all(cwd).unwrap();
        fs::remove_dir_all(exe).unwrap();
        fs::remove_dir_all(home).unwrap();
    }

    #[test]
    fn default_config_path_matches_init_write_order() {
        let cwd = PathBuf::from("/tmp/cwd");
        let exe = PathBuf::from("/tmp/exe");
        let home = PathBuf::from("/tmp/home");

        let path = default_config_path(Some(&cwd), Some(&exe), Some(&home));
        assert_eq!(path, cwd.join("config.json"));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn resolve_windows_data_root_passes_through_absolute_path() {
        let p = resolve_windows_data_root("D:\\WeChatFiles").unwrap();
        assert_eq!(p, PathBuf::from("D:\\WeChatFiles"));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn resolve_windows_data_root_recognises_mydocument_keyword() {
        // Should match the keyword exactly (case-insensitive, with or without trailing slash)
        // and resolve to a non-empty Documents path via SHGetKnownFolderPath.
        let docs = known_documents_dir().expect("Documents known folder must resolve");
        for keyword in ["MyDocument:", "mydocument:", "MyDocument:\\", "MyDocument:/"] {
            let resolved = resolve_windows_data_root(keyword)
                .unwrap_or_else(|| panic!("keyword {keyword:?} should resolve"));
            assert_eq!(resolved, docs, "keyword {keyword:?}");
        }
    }
}
