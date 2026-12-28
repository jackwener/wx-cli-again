//! `wx doctor` — 环境 / 密钥 / 分片健康检查（多数项无需 daemon）

use anyhow::Result;
use serde_json::json;
use std::path::Path;
#[cfg(target_os = "macos")]
use std::process::Command;

use crate::config;
use crate::scanner::{self, KeyEntry};

#[derive(Debug)]
struct Check {
    name: String,
    ok: bool,
    /// `true` 表示阻断性检查（失败时 `wx doctor` 返回非 0 退出码）；
    /// `false` 表示信息/警告项（如懒启动的 daemon 未运行、可选旁路库或 FTS 缺失）。
    blocking: bool,
    detail: String,
    fix: Option<String>,
}

pub fn cmd_doctor(json: bool, fix: bool) -> Result<()> {
    let checks = run_checks();
    let all_blocking_ok = checks.iter().all(|c| c.ok || !c.blocking);
    let has_warnings = checks.iter().any(|c| !c.ok && !c.blocking);

    if json {
        let arr: Vec<_> = checks
            .iter()
            .map(|c| {
                json!({
                    "name": c.name,
                    "ok": c.ok,
                    "severity": if c.blocking { "error" } else { "warn" },
                    "detail": c.detail,
                    "fix": c.fix,
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "ok": all_blocking_ok,
                "version": env!("CARGO_PKG_VERSION"),
                "platform": std::env::consts::OS,
                "arch": std::env::consts::ARCH,
                "checks": arr,
            }))?
        );
    } else {
        for c in &checks {
            let icon = if c.ok {
                "✓"
            } else if c.blocking {
                "✗"
            } else {
                "!"
            };
            println!("{}  {:<28} {}", icon, c.name, c.detail);
        }
        if fix {
            let fixes: Vec<_> = checks
                .iter()
                .filter(|c| !c.ok)
                .filter_map(|c| c.fix.as_ref())
                .collect();
            if !fixes.is_empty() {
                println!("\n--- 修复建议 ---");
                for f in fixes {
                    println!("{f}");
                }
            }
        }
        if all_blocking_ok && !has_warnings {
            println!("\n全部检查通过。");
        } else if all_blocking_ok {
            println!("\n核心检查通过（存在非阻断提示项，可用 `wx doctor --fix` 查看说明）。");
        } else {
            println!("\n{}", platform_doctor_failure_footer());
        }
    }

    if !all_blocking_ok {
        std::process::exit(1);
    }
    Ok(())
}

fn platform_doctor_failure_footer() -> String {
    #[cfg(target_os = "windows")]
    {
        format!(
            "存在阻断项未通过。补密钥：{}\n\
             （请在管理员 PowerShell 中运行，保持微信已登录并打开相关聊天；运行 `wx doctor --fix` 查看逐项修复建议）",
            config::RECOMMENDED_KEY_EXTRACT
        )
    }
    #[cfg(target_os = "macos")]
    {
        format!(
            "存在阻断项未通过。补密钥：{}\n\
             （本机 GUI Terminal + 等待时打开相关聊天；官方原版微信在现代 macOS 下建议关闭 SIP 调试保护）",
            config::RECOMMENDED_KEY_EXTRACT
        )
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        format!(
            "存在阻断项未通过。补密钥：{}\n\
             （等待期间在微信中打开相关聊天以捕获冷分片；运行 `wx doctor --fix` 查看逐项修复建议）",
            config::RECOMMENDED_KEY_EXTRACT
        )
    }
}

fn run_checks() -> Vec<Check> {
    let mut out = Vec::new();

    // Windows 进程完整性检查：Agent 沙箱下载的 exe 继承 Low IL 会导致普通权限无法写 ~/.wx-cli
    #[cfg(target_os = "windows")]
    {
        if let Some(rid) = super::transport::windows_process_integrity_rid() {
            let low = rid < 0x2000;
            let level_name = match rid {
                0x0000..=0x0FFF => "Untrusted",
                0x1000..=0x1FFF => "Low（沙箱受限，禁止写入用户目录）",
                0x2000..=0x2FFF => "Medium（正常）",
                0x3000..=0x3FFF => "High（管理员）",
                _ => "System",
            };
            let exe_display = std::env::current_exe()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| "wx.exe".to_string());
            out.push(Check {
                name: "进程完整性级别".into(),
                ok: !low,
                blocking: true,
                detail: format!("{} (RID=0x{:x})", level_name, rid),
                fix: low.then(|| {
                    format!(
                        "请将 wx.exe 重新安装到 %LOCALAPPDATA%\\wx-cli，或执行：icacls \"{}\" /setintegritylevel Medium",
                        exe_display
                    )
                }),
            });
        }
    }

    // WeChat process（离线查询不强制微信在线，故为非阻断项）
    let wechat_pid = find_wechat_pid();
    out.push(Check {
        name: "WeChat 进程".into(),
        ok: wechat_pid.is_some(),
        blocking: false,
        detail: wechat_pid
            .map(|p| format!("PID {p}"))
            .unwrap_or_else(|| "未运行（离线查询不受影响；仅补提密钥时需要微信登录）".into()),
        fix: Some("如需重新提取密钥，请先登录并保持微信运行".into()),
    });

    // SIP — 非致命；现代 macOS + 官方 Hardened Runtime 微信建议关闭调试保护
    #[cfg(target_os = "macos")]
    {
        let sip = Command::new("csrutil").arg("status").output().ok();
        let text = sip
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        let detail = if text.is_empty() {
            "未知（官方 Hardened Runtime 微信在现代 macOS 下建议关闭 SIP 调试保护：csrutil enable --without debug）".into()
        } else {
            format!(
                "{} — 官方 Hardened Runtime 微信在现代 macOS 下建议关闭调试保护（csrutil enable --without debug 或关闭 SIP）",
                text.trim()
            )
        };
        out.push(Check {
            name: "SIP".into(),
            ok: true,
            blocking: false,
            detail,
            fix: None,
        });
    }

    // codesign
    #[cfg(target_os = "macos")]
    {
        let sig = Command::new("codesign")
            .args(["-dvv", "/Applications/WeChat.app"])
            .output()
            .ok();
        let err = sig
            .as_ref()
            .map(|o| String::from_utf8_lossy(&o.stderr).to_string())
            .unwrap_or_default();
        let kind = if err.contains("adhoc") || err.contains("Signature=adhoc") {
            "ad-hoc"
        } else if err.contains("runtime") || err.contains("0x10000") {
            "Hardened Runtime"
        } else if err.is_empty() {
            "未安装/无法读取"
        } else {
            "其他"
        };
        out.push(Check {
            name: "WeChat 签名".into(),
            ok: Path::new("/Applications/WeChat.app").exists(),
            blocking: false,
            detail: kind.into(),
            fix: Some("官网包可为 ad-hoc；官方 Developer ID 包请关闭 SIP 调试保护后提取密钥".into()),
        });
    }

    // lldb
    #[cfg(target_os = "macos")]
    {
        let has_lldb = Command::new("which")
            .arg("lldb")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        out.push(Check {
            name: "lldb".into(),
            ok: has_lldb,
            blocking: false,
            detail: if has_lldb {
                "可用".into()
            } else {
                "未找到".into()
            },
            fix: Some("xcode-select --install".into()),
        });
    }

    // config（阻断项）
    let cfg = config::load_config().ok();
    out.push(Check {
        name: "config.json".into(),
        ok: cfg.is_some(),
        blocking: true,
        detail: cfg
            .as_ref()
            .map(|c| c.db_dir.display().to_string())
            .unwrap_or_else(|| "未找到，请先 wx init".into()),
        fix: Some("wx init".into()),
    });

    // keys + missing shards
    if let Some(ref c) = cfg {
        let keys_ok = c.keys_file.exists();
        let (n_keys, known) = if keys_ok {
            load_known_entries(&c.keys_file)
        } else {
            (0, Vec::new())
        };
        out.push(Check {
            name: "数据库密钥".into(),
            ok: n_keys > 0,
            blocking: true,
            detail: format!("{n_keys} 个密钥"),
            fix: Some(config::RECOMMENDED_KEY_EXTRACT.into()),
        });

        let missing = scanner::list_missing_encrypted_dbs(&c.db_dir, &known);
        let critical: Vec<_> = missing
            .iter()
            .filter(|m| scanner::is_critical_missing_db(&m.rel))
            .cloned()
            .collect();
        let optional: Vec<_> = missing
            .iter()
            .filter(|m| !scanner::is_critical_missing_db(&m.rel))
            .cloned()
            .collect();

        if critical.is_empty() {
            out.push(Check {
                name: "关键分片密钥".into(),
                ok: n_keys > 0,
                blocking: true,
                detail: if n_keys > 0 {
                    "聊天 / session / contact 齐全".into()
                } else {
                    "无密钥".into()
                },
                fix: None,
            });
        } else {
            let preview = format_missing_preview(&critical, 6);
            let total_mb: f64 = critical.iter().map(|m| m.size as f64).sum::<f64>()
                / (1024.0 * 1024.0);
            out.push(Check {
                name: "关键分片密钥".into(),
                ok: false,
                blocking: true,
                detail: format!(
                    "{} 个缺失（约 {:.0}MB）：{}",
                    critical.len(),
                    total_mb,
                    preview
                ),
                fix: Some(format!(
                    "{}\n\
                     在微信中打开对应聊天（触发冷分片加载）：\n\
                     {}",
                    config::RECOMMENDED_KEY_EXTRACT,
                    critical
                        .iter()
                        .take(8)
                        .map(|m| format!("  · {} ({})", m.rel, scanner::format_db_size(m.size)))
                        .collect::<Vec<_>>()
                        .join("\n")
                )),
            });
        }

        if !optional.is_empty() {
            let preview = format_missing_preview(&optional, 4);
            out.push(Check {
                name: "旁路库密钥".into(),
                ok: true,
                blocking: false,
                detail: format!(
                    "{} 个可选缺失（如 migrate/*）：{}",
                    optional.len(),
                    preview
                ),
                fix: Some(format!(
                    "一般可忽略；若需要再 {}",
                    config::RECOMMENDED_KEY_EXTRACT
                )),
            });
        }

        // 密钥探活（零副作用：绝不触碰活跃 -wal 源库；优先纯只读第 1 页 HMAC 校验）
        if let Some(session_key) = read_key_for(&c.keys_file, "session/session.db") {
            let session_path = c.db_dir.join("session/session.db");
            let probe = probe_session_db_readonly(&session_path, &session_key);
            out.push(Check {
                name: "session.db 密钥验证".into(),
                ok: probe.is_ok(),
                blocking: true,
                detail: match probe {
                    Ok(msg) => msg,
                    Err(e) => format!("{:#}", e),
                },
                fix: Some(format!(
                    "确认密钥与微信版本匹配；{}",
                    config::RECOMMENDED_KEY_EXTRACT
                )),
            });
        }

        // 全库密钥只读 Page-1 HMAC 校验（零副作用：绝不触碰活跃 -wal，
        // 揪出微信重建换 salt 导致的单库旧密钥失效）
        if !known.is_empty() {
            if let Some(check) = check_all_keys_hmac(&c.db_dir, &known) {
                out.push(check);
            }
        }

        // FTS key（非阻断：缺失时 search 自动回退全库扫描）
        let fts = read_key_for(&c.keys_file, "message/message_fts.db");
        out.push(Check {
            name: "message_fts 密钥".into(),
            ok: fts.is_some(),
            blocking: false,
            detail: if fts.is_some() {
                "已配置（search 可走 FTS）".into()
            } else {
                "缺失（search 将回退全库扫描）".into()
            },
            fix: Some(config::RECOMMENDED_KEY_EXTRACT.into()),
        });
    }

    // daemon 状态（懒启动：未运行属于非阻断提示，不应导致刚 init 完的健康环境返回非 0）
    let ping = super::transport::ping_info();
    out.push(Check {
        name: "daemon 状态".into(),
        ok: ping.is_some(),
        blocking: false,
        detail: if let Some(info) = ping {
            let pid_str = info
                .pid
                .map(|p| format!("PID {}", p))
                .unwrap_or_else(|| "PID 未知".into());
            let endpoint = {
                #[cfg(unix)]
                {
                    config::sock_path().display().to_string()
                }
                #[cfg(windows)]
                {
                    format!("\\\\.\\pipe\\{}", config::windows_pipe_name())
                }
                #[cfg(not(any(unix, windows)))]
                {
                    "local".to_string()
                }
            };
            match info.contacts {
                Some(n) => format!("运行中（{}, 联系人 {} 个, {}）", pid_str, n, endpoint),
                None => format!("运行中（{}, {}）", pid_str, endpoint),
            }
        } else {
            "未运行（任意 wx 查询会自动拉起）".into()
        },
        fix: Some("运行任意 wx 查询（如 wx sessions）自动拉起 daemon".into()),
    });

    out
}

/// 零副作用验证 `session.db` 密钥：
/// - 若存在 `-wal`，仅用纯只读 Page-1 HMAC-SHA512 验证（绝不直接 SQLite 打开活跃源库）
/// - 若无 `-wal`，走 `immutable=1` SQLCipher 只读探活
fn probe_session_db_readonly(session_path: &Path, key_hex: &str) -> Result<String> {
    if !session_path.exists() {
        anyhow::bail!("session.db 不存在: {}", session_path.display());
    }
    let mut wal_name = session_path.file_name().unwrap_or_default().to_os_string();
    wal_name.push("-wal");
    let has_wal = session_path.with_file_name(wal_name).exists();

    if crate::crypto::sqlcipher::is_plaintext_sqlite(session_path) {
        return Ok("session.db 明文可读".into());
    }
    if has_wal {
        if key_hex.len() != 64 {
            anyhow::bail!("密钥长度异常（应为 64 hex，实际 {}）", key_hex.len());
        }
        let mut key_bytes = [0u8; 32];
        for i in 0..32 {
            key_bytes[i] = u8::from_str_radix(&key_hex[i * 2..i * 2 + 2], 16)?;
        }
        if crate::crypto::validate_raw_key_for_db(session_path, &key_bytes) {
            return Ok("session.db HMAC 校验通过（检测到活跃 -wal，零副作用只读校验）".into());
        }
        anyhow::bail!("session.db Page-1 HMAC 校验失败（密钥与当前数据库不匹配）");
    }
    crate::crypto::sqlcipher::open_encrypted_readonly(session_path, key_hex)?;
    Ok("session.db 只读探活通过".into())
}

fn load_known_entries(keys_path: &Path) -> (usize, Vec<KeyEntry>) {
    let content = std::fs::read_to_string(keys_path).unwrap_or_default();
    let v: serde_json::Value = serde_json::from_str(&content).unwrap_or(json!({}));
    let mut known = Vec::new();
    if let Some(obj) = v.as_object() {
        for (k, val) in obj {
            if k.starts_with('_') {
                continue;
            }
            let enc = val
                .as_str()
                .map(|s| s.to_string())
                .or_else(|| {
                    val.get("enc_key")
                        .and_then(|e| e.as_str())
                        .map(|s| s.to_string())
                })
                .unwrap_or_default();
            if enc.len() == 64 {
                known.push(KeyEntry {
                    db_name: k.replace('\\', "/"),
                    enc_key: enc,
                    salt: String::new(),
                });
            }
        }
    }
    (known.len(), known)
}

fn format_missing_preview(items: &[scanner::MissingDb], max: usize) -> String {
    let parts: Vec<String> = items
        .iter()
        .take(max)
        .map(|m| format!("{} ({})", m.rel, scanner::format_db_size(m.size)))
        .collect();
    if items.len() > max {
        format!("{} …+{}", parts.join(", "), items.len() - max)
    } else {
        parts.join(", ")
    }
}

fn find_wechat_pid() -> Option<u32> {
    scanner::find_wechat_pids().into_iter().next()
}

fn read_key_for(keys_path: &Path, rel: &str) -> Option<String> {
    let content = std::fs::read_to_string(keys_path).ok()?;
    let v: serde_json::Value = serde_json::from_str(&content).ok()?;
    let entry = v.get(rel)?;
    if let Some(s) = entry.as_str() {
        return Some(s.to_string());
    }
    entry
        .get("enc_key")
        .and_then(|e| e.as_str())
        .map(|s| s.to_string())
}

/// 对 `all_keys.json` 中所有在盘加密数据库执行零副作用 Page-1 HMAC-SHA512 校验。
///
/// - 跳过已从磁盘删除的文件、小于单页（4096B）的空占位文件，以及明文 SQLite 库；
/// - 任一核心库（`scanner::is_critical_missing_db`）失效时设为阻断（`blocking: true`）；
/// - 仅旁路/附件库（如 `message/message_resource.db`）失效时设为警告（`blocking: false`），
///   同时点名失效库与修复建议，避免静默掩盖单库重建换 salt 后的旧密钥。
fn check_all_keys_hmac(db_dir: &Path, known: &[KeyEntry]) -> Option<Check> {
    const PAGE_SZ: u64 = 4096;

    let mut seen = std::collections::HashSet::with_capacity(known.len());
    let mut checked = 0usize;
    let mut failed: Vec<scanner::MissingDb> = Vec::new();

    for entry in known {
        let rel = entry.db_name.replace('\\', "/");
        if !seen.insert(rel.clone()) {
            continue;
        }
        let db_path = db_dir.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
        let Ok(meta) = std::fs::metadata(&db_path) else {
            continue;
        };
        if !meta.is_file() || meta.len() < PAGE_SZ {
            continue;
        }
        if crate::crypto::sqlcipher::is_plaintext_sqlite(&db_path) {
            continue;
        }

        checked += 1;
        let valid = scanner::decode_key_hex_pub(&entry.enc_key)
            .map(|key_bytes| crate::crypto::validate_raw_key_for_db(&db_path, &key_bytes))
            .unwrap_or(false);
        if !valid {
            failed.push(scanner::MissingDb {
                rel,
                size: meta.len(),
            });
        }
    }

    if checked == 0 {
        return None;
    }

    if failed.is_empty() {
        return Some(Check {
            name: "全库密钥 HMAC 校验".into(),
            ok: true,
            blocking: false,
            detail: format!("{checked}/{checked} 个在盘加密库通过（纯只读 Page-1 校验）"),
            fix: None,
        });
    }

    failed.sort_by(|a, b| {
        scanner::missing_db_rank(&a.rel)
            .cmp(&scanner::missing_db_rank(&b.rel))
            .then_with(|| b.size.cmp(&a.size))
            .then_with(|| a.rel.cmp(&b.rel))
    });

    let has_critical = failed
        .iter()
        .any(|m| scanner::is_critical_missing_db(&m.rel));
    let preview = format_missing_preview(&failed, 6);
    Some(Check {
        name: "全库密钥 HMAC 校验".into(),
        ok: false,
        blocking: has_critical,
        detail: format!(
            "{}/{} 个失效（数据库可能已重建换 salt）：{}",
            failed.len(),
            checked,
            preview
        ),
        fix: Some(format!(
            "重新提取失效库的最新密钥并重启 daemon 刷新缓存：\n  {}\n  wx daemon stop",
            config::RECOMMENDED_KEY_EXTRACT
        )),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::{Hmac, Mac};
    use sha2::Sha512;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    type HmacSha512 = Hmac<Sha512>;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_test_dir(label: &str) -> PathBuf {
        let seq = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "wx-doctor-hmac-{}-{}-{}",
            label,
            std::process::id(),
            seq
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// 构造一个可通过 SQLCipher 4 Page-1 HMAC-SHA512 校验的 4096 字节合成页。
    fn make_sqlcipher_page1(enc_key: &[u8; 32], salt: &[u8; 16]) -> Vec<u8> {
        const PAGE_SZ: usize = 4096;
        const SALT_SZ: usize = 16;
        const IV_SZ: usize = 16;
        const RESERVE_SZ: usize = 80;

        let mut page = vec![0xA5u8; PAGE_SZ];
        page[..SALT_SZ].copy_from_slice(salt);
        let content_end = PAGE_SZ - RESERVE_SZ;
        let iv = [0x11u8; IV_SZ];
        page[content_end..content_end + IV_SZ].copy_from_slice(&iv);

        let mac_key = crate::crypto::derive_mac_key(enc_key, salt);
        let mut mac = HmacSha512::new_from_slice(&mac_key).unwrap();
        mac.update(&page[SALT_SZ..content_end]);
        mac.update(&iv);
        mac.update(&1u32.to_le_bytes());
        let tag = mac.finalize().into_bytes();
        page[content_end + IV_SZ..].copy_from_slice(&tag);
        page
    }

    fn write_db(root: &Path, rel: &str, bytes: &[u8]) {
        let p = root.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(p, bytes).unwrap();
    }

    fn key_entry(rel: &str, key: &[u8; 32]) -> KeyEntry {
        KeyEntry {
            db_name: rel.to_string(),
            enc_key: hex_encode(key),
            salt: String::new(),
        }
    }

    #[test]
    fn all_keys_hmac_passes_when_all_encrypted_dbs_match() {
        let dir = temp_test_dir("pass");
        let k1 = [0x11u8; 32];
        let k2 = [0x22u8; 32];
        write_db(
            &dir,
            "session/session.db",
            &make_sqlcipher_page1(&k1, &[0x01; 16]),
        );
        write_db(
            &dir,
            "message/message_resource.db",
            &make_sqlcipher_page1(&k2, &[0x02; 16]),
        );

        let known = vec![
            key_entry("session/session.db", &k1),
            key_entry("message/message_resource.db", &k2),
        ];
        let check = check_all_keys_hmac(&dir, &known).expect("expected check");
        assert!(check.ok);
        assert!(!check.blocking);
        assert!(check.detail.contains("2/2"), "detail={}", check.detail);
        assert!(check.fix.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn all_keys_hmac_warns_when_non_critical_db_key_is_stale() {
        let dir = temp_test_dir("warn-noncritical");
        let k_sess = [0x11u8; 32];
        let k_res_old = [0x22u8; 32];
        let k_res_new = [0x33u8; 32];

        write_db(
            &dir,
            "session/session.db",
            &make_sqlcipher_page1(&k_sess, &[0x01; 16]),
        );
        // 模拟 message_resource.db 被微信重建换新 salt/key，但 all_keys.json 仍是旧 key
        write_db(
            &dir,
            "message/message_resource.db",
            &make_sqlcipher_page1(&k_res_new, &[0x09; 16]),
        );

        let known = vec![
            key_entry("session/session.db", &k_sess),
            key_entry("message/message_resource.db", &k_res_old),
        ];
        let check = check_all_keys_hmac(&dir, &known).expect("expected check");
        assert!(!check.ok);
        assert!(!check.blocking, "non-critical stale DB should be warn only");
        assert!(check.detail.contains("1/2"), "detail={}", check.detail);
        assert!(
            check.detail.contains("message/message_resource.db"),
            "detail={}",
            check.detail
        );
        assert!(check
            .fix
            .as_deref()
            .unwrap_or_default()
            .contains("wx daemon stop"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn all_keys_hmac_blocks_when_critical_db_key_is_stale() {
        let dir = temp_test_dir("block-critical");
        let k_sess = [0x11u8; 32];
        let k_msg_old = [0x44u8; 32];
        let k_msg_new = [0x55u8; 32];

        write_db(
            &dir,
            "session/session.db",
            &make_sqlcipher_page1(&k_sess, &[0x01; 16]),
        );
        write_db(
            &dir,
            "message/message_1.db",
            &make_sqlcipher_page1(&k_msg_new, &[0x08; 16]),
        );

        let known = vec![
            key_entry("session/session.db", &k_sess),
            key_entry("message/message_1.db", &k_msg_old),
        ];
        let check = check_all_keys_hmac(&dir, &known).expect("expected check");
        assert!(!check.ok);
        assert!(check.blocking, "critical stale DB must block");
        assert!(
            check.detail.contains("message/message_1.db"),
            "detail={}",
            check.detail
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn all_keys_hmac_skips_missing_plaintext_and_tiny_files() {
        let dir = temp_test_dir("skip-special");
        let k_valid = [0x11u8; 32];
        let k_dummy = [0x99u8; 32];

        write_db(
            &dir,
            "session/session.db",
            &make_sqlcipher_page1(&k_valid, &[0x01; 16]),
        );

        let mut plain = vec![0u8; 4096];
        plain[..16].copy_from_slice(b"SQLite format 3\0");
        write_db(&dir, "general/plain.db", &plain);
        write_db(&dir, "general/stub.db", &[]);

        let known = vec![
            key_entry("session/session.db", &k_valid),
            key_entry("general/plain.db", &k_dummy),
            key_entry("general/stub.db", &k_dummy),
            key_entry("message/deleted.db", &k_dummy),
        ];
        let check = check_all_keys_hmac(&dir, &known).expect("expected check");
        assert!(check.ok);
        assert!(check.detail.contains("1/1"), "detail={}", check.detail);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn all_keys_hmac_flags_invalid_hex_and_sorts_critical_first() {
        let dir = temp_test_dir("invalid-hex-sort");
        let k_new = [0x77u8; 32];
        write_db(
            &dir,
            "message/message_resource.db",
            &make_sqlcipher_page1(&k_new, &[0x03; 16]),
        );
        write_db(
            &dir,
            "message/message_0.db",
            &make_sqlcipher_page1(&k_new, &[0x04; 16]),
        );

        let known = vec![
            KeyEntry {
                db_name: "message/message_resource.db".to_string(),
                enc_key: "z".repeat(64),
                salt: String::new(),
            },
            key_entry("message/message_0.db", &[0x88u8; 32]),
        ];
        let check = check_all_keys_hmac(&dir, &known).expect("expected check");
        assert!(!check.ok);
        assert!(check.blocking);
        let idx_msg0 = check
            .detail
            .find("message/message_0.db")
            .expect("message_0.db should appear");
        let idx_res = check
            .detail
            .find("message/message_resource.db")
            .expect("message_resource.db should appear");
        assert!(
            idx_msg0 < idx_res,
            "critical shard should sort first: {}",
            check.detail
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn all_keys_hmac_returns_none_when_no_encrypted_dbs_on_disk() {
        let dir = temp_test_dir("none");
        let known = vec![key_entry("message/missing.db", &[0x11u8; 32])];
        assert!(check_all_keys_hmac(&dir, &known).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
