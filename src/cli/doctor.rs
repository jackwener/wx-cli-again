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
