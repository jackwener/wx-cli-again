//! 媒体工具：语音等从本地加密库导出

use anyhow::{bail, Context, Result};
use std::path::PathBuf;

use crate::config;
use crate::crypto::sqlcipher;

/// 从 message/media_*.db 的 VoiceInfo 表按 svr_id 导出 voice_data（支持剥离 0x02 头与可选转 WAV）。
pub fn cmd_voice_export(
    svr_id: i64,
    chat: Option<String>,
    output: String,
    strip_header: bool,
    decode_wav: bool,
) -> Result<()> {
    let cfg = config::load_config().context("请先 wx init")?;
    let keys: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&cfg.keys_file).context("读取密钥失败")?)?;

    // 候选 media 库
    let mut candidates: Vec<(PathBuf, String)> = Vec::new();
    for name in [
        "message/media_0.db",
        "message/media_1.db",
        "message/media_2.db",
        "message/media_3.db",
    ] {
        if let Some(key) = key_of(&keys, name) {
            let p = cfg.db_dir.join(name.replace('/', std::path::MAIN_SEPARATOR_STR));
            if p.exists() {
                candidates.push((p, key));
            }
        }
    }
    if candidates.is_empty() {
        bail!(
            "未找到带密钥的 media_*.db，请 {}",
            crate::config::RECOMMENDED_KEY_EXTRACT
        );
    }

    let out = PathBuf::from(&output);
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent)?;
    }

    for (path, key) in candidates {
        let conn = match sqlcipher::open_encrypted_readonly_with_wal_fallback(&path, &key) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("skip {}: {:#}", path.display(), e);
                continue;
            }
        };
        let has = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='VoiceInfo'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .is_ok();
        if !has {
            continue;
        }

        // VoiceInfo.chat_name_id 是整型 rowid（对应 Name2Id 表），先解析成 id 再查询
        let chat_id: Option<i64> = if let Some(ref chat_name) = chat {
            conn.query_row(
                "SELECT rowid FROM Name2Id WHERE user_name = ?1 LIMIT 1",
                [chat_name],
                |r| r.get::<_, i64>(0),
            )
            .ok()
        } else {
            None
        };

        let blob: Option<Vec<u8>> = if let (Some(_), Some(chat_id)) = (chat.as_ref(), chat_id) {
            conn.query_row(
                "SELECT voice_data FROM VoiceInfo WHERE svr_id = ?1 AND chat_name_id = ?2 LIMIT 1",
                rusqlite::params![svr_id, chat_id],
                |r| r.get(0),
            )
            .ok()
            .or_else(|| {
                conn.query_row(
                    "SELECT voice_data FROM VoiceInfo WHERE svr_id = ?1 LIMIT 1",
                    [svr_id],
                    |r| r.get(0),
                )
                .ok()
            })
        } else {
            conn.query_row(
                "SELECT voice_data FROM VoiceInfo WHERE svr_id = ?1 LIMIT 1",
                [svr_id],
                |r| r.get(0),
            )
            .ok()
        };

        if let Some(data) = blob {
            if data.is_empty() {
                continue;
            }
            if decode_wav {
                let method = crate::media::decode_silk_to_wav(&data, &out)?;
                println!(
                    "已解码语音 WAV ({}) → {} (from {})",
                    method,
                    out.display(),
                    path.display()
                );
                return Ok(());
            }
            let payload: &[u8] = if strip_header {
                crate::media::strip_wechat_silk_prefix(&data)
            } else {
                &data
            };
            std::fs::write(&out, payload)?;
            println!(
                "已导出 {} 字节 → {} (from {})",
                payload.len(),
                out.display(),
                path.display()
            );
            return Ok(());
        }
    }

    bail!("未在 media_*.db 中找到 svr_id={}", svr_id);
}

fn key_of(keys: &serde_json::Value, rel: &str) -> Option<String> {
    let e = keys.get(rel)?;
    if let Some(s) = e.as_str() {
        return Some(s.to_string());
    }
    e.get("enc_key")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
}

/// `wx media sns` — 下载并解密朋友圈图片或小视频。
pub fn cmd_sns_media_extract(
    tid: Option<i64>,
    index: usize,
    url: Option<String>,
    key: Option<String>,
    is_video: bool,
    output: String,
    overwrite: bool,
    json: bool,
) -> Result<()> {
    if tid.is_none() && url.is_none() {
        bail!("请提供 --tid 或 --url");
    }
    let output_path = PathBuf::from(&output);
    let resolved_output = if output_path.is_absolute() {
        output
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(output_path).to_string_lossy().into_owned()
    } else {
        output
    };
    let req = crate::ipc::Request::SnsMediaExtract {
        tid,
        index,
        url,
        key,
        is_video,
        output: resolved_output,
        overwrite,
    };
    let resp = super::transport::send(req)?;
    super::output::print_value(&resp.data, &super::output::resolve(json))
}
