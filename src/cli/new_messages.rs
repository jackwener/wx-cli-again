use super::output::{emit_warnings, print_response, OutputOpts};
use super::transport;
use crate::ipc::Request;
use anyhow::Result;
use std::collections::HashMap;

fn state_file() -> std::path::PathBuf {
    // 与 daemon / watch 保持一致：走 config::cli_dir()（SUDO_USER 感知）
    crate::config::cli_dir().join("last_check.json")
}

/// 加载上次的 per-session 时间戳快照与复合游标
/// 格式：{ "sessions": { "username": timestamp, ... }, "cursors": { "username": "ts:local_id", ... } }
/// 旧格式（只有 timestamp 字段）直接丢弃，重新全量获取
fn load_state() -> (
    Option<HashMap<String, i64>>,
    Option<HashMap<String, String>>,
) {
    let Some(data) = std::fs::read_to_string(state_file()).ok() else {
        return (None, None);
    };
    let Some(v) = serde_json::from_str::<serde_json::Value>(&data).ok() else {
        return (None, None);
    };
    // 旧格式（只有 timestamp 字段）没有 sessions key → 返回 None 触发首次运行逻辑
    let Some(sessions_obj) = v.get("sessions").and_then(|s| s.as_object()) else {
        return (None, None);
    };
    let map: HashMap<String, i64> = sessions_obj
        .iter()
        .filter_map(|(k, v)| v.as_i64().map(|ts| (k.clone(), ts)))
        .collect();
    let cursors: Option<HashMap<String, String>> = v
        .get("cursors")
        .and_then(|c| c.as_object())
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .filter(|m: &HashMap<String, String>| !m.is_empty());
    // 空 map 也是合法状态（账号无任何会话），返回 Some(empty) 而非 None
    // 这样不会误触发全量历史拉取
    (Some(map), cursors)
}

fn save_state(
    new_state: &HashMap<String, i64>,
    new_cursors: &HashMap<String, String>,
) -> Result<()> {
    let path = state_file();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let payload = if new_cursors.is_empty() {
        serde_json::json!({ "sessions": new_state })
    } else {
        serde_json::json!({ "sessions": new_state, "cursors": new_cursors })
    };
    std::fs::write(&path, serde_json::to_string(&payload)?)?;
    Ok(())
}

pub fn cmd_new_messages(limit: usize, opts: OutputOpts) -> Result<()> {
    let (state, cursors) = load_state();
    let (with_meta, debug_source) = opts.request_flags();
    let resp = transport::send(Request::NewMessages {
        state,
        cursors,
        limit,
        with_meta,
        debug_source,
    })?;

    // 保存 daemon 返回的 new_state 与 new_cursors
    if let Some(obj) = resp.data.get("new_state").and_then(|v| v.as_object()) {
        let map: HashMap<String, i64> = obj
            .iter()
            .filter_map(|(k, v)| v.as_i64().map(|ts| (k.clone(), ts)))
            .collect();
        let cursors_map: HashMap<String, String> = resp
            .data
            .get("new_cursors")
            .and_then(|v| v.as_object())
            .map(|c| {
                c.iter()
                    .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                    .collect()
            })
            .unwrap_or_default();
        if !map.is_empty() {
            let _ = save_state(&map, &cursors_map);
        }
    }

    emit_warnings(&resp.data);
    print_response(&resp.data, &opts)
}
