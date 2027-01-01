//! Native Zero-Dependency Rust MCP Server (`wx mcp` stdio + opt-in Streamable HTTP).
//!
//! Combines the best MCP design patterns from `wxkit`, `weflow-cli`, and `wx-cli-again`:
//! - Dual transport: Stdio (default, handles newline JSON-RPC and Content-Length framing)
//!   and opt-in Streamable HTTP (`--http 127.0.0.1:8790 --token <>=24 chars>`)
//! - Fail-closed HTTP security: loopback-only bind, mandatory >=24-char Bearer token
//!   (constant-time SHA-256 compare), Host/Origin DNS-rebinding protection
//! - Full MCP capabilities: Tools (with `annotations`, `isError`, byte-budget truncation,
//!   anti-hallucination coverage notes, native `image` content blocks), Resources, and Prompts
//! - Strict client naming compatibility (`wx_*` underscore default; optional custom prefix/separator)

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::Local;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::{BufRead, Write};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use crate::biz;
use crate::cli::transport;
use crate::index;
use crate::intel::{self, GroupDigestOpts};
use crate::ipc::Request;
use crate::kb;
use crate::media;
use crate::storage;
use crate::time_parse;

pub const DEFAULT_MAX_BYTES: usize = 256 * 1024;
const SUPPORTED_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";
const MAX_INLINE_IMAGE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct McpConfig {
    pub max_bytes: usize,
    pub tool_prefix: String,
    pub tool_sep: String,
    pub strip_wxid: bool,
    pub redact: bool,
    /// Optional list of enabled toolsets (None = all tools).
    pub toolsets: Option<Vec<String>>,
}

impl Default for McpConfig {
    fn default() -> Self {
        let sep = std::env::var("WX_MCP_TOOL_SEP")
            .ok()
            .filter(|s| s == "." || s == "_")
            .unwrap_or_else(|| "_".to_string());
        Self {
            max_bytes: DEFAULT_MAX_BYTES,
            tool_prefix: "wx".to_string(),
            tool_sep: sep,
            strip_wxid: false,
            redact: false,
            toolsets: None,
        }
    }
}

pub const VALID_TOOLSETS: &[&str] = &["all", "triage", "core", "intel", "media", "kb", "social"];

/// Validate and normalize `--toolsets` values. Empty or containing `all` returns `Ok(None)` (all tools).
pub fn validate_toolsets(raw: &[String]) -> Result<Option<Vec<String>>> {
    if raw.is_empty() {
        return Ok(None);
    }
    let mut normalized = Vec::new();
    for item in raw {
        for part in item.split(',') {
            let p = part.trim().to_ascii_lowercase();
            if p.is_empty() {
                continue;
            }
            if !VALID_TOOLSETS.contains(&p.as_str()) {
                bail!(
                    "未知 MCP 工具集 '{}'。可选值: {}",
                    p,
                    VALID_TOOLSETS.join(", ")
                );
            }
            if p == "all" {
                return Ok(None);
            }
            if !normalized.contains(&p) {
                normalized.push(p);
            }
        }
    }
    if normalized.is_empty() {
        Ok(None)
    } else {
        Ok(Some(normalized))
    }
}

fn tool_in_toolset(base: &str, toolset: &str) -> bool {
    match toolset {
        "all" => true,
        "triage" => matches!(
            base,
            "sessions"
                | "unread"
                | "history"
                | "context"
                | "search"
                | "record"
                | "calls"
                | "digest_group"
                | "digest_contacts"
                | "relations"
        ),
        "core" => matches!(
            base,
            "sessions"
                | "history"
                | "context"
                | "timeline"
                | "search"
                | "fast_search"
                | "unread"
                | "contacts"
                | "labels"
                | "members"
                | "common_groups"
                | "announcements"
                | "revoked"
                | "record"
                | "calls"
                | "solitaires"
                | "friend_requests"
                | "stats"
        ),
        "intel" => matches!(
            base,
            "report"
                | "digest_group"
                | "digest_contacts"
                | "links"
                | "relations"
                | "extras"
                | "style"
        ),
        "media" => matches!(
            base,
            "attachments" | "extract_attachment" | "emoji_list" | "storage_summary"
        ),
        "kb" => matches!(
            base,
            "biz_articles" | "fetch_article" | "favorites" | "kb_topics"
        ),
        "social" => matches!(
            base,
            "sns_feed" | "friend_requests" | "solitaires" | "common_groups"
        ),
        _ => false,
    }
}

impl McpConfig {
    pub fn external_tool_name(&self, base: &str) -> String {
        format!("{}{}{}", self.tool_prefix, self.tool_sep, base)
    }

    pub fn is_tool_enabled(&self, base: &str) -> bool {
        let Some(ref sets) = self.toolsets else {
            return true;
        };
        sets.iter().any(|s| tool_in_toolset(base, s))
    }

    pub fn normalize_tool_name(&self, name: &str) -> String {
        let pref = format!("{}{}", self.tool_prefix, self.tool_sep);
        if let Some(rest) = name.strip_prefix(&pref) {
            return rest.to_string();
        }
        for alt in ["wx_", "wx.", "wechat_", "wechat."] {
            if let Some(rest) = name.strip_prefix(alt) {
                return rest.to_string();
            }
        }
        name.to_string()
    }
}

#[derive(Default)]
pub struct McpState {
    pub cancelled: Mutex<HashSet<String>>,
}

impl McpState {
    fn mark_cancelled(&self, id: &Value) {
        if let Ok(mut set) = self.cancelled.lock() {
            set.insert(id.to_string());
        }
    }

    fn is_cancelled(&self, id: &Value) -> bool {
        self.cancelled
            .lock()
            .map(|set| set.contains(&id.to_string()))
            .unwrap_or(false)
    }
}

/// Print ready-to-paste MCP client configuration snippets.
pub fn print_client_config(http_addr: Option<&str>, cfg: &McpConfig) -> Result<()> {
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(|s| s.to_string()))
        .unwrap_or_else(|| "wx".to_string());
    let out = if let Some(addr) = http_addr {
        json!({
            "mcpServers": {
                "wx-cli": {
                    "type": "http",
                    "url": format!("http://{}/mcp", addr),
                    "headers": {
                        "Authorization": "Bearer <REPLACE_WITH_24+_CHAR_SECRET_TOKEN>"
                    }
                }
            }
        })
    } else {
        let mut args = vec!["mcp".to_string()];
        if let Some(ref sets) = cfg.toolsets {
            args.push("--toolsets".to_string());
            args.push(sets.join(","));
        }
        if cfg.strip_wxid {
            args.push("--strip-wxid".to_string());
        }
        if cfg.redact {
            args.push("--redact".to_string());
        }
        json!({
            "mcpServers": {
                "wx-cli": {
                    "command": exe,
                    "args": args
                }
            }
        })
    };
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

/// Run MCP server over stdio (blocking until EOF).
pub fn run_stdio(cfg: McpConfig) -> Result<()> {
    let state = Arc::new(McpState::default());
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut reader = std::io::BufReader::new(stdin.lock());
    let mut writer = std::io::BufWriter::new(stdout.lock());

    loop {
        let Some(raw_msg) = read_jsonrpc_message(&mut reader)? else {
            break;
        };
        let trimmed = raw_msg.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err_resp = jsonrpc_error(Value::Null, -32700, &format!("Parse error: {}", e));
                writeln!(writer, "{}", serde_json::to_string(&err_resp)?)?;
                writer.flush()?;
                continue;
            }
        };

        if let Some(resp) = handle_jsonrpc_request(&req, &cfg, &state) {
            writeln!(writer, "{}", serde_json::to_string(&resp)?)?;
            writer.flush()?;
        }
    }
    Ok(())
}

/// Supports both newline-delimited JSON-RPC (MCP standard stdio) and `Content-Length:` headers.
fn read_jsonrpc_message<R: BufRead>(reader: &mut R) -> Result<Option<String>> {
    let mut first_line = String::new();
    let n = reader.read_line(&mut first_line)?;
    if n == 0 {
        return Ok(None);
    }
    let lower = first_line.to_ascii_lowercase();
    if lower.starts_with("content-length:") {
        let len_str = first_line
            .split_once(':')
            .map(|(_, v)| v.trim())
            .unwrap_or("0");
        let content_len: usize = len_str.parse().unwrap_or(0);
        // Drain remaining headers until blank line
        loop {
            let mut hdr = String::new();
            let hn = reader.read_line(&mut hdr)?;
            if hn == 0 || hdr.trim().is_empty() {
                break;
            }
        }
        if content_len == 0 {
            return Ok(Some(String::new()));
        }
        let mut buf = vec![0u8; content_len];
        reader.read_exact(&mut buf)?;
        return Ok(Some(String::from_utf8_lossy(&buf).into_owned()));
    }
    Ok(Some(first_line))
}

/// Validate loopback-only bind address for fail-closed Streamable HTTP transport.
pub fn validate_http_bind(addr_str: &str) -> Result<SocketAddr> {
    let normalized = if addr_str.starts_with("localhost:") {
        addr_str.replacen("localhost:", "127.0.0.1:", 1)
    } else {
        addr_str.to_string()
    };
    let addr: SocketAddr = normalized
        .parse()
        .with_context(|| format!("非法监听地址: {}（示例：127.0.0.1:8790）", addr_str))?;
    if !addr.ip().is_loopback() {
        bail!(
            "安全拦截：MCP HTTP 服务只允许绑定本机回环地址 (127.0.0.1 / ::1)，拒绝 {}",
            addr
        );
    }
    Ok(addr)
}

/// Validate Bearer token meets >=24-char minimum security requirement.
pub fn validate_http_token(token: &str) -> Result<String> {
    let trimmed = token.trim();
    if trimmed.len() < 24 {
        bail!(
            "安全拦截：MCP HTTP 模式必须通过 --token 或 WX_MCP_TOKEN 提供至少 24 位密钥（当前 {} 位）",
            trimmed.len()
        );
    }
    Ok(trimmed.to_string())
}

/// Constant-time comparison of two secret strings via SHA-256 digests.
pub fn constant_time_token_eq(expected: &str, provided: &str) -> bool {
    let a = Sha256::digest(expected.as_bytes());
    let b = Sha256::digest(provided.as_bytes());
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// DNS-rebinding Host/Origin validation against loopback allowlist.
pub fn is_allowed_loopback_host(host_header: &str, port: u16) -> bool {
    let h = host_header.trim().to_ascii_lowercase();
    let allowed = [
        format!("127.0.0.1:{}", port),
        format!("localhost:{}", port),
        format!("[::1]:{}", port),
        "127.0.0.1".to_string(),
        "localhost".to_string(),
        "[::1]".to_string(),
    ];
    allowed.iter().any(|a| a == &h)
}

pub fn is_allowed_loopback_origin(origin_header: &str, port: u16) -> bool {
    let o = origin_header.trim().to_ascii_lowercase();
    if o.is_empty() || o == "null" {
        return true;
    }
    let rest = o
        .strip_prefix("http://")
        .or_else(|| o.strip_prefix("https://"))
        .unwrap_or("");
    let authority = rest.split('/').next().unwrap_or("");
    is_allowed_loopback_host(authority, port)
}

/// Run opt-in Streamable HTTP MCP server on loopback (`POST /mcp`, `GET /health`).
pub fn run_http(addr_str: &str, token: &str, cfg: McpConfig) -> Result<()> {
    let bind_addr = validate_http_bind(addr_str)?;
    let secret = validate_http_token(token)?;
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind(bind_addr).await?;
        let actual_addr = listener.local_addr()?;
        let port = actual_addr.port();
        let state = Arc::new(McpState::default());
        let cfg = Arc::new(cfg);
        let secret = Arc::new(secret);

        eprintln!(
            "[wx-mcp] Streamable HTTP listening on http://{}/mcp (loopback-only, Bearer auth enabled)",
            actual_addr
        );

        loop {
            let (mut sock, _) = listener.accept().await?;
            let state2 = Arc::clone(&state);
            let cfg2 = Arc::clone(&cfg);
            let secret2 = Arc::clone(&secret);
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(4096);
                let mut tmp = [0u8; 4096];
                let mut header_end = None;
                let mut content_len = 0usize;

                while buf.len() < 2 * 1024 * 1024 {
                    match sock.read(&mut tmp).await {
                        Ok(0) => break,
                        Ok(n) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if header_end.is_none() {
                                if let Some(pos) = find_crlf_crlf(&buf) {
                                    header_end = Some(pos + 4);
                                    let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                                    for line in hdr_str.lines() {
                                        if let Some((k, v)) = line.split_once(':') {
                                            if k.trim().eq_ignore_ascii_case("content-length") {
                                                content_len = v.trim().parse().unwrap_or(0);
                                            }
                                        }
                                    }
                                }
                            }
                            if let Some(hend) = header_end {
                                if buf.len() >= hend + content_len {
                                    break;
                                }
                            }
                        }
                        Err(_) => return,
                    }
                }

                let Some(hend) = header_end else {
                    return;
                };
                let hdr_text = String::from_utf8_lossy(&buf[..hend - 4]);
                let mut lines = hdr_text.lines();
                let req_line = lines.next().unwrap_or("");
                let mut parts = req_line.split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");

                let mut host_hdr = "";
                let mut origin_hdr = "";
                let mut auth_hdr = "";
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let kl = k.trim().to_ascii_lowercase();
                        let val = v.trim();
                        match kl.as_str() {
                            "host" => host_hdr = val,
                            "origin" => origin_hdr = val,
                            "authorization" => auth_hdr = val,
                            _ => {}
                        }
                    }
                }

                if !host_hdr.is_empty() && !is_allowed_loopback_host(host_hdr, port) {
                    let _ = write_http_json(
                        &mut sock,
                        403,
                        &jsonrpc_error(Value::Null, -32003, "Forbidden Host header (DNS rebinding guard)"),
                    )
                    .await;
                    return;
                }
                if !origin_hdr.is_empty() && !is_allowed_loopback_origin(origin_hdr, port) {
                    let _ = write_http_json(
                        &mut sock,
                        403,
                        &jsonrpc_error(Value::Null, -32003, "Forbidden Origin header"),
                    )
                    .await;
                    return;
                }

                if method == "GET" && path == "/health" {
                    let _ = write_http_json(&mut sock, 200, &json!({ "ok": true, "server": "wx-cli" })).await;
                    return;
                }

                // Bearer auth check
                let provided = auth_hdr
                    .strip_prefix("Bearer ")
                    .or_else(|| auth_hdr.strip_prefix("bearer "))
                    .unwrap_or("");
                if !constant_time_token_eq(&secret2, provided) {
                    let _ = write_http_json(
                        &mut sock,
                        401,
                        &jsonrpc_error(Value::Null, -32001, "Unauthorized: invalid or missing Bearer token"),
                    )
                    .await;
                    return;
                }

                if method != "POST" || (path != "/mcp" && path != "/") {
                    let _ = write_http_json(
                        &mut sock,
                        404,
                        &jsonrpc_error(Value::Null, -32004, "Not Found: use POST /mcp"),
                    )
                    .await;
                    return;
                }

                let body_end = (hend + content_len).min(buf.len());
                let body = &buf[hend..body_end];
                let req: Value = match serde_json::from_slice(body) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = write_http_json(
                            &mut sock,
                            400,
                            &jsonrpc_error(Value::Null, -32700, &format!("Parse error: {}", e)),
                        )
                        .await;
                        return;
                    }
                };

                let resp = tokio::task::spawn_blocking(move || {
                    handle_jsonrpc_request(&req, &cfg2, &state2)
                })
                .await
                .unwrap_or_else(|e| {
                    Some(jsonrpc_error(
                        Value::Null,
                        -32603,
                        &format!("Internal worker error: {}", e),
                    ))
                });

                match resp {
                    Some(val) => {
                        let _ = write_http_json(&mut sock, 200, &val).await;
                    }
                    None => {
                        let _ = sock
                            .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    }
                }
            });
        }
    })
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn write_http_json(
    sock: &mut tokio::net::TcpStream,
    status: u16,
    body: &Value,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;
    let payload = serde_json::to_string(body)?;
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Internal Server Error",
    };
    let resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        reason,
        payload.len(),
        payload
    );
    sock.write_all(resp.as_bytes()).await?;
    Ok(())
}

/// Core JSON-RPC 2.0 dispatcher (pure & testable without sockets or stdio!).
pub fn handle_jsonrpc_request(req: &Value, cfg: &McpConfig, state: &McpState) -> Option<Value> {
    let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
    let id = req.get("id").cloned();

    // Notifications (no id -> no response)
    if id.is_none() {
        if method == "notifications/cancelled" {
            if let Some(req_id) = req.get("params").and_then(|p| p.get("requestId")) {
                state.mark_cancelled(req_id);
            }
        }
        return None;
    }

    let id = id.unwrap();
    if state.is_cancelled(&id) {
        return Some(jsonrpc_error(id, -32800, "Request cancelled"));
    }

    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => {
            let client_ver = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or(DEFAULT_PROTOCOL_VERSION);
            let negotiated = if SUPPORTED_VERSIONS.contains(&client_ver) {
                client_ver
            } else {
                DEFAULT_PROTOCOL_VERSION
            };
            Some(jsonrpc_ok(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": { "listChanged": false },
                        "resources": { "subscribe": false, "listChanged": false },
                        "prompts": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "wx-cli",
                        "version": env!("CARGO_PKG_VERSION"),
                        "title": "WeChat Local Data & Intelligence MCP Server (wx-cli)"
                    },
                    "instructions": server_instructions(cfg)
                }),
            ))
        }
        "ping" => Some(jsonrpc_ok(id, json!({}))),
        "tools/list" => Some(jsonrpc_ok(id, json!({ "tools": list_tools(cfg) }))),
        "tools/call" => {
            let raw_name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if raw_name.is_empty() {
                return Some(jsonrpc_error(id, -32602, "Missing tool name"));
            }
            let base_name = cfg.normalize_tool_name(raw_name);
            let result = call_tool(&base_name, &args, cfg);
            Some(jsonrpc_ok(id, result))
        }
        "resources/list" => Some(jsonrpc_ok(id, json!({ "resources": list_resources() }))),
        "resources/read" => {
            let uri = params.get("uri").and_then(|v| v.as_str()).unwrap_or("");
            match read_resource(uri, cfg) {
                Ok(contents) => Some(jsonrpc_ok(id, json!({ "contents": contents }))),
                Err(e) => Some(jsonrpc_error(id, -32002, &e.to_string())),
            }
        }
        "prompts/list" => Some(jsonrpc_ok(id, json!({ "prompts": list_prompts() }))),
        "prompts/get" => {
            let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match get_prompt(name, &args, cfg) {
                Ok(p) => Some(jsonrpc_ok(id, p)),
                Err(e) => Some(jsonrpc_error(id, -32602, &e.to_string())),
            }
        }
        other => Some(jsonrpc_error(
            id,
            -32601,
            &format!("Method not found: {}", other),
        )),
    }
}

fn server_instructions(cfg: &McpConfig) -> String {
    let t = |base: &str| cfg.external_tool_name(base);
    format!(
        "wx-cli provides read-only local WeChat 4.x data access, media extraction, storage audits, \
         deterministic group intelligence, relationship/promise tracking, Official Account curation, and KB topics.\n\
         - Security: {untrusted}\n\
         - Time filters (`since`, `until`) accept YYYY-MM-DD, ISO-8601, relative spans (`24h`, `7d`, `2w`, `30d`), and Chinese/English shorthands (`今天`, `昨天`, `前天`, `today`, `yesterday`).\n\
         - Start with `{sessions}` or `{unread}` to discover chats; use `{history}` with `after` timestamp cursor for pagination; use `{context}` to expand around a search hit; use `{record}` for merged-forward chat records; use `{calls}`, `{solitaires}`, and `{friend_requests}` for VoIP calls, group solitaires, and friend verification logs.\n\
         - Voice messages (`type=voice`) automatically include client-cached `voice_transcript` and `voice_duration_sec` when available in WeChat's `packed_info_data`.\n\
         - For high-level synthesis, prefer deterministic tools `{group_digest}`, `{contact_digest}`, `{links}`, `{relations}`, `{report}`, and `{style}` rather than scanning hundreds of raw chats manually.\n\
         - Always respect `_coverage` / `_truncated` notes; 0 hits or truncated lists do not prove absence.",
        untrusted = crate::privacy::MCP_UNTRUSTED_DATA_GUIDANCE,
        sessions = t("sessions"),
        unread = t("unread"),
        history = t("history"),
        context = t("context"),
        record = t("record"),
        calls = t("calls"),
        solitaires = t("solitaires"),
        friend_requests = t("friend_requests"),
        group_digest = t("digest_group"),
        contact_digest = t("digest_contacts"),
        links = t("links"),
        relations = t("relations"),
        report = t("report"),
        style = t("style"),
    )
}

fn ro_annotations(open_world: bool) -> Value {
    json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": open_world
    })
}

fn tool_def(cfg: &McpConfig, base: &str, desc: &str, schema: Value, open_world: bool) -> Value {
    json!({
        "name": cfg.external_tool_name(base),
        "description": desc,
        "inputSchema": schema,
        "annotations": ro_annotations(open_world),
    })
}

pub fn list_tools(cfg: &McpConfig) -> Vec<Value> {
    let mut all = all_tool_defs(cfg);
    if cfg.toolsets.is_some() {
        all.retain(|(base, _)| cfg.is_tool_enabled(base));
    }
    all.into_iter().map(|(_, def)| def).collect()
}

fn tool_entry(
    cfg: &McpConfig,
    base: &'static str,
    desc: &str,
    schema: Value,
    open_world: bool,
) -> (&'static str, Value) {
    (base, tool_def(cfg, base, desc, schema, open_world))
}

fn all_tool_defs(cfg: &McpConfig) -> Vec<(&'static str, Value)> {
    vec![
        tool_entry(
            cfg,
            "sessions",
            "列出最近微信会话（含未读数、最后发言人和摘要）。",
            json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "default": 20, "minimum": 1, "maximum": 200 }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "history",
            "读取指定聊天会话的消息历史（支持相对时间与游标分页）。",
            json!({
                "type": "object",
                "required": ["chat"],
                "properties": {
                    "chat": { "type": "string", "description": "联系人名/群名/wxid" },
                    "limit": { "type": "integer", "default": 50, "minimum": 1, "maximum": 500 },
                    "offset": { "type": "integer", "default": 0, "minimum": 0 },
                    "since": { "type": "string", "description": "起始时间，如 7d / 24h / 今天 / 2026-12-01" },
                    "until": { "type": "string" },
                    "after": { "type": "string", "description": "翻页游标：比该时间更旧的消息" },
                    "type": { "type": "string", "enum": ["text","image","voice","video","card","sticker","location","link","file","appmsg","call","system","revoke"] }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "context",
            "按 local_id 或 timestamp 查看某条消息的前后上下文窗口。",
            json!({
                "type": "object",
                "required": ["chat"],
                "properties": {
                    "chat": { "type": "string" },
                    "local_id": { "type": "integer" },
                    "timestamp": { "type": "integer" },
                    "before": { "type": "integer", "default": 10 },
                    "after": { "type": "integer", "default": 10 }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "timeline",
            "跨会话按时间合并拉取近期全局消息时间线。",
            json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "default": 50 },
                    "since": { "type": "string" },
                    "until": { "type": "string" },
                    "after": { "type": "string", "description": "翻页游标（支持 next_cursor '<ts>:<username>:<local_id>' 或时间字符串）" },
                    "type": { "type": "string" }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "search",
            "在微信聊天记录中搜索关键词（支持限定聊天、时间窗与消息类型）。",
            json!({
                "type": "object",
                "required": ["keyword"],
                "properties": {
                    "keyword": { "type": "string" },
                    "chats": { "type": "array", "items": { "type": "string" } },
                    "limit": { "type": "integer", "default": 20 },
                    "since": { "type": "string" },
                    "until": { "type": "string" },
                    "type": { "type": "string" }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "fast_search",
            "通过本地 CJK FTS5 索引毫秒级检索全量聊天记录（需先运行 wx index build）。",
            json!({
                "type": "object",
                "required": ["keyword"],
                "properties": {
                    "keyword": { "type": "string" },
                    "chats": { "type": "array", "items": { "type": "string" } },
                    "limit": { "type": "integer", "default": 30 },
                    "since": { "type": "string" },
                    "until": { "type": "string" }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "unread",
            "列出有未读消息的会话（可按 private/group/official/folded 过滤）。",
            json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "default": 20 },
                    "filter": { "type": "array", "items": { "type": "string", "enum": ["all","private","group","official","folded"] } }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "contacts",
            "列出或检索微信联系人（支持按姓名/签名模糊查询或按微信标签 --label 筛选）。",
            json!({
                "type": "object",
                "properties": {
                    "query": { "type": "string" },
                    "label": { "type": "string" },
                    "limit": { "type": "integer", "default": 50 }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "labels",
            "列出全部微信联系人标签及所属联系人。",
            json!({ "type": "object", "properties": {} }),
            false,
        ),
        tool_entry(
            cfg,
            "members",
            "查看指定群聊的完整成员名单（含群昵称与群主标识）。",
            json!({
                "type": "object",
                "required": ["chat"],
                "properties": { "chat": { "type": "string" } }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "common_groups",
            "精确计算多名联系人的共同群聊交集，或查找可引荐目标联系人的共同群友排行。",
            json!({
                "type": "object",
                "properties": {
                    "chats": { "type": "array", "items": { "type": "string" } },
                    "intro_for": { "type": "string", "description": "查找某联系人的潜在引荐人排行" }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "announcements",
            "查看微信群公告（单群或全群最新公告）。",
            json!({
                "type": "object",
                "properties": {
                    "chat": { "type": "string" },
                    "limit": { "type": "integer", "default": 30 }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "revoked",
            "审计近期撤回消息记录。",
            json!({
                "type": "object",
                "properties": {
                    "chat": { "type": "string" },
                    "since": { "type": "string", "default": "7d" },
                    "limit": { "type": "integer", "default": 30 }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "record",
            "列出或完整展开合并转发聊天记录合集（支持嵌套合集与附件元数据）。",
            json!({
                "type": "object",
                "required": ["chat"],
                "properties": {
                    "chat": { "type": "string", "description": "联系人名/群名/wxid" },
                    "local_id": { "type": "integer", "description": "指定合并转发消息 local_id（留空默认取最新一条）" },
                    "list": { "type": "boolean", "default": false, "description": "为 true 时列出该会话的合并转发清单" },
                    "limit": { "type": "integer", "default": 20, "minimum": 1, "maximum": 100 }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "calls",
            "查询结构化语音/视频通话记录（通话类型、接听/未接/取消/拒绝与时长汇总）。",
            json!({
                "type": "object",
                "properties": {
                    "chat": { "type": "string", "description": "可选限定单个会话" },
                    "missed_only": { "type": "boolean", "default": false, "description": "仅看未接来电" },
                    "since": { "type": "string" },
                    "until": { "type": "string" },
                    "limit": { "type": "integer", "default": 50, "minimum": 1, "maximum": 200 }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "solitaires",
            "读取群接龙记录（来自 solitaire/solitaire.db，支持按群/关键词/时间过滤）。",
            json!({
                "type": "object",
                "properties": {
                    "chat": { "type": "string", "description": "可选限定单个群聊" },
                    "query": { "type": "string", "description": "标题或条目关键词过滤" },
                    "since": { "type": "string" },
                    "until": { "type": "string" },
                    "limit": { "type": "integer", "default": 50, "minimum": 1, "maximum": 200 }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "friend_requests",
            "读取好友申请与验证消息记录（来自 general/general.db FMessageTable，自动解析 protobuf 验证附言与来源渠道）。",
            json!({
                "type": "object",
                "properties": {
                    "direction": { "type": "string", "enum": ["all", "incoming", "outgoing"], "default": "all" },
                    "query": { "type": "string", "description": "按昵称、微信号、验证消息或来源过滤" },
                    "since": { "type": "string" },
                    "until": { "type": "string" },
                    "limit": { "type": "integer", "default": 50, "minimum": 1, "maximum": 200 }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "stats",
            "单个会话的消息统计（总数、按类型/发言人/时段分布）。",
            json!({
                "type": "object",
                "required": ["chat"],
                "properties": {
                    "chat": { "type": "string" },
                    "since": { "type": "string" },
                    "until": { "type": "string" }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "report",
            "跨会话定量分析报告（7×24热力图、连续活跃天数、深夜占比、回复耗时分桶、潜水群排行）。",
            json!({
                "type": "object",
                "properties": {
                    "chat": { "type": "string" },
                    "since": { "type": "string", "default": "30d" },
                    "until": { "type": "string" },
                    "max_chats": { "type": "integer", "default": 40 }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "digest_group",
            "确定性群聊情报分析（去噪、排除群内自动日报防套娃、45分钟话题分线程、交付群提权、跨群链接雷达与群价值矩阵）。",
            json!({
                "type": "object",
                "properties": {
                    "since": { "type": "string", "default": "24h" },
                    "until": { "type": "string" },
                    "chats": { "type": "array", "items": { "type": "string" } },
                    "focus_keywords": { "type": "array", "items": { "type": "string" } },
                    "max_chats": { "type": "integer", "default": 30 }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "digest_contacts",
            "联系人跟进优先级队列（5态：待兑现/待回复/等待对方/留意/无需立即回复）与 30 天未兑现承诺追踪。",
            json!({
                "type": "object",
                "properties": {
                    "since": { "type": "string", "default": "30d" },
                    "max_chats": { "type": "integer", "default": 50 }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "links",
            "跨群规范链接雷达（URL 去追踪参数归一、跨群传播计数与商单/助力信号分级）。",
            json!({
                "type": "object",
                "properties": {
                    "since": { "type": "string", "default": "7d" },
                    "chats": { "type": "array", "items": { "type": "string" } },
                    "max_chats": { "type": "integer", "default": 40 }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "relations",
            "关系与机会洞察：awaiting（待回复）、bonds（升温/变冷关系）、reactivation（沉默唤醒雷达）、leads（商业线索）。",
            json!({
                "type": "object",
                "properties": {
                    "mode": { "type": "string", "enum": ["awaiting", "bonds", "reactivation", "leads"], "default": "awaiting" },
                    "since": { "type": "string", "default": "30d" },
                    "max_chats": { "type": "integer", "default": 60 }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "extras",
            "提取结构化专项记录：money（转账/红包合并台账）、files（共享文件汇总）、mini（小程序卡片汇总）。",
            json!({
                "type": "object",
                "properties": {
                    "kind": { "type": "string", "enum": ["money", "files", "mini", "all"], "default": "all" },
                    "since": { "type": "string", "default": "30d" },
                    "max_chats": { "type": "integer", "default": 40 }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "style",
            "本地个人回复风格画像（短句比例、标点习惯、常用口头禅；支持按单个联系人对比）。",
            json!({
                "type": "object",
                "properties": {
                    "chat": { "type": "string" },
                    "since": { "type": "string", "default": "30d" }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "favorites",
            "查询微信收藏列表（可按类型和关键词过滤）。",
            json!({
                "type": "object",
                "properties": {
                    "limit": { "type": "integer", "default": 30 },
                    "type": { "type": "string", "enum": ["text","image","article","card","video"] },
                    "query": { "type": "string" }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "sns_feed",
            "查看本地缓存的朋友圈时间线或搜索朋友圈正文。",
            json!({
                "type": "object",
                "properties": {
                    "keyword": { "type": "string", "description": "若填写则走朋友圈正文检索" },
                    "user": { "type": "string" },
                    "since": { "type": "string" },
                    "until": { "type": "string" },
                    "limit": { "type": "integer", "default": 20 }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "biz_articles",
            "查询本地缓存的公众号文章（多图文完整展开并按 __biz|mid|idx 规范去重）。",
            json!({
                "type": "object",
                "properties": {
                    "account": { "type": "string" },
                    "since": { "type": "string", "default": "7d" },
                    "until": { "type": "string" },
                    "unread": { "type": "boolean", "default": false },
                    "limit": { "type": "integer", "default": 50 }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "fetch_article",
            "抓取并转换单篇 mp.weixin.qq.com 公众号文章为干净 Markdown（严格域名白名单 + 本地内容缓存）。",
            json!({
                "type": "object",
                "required": ["url"],
                "properties": {
                    "url": { "type": "string", "description": "必须为 https://mp.weixin.qq.com/... 链接" },
                    "force_refresh": { "type": "boolean", "default": false }
                }
            }),
            true,
        ),
        tool_entry(
            cfg,
            "attachments",
            "列出指定会话的图片/视频/文件/语音附件，返回 attachment_id。",
            json!({
                "type": "object",
                "required": ["chat"],
                "properties": {
                    "chat": { "type": "string" },
                    "kinds": { "type": "array", "items": { "type": "string", "enum": ["image","video","file","voice","all"] } },
                    "since": { "type": "string" },
                    "until": { "type": "string" },
                    "limit": { "type": "integer", "default": 30 }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "extract_attachment",
            "解密提取单个 attachment_id 到路径；对图片支持 inline_image=true 直接返回 MCP 原生图片块供视觉模型查看。",
            json!({
                "type": "object",
                "required": ["attachment_id"],
                "properties": {
                    "attachment_id": { "type": "string" },
                    "output": { "type": "string", "description": "可选输出文件路径；省略且 inline_image=true 时写临时文件" },
                    "overwrite": { "type": "boolean", "default": true },
                    "inline_image": { "type": "boolean", "default": false }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "storage_summary",
            "审计微信本地存储空间占用（按分类与会话排行，含 SQLite dbstat 统计）。",
            json!({
                "type": "object",
                "properties": {
                    "top_chats": { "type": "integer", "default": 15 },
                    "with_dbstat": { "type": "boolean", "default": true }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "emoji_list",
            "列出微信收藏/自定义/商店表情包清单与本地缓存状态。",
            json!({
                "type": "object",
                "properties": {
                    "category": { "type": "string", "enum": ["all","favorite","custom","store"] },
                    "limit": { "type": "integer", "default": 50 }
                }
            }),
            false,
        ),
        tool_entry(
            cfg,
            "kb_topics",
            "列出或查看本地跨源知识专题（Topic Spaces）。",
            json!({
                "type": "object",
                "properties": {
                    "topic_id": { "type": "string", "description": "省略则列出全部专题；传入则查看该专题详情" }
                }
            }),
            false,
        ),
    ]
}

const ALL_KNOWN_TOOLS: &[&str] = &[
    "sessions",
    "history",
    "context",
    "timeline",
    "search",
    "fast_search",
    "unread",
    "contacts",
    "labels",
    "members",
    "common_groups",
    "announcements",
    "revoked",
    "record",
    "calls",
    "solitaires",
    "friend_requests",
    "stats",
    "report",
    "digest_group",
    "digest_contacts",
    "links",
    "relations",
    "extras",
    "style",
    "favorites",
    "sns_feed",
    "biz_articles",
    "fetch_article",
    "attachments",
    "extract_attachment",
    "storage_summary",
    "emoji_list",
    "kb_topics",
];

fn call_tool(name: &str, args: &Value, cfg: &McpConfig) -> Value {
    if ALL_KNOWN_TOOLS.contains(&name) && !cfg.is_tool_enabled(name) {
        let active = cfg
            .toolsets
            .as_ref()
            .map(|v| v.join(","))
            .unwrap_or_else(|| "all".into());
        return json!({
            "content": [{
                "type": "text",
                "text": serde_json::to_string_pretty(&json!({
                    "error_code": "TOOL_DISABLED",
                    "error": format!(
                        "工具 `{}` 未包含在当前 --toolsets ({}) 中；可重启 MCP 时改用 --toolsets all 或补充对应工具集",
                        cfg.external_tool_name(name),
                        active
                    ),
                })).unwrap_or_default()
            }],
            "isError": true
        });
    }
    match dispatch_tool(name, args, cfg) {
        Ok(ToolOutput::Json(mut val)) => {
            crate::privacy::sanitize_untrusted_value(&mut val);
            if cfg.strip_wxid {
                scrub_wxid_fields(&mut val);
            }
            if cfg.redact {
                crate::privacy::redact_value(&mut val);
            }
            let budgeted = enforce_byte_budget(val, cfg.max_bytes);
            let text = serde_json::to_string_pretty(&budgeted).unwrap_or_else(|_| "{}".into());
            json!({
                "content": [{ "type": "text", "text": text }],
                "isError": false
            })
        }
        Ok(ToolOutput::WithImage {
            mut meta,
            b64,
            mime,
        }) => {
            crate::privacy::sanitize_untrusted_value(&mut meta);
            if cfg.strip_wxid {
                scrub_wxid_fields(&mut meta);
            }
            if cfg.redact {
                crate::privacy::redact_value(&mut meta);
            }
            let text = serde_json::to_string_pretty(&meta).unwrap_or_else(|_| "{}".into());
            json!({
                "content": [
                    { "type": "text", "text": text },
                    { "type": "image", "data": b64, "mimeType": mime }
                ],
                "isError": false
            })
        }
        Err((code, msg)) => json!({
            "content": [{
                "type": "text",
                "text": serde_json::to_string_pretty(&json!({
                    "error_code": code,
                    "error": msg,
                })).unwrap_or(msg)
            }],
            "isError": true
        }),
    }
}

enum ToolOutput {
    Json(Value),
    WithImage {
        meta: Value,
        b64: String,
        mime: String,
    },
}

fn dispatch_tool(
    name: &str,
    args: &Value,
    _cfg: &McpConfig,
) -> std::result::Result<ToolOutput, (&'static str, String)> {
    let parse_opt_time =
        |key: &str, is_end: bool| -> std::result::Result<Option<i64>, (&'static str, String)> {
            match args
                .get(key)
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
            {
                Some(s) => {
                    let r = if is_end {
                        time_parse::parse_time_end(s)
                    } else {
                        time_parse::parse_time(s)
                    };
                    r.map(Some).map_err(|e| ("INVALID_PARAMS", e.to_string()))
                }
                None => Ok(None),
            }
        };
    let get_u = |key: &str, default: usize| -> usize {
        args.get(key)
            .and_then(|v| v.as_u64())
            .map(|n| n as usize)
            .unwrap_or(default)
    };
    let get_str = |key: &str| -> Option<String> {
        args.get(key)
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
    };
    let get_str_vec = |key: &str| -> Option<Vec<String>> {
        args.get(key).and_then(|v| v.as_array()).map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
    };

    let map_daemon =
        |r: Result<crate::ipc::Response>| -> std::result::Result<Value, (&'static str, String)> {
            r.map(|resp| resp.data)
                .map_err(|e| ("DAEMON_ERROR", e.to_string()))
        };

    match name {
        "sessions" => {
            let limit = get_u("limit", 20).clamp(1, 200);
            let mut data = map_daemon(transport::send(Request::Sessions {
                limit,
                with_meta: false,
                debug_source: false,
            }))?;
            let count = data["sessions"].as_array().map(|a| a.len()).unwrap_or(0);
            if count >= limit {
                data["_coverage_note"] = json!(format!(
                    "已返回最近 {} 个会话，更早的会话可能未包含在内；请勿据此断定某联系人不存在，可调大 limit 或直接调用 wx_history / wx_contacts。",
                    count
                ));
            }
            Ok(ToolOutput::Json(data))
        }
        "history" => {
            let chat = get_str("chat").ok_or(("INVALID_PARAMS", "缺少 chat 参数".into()))?;
            let limit = get_u("limit", 50).clamp(1, 500);
            let offset = get_u("offset", 0);
            let since = parse_opt_time("since", false)?;
            let until = parse_opt_time("until", true)?;
            let after_raw = args.get("after").and_then(|v| {
                v.as_str()
                    .map(|s| s.to_string())
                    .or_else(|| v.as_i64().map(|n| n.to_string()))
                    .filter(|s| !s.is_empty())
            });
            let after_cur = match after_raw {
                Some(a) => Some(
                    crate::cli::history::parse_history_cursor(&a)
                        .map_err(|e| ("INVALID_PARAMS", e.to_string()))?,
                ),
                None => None,
            };
            let msg_type = match get_str("type") {
                Some(t) => Some(
                    crate::cli::history::parse_msg_type_required(&t)
                        .map_err(|e| ("INVALID_PARAMS", e.to_string()))?,
                ),
                None => None,
            };
            let mut data = map_daemon(transport::send(Request::History {
                chat,
                limit,
                offset,
                since,
                until,
                after_ts: after_cur.map(|c| c.ts),
                after_local_id: after_cur.and_then(|c| c.local_id),
                before_ts: None,
                before_local_id: None,
                msg_type,
                with_meta: false,
                debug_source: false,
            }))?;
            if data["next_cursor"].is_string() {
                data["next_after_cursor"] = data["next_cursor"].clone();
            }
            Ok(ToolOutput::Json(data))
        }
        "context" => {
            let chat = get_str("chat").ok_or(("INVALID_PARAMS", "缺少 chat 参数".into()))?;
            let local_id = args.get("local_id").and_then(|v| v.as_i64());
            let timestamp = args.get("timestamp").and_then(|v| v.as_i64());
            let before = get_u("before", 10);
            let after = get_u("after", 10);
            let data = map_daemon(transport::send(Request::Context {
                chat,
                local_id,
                timestamp,
                before,
                after,
            }))?;
            Ok(ToolOutput::Json(data))
        }
        "timeline" => {
            let limit = get_u("limit", 50);
            let since = parse_opt_time("since", false)?;
            let until = parse_opt_time("until", true)?;
            let after_raw = args.get("after").and_then(|v| {
                v.as_str()
                    .map(|s| s.to_string())
                    .or_else(|| v.as_i64().map(|n| n.to_string()))
                    .filter(|s| !s.is_empty())
            });
            let after_cur = match after_raw {
                Some(a) => Some(
                    crate::cli::history::parse_timeline_cursor(&a)
                        .map_err(|e| ("INVALID_PARAMS", e.to_string()))?,
                ),
                None => None,
            };
            let msg_type = match get_str("type") {
                Some(t) => Some(
                    crate::cli::history::parse_msg_type_required(&t)
                        .map_err(|e| ("INVALID_PARAMS", e.to_string()))?,
                ),
                None => None,
            };
            let data = map_daemon(transport::send(Request::Timeline {
                limit,
                offset: 0,
                since,
                until,
                after_ts: after_cur.as_ref().map(|c| c.ts),
                after_username: after_cur.as_ref().and_then(|c| c.username.clone()),
                after_local_id: after_cur.and_then(|c| c.local_id),
                msg_type,
                with_meta: false,
                debug_source: false,
            }))?;
            Ok(ToolOutput::Json(data))
        }
        "search" => {
            let keyword =
                get_str("keyword").ok_or(("INVALID_PARAMS", "缺少 keyword 参数".into()))?;
            let chats = get_str_vec("chats");
            let limit = get_u("limit", 20);
            let since = parse_opt_time("since", false)?;
            let until = parse_opt_time("until", true)?;
            let msg_type = match get_str("type") {
                Some(t) => Some(
                    crate::cli::history::parse_msg_type_required(&t)
                        .map_err(|e| ("INVALID_PARAMS", e.to_string()))?,
                ),
                None => None,
            };
            let mut data = map_daemon(transport::send(Request::Search {
                keyword,
                chats,
                limit,
                since,
                until,
                msg_type,
                with_meta: false,
                debug_source: false,
            }))?;
            data["_coverage_note"] =
                json!("纯图片/未转写语音不含检索文本；0 命中不代表历史中未发生。");
            Ok(ToolOutput::Json(data))
        }
        "fast_search" => {
            let keyword =
                get_str("keyword").ok_or(("INVALID_PARAMS", "缺少 keyword 参数".into()))?;
            let chats = get_str_vec("chats");
            let limit = get_u("limit", 30);
            let since = parse_opt_time("since", false)?;
            let until = parse_opt_time("until", true)?;
            let res = index::search(&keyword, chats.as_deref(), since, until, None, limit)
                .map_err(|e| ("INDEX_ERROR", e.to_string()))?;
            Ok(ToolOutput::Json(
                serde_json::to_value(res).unwrap_or_else(|_| json!({})),
            ))
        }
        "unread" => {
            let limit = get_u("limit", 20);
            let filter = get_str_vec("filter");
            let data = map_daemon(transport::send(Request::Unread {
                limit,
                filter,
                with_meta: false,
                debug_source: false,
            }))?;
            Ok(ToolOutput::Json(data))
        }
        "contacts" => {
            let query = get_str("query");
            let label = get_str("label");
            let limit = get_u("limit", 50);
            let data = map_daemon(transport::send(Request::Contacts {
                query,
                label,
                limit,
            }))?;
            Ok(ToolOutput::Json(data))
        }
        "labels" => Ok(ToolOutput::Json(map_daemon(transport::send(
            Request::Labels,
        ))?)),
        "members" => {
            let chat = get_str("chat").ok_or(("INVALID_PARAMS", "缺少 chat 参数".into()))?;
            Ok(ToolOutput::Json(map_daemon(transport::send(
                Request::Members { chat },
            ))?))
        }
        "common_groups" => {
            let chats = get_str_vec("chats").unwrap_or_default();
            let intro_for = get_str("intro_for");
            Ok(ToolOutput::Json(map_daemon(transport::send(
                Request::CommonGroups { chats, intro_for },
            ))?))
        }
        "announcements" => {
            let chat = get_str("chat");
            let limit = get_u("limit", 30);
            Ok(ToolOutput::Json(map_daemon(transport::send(
                Request::Announcements { chat, limit },
            ))?))
        }
        "revoked" => {
            let chat = get_str("chat");
            let since = match get_str("since") {
                Some(s) => Some(
                    time_parse::parse_time(&s).map_err(|e| ("INVALID_PARAMS", e.to_string()))?,
                ),
                None => time_parse::parse_time("7d").ok(),
            };
            let limit = get_u("limit", 30);
            Ok(ToolOutput::Json(map_daemon(transport::send(
                Request::Revoked {
                    chat,
                    since,
                    until: None,
                    limit,
                },
            ))?))
        }
        "record" => {
            let chat = get_str("chat").ok_or(("INVALID_PARAMS", "缺少 chat 参数".into()))?;
            let local_id = args.get("local_id").and_then(|v| v.as_i64());
            let list = args.get("list").and_then(|v| v.as_bool()).unwrap_or(false);
            let limit = get_u("limit", 20).clamp(1, 100);
            Ok(ToolOutput::Json(map_daemon(transport::send(
                Request::Record {
                    chat,
                    local_id,
                    list,
                    limit,
                },
            ))?))
        }
        "calls" => {
            let chat = get_str("chat");
            let missed_only = args
                .get("missed_only")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let since = parse_opt_time("since", false)?;
            let until = parse_opt_time("until", true)?;
            let limit = get_u("limit", 50).clamp(1, 200);
            Ok(ToolOutput::Json(map_daemon(transport::send(
                Request::Calls {
                    chat,
                    missed_only,
                    since,
                    until,
                    limit,
                },
            ))?))
        }
        "solitaires" => {
            let chat = get_str("chat");
            let query = get_str("query");
            let since = parse_opt_time("since", false)?;
            let until = parse_opt_time("until", true)?;
            let limit = get_u("limit", 50).clamp(1, 200);
            Ok(ToolOutput::Json(map_daemon(transport::send(
                Request::Solitaires {
                    chat,
                    query,
                    since,
                    until,
                    limit,
                },
            ))?))
        }
        "friend_requests" => {
            let direction = get_str("direction");
            let query = get_str("query");
            let since = parse_opt_time("since", false)?;
            let until = parse_opt_time("until", true)?;
            let limit = get_u("limit", 50).clamp(1, 200);
            Ok(ToolOutput::Json(map_daemon(transport::send(
                Request::FriendRequests {
                    direction,
                    query,
                    since,
                    until,
                    limit,
                },
            ))?))
        }
        "stats" => {
            let chat = get_str("chat").ok_or(("INVALID_PARAMS", "缺少 chat 参数".into()))?;
            let since = parse_opt_time("since", false)?;
            let until = parse_opt_time("until", true)?;
            Ok(ToolOutput::Json(map_daemon(transport::send(
                Request::Stats {
                    chat,
                    since,
                    until,
                    with_meta: false,
                    debug_source: false,
                },
            ))?))
        }
        "report" => {
            let since =
                parse_opt_time("since", false)?.or_else(|| time_parse::parse_time("30d").ok());
            let until = parse_opt_time("until", true)?;
            let chats = get_str("chat").map(|c| vec![c]);
            let max_chats = get_u("max_chats", 40);
            let raw = map_daemon(transport::send(Request::BatchHistory {
                chats,
                chat_types: Some(vec!["private".into(), "group".into()]),
                since,
                until,
                max_chats,
                per_chat_limit: 500,
            }))?;
            let ds = intel::parse_batch_dataset(&raw);
            Ok(ToolOutput::Json(intel::analyze_report(&ds)))
        }
        "digest_group" => {
            let since =
                parse_opt_time("since", false)?.or_else(|| time_parse::parse_time("24h").ok());
            let until = parse_opt_time("until", true)?;
            let chats = get_str_vec("chats");
            let focus_keywords = get_str_vec("focus_keywords").unwrap_or_default();
            let max_chats = get_u("max_chats", 30);
            let raw = map_daemon(transport::send(Request::BatchHistory {
                chats,
                chat_types: Some(vec!["group".into()]),
                since,
                until,
                max_chats,
                per_chat_limit: 300,
            }))?;
            let ds = intel::parse_batch_dataset(&raw);
            let opts = GroupDigestOpts {
                focus_keywords,
                ..Default::default()
            };
            Ok(ToolOutput::Json(intel::analyze_groups(&ds, &opts)))
        }
        "digest_contacts" => {
            let since =
                parse_opt_time("since", false)?.or_else(|| time_parse::parse_time("30d").ok());
            let max_chats = get_u("max_chats", 50);
            let raw = map_daemon(transport::send(Request::BatchHistory {
                chats: None,
                chat_types: Some(vec!["private".into()]),
                since,
                until: None,
                max_chats,
                per_chat_limit: 200,
            }))?;
            let ds = intel::parse_batch_dataset(&raw);
            Ok(ToolOutput::Json(intel::analyze_contacts_and_promises(
                &ds,
                Local::now().timestamp(),
            )))
        }
        "links" => {
            let since =
                parse_opt_time("since", false)?.or_else(|| time_parse::parse_time("7d").ok());
            let chats = get_str_vec("chats");
            let max_chats = get_u("max_chats", 40);
            let raw = map_daemon(transport::send(Request::BatchHistory {
                chats,
                chat_types: Some(vec!["group".into()]),
                since,
                until: None,
                max_chats,
                per_chat_limit: 300,
            }))?;
            let ds = intel::parse_batch_dataset(&raw);
            Ok(ToolOutput::Json(intel::analyze_links(&ds)))
        }
        "relations" => {
            let mode = get_str("mode").unwrap_or_else(|| "awaiting".into());
            let since =
                parse_opt_time("since", false)?.or_else(|| time_parse::parse_time("30d").ok());
            let max_chats = get_u("max_chats", 60);
            let chat_types = if mode == "leads" {
                Some(vec!["private".into(), "group".into()])
            } else {
                Some(vec!["private".into()])
            };
            let raw = map_daemon(transport::send(Request::BatchHistory {
                chats: None,
                chat_types,
                since,
                until: None,
                max_chats,
                per_chat_limit: 250,
            }))?;
            let ds = intel::parse_batch_dataset(&raw);
            let now_ts = Local::now().timestamp();
            let out = match mode.as_str() {
                "bonds" => intel::analyze_bonds(&ds, now_ts),
                "reactivation" => intel::analyze_reactivation(&ds, now_ts),
                "leads" => intel::analyze_leads(&ds),
                _ => intel::analyze_awaiting(&ds, now_ts),
            };
            Ok(ToolOutput::Json(out))
        }
        "extras" => {
            let kind = get_str("kind").unwrap_or_else(|| "all".into());
            let since =
                parse_opt_time("since", false)?.or_else(|| time_parse::parse_time("30d").ok());
            let max_chats = get_u("max_chats", 40);
            let raw = map_daemon(transport::send(Request::BatchHistory {
                chats: None,
                chat_types: Some(vec!["private".into(), "group".into()]),
                since,
                until: None,
                max_chats,
                per_chat_limit: 300,
            }))?;
            let ds = intel::parse_batch_dataset(&raw);
            Ok(ToolOutput::Json(intel::analyze_extras(&ds, &kind)))
        }
        "style" => {
            let chat = get_str("chat");
            let since =
                parse_opt_time("since", false)?.or_else(|| time_parse::parse_time("30d").ok());
            let raw = map_daemon(transport::send(Request::BatchHistory {
                chats: None,
                chat_types: Some(vec!["private".into()]),
                since,
                until: None,
                max_chats: 40,
                per_chat_limit: 200,
            }))?;
            let ds = intel::parse_batch_dataset(&raw);
            Ok(ToolOutput::Json(intel::analyze_style(&ds, chat.as_deref())))
        }
        "favorites" => {
            let limit = get_u("limit", 30);
            let query = get_str("query");
            let fav_type = get_str("type").and_then(|t| match t.as_str() {
                "text" => Some(1),
                "image" => Some(2),
                "article" => Some(5),
                "card" => Some(19),
                "video" => Some(20),
                _ => None,
            });
            Ok(ToolOutput::Json(map_daemon(transport::send(
                Request::Favorites {
                    limit,
                    fav_type,
                    query,
                },
            ))?))
        }
        "sns_feed" => {
            let limit = get_u("limit", 20);
            let since = parse_opt_time("since", false)?;
            let until = parse_opt_time("until", true)?;
            let user = get_str("user");
            if let Some(keyword) = get_str("keyword") {
                Ok(ToolOutput::Json(map_daemon(transport::send(
                    Request::SnsSearch {
                        keyword,
                        limit,
                        since,
                        until,
                        user,
                    },
                ))?))
            } else {
                Ok(ToolOutput::Json(map_daemon(transport::send(
                    Request::SnsFeed {
                        limit,
                        since,
                        until,
                        user,
                    },
                ))?))
            }
        }
        "biz_articles" => {
            let limit = get_u("limit", 50);
            let account = get_str("account");
            let since =
                parse_opt_time("since", false)?.or_else(|| time_parse::parse_time("7d").ok());
            let until = parse_opt_time("until", true)?;
            let unread = args
                .get("unread")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            Ok(ToolOutput::Json(map_daemon(transport::send(
                Request::BizArticles {
                    limit,
                    account,
                    since,
                    until,
                    unread,
                },
            ))?))
        }
        "fetch_article" => {
            let url = get_str("url").ok_or(("INVALID_PARAMS", "缺少 url 参数".into()))?;
            let force = args
                .get("force_refresh")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let val = biz::fetch_mp_article_markdown(&url, force)
                .map_err(|e| ("FETCH_ERROR", e.to_string()))?;
            Ok(ToolOutput::Json(val))
        }
        "attachments" => {
            let chat = get_str("chat").ok_or(("INVALID_PARAMS", "缺少 chat 参数".into()))?;
            let kinds = get_str_vec("kinds");
            let limit = get_u("limit", 30);
            let since = parse_opt_time("since", false)?;
            let until = parse_opt_time("until", true)?;
            Ok(ToolOutput::Json(map_daemon(transport::send(
                Request::Attachments {
                    chat,
                    kinds,
                    limit,
                    offset: 0,
                    since,
                    until,
                    with_meta: false,
                    debug_source: false,
                },
            ))?))
        }
        "extract_attachment" => {
            let attachment_id = get_str("attachment_id")
                .ok_or(("INVALID_PARAMS", "缺少 attachment_id 参数".into()))?;
            let inline = args
                .get("inline_image")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let overwrite = args
                .get("overwrite")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let (out_path, is_temp) = match get_str("output") {
                Some(p) => (p, false),
                None if inline => {
                    let p = std::env::temp_dir().join(format!(
                        "wx-mcp-img-{}-{}.bin",
                        std::process::id(),
                        Local::now().timestamp_nanos_opt().unwrap_or(0)
                    ));
                    (p.display().to_string(), true)
                }
                None => {
                    return Err((
                        "INVALID_PARAMS",
                        "请提供 output 路径，或设置 inline_image=true".into(),
                    ))
                }
            };
            let data = map_daemon(transport::send(Request::Extract {
                attachment_id,
                output: out_path.clone(),
                overwrite,
            }))?;

            if inline {
                let bytes = std::fs::read(&out_path)
                    .map_err(|e| ("IO_ERROR", format!("读取解码图片失败: {}", e)))?;
                if is_temp {
                    let _ = std::fs::remove_file(&out_path);
                }
                let ext = media::sniff_media_ext(&bytes);
                let mime = match ext {
                    "jpg" => "image/jpeg",
                    "png" => "image/png",
                    "gif" => "image/gif",
                    "webp" => "image/webp",
                    _ => {
                        return Ok(ToolOutput::Json(json!({
                            "extract": data,
                            "inline_skipped": format!("非图片格式 ({})", ext)
                        })));
                    }
                };
                if bytes.len() > MAX_INLINE_IMAGE_BYTES {
                    return Ok(ToolOutput::Json(json!({
                        "extract": data,
                        "inline_skipped": format!("图片过大 ({} bytes > 2 MiB)，请指定 output 路径落盘查看", bytes.len())
                    })));
                }
                let b64 = STANDARD.encode(&bytes);
                return Ok(ToolOutput::WithImage {
                    meta: data,
                    b64,
                    mime: mime.to_string(),
                });
            }

            Ok(ToolOutput::Json(data))
        }
        "storage_summary" => {
            let top = get_u("top_chats", 15);
            let with_dbstat = args
                .get("with_dbstat")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            let val =
                storage::summary(top, with_dbstat).map_err(|e| ("STORAGE_ERROR", e.to_string()))?;
            Ok(ToolOutput::Json(val))
        }
        "emoji_list" => {
            let cat = get_str("category");
            let limit = get_u("limit", 50);
            let val = media::list_stickers(cat.as_deref(), limit)
                .map_err(|e| ("EMOJI_ERROR", e.to_string()))?;
            Ok(ToolOutput::Json(val))
        }
        "kb_topics" => {
            let dir = kb::topics_dir();
            if let Some(tid) = get_str("topic_id") {
                let sp = kb::topic_load_in(&dir, &tid).map_err(|e| ("NOT_FOUND", e.to_string()))?;
                Ok(ToolOutput::Json(
                    serde_json::to_value(sp).unwrap_or_else(|_| json!({})),
                ))
            } else {
                let list = kb::topic_list_in(&dir).map_err(|e| ("KB_ERROR", e.to_string()))?;
                Ok(ToolOutput::Json(
                    json!({ "count": list.len(), "topics": list }),
                ))
            }
        }
        unknown => Err(("UNKNOWN_TOOL", format!("未知工具: {}", unknown))),
    }
}

/// Recursively strip raw `wxid` / internal `username` identifiers when `--strip-wxid` privacy mode is enabled.
pub fn scrub_wxid_fields(val: &mut Value) {
    match val {
        Value::Object(map) => {
            for key in [
                "username",
                "sender_username",
                "owner_wxid",
                "account_username",
                "editor_username",
            ] {
                map.remove(key);
            }
            for v in map.values_mut() {
                scrub_wxid_fields(v);
            }
        }
        Value::Array(arr) => {
            for v in arr.iter_mut() {
                scrub_wxid_fields(v);
            }
        }
        _ => {}
    }
}

/// Enforce JSON byte-budget truncation (default 256 KiB) while preserving metadata,
/// cursors (`next_after_cursor`, `meta`), and stamping `_truncated: true`.
pub fn enforce_byte_budget(mut val: Value, max_bytes: usize) -> Value {
    let serialized = serde_json::to_string(&val).unwrap_or_default();
    if serialized.len() <= max_bytes {
        return val;
    }

    // Try shrinking large arrays inside top-level object while keeping keys/cursors intact
    let array_keys = [
        "messages",
        "results",
        "hits",
        "sessions",
        "articles",
        "groups",
        "queue",
        "links",
        "contacts",
        "attachments",
        "files",
        "items",
        "transfers",
        "stickers",
        "calls",
        "solitaires",
        "friend_requests",
        "records",
    ];
    for key in array_keys {
        let mut trunc_info: Option<(usize, usize)> = None;
        if let Some(arr) = val
            .as_object_mut()
            .and_then(|o| o.get_mut(key))
            .and_then(|v| v.as_array_mut())
        {
            let orig_len = arr.len();
            while arr.len() > 1 {
                let new_len = (arr.len() * 2) / 3;
                arr.truncate(new_len.max(1));
                let cur_sz = serde_json::to_string(&*arr).map(|s| s.len()).unwrap_or(0);
                if cur_sz + 8192 <= max_bytes {
                    break;
                }
            }
            if arr.len() < orig_len {
                trunc_info = Some((orig_len, arr.len()));
            }
        }
        if let Some((orig_len, kept_len)) = trunc_info {
            if let Some(obj) = val.as_object_mut() {
                obj.insert("_truncated".into(), json!(true));
                obj.insert(
                    "_truncation_note".into(),
                    json!(format!(
                        "响应超出 {} 字节预算，字段 `{}` 已从 {} 项截断为 {} 项；请缩小时间窗或使用游标分页继续读取。",
                        max_bytes, key, orig_len, kept_len
                    )),
                );
            }
        }
        if serde_json::to_string(&val).map(|s| s.len()).unwrap_or(0) <= max_bytes {
            return val;
        }
    }

    // Final hard fallback for giant single-string fields (e.g. long markdown body)
    if let Some(obj) = val.as_object_mut() {
        if let Some(md) = obj
            .get("markdown")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
        {
            let cap = max_bytes.saturating_sub(4096) / 2;
            let trimmed: String = md.chars().take(cap).collect();
            obj.insert("markdown".into(), json!(trimmed));
            obj.insert("_truncated".into(), json!(true));
        }
    }
    val
}

fn list_resources() -> Vec<Value> {
    vec![
        json!({
            "uri": "wx://sessions",
            "name": "Recent WeChat Sessions",
            "description": "最近 30 个微信会话快照（含未读数与最后摘要）",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "wx://unread",
            "name": "Unread WeChat Chats",
            "description": "当前所有未读真人私聊与群聊会话",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "wx://labels",
            "name": "WeChat Contact Labels",
            "description": "微信联系人标签目录",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "wx://storage",
            "name": "WeChat Storage Summary",
            "description": "微信本地磁盘占用概览",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "wx://kb/topics",
            "name": "Personal KB Topic Spaces",
            "description": "本地个人知识库跨源专题列表",
            "mimeType": "application/json"
        }),
    ]
}

fn read_resource(uri: &str, cfg: &McpConfig) -> Result<Vec<Value>> {
    let mut data = match uri {
        "wx://sessions" => {
            transport::send(Request::Sessions {
                limit: 30,
                with_meta: false,
                debug_source: false,
            })?
            .data
        }
        "wx://unread" => {
            transport::send(Request::Unread {
                limit: 30,
                filter: Some(vec!["private".into(), "group".into()]),
                with_meta: false,
                debug_source: false,
            })?
            .data
        }
        "wx://labels" => transport::send(Request::Labels)?.data,
        "wx://storage" => storage::summary(15, false)?,
        "wx://kb/topics" => {
            let list = kb::topic_list_in(&kb::topics_dir())?;
            json!({ "count": list.len(), "topics": list })
        }
        other => bail!("未知资源 URI: {}", other),
    };
    crate::privacy::sanitize_untrusted_value(&mut data);
    if cfg.strip_wxid {
        scrub_wxid_fields(&mut data);
    }
    if cfg.redact {
        crate::privacy::redact_value(&mut data);
    }
    let budgeted = enforce_byte_budget(data, cfg.max_bytes);
    Ok(vec![json!({
        "uri": uri,
        "mimeType": "application/json",
        "text": serde_json::to_string_pretty(&budgeted)?
    })])
}

fn list_prompts() -> Vec<Value> {
    vec![
        json!({
            "name": "daily_group_brief",
            "description": "生成今日群聊情报简报（高价值话题、立即处理项、跨群链接雷达）",
            "arguments": [
                { "name": "since", "description": "时间范围，默认 24h", "required": false },
                { "name": "focus", "description": "重点关注关键词（逗号分隔）", "required": false }
            ]
        }),
        json!({
            "name": "reply_triage",
            "description": "梳理当前待兑现承诺、待回复私聊并结合个人风格起草简短回复",
            "arguments": [
                { "name": "since", "description": "扫描时间范围，默认 14d", "required": false }
            ]
        }),
        json!({
            "name": "contact_followup",
            "description": "检查与某联系人的近期互动、共同群聊、未兑现承诺与回复风格",
            "arguments": [
                { "name": "chat", "description": "联系人名称", "required": true }
            ]
        }),
        json!({
            "name": "article_digest",
            "description": "汇总近期公众号推送并按主题提炼必读清单",
            "arguments": [
                { "name": "since", "description": "时间范围，默认 3d", "required": false }
            ]
        }),
    ]
}

fn get_prompt(name: &str, args: &Value, cfg: &McpConfig) -> Result<Value> {
    let t = |b: &str| cfg.external_tool_name(b);
    let msg = match name {
        "daily_group_brief" => {
            let since = args.get("since").and_then(|v| v.as_str()).unwrap_or("24h");
            let focus = args.get("focus").and_then(|v| v.as_str()).unwrap_or("");
            format!(
                "请先调用 `{}`（since=\"{}\"{}），基于返回的群聊线程、群价值矩阵和跨群链接雷达，输出一份简洁的中文群聊情报简报：1) 立即处理；2) 值得关注；3) 跨群高频链接（过滤商单/助力）。",
                t("digest_group"),
                since,
                if focus.is_empty() { String::new() } else { format!(", focus_keywords=[{}]", focus) }
            )
        }
        "reply_triage" => {
            let since = args.get("since").and_then(|v| v.as_str()).unwrap_or("14d");
            format!(
                "请依次调用 `{}`（since=\"{}\"）、`{}`（mode=\"awaiting\"）和 `{}`，按「待兑现承诺 > 紧急待回复 > 普通待回复」排序，并为前 3 条起草符合我本人回复风格的简短回复建议。",
                t("digest_contacts"),
                since,
                t("relations"),
                t("style"),
            )
        }
        "contact_followup" => {
            let chat = args
                .get("chat")
                .and_then(|v| v.as_str())
                .context("缺少 chat 参数")?;
            format!(
                "请调用 `{}`（chat=\"{}\"）、`{}`（chats=[\"{}\"]）和 `{}`（chat=\"{}\"），总结近期互动重点、未完事项、共同群聊及适合的沟通口吻。",
                t("history"),
                chat,
                t("common_groups"),
                chat,
                t("style"),
                chat,
            )
        }
        "article_digest" => {
            let since = args.get("since").and_then(|v| v.as_str()).unwrap_or("3d");
            format!(
                "请调用 `{}`（since=\"{}\"），按主题归类去重，挑出 5–8 篇最高价值文章并说明推荐理由；如我对其中某篇感兴趣再调用 `{}` 抓全文。",
                t("biz_articles"),
                since,
                t("fetch_article"),
            )
        }
        other => bail!("未知 Prompt: {}", other),
    };
    Ok(json!({
        "description": name,
        "messages": [{
            "role": "user",
            "content": { "type": "text", "text": msg }
        }]
    }))
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialize_tools_resources_prompts_protocol_roundtrip() {
        let cfg = McpConfig::default();
        let state = McpState::default();

        let init = handle_jsonrpc_request(
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}),
            &cfg,
            &state,
        )
        .unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2025-11-25");
        assert!(init["result"]["capabilities"]["tools"].is_object());
        assert!(init["result"]["capabilities"]["resources"].is_object());
        assert!(init["result"]["capabilities"]["prompts"].is_object());

        let tools = handle_jsonrpc_request(
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
            &cfg,
            &state,
        )
        .unwrap();
        let arr = tools["result"]["tools"].as_array().unwrap();
        assert!(arr.len() >= 25);
        assert!(arr.iter().all(|t| t["annotations"]["readOnlyHint"] == true));

        // Unknown tool sets isError = true
        let err_call = handle_jsonrpc_request(
            &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"wx_nonexistent","arguments":{}}}),
            &cfg,
            &state,
        )
        .unwrap();
        assert_eq!(err_call["result"]["isError"], true);

        // Cancellation notification blocks subsequent matching id
        assert!(handle_jsonrpc_request(
            &json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":99}}),
            &cfg,
            &state,
        )
        .is_none());
        let cancelled = handle_jsonrpc_request(
            &json!({"jsonrpc":"2.0","id":99,"method":"ping"}),
            &cfg,
            &state,
        )
        .unwrap();
        assert_eq!(cancelled["error"]["code"], -32800);
    }

    #[test]
    fn http_security_gates_reject_non_loopback_and_short_tokens() {
        assert!(validate_http_bind("127.0.0.1:8790").is_ok());
        assert!(validate_http_bind("0.0.0.0:8790").is_err());
        assert!(validate_http_token("too-short").is_err());
        assert!(validate_http_token("0123456789abcdef01234567").is_ok());
        assert!(constant_time_token_eq(
            "secret-token-12345678901234",
            "secret-token-12345678901234"
        ));
        assert!(!constant_time_token_eq(
            "secret-token-12345678901234",
            "secret-token-12345678901235"
        ));
        assert!(is_allowed_loopback_host("127.0.0.1:8790", 8790));
        assert!(!is_allowed_loopback_host("evil.com:8790", 8790));
    }

    #[test]
    fn byte_budget_truncates_messages_while_preserving_cursor() {
        let msgs: Vec<Value> = (0..200)
            .map(|i| json!({"local_id": i, "timestamp": 1000 + i, "content": "A".repeat(200)}))
            .collect();
        let big = json!({
            "chat": "测试群",
            "next_after_cursor": 1000,
            "messages": msgs,
        });
        let trimmed = enforce_byte_budget(big, 16_000);
        assert_eq!(trimmed["_truncated"], true);
        assert_eq!(trimmed["next_after_cursor"], 1000);
        assert!(serde_json::to_string(&trimmed).unwrap().len() <= 16_000);
    }

    #[test]
    fn strip_wxid_scrubs_internal_identifiers_and_custom_separator_works() {
        let mut payload = json!({
            "owner_wxid": "wxid_secret",
            "contacts": [{ "username": "wxid_alice", "display": "Alice" }]
        });
        scrub_wxid_fields(&mut payload);
        assert!(payload.get("owner_wxid").is_none());
        assert!(payload["contacts"][0].get("username").is_none());
        assert_eq!(payload["contacts"][0]["display"], "Alice");

        let cfg = McpConfig {
            tool_prefix: "wechat".into(),
            tool_sep: ".".into(),
            ..Default::default()
        };
        assert_eq!(cfg.external_tool_name("sessions"), "wechat.sessions");
        assert_eq!(cfg.normalize_tool_name("wechat.sessions"), "sessions");
        assert_eq!(cfg.normalize_tool_name("wx_sessions"), "sessions");
    }

    #[test]
    fn toolsets_progressive_disclosure_and_untrusted_instructions() {
        let all_cfg = McpConfig::default();
        let all_tools = list_tools(&all_cfg);
        assert_eq!(all_tools.len(), 34, "expected 34 read-only MCP tools");
        let all_names: Vec<&str> = all_tools
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        for expected in [
            "wx_record",
            "wx_calls",
            "wx_solitaires",
            "wx_friend_requests",
        ] {
            assert!(all_names.contains(&expected), "missing {expected}");
        }

        // Untrusted-data security framing in initialize instructions
        let state = McpState::default();
        let init = handle_jsonrpc_request(
            &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            &all_cfg,
            &state,
        )
        .unwrap();
        let instr = init["result"]["instructions"].as_str().unwrap();
        assert!(instr.contains("untrusted external data"));

        // Triage toolset narrows tools/list and blocks out-of-scope tools
        let triage_cfg = McpConfig {
            toolsets: validate_toolsets(&["triage".into()]).unwrap(),
            ..Default::default()
        };
        let triage_tools = list_tools(&triage_cfg);
        assert_eq!(triage_tools.len(), 10);
        let blocked = handle_jsonrpc_request(
            &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"wx_storage_summary","arguments":{}}}),
            &triage_cfg,
            &state,
        )
        .unwrap();
        assert_eq!(blocked["result"]["isError"], true);
        assert!(blocked["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("TOOL_DISABLED"));

        // Composable toolsets and validation errors
        let combo = validate_toolsets(&["triage,media".into()]).unwrap();
        let combo_cfg = McpConfig {
            toolsets: combo,
            ..Default::default()
        };
        assert_eq!(list_tools(&combo_cfg).len(), 14);
        assert!(validate_toolsets(&["all".into()]).unwrap().is_none());
        assert!(validate_toolsets(&["bogus_set".into()]).is_err());

        // Unknown tool under narrowed toolset still reports UNKNOWN_TOOL, not TOOL_DISABLED
        let unknown = handle_jsonrpc_request(
            &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"wx_totally_fake","arguments":{}}}),
            &triage_cfg,
            &state,
        )
        .unwrap();
        assert!(unknown["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("UNKNOWN_TOOL"));

        // Union of all themed toolsets must cover every tool in `all`
        let union_cfg = McpConfig {
            toolsets: validate_toolsets(&["core,intel,media,kb,social".into()]).unwrap(),
            ..Default::default()
        };
        assert_eq!(list_tools(&union_cfg).len(), all_tools.len());
    }
}
