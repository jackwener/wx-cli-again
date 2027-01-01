//! `wx watch` — OS-native event-driven session watcher (`inotify` on Linux, `kqueue` on macOS,
//! with automatic `(mtime_ns, size)` polling fallback on Windows/other FS), atomic state persistence,
//! chat/type filters, `--redact`, and optional pure read-only `--archive-recalls`.

use super::output::{print_value, OutputOpts};
use super::transport;
use crate::ipc::Request;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

const MAX_RECALL_PER_CHAT: usize = 30;
const MAX_RECALL_ARCHIVE_LINES: usize = 4000;
const RECALL_WINDOW_SECS: i64 = 240;

#[derive(Debug, Clone)]
pub struct WatchOpts {
    pub interval_ms: u64,
    pub limit: usize,
    pub jsonl: bool,
    pub chats: Vec<String>,
    pub filter: Vec<String>,
    pub archive_recalls: bool,
    pub output: OutputOpts,
}

fn state_file() -> PathBuf {
    crate::config::cli_dir().join("watch_state.json")
}

fn recall_archive_file() -> PathBuf {
    crate::config::cli_dir().join("recall_archive.jsonl")
}

#[cfg(test)]
fn load_state_from(path: &Path) -> HashMap<String, i64> {
    load_state_with_cursors_from(path).0
}

fn load_state_with_cursors_from(path: &Path) -> (HashMap<String, i64>, HashMap<String, String>) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return (HashMap::new(), HashMap::new());
    };
    let Ok(v) = serde_json::from_str::<Value>(&text) else {
        return (HashMap::new(), HashMap::new());
    };
    let sessions = v
        .get("sessions")
        .and_then(|s| s.as_object())
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_i64().map(|t| (k.clone(), t)))
                .collect()
        })
        .unwrap_or_default();
    let cursors = v
        .get("cursors")
        .and_then(|c| c.as_object())
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default();
    (sessions, cursors)
}

#[cfg(test)]
fn save_state_to(path: &Path, map: &HashMap<String, i64>) -> Result<()> {
    save_state_with_cursors_to(path, map, &HashMap::new())
}

/// Atomic state persistence (temp file + rename) so Ctrl+C mid-write never corrupts `watch_state.json`.
fn save_state_with_cursors_to(
    path: &Path,
    map: &HashMap<String, i64>,
    cursors: &HashMap<String, String>,
) -> Result<()> {
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p)?;
    }
    let body = if cursors.is_empty() {
        json!({ "sessions": map })
    } else {
        json!({ "sessions": map, "cursors": cursors })
    };
    let payload = serde_json::to_string_pretty(&body)?;
    let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
    std::fs::write(&tmp, &payload)?;
    if let Err(err) = std::fs::rename(&tmp, path) {
        // Windows `rename` fails if destination exists
        #[cfg(windows)]
        {
            let _ = std::fs::remove_file(path);
            if std::fs::rename(&tmp, path).is_ok() {
                return Ok(());
            }
        }
        let _ = std::fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

fn file_mtime_and_size(p: &Path) -> (u64, u64) {
    let Ok(meta) = std::fs::metadata(p) else {
        return (0, 0);
    };
    let mt = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    (mt, meta.len())
}

/// Signature `(max_mtime_ns, total_size_bytes)` across `session.db`, `-wal`, `-shm`.
/// Tracking both mtime and total size avoids missing rapid same-second WAL appends.
pub(crate) fn session_source_signature_in(session_dir: &Path) -> (u64, u64) {
    let mut max_mt = 0u64;
    let mut total_sz = 0u64;
    for name in ["session.db", "session.db-wal", "session.db-shm"] {
        let (mt, sz) = file_mtime_and_size(&session_dir.join(name));
        if mt > max_mt {
            max_mt = mt;
        }
        total_sz = total_sz.saturating_add(sz);
    }
    (max_mt, total_sz)
}

fn session_dir_from_config() -> Option<PathBuf> {
    crate::config::load_config()
        .ok()
        .map(|cfg| cfg.db_dir.join("session"))
}

// ─── Zero-Dependency OS-Native Watcher (inotify / kqueue / poll fallback) ────

struct SessionWatcher {
    session_dir: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    inotify_fd: Option<libc::c_int>,
    #[cfg(target_os = "macos")]
    kq_fd: Option<libc::c_int>,
    #[cfg(target_os = "macos")]
    watched_fds: Vec<libc::c_int>,
}

impl SessionWatcher {
    fn new(session_dir: Option<PathBuf>) -> Self {
        #[cfg(target_os = "linux")]
        {
            let inotify_fd = session_dir.as_deref().and_then(init_linux_inotify);
            Self {
                session_dir,
                inotify_fd,
            }
        }
        #[cfg(target_os = "macos")]
        {
            let mut w = Self {
                session_dir,
                kq_fd: None,
                watched_fds: Vec::new(),
            };
            w.init_macos_kqueue();
            w
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            Self { session_dir }
        }
    }

    fn mode_label(&self) -> &'static str {
        #[cfg(target_os = "linux")]
        {
            if self.inotify_fd.is_some() {
                return "inotify";
            }
        }
        #[cfg(target_os = "macos")]
        {
            if self.kq_fd.is_some() && !self.watched_fds.is_empty() {
                return "kqueue";
            }
        }
        "poll"
    }

    fn signature(&self) -> (u64, u64) {
        self.session_dir
            .as_deref()
            .map(session_source_signature_in)
            .unwrap_or((0, 0))
    }

    /// Wait up to `timeout` for a filesystem event (returns `true` if woken early by OS event).
    fn wait(&mut self, timeout: Duration) -> bool {
        #[cfg(target_os = "linux")]
        {
            if let Some(fd) = self.inotify_fd {
                let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
                if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
                    // Drain buffered inotify events so the next poll sleeps cleanly
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = unsafe {
                            libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
                        };
                        if n <= 0 {
                            break;
                        }
                    }
                    // Brief coalesce window for multi-write WAL + SHM + message shard flush
                    thread::sleep(Duration::from_millis(80));
                    return true;
                }
                return false;
            }
        }
        #[cfg(target_os = "macos")]
        {
            if let Some(kq) = self.kq_fd {
                if !self.watched_fds.is_empty() {
                    let ts = libc::timespec {
                        tv_sec: timeout.as_secs() as libc::time_t,
                        tv_nsec: timeout.subsec_nanos() as libc::c_long,
                    };
                    let mut ev = libc::kevent {
                        ident: 0,
                        filter: 0,
                        flags: 0,
                        fflags: 0,
                        data: 0,
                        udata: std::ptr::null_mut(),
                    };
                    let rc = unsafe { libc::kevent(kq, std::ptr::null(), 0, &mut ev, 1, &ts) };
                    if rc > 0 {
                        if (ev.fflags & (libc::NOTE_DELETE | libc::NOTE_RENAME)) != 0
                            || self.watched_fds.len() < 3
                        {
                            self.refresh_macos_watches();
                        }
                        thread::sleep(Duration::from_millis(80));
                        return true;
                    }
                    return false;
                }
            }
        }
        thread::sleep(timeout);
        false
    }

    #[cfg(target_os = "macos")]
    fn init_macos_kqueue(&mut self) {
        let kq = unsafe { libc::kqueue() };
        if kq < 0 {
            return;
        }
        self.kq_fd = Some(kq);
        self.refresh_macos_watches();
        if self.watched_fds.is_empty() {
            unsafe {
                libc::close(kq);
            }
            self.kq_fd = None;
        }
    }

    #[cfg(target_os = "macos")]
    fn refresh_macos_watches(&mut self) {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let Some(kq) = self.kq_fd else {
            return;
        };
        for fd in self.watched_fds.drain(..) {
            unsafe {
                libc::close(fd);
            }
        }
        let Some(ref dir) = self.session_dir else {
            return;
        };

        let targets = [
            dir.clone(),
            dir.join("session.db"),
            dir.join("session.db-wal"),
        ];
        for path in targets {
            let Ok(cstr) = CString::new(path.as_os_str().as_bytes()) else {
                continue;
            };
            let fd = unsafe { libc::open(cstr.as_ptr(), libc::O_EVTONLY | libc::O_CLOEXEC) };
            if fd < 0 {
                continue;
            }
            let kev = libc::kevent {
                ident: fd as libc::uintptr_t,
                filter: libc::EVFILT_VNODE,
                flags: libc::EV_ADD | libc::EV_CLEAR,
                fflags: libc::NOTE_WRITE
                    | libc::NOTE_EXTEND
                    | libc::NOTE_ATTRIB
                    | libc::NOTE_RENAME
                    | libc::NOTE_DELETE,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            let rc =
                unsafe { libc::kevent(kq, &kev, 1, std::ptr::null_mut(), 0, std::ptr::null()) };
            if rc < 0 {
                unsafe {
                    libc::close(fd);
                }
            } else {
                self.watched_fds.push(fd);
            }
        }
    }
}

impl Drop for SessionWatcher {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(fd) = self.inotify_fd.take() {
            unsafe {
                libc::close(fd);
            }
        }
        #[cfg(target_os = "macos")]
        {
            for fd in self.watched_fds.drain(..) {
                unsafe {
                    libc::close(fd);
                }
            }
            if let Some(kq) = self.kq_fd.take() {
                unsafe {
                    libc::close(kq);
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn init_linux_inotify(dir: &Path) -> Option<libc::c_int> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    if !dir.is_dir() {
        return None;
    }
    let cstr = CString::new(dir.as_os_str().as_bytes()).ok()?;
    let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    if fd < 0 {
        return None;
    }
    let mask = libc::IN_MODIFY
        | libc::IN_CLOSE_WRITE
        | libc::IN_MOVED_TO
        | libc::IN_CREATE
        | libc::IN_ATTRIB;
    let wd = unsafe { libc::inotify_add_watch(fd, cstr.as_ptr(), mask) };
    if wd < 0 {
        unsafe {
            libc::close(fd);
        }
        return None;
    }
    Some(fd)
}

// ─── Message Filtering & Pure Read-Only Recall Archive ───────────────────────

pub(crate) fn matches_watch_filters(
    msg: &Value,
    chats: &[String],
    filter_types: &[String],
) -> bool {
    if !filter_types.is_empty() && !filter_types.iter().any(|t| t.eq_ignore_ascii_case("all")) {
        let ct = msg
            .get("chat_type")
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| {
                if msg.get("is_group").and_then(|v| v.as_bool()) == Some(true) {
                    "group"
                } else {
                    "private"
                }
            });
        if !filter_types.iter().any(|t| t.eq_ignore_ascii_case(ct)) {
            return false;
        }
    }

    if !chats.is_empty() {
        let chat_name = msg
            .get("chat")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_lowercase();
        let uname = msg
            .get("username")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_lowercase();
        let matched = chats.iter().any(|q| {
            let ql = q.trim().to_lowercase();
            !ql.is_empty() && (chat_name.contains(&ql) || uname == ql || uname.contains(&ql))
        });
        if !matched {
            return false;
        }
    }

    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ArchivedMsg {
    username: String,
    chat: String,
    local_id: i64,
    timestamp: i64,
    time: String,
    sender: String,
    content: String,
}

/// Pure read-only rolling archive stored under `~/.wx-cli/recall_archive.jsonl` (never writes WeChat DBs).
struct RecallArchive {
    path: PathBuf,
    by_chat: HashMap<String, VecDeque<ArchivedMsg>>,
    disk_lines: usize,
}

impl RecallArchive {
    fn open(path: PathBuf) -> Self {
        let mut by_chat: HashMap<String, VecDeque<ArchivedMsg>> = HashMap::new();
        let mut disk_lines = 0usize;
        if let Ok(text) = std::fs::read_to_string(&path) {
            for line in text.lines() {
                if line.trim().is_empty() {
                    continue;
                }
                disk_lines += 1;
                if let Ok(entry) = serde_json::from_str::<ArchivedMsg>(line) {
                    let q = by_chat.entry(entry.username.clone()).or_default();
                    q.push_back(entry);
                    while q.len() > MAX_RECALL_PER_CHAT {
                        q.pop_front();
                    }
                }
            }
        }
        Self {
            path,
            by_chat,
            disk_lines,
        }
    }

    fn is_revoke(msg: &Value) -> bool {
        let tc = msg.get("type_code").and_then(|v| v.as_i64()).unwrap_or(0);
        let tid = msg.get("type_id").and_then(|v| v.as_str()).unwrap_or("");
        let content = msg.get("content").and_then(|v| v.as_str()).unwrap_or("");
        tc == 10002 || tid == "revoke" || (tc == 10000 && content.contains("撤回"))
    }

    fn process_message(&mut self, msg: &mut Value) {
        let uname = msg
            .get("username")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if uname.is_empty() {
            return;
        }
        let ts = msg.get("timestamp").and_then(|v| v.as_i64()).unwrap_or(0);
        let content = msg
            .get("content")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        if Self::is_revoke(msg) {
            if let Some(ring) = self.by_chat.get(&uname) {
                let mut candidates: Vec<&ArchivedMsg> = ring
                    .iter()
                    .rev()
                    .filter(|e| {
                        ts == 0
                            || (e.timestamp <= ts + 5
                                && ts.saturating_sub(e.timestamp) <= RECALL_WINDOW_SECS)
                    })
                    .collect();
                // Prefer entries whose sender name appears in the revoke notice
                let sender_matched: Vec<&ArchivedMsg> = candidates
                    .iter()
                    .copied()
                    .filter(|e| !e.sender.is_empty() && content.contains(&e.sender))
                    .collect();
                if !sender_matched.is_empty() {
                    candidates = sender_matched;
                }
                candidates.truncate(3);
                if !candidates.is_empty() {
                    if let Some(top) = candidates.first() {
                        msg["recalled_preview"] = json!(top.content);
                    }
                    msg["recalled_candidates"] = json!(candidates
                        .into_iter()
                        .map(|c| json!({
                            "local_id": c.local_id,
                            "timestamp": c.timestamp,
                            "time": c.time,
                            "sender": c.sender,
                            "content": c.content,
                        }))
                        .collect::<Vec<_>>());
                }
            }
            return;
        }

        if content.trim().is_empty() {
            return;
        }
        let entry = ArchivedMsg {
            username: uname.clone(),
            chat: msg
                .get("chat")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            local_id: msg.get("local_id").and_then(|v| v.as_i64()).unwrap_or(0),
            timestamp: ts,
            time: msg
                .get("time")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            sender: msg
                .get("sender")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            content,
        };

        let q = self.by_chat.entry(uname).or_default();
        if q.iter()
            .any(|e| e.local_id == entry.local_id && e.timestamp == entry.timestamp)
        {
            return;
        }
        q.push_back(entry.clone());
        while q.len() > MAX_RECALL_PER_CHAT {
            q.pop_front();
        }
        self.append_disk(&entry);
    }

    fn append_disk(&mut self, entry: &ArchivedMsg) {
        if let Some(parent) = self.path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(line) = serde_json::to_string(entry) {
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)
            {
                let _ = writeln!(f, "{}", line);
                self.disk_lines += 1;
            }
        }
        if self.disk_lines > MAX_RECALL_ARCHIVE_LINES {
            self.compact_disk();
        }
    }

    fn compact_disk(&mut self) {
        let tmp = self
            .path
            .with_extension(format!("jsonl.{}.tmp", std::process::id()));
        let Ok(mut f) = std::fs::File::create(&tmp) else {
            return;
        };
        let mut count = 0usize;
        for q in self.by_chat.values() {
            for e in q {
                if let Ok(line) = serde_json::to_string(e) {
                    let _ = writeln!(f, "{}", line);
                    count += 1;
                }
            }
        }
        let _ = f.flush();
        drop(f);
        if std::fs::rename(&tmp, &self.path).is_ok() {
            self.disk_lines = count;
        } else {
            #[cfg(windows)]
            {
                let _ = std::fs::remove_file(&self.path);
                if std::fs::rename(&tmp, &self.path).is_ok() {
                    self.disk_lines = count;
                    return;
                }
            }
            let _ = std::fs::remove_file(&tmp);
        }
    }
}

pub fn cmd_watch(opts: WatchOpts) -> Result<()> {
    let interval = Duration::from_millis(opts.interval_ms.max(200));
    let state_path = state_file();
    let (mut state, mut cursors) = load_state_with_cursors_from(&state_path);
    let mut watcher = SessionWatcher::new(session_dir_from_config());
    let mut last_sig = watcher.signature();
    let mut recall_archive = if opts.archive_recalls {
        Some(RecallArchive::open(recall_archive_file()))
    } else {
        None
    };

    eprintln!(
        "watching session.db(+wal) via {} (timeout {}ms{}{}). Ctrl+C 退出…",
        watcher.mode_label(),
        interval.as_millis(),
        if opts.archive_recalls {
            ", archive-recalls=on"
        } else {
            ""
        },
        if opts.output.should_redact() {
            ", redact=on"
        } else {
            ""
        },
    );

    // 首次：若无 state，只同步快照不刷屏
    if state.is_empty() {
        let resp = transport::send(Request::NewMessages {
            state: None,
            cursors: None,
            limit: opts.limit,
            with_meta: false,
            debug_source: false,
        })?;
        if let Some(obj) = resp.data.get("new_state").and_then(|v| v.as_object()) {
            state = obj
                .iter()
                .filter_map(|(k, v)| v.as_i64().map(|t| (k.clone(), t)))
                .collect();
            cursors = resp
                .data
                .get("new_cursors")
                .and_then(|v| v.as_object())
                .map(|c| {
                    c.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect()
                })
                .unwrap_or_default();
            let _ = save_state_with_cursors_to(&state_path, &state, &cursors);
            eprintln!("已建立 baseline（{} 会话），等待新消息…", state.len());
        }
    }

    loop {
        let woke_by_event = watcher.wait(interval);
        let sig = watcher.signature();
        if !woke_by_event && sig != (0, 0) && sig == last_sig {
            continue;
        }
        last_sig = sig;

        // 偶发错误（daemon 重启中 / 单次查询失败）不应带崩整个 watch 循环
        let resp = match transport::send(Request::NewMessages {
            state: Some(state.clone()),
            cursors: (!cursors.is_empty()).then(|| cursors.clone()),
            limit: opts.limit,
            with_meta: false,
            debug_source: false,
        }) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("watch 查询失败（继续监听）: {:#}", e);
                continue;
            }
        };

        if let Some(obj) = resp.data.get("new_state").and_then(|v| v.as_object()) {
            state = obj
                .iter()
                .filter_map(|(k, v)| v.as_i64().map(|t| (k.clone(), t)))
                .collect();
            cursors = resp
                .data
                .get("new_cursors")
                .and_then(|v| v.as_object())
                .map(|c| {
                    c.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect()
                })
                .unwrap_or_default();
            let _ = save_state_with_cursors_to(&state_path, &state, &cursors);
        }

        let raw_arr = resp
            .data
            .get("messages")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        if raw_arr.is_empty() {
            continue;
        }

        let redact = opts.output.should_redact();
        let mut filtered: Vec<Value> = Vec::new();
        for mut m in raw_arr {
            if !matches_watch_filters(&m, &opts.chats, &opts.filter) {
                continue;
            }
            if redact {
                crate::privacy::redact_value(&mut m);
            }
            if let Some(ref mut archive) = recall_archive {
                archive.process_message(&mut m);
            }
            filtered.push(m);
        }
        if filtered.is_empty() {
            continue;
        }

        if opts.jsonl {
            let stdout = std::io::stdout();
            let mut out = stdout.lock();
            for m in &filtered {
                if let Ok(line) = serde_json::to_string(m) {
                    let _ = writeln!(out, "{line}");
                }
            }
            let _ = out.flush();
        } else if opts.output.json {
            let _ = print_value(&Value::Array(filtered), &super::output::resolve(true));
        } else {
            for m in &filtered {
                let time = m.get("time").and_then(|v| v.as_str()).unwrap_or("");
                let chat = m.get("chat").and_then(|v| v.as_str()).unwrap_or("");
                let sender = m.get("sender").and_then(|v| v.as_str()).unwrap_or("");
                let content = m.get("content").and_then(|v| v.as_str()).unwrap_or("");
                let one_line: String = content.chars().take(80).collect();
                let preview = m
                    .get("recalled_preview")
                    .and_then(|v| v.as_str())
                    .map(|p| {
                        let cut: String = p.chars().take(60).collect();
                        format!(" (可能撤回: {cut})")
                    })
                    .unwrap_or_default();
                if sender.is_empty() {
                    println!("{time} [{chat}] {one_line}{preview}");
                } else {
                    println!("{time} [{chat}] {sender}: {one_line}{preview}");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "wx-watch-test-{}-{}-{}",
            tag,
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn atomic_state_save_and_load_roundtrip() {
        let dir = temp_test_dir("state");
        let path = dir.join("watch_state.json");
        let mut map = HashMap::new();
        map.insert("wxid_alice".into(), 1735500000);
        map.insert("123@chatroom".into(), 1735500123);

        save_state_to(&path, &map).unwrap();
        assert!(!path
            .with_extension(format!("json.{}.tmp", std::process::id()))
            .exists());
        let loaded = load_state_from(&path);
        assert_eq!(loaded, map);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_state_with_cursors_roundtrip() {
        let dir = temp_test_dir("state-cursors");
        let path = dir.join("watch_state.json");
        let mut map = HashMap::new();
        map.insert("123@chatroom".into(), 1735500123);
        let mut cursors = HashMap::new();
        cursors.insert("123@chatroom".into(), "1735500123:4195".into());

        save_state_with_cursors_to(&path, &map, &cursors).unwrap();
        let (loaded_map, loaded_cursors) = load_state_with_cursors_from(&path);
        assert_eq!(loaded_map, map);
        assert_eq!(loaded_cursors, cursors);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_signature_detects_size_change() {
        let dir = temp_test_dir("sig");
        let wal = dir.join("session.db-wal");
        std::fs::write(&wal, b"1234").unwrap();
        let s1 = session_source_signature_in(&dir);
        std::fs::write(&wal, b"1234567890").unwrap();
        let s2 = session_source_signature_in(&dir);
        assert_ne!(s1, s2);
        assert!(s2.1 > s1.1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn watch_filters_match_chat_and_type() {
        let group_msg = json!({
            "chat": "Rust 技术群",
            "username": "123@chatroom",
            "is_group": true,
            "chat_type": "group",
            "content": "hello"
        });
        assert!(matches_watch_filters(&group_msg, &[], &[]));
        assert!(matches_watch_filters(
            &group_msg,
            &["rust".into()],
            &["group".into()]
        ));
        assert!(!matches_watch_filters(&group_msg, &[], &["private".into()]));
        assert!(!matches_watch_filters(&group_msg, &["Alice".into()], &[]));
        assert!(matches_watch_filters(
            &group_msg,
            &["123@chatroom".into()],
            &["all".into()]
        ));
    }

    #[test]
    fn recall_archive_enriches_revoke_event_read_only() {
        let dir = temp_test_dir("recall");
        let archive_path = dir.join("recall_archive.jsonl");
        let mut archive = RecallArchive::open(archive_path.clone());

        let mut normal = json!({
            "username": "123@chatroom",
            "chat": "项目群",
            "local_id": 101,
            "timestamp": 1735500000,
            "time": "2026-12-29 15:00",
            "sender": "张三",
            "type_code": 1,
            "type_id": "text",
            "content": "报价改成 88 万"
        });
        archive.process_message(&mut normal);

        // Reload from disk to verify persistence
        let mut archive2 = RecallArchive::open(archive_path);
        let mut revoke = json!({
            "username": "123@chatroom",
            "chat": "项目群",
            "local_id": 102,
            "timestamp": 1735500060,
            "time": "2026-12-29 15:01",
            "sender": "",
            "type_code": 10002,
            "type_id": "revoke",
            "content": "\"张三\"撤回了一条消息"
        });
        archive2.process_message(&mut revoke);

        assert_eq!(revoke["recalled_preview"], "报价改成 88 万");
        let cands = revoke["recalled_candidates"].as_array().unwrap();
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0]["local_id"], 101);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_inotify_wakes_promptly_on_wal_write() {
        let dir = temp_test_dir("inotify");
        let mut watcher = SessionWatcher::new(Some(dir.clone()));
        assert_eq!(watcher.mode_label(), "inotify");

        let wal = dir.join("session.db-wal");
        let handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(60));
            let _ = std::fs::write(&wal, b"wal-frame");
        });

        let start = std::time::Instant::now();
        let woke = watcher.wait(Duration::from_secs(3));
        let _ = handle.join();
        assert!(woke, "inotify should wake early on file write");
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "inotify should not sleep full timeout"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
