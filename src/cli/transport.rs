use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::config;
use crate::ipc::{Request, Response};

/// daemon 启动/就绪等待上限。
///
/// 首次冷启动时 daemon 需要全量解密大库（大库上可能需要 ~120s），
/// 15s 的旧超时会让用户误判为启动失败并反复重启，进而造成双 daemon 竞态。
const STARTUP_TIMEOUT_SECS: u64 = 120;
const STOP_TIMEOUT_MS: u64 = 3_000;

/// `Request::Ping` 返回的实时状态
#[derive(Debug, Clone)]
pub struct DaemonPing {
    pub pid: Option<u32>,
    #[allow(dead_code)]
    pub version: Option<String>,
    pub contacts: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PidFile {
    pid: u32,
    #[serde(default)]
    exe: Option<PathBuf>,
}

/// 探测存活 daemon 并返回实时元数据（PID / 版本 / 联系人数量）
pub fn ping_info() -> Option<DaemonPing> {
    #[cfg(unix)]
    {
        ping_unix().ok().flatten()
    }
    #[cfg(windows)]
    {
        ping_windows().ok().flatten()
    }
    #[cfg(not(any(unix, windows)))]
    {
        None
    }
}

/// 检查 daemon 是否存活
pub fn is_alive() -> bool {
    ping_info().is_some()
}

/// 确保 daemon 运行，必要时自动启动
pub fn ensure_daemon() -> Result<()> {
    if is_alive() {
        return Ok(());
    }
    eprintln!("启动 wx-daemon...");
    start_daemon()?;
    Ok(())
}

/// 停止 daemon（优先走 IPC `Shutdown` 优雅退出，不依赖 PID 文件；失败再回退 PID 信号终止）
pub fn stop_daemon() -> Result<()> {
    let daemon_alive = is_alive();

    // 1) 优先通过 IPC 发送优雅 Shutdown（即便 PID 文件缺失或损坏也能干净停服）
    if daemon_alive && send_without_autostart(Request::Shutdown).is_ok() {
        let deadline = std::time::Instant::now() + Duration::from_millis(STOP_TIMEOUT_MS);
        while std::time::Instant::now() < deadline {
            if !is_alive() {
                cleanup_ipc_files();
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    // 2) 回退：通过 PID 文件或 Ping 返回的实时 PID 强制终止
    let pid_path = config::pid_path();
    let pid_file = read_pid_file(&pid_path)?;
    let daemon_alive = is_alive();

    match pid_file {
        Some(pid_file) => {
            let belongs = pid_belongs_to_daemon(&pid_file)?;
            if daemon_alive && !belongs {
                bail!(
                    "daemon 正在运行，但 {} 指向的 PID {} 无法确认属于当前 wx-daemon",
                    pid_path.display(),
                    pid_file.pid
                );
            }
            if belongs {
                terminate_pid(pid_file.pid)?;
            }
        }
        None if daemon_alive => {
            bail!(
                "daemon 正在运行，优雅停止超时且 {} 缺失或损坏，无法安全停止",
                pid_path.display()
            );
        }
        None => {}
    }

    cleanup_ipc_files();
    Ok(())
}

/// 启动 daemon 前检查 `~/.wx-cli/` 可写，给出比"超时"更明确的错误。
///
/// 典型坑：旧版本 `sudo wx init` 把目录留成 root 属主，非 root 的 daemon
/// 连 socket/log 都建不了，会静默失败 15s 超时。
fn preflight_cli_dir_writable() -> Result<()> {
    let cli_dir = config::cli_dir();
    std::fs::create_dir_all(&cli_dir)
        .with_context(|| format!("创建 {} 失败", cli_dir.display()))?;

    let probe = cli_dir.join(".daemon_probe");
    match std::fs::File::create(&probe) {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            let dir = cli_dir.display();
            #[cfg(unix)]
            {
                bail!(
                    "无法写入 {dir}（权限不足）\n\n\
                     这通常是老版本的 `sudo wx init` 把目录属主留成了 root。\n\
                     修复：\n\n    \
                     sudo chown -R $(whoami) {dir}\n\n\
                     （新版已修复此问题，下次 init 不会再发生）",
                )
            }
            #[cfg(windows)]
            {
                if let Some(rid) = windows_process_integrity_rid() {
                    if rid < 0x2000 {
                        let exe_display = std::env::current_exe()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|_| "wx.exe".to_string());
                        bail!(
                            "无法写入 {dir}（当前进程处于 Windows Low Integrity 低完整性级别，RID=0x{rid:x}）\n\n\
                             这通常是因为 wx.exe 是在 Agent 沙箱目录下载的，继承了 Low Mandatory Level (NW) 标签，\n\
                             导致普通权限运行时被 Windows 禁止写入用户目录。\n\n\
                             修复方式（任选其一）：\n  \
                             1. 用官方安装脚本重新安装到 %LOCALAPPDATA%\\wx-cli（推荐）\n  \
                             2. 将 wx.exe 复制到普通用户目录（如 %LOCALAPPDATA%\\wx-cli\\wx.exe）\n  \
                             3. 解除当前二进制的低完整性标签：\n\n    \
                                icacls \"{exe_display}\" /setintegritylevel Medium"
                        );
                    }
                }
                bail!("无法写入 {dir}: {e}")
            }
            #[cfg(not(any(unix, windows)))]
            {
                bail!("无法写入 {dir}: {e}")
            }
        }
        Err(e) => bail!("无法写入 {}: {}", cli_dir.display(), e),
    }
}

/// 启动 daemon 进程（自身二进制，设置 WX_DAEMON_MODE=1）
fn start_daemon() -> Result<()> {
    let exe = std::env::current_exe().context("无法获取当前可执行文件路径")?;

    // 预检：当前用户是否能写 ~/.wx-cli/。如果不能，给出可操作的错误信息，
    // 而不是 spawn 一个注定失败的 daemon 然后长时间超时。
    preflight_cli_dir_writable()?;

    let mut child: std::process::Child;

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // 日志文件：~/.wx-cli/daemon.log
        let log_path = config::log_path();
        // 确保父目录存在
        if let Some(parent) = log_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let (stdout_stdio, stderr_stdio) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .and_then(|f| f.try_clone().map(|g| (f, g)))
            .map(|(f, g)| (std::process::Stdio::from(f), std::process::Stdio::from(g)))
            .unwrap_or_else(|_| (std::process::Stdio::null(), std::process::Stdio::null()));
        let mut cmd = std::process::Command::new(&exe);
        cmd.env("WX_DAEMON_MODE", "1")
            .stdin(std::process::Stdio::null())
            .stdout(stdout_stdio)
            .stderr(stderr_stdio);
        // SAFETY: setsid() 在 fork 后的子进程中调用，使 daemon 脱离控制终端
        unsafe {
            cmd.pre_exec(|| {
                libc::setsid();
                Ok(())
            });
        }
        child = cmd.spawn().context("无法启动 daemon 进程")?;
    }

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let log_path = config::log_path();
        if let Some(parent) = log_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let (stdout_stdio, stderr_stdio) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .and_then(|f| f.try_clone().map(|g| (f, g)))
            .map(|(f, g)| (std::process::Stdio::from(f), std::process::Stdio::from(g)))
            .unwrap_or_else(|_| (std::process::Stdio::null(), std::process::Stdio::null()));
        child = std::process::Command::new(&exe)
            .env("WX_DAEMON_MODE", "1")
            .stdin(std::process::Stdio::null())
            .stdout(stdout_stdio)
            .stderr(stderr_stdio)
            .creation_flags(WIN_CREATE_NO_WINDOW | WIN_CREATE_NEW_PROCESS_GROUP)
            .spawn()
            .context("无法启动 daemon 进程")?;
    }

    let child_pid = child.id();

    // 等待 daemon 就绪（最多 STARTUP_TIMEOUT_SECS 秒）
    let mut hinted = false;
    let deadline = std::time::Instant::now() + Duration::from_secs(STARTUP_TIMEOUT_SECS);
    let start = std::time::Instant::now();
    // 子进程退出时刻：daemon 启动即退（缺 config / keys 文件、权限等），
    // 或让位给已有实例（单实例锁）。前者要快速失败，后者要继续等它就绪。
    let mut child_exited_at: Option<std::time::Instant> = None;
    while std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(300));
        if !hinted && start.elapsed() >= Duration::from_secs(20) {
            hinted = true;
            eprintln!("等待 wx-daemon 就绪（首次冷启动需解密数据库，可能耗时 1-2 分钟）…");
        }
        if is_alive() {
            // 仅当本进程启动的 daemon 仍在运行时才写 pid 文件；
            // 若已退出则是让位给已有实例，避免用死 PID 覆盖。
            let child_running =
                child_exited_at.is_none() && matches!(child.try_wait(), Ok(None));
            if child_running {
                write_pid_file(child_pid, &exe)?;
            }
            return Ok(());
        }
        if child_exited_at.is_none() && matches!(child.try_wait(), Ok(Some(_))) {
            child_exited_at = Some(std::time::Instant::now());
        }
        // 启动即退出且 10s 内没有任何实例就绪：快速失败
        if let Some(t0) = child_exited_at {
            if t0.elapsed() >= Duration::from_secs(10) {
                bail!(
                    "wx-daemon 启动后立即退出\n请先运行 wx init 初始化，并查看日志: {}",
                    config::log_path().display()
                )
            }
        }
    }

    bail!(
        "wx-daemon 启动超时（>{}s）\n请查看日志: {}",
        STARTUP_TIMEOUT_SECS,
        config::log_path().display()
    )
}

fn write_pid_file(pid: u32, exe: &Path) -> Result<()> {
    if let Some(parent) = config::pid_path().parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("创建 {} 失败", parent.display()))?;
    }
    let pid_file = PidFile {
        pid,
        exe: Some(exe.to_path_buf()),
    };
    let content = serde_json::to_string(&pid_file)?;
    std::fs::write(config::pid_path(), content)
        .with_context(|| format!("写入 {} 失败", config::pid_path().display()))?;
    Ok(())
}

fn read_pid_file(path: &Path) -> Result<Option<PidFile>> {
    let content = match std::fs::read_to_string(path) {
        Ok(content) => content,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err).with_context(|| format!("读取 {} 失败", path.display())),
    };
    if let Ok(pid_file) = serde_json::from_str::<PidFile>(&content) {
        return Ok(Some(pid_file));
    }
    if let Ok(pid) = content.trim().parse::<u32>() {
        return Ok(Some(PidFile {
            pid,
            exe: std::env::current_exe().ok(),
        }));
    }
    bail!("{} 不是合法的 PID 文件", path.display())
}

fn cleanup_ipc_files() {
    let _ = std::fs::remove_file(config::sock_path());
    let _ = std::fs::remove_file(config::pid_path());
}

#[cfg(windows)]
pub(crate) fn windows_process_integrity_rid() -> Option<u32> {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenIntegrityLevel,
        TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).ok()?;
        let mut needed: u32 = 0;
        let _ = GetTokenInformation(token, TokenIntegrityLevel, None, 0, &mut needed);
        if needed == 0 || needed > 4096 {
            let _ = CloseHandle(token);
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        let res = GetTokenInformation(
            token,
            TokenIntegrityLevel,
            Some(buf.as_mut_ptr().cast()),
            needed,
            &mut needed,
        );
        let _ = CloseHandle(token);
        res.ok()?;

        let label = &*(buf.as_ptr() as *const TOKEN_MANDATORY_LABEL);
        let sid = label.Label.Sid;
        let count_ptr = GetSidSubAuthorityCount(sid);
        if count_ptr.is_null() {
            return None;
        }
        let count = *count_ptr;
        if count == 0 {
            return None;
        }
        let rid_ptr = GetSidSubAuthority(sid, (count - 1) as u32);
        if rid_ptr.is_null() {
            return None;
        }
        Some(*rid_ptr)
    }
}

fn parse_ping_response(resp: Response) -> Option<DaemonPing> {
    if !resp.ok || resp.data.get("pong").and_then(|p| p.as_bool()) != Some(true) {
        return None;
    }
    Some(DaemonPing {
        pid: resp.data.get("pid").and_then(|v| v.as_u64()).map(|v| v as u32),
        version: resp
            .data
            .get("version")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        contacts: resp
            .data
            .get("contacts")
            .and_then(|v| v.as_u64())
            .map(|v| v as usize),
    })
}

#[cfg(unix)]
fn ping_unix() -> Result<Option<DaemonPing>> {
    use std::os::unix::net::UnixStream;
    let sock_path = config::sock_path();
    if !sock_path.exists() {
        return Ok(None);
    }
    let mut stream = UnixStream::connect(&sock_path)?;
    stream.set_read_timeout(Some(Duration::from_secs(2))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(2))).ok();

    let req = serde_json::to_string(&Request::Ping)? + "\n";
    stream.write_all(req.as_bytes())?;

    let mut line = String::new();
    let mut reader = BufReader::new(&stream);
    reader.read_line(&mut line)?;

    let resp: Response = serde_json::from_str(&line)?;
    Ok(parse_ping_response(resp))
}

#[cfg(windows)]
fn run_with_timeout<T: Send + 'static>(
    timeout: Duration,
    op_name: &'static str,
    f: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    match rx.recv_timeout(timeout) {
        Ok(res) => res,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            bail!("{} 超时（>{}s）", op_name, timeout.as_secs())
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            bail!("{} 通道异常关闭", op_name)
        }
    }
}

#[cfg(windows)]
fn ping_windows() -> Result<Option<DaemonPing>> {
    run_with_timeout(Duration::from_secs(2), "连接 daemon ping", || {
        use interprocess::local_socket::{prelude::*, GenericNamespaced, Stream};

        let pipe_name = config::windows_pipe_name();
        let name = pipe_name.as_str().to_ns_name::<GenericNamespaced>()?;
        let stream = Stream::connect(name)?;
        let mut reader = BufReader::new(stream);

        let req = serde_json::to_string(&Request::Ping)? + "\n";
        reader.get_mut().write_all(req.as_bytes())?;

        let mut line = String::new();
        reader.read_line(&mut line)?;

        let resp: Response = serde_json::from_str(&line)?;
        Ok(parse_ping_response(resp))
    })
}

fn pid_belongs_to_daemon(pid_file: &PidFile) -> Result<bool> {
    let expected_exe = pid_file
        .exe
        .clone()
        .or_else(|| std::env::current_exe().ok());
    #[cfg(unix)]
    {
        unix_pid_matches_daemon(pid_file.pid, expected_exe.as_deref())
    }
    #[cfg(windows)]
    {
        windows_pid_matches_daemon(pid_file.pid, expected_exe.as_deref())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = expected_exe;
        Ok(true)
    }
}

#[cfg(unix)]
fn unix_pid_matches_daemon(pid: u32, expected_exe: Option<&Path>) -> Result<bool> {
    let Some(expected_exe) = expected_exe else {
        return Ok(false);
    };
    let output = std::process::Command::new("ps")
        .args(["-o", "command=", "-p", &pid.to_string()])
        .output()
        .with_context(|| format!("读取 PID {} 的 command 失败", pid))?;
    if !output.status.success() {
        return Ok(false);
    }
    let command = String::from_utf8_lossy(&output.stdout);
    let expected = expected_exe.to_string_lossy();
    if command.contains(expected.as_ref()) {
        return Ok(true);
    }
    let Some(exe_name) = expected_exe.file_name().and_then(|name| name.to_str()) else {
        return Ok(false);
    };
    Ok(command
        .split_whitespace()
        .any(|part| part == exe_name || part.ends_with(&format!("/{}", exe_name))))
}

#[cfg(windows)]
fn windows_pid_matches_daemon(pid: u32, expected_exe: Option<&Path>) -> Result<bool> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_FORMAT,
        PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let Some(expected_exe) = expected_exe else {
        return Ok(false);
    };
    let handle = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(handle) => handle,
        Err(_) => return Ok(false),
    };

    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let actual = unsafe {
        let mut result = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_FORMAT(0),
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        );
        if result.is_err() {
            buf.resize(4096, 0);
            len = buf.len() as u32;
            result = QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_FORMAT(0),
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            );
        }
        let _ = CloseHandle(handle);
        result
    };
    if actual.is_err() {
        return Ok(false);
    }

    let actual_path = PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
    Ok(normalize_exe_path(&actual_path) == normalize_exe_path(expected_exe))
}

#[cfg(windows)]
fn normalize_exe_path(path: &Path) -> String {
    path.to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase()
}

fn terminate_pid(pid: u32) -> Result<()> {
    #[cfg(unix)]
    {
        terminate_pid_unix(pid)
    }
    #[cfg(windows)]
    {
        terminate_pid_windows(pid)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = pid;
        Ok(())
    }
}

#[cfg(unix)]
fn terminate_pid_unix(pid: u32) -> Result<()> {
    let rc = unsafe { libc::kill(pid as i32, libc::SIGTERM) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(());
        }
        bail!("停止 PID {} 失败: {}", pid, err);
    }

    let deadline = std::time::Instant::now() + Duration::from_millis(STOP_TIMEOUT_MS);
    while std::time::Instant::now() < deadline {
        if !unix_process_exists(pid) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    bail!("等待 PID {} 退出超时", pid)
}

#[cfg(unix)]
fn unix_process_exists(pid: u32) -> bool {
    let rc = unsafe { libc::kill(pid as i32, 0) };
    if rc == 0 {
        return true;
    }
    let err = std::io::Error::last_os_error();
    err.raw_os_error() == Some(libc::EPERM)
}

#[cfg(windows)]
const WIN_CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[cfg(windows)]
const WIN_CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

#[cfg(windows)]
fn terminate_pid_windows(pid: u32) -> Result<()> {
    use std::os::windows::process::CommandExt;
    let output = std::process::Command::new("taskkill")
        .args(["/F", "/PID", &pid.to_string()])
        .stdin(std::process::Stdio::null())
        .creation_flags(WIN_CREATE_NO_WINDOW)
        .output()
        .with_context(|| format!("执行 taskkill /PID {} 失败", pid))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        let detail = detail.trim();
        if detail.is_empty() {
            bail!(
                "停止 PID {} 失败: taskkill exit {:?}",
                pid,
                output.status.code()
            );
        }
        bail!(
            "停止 PID {} 失败: taskkill exit {:?}: {}",
            pid,
            output.status.code(),
            detail
        );
    }
    Ok(())
}

/// 向 daemon 发送请求并返回响应
pub fn send(req: Request) -> Result<Response> {
    ensure_daemon()?;
    send_without_autostart(req)
}

fn send_without_autostart(req: Request) -> Result<Response> {
    #[cfg(unix)]
    {
        send_unix(req)
    }
    #[cfg(windows)]
    {
        send_windows(req)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = req;
        bail!("不支持当前平台")
    }
}

#[cfg(unix)]
fn send_unix(req: Request) -> Result<Response> {
    use std::os::unix::net::UnixStream;
    let sock_path = config::sock_path();
    let mut stream = UnixStream::connect(&sock_path).context("连接 daemon socket 失败")?;
    stream.set_read_timeout(Some(Duration::from_secs(120))).ok();
    stream
        .set_write_timeout(Some(Duration::from_secs(120)))
        .ok();

    let req_str = serde_json::to_string(&req)? + "\n";
    stream.write_all(req_str.as_bytes())?;

    let mut line = String::new();
    let mut reader = BufReader::new(&stream);
    reader.read_line(&mut line)?;

    let resp: Response = serde_json::from_str(&line).context("解析 daemon 响应失败")?;

    if !resp.ok {
        bail!("{}", resp.error.as_deref().unwrap_or("未知错误"));
    }

    Ok(resp)
}

#[cfg(windows)]
fn send_windows(req: Request) -> Result<Response> {
    run_with_timeout(Duration::from_secs(120), "daemon 请求", move || {
        use interprocess::local_socket::{prelude::*, GenericNamespaced, Stream};

        let pipe_name = config::windows_pipe_name();
        let name = pipe_name
            .as_str()
            .to_ns_name::<GenericNamespaced>()
            .context("构造 pipe name 失败")?;
        let stream = Stream::connect(name).context("连接 daemon named pipe 失败")?;

        let mut reader = BufReader::new(stream);

        let req_str = serde_json::to_string(&req)? + "\n";
        reader.get_mut().write_all(req_str.as_bytes())?;

        let mut line = String::new();
        reader.read_line(&mut line)?;

        let resp: Response = serde_json::from_str(&line).context("解析 daemon 响应失败")?;

        if !resp.ok {
            bail!("{}", resp.error.as_deref().unwrap_or("未知错误"));
        }

        Ok(resp)
    })
}
