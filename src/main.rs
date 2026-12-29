mod attachment;
mod biz;
mod cli;
mod config;
mod crypto;
mod daemon;
mod html_report;
mod index;
mod intel;
mod ipc;
mod kb;
mod mcp;
mod media;
mod privacy;
mod scanner;
mod storage;
mod time_parse;

fn main() {
    #[cfg(target_os = "windows")]
    unsafe {
        use windows::Win32::System::Console::{SetConsoleCP, SetConsoleOutputCP};
        let _ = SetConsoleOutputCP(65001);
        let _ = SetConsoleCP(65001);
    }

    if std::env::var("WX_DAEMON_MODE").is_ok() {
        daemon::run();
    } else {
        cli::run();
    }
}
