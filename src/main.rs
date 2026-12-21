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
mod scanner;
mod storage;
mod time_parse;

fn main() {
    if std::env::var("WX_DAEMON_MODE").is_ok() {
        daemon::run();
    } else {
        cli::run();
    }
}
