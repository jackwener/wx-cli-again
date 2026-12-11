/// Windows WeChat 进程内存密钥扫描器
///
/// 使用 Windows API：
/// - CreateToolhelp32Snapshot + Process32Next: 枚举进程找 Weixin.exe
/// - OpenProcess: 获取进程句柄（需要 PROCESS_VM_READ | PROCESS_QUERY_INFORMATION）
/// - VirtualQueryEx: 枚举内存区域
/// - ReadProcessMemory: 读取内存内容
use anyhow::Result;
use std::path::Path;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32First, Process32Next, PROCESSENTRY32, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Memory::{
    VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT,
};
use windows::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ};

use super::{
    collect_db_salts, collect_salt_adjacent_keys, decode_salt_hex, is_readable_page,
    is_writable_readable_page, match_raw_keys, scan_key_patterns, KeyEntry, MAX_PATTERN_BYTES,
};

const CHUNK_SIZE: usize = 2 * 1024 * 1024;

/// 查找所有微信主进程 PID（微信 4.x 为 Weixin.exe，4.0 以前为 WeChat.exe）
pub(crate) fn find_wechat_pids() -> Vec<u32> {
    // SAFETY: CreateToolhelp32Snapshot 标准 Windows API
    let Ok(snap) = (unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }) else {
        return Vec::new();
    };
    let mut pids = Vec::new();

    let mut entry = PROCESSENTRY32 {
        dwSize: std::mem::size_of::<PROCESSENTRY32>() as u32,
        ..Default::default()
    };

    // SAFETY: Process32First/Process32Next 标准快照遍历
    unsafe {
        if Process32First(snap, &mut entry).is_err() {
            let _ = CloseHandle(snap);
            return pids;
        }
        loop {
            let name =
                std::ffi::CStr::from_ptr(entry.szExeFile.as_ptr() as *const i8).to_string_lossy();
            if name.eq_ignore_ascii_case("Weixin.exe") || name.eq_ignore_ascii_case("WeChat.exe") {
                pids.push(entry.th32ProcessID);
            }
            if Process32Next(snap, &mut entry).is_err() {
                break;
            }
        }
        let _ = CloseHandle(snap);
    }
    pids
}

pub fn scan_keys(db_dir: &Path) -> Result<Vec<KeyEntry>> {
    let pids = find_wechat_pids();
    if pids.is_empty() {
        anyhow::bail!("找不到 Weixin.exe 进程，请确认微信正在运行");
    }

    let db_salts = collect_db_salts(db_dir);
    eprintln!("找到 {} 个加密数据库", db_salts.len());

    let mut raw_keys = Vec::new();
    for pid in pids {
        eprintln!("扫描 WeChat PID: {}", pid);
        // SAFETY: OpenProcess 请求读取权限
        let process = match unsafe {
            OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, false, pid)
        } {
            Ok(process) => process,
            Err(error) => {
                eprintln!("跳过 PID {}（无法读取进程内存：{}）", pid, error);
                continue;
            }
        };
        match scan_memory(process, &db_salts) {
            Ok(mut candidates) => raw_keys.append(&mut candidates),
            Err(error) => eprintln!("扫描 PID {} 失败：{}", pid, error),
        }
        // SAFETY: 关闭当前进程句柄
        unsafe {
            let _ = CloseHandle(process);
        }
    }
    eprintln!("扫描进程内存完成");
    eprintln!("找到 {} 个候选密钥", raw_keys.len());

    let entries = match_raw_keys(db_dir, &raw_keys, &db_salts);
    eprintln!(
        "匹配到 {}/{} 个数据库密钥（来自 {} 个候选 key）",
        entries.len(),
        db_salts.len(),
        raw_keys.len()
    );
    Ok(entries)
}

fn scan_memory(process: HANDLE, db_salts: &[(String, String)]) -> Result<Vec<(String, String)>> {
    let mut results: Vec<(String, String)> = Vec::new();
    let salts: Vec<[u8; 16]> = db_salts
        .iter()
        .filter_map(|(salt, _)| decode_salt_hex(salt))
        .collect();
    let mut seen_adjacent_keys = std::collections::HashSet::new();
    let mut addr: usize = 0;

    loop {
        let mut mbi = MEMORY_BASIC_INFORMATION::default();
        // SAFETY: VirtualQueryEx 枚举进程内存区域
        let ret = unsafe {
            VirtualQueryEx(
                process,
                Some(addr as *const _),
                &mut mbi,
                std::mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            )
        };
        if ret == 0 {
            break;
        }

        let region_size = mbi.RegionSize;
        let base = mbi.BaseAddress as usize;

        // 扫描可读页面；对只读的大型映射设上限，避免遍历大量映像文件页。
        let writable = is_writable_readable_page(mbi.Protect.0);
        if mbi.State == MEM_COMMIT
            && is_readable_page(mbi.Protect.0)
            && (writable || region_size <= 64 * 1024 * 1024)
        {
            scan_region(
                process,
                base,
                region_size,
                &salts,
                &mut seen_adjacent_keys,
                &mut results,
            );
        }

        addr = base.saturating_add(region_size);
        if addr == 0 {
            break; // overflow
        }
    }

    Ok(results)
}

fn scan_region(
    process: HANDLE,
    base: usize,
    size: usize,
    salts: &[[u8; 16]],
    seen_adjacent_keys: &mut std::collections::HashSet<String>,
    results: &mut Vec<(String, String)>,
) {
    let overlap = MAX_PATTERN_BYTES;
    let mut offset = 0usize;

    loop {
        if offset >= size {
            break;
        }
        let chunk_size = std::cmp::min(CHUNK_SIZE, size - offset);
        let addr = base + offset;
        let mut buf = vec![0u8; chunk_size];
        let mut bytes_read: usize = 0;

        // SAFETY: ReadProcessMemory 读取目标进程内存
        let ok = unsafe {
            ReadProcessMemory(
                process,
                addr as *const _,
                buf.as_mut_ptr() as *mut _,
                chunk_size,
                Some(&mut bytes_read),
            )
            .is_ok()
        };

        if ok && bytes_read > 0 {
            buf.truncate(bytes_read);
            search_pattern(&buf, salts, seen_adjacent_keys, results);
        }

        if chunk_size > overlap {
            offset += chunk_size - overlap;
        } else {
            offset += chunk_size;
        }
    }
}

fn search_pattern(
    buf: &[u8],
    salts: &[[u8; 16]],
    seen_adjacent_keys: &mut std::collections::HashSet<String>,
    results: &mut Vec<(String, String)>,
) {
    scan_key_patterns(buf, results);
    let mut adjacent_keys = Vec::new();
    collect_salt_adjacent_keys(buf, salts, &mut adjacent_keys, seen_adjacent_keys);
    results.extend(adjacent_keys.into_iter().map(|key| (key, String::new())));
}
