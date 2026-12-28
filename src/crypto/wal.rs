use anyhow::Result;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use super::{clear_wal_journal_flag, decrypt_page, LOCK_BYTE_PAGE, PAGE_SZ};

pub const WAL_HDR_SZ: usize = 32;
pub const WAL_FRAME_HDR: usize = 24;
const WAL_MAGIC_LE: u32 = 0x377f_0682;
const WAL_MAGIC_BE: u32 = 0x377f_0683;

/// 只读探测 WAL 文件校验链形态，用于决定在线 SQLCipher 是否会静默漏读未 checkpoint 帧。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalInspection {
    /// 不存在、为空、魔数/页大小不支持，或当前盐值下无有效已提交帧。
    NoneOrEmpty,
    /// WAL 文件头 checksum 校验失败（文件损坏或正在写入中途），应拒绝恢复。
    InvalidHeader,
    /// 标准 SQLite WAL：帧链从 WAL header checksum `(hc0, hc1)` 起算，在线 SQLCipher 可直接读取。
    NormalCommitted,
    /// Linux 微信 4.1.x 兼容场景：header checksum 合法，但 frame 0 未从 `(hc0, hc1)` 起链，
    /// 而是从 `(0, 0)` 起链且存在完整已提交事务（`commit_pgcnt != 0`）。
    /// 标准 SQLite/SQLCipher online 模式会忽略此类帧，需切到解密缓存 + `apply_wal` 路径读取。
    ZeroSeededCommitted,
}

#[derive(Debug, Clone, Copy)]
struct ParsedWalHeader {
    big_endian: bool,
    s1: u32,
    s2: u32,
    hc0: u32,
    hc1: u32,
}

fn parse_valid_wal_header(hdr: &[u8]) -> Result<Option<ParsedWalHeader>, ()> {
    if hdr.len() < WAL_HDR_SZ {
        return Ok(None);
    }
    let magic = u32::from_be_bytes(hdr[0..4].try_into().unwrap());
    let big_endian = match magic {
        WAL_MAGIC_LE => false,
        WAL_MAGIC_BE => true,
        _ => return Ok(None),
    };
    let page_sz = u32::from_be_bytes(hdr[8..12].try_into().unwrap()) as usize;
    if page_sz != 0 && page_sz != PAGE_SZ {
        return Ok(None);
    }
    let hdr_ck0 = u32::from_be_bytes(hdr[24..28].try_into().unwrap());
    let hdr_ck1 = u32::from_be_bytes(hdr[28..32].try_into().unwrap());
    let (hc0, hc1) = wal_checksum(&hdr[..24], big_endian, 0, 0);
    if hc0 != hdr_ck0 || hc1 != hdr_ck1 {
        return Err(());
    }
    let s1 = u32::from_be_bytes(hdr[16..20].try_into().unwrap());
    let s2 = u32::from_be_bytes(hdr[20..24].try_into().unwrap());
    Ok(Some(ParsedWalHeader {
        big_endian,
        s1,
        s2,
        hc0,
        hc1,
    }))
}

struct WalScanResult<'a> {
    committed_frames: Vec<(u32, &'a [u8])>,
    last_commit_db_pages: Option<u32>,
    first_frame_failed_checksum: bool,
}

fn scan_committed_frames<'a>(
    frame_area: &'a [u8],
    hdr: ParsedWalHeader,
    init_c0: u32,
    init_c1: u32,
) -> WalScanResult<'a> {
    let frame_size = WAL_FRAME_HDR + PAGE_SZ;
    let mut committed_frames: Vec<(u32, &'a [u8])> = Vec::new();
    let mut pending_tx: Vec<(u32, &'a [u8])> = Vec::new();
    let mut last_commit_db_pages: Option<u32> = None;

    let mut c0 = init_c0;
    let mut c1 = init_c1;
    let mut pos = 0usize;
    let mut first_frame_failed_checksum = false;
    let mut saw_first_matching_frame = false;

    while pos + frame_size <= frame_area.len() {
        let fh = &frame_area[pos..pos + WAL_FRAME_HDR];
        let page_data = &frame_area[pos + WAL_FRAME_HDR..pos + frame_size];
        pos += frame_size;

        let pgno = u32::from_be_bytes(fh[0..4].try_into().unwrap());
        let commit_pgcnt = u32::from_be_bytes(fh[4..8].try_into().unwrap());
        let fs1 = u32::from_be_bytes(fh[8..12].try_into().unwrap());
        let fs2 = u32::from_be_bytes(fh[12..16].try_into().unwrap());
        let fck0 = u32::from_be_bytes(fh[16..20].try_into().unwrap());
        let fck1 = u32::from_be_bytes(fh[20..24].try_into().unwrap());

        if pgno == 0 {
            continue;
        }
        if pgno > (1 << 24) {
            eprintln!(
                "[wal] 警告：跳过可疑 WAL 帧 pgno={}（超出 64GB 上界，疑似损坏）",
                pgno
            );
            continue;
        }
        // salt 不匹配的帧属于已检查点或旧事务，WAL 顺序追加语义下可直接停止
        if fs1 != hdr.s1 || fs2 != hdr.s2 {
            break;
        }

        let is_first = !saw_first_matching_frame;
        saw_first_matching_frame = true;

        let (t0, t1) = wal_checksum(&fh[..8], hdr.big_endian, c0, c1);
        let (n0, n1) = wal_checksum(page_data, hdr.big_endian, t0, t1);
        if n0 != fck0 || n1 != fck1 {
            if is_first {
                first_frame_failed_checksum = true;
            }
            break;
        }
        c0 = n0;
        c1 = n1;

        pending_tx.push((pgno, page_data));
        if commit_pgcnt != 0 {
            committed_frames.append(&mut pending_tx);
            last_commit_db_pages = Some(commit_pgcnt);
        }
    }

    WalScanResult {
        committed_frames,
        last_commit_db_pages,
        first_frame_failed_checksum,
    }
}

/// 纯只读检测 WAL 文件的校验种子形态（不修改源库、WAL 或 SHM）。
///
/// 性能特征：正常 WAL 仅读取前 4152 字节（32B 头 + 首帧）即可完成判定，
/// 仅当首帧匹配当前 salt、标准头种子失败且 `(0, 0)` 种子通过时，才读取完整 WAL 确认存在已提交事务。
pub fn inspect_wal(wal_path: &Path) -> WalInspection {
    let frame_size = WAL_FRAME_HDR + PAGE_SZ;
    let Ok(mut f) = std::fs::File::open(wal_path) else {
        return WalInspection::NoneOrEmpty;
    };
    let Ok(meta) = f.metadata() else {
        return WalInspection::NoneOrEmpty;
    };
    if meta.len() < (WAL_HDR_SZ + frame_size) as u64 {
        return WalInspection::NoneOrEmpty;
    }

    let mut head_and_f0 = vec![0u8; WAL_HDR_SZ + frame_size];
    if f.read_exact(&mut head_and_f0).is_err() {
        return WalInspection::NoneOrEmpty;
    }

    let hdr = match parse_valid_wal_header(&head_and_f0[..WAL_HDR_SZ]) {
        Ok(Some(h)) => h,
        Ok(None) => return WalInspection::NoneOrEmpty,
        Err(()) => return WalInspection::InvalidHeader,
    };

    let f0 = &head_and_f0[WAL_HDR_SZ..];
    let fh = &f0[..WAL_FRAME_HDR];
    let page_data = &f0[WAL_FRAME_HDR..];
    let pgno = u32::from_be_bytes(fh[0..4].try_into().unwrap());
    let fs1 = u32::from_be_bytes(fh[8..12].try_into().unwrap());
    let fs2 = u32::from_be_bytes(fh[12..16].try_into().unwrap());
    let fck0 = u32::from_be_bytes(fh[16..20].try_into().unwrap());
    let fck1 = u32::from_be_bytes(fh[20..24].try_into().unwrap());

    if pgno == 0 || pgno > (1 << 24) || fs1 != hdr.s1 || fs2 != hdr.s2 {
        return WalInspection::NoneOrEmpty;
    }

    let (t0, t1) = wal_checksum(&fh[..8], hdr.big_endian, hdr.hc0, hdr.hc1);
    let (n0, n1) = wal_checksum(page_data, hdr.big_endian, t0, t1);
    if n0 == fck0 && n1 == fck1 {
        return WalInspection::NormalCommitted;
    }

    // 仅当 f0 在 (0, 0) 种子下也通过时，才进一步全量验证是否存在完整已提交事务
    let (zt0, zt1) = wal_checksum(&fh[..8], hdr.big_endian, 0, 0);
    let (zn0, zn1) = wal_checksum(page_data, hdr.big_endian, zt0, zt1);
    if zn0 != fck0 || zn1 != fck1 {
        return WalInspection::NoneOrEmpty;
    }

    let Ok(wal_data) = std::fs::read(wal_path) else {
        return WalInspection::NoneOrEmpty;
    };
    if wal_data.len() < WAL_HDR_SZ + frame_size {
        return WalInspection::NoneOrEmpty;
    }
    let hdr = match parse_valid_wal_header(&wal_data[..WAL_HDR_SZ]) {
        Ok(Some(h)) => h,
        Ok(None) => return WalInspection::NoneOrEmpty,
        Err(()) => return WalInspection::InvalidHeader,
    };
    let scan = scan_committed_frames(&wal_data[WAL_HDR_SZ..], hdr, 0, 0);
    if !scan.committed_frames.is_empty() && scan.last_commit_db_pages.is_some() {
        WalInspection::ZeroSeededCommitted
    } else {
        WalInspection::NoneOrEmpty
    }
}

/// Compute SQLite's cumulative WAL checksum over an 8-byte-aligned slice.
pub(crate) fn wal_checksum(data: &[u8], big_endian: bool, mut s0: u32, mut s1: u32) -> (u32, u32) {
    for chunk in data.chunks_exact(8) {
        let x0 = if big_endian {
            u32::from_be_bytes(chunk[0..4].try_into().unwrap())
        } else {
            u32::from_le_bytes(chunk[0..4].try_into().unwrap())
        };
        let x1 = if big_endian {
            u32::from_be_bytes(chunk[4..8].try_into().unwrap())
        } else {
            u32::from_le_bytes(chunk[4..8].try_into().unwrap())
        };
        s0 = s0.wrapping_add(x0).wrapping_add(s1);
        s1 = s1.wrapping_add(x1).wrapping_add(s0);
    }
    (s0, s1)
}

/// 将 WAL 文件中已提交事务的变更应用到已解密的数据库文件。
///
/// 校验规则（遵循 SQLite WAL 事务完整性，并兼容 Linux 微信 4.1.x 零种子链）：
/// - 严格校验 WAL header magic (`0x377f0682` LE / `0x377f0683` BE) 与 header checksum，
///   header checksum 失效时拒绝恢复（不再降级为无校验应用）；
/// - 优先按标准 header checksum `(hc0, hc1)` 起链校验帧；
/// - 仅当 header 合法、首帧 salt 匹配却在 `(hc0, hc1)` 校验失败时，才尝试 `(0, 0)` 种子回退，
///   且必须校验出完整已提交事务（`commit_pgcnt != 0`）才落盘；
/// - 将帧按事务缓冲，仅当遇到 `commit_pgcnt != 0` 的提交帧时才将整批事务页解密落盘，
///   未提交的尾部写事务不会被半途写入破坏缓存库。
pub fn apply_wal(wal_path: &Path, out_path: &Path, enc_key: &[u8; 32]) -> Result<()> {
    if !wal_path.exists() {
        return Ok(());
    }

    let wal_data = std::fs::read(wal_path)?;
    if wal_data.len() <= WAL_HDR_SZ {
        return Ok(());
    }

    let hdr = match parse_valid_wal_header(&wal_data[..WAL_HDR_SZ]) {
        Ok(Some(h)) => h,
        Ok(None) => return Ok(()),
        Err(()) => {
            eprintln!(
                "[wal] 警告：WAL 文件头 checksum 校验失败，跳过恢复: {}",
                wal_path.display()
            );
            return Ok(());
        }
    };

    let frame_area = &wal_data[WAL_HDR_SZ..];
    let primary = scan_committed_frames(frame_area, hdr, hdr.hc0, hdr.hc1);
    let (mut committed_frames, mut last_commit_db_pages) =
        (primary.committed_frames, primary.last_commit_db_pages);

    if committed_frames.is_empty() && primary.first_frame_failed_checksum {
        let zero = scan_committed_frames(frame_area, hdr, 0, 0);
        if !zero.committed_frames.is_empty() && zero.last_commit_db_pages.is_some() {
            committed_frames = zero.committed_frames;
            last_commit_db_pages = zero.last_commit_db_pages;
        }
    }

    if committed_frames.is_empty() {
        return Ok(());
    }

    let mut db_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(out_path)?;

    let zero_page = [0u8; PAGE_SZ];
    for (pgno, page_data) in committed_frames {
        let file_offset = (pgno as u64 - 1) * PAGE_SZ as u64;
        if pgno as usize == LOCK_BYTE_PAGE && page_data.iter().all(|&b| b == 0) {
            db_file.seek(SeekFrom::Start(file_offset))?;
            db_file.write_all(&zero_page)?;
            continue;
        }
        // WAL frames store page 1 in the same on-disk layout as the main DB file:
        // the first SALT_SZ bytes are the plaintext SQLCipher salt. decrypt_page(.., 1)
        // skips the salt and restores the SQLite header; treating it as a normal page
        // would AES-decrypt the salt and corrupt the database header.
        let mut dec = decrypt_page(enc_key, page_data, pgno)?;
        if pgno == 1 {
            clear_wal_journal_flag(&mut dec);
        }
        db_file.seek(SeekFrom::Start(file_offset))?;
        db_file.write_all(&dec)?;
    }

    // Truncate DB file to the last committed page count if it shrank via vacuum/incremental truncation
    if let Some(db_pages) = last_commit_db_pages {
        let expected_len = db_pages as u64 * PAGE_SZ as u64;
        if let Ok(meta) = db_file.metadata() {
            if meta.len() > expected_len && expected_len >= PAGE_SZ as u64 {
                let _ = db_file.set_len(expected_len);
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wal_checksum_is_deterministic_for_le_and_be() {
        let hdr = [0u8; 24];
        assert_eq!(wal_checksum(&hdr, false, 0, 0), (0, 0));
        let mut buf = [0u8; 8];
        buf[0..4].copy_from_slice(&1u32.to_le_bytes());
        buf[4..8].copy_from_slice(&2u32.to_le_bytes());
        let (s0, s1) = wal_checksum(&buf, false, 0, 0);
        assert_eq!(s0, 1);
        assert_eq!(s1, 3);
    }

    #[test]
    fn uncommitted_wal_frames_are_ignored() {
        let dir = std::env::temp_dir().join(format!("wx-wal-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let db_path = dir.join("out.db");
        let wal_path = dir.join("out.db-wal");

        let original = vec![0x5Au8; PAGE_SZ];
        std::fs::write(&db_path, &original).unwrap();

        // Build valid WAL header + 1 uncommitted frame (commit_pgcnt = 0)
        let mut wal = vec![0u8; WAL_HDR_SZ + WAL_FRAME_HDR + PAGE_SZ];
        wal[0..4].copy_from_slice(&WAL_MAGIC_LE.to_be_bytes());
        wal[8..12].copy_from_slice(&(PAGE_SZ as u32).to_be_bytes());
        wal[16..20].copy_from_slice(&0x11223344u32.to_be_bytes());
        wal[20..24].copy_from_slice(&0x55667788u32.to_be_bytes());
        let (c0, c1) = wal_checksum(&wal[..24], false, 0, 0);
        wal[24..28].copy_from_slice(&c0.to_be_bytes());
        wal[28..32].copy_from_slice(&c1.to_be_bytes());

        let f = &mut wal[WAL_HDR_SZ..];
        f[0..4].copy_from_slice(&1u32.to_be_bytes()); // pgno = 1
        f[4..8].copy_from_slice(&0u32.to_be_bytes()); // commit = 0 (uncommitted!)
        f[8..12].copy_from_slice(&0x11223344u32.to_be_bytes());
        f[12..16].copy_from_slice(&0x55667788u32.to_be_bytes());
        let (t0, t1) = wal_checksum(&f[..8], false, c0, c1);
        let (n0, n1) = wal_checksum(&f[WAL_FRAME_HDR..], false, t0, t1);
        f[16..20].copy_from_slice(&n0.to_be_bytes());
        f[20..24].copy_from_slice(&n1.to_be_bytes());

        std::fs::write(&wal_path, &wal).unwrap();
        let key = [0x11u8; 32];
        apply_wal(&wal_path, &db_path, &key).unwrap();
        // Original DB must remain untouched
        assert_eq!(std::fs::read(&db_path).unwrap(), original);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn committed_page1_wal_frame_keeps_salt_and_restores_sqlite_header() {
        use super::super::{RESERVE_SZ, SALT_SZ, SQLITE_HDR};
        use aes::Aes256;
        use cbc::cipher::{BlockEncryptMut, KeyIvInit};

        let dir = std::env::temp_dir().join(format!("wx-wal-p1-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let db_path = dir.join("out.db");
        let wal_path = dir.join("out.db-wal");
        std::fs::write(&db_path, vec![0u8; PAGE_SZ]).unwrap();

        let key = [0x42u8; 32];
        let iv = [0x24u8; 16];
        // Plaintext body of page 1 (bytes after the 16-byte header area).
        let body: Vec<u8> = (0..PAGE_SZ - RESERVE_SZ - SALT_SZ).map(|i| (i % 251) as u8).collect();
        let mut blocks: Vec<aes::cipher::Block<Aes256>> =
            body.chunks_exact(16).map(aes::cipher::Block::<Aes256>::clone_from_slice).collect();
        cbc::Encryptor::<Aes256>::new((&key).into(), (&iv).into()).encrypt_blocks_mut(&mut blocks);

        // On-disk SQLCipher page 1: plaintext salt | ciphertext | IV | HMAC.
        let mut page = vec![0u8; PAGE_SZ];
        page[..SALT_SZ].copy_from_slice(&[0xA5u8; SALT_SZ]);
        let ct: Vec<u8> = blocks.iter().flat_map(|b| b.iter().copied()).collect();
        page[SALT_SZ..PAGE_SZ - RESERVE_SZ].copy_from_slice(&ct);
        page[PAGE_SZ - RESERVE_SZ..PAGE_SZ - RESERVE_SZ + 16].copy_from_slice(&iv);

        let mut wal = vec![0u8; WAL_HDR_SZ + WAL_FRAME_HDR + PAGE_SZ];
        wal[0..4].copy_from_slice(&WAL_MAGIC_LE.to_be_bytes());
        wal[8..12].copy_from_slice(&(PAGE_SZ as u32).to_be_bytes());
        wal[16..20].copy_from_slice(&0x11223344u32.to_be_bytes());
        wal[20..24].copy_from_slice(&0x55667788u32.to_be_bytes());
        let (c0, c1) = wal_checksum(&wal[..24], false, 0, 0);
        wal[24..28].copy_from_slice(&c0.to_be_bytes());
        wal[28..32].copy_from_slice(&c1.to_be_bytes());
        let f = &mut wal[WAL_HDR_SZ..];
        f[0..4].copy_from_slice(&1u32.to_be_bytes()); // pgno = 1
        f[4..8].copy_from_slice(&1u32.to_be_bytes()); // commit frame, db size = 1 page
        f[8..12].copy_from_slice(&0x11223344u32.to_be_bytes());
        f[12..16].copy_from_slice(&0x55667788u32.to_be_bytes());
        f[WAL_FRAME_HDR..].copy_from_slice(&page);
        let (t0, t1) = wal_checksum(&f[..8], false, c0, c1);
        let (n0, n1) = wal_checksum(&f[WAL_FRAME_HDR..], false, t0, t1);
        f[16..20].copy_from_slice(&n0.to_be_bytes());
        f[20..24].copy_from_slice(&n1.to_be_bytes());
        std::fs::write(&wal_path, &wal).unwrap();

        apply_wal(&wal_path, &db_path, &key).unwrap();
        let out = std::fs::read(&db_path).unwrap();
        assert_eq!(&out[..16], SQLITE_HDR);
        assert_eq!(&out[SALT_SZ..PAGE_SZ - RESERVE_SZ], &body[..]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn encrypt_test_page(key: &[u8; 32], pgno: u32, payload_byte: u8) -> Vec<u8> {
        use super::super::{RESERVE_SZ, SALT_SZ};
        use aes::Aes256;
        use cbc::cipher::{BlockEncryptMut, KeyIvInit};

        let iv = [0x33u8; 16];
        let body_len = if pgno == 1 {
            PAGE_SZ - RESERVE_SZ - SALT_SZ
        } else {
            PAGE_SZ - RESERVE_SZ
        };
        let body = vec![payload_byte; body_len];
        let mut blocks: Vec<aes::cipher::Block<Aes256>> = body
            .chunks_exact(16)
            .map(aes::cipher::Block::<Aes256>::clone_from_slice)
            .collect();
        cbc::Encryptor::<Aes256>::new(key.into(), (&iv).into()).encrypt_blocks_mut(&mut blocks);
        let ct: Vec<u8> = blocks.iter().flat_map(|b| b.iter().copied()).collect();

        let mut page = vec![0u8; PAGE_SZ];
        if pgno == 1 {
            page[..SALT_SZ].copy_from_slice(&[0xA5u8; SALT_SZ]);
            page[SALT_SZ..PAGE_SZ - RESERVE_SZ].copy_from_slice(&ct);
        } else {
            page[..PAGE_SZ - RESERVE_SZ].copy_from_slice(&ct);
        }
        page[PAGE_SZ - RESERVE_SZ..PAGE_SZ - RESERVE_SZ + 16].copy_from_slice(&iv);
        page
    }

    fn build_wal_bytes(
        frames: &[(u32, u32, Vec<u8>)],
        zero_seeded: bool,
        corrupt_header_checksum: bool,
    ) -> Vec<u8> {
        let s1 = 0x74ba_f44au32;
        let s2 = 0x89ce_0c17u32;
        let mut wal = vec![0u8; WAL_HDR_SZ + frames.len() * (WAL_FRAME_HDR + PAGE_SZ)];
        wal[0..4].copy_from_slice(&WAL_MAGIC_LE.to_be_bytes());
        wal[8..12].copy_from_slice(&(PAGE_SZ as u32).to_be_bytes());
        wal[16..20].copy_from_slice(&s1.to_be_bytes());
        wal[20..24].copy_from_slice(&s2.to_be_bytes());
        let (hc0, hc1) = wal_checksum(&wal[..24], false, 0, 0);
        let stored_hc0 = if corrupt_header_checksum { hc0 ^ 1 } else { hc0 };
        wal[24..28].copy_from_slice(&stored_hc0.to_be_bytes());
        wal[28..32].copy_from_slice(&hc1.to_be_bytes());

        let (mut c0, mut c1) = if zero_seeded { (0, 0) } else { (hc0, hc1) };
        for (idx, (pgno, commit_pgcnt, page)) in frames.iter().enumerate() {
            let off = WAL_HDR_SZ + idx * (WAL_FRAME_HDR + PAGE_SZ);
            let f = &mut wal[off..off + WAL_FRAME_HDR + PAGE_SZ];
            f[0..4].copy_from_slice(&pgno.to_be_bytes());
            f[4..8].copy_from_slice(&commit_pgcnt.to_be_bytes());
            f[8..12].copy_from_slice(&s1.to_be_bytes());
            f[12..16].copy_from_slice(&s2.to_be_bytes());
            f[WAL_FRAME_HDR..].copy_from_slice(page);
            let (t0, t1) = wal_checksum(&f[..8], false, c0, c1);
            let (n0, n1) = wal_checksum(&f[WAL_FRAME_HDR..], false, t0, t1);
            f[16..20].copy_from_slice(&n0.to_be_bytes());
            f[20..24].copy_from_slice(&n1.to_be_bytes());
            c0 = n0;
            c1 = n1;
        }
        wal
    }

    #[test]
    fn zero_seeded_committed_wal_is_detected_and_applied() {
        use super::super::RESERVE_SZ;

        let dir = std::env::temp_dir().join(format!("wx-wal-zero-seed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("out.db");
        let wal_path = dir.join("out.db-wal");
        std::fs::write(&db_path, vec![0u8; PAGE_SZ * 3]).unwrap();

        let key = [0x42u8; 32];
        let p2 = encrypt_test_page(&key, 2, 0xAB);
        let p3 = encrypt_test_page(&key, 3, 0xCD);
        let wal = build_wal_bytes(&[(2, 0, p2), (3, 3, p3)], true, false);
        std::fs::write(&wal_path, &wal).unwrap();

        assert_eq!(inspect_wal(&wal_path), WalInspection::ZeroSeededCommitted);

        apply_wal(&wal_path, &db_path, &key).unwrap();
        let out = std::fs::read(&db_path).unwrap();
        assert_eq!(&out[PAGE_SZ..PAGE_SZ * 2 - RESERVE_SZ], &vec![0xAB; PAGE_SZ - RESERVE_SZ][..]);
        assert_eq!(
            &out[PAGE_SZ * 2..PAGE_SZ * 3 - RESERVE_SZ],
            &vec![0xCD; PAGE_SZ - RESERVE_SZ][..]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn zero_seeded_uncommitted_wal_is_not_classified_or_applied() {
        let dir = std::env::temp_dir().join(format!("wx-wal-zero-uncommit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("out.db");
        let wal_path = dir.join("out.db-wal");
        let original = vec![0x5Au8; PAGE_SZ * 2];
        std::fs::write(&db_path, &original).unwrap();

        let key = [0x42u8; 32];
        let p2 = encrypt_test_page(&key, 2, 0xEF);
        let wal = build_wal_bytes(&[(2, 0, p2)], true, false);
        std::fs::write(&wal_path, &wal).unwrap();

        assert_eq!(inspect_wal(&wal_path), WalInspection::NoneOrEmpty);
        apply_wal(&wal_path, &db_path, &key).unwrap();
        assert_eq!(std::fs::read(&db_path).unwrap(), original);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_wal_header_checksum_rejects_recovery() {
        let dir = std::env::temp_dir().join(format!("wx-wal-bad-hdr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db_path = dir.join("out.db");
        let wal_path = dir.join("out.db-wal");
        let original = vec![0x5Au8; PAGE_SZ * 2];
        std::fs::write(&db_path, &original).unwrap();

        let key = [0x42u8; 32];
        let p2 = encrypt_test_page(&key, 2, 0xEE);
        let wal = build_wal_bytes(&[(2, 2, p2)], false, true);
        std::fs::write(&wal_path, &wal).unwrap();

        assert_eq!(inspect_wal(&wal_path), WalInspection::InvalidHeader);
        apply_wal(&wal_path, &db_path, &key).unwrap();
        assert_eq!(std::fs::read(&db_path).unwrap(), original);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn normal_header_seeded_wal_classified_as_normal() {
        let dir = std::env::temp_dir().join(format!("wx-wal-normal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let wal_path = dir.join("out.db-wal");

        let key = [0x42u8; 32];
        let p2 = encrypt_test_page(&key, 2, 0x12);
        let wal = build_wal_bytes(&[(2, 2, p2)], false, false);
        std::fs::write(&wal_path, &wal).unwrap();

        assert_eq!(inspect_wal(&wal_path), WalInspection::NormalCommitted);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
