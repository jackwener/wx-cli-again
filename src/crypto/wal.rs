use anyhow::Result;
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

use super::{clear_wal_journal_flag, decrypt_page, LOCK_BYTE_PAGE, PAGE_SZ};

pub const WAL_HDR_SZ: usize = 32;
pub const WAL_FRAME_HDR: usize = 24;
const WAL_MAGIC_LE: u32 = 0x377f_0682;
const WAL_MAGIC_BE: u32 = 0x377f_0683;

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
/// 校验规则（遵循 SQLite WAL 事务完整性）：
/// - 校验 WAL header magic (`0x377f0682` LE / `0x377f0683` BE) 与 header checksum；
/// - 按帧校验 salt1/salt2 和累计帧 checksum，遇到首条失效帧立即停止（其后为旧轮次残留帧）；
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

    let magic = u32::from_be_bytes(wal_data[0..4].try_into().unwrap());
    let big_endian = match magic {
        WAL_MAGIC_LE => false,
        WAL_MAGIC_BE => true,
        _ => return Ok(()),
    };
    let page_sz = u32::from_be_bytes(wal_data[8..12].try_into().unwrap()) as usize;
    if page_sz != 0 && page_sz != PAGE_SZ {
        return Ok(());
    }

    let hdr_ck0 = u32::from_be_bytes(wal_data[24..28].try_into().unwrap());
    let hdr_ck1 = u32::from_be_bytes(wal_data[28..32].try_into().unwrap());
    let (mut c0, mut c1) = wal_checksum(&wal_data[..24], big_endian, 0, 0);
    let checksum_enabled = c0 == hdr_ck0 && c1 == hdr_ck1;

    // 读取 WAL 头中的 salt1 / salt2
    let s1 = u32::from_be_bytes(wal_data[16..20].try_into().unwrap());
    let s2 = u32::from_be_bytes(wal_data[20..24].try_into().unwrap());

    let frame_size = WAL_FRAME_HDR + PAGE_SZ;
    let frame_area = &wal_data[WAL_HDR_SZ..];

    let mut committed_frames: Vec<(u32, &[u8])> = Vec::new();
    let mut pending_tx: Vec<(u32, &[u8])> = Vec::new();
    let mut last_commit_db_pages: Option<u32> = None;

    let mut pos = 0usize;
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
        if fs1 != s1 || fs2 != s2 {
            break;
        }

        if checksum_enabled {
            let (t0, t1) = wal_checksum(&fh[..8], big_endian, c0, c1);
            let (n0, n1) = wal_checksum(page_data, big_endian, t0, t1);
            if n0 != fck0 || n1 != fck1 {
                break;
            }
            c0 = n0;
            c1 = n1;
        }

        pending_tx.push((pgno, page_data));
        if commit_pgcnt != 0 {
            committed_frames.append(&mut pending_tx);
            last_commit_db_pages = Some(commit_pgcnt);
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
}
