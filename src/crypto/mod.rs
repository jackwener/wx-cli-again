pub mod isaac64;
pub mod sqlcipher;
pub mod wal;

use aes::Aes256;
use anyhow::{bail, Result};
use cbc::cipher::{BlockDecryptMut, KeyIvInit};
use cbc::Decryptor;
use hmac::{Hmac, Mac};
use pbkdf2::pbkdf2_hmac;
use sha2::Sha512;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

type Block = aes::cipher::Block<Aes256>;
type HmacSha512 = Hmac<Sha512>;

pub const PAGE_SZ: usize = 4096;
pub const SALT_SZ: usize = 16;
pub const RESERVE_SZ: usize = 80; // IV(16) + HMAC(64)
pub const IV_SZ: usize = 16;
pub const HMAC_SZ: usize = 64;
/// SQLite 1 GiB pending byte / lock-byte page (`0x4000_0000 / 4096 + 1 = 262145`).
/// SQLCipher never encrypts this page and leaves it zero-filled on disk.
pub const LOCK_BYTE_PAGE: usize = (0x4000_0000usize / PAGE_SZ) + 1;

/// SQLite 文件头魔数（16字节）
pub const SQLITE_HDR: &[u8] = b"SQLite format 3\x00";

const IO_BUF_CAP: usize = 1 << 20; // 1 MiB 读写缓冲
const BATCH_PAGES: usize = 1024; // 4 MiB/批，用于多核并行解密
const MAX_BLOCKS_PER_PAGE: usize = (PAGE_SZ - RESERVE_SZ) / 16; // 251

type Aes256CbcDec = Decryptor<Aes256>;

/// 解密单个 SQLCipher 4 页到调用方提供的 4096 字节切片（零堆分配）。
pub fn decrypt_page_into(
    enc_key: &[u8; 32],
    page_data: &[u8],
    pgno: u32,
    out: &mut [u8; PAGE_SZ],
) -> Result<()> {
    if page_data.len() < PAGE_SZ {
        bail!("页面数据不足 {} 字节", PAGE_SZ);
    }

    let iv_offset = PAGE_SZ - RESERVE_SZ;
    let iv: &[u8; 16] = page_data[iv_offset..iv_offset + 16]
        .try_into()
        .expect("IV 长度固定为 16");

    let start = if pgno == 1 { SALT_SZ } else { 0 };
    let enc = &page_data[start..iv_offset];
    if enc.is_empty() || enc.len() % 16 != 0 {
        bail!("密文长度不是 AES 块大小的倍数: {}", enc.len());
    }

    let n_blocks = enc.len() / 16;
    let mut blocks = [Block::default(); MAX_BLOCKS_PER_PAGE];
    for (slot, chunk) in blocks[..n_blocks].iter_mut().zip(enc.chunks_exact(16)) {
        slot.copy_from_slice(chunk);
    }
    Aes256CbcDec::new(enc_key.into(), iv.into()).decrypt_blocks_mut(&mut blocks[..n_blocks]);

    if pgno == 1 {
        out[..16].copy_from_slice(SQLITE_HDR);
    }
    for (dst, blk) in out[start..iv_offset]
        .chunks_exact_mut(16)
        .zip(blocks[..n_blocks].iter())
    {
        dst.copy_from_slice(blk);
    }
    out[iv_offset..].fill(0);
    Ok(())
}

/// 解密单个 SQLCipher 4 页
///
/// - `enc_key`: 32字节 AES 密钥
/// - `page_data`: 原始加密页面数据（PAGE_SZ 字节）
/// - `pgno`: 页码（从1开始）
///
/// 返回解密后的完整页面（PAGE_SZ 字节）
pub fn decrypt_page(enc_key: &[u8; 32], page_data: &[u8], pgno: u32) -> Result<Vec<u8>> {
    let mut out = [0u8; PAGE_SZ];
    decrypt_page_into(enc_key, page_data, pgno, &mut out)?;
    Ok(out.to_vec())
}

/// 将独立明文快照的第 1 页从 WAL 模式（`[2, 2]`）切回回滚日志模式（`[1, 1]`），
/// 避免只读打开解密缓存时在 Windows 上额外创建 `-wal` / `-shm` 侧车文件。
#[inline]
pub(crate) fn clear_wal_journal_flag(page1: &mut [u8]) {
    if page1.len() >= 20 && &page1[..16] == SQLITE_HDR && page1[18] == 2 && page1[19] == 2 {
        page1[18] = 1;
        page1[19] = 1;
    }
}

/// 从 32 字节 raw key 和 16 字节 page-1 salt 派生 SQLCipher 4 HMAC 密钥（每个 DB 只需派生一次）。
pub fn derive_mac_key(enc_key: &[u8; 32], salt: &[u8; SALT_SZ]) -> [u8; 32] {
    let mut mac_salt = [0u8; SALT_SZ];
    for (i, b) in salt.iter().enumerate() {
        mac_salt[i] = b ^ 0x3a;
    }
    let mut mac_key = [0u8; 32];
    pbkdf2_hmac::<Sha512>(enc_key, &mac_salt, 2, &mut mac_key);
    mac_key
}

/// 校验单个 SQLCipher 4 页的 HMAC-SHA512。
pub fn verify_hmac_page(page: &[u8], mac_key: &[u8; 32], pgno: u32) -> bool {
    if page.len() < PAGE_SZ {
        return false;
    }
    let start = if pgno == 1 { SALT_SZ } else { 0 };
    let content_end = PAGE_SZ - RESERVE_SZ;
    let content = &page[start..content_end];
    let iv = &page[content_end..content_end + IV_SZ];
    let stored = &page[content_end + IV_SZ..content_end + IV_SZ + HMAC_SZ];

    let Ok(mut mac) = HmacSha512::new_from_slice(mac_key) else {
        return false;
    };
    mac.update(content);
    mac.update(iv);
    mac.update(&pgno.to_le_bytes());
    mac.verify_slice(stored).is_ok()
}

/// 用数据库第一页验证 32-byte raw key（优先 SQLCipher 4 HMAC-SHA512）。
pub fn validate_raw_key_for_db(db_path: &Path, enc_key: &[u8; 32]) -> bool {
    let mut page = [0u8; PAGE_SZ];
    let Ok(mut file) = std::fs::File::open(db_path) else {
        return false;
    };
    if file.read_exact(&mut page).is_err() {
        return false;
    }
    if &page[..16] == SQLITE_HDR {
        return true;
    }
    if verify_hmac_page1(&page, enc_key) {
        return true;
    }
    decrypt_page(enc_key, &page, 1)
        .map(|plain| has_valid_sqlite_page1_header(&plain))
        .unwrap_or(false)
}

/// SQLCipher 4 第 1 页 HMAC-SHA512 校验。
pub fn verify_hmac_page1(page: &[u8], enc_key: &[u8; 32]) -> bool {
    if page.len() < PAGE_SZ {
        return false;
    }
    let Ok(salt): Result<&[u8; SALT_SZ], _> = page[..SALT_SZ].try_into() else {
        return false;
    };
    let mac_key = derive_mac_key(enc_key, salt);
    verify_hmac_page(page, &mac_key, 1)
}

fn has_valid_sqlite_page1_header(page: &[u8]) -> bool {
    if page.len() < 24 || &page[..16] != SQLITE_HDR {
        return false;
    }
    let page_size = u16::from_be_bytes([page[16], page[17]]);
    page_size as usize == PAGE_SZ
        && matches!(page[18], 1 | 2)
        && matches!(page[19], 1 | 2)
        && page[20] as usize == RESERVE_SZ
        && page[21..24] == [64, 32, 32]
}

/// 完整解密一个 SQLCipher 数据库文件（1 MiB 缓冲 + 零逐页堆分配 + 多核批次并行）。
///
/// - 若源库本身已是明文 SQLite（`SQLite format 3\0`），直接安全复制并切回回滚模式；
/// - 若第 1 页通过 SQLCipher 4 HMAC-SHA512，则对后续所有非空数据页开启逐页 HMAC 校验，
///   防止静默写出损坏/撕裂页；
/// - 独立产物第 1 页自动将 WAL 标志 `[2, 2]` 翻为 `[1, 1]`，避免缓存库再生 `-wal`/`-shm`。
pub fn full_decrypt(db_path: &Path, out_path: &Path, enc_key: &[u8; 32]) -> Result<()> {
    if let Some(parent) = out_path.parent() {
        std::fs::create_dir_all(parent)?;
    }

    let raw_in = std::fs::File::open(db_path)?;
    let file_size = raw_in.metadata()?.len() as usize;
    if file_size == 0 {
        bail!("数据库文件为空: {}", db_path.display());
    }

    let mut input = BufReader::with_capacity(IO_BUF_CAP, raw_in);
    let mut output = BufWriter::with_capacity(IO_BUF_CAP, std::fs::File::create(out_path)?);
    let total_pages = (file_size + PAGE_SZ - 1) / PAGE_SZ;

    // 1) 读取并处理第 1 页
    let mut page1_raw = [0u8; PAGE_SZ];
    read_page(&mut input, &mut page1_raw, file_size)?;

    // 明文 SQLite 透传
    if &page1_raw[..16] == SQLITE_HDR {
        clear_wal_journal_flag(&mut page1_raw);
        let first_len = file_size.min(PAGE_SZ);
        output.write_all(&page1_raw[..first_len])?;
        if file_size > PAGE_SZ {
            std::io::copy(&mut input, &mut output)?;
        }
        output.flush()?;
        return Ok(());
    }

    let salt: &[u8; SALT_SZ] = page1_raw[..SALT_SZ].try_into().unwrap();
    let mac_key = derive_mac_key(enc_key, salt);
    let enforce_hmac = verify_hmac_page(&page1_raw, &mac_key, 1);

    let mut page1_dec = [0u8; PAGE_SZ];
    decrypt_page_into(enc_key, &page1_raw, 1, &mut page1_dec)?;
    let logical_db_pages = parse_logical_page_count(&page1_dec);
    clear_wal_journal_flag(&mut page1_dec);
    output.write_all(&page1_dec)?;

    if total_pages <= 1 {
        output.flush()?;
        return Ok(());
    }

    // 2) 分批读取并用 std::thread::scope 多核并行原地解密 pages 2..=total_pages
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 8);

    let mut batch_in = vec![0u8; BATCH_PAGES * PAGE_SZ];
    let mut batch_out = vec![0u8; BATCH_PAGES * PAGE_SZ];
    let mut batch_keep = vec![true; BATCH_PAGES];

    let mut next_pgno = 2usize;
    while next_pgno <= total_pages {
        let count = (total_pages - next_pgno + 1).min(BATCH_PAGES);
        for i in 0..count {
            let pgno = next_pgno + i;
            let page_start = (pgno - 1) * PAGE_SZ;
            let remaining = file_size.saturating_sub(page_start);
            let slot = &mut batch_in[i * PAGE_SZ..(i + 1) * PAGE_SZ];
            read_page(&mut input, slot, remaining)?;
        }

        let in_slice = &batch_in[..count * PAGE_SZ];
        let out_slice = &mut batch_out[..count * PAGE_SZ];
        let keep_slice = &mut batch_keep[..count];

        let active_workers = if count >= 32 { workers.min(count) } else { 1 };
        if active_workers == 1 {
            decrypt_batch_range(
                in_slice,
                out_slice,
                keep_slice,
                next_pgno,
                enc_key,
                &mac_key,
                enforce_hmac,
                logical_db_pages,
            )?;
        } else {
            let pages_per_worker = (count + active_workers - 1) / active_workers;
            let mut results: Vec<Result<()>> = Vec::with_capacity(active_workers);
            std::thread::scope(|s| {
                let mut handles = Vec::with_capacity(active_workers);
                let mut rem_in = in_slice;
                let mut rem_out = out_slice;
                let mut rem_keep = keep_slice;
                let mut cur_pg = next_pgno;

                while !rem_keep.is_empty() {
                    let take = pages_per_worker.min(rem_keep.len());
                    let (ci, ri) = rem_in.split_at(take * PAGE_SZ);
                    let (co, ro) = rem_out.split_at_mut(take * PAGE_SZ);
                    let (ck, rk) = rem_keep.split_at_mut(take);
                    let start_pg = cur_pg;
                    handles.push(s.spawn(move || {
                        decrypt_batch_range(
                            ci,
                            co,
                            ck,
                            start_pg,
                            enc_key,
                            &mac_key,
                            enforce_hmac,
                            logical_db_pages,
                        )
                    }));
                    rem_in = ri;
                    rem_out = ro;
                    rem_keep = rk;
                    cur_pg += take;
                }
                for h in handles {
                    results.push(
                        h.join()
                            .map_err(|_| anyhow::anyhow!("解密工作线程发生 panic"))
                            .and_then(|r| r),
                    );
                }
            });
            for res in results {
                res?;
            }
        }

        // 连续保留页合并写出，减少小切片写调用
        let mut run_start: Option<usize> = None;
        for (i, &keep) in batch_keep[..count].iter().enumerate() {
            if keep {
                if run_start.is_none() {
                    run_start = Some(i);
                }
            } else if let Some(s_idx) = run_start.take() {
                output.write_all(&batch_out[s_idx * PAGE_SZ..i * PAGE_SZ])?;
            }
        }
        if let Some(s_idx) = run_start {
            output.write_all(&batch_out[s_idx * PAGE_SZ..count * PAGE_SZ])?;
        }

        next_pgno += count;
    }

    output.flush()?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn decrypt_batch_range(
    in_bytes: &[u8],
    out_bytes: &mut [u8],
    keep: &mut [bool],
    start_pgno: usize,
    enc_key: &[u8; 32],
    mac_key: &[u8; 32],
    enforce_hmac: bool,
    logical_db_pages: Option<usize>,
) -> Result<()> {
    for i in 0..keep.len() {
        let pgno = start_pgno + i;
        let src = &in_bytes[i * PAGE_SZ..(i + 1) * PAGE_SZ];
        let dst: &mut [u8; PAGE_SZ] = (&mut out_bytes[i * PAGE_SZ..(i + 1) * PAGE_SZ])
            .try_into()
            .unwrap();

        // 跳过超过 SQLite 逻辑页数的尾部全零预分配页
        if let Some(max_pages) = logical_db_pages {
            if pgno > max_pages && src.iter().all(|&b| b == 0) {
                keep[i] = false;
                continue;
            }
        }
        keep[i] = true;

        // 保留 SQLite 1 GiB 未加密全零锁页
        if pgno == LOCK_BYTE_PAGE && src.iter().all(|&b| b == 0) {
            dst.fill(0);
            continue;
        }

        // 全零未分配页直接保留全零（避免误报 HMAC 失败）
        if src.iter().all(|&b| b == 0) {
            dst.fill(0);
            continue;
        }

        if enforce_hmac && !verify_hmac_page(src, mac_key, pgno as u32) {
            bail!(
                "第 {} 页 HMAC-SHA512 校验失败（源库可能正在写入或文件损坏）",
                pgno
            );
        }

        decrypt_page_into(enc_key, src, pgno as u32, dst)?;
    }
    Ok(())
}

/// Read the logical database page count from a decrypted SQLite page 1 header
/// when `file_change_counter` (`[24..28]`) matches `version_valid_for` (`[92..96]`).
pub(crate) fn parse_logical_page_count(page1: &[u8]) -> Option<usize> {
    if page1.len() < 96 || &page1[..16] != SQLITE_HDR {
        return None;
    }
    let change_counter = u32::from_be_bytes(page1[24..28].try_into().ok()?);
    let version_valid_for = u32::from_be_bytes(page1[92..96].try_into().ok()?);
    let db_size = u32::from_be_bytes(page1[28..32].try_into().ok()?);
    if db_size > 0 && change_counter == version_valid_for {
        Some(db_size as usize)
    } else {
        None
    }
}

fn read_page(
    input: &mut impl Read,
    page_buf: &mut [u8],
    bytes_remaining: usize,
) -> std::io::Result<usize> {
    let expected = bytes_remaining.min(PAGE_SZ);
    input.read_exact(&mut page_buf[..expected])?;
    if expected < PAGE_SZ {
        page_buf[expected..].fill(0);
    }
    Ok(expected)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cbc::cipher::BlockEncryptMut;
    use std::io::{self, Read};

    struct ChunkedReader {
        chunks: Vec<Vec<u8>>,
        chunk_idx: usize,
        offset: usize,
    }

    impl ChunkedReader {
        fn new(chunks: Vec<Vec<u8>>) -> Self {
            Self {
                chunks,
                chunk_idx: 0,
                offset: 0,
            }
        }
    }

    impl Read for ChunkedReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.chunk_idx >= self.chunks.len() {
                return Ok(0);
            }
            let chunk = &self.chunks[self.chunk_idx];
            let remaining = &chunk[self.offset..];
            let n = remaining.len().min(buf.len());
            buf[..n].copy_from_slice(&remaining[..n]);
            self.offset += n;
            if self.offset == chunk.len() {
                self.chunk_idx += 1;
                self.offset = 0;
            }
            Ok(n)
        }
    }

    fn encrypt_sqlcipher_page(
        enc_key: &[u8; 32],
        mac_key: &[u8; 32],
        salt: &[u8; 16],
        plain: &[u8; PAGE_SZ],
        pgno: u32,
    ) -> [u8; PAGE_SZ] {
        let iv = [pgno as u8; 16];
        let start = if pgno == 1 { SALT_SZ } else { 0 };
        let content_end = PAGE_SZ - RESERVE_SZ;
        let mut blocks: Vec<Block> = plain[start..content_end]
            .chunks_exact(16)
            .map(Block::clone_from_slice)
            .collect();
        cbc::Encryptor::<Aes256>::new(enc_key.into(), (&iv).into()).encrypt_blocks_mut(&mut blocks);

        let mut out = [0u8; PAGE_SZ];
        if pgno == 1 {
            out[..SALT_SZ].copy_from_slice(salt);
        }
        for (dst, blk) in out[start..content_end].chunks_exact_mut(16).zip(blocks.iter()) {
            dst.copy_from_slice(blk);
        }
        out[content_end..content_end + IV_SZ].copy_from_slice(&iv);
        let mut mac = HmacSha512::new_from_slice(mac_key).unwrap();
        mac.update(&out[start..content_end]);
        mac.update(&iv);
        mac.update(&pgno.to_le_bytes());
        let tag = mac.finalize().into_bytes();
        out[content_end + IV_SZ..].copy_from_slice(&tag);
        out
    }

    #[test]
    fn read_page_reads_across_short_chunks() {
        let mut reader = ChunkedReader::new(vec![vec![1; 32], vec![2; PAGE_SZ - 32]]);
        let mut page_buf = vec![0u8; PAGE_SZ];

        let n = read_page(&mut reader, &mut page_buf, PAGE_SZ).unwrap();

        assert_eq!(n, PAGE_SZ);
        assert_eq!(page_buf[0], 1);
        assert_eq!(page_buf[31], 1);
        assert_eq!(page_buf[32], 2);
        assert_eq!(page_buf[PAGE_SZ - 1], 2);
    }

    #[test]
    fn read_page_zero_pads_last_partial_page() {
        let mut reader = ChunkedReader::new(vec![vec![7; 8], vec![9; 4]]);
        let mut page_buf = vec![0u8; PAGE_SZ];

        let n = read_page(&mut reader, &mut page_buf, 12).unwrap();

        assert_eq!(n, 12);
        assert_eq!(&page_buf[..8], &[7; 8]);
        assert_eq!(&page_buf[8..12], &[9; 4]);
        assert!(page_buf[12..].iter().all(|&b| b == 0));
    }

    #[test]
    fn read_page_errors_on_early_eof() {
        let mut reader = ChunkedReader::new(vec![vec![1; 8]]);
        let mut page_buf = vec![0u8; PAGE_SZ];

        let err = read_page(&mut reader, &mut page_buf, 16).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn parse_logical_page_count_respects_change_counter_match() {
        let mut page = vec![0u8; PAGE_SZ];
        page[..16].copy_from_slice(super::SQLITE_HDR);
        page[24..28].copy_from_slice(&42u32.to_be_bytes());
        page[28..32].copy_from_slice(&128u32.to_be_bytes());
        page[92..96].copy_from_slice(&42u32.to_be_bytes());
        assert_eq!(super::parse_logical_page_count(&page), Some(128));

        // Stale header counter -> ignore db_size
        page[92..96].copy_from_slice(&41u32.to_be_bytes());
        assert_eq!(super::parse_logical_page_count(&page), None);
        assert_eq!(super::LOCK_BYTE_PAGE, 262_145);
    }

    #[test]
    fn full_decrypt_parallel_verifies_hmac_and_clears_wal_flag() {
        let dir = std::env::temp_dir().join(format!("wx-full-dec-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let src = dir.join("enc.db");
        let dst = dir.join("dec.db");

        let enc_key = [0x33u8; 32];
        let salt = [0x77u8; 16];
        let mac_key = derive_mac_key(&enc_key, &salt);

        let total_pages = 40usize; // > 32 to exercise multi-threaded worker path
        let mut raw_db = Vec::with_capacity(total_pages * PAGE_SZ);
        let mut plain_pages = Vec::with_capacity(total_pages);
        for p in 1..=total_pages {
            let mut plain = [0u8; PAGE_SZ];
            if p == 1 {
                plain[..16].copy_from_slice(SQLITE_HDR);
                plain[16..18].copy_from_slice(&(PAGE_SZ as u16).to_be_bytes());
                plain[18] = 2; // WAL write version
                plain[19] = 2; // WAL read version
                plain[20] = RESERVE_SZ as u8;
                plain[21..24].copy_from_slice(&[64, 32, 32]);
                plain[24..28].copy_from_slice(&5u32.to_be_bytes());
                plain[28..32].copy_from_slice(&(total_pages as u32).to_be_bytes());
                plain[92..96].copy_from_slice(&5u32.to_be_bytes());
            } else {
                for (j, b) in plain[..PAGE_SZ - RESERVE_SZ].iter_mut().enumerate() {
                    *b = ((p * 17 + j) % 251) as u8;
                }
            }
            let enc = encrypt_sqlcipher_page(&enc_key, &mac_key, &salt, &plain, p as u32);
            raw_db.extend_from_slice(&enc);
            plain_pages.push(plain);
        }

        std::fs::write(&src, &raw_db).unwrap();
        full_decrypt(&src, &dst, &enc_key).unwrap();
        let out = std::fs::read(&dst).unwrap();
        assert_eq!(out.len(), total_pages * PAGE_SZ);
        // Page 1 WAL flag flipped to rollback journal [1, 1]
        assert_eq!(&out[..16], SQLITE_HDR);
        assert_eq!(&out[18..20], &[1, 1]);
        // Page 37 payload matches verbatim
        assert_eq!(
            &out[36 * PAGE_SZ..36 * PAGE_SZ + PAGE_SZ - RESERVE_SZ],
            &plain_pages[36][..PAGE_SZ - RESERVE_SZ]
        );

        // Tamper page 2 -> must fail HMAC
        raw_db[PAGE_SZ + 10] ^= 0xFF;
        std::fs::write(&src, &raw_db).unwrap();
        let err = full_decrypt(&src, &dst, &enc_key).unwrap_err();
        assert!(err.to_string().contains("HMAC"), "unexpected err: {err}");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
