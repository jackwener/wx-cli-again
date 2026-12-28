//! 用 SQLCipher 只读打开微信数据库（零副作用不变式）。
//!
//! 安全边界（绝不触碰微信源目录）：
//! - 若源库存在同级 `-wal` 文件，**拒绝直接对源库执行 SQLite/SQLCipher 打开**
//!   （SQLite 在 WAL 模式下哪怕 `READ_ONLY` 也可能建/改 `-shm`，曾导致微信判库损坏）；
//!   调用方（`DbCache::open_query_conn`）会自动退回纯只读拷贝/解密缓存路径。
//! - 无 `-wal` 时，一律通过 SQLite URI `file:<path>?mode=ro&immutable=1` 打开：
//!   SQLite 保证不创建 `-wal`/`-shm`、不加锁、不写源目录。
//! - 若源文件本身已是明文 SQLite（`SQLite format 3\0`），直接只读打开，无需密钥。

use anyhow::{bail, Context, Result};
use rusqlite::{Connection, OpenFlags};
use std::path::{Path, PathBuf};

use super::SQLITE_HDR;

/// 用 32-byte hex 密钥只读无副作用地打开加密（或明文）DB。
///
/// 成功后会探测 `sqlite_master` 校验可读性与密钥正确。
pub fn open_encrypted_readonly(path: &Path, key_hex: &str) -> Result<Connection> {
    if !path.exists() {
        bail!("数据库不存在: {}", path.display());
    }

    // 安全红线：源库存在活跃 -wal 时绝不直接 SQLite 打开，避免在微信源目录建/改 -shm。
    let wal_path = wal_path_for(path);
    if wal_path.exists() {
        bail!(
            "源库存在 -wal（{}），跳过在线直连以避免触碰微信目录，改走只读缓存",
            wal_path.display()
        );
    }

    let uri = sqlite_immutable_readonly_uri(path);
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_URI
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;

    // 透传支持明文 SQLite 数据库（如用户已自行解密的数据目录）
    if is_plaintext_sqlite(path) {
        let conn = Connection::open_with_flags(&uri, flags)
            .with_context(|| format!("打开明文 DB 失败: {}", path.display()))?;
        conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))
            .with_context(|| format!("明文 DB 校验失败: {}", path.display()))?;
        let _ = conn.execute_batch("PRAGMA query_only = ON");
        return Ok(conn);
    }

    if key_hex.len() != 64 || !key_hex.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("SQLCipher key 必须是 64 位 hex，实际 len={}", key_hex.len());
    }

    let conn = Connection::open_with_flags(&uri, flags)
        .with_context(|| format!("打开加密 DB 失败: {}", path.display()))?;

    // Prefer raw key only (matches our page-AES keys). Fall back to key||salt
    // for SQLCipher builds that expect the salt-suffixed form.
    let key_only = format!("x'{}'", key_hex.to_lowercase());
    if try_apply_key(&conn, &key_only).is_ok() {
        let _ = conn.execute_batch("PRAGMA query_only = ON");
        return Ok(conn);
    }

    let salt_hex = read_salt_hex(path).unwrap_or_default();
    if salt_hex.len() == 32 {
        let key_salt = format!("x'{}{}'", key_hex.to_lowercase(), salt_hex);
        try_apply_key(&conn, &key_salt)
            .with_context(|| format!("SQLCipher 密钥不匹配: {}", path.display()))?;
    } else {
        bail!("SQLCipher 密钥不匹配: {}", path.display());
    }

    let _ = conn.execute_batch("PRAGMA query_only = ON");
    Ok(conn)
}

/// 探测文件头是否为明文 `SQLite format 3\0`。
pub fn is_plaintext_sqlite(path: &Path) -> bool {
    let mut buf = [0u8; 16];
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    use std::io::Read;
    f.read_exact(&mut buf).is_ok() && buf == SQLITE_HDR
}

/// 构造 `file:<path>?mode=ro&immutable=1` URI（兼容 Windows 盘符与 `#`/`?`/`%`/CJK 路径）。
pub(crate) fn sqlite_immutable_readonly_uri(path: &Path) -> String {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let raw = abs.to_string_lossy();
    // 去掉 Windows 扩展路径前缀 \\?\，统一斜杠为 /
    let stripped = raw
        .strip_prefix(r"\\?\")
        .unwrap_or(&raw)
        .replace('\\', "/");

    let mut encoded = String::with_capacity(stripped.len() + 32);
    encoded.push_str("file:");
    if !stripped.starts_with('/') {
        // Windows 盘符路径 C:/... → file:///C:/...
        encoded.push_str("///");
    } else {
        // Unix 绝对路径 /tmp/... → file:///tmp/...
        encoded.push_str("//");
    }
    for byte in stripped.as_bytes() {
        match *byte {
            b'?' => encoded.push_str("%3F"),
            b'#' => encoded.push_str("%23"),
            b'%' => encoded.push_str("%25"),
            b' ' => encoded.push_str("%20"),
            _ if *byte < 0x20 || *byte == 0x7F => {
                encoded.push_str(&format!("%{:02X}", byte));
            }
            other => encoded.push(other as char),
        }
    }
    encoded.push_str("?mode=ro&immutable=1");
    encoded
}

fn wal_path_for(db_path: &Path) -> PathBuf {
    let mut name = db_path.file_name().unwrap_or_default().to_os_string();
    name.push("-wal");
    db_path.with_file_name(name)
}

fn try_apply_key(conn: &Connection, keyspec: &str) -> Result<()> {
    let bytes = keyspec.as_bytes();
    // SAFETY: sqlite3_key is provided by SQLCipher; keyspec is a valid UTF-8 buffer
    // owned by us for the duration of the call.
    let rc = unsafe {
        rusqlite::ffi::sqlite3_key(
            conn.handle(),
            bytes.as_ptr() as *const std::ffi::c_void,
            bytes.len() as i32,
        )
    };
    if rc != 0 {
        bail!("sqlite3_key rc={}", rc);
    }
    // Probe: wrong key → SQLITE_NOTADB / error on first read
    conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))
        .context("incorrect key or not SQLCipher DB")?;
    Ok(())
}

fn read_salt_hex(path: &Path) -> Option<String> {
    let mut buf = [0u8; 16];
    let mut f = std::fs::File::open(path).ok()?;
    use std::io::Read;
    f.read_exact(&mut buf).ok()?;
    Some(buf.iter().map(|b| format!("{:02x}", b)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_key_len_on_non_plaintext_db() {
        let dir = std::env::temp_dir().join(format!("wx-sqlcipher-badkey-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let db = dir.join("enc.db");
        std::fs::write(&db, vec![0xAAu8; 4096]).unwrap();
        let err = open_encrypted_readonly(&db, "abcd").unwrap_err();
        assert!(err.to_string().contains("64"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_direct_open_when_wal_sidecar_exists() {
        let dir = std::env::temp_dir().join(format!("wx-sqlcipher-wal-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let db = dir.join("live.db");
        let wal = dir.join("live.db-wal");
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch("CREATE TABLE t(x INT);").unwrap();
        drop(conn);
        std::fs::write(&wal, vec![0u8; 64]).unwrap();

        let err = open_encrypted_readonly(&db, &"0".repeat(64)).unwrap_err();
        assert!(err.to_string().contains("-wal"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn opens_plaintext_sqlite_readonly_without_creating_sidecars() {
        let dir = std::env::temp_dir().join(format!("wx-sqlcipher-plain-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let db = dir.join("a#b?c 1.db");
        let conn = Connection::open(&db).unwrap();
        conn.execute_batch("CREATE TABLE t(x TEXT); INSERT INTO t VALUES ('ok');")
            .unwrap();
        drop(conn);

        let ro = open_encrypted_readonly(&db, "").unwrap();
        let val: String = ro.query_row("SELECT x FROM t", [], |r| r.get(0)).unwrap();
        assert_eq!(val, "ok");
        assert!(!dir.join("a#b?c 1.db-wal").exists());
        assert!(!dir.join("a#b?c 1.db-shm").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn encodes_special_chars_and_windows_drive_in_sqlite_uri() {
        let uri = sqlite_immutable_readonly_uri(Path::new("/tmp/a#b?c%20 d.db"));
        assert_eq!(
            uri,
            "file:///tmp/a%23b%3Fc%2520%20d.db?mode=ro&immutable=1"
        );
    }
}
