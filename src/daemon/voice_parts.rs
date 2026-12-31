use anyhow::{ensure, Result};
use rusqlite::{params, Connection};

/// Never fall back to another conversation or a reused local ID.
pub(super) fn lookup(conn: &Connection, chat: &str, id: i64, ts: i64) -> Result<Option<Vec<u8>>> {
    let mut columns = conn.prepare("PRAGMA table_info(VoiceInfo)")?;
    let names = columns
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<rusqlite::Result<std::collections::HashSet<_>>>()?;
    let has = |fields: &[&str]| fields.iter().all(|f| names.contains(*f));
    if !has(&["voice_data"]) {
        return Ok(None);
    }
    let filter = if has(&["chat_name_id", "local_id", "create_time"]) {
        if !conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name='Name2Id' COLLATE NOCASE)",
            [],
            |r| r.get::<_, bool>(0),
        )? {
            return Ok(None);
        }
        "chat_name_id IN (SELECT rowid FROM Name2Id WHERE user_name=?1) AND local_id=?2 AND create_time=?3"
    } else if has(&["user_name", "msgid", "msgtime"]) {
        "user_name=?1 AND msgid=?2 AND msgtime=?3"
    } else {
        return Ok(None);
    };
    let idx = if has(&["data_index"]) {
        "CAST(COALESCE(data_index,0) AS INTEGER)"
    } else {
        "0"
    };
    let mut stmt = conn.prepare(&format!(
        "SELECT {idx},voice_data FROM VoiceInfo WHERE {filter} ORDER BY 1"
    ))?;
    let mut rows = stmt.query(params![chat, id, ts])?;
    let mut bytes = Vec::new();
    let mut previous: Option<i64> = None;
    while let Some(row) = rows.next()? {
        let index: i64 = row.get(0)?;
        if let Some(prev) = previous {
            ensure!(
                prev.checked_add(1) == Some(index),
                "ambiguous or incomplete voice chunks"
            );
        } else {
            ensure!(matches!(index, 0 | 1), "invalid first voice chunk index");
        }
        previous = Some(index);
        let chunk: Vec<u8> = row.get(1)?;
        ensure!(!chunk.is_empty(), "empty voice chunk");
        bytes.extend(chunk);
    }
    Ok((!bytes.is_empty()).then_some(bytes))
}

#[test]
fn matches_chat_id_and_time_and_orders_chunks() {
    let c = Connection::open_in_memory().unwrap();
    c.execute_batch("CREATE TABLE Name2Id(user_name); INSERT INTO Name2Id VALUES('a'),('b');
        CREATE TABLE VoiceInfo(chat_name_id,local_id,create_time,data_index,voice_data);
        INSERT INTO VoiceInfo VALUES(1,2,3,1,x'02'),(1,2,3,0,x'01'),(2,2,3,0,x'03'),(1,2,4,0,x'04');").unwrap();
    assert_eq!(lookup(&c, "a", 2, 3).unwrap(), Some(vec![1, 2]));
    assert_eq!(lookup(&c, "c", 2, 3).unwrap(), None);
    c.execute_batch("INSERT INTO VoiceInfo VALUES(1,2,3,1,x'05')")
        .unwrap();
    assert!(lookup(&c, "a", 2, 3).is_err());
}

#[test]
fn legacy_voice_schema() {
    let c = Connection::open_in_memory().unwrap();
    c.execute_batch(
        "CREATE TABLE VoiceInfo(user_name,msgid,msgtime,voice_data);
        INSERT INTO VoiceInfo VALUES('a',2,3,x'01')",
    )
    .unwrap();
    assert_eq!(lookup(&c, "a", 2, 3).unwrap(), Some(vec![1]));
    assert_eq!(lookup(&c, "b", 2, 3).unwrap(), None);
}

#[test]
fn missing_and_empty_voice_chunks_fail() {
    let c = Connection::open_in_memory().unwrap();
    c.execute_batch("CREATE TABLE VoiceInfo(user_name,msgid,msgtime,data_index,voice_data);
        INSERT INTO VoiceInfo VALUES('a',2,3,7,x'01'),('a',3,3,0,x''),
        ('a',4,3,0,x'01'),('a',4,3,2,x'03')").unwrap();
    for id in 2..=4 {
        assert!(lookup(&c, "a", id, 3).is_err());
    }
}
