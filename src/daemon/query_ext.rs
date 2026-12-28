//! Extended daemon queries: contact labels, common groups / introducers,
//! group announcements, surrounding message context, revoked message audit,
//! recursive forwarded record expansion, and fast batched history for analytics.

use anyhow::{Context, Result};
use rusqlite::Connection;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

use super::cache::DbCache;
use super::query::{
    add_sender_identity, appmsg_type_code, appmsg_url_for_message, attach_type_fields,
    chat_type_of, decompress_message, find_msg_shards, fmt_content, fmt_time, fmt_type,
    get_content_bytes, load_group_nicknames, load_id2u, q_sessions, resolve_chat_strict,
    resolve_message_sender, sender_label, sender_username, type_code, type_id, Names,
};

/// Decode a protobuf varint starting at `offset`.
fn read_varint(buf: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while pos < buf.len() && shift < 64 {
        let b = buf[pos];
        pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Some((val, pos));
        }
        shift += 7;
    }
    None
}

/// Parse `contact.extra_buffer` protobuf for:
/// - field 4 (LEN): WeChat signature
/// - field 30 (LEN): comma-separated label IDs (e.g. `"1,3,5"`)
pub fn parse_contact_extra_buffer(buf: &[u8]) -> (Vec<i64>, String) {
    let mut labels = Vec::new();
    let mut signature = String::new();
    let mut pos = 0usize;

    while pos < buf.len() {
        let Some((tag, next)) = read_varint(buf, pos) else {
            break;
        };
        pos = next;
        let field_num = tag >> 3;
        let wire_type = tag & 0x7;
        match wire_type {
            0 => {
                let Some((_, next_pos)) = read_varint(buf, pos) else {
                    break;
                };
                pos = next_pos;
            }
            1 => {
                if pos + 8 > buf.len() {
                    break;
                }
                pos += 8;
            }
            2 => {
                let Some((len, next_pos)) = read_varint(buf, pos) else {
                    break;
                };
                let len = len as usize;
                if next_pos.saturating_add(len) > buf.len() {
                    break;
                }
                let slice = &buf[next_pos..next_pos + len];
                pos = next_pos + len;
                if field_num == 4 {
                    if let Ok(s) = std::str::from_utf8(slice) {
                        let trimmed = s.trim();
                        if !trimmed.is_empty() && signature.is_empty() {
                            signature = trimmed.to_string();
                        }
                    }
                } else if field_num == 30 {
                    if let Ok(s) = std::str::from_utf8(slice) {
                        for part in s.split(',') {
                            if let Ok(id) = part.trim().parse::<i64>() {
                                if !labels.contains(&id) {
                                    labels.push(id);
                                }
                            }
                        }
                    }
                }
            }
            5 => {
                if pos + 4 > buf.len() {
                    break;
                }
                pos += 4;
            }
            _ => break,
        }
    }

    (labels, signature)
}

/// Infer the account owner's `wxid` from `<wxchat_base>` directory name (stripping trailing `_xxxx` suffix if present).
pub fn infer_owner_wxid(db: &DbCache, names: &Names) -> String {
    if let Some(dir_name) = db
        .db_dir()
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
    {
        if names.map.contains_key(dir_name) {
            return dir_name.to_string();
        }
        // WeChat 4.x folder names look like `wxid_abc123_4d2f` -> strip trailing `_<4 hex>`
        if let Some((prefix, suffix)) = dir_name.rsplit_once('_') {
            if suffix.len() == 4
                && suffix.chars().all(|c| c.is_ascii_hexdigit())
                && !prefix.is_empty()
            {
                return prefix.to_string();
            }
        }
        if !dir_name.is_empty() && dir_name != "db_storage" {
            return dir_name.to_string();
        }
    }
    String::new()
}

/// Load contact label dictionary (`label_id -> label_name`) and per-contact metadata (`labels`, `signature`).
fn load_contact_labels_and_meta(
    conn: &Connection,
) -> (
    HashMap<i64, String>,
    HashMap<String, (Vec<i64>, String)>,
) {
    let mut label_names: HashMap<i64, String> = HashMap::new();
    for sql in [
        "SELECT label_id_, label_name_ FROM contact_label",
        "SELECT label_id, label_name FROM contact_label",
        "SELECT id, name FROM contact_label",
    ] {
        if let Ok(mut stmt) = conn.prepare(sql) {
            if let Ok(rows) = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1).unwrap_or_default(),
                ))
            }) {
                for (id, name) in rows.flatten() {
                    if !name.is_empty() {
                        label_names.insert(id, name);
                    }
                }
                break;
            }
        }
    }

    let mut per_contact: HashMap<String, (Vec<i64>, String)> = HashMap::new();
    if let Ok(mut stmt) = conn.prepare("SELECT username, extra_buffer FROM contact") {
        if let Ok(rows) = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<Vec<u8>>>(1).unwrap_or(None),
            ))
        }) {
            for (uname, buf_opt) in rows.flatten() {
                if let Some(buf) = buf_opt {
                    let parsed = parse_contact_extra_buffer(&buf);
                    if !parsed.0.is_empty() || !parsed.1.is_empty() {
                        per_contact.insert(uname, parsed);
                    }
                }
            }
        }
    }

    (label_names, per_contact)
}

/// `wx labels`: list WeChat contact labels with member counts and sample members.
pub async fn q_labels(db: &DbCache, names: &Names) -> Result<Value> {
    let Some(contact_p) = db.get("contact/contact.db").await? else {
        anyhow::bail!("无法解密 contact/contact.db");
    };
    let names_map = names.map.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<Value> {
        let conn = Connection::open(&contact_p)?;
        let (label_names, per_contact) = load_contact_labels_and_meta(&conn);

        let mut members_by_label: HashMap<i64, Vec<Value>> = HashMap::new();
        for (uname, (lids, _sig)) in &per_contact {
            let disp = names_map
                .get(uname)
                .cloned()
                .unwrap_or_else(|| uname.clone());
            for lid in lids {
                members_by_label.entry(*lid).or_default().push(json!({
                    "username": uname,
                    "display": disp,
                }));
            }
        }

        let mut all_ids: HashSet<i64> = label_names.keys().copied().collect();
        all_ids.extend(members_by_label.keys().copied());
        let mut sorted_ids: Vec<i64> = all_ids.into_iter().collect();
        sorted_ids.sort();

        let mut labels = Vec::new();
        for id in sorted_ids {
            let name = label_names
                .get(&id)
                .cloned()
                .unwrap_or_else(|| format!("label_{}", id));
            let mut members = members_by_label.remove(&id).unwrap_or_default();
            members.sort_by(|a, b| {
                a["display"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(b["display"].as_str().unwrap_or(""))
            });
            labels.push(json!({
                "label_id": id,
                "name": name,
                "count": members.len(),
                "members": members,
            }));
        }
        labels.sort_by(|a, b| {
            b["count"]
                .as_u64()
                .unwrap_or(0)
                .cmp(&a["count"].as_u64().unwrap_or(0))
                .then_with(|| {
                    a["name"]
                        .as_str()
                        .unwrap_or("")
                        .cmp(b["name"].as_str().unwrap_or(""))
                })
        });

        Ok(json!({
            "count": labels.len(),
            "labels": labels,
        }))
    })
    .await??;

    Ok(result)
}

/// Enhanced contacts query supporting optional `--label` filter and enriching `labels` + `signature`.
pub async fn q_contacts_filtered(
    db: &DbCache,
    names: &Names,
    query: Option<&str>,
    label: Option<&str>,
    limit: usize,
) -> Result<Value> {
    let contact_p = db.get("contact/contact.db").await.ok().flatten();
    let (label_names, per_contact) = if let Some(p) = contact_p {
        tokio::task::spawn_blocking(move || {
            Connection::open(&p)
                .map(|c| load_contact_labels_and_meta(&c))
                .unwrap_or_default()
        })
        .await
        .unwrap_or_default()
    } else {
        (HashMap::new(), HashMap::new())
    };

    let label_filter = label.map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());

    let mut contacts: Vec<Value> = names
        .map
        .iter()
        .filter(|(u, _)| chat_type_of(u, names) == "private")
        .filter_map(|(u, d)| {
            let (lids, sig) = per_contact
                .get(u)
                .cloned()
                .unwrap_or_else(|| (Vec::new(), String::new()));
            let lnames: Vec<String> = lids
                .iter()
                .map(|id| {
                    label_names
                        .get(id)
                        .cloned()
                        .unwrap_or_else(|| id.to_string())
                })
                .collect();

            if let Some(ref lf) = label_filter {
                let matched = lnames.iter().any(|n| n.to_lowercase().contains(lf))
                    || lids.iter().any(|id| id.to_string() == *lf);
                if !matched {
                    return None;
                }
            }

            let mut row = json!({
                "username": u,
                "display": d,
            });
            if !lnames.is_empty() {
                row["labels"] = json!(lnames);
            }
            if !sig.is_empty() {
                row["signature"] = json!(sig);
            }
            Some(row)
        })
        .collect();

    if let Some(q) = query {
        let low = q.to_lowercase();
        contacts.retain(|c| {
            c["display"]
                .as_str()
                .map(|s| s.to_lowercase().contains(&low))
                .unwrap_or(false)
                || c["username"]
                    .as_str()
                    .map(|s| s.to_lowercase().contains(&low))
                    .unwrap_or(false)
                || c["signature"]
                    .as_str()
                    .map(|s| s.to_lowercase().contains(&low))
                    .unwrap_or(false)
        });
    }

    contacts.sort_by(|a, b| {
        a["display"]
            .as_str()
            .unwrap_or("")
            .cmp(b["display"].as_str().unwrap_or(""))
    });

    let total = contacts.len();
    contacts.truncate(limit);
    let count = contacts.len();
    Ok(json!({
        "contacts": contacts,
        "count": count,
        "total": total,
        "has_more": total > count,
    }))
}

/// `wx common-groups`: exact wxid membership intersection across `chatroom_member` + optional introducer ranking.
pub async fn q_common_groups(
    db: &DbCache,
    names: &Names,
    chats: Vec<String>,
    intro_for: Option<String>,
) -> Result<Value> {
    let Some(contact_p) = db.get("contact/contact.db").await? else {
        anyhow::bail!("无法解密 contact/contact.db");
    };
    let owner_wxid = infer_owner_wxid(db, names);

    // Resolve target usernames
    let mut target_users: Vec<(String, String)> = Vec::new();
    for c in &chats {
        let u = resolve_chat_strict(db, names, c, false).await?;
        target_users.push((u.clone(), names.display(&u)));
    }
    let intro_target = if let Some(ref target) = intro_for {
        let u = resolve_chat_strict(db, names, target, false).await?;
        Some((u.clone(), names.display(&u)))
    } else {
        None
    };

    if target_users.is_empty() && intro_target.is_none() {
        anyhow::bail!("请至少指定 1 个联系人，或使用 --intro <联系人>");
    }

    let names_map = names.map.clone();
    tokio::task::spawn_blocking(move || -> Result<Value> {
        let conn = Connection::open(&contact_p)?;
        let (room_members, room_names) = load_all_chatroom_members(&conn, &names_map)?;

        // Mode 1: introducer ranking for a target person
        if let Some((ref tgt_u, ref tgt_disp)) = intro_target {
            let mut shared_groups: Vec<(String, String, usize)> = Vec::new();
            let mut intro_counts: HashMap<String, Vec<String>> = HashMap::new();

            for (room_u, members) in &room_members {
                if !members.contains(tgt_u) {
                    continue;
                }
                let rname = room_names
                    .get(room_u)
                    .cloned()
                    .unwrap_or_else(|| room_u.clone());
                shared_groups.push((room_u.clone(), rname.clone(), members.len()));
                for m in members {
                    if m == tgt_u || (!owner_wxid.is_empty() && m == &owner_wxid) {
                        continue;
                    }
                    // Prefer real contacts with known names
                    if names_map.contains_key(m) && !m.contains("@chatroom") {
                        intro_counts.entry(m.clone()).or_default().push(rname.clone());
                    }
                }
            }

            let mut introducers: Vec<Value> = intro_counts
                .into_iter()
                .map(|(u, mut groups)| {
                    groups.sort();
                    groups.dedup();
                    json!({
                        "username": u,
                        "display": names_map.get(&u).cloned().unwrap_or_else(|| u.clone()),
                        "shared_group_count": groups.len(),
                        "groups": groups,
                    })
                })
                .collect();
            introducers.sort_by(|a, b| {
                b["shared_group_count"]
                    .as_u64()
                    .unwrap_or(0)
                    .cmp(&a["shared_group_count"].as_u64().unwrap_or(0))
                    .then_with(|| {
                        a["display"]
                            .as_str()
                            .unwrap_or("")
                            .cmp(b["display"].as_str().unwrap_or(""))
                    })
            });
            introducers.truncate(30);

            shared_groups.sort_by_key(|g| std::cmp::Reverse(g.2));
            let groups_json: Vec<Value> = shared_groups
                .into_iter()
                .map(|(u, name, sz)| {
                    json!({ "username": u, "chat": name, "member_count": sz })
                })
                .collect();

            return Ok(json!({
                "mode": "intro",
                "target": { "username": tgt_u, "display": tgt_disp },
                "target_groups_count": groups_json.len(),
                "target_groups": groups_json,
                "introducers": introducers,
            }));
        }

        // Mode 2: exact wxid intersection across all specified contacts
        let mut common: Vec<Value> = Vec::new();
        for (room_u, members) in &room_members {
            if target_users.iter().all(|(u, _)| members.contains(u)) {
                let rname = room_names
                    .get(room_u)
                    .cloned()
                    .unwrap_or_else(|| room_u.clone());
                common.push(json!({
                    "username": room_u,
                    "chat": rname,
                    "member_count": members.len(),
                }));
            }
        }
        common.sort_by(|a, b| {
            b["member_count"]
                .as_u64()
                .unwrap_or(0)
                .cmp(&a["member_count"].as_u64().unwrap_or(0))
                .then_with(|| {
                    a["chat"]
                        .as_str()
                        .unwrap_or("")
                        .cmp(b["chat"].as_str().unwrap_or(""))
                })
        });

        let queried: Vec<Value> = target_users
            .into_iter()
            .map(|(u, d)| json!({ "username": u, "display": d }))
            .collect();

        Ok(json!({
            "mode": "common_groups",
            "contacts": queried,
            "count": common.len(),
            "groups": common,
        }))
    })
    .await?
}

fn load_all_chatroom_members(
    conn: &Connection,
    names_map: &HashMap<String, String>,
) -> Result<(HashMap<String, HashSet<String>>, HashMap<String, String>)> {
    let mut room_id_to_uname: HashMap<i64, String> = HashMap::new();
    for sql in [
        "SELECT id, username FROM chat_room",
        "SELECT id, chat_room_name FROM chat_room",
        "SELECT id, name FROM chat_room",
    ] {
        if let Ok(mut stmt) = conn.prepare(sql) {
            if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))) {
                for (id, u) in rows.flatten() {
                    if !u.is_empty() {
                        room_id_to_uname.insert(id, u);
                    }
                }
                break;
            }
        }
    }

    let mut room_members: HashMap<String, HashSet<String>> = HashMap::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT cm.room_id, c.username
         FROM chatroom_member cm
         JOIN contact c ON c.id = cm.member_id",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))) {
            for (rid, member_u) in rows.flatten() {
                if let Some(room_u) = room_id_to_uname.get(&rid) {
                    room_members
                        .entry(room_u.clone())
                        .or_default()
                        .insert(member_u);
                }
            }
        }
    }

    let mut room_names: HashMap<String, String> = HashMap::new();
    for room_u in room_members.keys() {
        let disp = names_map
            .get(room_u)
            .cloned()
            .unwrap_or_else(|| room_u.clone());
        room_names.insert(room_u.clone(), disp);
    }
    Ok((room_members, room_names))
}

/// `wx announcements`: read group announcements from `contact.db:chat_room_info_detail`.
pub async fn q_announcements(
    db: &DbCache,
    names: &Names,
    chat: Option<String>,
    limit: usize,
) -> Result<Value> {
    let Some(contact_p) = db.get("contact/contact.db").await? else {
        anyhow::bail!("无法解密 contact/contact.db");
    };
    let filter_uname = match chat.as_deref() {
        Some(c) => Some(resolve_chat_strict(db, names, c, false).await?),
        None => None,
    };
    let names_map = names.map.clone();

    tokio::task::spawn_blocking(move || -> Result<Value> {
        let conn = Connection::open(&contact_p)?;
        let mut rows_out: Vec<Value> = Vec::new();

        for sql in [
            "SELECT username_, announcement_, announcement_editor_, announcement_publish_time_
             FROM chat_room_info_detail
             WHERE announcement_ IS NOT NULL AND announcement_ != ''
             ORDER BY announcement_publish_time_ DESC",
            "SELECT username, announcement, announcement_editor, announcement_publish_time
             FROM chat_room_info_detail
             WHERE announcement IS NOT NULL AND announcement != ''
             ORDER BY announcement_publish_time DESC",
        ] {
            if let Ok(mut stmt) = conn.prepare(sql) {
                if let Ok(rows) = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0).unwrap_or_default(),
                        r.get::<_, String>(1).unwrap_or_default(),
                        r.get::<_, String>(2).unwrap_or_default(),
                        r.get::<_, i64>(3).unwrap_or(0),
                    ))
                }) {
                    for (room_u, text, editor, ts) in rows.flatten() {
                        if let Some(ref want) = filter_uname {
                            if &room_u != want {
                                continue;
                            }
                        }
                        let trimmed = text.trim();
                        if trimmed.is_empty() {
                            continue;
                        }
                        let chat_disp = names_map
                            .get(&room_u)
                            .cloned()
                            .unwrap_or_else(|| room_u.clone());
                        let editor_disp = if editor.is_empty() {
                            String::new()
                        } else {
                            names_map
                                .get(&editor)
                                .cloned()
                                .unwrap_or_else(|| editor.clone())
                        };
                        rows_out.push(json!({
                            "chat": chat_disp,
                            "username": room_u,
                            "announcement": trimmed,
                            "editor": editor_disp,
                            "editor_username": editor,
                            "timestamp": ts,
                            "time": if ts > 0 { fmt_time(ts, "%Y-%m-%d %H:%M") } else { String::new() },
                        }));
                        if rows_out.len() >= limit {
                            break;
                        }
                    }
                    break;
                }
            }
        }

        Ok(json!({
            "count": rows_out.len(),
            "announcements": rows_out,
        }))
    })
    .await?
}

/// `wx context`: fetch surrounding messages (`before` + anchor + `after`) around a `local_id` or `timestamp`.
pub async fn q_context(
    db: &DbCache,
    names: &Names,
    chat: &str,
    local_id: Option<i64>,
    timestamp: Option<i64>,
    before: usize,
    after: usize,
) -> Result<Value> {
    if local_id.is_none() && timestamp.is_none() {
        anyhow::bail!("请提供 --local-id 或 --timestamp");
    }
    let username = resolve_chat_strict(db, names, chat, true).await?;
    let display = names.display(&username);
    let is_group = chat_type_of(&username, names) == "group";
    let (shards, _) = find_msg_shards(db, names, &username, None, None).await?;
    if shards.is_empty() {
        anyhow::bail!("找不到 {} 的消息分片", display);
    }

    // 1. Resolve anchor timestamp if only local_id is given
    let anchor_ts = if let Some(ts) = timestamp {
        ts
    } else {
        let want_id = local_id.unwrap();
        let mut found_ts: Option<i64> = None;
        for shard in &shards {
            let Some((conn, _)) = db.open_query_conn(&shard.rel_key).await? else {
                continue;
            };
            let tname = shard.table.clone();
            let ts_opt: Option<i64> = tokio::task::spawn_blocking(move || {
                conn.query_row(
                    &format!("SELECT create_time FROM [{}] WHERE local_id = ?1 ORDER BY create_time DESC LIMIT 1", tname),
                    [want_id],
                    |r| r.get(0),
                )
                .ok()
            })
            .await?;
            if let Some(ts) = ts_opt {
                found_ts = Some(ts);
                break;
            }
        }
        found_ts.with_context(|| format!("在 '{}' 中找不到 local_id={}", display, want_id))?
    };

    let group_nicknames = if is_group {
        load_group_nicknames(db, &username)
            .await
            .unwrap_or_default()
    } else {
        HashMap::new()
    };

    let mut before_rows: Vec<(i64, i64, Value)> = Vec::new();
    let mut after_rows: Vec<(i64, i64, Value)> = Vec::new();

    for shard in &shards {
        let Some((conn, _)) = db.open_query_conn(&shard.rel_key).await? else {
            continue;
        };
        let tname = shard.table.clone();
        let uname = username.clone();
        let names_map = names.map.clone();
        let gnick = group_nicknames.clone();
        let cap_b = before.saturating_add(5) as i64;
        let cap_a = after.saturating_add(5) as i64;

        let (b_part, a_part) = tokio::task::spawn_blocking(move || -> Result<(Vec<(i64, i64, Value)>, Vec<(i64, i64, Value)>)> {
            let id2u = load_id2u(&conn);
            let fetch = |sql: &str, lim: i64| -> Result<Vec<(i64, i64, Value)>> {
                let mut stmt = conn.prepare(sql)?;
                let rows = stmt
                    .query_map(rusqlite::params![anchor_ts, lim], |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, i64>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, i64>(3)?,
                            get_content_bytes(row, 4),
                            row.get::<_, i64>(5).unwrap_or(0),
                        ))
                    })?
                    .filter_map(|r| r.ok())
                    .map(|(lid, ltype, ts, rsid, bytes, ct)| {
                        let content = decompress_message(&bytes, ct);
                        let s_uname = sender_username(rsid, &content, is_group, &uname, &id2u);
                        let sender = sender_label(rsid, &content, is_group, &uname, &id2u, &names_map, &gnick);
                        let text = fmt_content(lid, ltype, &content, is_group);
                        let mut m = json!({
                            "timestamp": ts,
                            "time": fmt_time(ts, "%Y-%m-%d %H:%M"),
                            "sender": sender,
                            "content": text,
                            "type": fmt_type(ltype),
                            "local_id": lid,
                        });
                        attach_type_fields(&mut m, ltype, &content);
                        add_sender_identity(&mut m, is_group, &s_uname, &names_map, &gnick);
                        if let Some(u) = appmsg_url_for_message(ltype, &content) {
                            m["url"] = Value::String(u);
                        }
                        (ts, lid, m)
                    })
                    .collect();
                Ok(rows)
            };

            let b = fetch(
                &format!(
                    "SELECT local_id, local_type, create_time, real_sender_id, message_content, WCDB_CT_message_content
                     FROM [{}] WHERE create_time <= ?1 ORDER BY create_time DESC, local_id DESC LIMIT ?2",
                    tname
                ),
                cap_b,
            )?;
            let a = fetch(
                &format!(
                    "SELECT local_id, local_type, create_time, real_sender_id, message_content, WCDB_CT_message_content
                     FROM [{}] WHERE create_time > ?1 ORDER BY create_time ASC, local_id ASC LIMIT ?2",
                    tname
                ),
                cap_a,
            )?;
            Ok((b, a))
        })
        .await??;

        before_rows.extend(b_part);
        after_rows.extend(a_part);
    }

    before_rows.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    before_rows.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
    before_rows.truncate(before.saturating_add(1));
    before_rows.reverse();

    after_rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    after_rows.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);
    after_rows.truncate(after);

    let mut combined: Vec<Value> = Vec::with_capacity(before_rows.len() + after_rows.len());
    let mut seen = HashSet::new();
    for (ts, lid, mut m) in before_rows.into_iter().chain(after_rows.into_iter()) {
        if seen.insert((ts, lid)) {
            let is_anchor = match local_id {
                Some(want) => lid == want && ts == anchor_ts,
                None => ts == anchor_ts,
            };
            if is_anchor {
                m["is_anchor"] = json!(true);
            }
            combined.push(m);
        }
    }

    Ok(json!({
        "chat": display,
        "username": username,
        "is_group": is_group,
        "anchor_timestamp": anchor_ts,
        "anchor_local_id": local_id,
        "count": combined.len(),
        "messages": combined,
    }))
}

/// `wx revoked`: audit revoked messages across one chat or recent active chats.
pub async fn q_revoked(
    db: &DbCache,
    names: &Names,
    chat: Option<String>,
    since: Option<i64>,
    until: Option<i64>,
    limit: usize,
) -> Result<Value> {
    let target_chats: Vec<String> = if let Some(c) = chat {
        let u = resolve_chat_strict(db, names, &c, true).await?;
        vec![u]
    } else {
        let sess = q_sessions(db, names, 60, false, false).await?;
        sess["sessions"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|s| s["username"].as_str().map(|x| x.to_string()))
            .filter(|u| matches!(chat_type_of(u, names), "private" | "group"))
            .collect()
    };

    let mut events: Vec<Value> = Vec::new();
    for uname in target_chats {
        let display = names.display(&uname);
        let is_group = chat_type_of(&uname, names) == "group";
        let Ok((shards, _)) = find_msg_shards(db, names, &uname, since, until).await else {
            continue;
        };
        for shard in shards {
            let Ok(Some((conn, _))) = db.open_query_conn(&shard.rel_key).await else {
                continue;
            };
            let tname = shard.table.clone();
            let uname2 = uname.clone();
            let disp2 = display.clone();
            let rows = tokio::task::spawn_blocking(move || -> Vec<Value> {
                let mut clauses = vec!["((local_type & 4294967295) = 10002 OR ((local_type & 4294967295) = 10000 AND message_content LIKE '%撤回%'))".to_string()];
                let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();
                if let Some(s) = since {
                    clauses.push("create_time >= ?".into());
                    params.push(Box::new(s));
                }
                if let Some(u) = until {
                    clauses.push("create_time <= ?".into());
                    params.push(Box::new(u));
                }
                let sql = format!(
                    "SELECT local_id, local_type, create_time, message_content, WCDB_CT_message_content
                     FROM [{}] WHERE {} ORDER BY create_time DESC LIMIT 100",
                    tname,
                    clauses.join(" AND ")
                );
                let refs: Vec<&dyn rusqlite::types::ToSql> = params.iter().map(|p| p.as_ref()).collect();
                let Ok(mut stmt) = conn.prepare(&sql) else {
                    return Vec::new();
                };
                stmt.query_map(refs.as_slice(), |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        get_content_bytes(r, 3),
                        r.get::<_, i64>(4).unwrap_or(0),
                    ))
                })
                .ok()
                .map(|it| {
                    it.filter_map(|x| x.ok())
                        .map(|(lid, lt, ts, bytes, ct)| {
                            let raw = decompress_message(&bytes, ct);
                            let text = fmt_content(lid, lt, &raw, is_group);
                            let newmsgid = extract_xml_tag(&raw, "newmsgid").unwrap_or_default();
                            json!({
                                "chat": disp2,
                                "username": uname2,
                                "is_group": is_group,
                                "local_id": lid,
                                "timestamp": ts,
                                "time": fmt_time(ts, "%Y-%m-%d %H:%M"),
                                "type_code": type_code(lt),
                                "content": text,
                                "revoked_svr_id": newmsgid,
                            })
                        })
                        .collect()
                })
                .unwrap_or_default()
            })
            .await
            .unwrap_or_default();
            events.extend(rows);
        }
    }

    events.sort_by_key(|e| std::cmp::Reverse(e["timestamp"].as_i64().unwrap_or(0)));
    events.truncate(limit);
    Ok(json!({
        "count": events.len(),
        "revoked": events,
    }))
}

/// Single-roundtrip batched history fetch across multiple chats for deterministic analytics
/// (`digest`, `links`, `relations`, `extras`, `report`, `style`, `kb`).
#[allow(clippy::too_many_arguments)]
pub async fn q_batch_history(
    db: &DbCache,
    names: &Names,
    chats: Option<Vec<String>>,
    chat_types: Option<Vec<String>>,
    since: Option<i64>,
    until: Option<i64>,
    max_chats: usize,
    per_chat_limit: usize,
) -> Result<Value> {
    let owner_wxid = infer_owner_wxid(db, names);
    let type_filter: Option<HashSet<String>> = chat_types
        .map(|v| v.into_iter().map(|s| s.to_lowercase()).collect())
        .filter(|s: &HashSet<String>| !s.is_empty());

    let mut targets: Vec<(String, i64, i64)> = Vec::new(); // (username, unread, last_ts)
    if let Some(chat_list) = chats {
        for c in chat_list {
            let u = resolve_chat_strict(db, names, &c, true).await?;
            targets.push((u, 0, 0));
        }
    } else {
        let sess = q_sessions(db, names, max_chats.saturating_mul(3).clamp(30, 300), false, false).await?;
        for s in sess["sessions"].as_array().cloned().unwrap_or_default() {
            let uname = s["username"].as_str().unwrap_or("").to_string();
            if uname.is_empty() {
                continue;
            }
            let ct = chat_type_of(&uname, names);
            if let Some(ref tf) = type_filter {
                if !tf.contains(ct) {
                    continue;
                }
            }
            let last_ts = s["timestamp"].as_i64().unwrap_or(0);
            if let Some(s0) = since {
                if last_ts > 0 && last_ts < s0 {
                    continue;
                }
            }
            let unread = s["unread"].as_i64().unwrap_or(0);
            targets.push((uname, unread, last_ts));
            if targets.len() >= max_chats {
                break;
            }
        }
    }

    let mut chat_datasets: Vec<Value> = Vec::with_capacity(targets.len());
    for (uname, unread, last_ts) in targets {
        let display = names.display(&uname);
        let ctype = chat_type_of(&uname, names);
        let is_group = ctype == "group";
        let Ok((shards, _)) = find_msg_shards(db, names, &uname, since, until).await else {
            continue;
        };
        if shards.is_empty() {
            continue;
        }
        let gnick = if is_group {
            load_group_nicknames(db, &uname).await.unwrap_or_default()
        } else {
            HashMap::new()
        };

        let mut msgs: Vec<Value> = Vec::new();
        for shard in &shards {
            let Ok(Some((conn, _))) = db.open_query_conn(&shard.rel_key).await else {
                continue;
            };
            let tname = shard.table.clone();
            let uname2 = uname.clone();
            let owner2 = owner_wxid.clone();
            let names_map = names.map.clone();
            let gnick2 = gnick.clone();
            let cap = per_chat_limit as i64;

            let part = tokio::task::spawn_blocking(move || -> Vec<Value> {
                let id2u = load_id2u(&conn);
                let mut clauses: Vec<String> = Vec::new();
                let mut params: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();
                if let Some(s) = since {
                    clauses.push("create_time >= ?".into());
                    params.push(Box::new(s));
                }
                if let Some(u) = until {
                    clauses.push("create_time <= ?".into());
                    params.push(Box::new(u));
                }
                let where_sql = if clauses.is_empty() {
                    String::new()
                } else {
                    format!("WHERE {}", clauses.join(" AND "))
                };
                let sql = format!(
                    "SELECT local_id, local_type, create_time, real_sender_id,
                            message_content, WCDB_CT_message_content
                     FROM [{}] {} ORDER BY create_time DESC LIMIT ?",
                    tname, where_sql
                );
                params.push(Box::new(cap));
                let refs: Vec<&dyn rusqlite::types::ToSql> = params.iter().map(|p| p.as_ref()).collect();
                let Ok(mut stmt) = conn.prepare(&sql) else {
                    return Vec::new();
                };
                stmt.query_map(refs.as_slice(), |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3).unwrap_or(0),
                        get_content_bytes(r, 4),
                        r.get::<_, i64>(5).unwrap_or(0),
                    ))
                })
                .ok()
                .map(|it| {
                    it.filter_map(|x| x.ok())
                        .map(|(lid, ltype, ts, rsid, bytes, ct)| {
                            let raw = decompress_message(&bytes, ct);
                            let s_uname = sender_username(rsid, &raw, is_group, &uname2, &id2u);
                            let sender = sender_label(rsid, &raw, is_group, &uname2, &id2u, &names_map, &gnick2);
                            let is_self = detect_is_self(is_group, &s_uname, &uname2, &owner2);
                            let text = fmt_content(lid, ltype, &raw, is_group);
                            let lo = type_code(ltype);
                            let at = if lo == 49 { appmsg_type_code(&raw) } else { None };
                            let mut row = json!({
                                "local_id": lid,
                                "timestamp": ts,
                                "time": fmt_time(ts, "%Y-%m-%d %H:%M"),
                                "sender": sender,
                                "sender_username": s_uname,
                                "is_self": is_self,
                                "type_code": lo,
                                "type_id": type_id(ltype),
                                "type": fmt_type(ltype),
                                "content": text,
                            });
                            if let Some(a) = at {
                                row["appmsg_type"] = json!(a);
                            }
                            if let Some(u) = appmsg_url_for_message(ltype, &raw) {
                                row["url"] = json!(u);
                            }
                            if let Some(extra) = extract_structured_extra(lo, at, &raw) {
                                row["extra"] = extra;
                            }
                            row
                        })
                        .collect()
                })
                .unwrap_or_default()
            })
            .await
            .unwrap_or_default();

            msgs.extend(part);
            if msgs.len() >= per_chat_limit {
                break;
            }
        }

        msgs.sort_by_key(|m| std::cmp::Reverse(m["timestamp"].as_i64().unwrap_or(0)));
        let total_fetched = msgs.len();
        msgs.truncate(per_chat_limit);
        msgs.reverse();

        chat_datasets.push(json!({
            "chat": display,
            "username": uname,
            "chat_type": ctype,
            "is_group": is_group,
            "unread": unread,
            "last_timestamp": last_ts,
            "total_fetched": total_fetched,
            "count": msgs.len(),
            "messages": msgs,
        }));
    }

    Ok(json!({
        "owner_wxid": owner_wxid,
        "chat_count": chat_datasets.len(),
        "chats": chat_datasets,
    }))
}

fn detect_is_self(is_group: bool, sender_uname: &str, chat_uname: &str, owner_wxid: &str) -> bool {
    if !owner_wxid.is_empty() && !sender_uname.is_empty() {
        if sender_uname == owner_wxid {
            return true;
        }
    }
    if !is_group {
        // In 1:1 chats, `sender_username()` only returns non-empty when `real_sender_id != chat_username` (i.e. self!)
        return !sender_uname.is_empty() && sender_uname != chat_uname;
    }
    false
}

/// Extract structured metadata for transfers/red-packets, files, mini-programs, stickers, and merged forwards.
pub fn extract_structured_extra(type_lo: i64, appmsg_type: Option<i64>, raw: &str) -> Option<Value> {
    if type_lo == 47 {
        let md5 = extract_xml_attr(raw, "md5")?;
        return Some(json!({ "kind": "sticker", "md5": md5 }));
    }
    if type_lo != 49 {
        return None;
    }
    match appmsg_type {
        Some(2000) => {
            // Transfer (转账)
            let transfer_id = extract_xml_tag(raw, "transferid").unwrap_or_default();
            let feedesc = extract_xml_tag(raw, "feedesc").unwrap_or_default();
            let paysubtype = extract_xml_tag(raw, "paysubtype")
                .and_then(|s| s.parse::<i64>().ok())
                .unwrap_or(0);
            let pay_memo = extract_xml_tag(raw, "pay_memo").unwrap_or_default();
            Some(json!({
                "kind": "transfer",
                "transfer_id": transfer_id,
                "amount_text": feedesc,
                "amount_yuan": parse_yuan_amount(&feedesc),
                "pay_subtype": paysubtype,
                "memo": pay_memo,
            }))
        }
        Some(2001) => {
            // Red packet (红包)
            let send_id = extract_xml_tag(raw, "sendid").unwrap_or_default();
            let title = extract_xml_tag(raw, "sendertitle")
                .or_else(|| extract_xml_tag(raw, "receivertitle"))
                .unwrap_or_default();
            Some(json!({
                "kind": "hongbao",
                "transfer_id": send_id,
                "title": title,
            }))
        }
        Some(6) => {
            // File attachment
            let title = extract_xml_tag(raw, "title").unwrap_or_default();
            let totallen = extract_xml_tag(raw, "totallen")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let fileext = extract_xml_tag(raw, "fileext").unwrap_or_default();
            let md5 = extract_xml_tag(raw, "md5").unwrap_or_default();
            Some(json!({
                "kind": "file",
                "file_name": title,
                "size_bytes": totallen,
                "ext": fileext,
                "md5": md5,
            }))
        }
        Some(33 | 36) => {
            // Mini-program
            let title = extract_xml_tag(raw, "title").unwrap_or_default();
            let source = extract_xml_tag(raw, "sourcedisplayname").unwrap_or_default();
            let appid = extract_xml_tag(raw, "appid").unwrap_or_default();
            let pagepath = extract_xml_tag(raw, "pagepath").unwrap_or_default();
            Some(json!({
                "kind": "mini_program",
                "title": title,
                "app_name": source,
                "app_id": appid,
                "page_path": pagepath,
            }))
        }
        Some(19) => {
            let (items, truncated) = parse_forward_record(
                raw,
                super::record::DEFAULT_MAX_DEPTH,
                super::record::DEFAULT_MAX_ITEMS,
            );
            if items.is_empty() {
                None
            } else {
                Some(json!({
                    "kind": "forward",
                    "item_count": items.len(),
                    "truncated": truncated,
                    "items": items,
                }))
            }
        }
        _ => None,
    }
}

pub fn parse_yuan_amount(text: &str) -> Option<f64> {
    let cleaned: String = text
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == '.')
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        cleaned.parse::<f64>().ok()
    }
}

/// Iterative/DOM fault-tolerant `<recorditem>/<dataitem>` parser for merged-forward messages (`appmsg_type == 19`).
/// Bounded by `max_depth` and `max_nodes`, returning `(items, truncated)`.
pub fn parse_forward_record(xml: &str, max_depth: usize, max_nodes: usize) -> (Vec<Value>, bool) {
    super::record::parse_forward_record_values(xml, max_depth, max_nodes)
}

/// `wx record`: list or fully expand merged-forward chat records (`appmsg_type == 19`) in a chat.
pub async fn q_record(
    db: &DbCache,
    names: &Names,
    chat: &str,
    local_id: Option<i64>,
    list: bool,
    limit: usize,
) -> Result<Value> {
    let username = resolve_chat_strict(db, names, chat, true).await?;
    let display = names.display(&username);
    let is_group = chat_type_of(&username, names) == "group";
    let (shards, _) = find_msg_shards(db, names, &username, None, None).await?;
    if shards.is_empty() {
        anyhow::bail!("找不到 {} 的消息分片", display);
    }

    let group_nicknames = if is_group {
        load_group_nicknames(db, &username)
            .await
            .unwrap_or_default()
    } else {
        HashMap::new()
    };

    let owner_wxid = infer_owner_wxid(db, names);

    // Candidate row: (create_time, local_id, sender, sender_username, is_self, raw_content)
    let mut matches: Vec<(i64, i64, String, String, bool, String)> = Vec::new();
    let scan_limit = if list { limit.max(1) } else { 1 };

    for shard in &shards {
        let Some((conn, _)) = db.open_query_conn(&shard.rel_key).await? else {
            continue;
        };
        let tname = shard.table.clone();
        let uname = username.clone();
        let owner2 = owner_wxid.clone();
        let names_map = names.map.clone();
        let gnick = group_nicknames.clone();
        let want_id = local_id;
        let per_shard_cap = if list { scan_limit.saturating_mul(2) } else { 1 };

        let part: Vec<(i64, i64, String, String, bool, String)> =
            tokio::task::spawn_blocking(move || {
                let id2u = load_id2u(&conn);
                let mut found = Vec::new();
                let sql = if want_id.is_some() {
                    format!(
                        "SELECT local_id, local_type, create_time, real_sender_id, message_content, WCDB_CT_message_content
                         FROM [{}] WHERE local_id = ?1 ORDER BY create_time DESC LIMIT 5",
                        tname
                    )
                } else {
                    format!(
                        "SELECT local_id, local_type, create_time, real_sender_id, message_content, WCDB_CT_message_content
                         FROM [{}] WHERE (local_type & 4294967295) = 49 ORDER BY create_time DESC, local_id DESC",
                        tname
                    )
                };
                let Ok(mut stmt) = conn.prepare(&sql) else {
                    return found;
                };
                let mapper = |r: &rusqlite::Row<'_>| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3).unwrap_or(0),
                        get_content_bytes(r, 4),
                        r.get::<_, i64>(5).unwrap_or(0),
                    ))
                };
                let rows_res = if let Some(lid) = want_id {
                    stmt.query_map([lid], mapper)
                } else {
                    stmt.query_map([], mapper)
                };
                let Ok(rows) = rows_res else {
                    return found;
                };
                for row in rows.flatten() {
                    let (lid, ltype, ts, rsid, bytes, ct) = row;
                    if type_code(ltype) != 49 {
                        continue;
                    }
                    let raw = decompress_message(&bytes, ct);
                    if appmsg_type_code(&raw) != Some(19) {
                        continue;
                    }
                    let (resolved_sender_uname, is_self) =
                        resolve_message_sender(rsid, &raw, is_group, &uname, &owner2, &id2u);
                    let sender =
                        sender_label(rsid, &raw, is_group, &uname, &id2u, &names_map, &gnick);
                    found.push((ts, lid, sender, resolved_sender_uname, is_self, raw));
                    if found.len() >= per_shard_cap {
                        break;
                    }
                }
                found
            })
            .await
            .unwrap_or_default();

        matches.extend(part);
    }

    matches.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    matches.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1);

    if list {
        matches.truncate(limit.max(1));
        let records: Vec<Value> = matches
            .into_iter()
            .map(|(ts, lid, sender, sender_uname, is_self, raw)| {
                let parsed = super::record::parse_record_appmsg(&raw);
                let title = parsed
                    .as_ref()
                    .map(|p| p.title.clone())
                    .unwrap_or_default();
                let item_count = parsed.as_ref().map(|p| p.item_count).unwrap_or(0);
                let file_count = parsed.as_ref().map(|p| p.file_count()).unwrap_or(0);
                let image_count = parsed.as_ref().map(|p| p.image_count()).unwrap_or(0);
                let mut item = json!({
                    "local_id": lid,
                    "timestamp": ts,
                    "time": fmt_time(ts, "%Y-%m-%d %H:%M"),
                    "sender": sender,
                    "is_self": is_self,
                    "title": title,
                    "item_count": item_count,
                    "file_count": file_count,
                    "image_count": image_count,
                });
                if !sender_uname.is_empty() {
                    item["sender_username"] = Value::String(sender_uname);
                }
                item
            })
            .collect();
        return Ok(json!({
            "chat": display,
            "username": username,
            "count": records.len(),
            "records": records,
        }));
    }

    let Some((ts, lid, sender, sender_uname, is_self, raw)) = matches.into_iter().next() else {
        match local_id {
            Some(id) => anyhow::bail!("在 '{}' 中找不到 local_id={} 的合并转发聊天记录", display, id),
            None => anyhow::bail!("在 '{}' 中未找到合并转发聊天记录", display),
        }
    };

    let time_str = fmt_time(ts, "%Y-%m-%d %H:%M");
    let parsed = super::record::parse_record_appmsg(&raw).unwrap_or(super::record::ParsedRecord {
        title: String::new(),
        desc: String::new(),
        item_count: 0,
        truncated: false,
        items: Vec::new(),
    });

    let mut out = json!({
        "chat": display,
        "username": username,
        "local_id": lid,
        "timestamp": ts,
        "time": time_str,
        "sender": sender,
        "is_self": is_self,
        "title": parsed.title,
        "desc": parsed.desc,
        "item_count": parsed.item_count,
        "file_count": parsed.file_count(),
        "image_count": parsed.image_count(),
        "truncated": parsed.truncated,
        "items": parsed.items,
    });
    if !sender_uname.is_empty() {
        out["sender_username"] = Value::String(sender_uname);
    }
    Ok(out)
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)?;
    let inner = xml[start..start + end].trim();
    let inner = inner
        .strip_prefix("<![CDATA[")
        .and_then(|s| s.strip_suffix("]]>"))
        .unwrap_or(inner)
        .trim();
    if inner.is_empty() {
        None
    } else {
        Some(inner.to_string())
    }
}

fn extract_xml_attr(xml: &str, attr: &str) -> Option<String> {
    let needle = format!("{}=\"", attr);
    let start = xml.find(&needle)? + needle.len();
    let end = xml[start..].find('"')?;
    let val = xml[start..start + end].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_len_field(field_num: u64, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut tag = (field_num << 3) | 2;
        loop {
            let mut b = (tag & 0x7f) as u8;
            tag >>= 7;
            if tag != 0 {
                b |= 0x80;
            }
            out.push(b);
            if tag == 0 {
                break;
            }
        }
        let mut len = payload.len() as u64;
        loop {
            let mut b = (len & 0x7f) as u8;
            len >>= 7;
            if len != 0 {
                b |= 0x80;
            }
            out.push(b);
            if len == 0 {
                break;
            }
        }
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn parses_contact_extra_buffer_labels_and_signature() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&encode_len_field(4, "专注工程与效率".as_bytes()));
        buf.extend_from_slice(&encode_len_field(30, b"1, 7, 12"));
        let (labels, sig) = parse_contact_extra_buffer(&buf);
        assert_eq!(labels, vec![1, 7, 12]);
        assert_eq!(sig, "专注工程与效率");
    }

    #[test]
    fn parses_nested_forward_record_with_bounds() {
        let xml = r#"<appmsg><type>19</type><recorditem><![CDATA[<recordinfo><datalist><dataitem><sourcename>Alice</sourcename><sourcetime>2026-12-20 10:00</sourcetime><datadesc>第一条消息</datadesc></dataitem><dataitem><sourcename>Bob</sourcename><datadesc>第二条消息</datadesc></dataitem></datalist></recordinfo>]]></recorditem></appmsg>"#;
        let (items, truncated) = parse_forward_record(xml, 12, 2000);
        assert!(!truncated);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0]["sender"], "Alice");
        assert_eq!(items[1]["content"], "第二条消息");
    }

    #[test]
    fn extracts_transfer_and_file_extras() {
        let transfer_xml = r#"<appmsg><type>2000</type><wcpayinfo><transferid>tx_999</transferid><feedesc>￥128.50</feedesc><paysubtype>3</paysubtype><pay_memo>午饭</pay_memo></wcpayinfo></appmsg>"#;
        let ex = extract_structured_extra(49, Some(2000), transfer_xml).unwrap();
        assert_eq!(ex["kind"], "transfer");
        assert_eq!(ex["transfer_id"], "tx_999");
        assert_eq!(ex["amount_yuan"], 128.5);
        assert_eq!(ex["pay_subtype"], 3);

        let file_xml = r#"<appmsg><type>6</type><title>季度汇报.pdf</title><appattach><totallen>204800</totallen><fileext>pdf</fileext></appattach></appmsg>"#;
        let fx = extract_structured_extra(49, Some(6), file_xml).unwrap();
        assert_eq!(fx["kind"], "file");
        assert_eq!(fx["file_name"], "季度汇报.pdf");
        assert_eq!(fx["size_bytes"], 204800);
    }
}
