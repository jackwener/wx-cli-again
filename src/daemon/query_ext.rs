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
    chat_type_of, decompress_message, find_msg_shards, fmt_content, fmt_content_with_voice,
    fmt_time, fmt_type, get_content_bytes, is_builtin_contact, load_group_nicknames, load_id2u,
    q_sessions, resolve_chat_strict, resolve_message_sender, sender_label, sender_username,
    type_code, type_id, ContactSearch, Names,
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

/// Enhanced contacts query supporting optional `--friends`, `--label`,
/// WeChat alias/nickname/pinyin/description/signature search, and enriching `alias`/`nickname`/`description`/`labels`/`signature`.
pub async fn q_contacts_filtered(
    db: &DbCache,
    names: &Names,
    query: Option<&str>,
    label: Option<&str>,
    limit: usize,
    friends_only: bool,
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
    let needle = query.map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty());
    let empty_fields = ContactSearch::default();

    let mut contacts: Vec<Value> = names
        .map
        .iter()
        .filter(|(u, _)| chat_type_of(u, names) == "private")
        .filter(|(u, _)| {
            !friends_only || (names.friend_usernames.contains(*u) && !is_builtin_contact(u))
        })
        .filter_map(|(u, d)| {
            let fields = names.contact_search.get(u).unwrap_or(&empty_fields);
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

            if let Some(ref low) = needle {
                let values = [
                    u.as_str(),
                    d.as_str(),
                    fields.alias.as_str(),
                    fields.nickname.as_str(),
                    fields.nickname_pinyin.as_str(),
                    fields.remark_pinyin.as_str(),
                    fields.nickname_pinyin_initial.as_str(),
                    fields.remark_pinyin_initial.as_str(),
                    fields.description.as_str(),
                    sig.as_str(),
                ];
                if !values.iter().any(|s| s.to_lowercase().contains(low)) {
                    return None;
                }
            }

            let mut row = json!({
                "username": u,
                "display": d,
            });
            if !fields.alias.is_empty() {
                row["alias"] = json!(fields.alias);
            }
            if !fields.nickname.is_empty() && fields.nickname != *d {
                row["nickname"] = json!(fields.nickname);
            }
            if !fields.description.is_empty() {
                row["description"] = json!(fields.description);
            }
            if !lnames.is_empty() {
                row["labels"] = json!(lnames);
            }
            if !sig.is_empty() {
                row["signature"] = json!(sig);
            }
            Some(row)
        })
        .collect();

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
            let packed_expr = super::packed::voice_packed_select_expr(&conn, &tname);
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
                            row.get::<_, Option<Vec<u8>>>(6).unwrap_or(None),
                        ))
                    })?
                    .filter_map(|r| r.ok())
                    .map(|(lid, ltype, ts, rsid, bytes, ct, packed_blob)| {
                        let content = decompress_message(&bytes, ct);
                        let voice_transcript = if type_code(ltype) == 34 {
                            packed_blob
                                .as_deref()
                                .and_then(super::packed::extract_voice_transcript)
                        } else {
                            None
                        };
                        let s_uname = sender_username(rsid, &content, is_group, &uname, &id2u);
                        let sender = sender_label(rsid, &content, is_group, &uname, &id2u, &names_map, &gnick);
                        let text = fmt_content_with_voice(
                            lid,
                            ltype,
                            &content,
                            is_group,
                            voice_transcript.as_deref(),
                        );
                        let mut m = json!({
                            "timestamp": ts,
                            "time": fmt_time(ts, "%Y-%m-%d %H:%M"),
                            "sender": sender,
                            "content": text,
                            "type": fmt_type(ltype),
                            "local_id": lid,
                        });
                        attach_type_fields(&mut m, ltype, &content);
                        if type_code(ltype) == 34 {
                            super::packed::attach_voice_fields(
                                &mut m,
                                &content,
                                voice_transcript.as_deref(),
                            );
                        }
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
                    "SELECT local_id, local_type, create_time, real_sender_id, message_content, WCDB_CT_message_content, {}
                     FROM [{}] WHERE create_time <= ?1 ORDER BY create_time DESC, local_id DESC LIMIT ?2",
                    packed_expr, tname
                ),
                cap_b,
            )?;
            let a = fetch(
                &format!(
                    "SELECT local_id, local_type, create_time, real_sender_id, message_content, WCDB_CT_message_content, {}
                     FROM [{}] WHERE create_time > ?1 ORDER BY create_time ASC, local_id ASC LIMIT ?2",
                    packed_expr, tname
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
                let packed_expr = super::packed::voice_packed_select_expr(&conn, &tname);
                let sql = format!(
                    "SELECT local_id, local_type, create_time, real_sender_id,
                            message_content, WCDB_CT_message_content, {}
                     FROM [{}] {} ORDER BY create_time DESC LIMIT ?",
                    packed_expr, tname, where_sql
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
                        r.get::<_, Option<Vec<u8>>>(6).unwrap_or(None),
                    ))
                })
                .ok()
                .map(|it| {
                    it.filter_map(|x| x.ok())
                        .map(|(lid, ltype, ts, rsid, bytes, ct, packed_blob)| {
                            let raw = decompress_message(&bytes, ct);
                            let lo = type_code(ltype);
                            let voice_transcript = if lo == 34 {
                                packed_blob
                                    .as_deref()
                                    .and_then(super::packed::extract_voice_transcript)
                            } else {
                                None
                            };
                            let s_uname = sender_username(rsid, &raw, is_group, &uname2, &id2u);
                            let sender = sender_label(rsid, &raw, is_group, &uname2, &id2u, &names_map, &gnick2);
                            let is_self = detect_is_self(is_group, &s_uname, &uname2, &owner2);
                            let text = fmt_content_with_voice(
                                lid,
                                ltype,
                                &raw,
                                is_group,
                                voice_transcript.as_deref(),
                            );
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
                            if lo == 34 {
                                super::packed::attach_voice_fields(
                                    &mut row,
                                    &raw,
                                    voice_transcript.as_deref(),
                                );
                            }
                            if lo == 50 {
                                if let Some(call) = super::packed::parse_call_metadata(&raw) {
                                    row["call"] = call.to_json();
                                }
                            }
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

/// `wx calls`: query structured voice/video call records (`local_type == 50`) across one chat or recent chats.
pub async fn q_calls(
    db: &DbCache,
    names: &Names,
    chat: Option<String>,
    missed_only: bool,
    since: Option<i64>,
    until: Option<i64>,
    limit: usize,
) -> Result<Value> {
    let limit = limit.max(1);
    let owner_wxid = infer_owner_wxid(db, names);
    let target_chats: Vec<String> = if let Some(c) = chat {
        let u = resolve_chat_strict(db, names, &c, true).await?;
        vec![u]
    } else {
        let sess = q_sessions(db, names, 80, false, false).await?;
        sess["sessions"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|s| {
                let u = s["username"].as_str()?.to_string();
                let last_ts = s["timestamp"].as_i64().unwrap_or(0);
                if let Some(s0) = since {
                    if last_ts > 0 && last_ts < s0 {
                        return None;
                    }
                }
                Some(u)
            })
            .filter(|u| matches!(chat_type_of(u, names), "private" | "group"))
            .collect()
    };

    let mut calls: Vec<Value> = Vec::new();
    let mut seen: HashSet<(String, i64, i64)> = HashSet::new();
    let per_shard_cap = (limit.saturating_mul(2)).clamp(50, 500) as i64;

    for uname in target_chats {
        let display = names.display(&uname);
        let is_group = chat_type_of(&uname, names) == "group";
        let Ok((shards, _)) = find_msg_shards(db, names, &uname, since, until).await else {
            continue;
        };
        let gnick = if is_group {
            load_group_nicknames(db, &uname).await.unwrap_or_default()
        } else {
            HashMap::new()
        };
        for shard in shards {
            let Ok(Some((conn, _))) = db.open_query_conn(&shard.rel_key).await else {
                continue;
            };
            let tname = shard.table.clone();
            let uname2 = uname.clone();
            let disp2 = display.clone();
            let owner2 = owner_wxid.clone();
            let names_map = names.map.clone();
            let gnick2 = gnick.clone();
            let rows = tokio::task::spawn_blocking(move || -> Vec<Value> {
                let id2u = load_id2u(&conn);
                let mut clauses = vec!["(local_type & 4294967295) = 50".to_string()];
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
                    "SELECT local_id, local_type, create_time, real_sender_id, message_content, WCDB_CT_message_content
                     FROM [{}] WHERE {} ORDER BY create_time DESC, local_id DESC LIMIT ?",
                    tname,
                    clauses.join(" AND ")
                );
                params.push(Box::new(per_shard_cap));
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
                        .filter_map(|(lid, _lt, ts, rsid, bytes, ct)| {
                            let raw = decompress_message(&bytes, ct);
                            let meta = super::packed::parse_call_metadata(&raw)?;
                            if missed_only && meta.outcome != "missed" {
                                return None;
                            }
                            let (resolved_sender_uname, is_self) = resolve_message_sender(
                                rsid, &raw, is_group, &uname2, &owner2, &id2u,
                            );
                            let group_sender_uname =
                                sender_username(rsid, &raw, is_group, &uname2, &id2u);
                            let sender = sender_label(
                                rsid, &raw, is_group, &uname2, &id2u, &names_map, &gnick2,
                            );
                            let mut item = json!({
                                "chat": disp2,
                                "username": uname2,
                                "is_group": is_group,
                                "local_id": lid,
                                "timestamp": ts,
                                "time": fmt_time(ts, "%Y-%m-%d %H:%M"),
                                "sender": sender,
                                "is_self": is_self,
                                "content": meta.format_text(),
                                "call": meta.to_json(),
                            });
                            if !resolved_sender_uname.is_empty() {
                                item["sender_username"] = Value::String(resolved_sender_uname);
                            }
                            add_sender_identity(
                                &mut item,
                                is_group,
                                &group_sender_uname,
                                &names_map,
                                &gnick2,
                            );
                            Some(item)
                        })
                        .collect()
                })
                .unwrap_or_default()
            })
            .await
            .unwrap_or_default();

            for row in rows {
                let key = (
                    row["username"].as_str().unwrap_or("").to_string(),
                    row["timestamp"].as_i64().unwrap_or(0),
                    row["local_id"].as_i64().unwrap_or(0),
                );
                if seen.insert(key) {
                    calls.push(row);
                }
            }
        }
    }

    calls.sort_by(|a, b| {
        b["timestamp"]
            .as_i64()
            .unwrap_or(0)
            .cmp(&a["timestamp"].as_i64().unwrap_or(0))
            .then_with(|| {
                b["local_id"]
                    .as_i64()
                    .unwrap_or(0)
                    .cmp(&a["local_id"].as_i64().unwrap_or(0))
            })
    });
    calls.truncate(limit);

    let mut answered = 0usize;
    let mut missed = 0usize;
    let mut cancelled = 0usize;
    let mut declined = 0usize;
    let mut busy = 0usize;
    let mut total_duration_sec = 0u64;
    for c in &calls {
        match c["call"]["outcome"].as_str().unwrap_or("") {
            "answered" => answered += 1,
            "missed" => missed += 1,
            "cancelled" => cancelled += 1,
            "declined" => declined += 1,
            "busy" => busy += 1,
            _ => {}
        }
        total_duration_sec = total_duration_sec
            .saturating_add(c["call"]["duration_sec"].as_u64().unwrap_or(0));
    }

    Ok(json!({
        "count": calls.len(),
        "summary": {
            "answered": answered,
            "missed": missed,
            "cancelled": cancelled,
            "declined": declined,
            "busy": busy,
            "total_duration_sec": total_duration_sec,
        },
        "calls": calls,
    }))
}

fn is_safe_ident(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn table_columns(conn: &Connection, table: &str) -> HashSet<String> {
    if !is_safe_ident(table) {
        return HashSet::new();
    }
    let sql = format!("PRAGMA table_info([{}])", table);
    conn.prepare(&sql)
        .and_then(|mut stmt| {
            let mut cols = HashSet::new();
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                if let Ok(name) = r.get::<_, String>(1) {
                    cols.insert(name);
                }
            }
            Ok(cols)
        })
        .unwrap_or_default()
}

fn pick_col<'a>(cols: &HashSet<String>, candidates: &[&'a str]) -> Option<&'a str> {
    candidates.iter().find(|&&cand| cols.contains(cand)).copied()
}

fn normalize_epoch_secs(ts: i64) -> i64 {
    if ts > 10_000_000_000 {
        ts / 1000
    } else {
        ts
    }
}

/// Pure SQLite query helper for `solitaire/solitaire.db` (also directly unit-tested).
#[allow(clippy::too_many_arguments)]
pub(crate) fn query_solitaires_conn(
    conn: &Connection,
    names_map: &HashMap<String, String>,
    md5_to_uname: &HashMap<String, String>,
    target_username: Option<&str>,
    query: Option<&str>,
    since: Option<i64>,
    until: Option<i64>,
    limit: usize,
) -> Value {
    let limit = limit.max(1);
    let target_md5 = target_username.map(|u| format!("{:x}", md5::compute(u.as_bytes())));
    let q_lower = query
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());

    let mut tables: Vec<(String, String)> = Vec::new();
    if let Ok(mut stmt) = conn.prepare(
        "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Solitaire_%'",
    ) {
        if let Ok(rows) = stmt.query_map([], |r| r.get::<_, String>(0)) {
            for name in rows.flatten() {
                if let Some(hex) = name.strip_prefix("Solitaire_") {
                    if hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                        let hex_lower = hex.to_ascii_lowercase();
                        if let Some(ref want) = target_md5 {
                            if &hex_lower != want {
                                continue;
                            }
                        }
                        tables.push((name, hex_lower));
                    }
                }
            }
        }
    }

    let mut records: Vec<Value> = Vec::new();
    for (tname, md5_hex) in tables {
        if !is_safe_ident(&tname) {
            continue;
        }
        let cols = table_columns(conn, &tname);
        if cols.is_empty() {
            continue;
        }
        let col_sid = pick_col(&cols, &["sid", "solitaire_id", "id"]);
        let col_time = pick_col(&cols, &["active_time", "update_time", "create_time", "timestamp"]);
        let col_header = pick_col(&cols, &["header"]);
        let col_footer = pick_col(&cols, &["footer"]);
        let col_content = pick_col(&cols, &["content", "solitaire_string", "items", "body"]);
        let col_creator = pick_col(&cols, &["creator", "from_username", "username"]);

        let sel_expr = |c: Option<&str>, fallback: &str| -> String {
            match c {
                Some(name) => format!("COALESCE(CAST([{}] AS TEXT), '')", name),
                None => fallback.to_string(),
            }
        };
        let time_expr = match col_time {
            Some(name) => format!("COALESCE([{}], 0)", name),
            None => "0".to_string(),
        };
        let order_clause = match col_time {
            Some(name) => format!("ORDER BY [{}] DESC", name),
            None => "ORDER BY rowid DESC".to_string(),
        };
        let sql = format!(
            "SELECT {}, {}, {}, {}, {}, {} FROM [{}] {} LIMIT 500",
            sel_expr(col_sid, "CAST(rowid AS TEXT)"),
            time_expr,
            sel_expr(col_header, "''"),
            sel_expr(col_content, "''"),
            sel_expr(col_footer, "''"),
            sel_expr(col_creator, "''"),
            tname,
            order_clause,
        );

        let uname = md5_to_uname
            .get(&md5_hex)
            .cloned()
            .or_else(|| target_username.map(|s| s.to_string()))
            .unwrap_or_else(|| format!("md5:{}", md5_hex));
        let display = names_map
            .get(&uname)
            .cloned()
            .unwrap_or_else(|| uname.clone());

        let Ok(mut stmt) = conn.prepare(&sql) else {
            continue;
        };
        let Ok(rows) = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0).unwrap_or_default(),
                r.get::<_, i64>(1).unwrap_or(0),
                r.get::<_, String>(2).unwrap_or_default(),
                r.get::<_, String>(3).unwrap_or_default(),
                r.get::<_, String>(4).unwrap_or_default(),
                r.get::<_, String>(5).unwrap_or_default(),
            ))
        }) else {
            continue;
        };

        for row in rows.flatten() {
            let (sid, raw_ts, header, content, footer, creator_raw) = row;
            let ts = normalize_epoch_secs(raw_ts);
            if let Some(s) = since {
                if ts > 0 && ts < s {
                    continue;
                }
            }
            if let Some(u) = until {
                if ts > 0 && ts > u {
                    continue;
                }
            }

            let items: Vec<String> = content
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(|l| l.to_string())
                .collect();
            let combined_text = [header.as_str(), content.as_str(), footer.as_str()]
                .into_iter()
                .filter(|s| !s.trim().is_empty())
                .collect::<Vec<_>>()
                .join("\n");

            if let Some(ref ql) = q_lower {
                let hay = format!("{} {} {}", display, uname, combined_text).to_lowercase();
                if !hay.contains(ql) {
                    continue;
                }
            }

            let mut item = json!({
                "chat": display,
                "username": uname,
                "sid": sid,
                "timestamp": ts,
                "time": if ts > 0 { fmt_time(ts, "%Y-%m-%d %H:%M") } else { String::new() },
                "header": header.trim(),
                "footer": footer.trim(),
                "item_count": items.len(),
                "items": items,
                "content": combined_text,
            });
            if !creator_raw.is_empty() {
                let creator_name = names_map
                    .get(&creator_raw)
                    .cloned()
                    .unwrap_or_else(|| creator_raw.clone());
                item["creator"] = json!(creator_name);
                item["creator_username"] = json!(creator_raw);
            }
            records.push(item);
        }
    }

    records.sort_by(|a, b| {
        b["timestamp"]
            .as_i64()
            .unwrap_or(0)
            .cmp(&a["timestamp"].as_i64().unwrap_or(0))
    });
    records.truncate(limit);

    json!({
        "count": records.len(),
        "solitaires": records,
    })
}

/// `wx solitaires`: read WeChat group solitaire records from `solitaire/solitaire.db`.
pub async fn q_solitaires(
    db: &DbCache,
    names: &Names,
    chat: Option<String>,
    query: Option<String>,
    since: Option<i64>,
    until: Option<i64>,
    limit: usize,
) -> Result<Value> {
    let target_uname = if let Some(ref c) = chat {
        Some(resolve_chat_strict(db, names, c, true).await?)
    } else {
        None
    };

    let conn_opt = match db.open_query_conn("solitaire/solitaire.db").await? {
        Some(c) => Some(c),
        None => db.open_query_conn("solitaire.db").await?,
    };
    let Some((conn, _)) = conn_opt else {
        return Ok(json!({
            "count": 0,
            "solitaires": [],
            "note": "未找到 solitaire/solitaire.db 或缺少对应密钥（若存在该库，请先运行 `wx key extract` 补全密钥）",
        }));
    };

    let names_map = names.map.clone();
    let md5_map = names.md5_to_uname.clone();
    let res = tokio::task::spawn_blocking(move || {
        query_solitaires_conn(
            &conn,
            &names_map,
            &md5_map,
            target_uname.as_deref(),
            query.as_deref(),
            since,
            until,
            limit,
        )
    })
    .await
    .context("solitaires query task join failed")?;

    Ok(res)
}

fn friend_request_source_label(scene: i64) -> String {
    match scene {
        1 => "qq_search".into(),
        3 => "wechat_id_search".into(),
        6 => "friend_verify".into(),
        10 | 13 => "mobile_contacts".into(),
        14 => "group_chat".into(),
        15 => "phone_search".into(),
        17 => "contact_card".into(),
        18 => "nearby".into(),
        25 => "drift_bottle".into(),
        30 => "qr_code".into(),
        0 => "unknown".into(),
        other => format!("scene_{}", other),
    }
}

/// Pure SQLite query helper for `general/general.db` `FMessageTable` (also directly unit-tested).
pub(crate) fn query_friend_requests_conn(
    conn: &Connection,
    names_map: &HashMap<String, String>,
    direction: Option<&str>,
    query: Option<&str>,
    since: Option<i64>,
    until: Option<i64>,
    limit: usize,
) -> Value {
    let limit = limit.max(1);
    let dir_filter = direction
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "all");
    let q_lower = query
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());

    let table_name: Option<String> = conn
        .query_row(
            "SELECT name FROM sqlite_master WHERE type='table' AND lower(name) IN ('fmessagetable', 'fmessage_table', 'fmessage') LIMIT 1",
            [],
            |r| r.get::<_, String>(0),
        )
        .ok();
    let Some(tname) = table_name.filter(|t| is_safe_ident(t)) else {
        return json!({
            "count": 0,
            "friend_requests": [],
            "note": "general/general.db 中未发现 FMessageTable",
        });
    };

    let cols = table_columns(conn, &tname);
    let col_user = pick_col(&cols, &["user_name_", "username", "user_name", "talker"]);
    let col_ts = pick_col(&cols, &["timestamp_", "create_time", "timestamp", "time"]);
    let col_sender = pick_col(&cols, &["is_sender_", "is_sender"]);
    let col_type = pick_col(&cols, &["type_", "type", "state"]);
    let col_scene = pick_col(&cols, &["scene_", "scene", "add_scene"]);
    let col_content = pick_col(&cols, &["content_", "content", "msg_content", "verify_content"]);
    let col_remark = pick_col(&cols, &["remark_", "remark"]);
    let col_nick = pick_col(&cols, &["nick_name_", "nickname_", "nick_name", "nickname"]);
    let col_detail = pick_col(&cols, &["fmessage_detail_buf_", "detail_buf", "extra_buf"]);
    let col_read = pick_col(&cols, &["is_read_", "is_read"]);

    let str_col = |c: Option<&str>| -> String {
        match c {
            Some(n) => format!("COALESCE(CAST([{}] AS TEXT), '')", n),
            None => "''".into(),
        }
    };
    let int_col = |c: Option<&str>| -> String {
        match c {
            Some(n) => format!("COALESCE([{}], 0)", n),
            None => "0".into(),
        }
    };
    let blob_col = match col_detail {
        Some(n) => format!(
            "CASE WHEN typeof([{}]) = 'blob' AND length([{}]) <= 65536 THEN [{}] END",
            n, n, n
        ),
        None => "NULL".into(),
    };
    let order_by = match col_ts {
        Some(n) => format!("ORDER BY [{}] DESC", n),
        None => "ORDER BY rowid DESC".into(),
    };

    let sql = format!(
        "SELECT {}, {}, {}, {}, {}, {}, {}, {}, {}, {} FROM [{}] {} LIMIT 1000",
        str_col(col_user),
        int_col(col_ts),
        int_col(col_sender),
        int_col(col_type),
        int_col(col_scene),
        str_col(col_content),
        str_col(col_remark),
        str_col(col_nick),
        int_col(col_read),
        blob_col,
        tname,
        order_by,
    );

    let Ok(mut stmt) = conn.prepare(&sql) else {
        return json!({
            "count": 0,
            "friend_requests": [],
        });
    };

    let Ok(rows) = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0).unwrap_or_default(),
            r.get::<_, i64>(1).unwrap_or(0),
            r.get::<_, i64>(2).unwrap_or(0),
            r.get::<_, i64>(3).unwrap_or(0),
            r.get::<_, i64>(4).unwrap_or(0),
            r.get::<_, String>(5).unwrap_or_default(),
            r.get::<_, String>(6).unwrap_or_default(),
            r.get::<_, String>(7).unwrap_or_default(),
            r.get::<_, i64>(8).unwrap_or(0),
            r.get::<_, Option<Vec<u8>>>(9).unwrap_or(None),
        ))
    }) else {
        return json!({
            "count": 0,
            "friend_requests": [],
        });
    };

    let mut out: Vec<Value> = Vec::new();
    for row in rows.flatten() {
        let (uname, raw_ts, is_sender, type_code_val, scene, content_raw, remark, nick, is_read, detail_blob) =
            row;
        let ts = normalize_epoch_secs(raw_ts);
        if let Some(s) = since {
            if ts > 0 && ts < s {
                continue;
            }
        }
        if let Some(u) = until {
            if ts > 0 && ts > u {
                continue;
            }
        }

        let dir = if is_sender != 0 { "outgoing" } else { "incoming" };
        if let Some(ref df) = dir_filter {
            if df != dir {
                continue;
            }
        }

        let trimmed_content = content_raw.trim();
        let xml_greeting = if trimmed_content.starts_with('<') {
            extract_xml_attr(trimmed_content, "content")
        } else {
            None
        };
        let xml_nick = if nick.trim().is_empty() && trimmed_content.starts_with('<') {
            extract_xml_attr(trimmed_content, "fromnickname").unwrap_or_default()
        } else {
            String::new()
        };
        let eff_nick = if !nick.trim().is_empty() {
            nick.trim()
        } else {
            xml_nick.trim()
        };

        let greeting = if let Some(xg) = xml_greeting {
            xg
        } else if !trimmed_content.is_empty() && !trimmed_content.starts_with('<') {
            trimmed_content.to_string()
        } else {
            detail_blob
                .as_deref()
                .and_then(super::packed::extract_fmessage_detail_text)
                .unwrap_or_default()
        };

        let display = names_map
            .get(&uname)
            .cloned()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                if !remark.trim().is_empty() {
                    Some(remark.trim().to_string())
                } else if !eff_nick.is_empty() {
                    Some(eff_nick.to_string())
                } else {
                    None
                }
            })
            .unwrap_or_else(|| uname.clone());
        let source = friend_request_source_label(scene);

        if let Some(ref ql) = q_lower {
            let hay = format!("{} {} {} {} {} {}", display, uname, eff_nick, remark, greeting, source)
                .to_lowercase();
            if !hay.contains(ql) {
                continue;
            }
        }

        let mut item = json!({
            "username": uname,
            "name": display,
            "direction": dir,
            "timestamp": ts,
            "time": if ts > 0 { fmt_time(ts, "%Y-%m-%d %H:%M") } else { String::new() },
            "greeting": greeting,
            "scene": scene,
            "source": source,
            "type_code": type_code_val,
            "is_read": is_read != 0,
        });
        if !eff_nick.is_empty() {
            item["nickname"] = json!(eff_nick);
        }
        if !remark.trim().is_empty() {
            item["remark"] = json!(remark.trim());
        }
        out.push(item);
        if out.len() >= limit {
            break;
        }
    }

    json!({
        "count": out.len(),
        "friend_requests": out,
    })
}

/// `wx friend-requests`: read friend requests from `general/general.db` (`FMessageTable`).
pub async fn q_friend_requests(
    db: &DbCache,
    names: &Names,
    direction: Option<String>,
    query: Option<String>,
    since: Option<i64>,
    until: Option<i64>,
    limit: usize,
) -> Result<Value> {
    let conn_opt = match db.open_query_conn("general/general.db").await? {
        Some(c) => Some(c),
        None => db.open_query_conn("general.db").await?,
    };
    let Some((conn, _)) = conn_opt else {
        return Ok(json!({
            "count": 0,
            "friend_requests": [],
            "note": "未找到 general/general.db 或缺少对应密钥（若存在该库，请先运行 `wx key extract` 补全密钥）",
        }));
    };

    let names_map = names.map.clone();
    let res = tokio::task::spawn_blocking(move || {
        query_friend_requests_conn(
            &conn,
            &names_map,
            direction.as_deref(),
            query.as_deref(),
            since,
            until,
            limit,
        )
    })
    .await
    .context("friend_requests query task join failed")?;

    Ok(res)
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

    #[test]
    fn queries_solitaires_from_per_group_tables() {
        let conn = Connection::open_in_memory().unwrap();
        let room = "12345@chatroom";
        let md5_hex = format!("{:x}", md5::compute(room.as_bytes()));
        let tname = format!("Solitaire_{}", md5_hex);
        conn.execute_batch(&format!(
            "CREATE TABLE [{tname}] (
                sid TEXT,
                active_time INTEGER,
                header TEXT,
                content TEXT,
                footer TEXT,
                creator TEXT
            );
            CREATE TABLE [SolitaireValid_{md5_hex}] (sid TEXT);
            INSERT INTO [{tname}] VALUES (
                's_1', 1735400000, '#接龙 周五聚餐报名', '1. 张三\n2. 李四', '周四截止', 'wxid_alice'
            );
            INSERT INTO [{tname}] VALUES (
                's_2', 1735500000, '#接龙 羽毛球接龙', '1. 王五', '', 'wxid_bob'
            );"
        ))
        .unwrap();

        let mut names_map = HashMap::new();
        names_map.insert(room.to_string(), "周末活动群".to_string());
        names_map.insert("wxid_alice".to_string(), "Alice".to_string());
        let mut md5_map = HashMap::new();
        md5_map.insert(md5_hex, room.to_string());

        let all = query_solitaires_conn(&conn, &names_map, &md5_map, None, None, None, None, 10);
        assert_eq!(all["count"], 2);
        assert_eq!(all["solitaires"][0]["sid"], "s_2");
        assert_eq!(all["solitaires"][1]["chat"], "周末活动群");
        assert_eq!(all["solitaires"][1]["creator"], "Alice");
        assert_eq!(all["solitaires"][1]["item_count"], 2);

        let filtered = query_solitaires_conn(
            &conn,
            &names_map,
            &md5_map,
            Some(room),
            Some("聚餐"),
            None,
            None,
            10,
        );
        assert_eq!(filtered["count"], 1);
        assert_eq!(filtered["solitaires"][0]["sid"], "s_1");
    }

    #[test]
    fn queries_friend_requests_with_protobuf_detail_fallback() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE FMessageTable (
                user_name_ TEXT,
                timestamp_ INTEGER,
                is_sender_ INTEGER,
                type_ INTEGER,
                scene_ INTEGER,
                content_ TEXT,
                remark_ TEXT,
                nick_name_ TEXT,
                is_read_ INTEGER,
                fmessage_detail_buf_ BLOB
            );",
        )
        .unwrap();

        // Row 1: plain text content_
        conn.execute(
            "INSERT INTO FMessageTable VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)",
            rusqlite::params![
                "wxid_req1",
                1735400000i64,
                0i64,
                1i64,
                14i64,
                "你好，同在 Rust 群",
                "",
                "小明",
                0i64
            ],
        )
        .unwrap();

        // Row 2: empty content_, verification text packed in protobuf 1.2
        let detail_inner = encode_len_field(2, "我是会议上加你的王总".as_bytes());
        let detail_blob = encode_len_field(1, &detail_inner);
        conn.execute(
            "INSERT INTO FMessageTable VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            rusqlite::params![
                "wxid_req2",
                1735500000i64,
                1i64,
                2i64,
                30i64,
                "",
                "王总",
                "Wang",
                1i64,
                detail_blob
            ],
        )
        .unwrap();

        let names_map = HashMap::new();
        let all = query_friend_requests_conn(&conn, &names_map, None, None, None, None, 20);
        assert_eq!(all["count"], 2);
        assert_eq!(all["friend_requests"][0]["username"], "wxid_req2");
        assert_eq!(all["friend_requests"][0]["direction"], "outgoing");
        assert_eq!(all["friend_requests"][0]["source"], "qr_code");
        assert_eq!(all["friend_requests"][0]["greeting"], "我是会议上加你的王总");
        assert_eq!(all["friend_requests"][1]["direction"], "incoming");
        assert_eq!(all["friend_requests"][1]["source"], "group_chat");

        let incoming = query_friend_requests_conn(
            &conn,
            &names_map,
            Some("incoming"),
            Some("Rust"),
            None,
            None,
            20,
        );
        assert_eq!(incoming["count"], 1);
        assert_eq!(incoming["friend_requests"][0]["username"], "wxid_req1");

        // Row 3: XML-encoded content_ with fromnickname fallback
        conn.execute(
            "INSERT INTO FMessageTable VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)",
            rusqlite::params![
                "wxid_req3",
                1735600000i64,
                0i64,
                1i64,
                3i64,
                "<msg fromnickname=\"老李\" content=\"你好，加个好友\" />",
                "",
                "",
                0i64
            ],
        )
        .unwrap();
        let with_xml = query_friend_requests_conn(&conn, &names_map, Some("incoming"), None, None, None, 20);
        assert_eq!(with_xml["count"], 2);
        assert_eq!(with_xml["friend_requests"][0]["name"], "老李");
        assert_eq!(with_xml["friend_requests"][0]["greeting"], "你好，加个好友");
    }
}
