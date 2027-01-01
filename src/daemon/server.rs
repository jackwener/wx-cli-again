use anyhow::Result;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use super::cache::DbCache;
use super::query::Names;
use crate::ipc::{Request, Response};

/// 启动 IPC server（Unix socket / Windows named pipe）
pub async fn serve(db: Arc<DbCache>, names: Arc<tokio::sync::RwLock<Arc<Names>>>) -> Result<()> {
    let shutdown = Arc::new(tokio::sync::Notify::new());
    #[cfg(unix)]
    serve_unix(db, names, shutdown).await?;
    #[cfg(windows)]
    serve_windows(db, names, shutdown).await?;
    Ok(())
}

#[cfg(unix)]
async fn serve_unix(
    db: Arc<DbCache>,
    names: Arc<tokio::sync::RwLock<Arc<Names>>>,
    shutdown: Arc<tokio::sync::Notify>,
) -> Result<()> {
    use tokio::net::UnixListener;
    let sock_path = crate::config::sock_path();

    // 删除旧 socket 文件
    if sock_path.exists() {
        let _ = tokio::fs::remove_file(&sock_path).await;
    }

    let listener = UnixListener::bind(&sock_path)?;
    // 设置权限 0600
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))?;
    }

    eprintln!("[server] 监听 {}", sock_path.display());

    loop {
        tokio::select! {
            _ = shutdown.notified() => {
                eprintln!("[server] 收到 Shutdown 请求，准备优雅退出");
                break;
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let db2 = Arc::clone(&db);
                let names2 = Arc::clone(&names);
                let shutdown2 = Arc::clone(&shutdown);

                tokio::spawn(async move {
                    if let Err(e) = handle_connection_unix(stream, db2, names2, shutdown2).await {
                        eprintln!("[server] 连接处理错误: {}", e);
                    }
                });
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
async fn handle_connection_unix(
    stream: tokio::net::UnixStream,
    db: Arc<DbCache>,
    names: Arc<tokio::sync::RwLock<Arc<Names>>>,
    shutdown: Arc<tokio::sync::Notify>,
) -> Result<()> {
    let (reader, mut writer) = stream.into_split();
    let mut lines = BufReader::new(reader).lines();

    let line = match lines.next_line().await? {
        Some(l) => l,
        None => return Ok(()),
    };

    // 解析请求
    let req: Request = match serde_json::from_str(&line) {
        Ok(r) => r,
        Err(e) => {
            let resp = Response::err(format!("JSON 解析错误: {}", e));
            writer.write_all(resp.to_json_line()?.as_bytes()).await?;
            return Ok(());
        }
    };

    let is_shutdown = matches!(req, Request::Shutdown);
    let resp = dispatch(req, &db, &names).await;
    writer.write_all(resp.to_json_line()?.as_bytes()).await?;
    let _ = writer.flush().await;
    if is_shutdown {
        shutdown.notify_waiters();
    }
    Ok(())
}

#[cfg(windows)]
async fn serve_windows(
    db: Arc<DbCache>,
    names: Arc<tokio::sync::RwLock<Arc<Names>>>,
    shutdown: Arc<tokio::sync::Notify>,
) -> Result<()> {
    use interprocess::local_socket::{tokio::prelude::*, GenericNamespaced, ListenerOptions};

    let pipe_name = crate::config::windows_pipe_name();
    let name = pipe_name.as_str().to_ns_name::<GenericNamespaced>()?;
    let opts = ListenerOptions::new().name(name);
    let listener = opts.create_tokio()?;

    eprintln!("[server] 监听 \\\\.\\pipe\\{}", pipe_name);

    loop {
        tokio::select! {
            _ = shutdown.notified() => {
                eprintln!("[server] 收到 Shutdown 请求，准备优雅退出");
                break;
            }
            accepted = listener.accept() => {
                let conn = accepted?;
                let db2 = Arc::clone(&db);
                let names2 = Arc::clone(&names);
                let shutdown2 = Arc::clone(&shutdown);

                tokio::spawn(async move {
                    if let Err(e) = handle_connection_windows(conn, db2, names2, shutdown2).await {
                        eprintln!("[server] 连接处理错误: {}", e);
                    }
                });
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
async fn handle_connection_windows(
    conn: interprocess::local_socket::tokio::Stream,
    db: Arc<DbCache>,
    names: Arc<tokio::sync::RwLock<Arc<Names>>>,
    shutdown: Arc<tokio::sync::Notify>,
) -> Result<()> {
    let (reader, mut writer) = tokio::io::split(conn);
    let mut lines = BufReader::new(reader).lines();

    let line = match lines.next_line().await? {
        Some(l) => l,
        None => return Ok(()),
    };

    let req: Request = match serde_json::from_str(&line) {
        Ok(r) => r,
        Err(e) => {
            let resp = Response::err(format!("JSON 解析错误: {}", e));
            writer.write_all(resp.to_json_line()?.as_bytes()).await?;
            return Ok(());
        }
    };

    let is_shutdown = matches!(req, Request::Shutdown);
    let resp = dispatch(req, &db, &names).await;
    writer.write_all(resp.to_json_line()?.as_bytes()).await?;
    let _ = writer.flush().await;
    if is_shutdown {
        shutdown.notify_waiters();
    }
    Ok(())
}

const CONTACT_REL: &str = "contact/contact.db";

/// 检测 `contact.db` / `-wal` mtime 变更，如有变化则自动刷新联系人缓存。
async fn current_names(
    db: &DbCache,
    names: &tokio::sync::RwLock<Arc<Names>>,
) -> Arc<Names> {
    let current = {
        let guard = names.read().await;
        Arc::clone(&*guard)
    };
    let live_sig = db.source_mtime_sig(CONTACT_REL);
    if live_sig == (0, 0) || live_sig == current.contact_mtime_sig {
        return current;
    }

    // 写锁内双检，避免并发请求重复重载 contact.db
    let mut guard = names.write().await;
    let live_sig = db.source_mtime_sig(CONTACT_REL);
    if live_sig == (0, 0) || live_sig == guard.contact_mtime_sig {
        return Arc::clone(&*guard);
    }
    match super::query::load_names(db).await {
        Ok(mut refreshed) => {
            refreshed.msg_db_keys = guard.msg_db_keys.clone();
            refreshed.biz_msg_db_keys = guard.biz_msg_db_keys.clone();
            let count = refreshed.map.len();
            let arc = Arc::new(refreshed);
            *guard = Arc::clone(&arc);
            eprintln!("[server] contact.db 已变更，自动刷新联系人缓存: {} 个", count);
            arc
        }
        Err(e) => {
            eprintln!("[server] 自动刷新联系人缓存失败（沿用旧缓存）: {:#}", e);
            Arc::clone(&*guard)
        }
    }
}

async fn dispatch(req: Request, db: &DbCache, names: &tokio::sync::RwLock<Arc<Names>>) -> Response {
    use super::query;
    use crate::ipc::Request::*;

    if matches!(req, Ping) {
        let contacts = names.read().await.map.len();
        return Response::ok(serde_json::json!({
            "pong": true,
            "pid": std::process::id(),
            "version": env!("CARGO_PKG_VERSION"),
            "contacts": contacts,
        }));
    }
    if matches!(req, Shutdown) {
        return Response::ok(serde_json::json!({
            "stopping": true,
            "pid": std::process::id(),
        }));
    }
    if matches!(req, ReloadConfig) {
        return match reload_config(db, names).await {
            Ok(v) => Response::ok(v),
            Err(e) => Response::err(e.to_string()),
        };
    }

    let names_arc = current_names(db, names).await;

    match req {
        Ping | Shutdown | ReloadConfig => unreachable!(),
        Sessions {
            limit,
            with_meta,
            debug_source,
        } => match query::q_sessions(db, &names_arc, limit, with_meta, debug_source).await {
            Ok(v) => Response::ok(v),
            Err(e) => Response::err(e.to_string()),
        },
        History {
            chat,
            limit,
            offset,
            since,
            until,
            after_ts,
            before_ts,
            msg_type,
            with_meta,
            debug_source,
        } => {
            match query::q_history(
                db,
                &names_arc,
                &chat,
                limit,
                offset,
                since,
                until,
                after_ts,
                before_ts,
                msg_type,
                with_meta,
                debug_source,
            )
            .await
            {
                Ok(v) => Response::ok(v),
                Err(e) => Response::err(e.to_string()),
            }
        }
        Search {
            keyword,
            chats,
            limit,
            since,
            until,
            msg_type,
            with_meta,
            debug_source,
        } => {
            match query::q_search(
                db,
                &names_arc,
                &keyword,
                chats,
                limit,
                since,
                until,
                msg_type,
                with_meta,
                debug_source,
            )
            .await
            {
                Ok(v) => Response::ok(v),
                Err(e) => Response::err(e.to_string()),
            }
        }
        Contacts {
            query,
            label,
            limit,
            friends_only,
        } => match super::query_ext::q_contacts_filtered(
            db,
            &names_arc,
            query.as_deref(),
            label.as_deref(),
            limit,
            friends_only,
        )
        .await
        {
            Ok(v) => Response::ok(v),
            Err(e) => Response::err(e.to_string()),
        },
        Labels => match super::query_ext::q_labels(db, &names_arc).await {
            Ok(v) => Response::ok(v),
            Err(e) => Response::err(e.to_string()),
        },
        CommonGroups { chats, intro_for } => {
            match super::query_ext::q_common_groups(db, &names_arc, chats, intro_for).await {
                Ok(v) => Response::ok(v),
                Err(e) => Response::err(e.to_string()),
            }
        }
        Announcements { chat, limit } => {
            match super::query_ext::q_announcements(db, &names_arc, chat, limit).await {
                Ok(v) => Response::ok(v),
                Err(e) => Response::err(e.to_string()),
            }
        }
        Context {
            chat,
            local_id,
            timestamp,
            before,
            after,
        } => {
            match super::query_ext::q_context(
                db, &names_arc, &chat, local_id, timestamp, before, after,
            )
            .await
            {
                Ok(v) => Response::ok(v),
                Err(e) => Response::err(e.to_string()),
            }
        }
        Record {
            chat,
            local_id,
            list,
            limit,
        } => match super::query_ext::q_record(db, &names_arc, &chat, local_id, list, limit).await {
            Ok(v) => Response::ok(v),
            Err(e) => Response::err(e.to_string()),
        },
        Revoked {
            chat,
            since,
            until,
            limit,
        } => match super::query_ext::q_revoked(db, &names_arc, chat, since, until, limit).await {
            Ok(v) => Response::ok(v),
            Err(e) => Response::err(e.to_string()),
        },
        Calls {
            chat,
            missed_only,
            since,
            until,
            limit,
        } => {
            match super::query_ext::q_calls(
                db,
                &names_arc,
                chat,
                missed_only,
                since,
                until,
                limit,
            )
            .await
            {
                Ok(v) => Response::ok(v),
                Err(e) => Response::err(e.to_string()),
            }
        }
        Solitaires {
            chat,
            query,
            since,
            until,
            limit,
        } => {
            match super::query_ext::q_solitaires(db, &names_arc, chat, query, since, until, limit)
                .await
            {
                Ok(v) => Response::ok(v),
                Err(e) => Response::err(e.to_string()),
            }
        }
        FriendRequests {
            direction,
            query,
            since,
            until,
            limit,
        } => {
            match super::query_ext::q_friend_requests(
                db, &names_arc, direction, query, since, until, limit,
            )
            .await
            {
                Ok(v) => Response::ok(v),
                Err(e) => Response::err(e.to_string()),
            }
        }
        BatchHistory {
            chats,
            chat_types,
            since,
            until,
            max_chats,
            per_chat_limit,
        } => {
            match super::query_ext::q_batch_history(
                db,
                &names_arc,
                chats,
                chat_types,
                since,
                until,
                max_chats,
                per_chat_limit,
            )
            .await
            {
                Ok(v) => Response::ok(v),
                Err(e) => Response::err(e.to_string()),
            }
        }
        Unread {
            limit,
            filter,
            with_meta,
            debug_source,
        } => match query::q_unread(db, &names_arc, limit, filter, with_meta, debug_source).await {
            Ok(v) => Response::ok(v),
            Err(e) => Response::err(e.to_string()),
        },
        Members { chat } => match query::q_members(db, &names_arc, &chat).await {
            Ok(v) => Response::ok(v),
            Err(e) => Response::err(e.to_string()),
        },
        NewMessages {
            state,
            limit,
            with_meta,
            debug_source,
        } => {
            match query::q_new_messages(db, &names_arc, state, limit, with_meta, debug_source).await
            {
                Ok(v) => Response::ok(v),
                Err(e) => Response::err(e.to_string()),
            }
        }
        Favorites {
            limit,
            fav_type,
            query,
        } => match query::q_favorites(db, limit, fav_type, query).await {
            Ok(v) => Response::ok(v),
            Err(e) => Response::err(e.to_string()),
        },
        Stats {
            chat,
            since,
            until,
            with_meta,
            debug_source,
        } => {
            match query::q_stats(db, &names_arc, &chat, since, until, with_meta, debug_source).await
            {
                Ok(v) => Response::ok(v),
                Err(e) => Response::err(e.to_string()),
            }
        }
        SnsNotifications {
            limit,
            since,
            until,
            include_read,
        } => {
            match query::q_sns_notifications(db, &names_arc, limit, since, until, include_read)
                .await
            {
                Ok(v) => Response::ok(v),
                Err(e) => Response::err(e.to_string()),
            }
        }
        SnsFeed {
            limit,
            since,
            until,
            user,
        } => match query::q_sns_feed(db, &names_arc, limit, since, until, user.as_deref()).await {
            Ok(v) => Response::ok(v),
            Err(e) => Response::err(e.to_string()),
        },
        SnsSearch {
            keyword,
            limit,
            since,
            until,
            user,
        } => {
            match query::q_sns_search(
                db,
                &names_arc,
                &keyword,
                limit,
                since,
                until,
                user.as_deref(),
            )
            .await
            {
                Ok(v) => Response::ok(v),
                Err(e) => Response::err(e.to_string()),
            }
        }
        Timeline {
            limit,
            offset,
            since,
            until,
            after_ts,
            msg_type,
            with_meta,
            debug_source,
        } => {
            match query::q_timeline(
                db,
                &names_arc,
                limit,
                offset,
                since,
                until,
                after_ts,
                msg_type,
                with_meta,
                debug_source,
            )
            .await
            {
                Ok(v) => Response::ok(v),
                Err(e) => Response::err(e.to_string()),
            }
        }
        BizArticles {
            limit,
            account,
            since,
            until,
            unread,
        } => {
            match query::q_biz_articles(db, &names_arc, limit, account, since, until, unread).await
            {
                Ok(v) => Response::ok(v),
                Err(e) => Response::err(e.to_string()),
            }
        }
        Attachments {
            chat,
            kinds,
            limit,
            offset,
            since,
            until,
            with_meta,
            debug_source,
        } => {
            match query::q_attachments(
                db,
                &names_arc,
                &chat,
                kinds,
                limit,
                offset,
                since,
                until,
                with_meta,
                debug_source,
            )
            .await
            {
                Ok(v) => Response::ok(v),
                Err(e) => Response::err(e.to_string()),
            }
        }
        Extract {
            attachment_id,
            output,
            overwrite,
        } => match query::q_extract(db, &names_arc, &attachment_id, &output, overwrite).await {
            Ok(v) => Response::ok(v),
            Err(e) => Response::err(e.to_string()),
        },
        SnsMediaExtract {
            tid,
            index,
            url,
            key,
            is_video,
            output,
            overwrite,
        } => match query::q_sns_media_extract(db, tid, index, url, key, is_video, &output, overwrite).await {
            Ok(v) => Response::ok(v),
            Err(e) => Response::err(e.to_string()),
        },
    }
}

/// 重新加载 all_keys.json，并刷新 Names（msg_db_keys / contact 显示名）。
async fn reload_config(
    db: &DbCache,
    names: &tokio::sync::RwLock<Arc<Names>>,
) -> Result<serde_json::Value> {
    use super::{collect_db_keys, extract_keys, is_biz_msg_db_key, is_msg_db_key};
    use crate::config;

    let cfg = config::load_config()?;
    let keys_content = tokio::fs::read_to_string(&cfg.keys_file)
        .await
        .map_err(|e| anyhow::anyhow!("读取密钥文件 {:?} 失败: {}", cfg.keys_file, e))?;
    let keys_raw: serde_json::Value = serde_json::from_str(&keys_content)?;
    let all_keys = extract_keys(&keys_raw);
    let key_count = all_keys.len();
    db.replace_keys(all_keys.clone()).await;

    let msg_db_keys = collect_db_keys(&all_keys, is_msg_db_key);
    let biz_msg_db_keys = collect_db_keys(&all_keys, is_biz_msg_db_key);

    let names_raw = super::query::load_names(db).await.unwrap_or_else(|e| {
        eprintln!("[server] reload: 加载联系人失败: {}", e);
        Names::default()
    });
    let mut new_names = names_raw;
    new_names.msg_db_keys = msg_db_keys.clone();
    new_names.biz_msg_db_keys = biz_msg_db_keys;
    let contact_count = new_names.map.len();
    {
        let mut guard = names.write().await;
        *guard = Arc::new(new_names);
    }

    eprintln!(
        "[server] ReloadConfig: keys={} msg_shards={} contacts={}",
        key_count,
        msg_db_keys.len(),
        contact_count
    );

    Ok(serde_json::json!({
        "reloaded": true,
        "keys": key_count,
        "msg_shards": msg_db_keys.len(),
        "contacts": contact_count,
    }))
}
