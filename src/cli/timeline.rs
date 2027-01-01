//! `wx timeline` — 跨会话按时间拉取消息

use super::history::{parse_time, parse_time_end, parse_timeline_cursor};
use super::output::{emit_warnings, print_response, OutputOpts};
use super::transport;
use crate::ipc::Request;
use anyhow::Result;

pub fn cmd_timeline(
    limit: usize,
    offset: usize,
    since: Option<String>,
    until: Option<String>,
    after: Option<String>,
    msg_type: Option<String>,
    opts: OutputOpts,
) -> Result<()> {
    let since_ts = since.as_deref().map(parse_time).transpose()?;
    let until_ts = until.as_deref().map(parse_time_end).transpose()?;
    let after_cur = after.as_deref().map(parse_timeline_cursor).transpose()?;
    let type_val = match msg_type.as_deref() {
        Some(s) => Some(super::history::parse_msg_type_required(s)?),
        None => None,
    };
    let (with_meta, debug_source) = opts.request_flags();

    let resp = transport::send(Request::Timeline {
        limit,
        offset,
        since: since_ts,
        until: until_ts,
        after_ts: after_cur.as_ref().map(|c| c.ts),
        after_username: after_cur.as_ref().and_then(|c| c.username.clone()),
        after_local_id: after_cur.and_then(|c| c.local_id),
        msg_type: type_val,
        with_meta,
        debug_source,
    })?;
    emit_warnings(&resp.data);
    print_response(&resp.data, &opts)
}
