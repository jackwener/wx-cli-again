use super::history::{parse_time, parse_time_end};
use super::output::{emit_warnings, print_response, OutputOpts};
use super::transport;
use crate::ipc::Request;
use anyhow::Result;

#[allow(clippy::too_many_arguments)]
pub fn cmd_search(
    keyword: String,
    chats: Vec<String>,
    limit: usize,
    since: Option<String>,
    until: Option<String>,
    msg_type: Option<String>,
    fast: bool,
    opts: OutputOpts,
) -> Result<()> {
    let since_ts = since.as_deref().map(parse_time).transpose()?;
    let until_ts = until.as_deref().map(parse_time_end).transpose()?;
    let type_val = match msg_type.as_deref() {
        Some(s) => Some(super::history::parse_msg_type_required(s)?),
        None => None,
    };
    let chats_opt = if chats.is_empty() { None } else { Some(chats) };

    if fast {
        let res = crate::index::search(
            &keyword,
            chats_opt.as_deref(),
            since_ts,
            until_ts,
            type_val,
            limit,
        )?;
        let val = serde_json::to_value(res)?;
        return print_response(&val, &opts);
    }

    let (with_meta, debug_source) = opts.request_flags();

    let req = Request::Search {
        keyword,
        chats: chats_opt,
        limit,
        since: since_ts,
        until: until_ts,
        msg_type: type_val,
        with_meta,
        debug_source,
    };

    let resp = transport::send(req)?;
    emit_warnings(&resp.data);
    print_response(&resp.data, &opts)
}
