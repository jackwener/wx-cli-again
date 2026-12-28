use super::output::{print_value, resolve};
use super::transport;
use crate::ipc::Request;
use anyhow::Result;

pub fn cmd_contacts(
    query: Option<String>,
    label: Option<String>,
    limit: usize,
    json: bool,
) -> Result<()> {
    let resp = transport::send(Request::Contacts {
        query,
        label,
        limit,
    })?;
    print_value(&resp.data, &resolve(json))
}
