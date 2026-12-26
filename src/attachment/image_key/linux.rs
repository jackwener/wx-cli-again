//! Linux V2 image AES key extraction.
//!
//! Linux WeChat 4.x stores the same numeric account code inside `kvcomm` files
//! under `~/.xwechat/net/kvcomm/` (for example `<code>_<seq>_..._input.statistic`
//! or `monitordata_<code>_<...>`). The V2 image key derivation matches macOS:
//!
//! - `aes_key = md5(format!("{}{}", code, wxid)).hex()[:16]`
//! - `xor_key = (code & 0xff) as u8`

use anyhow::{bail, Result};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crate::config;

use super::{
    attach_root_for_db_dir, configured_db_dir_for_wxid, find_v2_template_ciphertexts,
    join_components, normalize_wxid, verify_aes_key, wxid_from_db_dir, ImageKeyMaterial,
    ImageKeyProvider,
};

pub struct LinuxImageKeyProvider {
    configured_db_dir: Result<PathBuf, String>,
    cache: Mutex<HashMap<String, ImageKeyMaterial>>,
}

impl LinuxImageKeyProvider {
    pub fn from_current_config() -> Self {
        let configured_db_dir = config::load_config()
            .map(|cfg| cfg.db_dir)
            .map_err(|err| err.to_string());
        Self {
            configured_db_dir,
            cache: Mutex::new(HashMap::new()),
        }
    }
}

impl ImageKeyProvider for LinuxImageKeyProvider {
    fn get_key(&self, wxid: &str) -> Result<ImageKeyMaterial> {
        let cache_key = normalize_wxid(wxid);
        if let Some(found) = self.cache.lock().unwrap().get(&cache_key).copied() {
            return Ok(found);
        }

        let configured_db_dir = self
            .configured_db_dir
            .as_ref()
            .map_err(|err| anyhow::anyhow!("读取 config.db_dir 失败: {}", err))?;
        let db_dir = configured_db_dir_for_wxid(configured_db_dir, wxid);
        let attach_dir = attach_root_for_db_dir(&db_dir);
        let key = derive_key_for_paths(&db_dir, &attach_dir)?;
        self.cache.lock().unwrap().insert(cache_key, key);
        Ok(key)
    }
}

fn derive_key_for_paths(db_dir: &Path, attach_dir: &Path) -> Result<ImageKeyMaterial> {
    let templates = find_v2_template_ciphertexts(attach_dir, 3, 64)?;
    if templates.is_empty() {
        bail!("在 {} 下找不到 V2 模板文件", attach_dir.display());
    }

    if let Some(found) = find_via_kvcomm(db_dir, &templates)? {
        return Ok(found);
    }

    bail!(
        "Linux V2 图片 key 派生失败（未在 kvcomm 中找到匹配当前 V2 样本的 code）。\n{}",
        super::IMAGE_KEY_MISSING_HINT
    )
}

fn find_via_kvcomm(db_dir: &Path, templates: &[[u8; 16]]) -> Result<Option<ImageKeyMaterial>> {
    let wxids = collect_wxid_candidates(db_dir);
    if wxids.is_empty() {
        return Ok(None);
    }

    for kvcomm_dir in derive_kvcomm_dir_candidates(db_dir) {
        if !kvcomm_dir.is_dir() {
            continue;
        }
        let codes = collect_kvcomm_codes(&kvcomm_dir)?;
        for wxid in &wxids {
            for code in &codes {
                let candidate = derive_image_key_material(*code, wxid);
                if verify_aes_key(&candidate.aes_key, templates) {
                    return Ok(Some(candidate));
                }
            }
        }
    }
    Ok(None)
}

fn derive_image_key_material(code: u32, wxid: &str) -> ImageKeyMaterial {
    let xor_key = (code & 0xFF) as u8;
    let digest = format!("{:x}", md5::compute(format!("{}{}", code, wxid)));
    let mut aes_key = [0u8; 16];
    aes_key.copy_from_slice(&digest.as_bytes()[..16]);
    ImageKeyMaterial { aes_key, xor_key }
}

fn collect_wxid_candidates(db_dir: &Path) -> Vec<String> {
    let Some(raw) = wxid_from_db_dir(db_dir) else {
        return Vec::new();
    };
    let mut out = vec![raw.clone()];
    let normalized = normalize_wxid(&raw);
    if normalized != raw {
        out.push(normalized);
    }
    out
}

fn derive_kvcomm_dir_candidates(db_dir: &Path) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(env_dir) = std::env::var_os("WX_KVCOMM_DIR") {
        let path = PathBuf::from(env_dir);
        if !path.as_os_str().is_empty() {
            candidates.push(path);
        }
    }

    let parts: Vec<String> = db_dir
        .components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect();
    if let Some(idx) = parts.iter().position(|part| part == "xwechat_files") {
        let root = join_components(&parts[..idx]);
        candidates.push(root.join(".xwechat/net/kvcomm"));
        candidates.push(root.join("xwechat/net/kvcomm"));
        candidates.push(root.join("app_data/net/kvcomm"));
    }

    if let Some(home) = dirs::home_dir() {
        candidates.push(home.join(".xwechat/net/kvcomm"));
        if let Some(xdg_data) = std::env::var_os("XDG_DATA_HOME") {
            let xdg = PathBuf::from(xdg_data);
            if !xdg.as_os_str().is_empty() {
                candidates.push(xdg.join("xwechat/net/kvcomm"));
            }
        }
    }

    let mut dedup = Vec::new();
    for candidate in candidates {
        if !dedup.contains(&candidate) {
            dedup.push(candidate);
        }
    }
    dedup
}

fn collect_kvcomm_codes(kvcomm_dir: &Path) -> Result<Vec<u32>> {
    let mut codes = BTreeSet::new();
    for entry in std::fs::read_dir(kvcomm_dir)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(|value| value.to_string()) else {
            continue;
        };
        let code_str = if let Some(rest) = name.strip_prefix("key_") {
            rest.split_once('_').map(|(code, _)| code)
        } else if let Some(rest) = name.strip_prefix("monitordata_") {
            rest.split_once('_').map(|(code, _)| code)
        } else if name.ends_with(".statistic") {
            name.split_once('_').map(|(code, _)| code)
        } else {
            None
        };
        if let Some(raw_code) = code_str {
            if let Ok(code) = raw_code.parse::<u32>() {
                codes.insert(code);
            }
        }
    }
    Ok(codes.into_iter().collect())
}

#[cfg(test)]
mod tests {
    use super::{collect_kvcomm_codes, derive_image_key_material, derive_key_for_paths};
    use crate::attachment::decoder::V2_MAGIC;
    use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
    use aes::Aes128;
    use std::fs;
    use std::path::PathBuf;

    fn temp_dir(label: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "wx-cli-image-key-linux-{}-{}-{:?}",
            label,
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn collects_codes_from_linux_kvcomm_filenames() {
        let dir = temp_dir("codes");
        fs::write(dir.join("123456789_999_1_1700000000_2_3600_input.statistic"), b"").unwrap();
        fs::write(dir.join("monitordata_234567890_20811"), b"").unwrap();
        fs::write(dir.join("key_345678901_extra.statistic"), b"").unwrap();
        fs::write(dir.join("config.ini"), b"").unwrap();

        let codes = collect_kvcomm_codes(&dir).unwrap();
        assert_eq!(codes, vec![123456789, 234567890, 345678901]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn derives_key_from_linux_kvcomm_and_v2_template() {
        let root = temp_dir("derive");
        let db_dir = root.join("xwechat_files/wxid_demo1234_abcd/db_storage");
        let attach_dir = root.join("xwechat_files/wxid_demo1234_abcd/msg/attach");
        let kvcomm_dir = root.join(".xwechat/net/kvcomm");
        fs::create_dir_all(&db_dir).unwrap();
        fs::create_dir_all(&attach_dir).unwrap();
        fs::create_dir_all(&kvcomm_dir).unwrap();

        let code = 123456789u32;
        let expected = derive_image_key_material(code, "wxid_demo1234");
        fs::write(
            kvcomm_dir.join(format!("{}_1_1_1700000000_2_3600_input.statistic", code)),
            b"",
        )
        .unwrap();

        let mut plaintext = [0u8; 16];
        plaintext[..4].copy_from_slice(b"wxgf");
        let cipher = Aes128::new((&expected.aes_key).into());
        let mut block = GenericArray::clone_from_slice(&plaintext);
        cipher.encrypt_block(&mut block);

        let mut sample = Vec::with_capacity(0x20);
        sample.extend_from_slice(&V2_MAGIC);
        sample.resize(0x0F, 0);
        sample.extend_from_slice(&block);
        sample.push(0xD9 ^ expected.xor_key);
        fs::write(attach_dir.join("sample_t.dat"), sample).unwrap();

        let actual = derive_key_for_paths(&db_dir, &attach_dir).unwrap();
        assert_eq!(actual, expected);
        let _ = fs::remove_dir_all(&root);
    }
}
