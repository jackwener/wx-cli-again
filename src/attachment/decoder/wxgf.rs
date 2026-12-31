//! WeChat 4 WXGF/WXAM image container support.
//!
//! `wxgf` is not a normal image format. It is a private WeChat container whose
//! largest data partition is usually an Annex B HEVC bitstream. We keep the
//! parser tiny: find HEVC start codes after the WXGF header, validate the
//! 4-byte big-endian length immediately before the start code, then hand the
//! largest partition to ffmpeg.

use anyhow::{anyhow, bail, Context, Result};
use std::io::Write;
use std::process::{Command, Stdio};

const WXGF_MAGIC: &[u8; 4] = b"wxgf";
const FFMPEG_ENV: &str = "WX_FFMPEG";

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WxgfPartition {
    pub offset: usize,
    pub size: usize,
    pub ratio: f64,
}

#[derive(Debug)]
pub struct WxgfJpeg {
    pub data: Vec<u8>,
    pub partition: WxgfPartition,
    pub ffmpeg: String,
}

/// Return the largest HEVC Annex B partition inside a WXGF/WXAM container.
pub fn largest_partition(data: &[u8]) -> Result<WxgfPartition> {
    if data.len() < 15 || !data[..4].eq_ignore_ascii_case(WXGF_MAGIC) {
        bail!("invalid WXGF image container");
    }

    let header_len = data[4] as usize;
    if header_len >= data.len() {
        bail!("invalid WXGF header length {}", header_len);
    }

    let mut best: Option<WxgfPartition> = None;
    let mut offset = header_len.max(4);
    while offset < data.len() {
        let size = u32::from_be_bytes(data[offset - 4..offset].try_into().unwrap()) as usize;
        if let Some(chunk) = data[offset..].get(..size) {
            if chunk.starts_with(&[0, 0, 0, 1]) || chunk.starts_with(&[0, 0, 1]) {
                if best.is_none_or(|part| part.size < size) {
                    best = Some(WxgfPartition {
                        offset,
                        size,
                        ratio: size as f64 / data.len() as f64,
                    });
                }
                offset += size;
                continue;
            }
        }
        offset += 1;
    }
    best.ok_or_else(|| anyhow!("WXGF image has no valid HEVC partition"))
}

/// Convert a WXGF/WXAM image to JPEG through ffmpeg.
///
/// The ffmpeg path is resolved from `WX_FFMPEG`, then falls back to `ffmpeg` in
/// PATH. This avoids adding Python or native HEVC decoder dependencies.
pub fn transcode_to_jpeg(data: &[u8]) -> Result<WxgfJpeg> {
    let partition = largest_partition(data)?;
    let hevc = &data[partition.offset..partition.offset + partition.size];
    let ffmpeg = std::env::var(FFMPEG_ENV).unwrap_or_else(|_| "ffmpeg".to_string());

    let mut child = Command::new(&ffmpeg)
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "hevc",
            "-i",
            "-",
            "-vframes",
            "1",
            "-c:v",
            "mjpeg",
            "-q:v",
            "4",
            "-f",
            "image2pipe",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| {
            format!(
                "启动 ffmpeg 失败；请安装 ffmpeg 或用 {FFMPEG_ENV} 指定路径，或用 wx extract --raw 导出原始 WXGF"
            )
        })?;

    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| anyhow!("ffmpeg stdin 不可用"))?;
    let output = std::thread::scope(|scope| -> Result<_> {
        let writer = scope.spawn(move || stdin.write_all(hevc));
        let output = child.wait_with_output().context("等待 ffmpeg 转码失败")?;
        let result = writer
            .join()
            .map_err(|_| anyhow!("ffmpeg writer panicked"))?;
        if output.status.success() {
            if let Err(e) = result {
                if e.kind() != std::io::ErrorKind::BrokenPipe {
                    return Err(e.into());
                }
            }
        }
        Ok(output)
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "ffmpeg 转码 WXGF/HEVC 失败：{}",
            stderr.trim().chars().take(800).collect::<String>()
        );
    }
    if output.stdout.is_empty() {
        bail!("ffmpeg 转码 WXGF/HEVC 成功但没有输出 JPEG 数据");
    }

    Ok(WxgfJpeg {
        data: output.stdout,
        partition,
        ffmpeg,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_start_codes_prefer_larger_image() {
        let mut bytes = b"WXGF\x05".to_vec();
        bytes.extend([0, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0, 6, 0, 0, 1, 7, 8, 9]);
        assert_eq!(largest_partition(&bytes).unwrap().size, 6);
    }

    #[test]
    #[ignore = "requires ffmpeg with libx265"]
    fn ffmpeg_round_trip() {
        let hevc = Command::new("ffmpeg")
            .args([
                "-v",
                "error",
                "-f",
                "lavfi",
                "-i",
                "color=red:s=64x64",
                "-frames:v",
                "1",
                "-c:v",
                "libx265",
                "-f",
                "hevc",
                "-",
            ])
            .output()
            .unwrap();
        assert!(hevc.status.success());
        let mut data = b"wxgf\x05".to_vec();
        data.extend((hevc.stdout.len() as u32).to_be_bytes());
        data.extend(hevc.stdout);
        let out = transcode_to_jpeg(&data).unwrap();
        assert!(out.data.starts_with(&[0xff, 0xd8]) && out.data.ends_with(&[0xff, 0xd9]));
    }

    #[test]
    fn finds_largest_partition() {
        let mut data = b"wxgf".to_vec();
        data.push(19); // header length
        data.extend_from_slice(&[0; 14]);

        data.extend_from_slice(&4u32.to_be_bytes());
        data.extend_from_slice(&[0, 0, 0, 1]);
        data.extend_from_slice(&[1, 2, 3, 4]);

        let second_offset = data.len() + 4;
        data.extend_from_slice(&8u32.to_be_bytes());
        data.extend_from_slice(&[0, 0, 0, 1]);
        data.extend_from_slice(&[5, 6, 7, 8, 9, 10, 11, 12]);

        let p = largest_partition(&data).unwrap();
        assert_eq!(p.offset, second_offset);
        assert_eq!(p.size, 8);
    }

    #[test]
    fn rejects_non_wxgf() {
        let err = largest_partition(b"not wxgf").unwrap_err().to_string();
        assert!(err.contains("WXGF"));
    }
}
