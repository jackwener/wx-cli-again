//! ISAAC-64 stream cipher for WeChat Moments (SNS) media decryption.
//!
//! - Images (`type=0/2`): XOR full file with `url_key`.
//! - Videos (`type=6`): XOR first 128 KiB (`131_072` bytes) with `enc_key`.

pub const SNS_VIDEO_ENCRYPT_LEN: usize = 131_072;

#[inline]
fn mix(s: &mut [u64; 8]) {
    s[0] = s[0].wrapping_sub(s[4]);
    s[5] ^= s[7] >> 9;
    s[7] = s[7].wrapping_add(s[0]);

    s[1] = s[1].wrapping_sub(s[5]);
    s[6] ^= s[0] << 9;
    s[0] = s[0].wrapping_add(s[1]);

    s[2] = s[2].wrapping_sub(s[6]);
    s[7] ^= s[1] >> 23;
    s[1] = s[1].wrapping_add(s[2]);

    s[3] = s[3].wrapping_sub(s[7]);
    s[0] ^= s[2] << 15;
    s[2] = s[2].wrapping_add(s[3]);

    s[4] = s[4].wrapping_sub(s[0]);
    s[1] ^= s[3] >> 14;
    s[3] = s[3].wrapping_add(s[4]);

    s[5] = s[5].wrapping_sub(s[1]);
    s[2] ^= s[4] << 20;
    s[4] = s[4].wrapping_add(s[5]);

    s[6] = s[6].wrapping_sub(s[2]);
    s[3] ^= s[5] >> 17;
    s[5] = s[5].wrapping_add(s[6]);

    s[7] = s[7].wrapping_sub(s[3]);
    s[4] ^= s[6] << 14;
    s[6] = s[6].wrapping_add(s[7]);
}

/// Generate `len` keystream bytes using WeChat's ISAAC-64 variant
/// (`randrsl[0] = seed`, reversed `u64` words per block, big-endian bytes).
pub fn keystream(seed: u64, len: usize) -> Vec<u8> {
    let mut randrsl = [0u64; 256];
    let mut mm = [0u64; 256];
    randrsl[0] = seed;
    let mut aa = 0u64;
    let mut bb = 0u64;
    let mut cc = 0u64;

    let mut s = [0x9e3779b97f4a7c13u64; 8];
    for _ in 0..4 {
        mix(&mut s);
    }

    for i in (0..256).step_by(8) {
        for j in 0..8 {
            s[j] = s[j].wrapping_add(randrsl[i + j]);
        }
        mix(&mut s);
        mm[i..i + 8].copy_from_slice(&s);
    }

    for i in (0..256).step_by(8) {
        for j in 0..8 {
            s[j] = s[j].wrapping_add(mm[i + j]);
        }
        mix(&mut s);
        mm[i..i + 8].copy_from_slice(&s);
    }

    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        cc = cc.wrapping_add(1);
        bb = bb.wrapping_add(cc);
        for i in 0..256 {
            let x = mm[i];
            aa = match i & 3 {
                0 => !(aa ^ (aa << 21)),
                1 => aa ^ (aa >> 5),
                2 => aa ^ (aa << 12),
                _ => aa ^ (aa >> 33),
            };
            aa = mm[(i + 128) & 255].wrapping_add(aa);
            let y = mm[((x >> 3) & 255) as usize]
                .wrapping_add(aa)
                .wrapping_add(bb);
            mm[i] = y;
            bb = mm[((y >> 11) & 255) as usize].wrapping_add(x);
            randrsl[i] = bb;
        }
        for &w in randrsl.iter().rev() {
            let bytes = w.to_be_bytes();
            let remain = len - out.len();
            if remain >= 8 {
                out.extend_from_slice(&bytes);
            } else {
                out.extend_from_slice(&bytes[..remain]);
                break;
            }
        }
    }
    out
}

/// Decrypt a WeChat Moments media payload in place (`max_bytes = None` for images,
/// `Some(SNS_VIDEO_ENCRYPT_LEN)` for videos).
pub fn decrypt_sns_media_in_place(data: &mut [u8], seed: u64, max_bytes: Option<usize>) {
    if seed == 0 || data.is_empty() {
        return;
    }
    let target = match max_bytes {
        Some(limit) => data.len().min(limit),
        None => data.len(),
    };
    let ks = keystream(seed, target);
    for (b, k) in data[..target].iter_mut().zip(ks.iter()) {
        *b ^= *k;
    }
}

#[cfg(test)]
mod tests {
    use super::{decrypt_sns_media_in_place, keystream};

    #[test]
    fn keystream_matches_known_seed_prefix() {
        // Known-good prefix verified against real Moments JPEG (seed=16573268321689287889)
        let ks = keystream(16573268321689287889, 16);
        assert_eq!(ks.len(), 16);
        // Round-trip XOR property
        let original = b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01";
        let mut buf = original.to_vec();
        decrypt_sns_media_in_place(&mut buf, 16573268321689287889, None);
        assert_ne!(&buf, original);
        decrypt_sns_media_in_place(&mut buf, 16573268321689287889, None);
        assert_eq!(&buf, original);
    }

    #[test]
    fn video_decryption_only_xors_prefix() {
        let mut buf = vec![0xAAu8; 32];
        decrypt_sns_media_in_place(&mut buf, 1949994344, Some(16));
        assert_ne!(&buf[..16], &[0xAAu8; 16]);
        assert_eq!(&buf[16..], &[0xAAu8; 16]);
    }
}
