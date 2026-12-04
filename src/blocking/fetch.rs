//! Decoding of downloaded list bodies (compression autodetect + UTF-8).

use std::io::Read;

use anyhow::{Result, bail};

const GZIP: &[u8] = &[0x1f, 0x8b];
const ZSTD: &[u8] = &[0x28, 0xb5, 0x2f, 0xfd];
const XZ: &[u8] = &[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00];

/// Decode a list body: gzip, zstd and xz are detected by magic bytes and
/// decompressed (concatenated members included). The result is decoded as
/// lossy UTF-8 with a leading BOM stripped. Errors if the (decompressed) size
/// exceeds `max` bytes.
pub fn decode(bytes: &[u8], max: usize) -> Result<String> {
    let raw: Vec<u8> = if bytes.starts_with(GZIP) {
        read_capped(flate2::read::MultiGzDecoder::new(bytes), max, "gzip")?
    } else if bytes.starts_with(ZSTD) {
        read_capped(zstd::stream::read::Decoder::new(bytes)?, max, "zstd")?
    } else if bytes.starts_with(XZ) {
        read_capped(
            liblzma::read::XzDecoder::new_multi_decoder(bytes),
            max,
            "xz",
        )?
    } else {
        if bytes.len() > max {
            bail!("list body is {} bytes, exceeds limit of {max}", bytes.len());
        }
        bytes.to_vec()
    };
    let s = match String::from_utf8(raw) {
        Ok(s) => s,
        Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
    };
    Ok(match s.strip_prefix('\u{feff}') {
        Some(rest) => rest.to_string(),
        None => s,
    })
}

fn read_capped(r: impl Read, max: usize, what: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    r.take(max as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| anyhow::anyhow!("{what} decode failed: {e}"))?;
    if out.len() > max {
        bail!("decompressed {what} list exceeds limit of {max} bytes");
    }
    Ok(out)
}
