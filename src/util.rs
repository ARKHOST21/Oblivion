// Small helpers and shared types used across modules.

use hyper::body::Bytes;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type RespBody = http_body_util::combinators::BoxBody<Bytes, BoxError>;

/// A complete in-memory body.
pub fn full(t: impl Into<Bytes>) -> RespBody {
    use http_body_util::{BodyExt, Full};
    Full::new(t.into())
        .map_err(|never| -> BoxError { match never {} })
        .boxed()
}

/// Lowercase hex encoding.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Lowercase hex decoding; None on bad input or odd length.
pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let chars: Vec<char> = s.chars().collect();
    for pair in chars.chunks(2) {
        let hi = pair[0].to_digit(16)?;
        let lo = pair[1].to_digit(16)?;
        out.push((hi * 16 + lo) as u8);
    }
    Some(out)
}

/// Random 12-hex-char token used for maze URLs.
pub fn tok() -> String {
    use rand::RngCore;
    let mut b = [0u8; 6];
    rand::rng().fill_bytes(&mut b);
    hex_encode(&b)
}
