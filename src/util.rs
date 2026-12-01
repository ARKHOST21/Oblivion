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

/// Lowercase hex decoding; None on bad input or odd length. Works on
/// bytes so non-ASCII input is rejected instead of panicking.
pub fn hex_decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    fn digit(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        }
    }
    b.chunks_exact(2)
        .map(|p| match (digit(p[0]), digit(p[1])) {
            (Some(hi), Some(lo)) => Some(hi * 16 + lo),
            _ => None,
        })
        .collect()
}

/// Random 12-hex-char token used for maze URLs.
pub fn tok() -> String {
    use rand::RngCore;
    let mut b = [0u8; 6];
    rand::rng().fill_bytes(&mut b);
    hex_encode(&b)
}
