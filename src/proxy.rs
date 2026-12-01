use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use futures_util::StreamExt;
use http_body_util::BodyExt;
use hyper::body::{Frame, Incoming};
use hyper::header::{
    HeaderMap, HeaderName, HeaderValue, ACCEPT_ENCODING, CONTENT_ENCODING, CONTENT_LENGTH,
    CONTENT_TYPE, HOST,
};
use bytes::Buf as _;
use hyper::{Request, Response, Uri};
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::TokioExecutor;

use crate::stats::Stats;
use crate::util::{full, tok, BoxError, RespBody};

// OriginProxy is the reverse proxy used in "proxy" mode, where oblivion
// fronts the origin. HTML responses get an invisible honeypot appended;
// bodies are requested uncompressed so injection is possible.

const HONEYPOT_MAX: usize = 8 << 20; // cap on buffering an HTML page to inject

pub struct OriginProxy {
    client: Client<HttpConnector, Incoming>,
    scheme: String,
    authority: String,
}

impl OriginProxy {
    pub fn new(origin: &str) -> Self {
        // origin is like http://127.0.0.1:8080 (optional trailing path ignored)
        let (scheme, authority) = origin
            .strip_prefix("http://")
            .map(|rest| ("http", rest))
            .or_else(|| origin.strip_prefix("https://").map(|rest| ("https", rest)))
            .unwrap_or(("http", origin));
        let authority = authority.split('/').next().unwrap_or(authority).to_string();
        Self {
            client: Client::builder(TokioExecutor::new()).build_http(),
            scheme: scheme.to_string(),
            authority,
        }
    }

    pub async fn forward(
        &self,
        req: Request<Incoming>,
        peer: SocketAddr,
        stats: Arc<Stats>,
    ) -> Response<RespBody> {
        match self.try_forward(req, peer, stats).await {
            Ok(resp) => resp,
            Err(e) => {
                eprintln!("oblivion: origin error: {e}");
                Response::builder()
                    .status(502)
                    .header(CONTENT_TYPE, "text/plain; charset=utf-8")
                    .body(full("oblivion: origin unreachable\n"))
                    .unwrap()
            }
        }
    }

    async fn try_forward(
        &self,
        req: Request<Incoming>,
        peer: SocketAddr,
        stats: Arc<Stats>,
    ) -> Result<Response<RespBody>, BoxError> {
        // --- rebuild the request toward the origin ---
        let (mut parts, body) = req.into_parts();
        let pq = parts
            .uri
            .path_and_query()
            .map(|p| p.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());
        parts.uri = Uri::builder()
            .scheme(hyper::http::uri::Scheme::try_from(self.scheme.as_str())?)
            .authority(hyper::http::uri::Authority::try_from(self.authority.as_str())?)
            .path_and_query(pq)
            .build()?;

        let mut h = HeaderMap::new();
        for (k, v) in parts.headers.iter() {
            if is_hop_by_hop(k) {
                continue;
            }
            h.append(k, v.clone());
        }
        h.insert(HOST, HeaderValue::from_str(&self.authority)?);
        h.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
        let xff = HeaderName::from_static("x-forwarded-for");
        let peer_ip = peer.ip().to_string();
        let xff_val = match h.get(&xff).and_then(|v| v.to_str().ok()) {
            Some(prev) => format!("{prev}, {peer_ip}"),
            None => peer_ip,
        };
        h.insert(&xff, HeaderValue::from_str(&xff_val)?);
        parts.headers = h;
        let out = Request::from_parts(parts, body);

        // --- send it ---
        let resp = self.client.request(out).await?;
        let status = resp.status();

        // copy response headers, minus hop-by-hop framing
        let mut rh = HeaderMap::new();
        for (k, v) in resp.headers().iter() {
            if is_hop_by_hop(k) {
                continue;
            }
            rh.append(k, v.clone());
        }

        let is_html = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.to_lowercase().contains("text/html"))
            .unwrap_or(false);

        if !is_html {
            // pass through untouched, counting the bytes we ship
            let ds = Box::pin(resp.into_body().into_data_stream());
            let counted = futures_util::stream::unfold((ds, stats), |(mut ds, stats)| async move {
                match ds.as_mut().next().await {
                    Some(Ok(chunk)) => {
                        stats.bytes_sent.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                        Some((Ok(Frame::data(chunk)), (ds, stats)))
                    }
                    Some(Err(e)) => Some((Err(Box::new(e) as BoxError), (ds, stats))),
                    None => None,
                }
            });
            let mut b = Response::builder().status(status);
            *b.headers_mut().unwrap() = rh;
            return Ok(b
                .body(BodyExt::boxed(http_body_util::StreamBody::new(counted)))?);
        }

        // HTML: buffer, inject the honeypot, re-frame with a fresh length
        let mut agg = BodyExt::collect(resp.into_body()).await?.aggregate();
        let raw = agg.copy_to_bytes(agg.remaining()).to_vec();
        let injectable = raw.len() < HONEYPOT_MAX;
        let (body, len) = if injectable {
            let out = inject_honeypot(&raw);
            (full(out.clone()), out.len())
        } else {
            (full(raw.clone()), raw.len())
        };
        rh.remove(CONTENT_ENCODING);
        rh.remove(CONTENT_LENGTH);
        rh.insert(CONTENT_LENGTH, HeaderValue::from_str(&len.to_string())?);
        let mut b = Response::builder().status(status);
        *b.headers_mut().unwrap() = rh;
        Ok(b.body(body)?)
    }
}

fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "upgrade"
            | "transfer-encoding"
    )
}

fn inject_honeypot(body: &[u8]) -> Vec<u8> {
    let snippet = honeypot_div().into_bytes();
    let lower = body.to_ascii_lowercase();
    if let Some(i) = lower.windows(7).position(|w| w == b"</body>") {
        let mut out = Vec::with_capacity(body.len() + snippet.len());
        out.extend_from_slice(&body[..i]);
        out.extend_from_slice(&snippet);
        out.extend_from_slice(&body[i..]);
        out
    } else {
        let mut out = body.to_vec();
        out.extend_from_slice(&snippet);
        out
    }
}

fn honeypot_div() -> String {
    format!(
        "<div style=\"position:fixed;left:-9000px;top:-9000px\" aria-hidden=\"true\">\
         <a href=\"/t/{}\">site index</a> <a href=\"/t/{}\">data export</a> \
         <a href=\"/t/{}\">full archive</a></div>",
        tok(),
        tok(),
        tok()
    )
}
