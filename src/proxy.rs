use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use futures_util::StreamExt;
use http_body_util::BodyExt;
use hyper::body::{Bytes, Frame, Incoming};
use hyper::header::{
    HeaderMap, HeaderName, HeaderValue, ACCEPT_ENCODING, CONNECTION, CONTENT_ENCODING,
    CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, HOST,
};
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::TokioExecutor;

use crate::stats::Stats;
use crate::util::{full, tok, BoxError, RespBody};

// OriginProxy is the reverse proxy used in "proxy" mode, where oblivion
// fronts the origin. Qualifying HTML responses get an invisible honeypot
// appended; bodies are requested uncompressed so injection is possible.

// Cap on buffering an HTML page to inject. Larger HTML responses are
// streamed through untouched instead of being held in memory.
const HONEYPOT_MAX: usize = 8 << 20;

pub struct OriginProxy {
    client: Client<HttpConnector, Incoming>,
    origin_authority: String,
}

impl OriginProxy {
    pub fn new(origin: &str) -> Result<Self, String> {
        // origin is like http://127.0.0.1:8080 (optional trailing path ignored)
        let (scheme, rest) = origin
            .strip_prefix("http://")
            .map(|r| ("http", r))
            .or_else(|| origin.strip_prefix("https://").map(|r| ("https", r)))
            .unwrap_or(("http", origin));
        if scheme == "https" {
            return Err(
                "--origin https:// is not supported: oblivion's proxy speaks plain HTTP; \
                 terminate TLS upstream and point --origin at the plain HTTP listener"
                    .to_string(),
            );
        }
        let authority = rest.split('/').next().unwrap_or(rest).to_string();
        if authority.is_empty() {
            return Err(format!("bad --origin {origin:?}"));
        }
        Ok(Self {
            client: Client::builder(TokioExecutor::new()).build_http(),
            origin_authority: authority,
        })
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
            .scheme(hyper::http::uri::Scheme::try_from("http")?)
            .authority(hyper::http::uri::Authority::try_from(
                self.origin_authority.as_str(),
            )?)
            .path_and_query(pq)
            .build()?;

        // Hop-by-hop headers go, including any the Connection header names.
        let conn_tokens = connection_tokens(&parts.headers);
        let client_host = parts
            .headers
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let mut h = HeaderMap::new();
        for (k, v) in parts.headers.iter() {
            if is_hop_by_hop(k, &conn_tokens) {
                continue;
            }
            h.append(k, v.clone());
        }
        // Keep the client's Host so virtual-hosted origins and absolute
        // redirects stay correct; only invent one when the client sent none.
        if client_host.is_none() {
            h.insert(HOST, HeaderValue::from_str(&self.origin_authority)?);
        }
        if let Some(hv) = &client_host {
            let xfh = HeaderName::from_static("x-forwarded-host");
            h.insert(&xfh, HeaderValue::from_str(hv)?);
        }
        h.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
        let xff = HeaderName::from_static("x-forwarded-for");
        let peer_ip = peer.ip().to_string();
        let xff_val = match h.get(&xff).and_then(|v| v.to_str().ok()) {
            Some(prev) => format!("{prev}, {peer_ip}"),
            None => peer_ip,
        };
        h.insert(&xff, HeaderValue::from_str(&xff_val)?);
        let method = parts.method.clone();
        parts.headers = h;
        let out = Request::from_parts(parts, body);

        // --- send it ---
        let resp = self.client.request(out).await?;
        let status = resp.status();

        // copy response headers, minus hop-by-hop framing
        let resp_conn_tokens = connection_tokens(resp.headers());
        let mut rh = HeaderMap::new();
        for (k, v) in resp.headers().iter() {
            if is_hop_by_hop(k, &resp_conn_tokens) {
                continue;
            }
            rh.append(k, v.clone());
        }

        let is_html = rh
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.to_lowercase().contains("text/html"))
            .unwrap_or(false);
        let compressible = rh
            .get(CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.trim().is_empty() || v.trim().eq_ignore_ascii_case("identity"))
            .unwrap_or(true);

        // Only ever inject into plain, complete, successful HTML. Anything
        // else (HEAD, ranges, non-200, compressed, 204/304) passes through
        // untouched, so the body is never touched by us.
        let injectable = is_html
            && compressible
            && method != Method::HEAD
            && status == StatusCode::OK
            && rh.get(CONTENT_RANGE).is_none();

        if !injectable {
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
            return Ok(b.body(BodyExt::boxed(http_body_util::StreamBody::new(counted)))?);
        }

        // HTML: buffer up to the cap; if it overflows, ship what we hold
        // plus the remainder untouched rather than growing the buffer.
        let mut ds = Box::pin(resp.into_body().into_data_stream());
        let mut buf: Vec<u8> = Vec::new();
        let mut pending: Option<Bytes> = None;
        loop {
            match ds.as_mut().next().await {
                Some(Ok(chunk)) => {
                    if buf.len() + chunk.len() > HONEYPOT_MAX {
                        pending = Some(chunk);
                        break;
                    }
                    buf.extend_from_slice(&chunk);
                }
                Some(Err(e)) => return Err(e.into()),
                None => break,
            }
        }

        if let Some(pending) = pending {
            let rest = futures_util::stream::unfold(
                (ds, stats),
                |(mut ds, stats)| async move {
                    match ds.as_mut().next().await {
                        Some(Ok(chunk)) => {
                            stats.bytes_sent.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                            Some((Ok(Frame::data(chunk)), (ds, stats)))
                        }
                        Some(Err(e)) => Some((Err(Box::new(e) as BoxError), (ds, stats))),
                        None => None,
                    }
                },
            );
            let prefix = futures_util::stream::iter(vec![
                Ok::<_, BoxError>(Frame::data(Bytes::from(buf))),
                Ok::<_, BoxError>(Frame::data(pending)),
            ]);
            let mut b = Response::builder().status(status);
            *b.headers_mut().unwrap() = rh;
            return Ok(b.body(BodyExt::boxed(http_body_util::StreamBody::new(
                prefix.chain(rest),
            )))?);
        }

        // whole body is in memory and under the cap: inject
        let out = inject_honeypot(&buf);
        rh.remove(ETAG); // the body changed, so any strong validator is now wrong
        rh.remove(CONTENT_LENGTH);
        rh.insert(
            CONTENT_LENGTH,
            HeaderValue::from_str(&out.len().to_string())?,
        );
        let mut b = Response::builder().status(status);
        *b.headers_mut().unwrap() = rh;
        Ok(b.body(full(out))?)
    }
}

fn connection_tokens(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|t| t.trim().to_ascii_lowercase())
        .filter(|t| !t.is_empty())
        .collect()
}

fn is_hop_by_hop(name: &HeaderName, conn_tokens: &[String]) -> bool {
    if matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "upgrade"
            | "transfer-encoding"
    ) {
        return true;
    }
    conn_tokens.iter().any(|t| t == name.as_str())
}

fn inject_honeypot(body: &[u8]) -> Vec<u8> {
    let snippet = honeypot_div().into_bytes();
    let lower = body.to_ascii_lowercase();
    // last </body>: the first can sit inside an inline <script> or comment
    if let Some(i) = lower.windows(7).rposition(|w| w == b"</body>") {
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
         <a tabindex=\"-1\" href=\"/t/{}\">site index</a> \
         <a tabindex=\"-1\" href=\"/t/{}\">data export</a> \
         <a tabindex=\"-1\" href=\"/t/{}\">full archive</a></div>",
        tok(),
        tok(),
        tok()
    )
}
