use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use futures_util::StreamExt;
use http_body_util::BodyExt;
use hyper::body::{Bytes, Frame, Incoming};
use hyper::header::{
    HeaderMap, HeaderName, HeaderValue, ACCEPT_ENCODING, CONNECTION, CONTENT_ENCODING,
    CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, HOST, UPGRADE,
};
use hyper::upgrade::OnUpgrade;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::client::legacy::{connect::HttpConnector, Client};
use hyper_util::rt::TokioExecutor;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::stats::Stats;
use crate::util::{full, tok, BoxError, RespBody};

// OriginProxy is the reverse proxy used in "proxy" mode, where oblivion
// fronts the origin. Qualifying HTML responses get an invisible honeypot
// appended; bodies are requested uncompressed so injection is possible.
// Upgrade requests (websockets) are tunneled at the byte level.

// Cap on buffering an HTML page to inject. Larger HTML responses are
// streamed through untouched instead of being held in memory.
const HONEYPOT_MAX: usize = 8 << 20;
const RESPONSE_HEAD_MAX: usize = 64 * 1024;

const X_FORWARDED_HOST: &str = "x-forwarded-host";
const X_FORWARDED_PROTO: &str = "x-forwarded-proto";

// ConnPermit carries a connection's existing semaphore permit to an
// upgraded tunnel so it can keep the permit instead of taking a second one.
#[derive(Clone)]
pub struct ConnPermit(pub Arc<Mutex<Option<OwnedSemaphorePermit>>>);

pub struct OriginProxy {
    client: Client<HttpConnector, Incoming>,
    origin_authority: String,
    // fallback if a tunnel request somehow arrives without a ConnPermit
    conns: Arc<Semaphore>,
}

impl OriginProxy {
    pub fn new(origin: &str, conns: Arc<Semaphore>) -> Result<Self, String> {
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
            conns,
        })
    }

    pub async fn forward(
        &self,
        req: Request<Incoming>,
        peer: SocketAddr,
        stats: Arc<Stats>,
    ) -> Response<RespBody> {
        // Upgrade requests (websocket handshakes and friends) are tunneled:
        // the HTTP client would de-frame them, and hyper's server side
        // hands over the raw socket after our 101.
        if upgrade_requested(req.headers()) {
            let mut req = req;
            let upgrade = hyper::upgrade::on(&mut req);
            return self.tunnel(req, upgrade, peer, stats).await;
        }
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
            h.insert(
                HeaderName::from_static(X_FORWARDED_HOST),
                HeaderValue::from_str(hv)?,
            );
        }
        h.insert(ACCEPT_ENCODING, HeaderValue::from_static("identity"));
        // We speak plain HTTP. A front server that terminates TLS sets its
        // own X-Forwarded-Proto, which we keep; direct clients get "http".
        let xfp = HeaderName::from_static(X_FORWARDED_PROTO);
        if h.get(&xfp).is_none() {
            h.insert(&xfp, HeaderValue::from_static("http"));
        }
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
            let rest = futures_util::stream::unfold((ds, stats), |(mut ds, stats)| async move {
                match ds.as_mut().next().await {
                    Some(Ok(chunk)) => {
                        stats.bytes_sent.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                        Some((Ok(Frame::data(chunk)), (ds, stats)))
                    }
                    Some(Err(e)) => Some((Err(Box::new(e) as BoxError), (ds, stats))),
                    None => None,
                }
            });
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

    // tunnel pipes a websocket-style upgrade through oblivion at the byte
    // level: request forwarded as raw HTTP, origin's 101 relayed to the
    // client, then both directions are spliced until either side quits.
    async fn tunnel(
        &self,
        req: Request<Incoming>,
        upgrade: OnUpgrade,
        peer: SocketAddr,
        stats: Arc<Stats>,
    ) -> Response<RespBody> {
        let permit_slot = req.extensions().get::<ConnPermit>().map(|p| p.0.clone());
        let raw = match self.tunnel_request_bytes(req, peer) {
            Ok(r) => r,
            Err(e) => return tunnel_error(&e),
        };

        // --- raw connect + request ---
        let mut origin_io = match self.origin_stream().await {
            Ok(io) => io,
            Err(e) => return tunnel_error(&format!("origin connect: {e}")),
        };
        if let Err(e) = origin_io.write_all(&raw).await {
            return tunnel_error(&format!("origin write: {e}"));
        }

        // --- read the origin's response head ---
        let (head, early) = match read_response_head(&mut origin_io).await {
            Ok(x) => x,
            Err(e) => return tunnel_error(&format!("origin read: {e}")),
        };
        let mut lines = head.split(|b| *b == b'\n');
        let status_line = String::from_utf8_lossy(lines.next().unwrap_or(&[])).trim().to_string();
        let code = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        if code != 101 {
            return tunnel_error(&format!(
                "origin refused the upgrade (status {code})"
            ));
        }

        // --- relay the 101 and splice ---
        let mut builder = Response::builder().status(101);
        for line in lines {
            let line = String::from_utf8_lossy(line).trim_end_matches('\r').to_string();
            if line.is_empty() {
                continue;
            }
            if let Some((name, value)) = line.split_once(':') {
                let name = name.trim();
                let lower = name.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "transfer-encoding" | "keep-alive" | "proxy-connection" | "content-length"
                ) {
                    continue;
                }
                if let (Ok(n), Ok(v)) = (
                    HeaderName::from_lowercase(lower.as_bytes()),
                    HeaderValue::from_str(value.trim()),
                ) {
                    builder = builder.header(n, v);
                }
            }
        }
        let conns = self.conns.clone();
        tokio::spawn(async move {
            // keep the tunnel inside the connection budget: take over the
            // connection's permit if available, keeping the count exact
            let slot_permit = permit_slot
                .and_then(|slot| slot.lock().ok().and_then(|mut guard| guard.take()));
            let _permit = match slot_permit {
                Some(permit) => permit,
                None => match conns.acquire_owned().await {
                    Ok(permit) => permit,
                    Err(_) => return,
                },
            };
            let upgraded = match upgrade.await {
                Ok(io) => io,
                Err(_) => return,
            };
            // Upgraded speaks hyper's IO traits; TokioIo adapts it for tokio
            let mut client_io = hyper_util::rt::TokioIo::new(upgraded);
            // any bytes the origin sent past its head belong to the stream
            if !early.is_empty() {
                let _ = client_io.write_all(&early).await;
            }
            if let Ok((up, down)) =
                tokio::io::copy_bidirectional(&mut client_io, &mut origin_io).await
            {
                stats.bytes_sent.fetch_add((up + down) as u64, Ordering::Relaxed);
            }
        });
        // no debug print; hyper takes it from here
        builder.body(full("")).unwrap()
    }

    // Raw HTTP/1.1 bytes for the origin, preserving Connection/Upgrade.
    fn tunnel_request_bytes(
        &self,
        req: Request<Incoming>,
        peer: SocketAddr,
    ) -> Result<Vec<u8>, String> {
        let (parts, _) = req.into_parts();
        let pq = parts
            .uri
            .path_and_query()
            .map(|p| p.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());
        let client_host = parts
            .headers
            .get(HOST)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let host = client_host
            .clone()
            .unwrap_or_else(|| self.origin_authority.clone());
        let xfp = parts
            .headers
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .unwrap_or_else(|| "http".to_string());
        let mut xff_parts: Vec<String> = parts
            .headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        xff_parts.push(peer.ip().to_string());
        let xff = xff_parts.join(", ");
        let mut raw = format!("{} {} HTTP/1.1\r\n", parts.method, pq);
        for (k, v) in parts.headers.iter() {
            if matches!(
                k.as_str(),
                "host" | "keep-alive" | "proxy-connection" | "proxy-authenticate"
                    | "proxy-authorization" | "te" | "transfer-encoding" | "content-length"
                    | "x-forwarded-for" | "x-forwarded-host" | "x-forwarded-proto"
            ) {
                continue; // Connection and Upgrade are deliberately kept
            }
            if let Ok(val) = v.to_str() {
                raw.push_str(&format!("{}: {}\r\n", k, val));
            }
        }
        raw.push_str(&format!("Host: {host}\r\n"));
        raw.push_str(&format!("X-Forwarded-For: {xff}\r\n"));
        raw.push_str(&format!("X-Forwarded-Host: {host}\r\n"));
        raw.push_str(&format!("X-Forwarded-Proto: {xfp}\r\n"));
        raw.push_str("\r\n");
        Ok(raw.into_bytes())
    }

    async fn origin_stream(&self) -> Result<TcpStream, String> {
        let (host, port) = match self.origin_authority.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(80)),
            None => (self.origin_authority.clone(), 80),
        };
        TcpStream::connect((host.as_str(), port))
            .await
            .map_err(|e| e.to_string())
    }
}

fn upgrade_requested(headers: &HeaderMap) -> bool {
    connection_tokens(headers).iter().any(|t| t == "upgrade")
        && headers.get(UPGRADE).is_some()
}

fn tunnel_error(msg: &str) -> Response<RespBody> {
    eprintln!("oblivion: tunnel error: {msg}");
    Response::builder()
        .status(502)
        .header(CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(full("oblivion: upgrade tunnel failed\n"))
        .unwrap()
}

// Reads until \r\n\r\n (inclusive), returning head and any early bytes.
async fn read_response_head(
    io: &mut TcpStream,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let mut acc: Vec<u8> = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        let n = io
            .read(&mut buf)
            .await
            .map_err(|e| format!("read: {e}"))?;
        if n == 0 {
            return Err("origin closed before sending a response head".into());
        }
        acc.extend_from_slice(&buf[..n]);
        if let Some(i) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = acc.split_off(i + 4);
            return Ok((acc, rest));
        }
        if acc.len() > RESPONSE_HEAD_MAX {
            return Err("origin response head too large".into());
        }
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
