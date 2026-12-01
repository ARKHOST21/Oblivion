use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hmac::{Hmac, Mac};
use hyper::header::{HeaderMap, HeaderValue, SET_COOKIE, USER_AGENT};
use hyper::Request;
use rand::RngCore;
use sha2::Sha256;

use crate::stats::Stats;
use crate::util::hex_decode;

// Trap decides who is caught and why. State lives in a signed cookie, so
// sidecar mode needs no shared storage with the front server, plus a
// best-effort in-memory IP memory used in proxy mode.

const TRAP_PREFIX: &str = "v1.";
const PARDON_TTL: u64 = 7 * 24 * 3600;

// Bound on the IP-memory map: enough for a long bot storm, small enough
// that a spoofed-header flood cannot grow memory without limit.
const IP_MAP_CAP: usize = 100_000;

type HmacSha256 = Hmac<Sha256>;

pub struct Trap {
    secret: Vec<u8>,
    trap_cookie: String,
    pardon_cookie: String,
    trap_ua: Vec<String>,
    real_ip_header: Option<String>,
    ip_ttl: Duration,
    sidecar: bool, // sidecar mode never reads IP memory, so never writes it
    stats: Arc<Stats>,
    ips: Arc<Mutex<HashMap<IpAddr, Instant>>>,
}

impl Trap {
    pub fn new(
        secret: Vec<u8>,
        trap_cookie: String,
        pardon_cookie: String,
        trap_ua: Vec<String>,
        real_ip_header: Option<String>,
        ip_ttl: Duration,
        sidecar: bool,
        stats: Arc<Stats>,
    ) -> Self {
        let ips = Arc::new(Mutex::new(HashMap::new()));
        let janitor_ips = ips.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(15 * 60)).await;
                let now = Instant::now();
                janitor_ips.lock().unwrap().retain(|_, exp| *exp > now);
            }
        });
        Self {
            secret,
            trap_cookie,
            pardon_cookie,
            trap_ua,
            real_ip_header,
            ip_ttl,
            sidecar,
            stats,
            ips,
        }
    }

    // sign produces "v1.<b64 payload>.<hmac>"; the scope ties the signature
    // to a purpose ("trap" or "pardon") so one cannot be minted from the other.
    fn sign(&self, scope: &str, payload: &[u8]) -> String {
        let mut mac = HmacSha256::new_from_slice(&self.secret).unwrap();
        mac.update(scope.as_bytes());
        mac.update(b"\x00");
        mac.update(payload);
        let tag = mac.finalize().into_bytes();
        format!(
            "{TRAP_PREFIX}{}.{}",
            URL_SAFE_NO_PAD.encode(payload),
            crate::util::hex_encode(&tag)
        )
    }

    // payload decodes and authenticates a cookie value for a given scope.
    fn payload(&self, scope: &str, value: &str) -> Option<Vec<u8>> {
        let rest = value.strip_prefix(TRAP_PREFIX)?;
        let (b64, tag) = rest.split_once('.')?;
        let pl = URL_SAFE_NO_PAD.decode(b64).ok()?;
        let mut mac = HmacSha256::new_from_slice(&self.secret).ok()?;
        mac.update(scope.as_bytes());
        mac.update(b"\x00");
        mac.update(&pl);
        let got = hex_decode(tag)?;
        mac.verify_slice(&got).ok()?;
        Some(pl)
    }

    // Mark flags the client as caught: a signed cookie always, plus
    // best-effort IP memory in proxy mode (sidecar never reads it, so
    // sidecar never writes it).
    pub fn mark(&self, headers: &mut HeaderMap, ip: &str) {
        let mut pl = [0u8; 9];
        rand::rng().fill_bytes(&mut pl);
        let val = self.sign("trap", &pl);
        headers.append(
            SET_COOKIE,
            HeaderValue::from_str(&format!(
                "{}={}; Path=/; Max-Age=31536000; HttpOnly; SameSite=Lax",
                self.trap_cookie, val
            ))
            .unwrap(),
        );
        if !self.sidecar {
            if let Ok(addr) = ip.parse::<IpAddr>() {
                let mut map = self.ips.lock().unwrap();
                if map.len() < IP_MAP_CAP || map.contains_key(&addr) {
                    map.insert(addr, Instant::now() + self.ip_ttl);
                }
            }
        }
        self.stats.saw_ip(ip);
    }

    // Pardon is the operator's escape hatch for a stuck human: clears the
    // trap and issues a signed pardon the front server can route on.
    // Nothing in the maze links here; share the URL yourself.
    pub fn pardon(&self, headers: &mut HeaderMap) {
        headers.append(
            SET_COOKIE,
            HeaderValue::from_str(&format!("{}=; Path=/; Max-Age=0", self.trap_cookie)).unwrap(),
        );
        let exp = now_secs() + PARDON_TTL;
        let val = self.sign("pardon", &exp.to_be_bytes());
        headers.append(
            SET_COOKIE,
            HeaderValue::from_str(&format!(
                "{}={}; Path=/; Max-Age={PARDON_TTL}; HttpOnly; SameSite=Lax",
                self.pardon_cookie, val
            ))
            .unwrap(),
        );
    }

    // is_trapped reports whether this client belongs in the maze. Signed
    // cookies are authoritative; IP memory and UA substrings are heuristics.
    pub fn is_trapped(&self, req: &Request<hyper::body::Incoming>, peer: SocketAddr) -> bool {
        // A signed, unexpired pardon wins over everything.
        if self.has_valid_pardon(req) {
            return false;
        }
        for cookie in cookie_values(req) {
            if let Some((name, value)) = &cookie {
                if *name == self.trap_cookie && self.payload("trap", value).is_some() {
                    return true;
                }
            }
        }
        let ip = self.client_ip(req, peer);
        let held = {
            let map = self.ips.lock().unwrap();
            match ip.parse::<IpAddr>() {
                Ok(addr) => map
                    .get(&addr)
                    .map(|exp| *exp > Instant::now())
                    .unwrap_or(false),
                Err(_) => false,
            }
        };
        if held {
            return true;
        }
        let ua = req
            .headers()
            .get(USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_lowercase();
        self.trap_ua.iter().any(|s| !s.is_empty() && ua.contains(s))
    }

    // has_valid_pardon: is there a signed, unexpired pardon cookie? Used
    // by /check so a front server can verify a pardon at the edge
    // (nginx auth_request, Caddy forward_auth).
    pub fn has_valid_pardon(&self, req: &Request<hyper::body::Incoming>) -> bool {
        for cookie in cookie_values(req) {
            if let Some((name, value)) = &cookie {
                if *name == self.pardon_cookie {
                    if let Some(pl) = self.payload("pardon", value) {
                        if pl.len() == 8 {
                            let exp = u64::from_be_bytes(pl[..8].try_into().unwrap());
                            if now_secs() < exp {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        false
    }

    // The client's IP. With --real-ip-header, the RIGHTMOST value wins:
    // your front server must overwrite the header with the real client IP
    // (the shipped snippets do), so the rightmost entry is the one it set
    // and earlier entries cannot be spoofed into framing other IPs.
    pub fn client_ip(&self, req: &Request<hyper::body::Incoming>, peer: SocketAddr) -> String {
        if let Some(h) = &self.real_ip_header {
            if let Some(v) = req.headers().get(h.as_str()).and_then(|v| v.to_str().ok()) {
                if let Some(last) = v.rsplit(',').next() {
                    let f = last.trim();
                    if !f.is_empty() {
                        return f.to_string();
                    }
                }
            }
        }
        peer.ip().to_string()
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// Collect (name, value) pairs from all Cookie headers of a request.
fn cookie_values(req: &Request<hyper::body::Incoming>) -> Vec<Option<(String, String)>> {
    let mut out = Vec::new();
    for hv in req.headers().get_all(hyper::header::COOKIE) {
        if let Ok(s) = hv.to_str() {
            for pair in s.split(';') {
                let pair = pair.trim();
                match pair.split_once('=') {
                    Some((n, v)) => out.push(Some((n.to_string(), v.to_string()))),
                    None => out.push(None),
                }
            }
        }
    }
    out
}
