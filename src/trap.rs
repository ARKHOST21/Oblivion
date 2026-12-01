use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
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
const IP_TTL: Duration = Duration::from_secs(24 * 3600);

type HmacSha256 = Hmac<Sha256>;

pub struct Trap {
    secret: Vec<u8>,
    trap_cookie: String,
    pardon_cookie: String,
    trap_ua: Vec<String>,
    real_ip_header: Option<String>,
    stats: Arc<Stats>,
    ips: Arc<Mutex<HashMap<String, Instant>>>,
}

impl Trap {
    pub fn new(
        secret: Vec<u8>,
        trap_cookie: String,
        pardon_cookie: String,
        trap_ua: Vec<String>,
        real_ip_header: Option<String>,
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

    // Mark flags the client as caught: a signed cookie plus best-effort IP memory.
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
        self.ips
            .lock()
            .unwrap()
            .insert(ip.to_string(), Instant::now() + IP_TTL);
        if self.stats.saw_ip(ip) {
            self.stats.traps_tripped.fetch_add(1, Ordering::Relaxed);
        }
    }

    // Pardon is the human escape hatch: clears the trap and issues a signed
    // pardon that the front server can route on.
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
                "{}={}; Path=/; Max-Age={PARDON_TTL}",
                self.pardon_cookie, val
            ))
            .unwrap(),
        );
    }

    // is_trapped reports whether this client belongs in the maze. Signed
    // cookies are authoritative; IP memory and UA substrings are heuristics.
    pub fn is_trapped(&self, req: &Request<hyper::body::Incoming>, peer: SocketAddr) -> bool {
        // A signed, unexpired pardon wins over everything.
        for cookie in cookie_values(req) {
            if let Some((name, value)) = &cookie {
                if *name == self.pardon_cookie {
                    if let Some(pl) = self.payload("pardon", value) {
                        if pl.len() == 8 {
                            let exp = u64::from_be_bytes(pl[..8].try_into().unwrap());
                            if now_secs() < exp {
                                return false;
                            }
                        }
                    }
                }
            }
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
            map.get(&ip).map(|exp| *exp > Instant::now()).unwrap_or(false)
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

    pub fn client_ip(
        &self,
        req: &Request<hyper::body::Incoming>,
        peer: SocketAddr,
    ) -> String {
        if let Some(h) = &self.real_ip_header {
            if let Some(v) = req.headers().get(h.as_str()).and_then(|v| v.to_str().ok()) {
                if let Some(first) = v.split(',').next() {
                    let f = first.trim();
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
