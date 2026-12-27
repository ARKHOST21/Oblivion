use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
static SPAWN_LOCK: Mutex<()> = Mutex::new(());

struct TestServer {
    child: Child,
    dir: PathBuf,
    port: u16,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

fn wait_ready(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Ok(mut stream) = TcpStream::connect(("127.0.0.1", port)) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
            if stream
                .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .is_ok()
            {
                let mut buf = [0u8; 256];
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
                return;
            }
        }
        if Instant::now() >= deadline {
            panic!("server did not start on port {port}");
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn start_server(args: &[&str]) -> TestServer {
    let _guard = SPAWN_LOCK.lock().unwrap();
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("oblivion-test-{}-{}", std::process::id(), id));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let secret = dir.join("secret.key");
    std::fs::write(&secret, "a".repeat(64)).unwrap();
    let port = free_port();
    let listen = format!("127.0.0.1:{port}");
    let child = Command::new(env!("CARGO_BIN_EXE_oblivion"))
        .arg("--listen")
        .arg(&listen)
        .arg("--secret-file")
        .arg(&secret)
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn oblivion");
    let server = TestServer { child, dir, port };
    wait_ready(port);
    thread::sleep(Duration::from_millis(50));
    server
}

fn connect(port: u16) -> TcpStream {
    let stream = TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    stream
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn read_until_headers(stream: &mut TcpStream) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        if let Some(pos) = find_bytes(&buf, b"\r\n\r\n") {
            let end = pos + 4;
            let head = String::from_utf8(buf[..end].to_vec()).unwrap();
            let rest = buf[end..].to_vec();
            return (head, rest);
        }
        let n = stream.read(&mut tmp).expect("read response headers");
        if n == 0 {
            panic!(
                "eof before response headers: {:?}",
                String::from_utf8_lossy(&buf)
            );
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

fn read_more(stream: &mut TcpStream, buf: &mut Vec<u8>) {
    let mut tmp = [0u8; 4096];
    let n = stream.read(&mut tmp).expect("read response body");
    if n == 0 {
        panic!("eof in response body");
    }
    buf.extend_from_slice(&tmp[..n]);
}

fn read_chunked_chunks(stream: &mut TcpStream, mut buf: Vec<u8>, want: usize) -> Vec<Vec<u8>> {
    let mut chunks = Vec::new();
    while chunks.len() < want {
        while find_bytes(&buf, b"\r\n").is_none() {
            read_more(stream, &mut buf);
        }
        let line_end = find_bytes(&buf, b"\r\n").unwrap();
        let line = String::from_utf8(buf[..line_end].to_vec()).unwrap();
        let size_text = line.trim().split(';').next().unwrap().trim();
        let size = usize::from_str_radix(size_text, 16).unwrap();
        buf.drain(..line_end + 2);
        if size == 0 {
            break;
        }
        while buf.len() < size + 2 {
            read_more(stream, &mut buf);
        }
        assert_eq!(&buf[size..size + 2], b"\r\n");
        chunks.push(buf[..size].to_vec());
        buf.drain(..size + 2);
    }
    chunks
}

fn read_to_eof(stream: &mut TcpStream, mut buf: Vec<u8>) -> Vec<u8> {
    let mut tmp = [0u8; 4096];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) => return buf,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(e) => panic!("read to eof: {e}"),
        }
    }
}

fn header_values(head: &str, name: &str) -> Vec<String> {
    head.lines()
        .skip(1)
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            if key.trim().eq_ignore_ascii_case(name) {
                Some(value.trim().to_string())
            } else {
                None
            }
        })
        .collect()
}

fn header_value(head: &str, name: &str) -> Option<String> {
    header_values(head, name).into_iter().next()
}

fn json_field_u64(json: &str, key: &str) -> Option<u64> {
    let needle = format!("\"{key}\":");
    let start = json.find(&needle)? + needle.len();
    let digits: String = json[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

fn raw_header_values(raw: &[u8], name: &str) -> Vec<String> {
    String::from_utf8_lossy(raw)
        .lines()
        .skip(1)
        .take_while(|line| !line.is_empty())
        .filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            if key.trim().eq_ignore_ascii_case(name) {
                Some(value.trim().to_string())
            } else {
                None
            }
        })
        .collect()
}

#[test]
fn max_conns_limits_live_connections() {
    let server = start_server(&[
        "--max-conns",
        "1",
        "--drip-min",
        "5ms",
        "--drip-max",
        "5ms",
        "--stream-cap",
        "30s",
    ]);

    let mut first = connect(server.port);
    first
        .write_all(b"GET /t/open HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let (head, rest) = read_until_headers(&mut first);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let chunks = read_chunked_chunks(&mut first, rest, 1);
    assert!(!chunks.is_empty());

    // Full: a new visitor is refused at once, without a trap cookie, and the
    // connection is closed.
    let ask = |path: &str| {
        let mut conn = connect(server.port);
        conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        conn.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
            .unwrap();
        let (head, rest) = read_until_headers(&mut conn);
        let body = read_to_eof(&mut conn, rest);
        (head, String::from_utf8_lossy(&body).into_owned())
    };
    for path in ["/t/second", "/any/page"] {
        let (head, body) = ask(path);
        assert!(head.starts_with("HTTP/1.1 503"), "{path}: {head}");
        assert_eq!(header_value(&head, "retry-after").as_deref(), Some("60"));
        assert!(header_value(&head, "set-cookie").is_none(), "{head}");
        assert_eq!(body, "busy\n");
    }
    // What the front server and the operator ask for still works.
    assert_eq!(ask("/health").1, "ok\n");
    assert!(ask("/check").0.starts_with("HTTP/1.1 403"));
    assert!(ask("/t/escape").0.starts_with("HTTP/1.1 200"));

    // The open stream was not disturbed, and its place is free again after it.
    let more = read_chunked_chunks(&mut first, Vec::new(), 1);
    assert!(!more.is_empty());
    drop(first);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut next = connect(server.port);
        next.write_all(b"GET /t/next HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let (head, _) = read_until_headers(&mut next);
        if head.starts_with("HTTP/1.1 200") {
            break;
        }
        assert!(Instant::now() < deadline, "the place was never freed: {head}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn connections_that_send_nothing_cannot_block_refusals() {
    let server = start_server(&["--max-conns", "1", "--stream-cap", "30s"]);
    let mut first = connect(server.port);
    first
        .write_all(b"GET /t/open HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let (head, _) = read_until_headers(&mut first);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");

    // More silent connections than there are places to refuse from: the rest
    // are closed, and after the short header timeout refusals work again.
    let silent: Vec<TcpStream> = (0..300).map(|_| connect(server.port)).collect();
    std::thread::sleep(Duration::from_secs(7));
    let mut next = connect(server.port);
    next.write_all(b"GET /check HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let (head, _) = read_until_headers(&mut next);
    assert!(head.starts_with("HTTP/1.1 403"), "{head}");
    drop(silent);
}

#[test]
fn no_stream_flag_values() {
    for (flag, expect_stream) in [
        ("--no-stream", false),
        ("--no-stream=true", false),
        ("--no-stream=false", true),
    ] {
        let server = start_server(&[
            flag,
            "--stream-cap",
            "1s",
            "--drip-min",
            "5ms",
            "--drip-max",
            "5ms",
        ]);
        let mut stream = connect(server.port);
        stream
            .write_all(b"GET /t/page HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let (head, rest) = read_until_headers(&mut stream);
        assert!(head.starts_with("HTTP/1.1 200"), "{flag}: {head}");
        let chunked = header_value(&head, "transfer-encoding")
            .map(|v| v.to_ascii_lowercase().contains("chunked"))
            .unwrap_or(false);
        if expect_stream {
            assert!(chunked, "{flag} should stream, got headers: {head}");
            assert!(
                header_value(&head, "content-length").is_none(),
                "{flag} should not have a content-length: {head}"
            );
        } else {
            assert!(chunked == false, "{flag} should be finite: {head}");
            assert!(
                header_value(&head, "content-length").is_some(),
                "{flag} should be finite: {head}"
            );
            let body = read_to_eof(&mut stream, rest);
            let body = String::from_utf8_lossy(&body);
            assert!(
                body.contains("</html>"),
                "{flag} should serve a complete page"
            );
        }
    }
}

#[test]
fn streamed_head_contains_maze_links() {
    const LINKS_MIN: usize = 12;
    const LINKS_MAX: usize = 16;
    let server = start_server(&[
        "--links-min",
        "12",
        "--links-max",
        "16",
        "--drip-min",
        "1ms",
        "--drip-max",
        "1ms",
        "--stream-cap",
        "5s",
    ]);

    for i in 0..40 {
        let mut stream = connect(server.port);
        stream
            .write_all(b"GET /t/links HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let (head, rest) = read_until_headers(&mut stream);
        assert!(head.starts_with("HTTP/1.1 200"), "page {i}: {head}");
        let chunks = read_chunked_chunks(&mut stream, rest, 1);
        assert!(!chunks.is_empty(), "page {i}: no head chunk");
        let head_chunk = String::from_utf8_lossy(&chunks[0]);
        let count = head_chunk.matches("<a href=\"/t/").count();
        assert!(
            count >= LINKS_MIN,
            "page {i}: head chunk had {count} links, want at least {LINKS_MIN}"
        );
        assert!(
            count <= LINKS_MAX,
            "page {i}: head chunk had {count} links, want at most {LINKS_MAX}"
        );
    }
}

#[test]
fn streamed_head_bytes_counted_in_stats() {
    let server = start_server(&["--drip-min", "5s", "--drip-max", "5s"]);
    let mut page = connect(server.port);
    page.write_all(b"GET /t/count HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let (head, rest) = read_until_headers(&mut page);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let chunks = read_chunked_chunks(&mut page, rest, 1);
    assert!(!chunks.is_empty());
    let head_len = chunks[0].len() as u64;

    let mut stats = connect(server.port);
    stats
        .write_all(b"GET /stats HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let (head, rest) = read_until_headers(&mut stats);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let body = read_to_eof(&mut stats, rest);
    let body = String::from_utf8_lossy(&body);
    let bytes_sent = json_field_u64(&body, "bytes_sent").expect("bytes_sent in stats");
    assert!(
        bytes_sent >= head_len,
        "bytes_sent {bytes_sent} should include the {head_len}-byte head chunk: {body}"
    );
}

#[test]
fn websocket_tunnel_forwarded_headers() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                if find_bytes(&buf, b"\r\n\r\n").is_some() {
                    break;
                }
                let n = stream.read(&mut tmp).unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let _ = tx.send(buf);
            let _ = stream.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            );
        }
    });

    let origin = format!("http://127.0.0.1:{origin_port}");
    let server = start_server(&["--mode", "proxy", "--origin", &origin]);

    let mut client = connect(server.port);
    client
        .write_all(
            b"GET /ws HTTP/1.1\r\n\
              Host: client.example\r\n\
              Connection: Upgrade\r\n\
              Upgrade: websocket\r\n\
              Sec-WebSocket-Version: 13\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
              X-Forwarded-For: 203.0.113.9\r\n\
              X-Forwarded-Host: spoofed.example\r\n\
              X-Forwarded-Proto: https\r\n\r\n",
        )
        .unwrap();
    let (head, _) = read_until_headers(&mut client);
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    drop(client);

    let raw = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("first origin handshake");
    let raw_text = String::from_utf8_lossy(&raw).to_string();
    assert_eq!(
        raw_header_values(&raw, "x-forwarded-for"),
        vec!["203.0.113.9, 127.0.0.1".to_string()],
        "raw handshake: {raw_text}"
    );
    assert_eq!(
        raw_header_values(&raw, "x-forwarded-host"),
        vec!["client.example".to_string()],
        "raw handshake: {raw_text}"
    );
    assert_eq!(
        raw_header_values(&raw, "x-forwarded-proto"),
        vec!["https".to_string()],
        "raw handshake: {raw_text}"
    );

    let mut client = connect(server.port);
    client
        .write_all(
            b"GET /ws2 HTTP/1.1\r\n\
              Host: client2.example\r\n\
              Connection: Upgrade\r\n\
              Upgrade: websocket\r\n\
              Sec-WebSocket-Version: 13\r\n\
              Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        )
        .unwrap();
    let (head, _) = read_until_headers(&mut client);
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    drop(client);

    let raw = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("second origin handshake");
    let raw_text = String::from_utf8_lossy(&raw).to_string();
    assert_eq!(
        raw_header_values(&raw, "x-forwarded-for"),
        vec!["127.0.0.1".to_string()],
        "raw handshake: {raw_text}"
    );
    assert_eq!(
        raw_header_values(&raw, "x-forwarded-host"),
        vec!["client2.example".to_string()],
        "raw handshake: {raw_text}"
    );
    assert_eq!(
        raw_header_values(&raw, "x-forwarded-proto"),
        vec!["http".to_string()],
        "raw handshake: {raw_text}"
    );
}

#[test]
fn prefetch_does_not_set_trap_cookie() {
    let server = start_server(&["--no-stream"]);

    for (header, value) in [
        ("Sec-Purpose", "prefetch;prerender"),
        ("Purpose", "Prefetch"),
        ("X-Moz", "prefetch"),
    ] {
        let mut stream = connect(server.port);
        let request = format!(
            "GET /t/prefetch HTTP/1.1\r\nHost: localhost\r\n{header}: {value}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).unwrap();
        let (head, rest) = read_until_headers(&mut stream);
        assert!(head.starts_with("HTTP/1.1 200"), "{header}: {head}");
        assert!(
            header_values(&head, "set-cookie").is_empty(),
            "{header} prefetch must not set a trap cookie: {head}"
        );
        let body = read_to_eof(&mut stream, rest);
        let body = String::from_utf8_lossy(&body);
        assert!(body.contains("tarpit"), "prefetch should still serve the maze");
    }

    let mut stream = connect(server.port);
    stream
        .write_all(b"GET /t/normal HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let (head, rest) = read_until_headers(&mut stream);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let cookies = header_values(&head, "set-cookie");
    assert!(
        cookies.iter().any(|c| c.starts_with("obv_trap=v1.")),
        "normal request should set the trap cookie: {head}"
    );
    let _ = read_to_eof(&mut stream, rest);
}
