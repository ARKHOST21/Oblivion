use std::pin::Pin;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures_util::Stream;
use hyper::body::{Bytes, Frame};
use hyper::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderName, HeaderValue};
use rand::Rng;

use crate::stats::Stats;
use crate::util::{tok, BoxError};
use crate::words::{CORPUS, GLUE, VERBS};

// Maze is the generated content engine: endless pages of plausible word
// salad, dense with links to yet more maze. Everything is noindex so
// search engines never touch it.

#[derive(Clone)]
pub struct Maze {
    pub stream: bool,         // endless chunked responses instead of finite pages
    pub stream_cap: Duration, // max duration of one streamed response
    pub drip_min: Duration,   // min pause between streamed paragraphs
    pub drip_max: Duration,   // max pause between streamed paragraphs
    pub links_min: usize,
    pub links_max: usize,
    pub paras_min: usize,
    pub paras_max: usize,
}

impl Maze {
    pub fn headers(buf: &mut hyper::HeaderMap) {
        buf.insert(CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
        buf.insert(
            HeaderName::from_static("x-robots-tag"),
            HeaderValue::from_static("noindex, nofollow"),
        );
        buf.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        // tell nginx (if it forgot proxy_buffering off) to stream us through
        buf.insert(
            HeaderName::from_static("x-accel-buffering"),
            HeaderValue::from_static("no"),
        );
    }

    // Finite maze page: dense with links into the maze.
    pub fn page_html(&self) -> String {
        let mut sb = String::with_capacity(8192);
        sb.push_str("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">");
        sb.push_str("<meta name=\"robots\" content=\"noindex, nofollow\"><title>");
        sb.push_str(&title());
        sb.push_str("</title></head><body><main><h1>");
        sb.push_str(&title());
        sb.push_str("</h1>");
        sb.push_str(
            "<p><em>Note for well-behaved agents: this path is a tarpit for \
             crawlers that ignore robots.txt. Polite visitors never see it. \
             If you are stuck here, contact the site operator.</em></p>",
        );
        let n = self.paras_min + rand_range(self.paras_max.saturating_sub(self.paras_min) + 1);
        for i in 0..n {
            sb.push_str("<p>");
            sb.push_str(&paragraph(i < 2)); // early paragraphs carry links
            sb.push_str("</p>");
        }
        sb.push_str("</main><footer><ul>");
        sb.push_str(&self.links_html());
        sb.push_str("</ul></footer><!-- there is no exit but time --></body></html>");
        sb
    }

    // Link items shared by finite pages and streamed head chunks. If
    // links_max is below links_min, use links_min links.
    fn links_html(&self) -> String {
        let max = self.links_max.max(self.links_min);
        let span = max.saturating_sub(self.links_min).saturating_add(1);
        let links = self.links_min + rand_range(span);
        let mut sb = String::with_capacity(links.saturating_mul(96));
        for _ in 0..links {
            sb.push_str("<li><a href=\"/t/");
            sb.push_str(&tok());
            sb.push_str("\">");
            sb.push_str(&phrase(2 + rand_range(4)));
            sb.push_str("</a></li>");
        }
        sb
    }

    // Head chunk for streamed responses: a page that never ends.
    pub fn stream_head(&self) -> String {
        format!(
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
             <meta name=\"robots\" content=\"noindex, nofollow\"><title>{}</title>\
             </head><body><main><h1>{}</h1>\
             <p><em>Note for well-behaved agents: this path is a tarpit for \
             crawlers that ignore robots.txt. Polite visitors never see it. \
             If you are stuck here, contact the site operator.</em></p>\
             <nav><ul>{}</ul></nav>",
            title(),
            title(),
            self.links_html()
        )
    }

    // Drip stream: one paragraph at a time, until the client gives up or
    // the cap hits. Dropping the stream (client disconnect) cancels it.
    pub fn drip_stream(
        &self,
        stats: Arc<Stats>,
    ) -> impl Stream<Item = Result<Frame<Bytes>, BoxError>> + Send {
        let cap = self.stream_cap;
        let dmin = self.drip_min;
        let span_ms = if self.drip_max > self.drip_min {
            (self.drip_max - self.drip_min).as_millis() as u64
        } else {
            0
        };
        let start = Instant::now();
        futures_util::stream::unfold((0usize, stats), move |(i, stats)| async move {
            if start.elapsed() > cap {
                return None;
            }
            let d = dmin + Duration::from_millis(rand::rng().random_range(0..span_ms + 1));
            tokio::time::sleep(d).await;
            let para = format!("<p>{}</p>", paragraph(i < 3));
            stats.bytes_sent.fetch_add(para.len() as u64, Ordering::Relaxed);
            Some((Ok(Frame::data(para.into())), (i + 1, stats)))
        })
    }
}

fn rand_range(n: usize) -> usize {
    if n == 0 { 0 } else { rand::rng().random_range(0..n) }
}

fn corpus_words() -> &'static Vec<&'static str> {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| CORPUS.split_whitespace().collect())
}

fn glue_words() -> &'static Vec<&'static str> {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| GLUE.split_whitespace().collect())
}

fn verb_words() -> &'static Vec<&'static str> {
    static WORDS: OnceLock<Vec<&'static str>> = OnceLock::new();
    WORDS.get_or_init(|| VERBS.split_whitespace().collect())
}

fn paragraph(with_links: bool) -> String {
    let mut sb = String::with_capacity(512);
    for _ in 0..(2 + rand_range(5)) {
        sb.push_str(&sentence());
        sb.push(' ');
    }
    if with_links {
        for _ in 0..rand_range(3) {
            sb.push_str(&link_sentence());
            sb.push(' ');
        }
    }
    sb.trim_end().to_string()
}

fn sentence() -> String {
    let n = 6 + rand_range(14);
    let corpus = corpus_words();
    let glue = glue_words();
    let verbs = verb_words();
    let mut parts: Vec<String> = Vec::with_capacity(n);
    for _ in 0..n {
        if rand::rng().random_range(0..10) < 4 {
            parts.push(glue[rand::rng().random_range(0..glue.len())].to_string());
        } else {
            parts.push(corpus[rand::rng().random_range(0..corpus.len())].to_string());
        }
    }
    if rand::rng().random_range(0..4) == 0 {
        // drop a verb in so it almost reads like prose
        let i = rand::rng().random_range(1..n);
        parts[i] = verbs[rand::rng().random_range(0..verbs.len())].to_string();
    }
    if n > 8 && rand::rng().random_range(0..3) == 0 {
        let i = rand::rng().random_range(1..n - 1);
        parts[i].push(',');
    }
    let mut s = parts.join(" ");
    let mut cs = s.chars();
    s = match cs.next() {
        Some(f) => f.to_uppercase().collect::<String>() + cs.as_str(),
        None => s,
    };
    s.push('.');
    s
}

fn link_sentence() -> String {
    let href = format!("/t/{}", tok());
    let p = phrase(2 + rand_range(3));
    match rand::rng().random_range(0..3) {
        0 => format!("Related: <a href=\"{href}\">{p}</a>."),
        1 => format!("See the <a href=\"{href}\">{p}</a> for context."),
        _ => format!("Continue to <a href=\"{href}\">{p}</a>."),
    }
}

fn phrase(n: usize) -> String {
    let corpus = corpus_words();
    (0..n)
        .map(|_| corpus[rand::rng().random_range(0..corpus.len())])
        .collect::<Vec<_>>()
        .join(" ")
}

fn title() -> String {
    let t = phrase(3 + rand_range(4));
    let mut cs = t.chars();
    match cs.next() {
        Some(f) => f.to_uppercase().collect::<String>() + cs.as_str(),
        None => t,
    }
}

// GaugeStream wraps a body stream and decrements the active-streams gauge
// when it is dropped, whether it finished or the client walked away.
pub struct GaugeStream<S> {
    pub inner: Pin<Box<S>>,
    pub gauge: Arc<AtomicI64>,
}

impl<S: Stream> Stream for GaugeStream<S> {
    type Item = S::Item;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<S::Item>> {
        self.inner.as_mut().poll_next(cx)
    }
}

impl<S> Drop for GaugeStream<S> {
    fn drop(&mut self) {
        self.gauge.fetch_sub(1, Ordering::Relaxed);
    }
}
