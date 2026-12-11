//! The app side of Flow's signed `POST /_flow/run` (an HTTPS runner, PROTOCOL.md §2).
//!
//! Before running anything, the app must:
//! 1. accept calls only from Flow's addresses (your web server or framework);
//! 2. check the time (±120 s) and the signature: [`verify`];
//! 3. use each lease once: [`LeaseBook`];
//! 4. run only handler names on its own allow-list (unknown → HTTP 404, Flow fails the job with no retry);
//! 5. take its per-job lock (held → HTTP 409, Flow retries after the backoff);
//! 6. keep going if the connection drops, then report with [`crate::Client::complete`].
//!
//! The answer is HTTP 200 with NDJSON ([`Line`]), one line per event, flushed as it goes; `result` comes last.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use ring::hmac;
use serde::{Deserialize, Serialize};

/// How far the request's time may be from ours, in seconds.
pub const MAX_SKEW_S: i64 = 120;

/// Why a run request is refused. Answer HTTP 401 for each.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// `X-Flow-Time` is missing, not a number, or too far from now.
    #[error("the request's time is missing or too far from now")]
    Time,
    /// `X-Flow-Signature` is missing or wrong.
    #[error("the signature does not match")]
    Signature,
    /// The lease was used already.
    #[error("this lease was already used")]
    Replay,
    /// The body is not a run request.
    #[error("the body is not a Flow run request")]
    Body,
}

/// The string Flow signs: `POST\n<path>\n<time>\n<hex SHA-256 of the raw body>`.
pub fn string_to_sign(path: &str, time: &str, body: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, body);
    format!("POST\n{path}\n{time}\n{}", hex(digest.as_ref()))
}

/// `sha256=<hex HMAC-SHA256(secret, string_to_sign)>`, the `X-Flow-Signature` value. Flow signs; apps use it in
/// tests.
pub fn sign(secret: &[u8], path: &str, time: &str, body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    format!("sha256={}", hex(hmac::sign(&key, string_to_sign(path, time, body).as_bytes()).as_ref()))
}

/// Checks a run request: the time within [`MAX_SKEW_S`] of `now_s`, then the signature over the path actually called
/// (`/_flow/run`, or your runner URL's own path), in constant time.
pub fn verify(secret: &[u8], path: &str, time: Option<&str>, signature: Option<&str>, body: &[u8], now_s: i64) -> Result<(), Refused> {
    let time = time.ok_or(Refused::Time)?;
    let t: i64 = time.trim().parse().map_err(|_| Refused::Time)?;
    if (now_s - t).abs() > MAX_SKEW_S {
        return Err(Refused::Time);
    }
    let hexsig = signature.and_then(|s| s.trim().strip_prefix("sha256=")).ok_or(Refused::Signature)?;
    let given = unhex(hexsig).ok_or(Refused::Signature)?;
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    hmac::verify(&key, string_to_sign(path, time, body).as_bytes(), &given).map_err(|_| Refused::Signature)
}

/// The job inside a run request.
#[derive(Debug, Clone, Deserialize)]
pub struct Job {
    /// Job id.
    pub id: String,
    /// Its spec: `name`, `payload` (base64), `params`, ...
    #[serde(default)]
    pub spec: serde_json::Value,
    /// The last checkpoint, base64, if a previous attempt left one.
    #[serde(default)]
    pub checkpoint: Option<String>,
}

/// A run request's body.
#[derive(Debug, Clone, Deserialize)]
pub struct RunRequest {
    /// The job.
    pub job: Job,
    /// The lease (also in `X-Flow-Lease`). Use each once.
    pub lease: String,
    /// The attempt number.
    #[serde(default, deserialize_with = "num_or_str")]
    pub attempt: u64,
    /// Fence.
    #[serde(default, deserialize_with = "num_or_str")]
    pub fence: u64,
    /// Deadline, unix milliseconds.
    #[serde(default, deserialize_with = "num_or_str")]
    pub deadline: u64,
}

fn num_or_str<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u64, D::Error> {
    let v = serde_json::Value::deserialize(d)?;
    Ok(v.as_u64().or_else(|| v.as_str().and_then(|s| s.parse().ok())).unwrap_or(0))
}

impl RunRequest {
    /// Parses a verified body.
    pub fn parse(body: &[u8]) -> Result<Self, Refused> {
        let r: Self = serde_json::from_slice(body).map_err(|_| Refused::Body)?;
        if r.job.id.is_empty() || r.lease.is_empty() {
            return Err(Refused::Body);
        }
        Ok(r)
    }

    /// The handler name (`job.spec.name`). Run it only if it is on your allow-list.
    pub fn name(&self) -> &str {
        self.job.spec.get("name").and_then(|v| v.as_str()).unwrap_or("")
    }

    /// One parameter.
    pub fn param(&self, key: &str) -> Option<&str> {
        self.job.spec.get("params").and_then(|p| p.get(key)).and_then(|v| v.as_str())
    }

    /// The payload, decoded from base64 (empty when none).
    pub fn payload(&self) -> Vec<u8> {
        self.job.spec.get("payload").and_then(|v| v.as_str()).and_then(|s| B64.decode(s).ok()).unwrap_or_default()
    }

    /// The payload as JSON.
    pub fn payload_json(&self) -> Option<serde_json::Value> {
        serde_json::from_slice(&self.payload()).ok()
    }

    /// The previous attempt's checkpoint, decoded.
    pub fn checkpoint(&self) -> Option<Vec<u8>> {
        self.job.checkpoint.as_deref().and_then(|s| B64.decode(s).ok())
    }
}

/// How long a used lease is remembered by default: the time skew each way, and a minute more. After that its signed
/// request is refused for its time anyway.
pub const LEASE_KEEP_S: i64 = 2 * MAX_SKEW_S + 60;

/// The leases already used, each kept for a time window (never by count: a count limit lets a flood of new leases push
/// an old one out while its signed request can still be sent again). Keep it where every request sees it (a file or a
/// shared store if the app runs several processes). Serialized, it is the JSON object `{lease: unix time used}` that
/// POS v3 and the PHP `LeaseBook` write.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LeaseBook {
    used: BTreeMap<String, i64>,
}

impl LeaseBook {
    /// An empty book.
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes the lease at `now_s` (unix seconds), forgetting leases older than [`LEASE_KEEP_S`];
    /// `Err(Replay)` if it was taken before or is empty.
    pub fn take(&mut self, lease: &str, now_s: i64) -> Result<(), Refused> {
        self.take_within(lease, now_s, LEASE_KEEP_S)
    }

    /// [`LeaseBook::take`] with your own window, in seconds (at least the skew each way).
    pub fn take_within(&mut self, lease: &str, now_s: i64, keep_s: i64) -> Result<(), Refused> {
        let keep_s = keep_s.max(2 * MAX_SKEW_S);
        self.used.retain(|_, at| *at > now_s - keep_s);
        if lease.is_empty() || self.used.contains_key(lease) {
            return Err(Refused::Replay);
        }
        self.used.insert(lease.to_string(), now_s);
        Ok(())
    }

    /// How many leases are remembered.
    pub fn len(&self) -> usize {
        self.used.len()
    }

    /// No lease remembered.
    pub fn is_empty(&self) -> bool {
        self.used.is_empty()
    }
}

/// A job's result.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Outcome {
    /// Did it work.
    pub ok: bool,
    /// The error, when not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Outputs for the next pipeline step.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub outputs: BTreeMap<String, String>,
    /// Don't retry this failure.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub no_retry: bool,
}

impl Outcome {
    /// Success.
    pub fn ok() -> Self {
        Self { ok: true, ..Self::default() }
    }
    /// Failure; `no_retry` for one that would fail again.
    pub fn failed(error: impl Into<String>, no_retry: bool) -> Self {
        Self { ok: false, error: Some(error.into()), outputs: BTreeMap::new(), no_retry }
    }
    /// With one output.
    #[must_use]
    pub fn output(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.outputs.insert(k.into(), v.into());
        self
    }
}

/// One NDJSON line of the answer. [`Line::to_ndjson`] gives the text with its newline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Line {
    /// A log line.
    Log(String),
    /// "Still alive" (optional: the open request already holds the lease).
    Heartbeat,
    /// A checkpoint (≤ 64 KB) a retry gets back.
    Checkpoint(Vec<u8>),
    /// Outputs so far.
    Output(BTreeMap<String, String>),
    /// The result; always the last line.
    Result(Outcome),
}

impl Line {
    /// The line as NDJSON, newline included.
    pub fn to_ndjson(&self) -> String {
        let v = match self {
            Self::Log(m) => serde_json::json!({"type": "log", "data": m}),
            Self::Heartbeat => serde_json::json!({"type": "heartbeat"}),
            Self::Checkpoint(b) => serde_json::json!({"type": "checkpoint", "data": B64.encode(b)}),
            Self::Output(o) => serde_json::json!({"type": "output", "outputs": o}),
            Self::Result(r) => {
                let mut v = serde_json::json!({"type": "result", "ok": r.ok});
                if let Some(e) = &r.error {
                    v["error"] = e.as_str().into();
                }
                if !r.outputs.is_empty() {
                    v["outputs"] = serde_json::to_value(&r.outputs).unwrap_or_default();
                }
                if r.no_retry {
                    v["no_retry"] = true.into();
                }
                v
            }
        };
        format!("{v}\n")
    }
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter().fold(String::with_capacity(b.len() * 2), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const BODY: &[u8] = br#"{"job":{"id":"j1","spec":{"name":"posv3.snapshot","payload":"eyJhIjoxfQ==","params":{"shop":"demo"}},"checkpoint":"Y3A="},"fence":"42","lease":"abcd","attempt":2,"deadline":"1763240700000"}"#;

    #[test]
    fn a_signed_request_passes_and_a_changed_one_does_not() {
        let sig = sign(b"s3cret", "/_flow/run", "1763240400", BODY);
        assert!(sig.starts_with("sha256=") && sig.len() == 71);
        assert_eq!(verify(b"s3cret", "/_flow/run", Some("1763240400"), Some(&sig), BODY, 1_763_240_400), Ok(()));
        assert_eq!(verify(b"s3cret", "/api/flow/run", Some("1763240400"), Some(&sig), BODY, 1_763_240_400), Err(Refused::Signature), "the path is signed");
        assert_eq!(verify(b"other", "/_flow/run", Some("1763240400"), Some(&sig), BODY, 1_763_240_400), Err(Refused::Signature));
        assert_eq!(verify(b"s3cret", "/_flow/run", Some("1763240400"), Some(&sig), b"{}", 1_763_240_400), Err(Refused::Signature));
        assert_eq!(verify(b"s3cret", "/_flow/run", Some("1763240400"), Some("sha256=zz"), BODY, 1_763_240_400), Err(Refused::Signature));
        assert_eq!(verify(b"s3cret", "/_flow/run", None, Some(&sig), BODY, 1_763_240_400), Err(Refused::Time));
    }

    #[test]
    fn the_time_must_be_within_two_minutes() {
        let sig = sign(b"k", "/_flow/run", "1000", BODY);
        assert!(verify(b"k", "/_flow/run", Some("1000"), Some(&sig), BODY, 1120).is_ok());
        assert_eq!(verify(b"k", "/_flow/run", Some("1000"), Some(&sig), BODY, 1121), Err(Refused::Time));
        assert_eq!(verify(b"k", "/_flow/run", Some("1000"), Some(&sig), BODY, 879), Err(Refused::Time));
    }

    #[test]
    fn a_request_is_read() {
        let r = RunRequest::parse(BODY).unwrap();
        assert_eq!((r.name(), r.param("shop"), r.attempt, r.fence, r.deadline), ("posv3.snapshot", Some("demo"), 2, 42, 1_763_240_700_000));
        assert_eq!(r.payload_json(), Some(serde_json::json!({"a": 1})));
        assert_eq!(r.checkpoint(), Some(b"cp".to_vec()));
        assert_eq!(RunRequest::parse(b"{}").unwrap_err(), Refused::Body);
    }

    #[test]
    fn a_lease_works_once() {
        let mut book = LeaseBook::new();
        assert!(book.take("a", 1000).is_ok());
        assert_eq!(book.take("a", 1000), Err(Refused::Replay));
        assert_eq!(book.take("", 1000), Err(Refused::Replay));
        // a flood of new leases never pushes an old one out while its request is still good
        for i in 0..2000 {
            book.take(&format!("flood-{i}"), 1001).unwrap();
        }
        assert_eq!(book.take("a", 1000 + LEASE_KEEP_S - 1), Err(Refused::Replay));
        // after the window it is forgotten (its request's time is refused by then anyway)
        assert!(book.take("a", 1000 + LEASE_KEEP_S + 5).is_ok());
        assert_eq!(book.len(), 1);
    }

    #[test]
    fn a_lease_book_reads_the_php_and_pos_file() {
        let mut book: LeaseBook = serde_json::from_str(r#"{"old":1000,"new":1290}"#).unwrap();
        assert_eq!(book.take("new", 1300), Err(Refused::Replay));
        assert!(book.take("old", 1301).is_ok(), "1000 is outside the 300 s window at 1301");
        assert!(serde_json::to_string(&book).unwrap().starts_with('{'));
    }

    #[test]
    fn lines_are_ndjson() {
        assert_eq!(Line::Log("hi".into()).to_ndjson(), "{\"data\":\"hi\",\"type\":\"log\"}\n");
        assert_eq!(Line::Checkpoint(b"cp".to_vec()).to_ndjson(), "{\"data\":\"Y3A=\",\"type\":\"checkpoint\"}\n");
        let r = Line::Result(Outcome::failed("boom", true)).to_ndjson();
        let v: serde_json::Value = serde_json::from_str(r.trim_end()).unwrap();
        assert_eq!(v, serde_json::json!({"type": "result", "ok": false, "error": "boom", "no_retry": true}));
        let ok: serde_json::Value = serde_json::from_str(Line::Result(Outcome::ok().output("rows", "12")).to_ndjson().trim_end()).unwrap();
        assert_eq!(ok, serde_json::json!({"type": "result", "ok": true, "outputs": {"rows": "12"}}));
    }
}
