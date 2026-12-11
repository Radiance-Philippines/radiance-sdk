//! **Radiance Hub** (`https://hub.radianceph.com`): every app's live lines (Server-Sent Events) in one place.
//!
//! The app does two things, both signed with the app's secret (the one in the hub's config for that app):
//!
//! * gives each screen a **ticket** ([`Ticket::sign`]), which the screen opens as
//!   `GET <hub>/<app>/stream?t=<ticket>&after=<last id>`;
//! * **pushes** events ([`Pusher::push`]): `POST <hub>/<app>/push`, signed `X-Live-Time` + `X-Live-Signature`.
//!
//! ```no_run
//! # async fn demo() -> Result<(), radiance_hub::Error> {
//! use radiance_hub::{Event, Pusher, Ticket};
//!
//! let secret = std::env::var("HUB_SECRET").unwrap_or_default();
//! let ticket = Ticket::new("demo", 17).platform("android").ttl_s(600).sign(secret.as_bytes())?;
//!
//! let hub = Pusher::new("https://hub.radianceph.com", "pos", secret)?;
//! hub.push(&[("demo", vec![Event::new(1234, 17, "notice", serde_json::json!({"text": "Hello"}))])]).await?;
//! # let _ = ticket; Ok(()) }
//! ```

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use ring::hmac;
use serde::{Deserialize, Serialize};

/// The hub refuses a push whose time is further than this from its own, in seconds.
pub const PUSH_SKEW_S: i64 = 120;
/// The platforms a ticket may name.
pub const PLATFORMS: [&str; 5] = ["web", "android", "windows", "ios", "linux"];
/// The hub reads secrets of at least this many characters.
pub const MIN_SECRET_LEN: usize = 32;

/// What can go wrong.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A bad argument: key, person, platform or secret.
    #[error("invalid: {0}")]
    Invalid(String),
    /// The hub could not be reached or refused the push.
    #[error("hub: {0}")]
    Hub(String),
}

/// The crate's result type.
pub type Result<T, E = Error> = std::result::Result<T, E>;

fn now_s() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX)).unwrap_or(0)
}

/// A key (shop or channel) the hub accepts: `[a-z0-9_-]`, 1 to 64 characters (the hub's `KEY_RE`).
pub fn valid_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= 64 && key.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// A ticket for one person's live line on one key.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Ticket {
    /// Key: shop or channel.
    #[serde(rename = "s")]
    pub key: String,
    /// Person id (> 0). A line gets only its own person's events.
    #[serde(rename = "p")]
    pub person: u64,
    /// Expiry, unix seconds. The line ends then; the screen asks for a new ticket.
    #[serde(rename = "e")]
    pub expires: i64,
    /// Platform; none means `web`.
    #[serde(rename = "pl", skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
}

impl Ticket {
    /// A web ticket for `person` on `key`, valid for 10 minutes.
    pub fn new(key: impl Into<String>, person: u64) -> Self {
        Self { key: key.into(), person, expires: now_s() + 600, platform: None }
    }

    /// For a native app: `android`, `windows`, `ios` or `linux`.
    #[must_use]
    pub fn platform(mut self, p: impl Into<String>) -> Self {
        self.platform = Some(p.into());
        self
    }

    /// Valid for `s` seconds from now.
    #[must_use]
    pub fn ttl_s(mut self, s: i64) -> Self {
        self.expires = now_s() + s;
        self
    }

    /// `<b64url JSON>.<b64url HMAC-SHA256 of the first part>`.
    pub fn sign(&self, secret: &[u8]) -> Result<String> {
        check_secret(secret)?;
        if !valid_key(&self.key) || self.person == 0 {
            return Err(Error::Invalid("a ticket needs a key ([a-z0-9_-]{1,64}) and a person > 0".into()));
        }
        if let Some(p) = &self.platform
            && !PLATFORMS.contains(&p.as_str())
        {
            return Err(Error::Invalid(format!("unknown platform {p}")));
        }
        let body = B64URL.encode(serde_json::to_vec(self).map_err(|e| Error::Invalid(e.to_string()))?);
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
        let sig = B64URL.encode(hmac::sign(&key, body.as_bytes()));
        Ok(format!("{body}.{sig}"))
    }

    /// Reads a ticket the way the hub does: signature (constant time), then the fields and the expiry.
    pub fn verify(ticket: &str, secret: &[u8], now: i64) -> Option<Self> {
        if ticket.len() > 512 {
            return None;
        }
        let (body, sig) = ticket.split_once('.')?;
        let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
        hmac::verify(&key, body.as_bytes(), &B64URL.decode(sig).ok()?).ok()?;
        let t: Self = serde_json::from_slice(&B64URL.decode(body).ok()?).ok()?;
        let platform_ok = t.platform.as_deref().is_none_or(|p| PLATFORMS.contains(&p));
        (valid_key(&t.key) && t.person > 0 && t.expires >= now && platform_ok).then_some(t)
    }
}

fn check_secret(secret: &[u8]) -> Result<()> {
    if secret.len() < MIN_SECRET_LEN {
        return Err(Error::Invalid(format!("the app secret must be at least {MIN_SECRET_LEN} characters")));
    }
    Ok(())
}

/// One event of a push.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Event {
    /// The key's own rising id; the hub drops an id at or below the newest it has for that key.
    pub id: u64,
    /// The person who may see it.
    pub person: u64,
    /// Event type.
    #[serde(rename = "type")]
    pub kind: String,
    /// Payload (any JSON; an object is usual).
    pub payload: serde_json::Value,
}

impl Event {
    /// An event.
    pub fn new(id: u64, person: u64, kind: impl Into<String>, payload: serde_json::Value) -> Self {
        Self { id, person, kind: kind.into(), payload }
    }
}

/// The push body: `{"shops": {"<key>": [events...]}}` (the field is "shops" for every app).
pub fn push_body(batch: &[(&str, Vec<Event>)]) -> Result<String> {
    let mut shops = serde_json::Map::new();
    for (key, events) in batch {
        if !valid_key(key) {
            return Err(Error::Invalid(format!("bad key {key}")));
        }
        let list = shops.entry((*key).to_string()).or_insert_with(|| serde_json::Value::Array(vec![]));
        if let serde_json::Value::Array(a) = list {
            for e in events {
                a.push(serde_json::to_value(e).map_err(|e| Error::Invalid(e.to_string()))?);
            }
        }
    }
    Ok(serde_json::json!({ "shops": shops }).to_string())
}

/// `(X-Live-Time, X-Live-Signature)`: the time, and hex HMAC-SHA256 of `"<time>.<body>"`.
pub fn sign_push(body: &str, secret: &[u8], now: i64) -> (String, String) {
    let time = now.to_string();
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    let tag = hmac::sign(&key, format!("{time}.{body}").as_bytes());
    (time, tag.as_ref().iter().map(|b| format!("{b:02x}")).collect())
}

/// Checks a push the way the hub does (for apps that receive pushes, and for tests).
pub fn verify_push(time: &str, signature: &str, body: &str, secret: &[u8], now: i64) -> bool {
    let Ok(t) = time.parse::<i64>() else { return false };
    if (now - t).abs() > PUSH_SKEW_S || signature.len() != 64 {
        return false;
    }
    let Some(given) = (0..64).step_by(2).map(|i| u8::from_str_radix(signature.get(i..i + 2)?, 16).ok()).collect::<Option<Vec<u8>>>() else {
        return false;
    };
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret);
    hmac::verify(&key, format!("{time}.{body}").as_bytes(), &given).is_ok()
}

/// Pushes events to one app on the hub.
#[cfg(feature = "client")]
#[derive(Clone)]
pub struct Pusher {
    url: String,
    secret: String,
    http: reqwest::Client,
}

#[cfg(feature = "client")]
impl Pusher {
    /// A pusher for `app` on the hub at `hub` (e.g. `https://hub.radianceph.com`). HTTPS only, except a local hub
    /// (`http://127.0.0.1`, `http://localhost`).
    pub fn new(hub: &str, app: &str, secret: impl Into<String>) -> Result<Self> {
        let hub = hub.trim().trim_end_matches('/');
        let local = hub.starts_with("http://127.0.0.1") || hub.starts_with("http://localhost") || hub.starts_with("http://[::1]");
        if !(hub.starts_with("https://") || local) {
            return Err(Error::Invalid("the hub must be https:// (events are in the body)".into()));
        }
        if !valid_key(app) {
            return Err(Error::Invalid("bad app id".into()));
        }
        let secret = secret.into();
        check_secret(secret.as_bytes())?;
        let http = reqwest::Client::builder().timeout(std::time::Duration::from_secs(10)).build().map_err(|e| Error::Hub(e.to_string()))?;
        Ok(Self { url: format!("{hub}/{app}/push"), secret, http })
    }

    /// Pushes a batch. Returns the hub's answer (`taken` and the like).
    pub async fn push(&self, batch: &[(&str, Vec<Event>)]) -> Result<serde_json::Value> {
        let body = push_body(batch)?;
        let (time, sig) = sign_push(&body, self.secret.as_bytes(), now_s());
        let r = self
            .http
            .post(&self.url)
            .header("content-type", "application/json")
            .header("x-live-time", time)
            .header("x-live-signature", sig)
            .body(body)
            .send()
            .await
            .map_err(|e| Error::Hub(e.to_string()))?;
        let status = r.status();
        if !status.is_success() {
            return Err(Error::Hub(format!("HTTP {status}")));
        }
        Ok(r.json().await.unwrap_or(serde_json::Value::Null))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

    #[test]
    fn a_ticket_round_trips_and_a_forged_one_does_not() {
        let t = Ticket { key: "demo".into(), person: 17, expires: 2_000_000_000, platform: Some("android".into()) };
        let s = t.sign(SECRET).unwrap();
        assert_eq!(Ticket::verify(&s, SECRET, 1_900_000_000), Some(t.clone()));
        assert_eq!(Ticket::verify(&s, b"another-secret-another-secret-xx", 1_900_000_000), None);
        assert_eq!(Ticket::verify(&s, SECRET, 2_000_000_001), None, "expired");
        let (body, _) = s.split_once('.').unwrap();
        assert_eq!(Ticket::verify(&format!("{body}.AAAA"), SECRET, 1_900_000_000), None);
    }

    #[test]
    fn a_ticket_matches_the_hub_format() {
        // what lib/ticket.mjs reads: {"s","p","e"} and an optional "pl"
        let s = Ticket { key: "demo".into(), person: 3, expires: 5, platform: None }.sign(SECRET).unwrap();
        let body = B64URL.decode(s.split('.').next().unwrap()).unwrap();
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&body).unwrap(), serde_json::json!({"s": "demo", "p": 3, "e": 5}));
    }

    #[test]
    fn bad_tickets_are_refused() {
        assert!(Ticket::new("Demo!", 1).sign(SECRET).is_err());
        assert!(Ticket::new("demo", 0).sign(SECRET).is_err());
        assert!(Ticket::new("demo", 1).platform("tv").sign(SECRET).is_err());
        assert!(Ticket::new("demo", 1).sign(b"short").is_err());
    }

    #[test]
    fn a_push_is_signed_like_the_hub_checks() {
        let body = push_body(&[("demo", vec![Event::new(1234, 17, "notice", serde_json::json!({}))])]).unwrap();
        assert_eq!(body, r#"{"shops":{"demo":[{"id":1234,"payload":{},"person":17,"type":"notice"}]}}"#);
        let (time, sig) = sign_push(&body, SECRET, 1_000);
        assert!(verify_push(&time, &sig, &body, SECRET, 1_100));
        assert!(!verify_push(&time, &sig, &body, SECRET, 1_121), "too late");
        assert!(!verify_push(&time, &sig, "{}", SECRET, 1_000));
    }

    #[cfg(feature = "client")]
    #[test]
    fn a_pusher_needs_https_and_a_long_secret() {
        assert!(Pusher::new("http://hub.radianceph.com", "pos", String::from_utf8_lossy(SECRET)).is_err());
        assert!(Pusher::new("https://hub.radianceph.com", "pos", "short").is_err());
        assert!(Pusher::new("https://hub.radianceph.com/", "pos", String::from_utf8_lossy(SECRET)).is_ok());
        assert!(Pusher::new("http://127.0.0.1:3000", "pos", String::from_utf8_lossy(SECRET)).is_ok());
    }
}
