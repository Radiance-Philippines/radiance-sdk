//! **Radiance Flow** for Rust apps that talk to it over HTTPS (Connect JSON, `radiance-flow/docs/PROTOCOL.md` §1–§2).
//!
//! * [`Client`]: dispatch a job or a batch, publish events, report a late result, or call any unary method.
//! * [`run`]: the app side of Flow's signed `POST /_flow/run` (an HTTPS runner): check the signature and the time,
//!   read the job, and write the NDJSON answer lines.
//!
//! Apps on the tailnet that hold a two-way work stream (store-loco, machine runners) use the gRPC client in the
//! radiance-flow repository (`radiance-flow-client`) instead.
//!
//! ```no_run
//! # async fn demo() -> Result<(), radiance_flow::Error> {
//! use radiance_flow::{Client, JobSpec};
//!
//! let flow = Client::new("https://live.radianceph.com:8443", std::env::var("FLOW_TOKEN").unwrap_or_default())?;
//! let job = flow
//!     .dispatch(&JobSpec::new("shop.snapshot").queue("posv3").payload_json(&serde_json::json!({"shop": "demo"})), Some("snap-demo-2026-12-12"))
//!     .await?;
//! println!("job {} (repeat: {})", job.job_id(), job.deduplicated);
//! # Ok(()) }
//! ```

use std::collections::BTreeMap;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};

pub mod run;

/// What can go wrong.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Flow answered with a Connect error: `code` is `unauthenticated`, `permission_denied`, `invalid_argument`,
    /// `failed_precondition`, `not_found`, `already_exists`, `resource_exhausted`, `unavailable` or `internal`.
    #[error("flow {code}: {message}")]
    Flow {
        /// The Connect error code.
        code: String,
        /// Flow's message.
        message: String,
        /// The HTTP status.
        status: u16,
    },
    /// Flow could not be reached (counts as `unavailable`: retry later or fall back).
    #[error("flow unavailable: {0}")]
    Unavailable(String),
    /// The configuration is wrong.
    #[error("configuration: {0}")]
    Config(String),
}

impl Error {
    /// The Connect code of this error (`unavailable` when Flow could not be reached).
    pub fn code(&self) -> &str {
        match self {
            Self::Flow { code, .. } => code,
            Self::Unavailable(_) => "unavailable",
            Self::Config(_) => "failed_precondition",
        }
    }
}

/// The crate's result type.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// A job to dispatch (`JobSpec` in `jobs.proto`). Unset fields take Flow's defaults.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JobSpec {
    /// Handler name, e.g. `posv3.snapshot`. The runner only runs names on its allow-list.
    pub name: String,
    /// Queue.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub queue: Option<String>,
    /// Payload, base64 (see [`JobSpec::payload_json`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<String>,
    /// Small string parameters.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub params: BTreeMap<String, String>,
    /// Tags, e.g. `shop:demo`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Not before, unix milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_at: Option<String>,
    /// Attempts before the job fails for good.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_attempts: Option<u32>,
    /// Seconds between attempts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backoff_s: Option<u32>,
    /// Seconds a run may take.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_s: Option<u32>,
    /// At most one pending or running job per key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unique_key: Option<String>,
    /// With `unique_key`: "run again after you finish" (one running plus one pending follow-up).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub coalesce: bool,
}

impl JobSpec {
    /// A job named `name`.
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into(), ..Self::default() }
    }
    /// Its queue.
    #[must_use]
    pub fn queue(mut self, q: impl Into<String>) -> Self {
        self.queue = Some(q.into());
        self
    }
    /// Its payload, raw bytes.
    #[must_use]
    pub fn payload_bytes(mut self, b: &[u8]) -> Self {
        self.payload = Some(B64.encode(b));
        self
    }
    /// Its payload, as JSON.
    #[must_use]
    pub fn payload_json(self, v: &serde_json::Value) -> Self {
        self.payload_bytes(v.to_string().as_bytes())
    }
    /// One parameter.
    #[must_use]
    pub fn param(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.params.insert(k.into(), v.into());
        self
    }
    /// One tag.
    #[must_use]
    pub fn tag(mut self, t: impl Into<String>) -> Self {
        self.tags.push(t.into());
        self
    }
    /// The unique key.
    #[must_use]
    pub fn unique(mut self, key: impl Into<String>, coalesce: bool) -> Self {
        self.unique_key = Some(key.into());
        self.coalesce = coalesce;
        self
    }
    /// Attempts, backoff and timeout.
    #[must_use]
    pub fn retries(mut self, max_attempts: u32, backoff_s: u32, timeout_s: u32) -> Self {
        self.max_attempts = Some(max_attempts);
        self.backoff_s = Some(backoff_s);
        self.timeout_s = Some(timeout_s);
        self
    }
}

/// Flow's answer to a dispatch.
#[derive(Debug, Clone, Deserialize)]
pub struct Dispatched {
    /// The job, as Flow returns it.
    #[serde(default)]
    pub job: serde_json::Value,
    /// True when this was a repeat (`requestId`) or the key's holder (`uniqueKey`).
    #[serde(default)]
    pub deduplicated: bool,
}

impl Dispatched {
    /// The job's id.
    pub fn job_id(&self) -> &str {
        self.job.get("id").and_then(|v| v.as_str()).unwrap_or("")
    }
}

/// One event for `Events/PublishBatch`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    /// Topic, e.g. `pos.live`.
    pub topic: String,
    /// Key (shop, channel).
    pub key: String,
    /// The sender's own rising offset; at or below the key's last is dropped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offset: Option<String>,
    /// Event type.
    #[serde(rename = "type")]
    pub kind: String,
    /// Person id, when only one person may see it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    /// Payload, base64.
    pub payload: String,
}

impl Event {
    /// An event with a JSON payload.
    pub fn json(topic: impl Into<String>, key: impl Into<String>, kind: impl Into<String>, payload: &serde_json::Value) -> Self {
        Self { topic: topic.into(), key: key.into(), offset: None, kind: kind.into(), audience: None, payload: B64.encode(payload.to_string()) }
    }
}

/// The Flow client. Cheap to clone.
#[derive(Clone)]
pub struct Client {
    url: String,
    token: String,
    http: reqwest::Client,
}

impl Client {
    /// A client for Flow at `url` (e.g. `https://live.radianceph.com:8443`) with an app token. 5 s timeout.
    pub fn new(url: impl Into<String>, token: impl Into<String>) -> Result<Self> {
        Self::with_timeout(url, token, Duration::from_secs(5))
    }

    /// A client with its own timeout.
    pub fn with_timeout(url: impl Into<String>, token: impl Into<String>, timeout: Duration) -> Result<Self> {
        let url = url.into().trim().trim_end_matches('/').to_string();
        let token = token.into();
        if !(url.starts_with("https://") || url.starts_with("http://")) || token.is_empty() {
            return Err(Error::Config("a Flow URL and an app token are required".into()));
        }
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .connect_timeout(timeout.min(Duration::from_secs(3)))
            .build()
            .map_err(|e| Error::Config(e.to_string()))?;
        Ok(Self { url, token, http })
    }

    /// Any unary method: `call("Jobs/Get", &json!({"id": id}), None)`. `actor` is the person behind an Admin call
    /// (written to Flow's audit log).
    pub async fn call(&self, method: &str, body: &serde_json::Value, actor: Option<&str>) -> Result<serde_json::Value> {
        // an empty message is {} (never null or [])
        let body = if body.is_null() { "{}".to_string() } else { body.to_string() };
        let mut req = self
            .http
            .post(format!("{}/radiance.flow.v1.{method}", self.url))
            .bearer_auth(&self.token)
            .header("content-type", "application/json")
            .header("accept", "application/json")
            .header("connect-protocol-version", "1")
            .body(body);
        if let Some(a) = actor.filter(|a| !a.is_empty()) {
            req = req.header("x-flow-actor", a);
        }
        let r = req.send().await.map_err(|e| Error::Unavailable(e.to_string()))?;
        let status = r.status();
        let text = r.text().await.map_err(|e| Error::Unavailable(e.to_string()))?;
        let value: serde_json::Value = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
        if !status.is_success() {
            let code = value.get("code").and_then(|v| v.as_str()).filter(|c| !c.is_empty());
            let message = value.get("message").and_then(|v| v.as_str()).unwrap_or("").to_string();
            return Err(match code {
                Some(c) => Error::Flow { code: c.to_string(), message, status: status.as_u16() },
                None if status.is_server_error() => Error::Unavailable(format!("HTTP {status}")),
                None => Error::Flow { code: "internal".into(), message: format!("HTTP {status}"), status: status.as_u16() },
            });
        }
        Ok(if value.is_null() { serde_json::json!({}) } else { value })
    }

    /// Dispatch a job. The same `request_id` is safe to repeat for 24 h.
    pub async fn dispatch(&self, spec: &JobSpec, request_id: Option<&str>) -> Result<Dispatched> {
        let mut body = serde_json::json!({ "spec": spec });
        if let Some(id) = request_id.filter(|i| !i.is_empty()) {
            body["requestId"] = id.into();
        }
        let v = self.call("Jobs/Dispatch", &body, None).await?;
        serde_json::from_value(v).map_err(|e| Error::Flow { code: "internal".into(), message: e.to_string(), status: 200 })
    }

    /// A batch: `jobs` run, then `then` when all completed, `catch` when one failed for good, `finally` either way.
    pub async fn create_batch(&self, name: &str, jobs: &[JobSpec], then: Option<&JobSpec>, catch: Option<&JobSpec>, finally: Option<&JobSpec>, request_id: Option<&str>) -> Result<serde_json::Value> {
        let mut body = serde_json::json!({ "name": name, "jobs": jobs });
        for (k, v) in [("then", then), ("catch", catch), ("finally", finally)] {
            if let Some(s) = v {
                body[k] = serde_json::to_value(s).unwrap_or_default();
            }
        }
        if let Some(id) = request_id.filter(|i| !i.is_empty()) {
            body["requestId"] = id.into();
        }
        self.call("Jobs/CreateBatch", &body, None).await
    }

    /// Publish events (live lines). Returns how many Flow took.
    pub async fn publish(&self, events: &[Event]) -> Result<u64> {
        let v = self.call("Events/PublishBatch", &serde_json::json!({ "events": events }), None).await?;
        Ok(v.get("taken").and_then(|t| t.as_u64().or_else(|| t.as_str().and_then(|s| s.parse().ok()))).unwrap_or(0))
    }

    /// Report a finished job whose run connection dropped (`Work/Complete`). `Ok(false)` means "fenced": a later
    /// attempt owns the job, drop your result.
    pub async fn complete(&self, job_id: &str, lease: &str, result: &run::Outcome) -> Result<bool> {
        let mut body = serde_json::json!({ "jobId": job_id, "lease": lease, "ok": result.ok });
        if let Some(e) = &result.error {
            body["error"] = e.as_str().into();
        }
        if !result.outputs.is_empty() {
            body["outputs"] = serde_json::to_value(&result.outputs).unwrap_or_default();
        }
        if result.no_retry {
            body["noRetry"] = true.into();
        }
        let v = self.call("Work/Complete", &body, None).await?;
        Ok(v.get("accepted").and_then(serde_json::Value::as_bool).unwrap_or(false))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn a_spec_is_proto3_json() {
        let s = JobSpec::new("posv3.snapshot").queue("posv3").param("shop", "demo").tag("shop:demo").unique("snap:demo", true);
        let v = serde_json::to_value(&s).unwrap();
        assert_eq!(v, serde_json::json!({"name": "posv3.snapshot", "queue": "posv3", "params": {"shop": "demo"}, "tags": ["shop:demo"], "uniqueKey": "snap:demo", "coalesce": true}));
        let bare = serde_json::to_value(JobSpec::new("x")).unwrap();
        assert_eq!(bare, serde_json::json!({"name": "x"}), "empty params/tags are left out (a map must be an object)");
    }

    #[test]
    fn a_json_payload_is_base64() {
        let s = JobSpec::new("x").payload_json(&serde_json::json!({"a": 1}));
        assert_eq!(B64.decode(s.payload.unwrap()).unwrap(), br#"{"a":1}"#);
    }

    #[test]
    fn a_client_needs_a_url_and_a_token() {
        assert!(Client::new("live.radianceph.com", "t").is_err());
        assert!(Client::new("https://live.radianceph.com:8443", "").is_err());
        assert!(Client::new("https://live.radianceph.com:8443/", "t").is_ok());
    }

    #[tokio::test]
    async fn an_unreachable_flow_is_unavailable() {
        let c = Client::with_timeout("http://127.0.0.1:9", "t", Duration::from_millis(500)).unwrap();
        let e = c.dispatch(&JobSpec::new("x"), None).await.unwrap_err();
        assert_eq!(e.code(), "unavailable");
    }
}
