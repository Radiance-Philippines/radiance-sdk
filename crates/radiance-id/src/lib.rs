//! Sign in with **Radiance ID** (`https://id.radianceph.com`) from a Rust app.
//!
//! OpenID Connect, authorization code flow with PKCE (S256), state and nonce. The ID token is checked against the
//! issuer's key set: RS256 only, then `iss`, `aud`, `azp`, `exp`, `nbf`, `iat`, `nonce` and `sub`.
//!
//! ```no_run
//! # async fn demo() -> Result<(), radiance_id::Error> {
//! use radiance_id::{Client, Config};
//!
//! let id = Client::new(Config::new("my-app", "client-secret", "https://my.app/auth/callback"))?;
//!
//! // 1. Sign-in button: keep `start.pending` in the session (it is serde-ready), send the browser to `start.url`.
//! let start = id.start().await?;
//!
//! // 2. Callback (?code=…&state=…): give back what you kept. The state must match; it is checked here.
//! let user = id.finish(&start.pending, "state-from-query", "code-from-query").await?;
//! println!("{} <{:?}>", user.claims.sub, user.claims.email);
//! # Ok(()) }
//! ```
//!
//! The pure parts ([`verify_id_token`], [`pkce_challenge`]) need no network and are what the tests cover.

use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use serde::{Deserialize, Serialize};

/// Radiance ID's issuer.
pub const ISSUER: &str = "https://id.radianceph.com";

/// Clock leeway for `exp`, `nbf` and `iat`, in seconds.
pub const LEEWAY_S: f64 = 60.0;
const DISCOVERY_TTL: Duration = Duration::from_secs(3600);
/// An unknown `kid` makes the key set be fetched again, but never more often than this.
const JWKS_MIN_GAP: Duration = Duration::from_secs(30);

/// What can go wrong.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Radiance ID could not be reached or answered something unexpected.
    #[error("Radiance ID: {0}")]
    Upstream(String),
    /// The token, the state or the callback is not valid. Show "sign-in failed, try again".
    #[error("invalid sign-in: {0}")]
    Invalid(String),
    /// The configuration is wrong.
    #[error("configuration: {0}")]
    Config(String),
}

fn invalid<T>(m: &str) -> Result<T, Error> {
    Err(Error::Invalid(m.to_string()))
}

/// The crate's result type.
pub type Result<T, E = Error> = std::result::Result<T, E>;

// ---- pure parts ---------------------------------------------------------------------------------------------------

/// `n` random bytes, base64url without padding.
pub fn random_urlsafe(n: usize) -> Result<String> {
    let mut b = vec![0u8; n];
    SystemRandom::new().fill(&mut b).map_err(|_| Error::Upstream("the system has no random numbers".into()))?;
    Ok(B64.encode(b))
}

/// The PKCE S256 challenge of a verifier (RFC 7636 §4.2).
pub fn pkce_challenge(verifier: &str) -> String {
    B64.encode(ring::digest::digest(&ring::digest::SHA256, verifier.as_bytes()))
}

/// One key of a JSON Web Key Set.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Jwk {
    /// Key type; only `RSA` is used.
    pub kty: String,
    /// Key id.
    #[serde(default)]
    pub kid: Option<String>,
    /// Algorithm, if the key names one.
    #[serde(default)]
    pub alg: Option<String>,
    /// `sig` for signing keys.
    #[serde(default, rename = "use")]
    pub use_: Option<String>,
    /// RSA modulus, base64url.
    #[serde(default)]
    pub n: String,
    /// RSA exponent, base64url.
    #[serde(default)]
    pub e: String,
}

/// The person, from a verified ID token. Radiance ID sends `sub`, `name`, `email` and `email_verified`; anything else
/// is in `extra`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Claims {
    /// The person's stable id at Radiance ID. Key your users on this, never on the email.
    pub sub: String,
    /// Display name.
    #[serde(default)]
    pub name: Option<String>,
    /// Email address.
    #[serde(default)]
    pub email: Option<String>,
    /// Whether Radiance ID checked the email address.
    #[serde(default)]
    pub email_verified: bool,
    /// Every other claim.
    #[serde(flatten)]
    pub extra: serde_json::Map<String, serde_json::Value>,
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Deserialize)]
struct Payload {
    iss: String,
    aud: serde_json::Value,
    #[serde(default)]
    azp: Option<String>,
    // NumericDate: Radiance ID sends exp/iat with a fraction of a second
    exp: f64,
    #[serde(default)]
    iat: Option<f64>,
    #[serde(default)]
    nbf: Option<f64>,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(flatten)]
    claims: Claims,
}

/// The `kid` a token names (None: it names none), after checking that the algorithm is RS256. Never `none`, never
/// a shared-secret algorithm.
pub fn token_kid(token: &str) -> Result<Option<String>> {
    let header = token.split('.').next().unwrap_or("");
    let bytes = B64.decode(header).or_else(|_| invalid("token header"))?;
    let h: Header = serde_json::from_slice(&bytes).or_else(|_| invalid("token header"))?;
    if h.alg != "RS256" {
        return invalid("token algorithm is not RS256");
    }
    Ok(h.kid)
}

/// What a verified token must match.
#[derive(Debug, Clone, Copy)]
pub struct Expect<'a> {
    /// The issuer, e.g. [`ISSUER`].
    pub issuer: &'a str,
    /// Your client id (the token's audience).
    pub client_id: &'a str,
    /// The nonce sent with this sign-in. `None` only for tokens that carry no nonce on purpose (never for a sign-in).
    pub nonce: Option<&'a str>,
    /// Now, unix seconds.
    pub now_s: f64,
}

/// Verifies an ID token against a key set: RS256 signature, then `iss`, `aud`, `azp`, `exp`, `nbf`, `iat`, `nonce`,
/// `sub`.
pub fn verify_id_token(token: &str, keys: &[Jwk], expect: Expect<'_>) -> Result<Claims> {
    let kid = token_kid(token)?;
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return invalid("token is not a JWT");
    };
    let sig = B64.decode(s).or_else(|_| invalid("token signature"))?;
    let candidates: Vec<&Jwk> = keys
        .iter()
        .filter(|k| k.kty == "RSA" && k.use_.as_deref().is_none_or(|u| u == "sig") && k.alg.as_deref().is_none_or(|a| a == "RS256"))
        .filter(|k| kid.is_none() || k.kid == kid)
        .collect();
    if candidates.is_empty() {
        return invalid("no key for this token");
    }
    let signed = format!("{h}.{p}");
    let verified = candidates.iter().any(|k| {
        let (Ok(n), Ok(e)) = (B64.decode(&k.n), B64.decode(&k.e)) else { return false };
        RsaPublicKeyComponents { n, e }.verify(&RSA_PKCS1_2048_8192_SHA256, signed.as_bytes(), &sig).is_ok()
    });
    if !verified {
        return invalid("token signature is not valid");
    }
    let body = B64.decode(p).or_else(|_| invalid("token payload"))?;
    let t: Payload = serde_json::from_slice(&body).or_else(|_| invalid("token payload"))?;
    if t.iss.trim_end_matches('/') != expect.issuer.trim_end_matches('/') {
        return invalid("token issuer");
    }
    match &t.aud {
        serde_json::Value::String(a) if a == expect.client_id => {}
        serde_json::Value::Array(a) if a.iter().any(|x| x.as_str() == Some(expect.client_id)) => {
            if a.len() > 1 && t.azp.as_deref() != Some(expect.client_id) {
                return invalid("token authorized party");
            }
        }
        _ => return invalid("token audience"),
    }
    if t.azp.as_deref().is_some_and(|a| a != expect.client_id) {
        return invalid("token authorized party");
    }
    if !t.exp.is_finite() || t.exp + LEEWAY_S < expect.now_s {
        return invalid("token expired");
    }
    if t.nbf.is_some_and(|n| n - LEEWAY_S > expect.now_s) || t.iat.is_some_and(|i| i - LEEWAY_S > expect.now_s) {
        return invalid("token not valid yet");
    }
    if let Some(nonce) = expect.nonce
        && (nonce.is_empty() || t.nonce.as_deref() != Some(nonce))
    {
        return invalid("token nonce");
    }
    if t.claims.sub.is_empty() {
        return invalid("token subject");
    }
    Ok(t.claims)
}

/// Constant-time equality (length is not secret).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Now, unix seconds.
pub fn now_s() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

// ---- the client ---------------------------------------------------------------------------------------------------

/// The issuer's discovery document (the parts used here).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Discovery {
    /// Issuer.
    pub issuer: String,
    /// Where the browser signs in.
    pub authorization_endpoint: String,
    /// Code exchange.
    pub token_endpoint: String,
    /// Key set.
    pub jwks_uri: String,
    /// Profile for an access token.
    #[serde(default)]
    pub userinfo_endpoint: Option<String>,
    /// Sign-out.
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
}

/// Your app at Radiance ID.
#[derive(Debug, Clone)]
pub struct Config {
    /// Issuer; [`ISSUER`] unless you test against a stand-in.
    pub issuer: String,
    /// Client id from Radiance ID's admin (IAM → OIDC clients).
    pub client_id: String,
    /// Client secret. Keep it in Flow's Secrets & Variables, never in the repo.
    pub client_secret: String,
    /// Your callback address, exactly as registered.
    pub redirect_uri: String,
    /// Scopes; `openid email profile` by default.
    pub scopes: Vec<String>,
    /// HTTP timeout.
    pub timeout: Duration,
}

impl Config {
    /// A config for Radiance ID with the default scopes and a 10 s timeout.
    pub fn new(client_id: impl Into<String>, client_secret: impl Into<String>, redirect_uri: impl Into<String>) -> Self {
        Self {
            issuer: ISSUER.to_string(),
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            redirect_uri: redirect_uri.into(),
            scopes: vec!["openid".into(), "email".into(), "profile".into()],
            timeout: Duration::from_secs(10),
        }
    }

    /// Another issuer (a stand-in for tests).
    #[must_use]
    pub fn with_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = issuer.into();
        self
    }
}

/// What to keep between the redirect and the callback (e.g. in the session). Single use; ten minutes is plenty.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Pending {
    /// The `state` sent; the callback must bring back the same one.
    pub state: String,
    /// The nonce the ID token must carry.
    pub nonce: String,
    /// The PKCE verifier.
    pub verifier: String,
}

/// A started sign-in.
#[derive(Debug, Clone)]
pub struct Start {
    /// Send the browser here.
    pub url: String,
    /// Keep this until the callback.
    pub pending: Pending,
}

/// A finished sign-in.
#[derive(Debug, Clone)]
pub struct SignedIn {
    /// The verified person.
    pub claims: Claims,
    /// The access token (for [`Client::userinfo`]).
    pub access_token: Option<String>,
    /// The raw ID token (for sign-out's `id_token_hint`).
    pub id_token: String,
}

#[derive(Deserialize)]
struct TokenAnswer {
    id_token: String,
    #[serde(default)]
    access_token: Option<String>,
}

#[derive(Deserialize)]
struct JwkSet {
    keys: Vec<Jwk>,
}

#[derive(Default)]
struct Cache {
    discovery: Option<(Instant, Discovery)>,
    keys: Vec<Jwk>,
    keys_at: Option<Instant>,
}

/// Radiance ID client. Cheap to share: keep one per app (it caches discovery for an hour and the key set).
pub struct Client {
    cfg: Config,
    http: reqwest::Client,
    cache: Mutex<Cache>,
}

impl Client {
    /// A client for `cfg`.
    pub fn new(mut cfg: Config) -> Result<Self> {
        cfg.issuer = cfg.issuer.trim().trim_end_matches('/').to_string();
        url::Url::parse(&cfg.issuer).map_err(|_| Error::Config("issuer must be a URL".into()))?;
        url::Url::parse(&cfg.redirect_uri).map_err(|_| Error::Config("redirect_uri must be a URL".into()))?;
        if cfg.client_id.is_empty() || cfg.client_secret.is_empty() {
            return Err(Error::Config("client_id and client_secret are required".into()));
        }
        let http = reqwest::Client::builder()
            .timeout(cfg.timeout)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| Error::Config(e.to_string()))?;
        Ok(Self { cfg, http, cache: Mutex::new(Cache::default()) })
    }

    /// The config.
    pub fn config(&self) -> &Config {
        &self.cfg
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, Cache> {
        self.cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The discovery document (cached for an hour).
    pub async fn discovery(&self) -> Result<Discovery> {
        if let Some((at, d)) = &self.cache().discovery
            && at.elapsed() < DISCOVERY_TTL
        {
            return Ok(d.clone());
        }
        let url = format!("{}/.well-known/openid-configuration", self.cfg.issuer);
        let d: Discovery = self.get_json(&url).await?;
        if d.issuer.trim_end_matches('/') != self.cfg.issuer {
            return Err(Error::Upstream("the issuer in discovery is not the configured one".into()));
        }
        self.cache().discovery = Some((Instant::now(), d.clone()));
        Ok(d)
    }

    /// A new sign-in: the address to send the browser to, and what to keep for the callback.
    pub async fn start(&self) -> Result<Start> {
        let d = self.discovery().await?;
        let pending = Pending { state: random_urlsafe(32)?, nonce: random_urlsafe(32)?, verifier: random_urlsafe(48)? };
        let mut url = url::Url::parse(&d.authorization_endpoint).map_err(|e| Error::Upstream(e.to_string()))?;
        url.query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.cfg.client_id)
            .append_pair("redirect_uri", &self.cfg.redirect_uri)
            .append_pair("scope", &self.cfg.scopes.join(" "))
            .append_pair("state", &pending.state)
            .append_pair("nonce", &pending.nonce)
            .append_pair("code_challenge", &pkce_challenge(&pending.verifier))
            .append_pair("code_challenge_method", "S256");
        Ok(Start { url: url.to_string(), pending })
    }

    /// The callback: checks `state` against what you kept, exchanges `code`, verifies the ID token.
    pub async fn finish(&self, pending: &Pending, state: &str, code: &str) -> Result<SignedIn> {
        if state.is_empty() || !ct_eq(state.as_bytes(), pending.state.as_bytes()) {
            return invalid("state does not match this sign-in");
        }
        if code.is_empty() {
            return invalid("no code");
        }
        let d = self.discovery().await?;
        let r = self
            .http
            .post(&d.token_endpoint)
            .header("accept", "application/json")
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", self.cfg.redirect_uri.as_str()),
                ("client_id", self.cfg.client_id.as_str()),
                ("client_secret", self.cfg.client_secret.as_str()),
                ("code_verifier", pending.verifier.as_str()),
            ])
            .send()
            .await
            .map_err(|e| Error::Upstream(format!("token: {e}")))?;
        let status = r.status();
        if status.is_server_error() {
            return Err(Error::Upstream(format!("token: HTTP {status}")));
        }
        if !status.is_success() {
            return invalid("Radiance ID refused the code");
        }
        let tok: TokenAnswer = r.json().await.or_else(|_| invalid("no id_token in the answer"))?;
        let claims = self.verify(&tok.id_token, Some(&pending.nonce)).await?;
        Ok(SignedIn { claims, access_token: tok.access_token, id_token: tok.id_token })
    }

    /// Verifies an ID token issued for this app (fetching the key set when needed).
    pub async fn verify(&self, id_token: &str, nonce: Option<&str>) -> Result<Claims> {
        let d = self.discovery().await?;
        let kid = token_kid(id_token)?;
        let keys = self.keys_for(kid.as_deref(), &d.jwks_uri).await?;
        verify_id_token(id_token, &keys, Expect { issuer: &self.cfg.issuer, client_id: &self.cfg.client_id, nonce, now_s: now_s() })
    }

    /// The person behind an access token (`/oauth/userinfo`).
    pub async fn userinfo(&self, access_token: &str) -> Result<serde_json::Value> {
        let d = self.discovery().await?;
        let Some(u) = d.userinfo_endpoint else { return Err(Error::Upstream("discovery has no userinfo_endpoint".into())) };
        let r = self.http.get(&u).bearer_auth(access_token).header("accept", "application/json").send().await.map_err(|e| Error::Upstream(e.to_string()))?;
        if r.status() == reqwest::StatusCode::UNAUTHORIZED {
            return invalid("access token refused");
        }
        if !r.status().is_success() {
            return Err(Error::Upstream(format!("userinfo: HTTP {}", r.status())));
        }
        r.json().await.map_err(|e| Error::Upstream(e.to_string()))
    }

    /// Radiance ID's sign-out address, for a "Sign out everywhere" button.
    pub async fn end_session_url(&self, post_logout_redirect_uri: &str, id_token_hint: Option<&str>) -> Result<Option<String>> {
        let d = self.discovery().await?;
        let Some(e) = d.end_session_endpoint else { return Ok(None) };
        let mut u = url::Url::parse(&e).map_err(|e| Error::Upstream(e.to_string()))?;
        {
            let mut q = u.query_pairs_mut();
            q.append_pair("client_id", &self.cfg.client_id).append_pair("post_logout_redirect_uri", post_logout_redirect_uri);
            if let Some(h) = id_token_hint {
                q.append_pair("id_token_hint", h);
            }
        }
        Ok(Some(u.to_string()))
    }

    async fn keys_for(&self, kid: Option<&str>, jwks_uri: &str) -> Result<Vec<Jwk>> {
        {
            let c = self.cache();
            let known = match kid {
                Some(k) => c.keys.iter().any(|j| j.kid.as_deref() == Some(k)),
                None => !c.keys.is_empty(),
            };
            if known || c.keys_at.is_some_and(|t| t.elapsed() < JWKS_MIN_GAP) {
                return Ok(c.keys.clone());
            }
        }
        let set: JwkSet = self.get_json(jwks_uri).await?;
        let mut c = self.cache();
        c.keys.clone_from(&set.keys);
        c.keys_at = Some(Instant::now());
        Ok(set.keys)
    }

    async fn get_json<T: serde::de::DeserializeOwned>(&self, url: &str) -> Result<T> {
        let r = self.http.get(url).header("accept", "application/json").send().await.map_err(|e| Error::Upstream(e.to_string()))?;
        if !r.status().is_success() {
            return Err(Error::Upstream(format!("{url}: HTTP {}", r.status())));
        }
        r.json().await.map_err(|e| Error::Upstream(format!("{url}: {e}")))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;
