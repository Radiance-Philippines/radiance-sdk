use super::*;
use rsa::pkcs1v15::SigningKey;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::traits::PublicKeyParts;
use std::sync::OnceLock;

const ISS: &str = "https://id.example.test";
const CLIENT: &str = "board";
const NOW: f64 = 1_800_000_000.0;

struct Kit {
    signer: SigningKey<rsa::sha2::Sha256>,
    jwk: Jwk,
}

// one key for all tests: making an RSA key is slow in a debug build
fn kit() -> &'static Kit {
    static K: OnceLock<Kit> = OnceLock::new();
    K.get_or_init(|| {
        let key = rsa::RsaPrivateKey::new(&mut rand::thread_rng(), 2048).unwrap();
        let public = key.to_public_key();
        let jwk = Jwk {
            kty: "RSA".into(),
            kid: Some("k1".into()),
            alg: Some("RS256".into()),
            use_: Some("sig".into()),
            n: B64.encode(public.n().to_bytes_be()),
            e: B64.encode(public.e().to_bytes_be()),
        };
        Kit { signer: SigningKey::<rsa::sha2::Sha256>::new(key), jwk }
    })
}

fn token_with(header: serde_json::Value, payload: serde_json::Value) -> String {
    let h = B64.encode(header.to_string());
    let p = B64.encode(payload.to_string());
    let sig = kit().signer.sign(format!("{h}.{p}").as_bytes()).to_bytes();
    format!("{h}.{p}.{}", B64.encode(sig))
}

fn payload() -> serde_json::Value {
    serde_json::json!({
        "iss": ISS, "aud": CLIENT, "sub": "42", "exp": NOW + 300.412, "iat": NOW - 1.5,
        "nonce": "n0nce", "email": "a@b.ph", "email_verified": true, "name": "Bassi", "locale": "fil"
    })
}

fn token(payload: serde_json::Value) -> String {
    token_with(serde_json::json!({"alg": "RS256", "kid": "k1", "typ": "JWT"}), payload)
}

fn expect() -> Expect<'static> {
    Expect { issuer: ISS, client_id: CLIENT, nonce: Some("n0nce"), now_s: NOW }
}

fn check(t: &str) -> Result<Claims> {
    verify_id_token(t, std::slice::from_ref(&kit().jwk), expect())
}

fn reason(r: Result<Claims>) -> String {
    match r {
        Err(Error::Invalid(m)) => m,
        other => panic!("expected Invalid, got {other:?}"),
    }
}

#[test]
fn a_good_token_gives_its_claims() {
    let c = check(&token(payload())).unwrap();
    assert_eq!(c.sub, "42");
    assert_eq!(c.email.as_deref(), Some("a@b.ph"));
    assert!(c.email_verified);
    assert_eq!(c.extra.get("locale").and_then(|v| v.as_str()), Some("fil"));
}

#[test]
fn pkce_matches_the_rfc_example() {
    assert_eq!(pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
}

#[test]
fn random_values_are_long_and_different() {
    let (a, b) = (random_urlsafe(32).unwrap(), random_urlsafe(32).unwrap());
    assert_eq!(a.len(), 43);
    assert_ne!(a, b);
}

#[test]
fn only_rs256_is_read() {
    let t = token_with(serde_json::json!({"alg": "none"}), payload());
    assert_eq!(reason(check(&t)), "token algorithm is not RS256");
    let t = token_with(serde_json::json!({"alg": "HS256", "kid": "k1"}), payload());
    assert_eq!(reason(check(&t)), "token algorithm is not RS256");
}

#[test]
fn a_changed_payload_breaks_the_signature() {
    let t = token(payload());
    let mut parts: Vec<&str> = t.split('.').collect();
    let mut p = payload();
    p["sub"] = "1".into();
    let forged = B64.encode(p.to_string());
    parts[1] = &forged;
    assert_eq!(reason(check(&parts.join("."))), "token signature is not valid");
}

#[test]
fn an_unknown_kid_has_no_key() {
    let t = token_with(serde_json::json!({"alg": "RS256", "kid": "other"}), payload());
    assert_eq!(reason(check(&t)), "no key for this token");
}

#[test]
fn claims_are_checked() {
    let cases: [(&str, serde_json::Value, &str); 7] = [
        ("iss", "https://evil.test".into(), "token issuer"),
        ("aud", "someone-else".into(), "token audience"),
        ("aud", serde_json::json!([CLIENT, "x"]), "token authorized party"),
        ("exp", (NOW - 61.0).into(), "token expired"),
        ("iat", (NOW + 120.0).into(), "token not valid yet"),
        ("nonce", "other".into(), "token nonce"),
        ("sub", "".into(), "token subject"),
    ];
    for (field, value, want) in cases {
        let mut p = payload();
        p[field] = value;
        assert_eq!(reason(check(&token(p))), want, "{field}");
    }
}

#[test]
fn several_audiences_need_azp() {
    let mut p = payload();
    p["aud"] = serde_json::json!([CLIENT, "x"]);
    p["azp"] = CLIENT.into();
    assert!(check(&token(p)).is_ok());
}

#[test]
fn a_sign_in_needs_a_nonce() {
    let mut e = expect();
    e.nonce = Some("");
    assert_eq!(reason(verify_id_token(&token(payload()), std::slice::from_ref(&kit().jwk), e)), "token nonce");
}

#[test]
fn a_bad_config_is_refused() {
    assert!(matches!(Client::new(Config::new("", "s", "https://a.test/cb")), Err(Error::Config(_))));
    assert!(matches!(Client::new(Config::new("a", "s", "not a url")), Err(Error::Config(_))));
}

#[tokio::test]
async fn a_wrong_state_is_refused_before_any_call() {
    let id = Client::new(Config::new("a", "s", "https://a.test/cb").with_issuer("https://127.0.0.1:9")).unwrap();
    let p = Pending { state: "s1".into(), nonce: "n".into(), verifier: "v".into() };
    assert!(matches!(id.finish(&p, "s2", "code").await, Err(Error::Invalid(_))));
}
