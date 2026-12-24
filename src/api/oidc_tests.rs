use super::*;
use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::json;
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

const ISSUER: &str = "https://id.example.com";
const NOW: i64 = 1_800_000_000;

// Tokens signed with another library (Python `cryptography`), so the check
// does not rest on this crate alone. The private key was not kept.
// Their nonce is not the one of this run, which is checked after the signature.
// They are written in parts so that secret scanners do not report them.
const RSA_MODULUS: &str = "ptcXFfy8gvUbAkz1szdlyoFSFyghOozNI152gmIai7Kw2P0MmqlSJ2ClmydYsrnmAQI0IfsxBxb1vmlzSChngsB7egk3q7GClSarvi0nzUKKMHnpZPpUlIr7ZLckQEbxLXanJRmatQ-Q71x0qcXBFVx0rSiSt9Aplx6maHAwxTVZKuanNVVFdD82jsYgGL1eHHiLNXT7AGJtOwwtvi0zZfCGhIflaQvuXi8Kc5D0U66qPt5DPRERY991NNGWO9I3RKPedKXS_YFBjC6eGn2eajGINPPQFza5TEuTSPhRsW3yaAY4mc2CG_KuIgmeUNfDtH_MUxw1ukfuZRcCZRYuFw";
const RS256_TOKEN: &str = concat!(
    "eyJhbGciOiAiUlMyNTYiLCAia2lkIjogInJzYSJ9",
    ".eyJpc3MiOiAiaHR0cHM6Ly9pZC5leGFtcGxlLmNvbSIsICJhdWQiOiAicmRucyIsICJzdWIiOiAidXNlci0xIiwgIm5vbmNlIjogIm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5uIiwgImlhdCI6IDE4MDAwMDAwMDAsICJleHAiOiAxODAwMDAwMzAwfQ",
    ".ogcJkJ4KbtbtuemI7UE5xb9AxFOT4TF_SXhfOtbE3E1lXA-dhW6RtgWvLojlDMHNtiqnzgmvIYBB-9z-yCXqdfY__Ue0XCJAOYk-HOQ1VQmzTlUkKAg_SosS0fmcj3kdi1dB1vVTme048xsbWmCFCN9XqOwMSNRd21n7ALSCtiIkLozct1rNhJcW6eH0NWO7DXoG7A0Rdeo4ZrnfSBD6FCveCOCnYi-qLe5AUkc4dKkvBdD4bLmLDaSMpgZlpgmps0gqM9l9TMJBgcSARFHD3VQiL9jGrk9uh9zjraqxKglhN8WyY--pJvrMoXAVTiV-Xy_B-cMHX6g47Ehxd7uZ4Q",
);
const PS256_TOKEN: &str = concat!(
    "eyJhbGciOiAiUFMyNTYiLCAia2lkIjogInJzYSJ9",
    ".eyJpc3MiOiAiaHR0cHM6Ly9pZC5leGFtcGxlLmNvbSIsICJhdWQiOiAicmRucyIsICJzdWIiOiAidXNlci0xIiwgIm5vbmNlIjogIm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5uIiwgImlhdCI6IDE4MDAwMDAwMDAsICJleHAiOiAxODAwMDAwMzAwfQ",
    ".Cwv-t5SBJg6bQf4parE1ibT6U6cYQjBC7KDDIsIZoge3Ugbm_216a4Md5JiB3B5PkTnHjOu0sAssHJi7H7ycKnDsa8O1SIWMx5KcBGPH6gbs4B2DKE1xL2wu4s9EQ3_3kbkXv8CrVwibJ51AzCMSduDcD139FAUt9wyQ9pXK8vPxiiqULmZOuKXP7zsXkGXv2BvqGdro6zwEgLGPJPrYmbgk3qY6pW1zmnXkOcLw8EUbx9bCFTZnBIka9tIr1OulLZmrmPVYnO_Qiq-uZEToeAx_pgjERuh3uGcMc0MECkSzHjKm4VzA-LgK6RJgXu12OEfm-fYngORNUVv-1cE6Eg",
);

fn random() -> String {
    let mut bytes = [0u8; 32];
    SystemRandom::new().fill(&mut bytes).unwrap();
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The nonce of every sign-in in this run.
fn nonce() -> &'static str {
    static NONCE: LazyLock<String> = LazyLock::new(random);
    &NONCE
}

struct Signer(EcdsaKeyPair);

impl Signer {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        Self(
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
                .unwrap(),
        )
    }

    fn jwk(&self) -> Value {
        let point = self.0.public_key().as_ref();
        json!({
            "kty": "EC", "crv": "P-256", "kid": "ec", "use": "sig",
            "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
            "y": URL_SAFE_NO_PAD.encode(&point[33..]),
        })
    }

    fn sign_with(&self, header: Value, claims: &Value) -> String {
        let message = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = self
            .0
            .sign(&SystemRandom::new(), message.as_bytes())
            .unwrap();
        format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
    }

    fn sign(&self, claims: &Value) -> String {
        self.sign_with(json!({"alg": "ES256", "kid": "ec"}), claims)
    }
}

fn key_set(keys: Value) -> JwkSet {
    serde_json::from_value(json!({ "keys": keys })).unwrap()
}

fn claims() -> Value {
    json!({
        "iss": ISSUER, "aud": "rdns", "sub": "user-1", "nonce": nonce(),
        "iat": NOW, "exp": NOW + 300,
    })
}

fn verify(token: &str, keys: &JwkSet) -> Result<Map<String, Value>, OidcError> {
    verify_id_token(token, keys, ISSUER, "rdns", nonce(), NOW)
}

#[test]
fn rsa_tokens_signed_elsewhere_verify_only_with_their_key_and_algorithm() {
    let rsa = json!({"kty": "RSA", "kid": "rsa", "n": RSA_MODULUS, "e": "AQAB"});
    // A key of an unknown kind does not spoil the set.
    let keys = key_set(json!([{"kty": "future", "kid": "rsa", "pub": "x"}, rsa]));
    let signature_accepted = Err(rejected("the ID token answers another sign-in (nonce)"));
    let signature_refused = Err(rejected(
        "no signing key of the provider verifies the ID token",
    ));
    for token in [RS256_TOKEN, PS256_TOKEN] {
        assert_eq!(verify(token, &keys), signature_accepted);
        let (message, signature) = token.rsplit_once('.').unwrap();
        let mut bytes = URL_SAFE_NO_PAD.decode(signature).unwrap();
        bytes[100] ^= 1;
        let forged = format!("{message}.{}", URL_SAFE_NO_PAD.encode(bytes));
        assert_eq!(verify(&forged, &keys), signature_refused);
    }
    for (member, value) in [("alg", "RS512"), ("use", "enc"), ("kid", "other")] {
        let mut key = rsa.clone();
        key[member] = value.into();
        assert_eq!(
            verify(RS256_TOKEN, &key_set(json!([key]))),
            signature_refused,
            "{member}"
        );
    }
}

#[test]
fn unsigned_hmac_and_foreign_signatures_are_refused() {
    let signer = Signer::new();
    let keys = key_set(json!([signer.jwk()]));
    assert!(verify(&signer.sign(&claims()), &keys).is_ok());
    // A token with no key ID is tried with every key that fits.
    assert!(verify(&signer.sign_with(json!({"alg": "ES256"}), &claims()), &keys).is_ok());

    assert!(verify(&Signer::new().sign(&claims()), &keys).is_err());
    for alg in ["none", "None", "HS256", "ES384", "RS256", ""] {
        let token = signer.sign_with(json!({"alg": alg, "kid": "ec"}), &claims());
        assert!(verify(&token, &keys).is_err(), "{alg}");
        let unsigned = format!("{}.", token.rsplit_once('.').unwrap().0);
        assert!(verify(&unsigned, &keys).is_err(), "{alg} unsigned");
    }
    let critical = json!({"alg": "ES256", "kid": "ec", "crit": ["exp"]});
    assert!(verify(&signer.sign_with(critical, &claims()), &keys).is_err());

    // Claims swapped under a valid signature.
    let token = signer.sign(&claims());
    let parts: Vec<&str> = token.split('.').collect();
    let mut other = claims();
    other["sub"] = "admin".into();
    let swapped = format!(
        "{}.{}.{}",
        parts[0],
        URL_SAFE_NO_PAD.encode(other.to_string()),
        parts[2]
    );
    assert!(verify(&swapped, &keys).is_err());
    for broken in ["", "a", "a.b", "a.b.c", &format!("{token}.x")] {
        assert!(verify(broken, &keys).is_err(), "{broken}");
    }
}

#[test]
fn every_claim_of_the_id_token_is_checked() {
    let signer = Signer::new();
    let keys = key_set(json!([signer.jwk()]));
    let with = |changes: Value| {
        let mut all = claims();
        for (name, value) in changes.as_object().unwrap() {
            if value.is_null() {
                all.as_object_mut().unwrap().remove(name);
            } else {
                all[name] = value.clone();
            }
        }
        verify(&signer.sign(&all), &keys)
    };
    for good in [
        json!({"aud": ["rdns"]}),
        json!({"aud": ["other", "rdns"], "azp": "rdns"}),
        json!({"azp": "rdns"}),
        json!({"exp": NOW - 59}),
        json!({"iat": NOW + 59}),
        json!({"nbf": NOW}),
    ] {
        assert!(with(good.clone()).is_ok(), "{good}");
    }
    for bad in [
        json!({"iss": "https://id.example.com/"}),
        json!({"iss": null}),
        json!({"aud": "other"}),
        json!({"aud": null}),
        json!({"aud": []}),
        json!({"aud": ["other", "rdns"]}),
        json!({"aud": ["other", "rdns"], "azp": "other"}),
        json!({"azp": "other"}),
        json!({"azp": 7}),
        json!({"exp": NOW - 60}),
        json!({"exp": null}),
        json!({"exp": "2999999999"}),
        json!({"iat": NOW + 61}),
        json!({"iat": null}),
        json!({"nbf": NOW + 61}),
        json!({"nbf": "soon"}),
        json!({"nonce": random()}),
        json!({"nonce": null}),
    ] {
        assert!(with(bad.clone()).is_err(), "{bad}");
    }
}

#[test]
fn a_name_that_could_deceive_the_reader_of_the_audit_log_is_refused() {
    let named = |claims: Value, claim: &str| {
        identity(claims.as_object().unwrap(), "s".into(), claim, "groups").map(|who| who.name)
    };
    let user = |name: &str| named(json!({ "u": name }), "u");
    assert_eq!(
        user(" zoë.müller@example.com ").unwrap(),
        "zoë.müller@example.com"
    );
    for bad in [
        "",
        "  ",
        "a\nb",
        "a\u{202e}b",
        "a\u{200b}b",
        &"x".repeat(129),
    ] {
        assert!(user(bad).is_err(), "{bad:?}");
    }
    assert!(named(json!({}), "u").is_err());
    let email = |verified| json!({"email": "a@example.com", "email_verified": verified});
    assert!(named(email(true), "email").is_ok());
    assert!(named(email(false), "email").is_err());
}

#[derive(Default)]
struct Behaviour {
    id_token: String,
    userinfo: Value,
    issuer: Option<String>,
    token_error: Option<(u16, Value)>,
    auth_methods: Option<Value>,
    seen: Vec<(HashMap<String, String>, Option<String>)>,
}

struct FakeProvider {
    issuer: String,
    signer: Signer,
    behaviour: Arc<Mutex<Behaviour>>,
}

impl FakeProvider {
    async fn start() -> Self {
        type Shared = State<(String, Value, Arc<Mutex<Behaviour>>)>;
        async fn discovery(State((issuer, _, behaviour)): Shared) -> Json<Value> {
            let behaviour = behaviour.lock().unwrap();
            let mut document = json!({
                "issuer": behaviour.issuer.clone().unwrap_or_else(|| issuer.clone()),
                "authorization_endpoint": format!("{issuer}/authorize?tenant=a"),
                "token_endpoint": format!("{issuer}/token"),
                "jwks_uri": format!("{issuer}/keys"),
                "userinfo_endpoint": format!("{issuer}/userinfo"),
            });
            if let Some(methods) = &behaviour.auth_methods {
                document["token_endpoint_auth_methods_supported"] = methods.clone();
            }
            Json(document)
        }
        async fn token(
            State((_, _, behaviour)): Shared,
            headers: HeaderMap,
            Form(form): Form<HashMap<String, String>>,
        ) -> (StatusCode, Json<Value>) {
            let mut behaviour = behaviour.lock().unwrap();
            let authorization = headers
                .get("authorization")
                .map(|value| value.to_str().unwrap().to_string());
            behaviour.seen.push((form, authorization));
            match &behaviour.token_error {
                Some((status, body)) => {
                    (StatusCode::from_u16(*status).unwrap(), Json(body.clone()))
                }
                None => (
                    StatusCode::OK,
                    Json(json!({
                        "id_token": behaviour.id_token, "access_token": "at", "token_type": "Bearer",
                    })),
                ),
            }
        }
        async fn userinfo(
            State((_, _, behaviour)): Shared,
            headers: HeaderMap,
        ) -> (StatusCode, Json<Value>) {
            if headers
                .get("authorization")
                .is_none_or(|h| h != "Bearer at")
            {
                return (StatusCode::UNAUTHORIZED, Json(Value::Null));
            }
            (
                StatusCode::OK,
                Json(behaviour.lock().unwrap().userinfo.clone()),
            )
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let signer = Signer::new();
        let behaviour = Arc::new(Mutex::new(Behaviour::default()));
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/token", post(token))
            .route("/userinfo", get(userinfo))
            .route(
                "/keys",
                get(|State((_, jwk, _)): Shared| async move { Json(json!({ "keys": [jwk] })) }),
            )
            .with_state((issuer.clone(), signer.jwk(), behaviour.clone()));
        tokio::spawn(async move { axum::serve(listener, app).await });
        Self {
            issuer,
            signer,
            behaviour,
        }
    }

    fn client(&self, secret: Option<&str>) -> OidcProvider {
        let config: OidcConfig = toml::from_str(&format!(
            r#"
issuer = "{}"
client_id = "rdns:ui"
redirect_uri = "https://dns.example.com/login/callback"
roles = [{{ group = "dns", role = "admin" }}]
"#,
            self.issuer
        ))
        .unwrap();
        OidcProvider::new(config, secret.map(str::to_string)).unwrap()
    }

    fn will_say(&self, extra: Value) {
        let mut all = json!({
            "iss": self.issuer, "aud": "rdns:ui", "sub": "user-1", "nonce": nonce(),
            "iat": unix_now(), "exp": unix_now() + 300,
        });
        for (name, value) in extra.as_object().unwrap() {
            all[name] = value.clone();
        }
        self.behaviour.lock().unwrap().id_token = self.signer.sign(&all);
    }
}

#[tokio::test]
async fn the_browser_is_sent_to_the_provider_with_pkce_state_and_nonce() {
    let fake = FakeProvider::start().await;
    let url = fake
        .client(None)
        .authorization_url("st", nonce(), "challenge")
        .await
        .unwrap();
    let url = Url::parse(&url).unwrap();
    let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
    for (name, value) in [
        ("tenant", "a"),
        ("response_type", "code"),
        ("client_id", "rdns:ui"),
        ("redirect_uri", "https://dns.example.com/login/callback"),
        ("scope", "openid profile email"),
        ("state", "st"),
        ("nonce", nonce()),
        ("code_challenge", "challenge"),
        ("code_challenge_method", "S256"),
    ] {
        assert_eq!(query[name], value, "{name}");
    }
    assert_eq!(query.len(), 9);
}

#[tokio::test]
async fn a_code_is_redeemed_with_the_client_credentials_the_provider_accepts() {
    let fake = FakeProvider::start().await;
    fake.will_say(json!({"preferred_username": "ada", "groups": ["dns", 7, "web"]}));
    let who = fake
        .client(Some("s:e c"))
        .sign_in("code-1", "verifier", nonce())
        .await
        .unwrap();
    assert_eq!(
        who,
        Identity {
            subject: "user-1".into(),
            name: "ada".into(),
            groups: vec!["dns".into(), "web".into()],
        }
    );
    fake.behaviour.lock().unwrap().auth_methods = Some(json!(["client_secret_post"]));
    fake.client(Some("s:e c"))
        .sign_in("code-2", "verifier", nonce())
        .await
        .unwrap();
    fake.client(None)
        .sign_in("code-3", "verifier", nonce())
        .await
        .unwrap();

    let behaviour = fake.behaviour.lock().unwrap();
    let (form, authorization) = &behaviour.seen[0];
    assert_eq!(form["grant_type"], "authorization_code");
    assert_eq!(form["code"], "code-1");
    assert_eq!(form["code_verifier"], "verifier");
    assert_eq!(
        form["redirect_uri"],
        "https://dns.example.com/login/callback"
    );
    assert!(!form.contains_key("client_secret"));
    assert_eq!(
        authorization.as_deref().unwrap(),
        format!("Basic {}", STANDARD.encode("rdns%3Aui:s%3Ae+c"))
    );
    let (form, authorization) = &behaviour.seen[1];
    assert_eq!(form["client_secret"], "s:e c");
    assert_eq!(form["client_id"], "rdns:ui");
    assert_eq!(*authorization, None);
    let (form, authorization) = &behaviour.seen[2];
    assert_eq!(form["client_id"], "rdns:ui");
    assert!(!form.contains_key("client_secret"));
    assert_eq!(*authorization, None);
}

#[tokio::test]
async fn missing_claims_come_from_userinfo_of_the_same_subject_only() {
    let fake = FakeProvider::start().await;
    let client = fake.client(None);
    fake.will_say(json!({"groups": "dns"}));
    fake.behaviour.lock().unwrap().userinfo =
        json!({"sub": "user-1", "preferred_username": "ada", "groups": ["root"]});
    let who = client.sign_in("c", "v", nonce()).await.unwrap();
    assert_eq!(who.name, "ada");
    // What the signed token says is never replaced.
    assert_eq!(who.groups, ["dns"]);

    fake.behaviour.lock().unwrap().userinfo = json!({"sub": "user-2", "preferred_username": "eve"});
    assert!(matches!(
        client.sign_in("c", "v", nonce()).await,
        Err(OidcError::Rejected(_))
    ));
}

#[tokio::test]
async fn a_failure_is_told_apart_as_the_providers_or_the_sign_ins() {
    let fake = FakeProvider::start().await;
    let client = fake.client(None);
    fake.will_say(json!({"preferred_username": "ada", "groups": []}));
    assert!(matches!(
        client.sign_in("c", "v", &random()).await,
        Err(OidcError::Rejected(_))
    ));

    fake.behaviour.lock().unwrap().token_error = Some((
        400,
        json!({"error": "invalid_grant", "error_description": "secret detail"}),
    ));
    assert!(matches!(
        client.sign_in("c", "v", nonce()).await,
        Err(OidcError::Rejected(_))
    ));
    fake.behaviour.lock().unwrap().token_error = Some((
        401,
        json!({"error": "invalid_client", "error_description": "secret detail"}),
    ));
    assert_eq!(
        client.sign_in("c", "v", nonce()).await,
        Err(provider("token_endpoint: HTTP 401 invalid_client"))
    );

    // A discovery document for another issuer is not used.
    fake.behaviour.lock().unwrap().issuer = Some("https://evil.example".into());
    assert!(matches!(
        client.authorization_url("s", nonce(), "c").await,
        Err(OidcError::Provider(_))
    ));

    let slots = client.sign_ins.acquire_many(8).await.unwrap();
    assert_eq!(
        client.sign_in("c", "v", nonce()).await,
        Err(OidcError::Busy)
    );
    drop(slots);
}

#[test]
fn endpoints_must_be_https_unless_they_are_on_this_host() {
    for good in [
        "https://id.example.com/token",
        "http://127.0.0.1:5556/token",
        "http://[::1]/token",
        "http://localhost/token",
    ] {
        assert!(endpoint("e", good).is_ok(), "{good}");
    }
    for bad in [
        "http://id.example.com/token",
        "http://localhost.example.com/",
        "file:///etc/passwd",
        "/token",
    ] {
        assert!(endpoint("e", bad).is_err(), "{bad}");
    }
}
