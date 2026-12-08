//! SAML through an OIDC broker (docs/RBAC.md "SAML"), end to end against a real Keycloak.
//!
//! Delbert has no SAML code: a SAML identity provider (realm `corp`, standing in for ADFS,
//! Shibboleth, ...) signs assertions for a Keycloak realm `delbert`, which brokers them and is an
//! ordinary OIDC provider for the Core. The test drives a scripted browser through
//! Core → broker → SAML IdP login form → signed SAML response → broker → Core callback, and checks
//! that a SAML group arrives as a Delbert role.
//!
//! Runs when `DELBERT_TEST_KEYCLOAK_IMAGE` names a Keycloak image (`keycloak/keycloak:26.4`) and
//! Docker is available; skipped otherwise.

mod common;

use std::{process::Command, time::Duration};

use axum::http::{Request, StatusCode as S, header};
use common::{Client, admin_client, state};
use delbert_core::compile::Strategy;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

const CORE: &str = "http://core.test";

struct Container(String);

impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["rm", "-f", &self.0]).output();
    }
}

/// Keycloak's admin REST API with a token from the bootstrap administrator.
struct Admin {
    http: reqwest::Client,
    base: String,
    token: String,
}

impl Admin {
    /// Send `body` (if any) to `/admin/realms{path}`; returns the status, the `Location` header and the JSON body.
    async fn call(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> (u16, String, Value) {
        let mut req = self.http.request(method, format!("{}/admin/realms{path}", self.base)).bearer_auth(&self.token);
        if let Some(b) = body {
            req = req.json(&b);
        }
        let resp = req.send().await.unwrap();
        let status = resp.status().as_u16();
        let location = resp.headers().get("location").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
        let body = resp.json().await.unwrap_or(Value::Null);
        assert!(status < 300, "{path}: {status} {body}");
        (status, location, body)
    }

    async fn post(&self, path: &str, body: Value) -> String {
        self.call(reqwest::Method::POST, path, Some(body)).await.1
    }

    async fn get(&self, path: &str) -> Value {
        self.call(reqwest::Method::GET, path, None).await.2
    }
}

fn start_keycloak(image: &str) -> (Container, String) {
    let out = Command::new("docker")
        .args(["run", "-d", "-p", "127.0.0.1::8080", "-e", "KC_BOOTSTRAP_ADMIN_USERNAME=admin", "-e", "KC_BOOTSTRAP_ADMIN_PASSWORD=admin", image, "start-dev"])
        .output()
        .unwrap();
    assert!(out.status.success(), "docker run: {}", String::from_utf8_lossy(&out.stderr));
    let id = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let o = Command::new("docker").args(["port", &id, "8080/tcp"]).output().unwrap();
    let port: u16 = String::from_utf8_lossy(&o.stdout).lines().next().and_then(|l| l.rsplit(':').next()).and_then(|p| p.trim().parse().ok()).expect("mapped port");
    (Container(id), format!("http://127.0.0.1:{port}"))
}

async fn admin(kc: &str) -> Admin {
    let http = reqwest::Client::builder().timeout(Duration::from_secs(30)).build().unwrap();
    for _ in 0..180 {
        if http.get(format!("{kc}/realms/master")).send().await.is_ok_and(|r| r.status().is_success()) {
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    let token: Value = http
        .post(format!("{kc}/realms/master/protocol/openid-connect/token"))
        .form(&[("grant_type", "password"), ("client_id", "admin-cli"), ("username", "admin"), ("password", "admin")])
        .send()
        .await
        .expect("Keycloak did not come up")
        .json()
        .await
        .unwrap();
    Admin { http, base: kc.to_owned(), token: token["access_token"].as_str().expect("admin token").to_owned() }
}

/// Realm `corp`: the SAML identity provider, with alice in group `ops`, and a SAML client for the broker.
async fn saml_idp(a: &Admin, kc: &str) {
    a.post("", json!({ "realm": "corp", "enabled": true })).await;
    a.post(
        "/corp/users",
        json!({ "username": "alice", "enabled": true, "email": "alice@example.com", "emailVerified": true, "firstName": "Alice", "lastName": "Example",
                "credentials": [{ "type": "password", "value": "alice-password", "temporary": false }] }),
    )
    .await;
    let group = a.post("/corp/groups", json!({ "name": "ops" })).await;
    let group = group.rsplit('/').next().unwrap();
    let user = a.get("/corp/users?username=alice&exact=true").await[0]["id"].as_str().unwrap().to_owned();
    a.call(reqwest::Method::PUT, &format!("/corp/users/{user}/groups/{group}"), None).await;

    let attribute = |name: &str, mapper: &str, config: Value| json!({ "name": name, "protocol": "saml", "protocolMapper": mapper, "config": config });
    let property = |p: &str| attribute(p, "saml-user-property-mapper", json!({ "user.attribute": p, "attribute.name": p, "attribute.nameformat": "Basic" }));
    a.post(
        "/corp/clients",
        json!({
            "clientId": format!("{kc}/realms/delbert"), "protocol": "saml", "enabled": true,
            "redirectUris": [format!("{kc}/realms/delbert/broker/corp/endpoint*")],
            // Responses are signed (the default); the broker's requests are not.
            "attributes": { "saml.client.signature": "false", "saml_name_id_format": "username", "saml_force_name_id_format": "true",
                            "saml_assertion_consumer_url_post": format!("{kc}/realms/delbert/broker/corp/endpoint") },
            "protocolMappers": [
                attribute("groups", "saml-group-membership-mapper", json!({ "attribute.name": "groups", "full.path": "false", "single": "false" })),
                property("email"), property("firstName"), property("lastName"),
            ],
        }),
    )
    .await;
}

/// Realm `delbert`: brokers `corp` (signature checked with corp's certificate), turns the SAML
/// group `ops` into its own group, and is an OIDC provider with a `groups` claim for the Core.
async fn broker(a: &Admin, kc: &str) {
    a.post("", json!({ "realm": "delbert", "enabled": true })).await;
    let keys = a.get("/corp/keys").await;
    let cert = keys["keys"].as_array().unwrap().iter().find(|k| k["algorithm"] == "RS256").and_then(|k| k["certificate"].as_str()).expect("corp signing certificate").to_owned();
    a.post(
        "/delbert/identity-provider/instances",
        json!({
            "alias": "corp", "providerId": "saml", "enabled": true, "trustEmail": true,
            "config": {
                "entityId": format!("{kc}/realms/delbert"), "singleSignOnServiceUrl": format!("{kc}/realms/corp/protocol/saml"),
                "nameIDPolicyFormat": "urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified", "principalType": "SUBJECT",
                "postBindingResponse": "true", "postBindingAuthnRequest": "false",
                "validateSignature": "true", "signingCertificate": cert, "syncMode": "FORCE",
            },
        }),
    )
    .await;
    let mapper = |name: &str, kind: &str, config: Value| json!({ "name": name, "identityProviderAlias": "corp", "identityProviderMapper": kind, "config": config });
    for p in ["email", "firstName", "lastName"] {
        a.post("/delbert/identity-provider/instances/corp/mappers", mapper(p, "saml-user-attribute-idp-mapper", json!({ "syncMode": "INHERIT", "attribute.name": p, "user.attribute": p }))).await;
    }
    a.post("/delbert/groups", json!({ "name": "ops" })).await;
    a.post(
        "/delbert/identity-provider/instances/corp/mappers",
        mapper("ops", "saml-advanced-group-idp-mapper", json!({ "syncMode": "INHERIT", "attributes": "[{\"key\":\"groups\",\"value\":\"ops\"}]", "are.attribute.values.regex": "false", "group": "/ops" })),
    )
    .await;
    // Users go straight to the SAML provider, without Keycloak's own login page.
    let executions = a.get("/delbert/authentication/flows/browser/executions").await;
    let redirector = executions.as_array().unwrap().iter().find(|e| e["providerId"] == "identity-provider-redirector").and_then(|e| e["id"].as_str()).unwrap().to_owned();
    a.post(&format!("/delbert/authentication/executions/{redirector}/config"), json!({ "alias": "corp-default", "config": { "defaultProvider": "corp" } })).await;

    a.post(
        "/delbert/clients",
        json!({
            "clientId": "delbert", "protocol": "openid-connect", "publicClient": false, "secret": "delbert-secret",
            "standardFlowEnabled": true, "directAccessGrantsEnabled": false,
            "redirectUris": [format!("{CORE}/v1/auth/sso/corp/callback")],
            "protocolMappers": [{ "name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
                                  "config": { "claim.name": "groups", "full.path": "false", "id.token.claim": "true", "access.token.claim": "true", "userinfo.token.claim": "true" } }],
        }),
    )
    .await;
}

/// The opening tag of the first `<form` that contains `marker` (case-insensitive), and its fields.
fn form(html: &str, marker: &str) -> Option<(String, Vec<(String, String)>)> {
    let lower = html.to_ascii_lowercase();
    let at = lower.find(&marker.to_ascii_lowercase())?;
    let start = lower[..at].rfind("<form")?;
    let end = start + lower[start..].find("</form")?;
    let tag_end = start + lower[start..].find('>')?;
    let action = attr(&html[start..tag_end], "action")?;
    let mut fields = Vec::new();
    let mut rest = start;
    while let Some(i) = lower[rest..end].find("<input") {
        let s = rest + i;
        let e = s + lower[s..].find('>')?;
        let tag = &html[s..e];
        if attr(tag, "type").is_some_and(|t| t.eq_ignore_ascii_case("hidden"))
            && let (Some(n), Some(v)) = (attr(tag, "name"), attr(tag, "value"))
        {
            fields.push((n, v));
        }
        rest = e;
    }
    Some((action, fields))
}

/// An attribute of an HTML tag, with the entities Keycloak's templates produce undone.
fn attr(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let i = lower.find(&format!(" {name}=\""))? + name.len() + 3;
    let len = tag[i..].find('"')?;
    Some(tag[i..i + len].replace("&amp;", "&").replace("&quot;", "\"").replace("&#61;", "=").replace("&#x3d;", "="))
}

/// A browser from `start` until it is sent back to the Core: follows redirects, fills the login
/// form, and submits the auto-posting SAML forms. Returns the Core URL it was sent to.
async fn browse(start: &str, username: &str, password: &str) -> String {
    let http = reqwest::Client::builder().cookie_store(true).redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(30)).build().unwrap();
    let mut resp = http.get(start).send().await.unwrap();
    let mut saw_saml = false;
    for _ in 0..20 {
        let url = resp.url().clone();
        if resp.status().is_redirection() {
            let to = url.join(resp.headers()["location"].to_str().unwrap()).unwrap().to_string();
            if to.starts_with(CORE) {
                assert!(saw_saml, "the login went through the SAML provider");
                return to;
            }
            resp = http.get(&to).send().await.unwrap();
            continue;
        }
        let html = resp.text().await.unwrap();
        resp = if let Some((action, _)) = form(&html, "kc-form-login") {
            http.post(url.join(&action).unwrap()).form(&[("username", username), ("password", password), ("credentialId", "")]).send().await.unwrap()
        } else if let Some((action, fields)) = form(&html, "name=\"SAMLResponse\"").or_else(|| form(&html, "name=\"SAMLRequest\"")) {
            saw_saml = true;
            http.post(url.join(&action).unwrap()).form(&fields).send().await.unwrap()
        } else {
            panic!("unexpected page at {url}: {}", &html[..html.len().min(3000)]);
        };
    }
    panic!("too many steps");
}

async fn location(c: &Client, uri: &str) -> (S, String) {
    let resp = c.app.clone().oneshot(Request::builder().uri(uri).body(axum::body::Body::empty()).unwrap()).await.unwrap();
    (resp.status(), resp.headers().get(header::LOCATION).and_then(|v| v.to_str().ok()).unwrap_or("").to_owned())
}

#[sqlx::test]
async fn a_saml_identity_provider_signs_in_through_a_keycloak_broker(pool: PgPool) {
    let Ok(image) = std::env::var("DELBERT_TEST_KEYCLOAK_IMAGE") else {
        eprintln!("DELBERT_TEST_KEYCLOAK_IMAGE not set: skipped");
        return;
    };
    let _ = rustls::crypto::ring::default_provider().install_default();
    let (_container, kc) = start_keycloak(&image);
    let a = admin(&kc).await;
    saml_idp(&a, &kc).await;
    broker(&a, &kc).await;

    let mut st = state(pool, vec![Strategy::Error], None);
    st.auth.cookie_secure = false; // Keycloak in development mode speaks plain HTTP
    st.auth.public_url = Some(CORE.into());
    st.auth.ui_url = Some("http://ui.test/".into());
    let admin = admin_client(st).await;
    let anon = Client { token: None, ..admin.clone() };
    admin.call("POST", "/v1/tenants", Some(json!({ "name": "acme" }))).await;
    // For the Core this is a plain OIDC provider.
    let (s, p) = admin
        .call(
            "POST",
            "/v1/sso/providers",
            Some(json!({ "name": "corp", "display_name": "Corporate SSO (SAML)", "issuer": format!("{kc}/realms/delbert"), "client_id": "delbert", "client_secret": "delbert-secret",
                         "mappings": [{ "group": "ops", "role": "operator", "tenant": "acme" }] })),
        )
        .await;
    assert_eq!(s, S::CREATED, "{p}");
    let (_, t) = admin.call("POST", "/v1/sso/providers/corp/test", None).await;
    assert_eq!(t["ok"], true, "{t}");

    let (s, to_broker) = location(&anon, "/v1/auth/sso/corp/login").await;
    assert_eq!(s, S::SEE_OTHER, "{to_broker}");
    let back = browse(&to_broker, "alice", "alice-password").await;
    let (s, done) = location(&anon, back.strip_prefix(CORE).unwrap()).await;
    assert_eq!(s, S::SEE_OTHER);
    let code = done.split_once("code=").map(|(_, c)| c.split('&').next().unwrap().to_owned()).unwrap_or_else(|| panic!("no code: {done}"));
    let (s, login) = anon.call("POST", "/v1/auth/sso/exchange", Some(json!({ "code": code }))).await;
    assert_eq!(s, S::OK, "{login}");
    let alice = Client { token: login["token"].as_str().map(str::to_owned), ..admin.clone() };
    let (_, me) = alice.call("GET", "/v1/me", None).await;
    assert_eq!(me["assignments"], json!([{ "role": "operator", "tenant": "acme", "source": "sso:corp" }]), "{me}");
    assert_eq!(me["username"], "alice");
}
