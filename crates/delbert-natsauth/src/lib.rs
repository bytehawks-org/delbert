//! NATS authorization callout building blocks (docs/ABSTRACT.md §2).
//!
//! NATS authenticates every client with mutual TLS and asks a service, on
//! `$SYS.REQ.USER.AUTH`, what the client may do. This crate holds what the Core and the
//! Proxy have in common: the JWT format NATS expects, the subject permissions of the
//! different kinds of clients, and the request/response loop. Each side supplies its own
//! *decider*: given the client's certificate, who is it and may it connect?
//!
//! Permissions (`t` tenant, `a` agent, `s` proxy site):
//!
//! | Who | May publish | May subscribe |
//! |-----|-------------|---------------|
//! | agent `t/a` | `delbert.req.t.a.{effective,renew}`, `delbert.report.t.a`, `delbert.event.t.a` | `delbert.notify.t.a`, `_INBOX.t.a.>` |
//! | the Core | `delbert.notify.*.*`, `delbert.proxy.*.notify`, `_INBOX.>` | `delbert.req.*.*.{effective,renew}`, `delbert.report.*.*`, `delbert.event.*.*`, `delbert.proxy.*.{relay,report,event,agents}` |
//! | proxy `s` towards the Core | `delbert.proxy.s.{relay,report,event,agents}` | `delbert.notify.*.*`, `delbert.proxy.s.notify`, `_INBOX.proxy.s.>` |
//! | proxy `s` on its own site | `delbert.notify.*.*`, `_INBOX.>` | `delbert.req.*.*.{effective,renew}`, `delbert.report.*.*`, `delbert.event.*.*` |

//!
//! Hardening (docs/SECURITY-REVIEW.md F-07):
//! - **Request checks.** The request is a JWT signed by the NATS server's own nkey. It must be
//!   addressed to `nats-authorization-request`, unexpired, and signed by the key it names as
//!   `iss`, which must be the `server_id` it describes. The server key is made afresh at every
//!   server start, so it cannot be pinned in configuration; what keeps everybody else away from
//!   `$SYS.REQ.USER.AUTH` is the account boundary (only the callout's own user is in that account).
//! - **xkey.** With [`Callout::xkey`] the server must encrypt each request to the callout's curve
//!   key (header `Nats-Server-Xkey` names the server's), and the response is encrypted back: the
//!   client certificates and the granted permissions never cross the account in clear. A plain
//!   request is then refused.
//! - **Disconnect on revocation.** Every authorized connection is remembered ([`Sessions`]: who,
//!   with which key, on which server and client id) until its session expires. [`kick`] asks the
//!   server, through its system account, to close the connections of a revoked identity at once
//!   instead of at session expiry.

use std::{
    collections::HashMap,
    future::Future,
    sync::{Arc, Mutex},
};

use async_nats::Client;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use futures::StreamExt;
use serde_json::{Value, json};

pub struct Callout {
    pub issuer: nkeys::KeyPair,
    /// Name of the NATS account clients are placed in.
    pub account: String,
    /// How long a connection may live before it must be authorized again.
    pub session_secs: i64,
    /// Curve key matching `xkey` in the server's `auth_callout` block: requests must then be
    /// encrypted to it and responses are encrypted to the server.
    pub xkey: Option<nkeys::XKey>,
    /// The connections this callout authorized, for [`kick`].
    pub sessions: Sessions,
}

impl Callout {
    pub fn new(issuer: nkeys::KeyPair, account: impl Into<String>, session_secs: i64) -> Self {
        Callout { issuer, account: account.into(), session_secs, xkey: None, sessions: Sessions::default() }
    }

    pub fn with_xkey(mut self, xkey: Option<nkeys::XKey>) -> Self {
        self.xkey = xkey;
        self
    }
}

/// One authorized connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    /// Server that holds the connection (its id, also its public nkey).
    pub server_id: String,
    /// The server's client id of the connection.
    pub cid: u64,
    /// Public key of the client certificate, so a retired key can be told from the current one.
    pub key: Vec<u8>,
    /// Unix seconds: the server closes the connection by itself then.
    pub expires: i64,
}

/// Authorized connections by identity name (`agent:t/a`, `proxy:s`), kept until they expire.
/// In memory: a restarted Core forgets them, and they then end at session expiry as before.
#[derive(Debug, Clone, Default)]
pub struct Sessions(Arc<Mutex<HashMap<String, Vec<Session>>>>);

impl Sessions {
    pub fn record(&self, name: &str, session: Session) {
        let now = now();
        let mut map = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        map.retain(|_, list| {
            list.retain(|s| s.expires > now);
            !list.is_empty()
        });
        map.entry(name.to_owned()).or_default().push(session);
    }

    /// Remove and return the live sessions of the identities `matches` selects, except those
    /// presenting the key `keep` (the current key after a renewal).
    pub fn take(&self, matches: impl Fn(&str) -> bool, keep: Option<&[u8]>) -> Vec<Session> {
        let now = now();
        let mut map = self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out = Vec::new();
        for list in map.iter_mut().filter(|(n, _)| matches(n)).map(|(_, l)| l) {
            let (gone, stay): (Vec<Session>, Vec<Session>) = list.drain(..).partition(|s| s.expires > now && keep != Some(s.key.as_slice()));
            out.extend(gone);
            *list = stay.into_iter().filter(|s| s.expires > now).collect();
        }
        map.retain(|_, list| !list.is_empty());
        out
    }

    pub fn count(&self, name: &str) -> usize {
        self.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(name).map_or(0, Vec::len)
    }
}

/// Close `sessions` now: one `$SYS.REQ.SERVER.<id>.KICK` request each, on a connection of the
/// server's system account. Returns how many the servers confirmed; failures are logged (the
/// connection then ends at session expiry, and a reconnect is refused by the callout anyway).
pub async fn kick(system: &Client, sessions: &[Session]) -> usize {
    let mut done = 0;
    for s in sessions {
        let subject = format!("$SYS.REQ.SERVER.{}.KICK", s.server_id);
        let request = system.request(subject, json!({ "cid": s.cid }).to_string().into());
        match tokio::time::timeout(std::time::Duration::from_secs(5), request).await {
            Ok(Ok(reply)) => match serde_json::from_slice::<Value>(&reply.payload) {
                Ok(v) if v.get("error").is_none() => done += 1,
                Ok(v) => tracing::warn!("nats: kick of client {} refused: {}", s.cid, v["error"]),
                Err(e) => tracing::warn!("nats: kick of client {}: unreadable answer: {e}", s.cid),
            },
            Ok(Err(e)) => tracing::warn!("nats: kick of client {} failed: {e}", s.cid),
            Err(_) => tracing::warn!("nats: kick of client {} timed out", s.cid),
        }
    }
    done
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Permissions {
    pub publish: Vec<String>,
    pub subscribe: Vec<String>,
}

/// `(display name, permissions)` or a short reason.
pub type Decision = Result<(String, Permissions), &'static str>;

/// Reason shown (briefly) to the NATS server; nothing more is leaked to the client.
pub const DENIED: &str = "not authorized";

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

fn random_id() -> String {
    use rand_core::{OsRng, RngCore};
    let mut raw = [0u8; 16];
    OsRng.fill_bytes(&mut raw);
    B64.encode(raw)
}

// --- JWT (NATS flavour: ed25519-nkey) ---------------------------------------------------

/// `base64url(header).base64url(claims).base64url(signature)` signed with an nkey.
pub fn jwt_encode(claims: &Value, signer: &nkeys::KeyPair) -> Result<String, String> {
    let header = B64.encode(br#"{"typ":"JWT","alg":"ed25519-nkey"}"#);
    let payload = B64.encode(serde_json::to_vec(claims).map_err(|e| e.to_string())?);
    let input = format!("{header}.{payload}");
    let sig = signer.sign(input.as_bytes()).map_err(|e| e.to_string())?;
    Ok(format!("{input}.{}", B64.encode(sig)))
}

/// Claims of a JWT without verifying it.
pub fn jwt_claims(token: &str) -> Option<Value> {
    let payload = token.split('.').nth(1)?;
    serde_json::from_slice(&B64.decode(payload).ok()?).ok()
}

/// Audience of every authorization request a NATS server sends.
pub const REQUEST_AUDIENCE: &str = "nats-authorization-request";

/// Claims of an authorization request, checked: signed by its `iss`, which is the server it
/// describes, addressed to the callout, not expired. `server_xkey` (from the header) must match
/// the one in the claims when the request came encrypted.
pub fn verify_request(token: &str, server_xkey: Option<&str>) -> Result<Value, &'static str> {
    let mut parts = token.split('.');
    let (Some(header), Some(payload), Some(sig), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err("not a JWT");
    };
    let claims: Value = B64.decode(payload).ok().and_then(|b| serde_json::from_slice(&b).ok()).ok_or("unreadable claims")?;
    let iss = claims["iss"].as_str().ok_or("no issuer")?;
    if !iss.starts_with('N') || claims["nats"]["server_id"]["id"].as_str() != Some(iss) {
        return Err("issuer is not the server the request describes");
    }
    let key = nkeys::KeyPair::from_public_key(iss).map_err(|_| "issuer is not a server key")?;
    let sig = B64.decode(sig).map_err(|_| "unreadable signature")?;
    key.verify(format!("{header}.{payload}").as_bytes(), &sig).map_err(|_| "bad signature")?;
    if claims["aud"].as_str() != Some(REQUEST_AUDIENCE) || claims["nats"]["type"].as_str() != Some("authorization_request") {
        return Err("not an authorization request");
    }
    if claims["exp"].as_i64().is_some_and(|exp| exp < now()) {
        return Err("expired");
    }
    if let Some(x) = server_xkey {
        if claims["nats"]["server_id"]["xkey"].as_str() != Some(x) {
            return Err("server xkey does not match");
        }
    }
    Ok(claims)
}

// --- permissions ----------------------------------------------------------------------------

pub fn agent_permissions(tenant: &str, agent: &str) -> Permissions {
    Permissions {
        publish: vec![format!("delbert.req.{tenant}.{agent}.effective"), format!("delbert.req.{tenant}.{agent}.renew"), format!("delbert.report.{tenant}.{agent}"), format!("delbert.event.{tenant}.{agent}")],
        // The inbox prefix is per agent; the agent configures it on its connection.
        subscribe: vec![format!("delbert.notify.{tenant}.{agent}"), format!("_INBOX.{tenant}.{agent}.>")],
    }
}

pub fn core_permissions() -> Permissions {
    Permissions {
        publish: vec!["delbert.notify.*.*".into(), "delbert.proxy.*.notify".into(), "_INBOX.>".into()],
        subscribe: vec![
            "delbert.req.*.*.effective".into(),
            "delbert.req.*.*.renew".into(),
            "delbert.report.*.*".into(),
            "delbert.event.*.*".into(),
            "delbert.proxy.*.relay".into(),
            "delbert.proxy.*.report".into(),
            "delbert.proxy.*.event".into(),
            "delbert.proxy.*.agents".into(),
        ],
    }
}

/// A proxy's connection to the Core: only its own relay subjects.
pub fn proxy_hub_permissions(site: &str) -> Permissions {
    Permissions {
        publish: vec![format!("delbert.proxy.{site}.relay"), format!("delbert.proxy.{site}.report"), format!("delbert.proxy.{site}.event"), format!("delbert.proxy.{site}.agents")],
        subscribe: vec!["delbert.notify.*.*".into(), format!("delbert.proxy.{site}.notify"), format!("_INBOX.proxy.{site}.>")],
    }
}

/// A proxy's connection to the NATS server of its own site (the relay between agents and the Core).
pub fn proxy_site_permissions() -> Permissions {
    Permissions {
        publish: vec!["delbert.notify.*.*".into(), "_INBOX.>".into()],
        subscribe: vec!["delbert.req.*.*.effective".into(), "delbert.req.*.*.renew".into(), "delbert.report.*.*".into(), "delbert.event.*.*".into()],
    }
}

// --- the NATS wire format -----------------------------------------------------------------

pub fn response(callout: &Callout, user_nkey: &str, server_id: &str, outcome: Decision) -> Result<String, String> {
    let issuer = callout.issuer.public_key();
    let iat = now();
    let nats = match outcome {
        Ok((name, perms)) => {
            let user = json!({
                "jti": random_id(), "iat": iat, "exp": iat + callout.session_secs,
                "iss": issuer, "sub": user_nkey, "name": name, "aud": callout.account,
                "nats": {
                    "pub": { "allow": perms.publish }, "sub": { "allow": perms.subscribe },
                    "subs": -1, "data": -1, "payload": -1, "type": "user", "version": 2
                }
            });
            json!({ "jwt": jwt_encode(&user, &callout.issuer)?, "type": "authorization_response", "version": 2 })
        }
        Err(reason) => json!({ "error": reason, "type": "authorization_response", "version": 2 }),
    };
    jwt_encode(&json!({ "jti": random_id(), "iat": iat, "iss": issuer, "sub": user_nkey, "aud": server_id, "nats": nats }), &callout.issuer)
}

/// The client's certificate (PEM). NATS puts it in `verified_chains` once it has verified the
/// chain against the CA, and in `certs` otherwise.
pub fn client_certificate(nats: &Value) -> Option<&str> {
    let tls = &nats["client_tls"];
    tls["verified_chains"][0][0].as_str().or_else(|| tls["certs"][0].as_str())
}

/// Answer one request. `server_xkey` is the `Nats-Server-Xkey` header. Returns the bytes to
/// publish as the reply (encrypted when the callout has an xkey), or `None` to stay silent: a
/// request that fails the checks gets no answer, so the server refuses the client on timeout.
async fn handle<F, Fut>(callout: &Callout, decider: &F, payload: &[u8], server_xkey: Option<&str>) -> Option<Vec<u8>>
where
    F: Fn(String) -> Fut,
    Fut: Future<Output = Decision>,
{
    let server_key = match (&callout.xkey, server_xkey) {
        (Some(_), None) => {
            tracing::warn!("nats: unencrypted authorization request refused (the callout has an xkey)");
            return None;
        }
        (Some(_), Some(x)) => match nkeys::XKey::from_public_key(x) {
            Ok(k) => Some(k),
            Err(_) => {
                tracing::warn!("nats: authorization request with an invalid server xkey");
                return None;
            }
        },
        (None, _) => None,
    };
    let opened;
    let token = match (&callout.xkey, &server_key) {
        (Some(own), Some(server)) => {
            opened = own.open(payload, server).map_err(|_| tracing::warn!("nats: cannot decrypt an authorization request")).ok()?;
            std::str::from_utf8(&opened).ok()?
        }
        _ => std::str::from_utf8(payload).ok()?,
    };
    let claims = match verify_request(token, server_key.as_ref().and(server_xkey)) {
        Ok(c) => c,
        Err(why) => {
            tracing::warn!("nats: authorization request ignored: {why}");
            return None;
        }
    };
    let nats = &claims["nats"];
    let user_nkey = nats["user_nkey"].as_str()?;
    let server_id = nats["server_id"]["id"].as_str()?;
    let cid = nats["client_info"]["id"].as_u64();
    let cert = client_certificate(nats);
    let outcome = match cert {
        Some(cert) => decider(cert.to_owned()).await,
        None => {
            tracing::warn!("nats: authorization request without a client certificate: {}", nats["client_tls"].to_string().chars().take(300).collect::<String>());
            Err(DENIED) // clients without a certificate never get here (TLS verify), but be explicit
        }
    };
    match &outcome {
        Ok((name, _)) => {
            tracing::info!("nats: {name} authorized");
            if let (Some(cid), Some(key)) = (cid, cert.and_then(delbert_pki::public_key_from_pem)) {
                callout.sessions.record(name, Session { server_id: server_id.to_owned(), cid, key, expires: now() + callout.session_secs });
            }
        }
        Err(why) => tracing::warn!("nats: connection refused ({why})"),
    }
    let token = response(callout, user_nkey, server_id, outcome).map_err(|e| tracing::error!("cannot build the authorization response: {e}")).ok()?;
    match (&callout.xkey, &server_key) {
        (Some(own), Some(server)) => own.seal(token.as_bytes(), server).map_err(|_| tracing::error!("cannot encrypt the authorization response")).ok(),
        _ => Some(token.into_bytes()),
    }
}

/// Subscribe to authorization requests and answer them in the background with `decider`.
/// Subscribing completes before this returns, so clients can connect right after.
pub async fn start<F, Fut>(client: Client, callout: Arc<Callout>, decider: F) -> anyhow_free::Result<()>
where
    F: Fn(String) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Decision> + Send + 'static,
{
    let mut requests = client.queue_subscribe("$SYS.REQ.USER.AUTH", "delbert-auth".into()).await.map_err(|e| e.to_string())?;
    tracing::info!("NATS authorization callout active (account {}, sessions {}s, xkey {})", callout.account, callout.session_secs, if callout.xkey.is_some() { "on" } else { "off" });
    let decider = Arc::new(decider);
    tokio::spawn(async move {
        while let Some(msg) = requests.next().await {
            let (client, callout, decider) = (client.clone(), callout.clone(), decider.clone());
            tokio::spawn(async move {
                let Some(reply) = msg.reply.clone() else { return };
                let server_xkey = msg.headers.as_ref().and_then(|h| h.get("Nats-Server-Xkey")).map(|v| v.as_str().to_owned());
                if let Some(answer) = handle(&callout, &*decider, &msg.payload, server_xkey.as_deref()).await {
                    if let Err(e) = client.publish(reply, answer.into()).await {
                        tracing::warn!("cannot answer an authorization request: {e}");
                    }
                }
            });
        }
    });
    Ok(())
}

/// Tiny local `Result` alias so this crate does not need `anyhow`.
pub mod anyhow_free {
    pub type Result<T> = std::result::Result<T, String>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jwt_round_trips_and_is_signed_by_the_issuer() {
        let issuer = nkeys::KeyPair::new_account();
        let token = jwt_encode(&json!({ "iss": issuer.public_key(), "nats": { "x": 1 } }), &issuer).unwrap();
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        assert_eq!(B64.decode(parts[0]).unwrap(), br#"{"typ":"JWT","alg":"ed25519-nkey"}"#);
        assert_eq!(jwt_claims(&token).unwrap()["nats"]["x"], 1);
        let sig = B64.decode(parts[2]).unwrap();
        let verifier = nkeys::KeyPair::from_public_key(&issuer.public_key()).unwrap();
        assert!(verifier.verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig).is_ok());
        assert!(verifier.verify(b"tampered", &sig).is_err());
    }

    #[test]
    fn the_client_certificate_is_found_where_nats_puts_it() {
        let verified = json!({ "client_tls": { "verified_chains": [["LEAF", "ROOT"]] } });
        let raw = json!({ "client_tls": { "certs": ["RAW"] } });
        assert_eq!(client_certificate(&verified), Some("LEAF"));
        assert_eq!(client_certificate(&raw), Some("RAW"));
        assert_eq!(client_certificate(&json!({})), None);
    }

    #[test]
    fn agent_permissions_are_confined_to_the_agent() {
        let p = agent_permissions("acme", "agent-1");
        assert!(p.publish.iter().chain(&p.subscribe).all(|s| !s.contains('*') && s != "_INBOX.>" && !s.starts_with('$')), "{p:?}");
        assert!(p.subscribe.contains(&"_INBOX.acme.agent-1.>".to_string()));
        assert!(!p.publish.iter().any(|s| s.contains("agent-2")));
    }

    #[test]
    fn a_proxy_towards_the_core_only_touches_its_own_relay_subjects() {
        let p = proxy_hub_permissions("branch-a");
        assert!(p.publish.iter().all(|s| s.starts_with("delbert.proxy.branch-a.")), "{p:?}");
        assert!(p.subscribe.iter().all(|s| s == "delbert.notify.*.*" || s.contains("branch-a")), "{p:?}");
        assert!(!p.publish.iter().chain(&p.subscribe).any(|s| s == "_INBOX.>"));
    }

    #[test]
    fn the_response_carries_the_user_jwt_with_account_expiry_and_permissions() {
        let callout = Callout::new(nkeys::KeyPair::new_account(), "APP", 900);
        let user = nkeys::KeyPair::new_user();
        let token = response(&callout, &user.public_key(), "SERVERID", Ok(("agent:acme/a".into(), agent_permissions("acme", "a")))).unwrap();
        let claims = jwt_claims(&token).unwrap();
        assert_eq!((claims["sub"].as_str(), claims["aud"].as_str()), (Some(user.public_key().as_str()), Some("SERVERID")));
        let inner = jwt_claims(claims["nats"]["jwt"].as_str().unwrap()).unwrap();
        assert_eq!((inner["aud"].as_str(), inner["sub"].as_str()), (Some("APP"), Some(user.public_key().as_str())));
        assert_eq!(inner["exp"].as_i64().unwrap() - inner["iat"].as_i64().unwrap(), 900);
        assert_eq!(inner["nats"]["pub"]["allow"][2], "delbert.report.acme.a");
        let denied = jwt_claims(&response(&callout, &user.public_key(), "S", Err("nope")).unwrap()).unwrap();
        assert!(denied["nats"]["jwt"].is_null() && denied["nats"]["error"] == "nope");
    }

    /// A request as a NATS server makes it, signed by `server`.
    fn request(server: &nkeys::KeyPair, aud: &str, exp: i64) -> String {
        let id = server.public_key();
        let claims = json!({
            "aud": aud, "exp": exp, "iat": now(), "iss": id, "sub": "ACALLOUT",
            "nats": { "server_id": { "id": id, "name": id, "xkey": "XSERVER" }, "user_nkey": "UCLIENT",
                      "client_info": { "id": 7 }, "type": "authorization_request", "version": 2 }
        });
        jwt_encode(&claims, server).unwrap()
    }

    #[test]
    fn requests_must_be_signed_by_the_server_they_describe() {
        let server = nkeys::KeyPair::new_server();
        let good = request(&server, REQUEST_AUDIENCE, now() + 60);
        assert!(verify_request(&good, None).is_ok());
        assert!(verify_request(&good, Some("XSERVER")).is_ok());
        assert_eq!(verify_request(&good, Some("XOTHER")).unwrap_err(), "server xkey does not match");
        // Signed by somebody else who claims the server's identity.
        let mut parts: Vec<String> = good.split('.').map(str::to_owned).collect();
        let impostor = nkeys::KeyPair::new_server();
        parts[2] = B64.encode(impostor.sign(format!("{}.{}", parts[0], parts[1]).as_bytes()).unwrap());
        assert_eq!(verify_request(&parts.join("."), None).unwrap_err(), "bad signature");
        // A user or account key is not a server; wrong audience; expired.
        assert!(verify_request(&request(&nkeys::KeyPair::new_account(), REQUEST_AUDIENCE, now() + 60), None).is_err());
        assert_eq!(verify_request(&request(&server, "something-else", now() + 60), None).unwrap_err(), "not an authorization request");
        assert_eq!(verify_request(&request(&server, REQUEST_AUDIENCE, now() - 1), None).unwrap_err(), "expired");
        assert_eq!(verify_request("a.b", None).unwrap_err(), "not a JWT");
    }

    #[tokio::test]
    async fn with_an_xkey_a_plain_request_gets_no_answer_and_an_encrypted_one_an_encrypted_answer() {
        let own = nkeys::XKey::new();
        let callout = Callout::new(nkeys::KeyPair::new_account(), "APP", 900).with_xkey(Some(nkeys::XKey::from_seed(&own.seed().unwrap()).unwrap()));
        let server = nkeys::KeyPair::new_server();
        let server_x = nkeys::XKey::new();
        let decider = |_cert: String| async { Err::<(String, Permissions), _>(DENIED) };
        // Claims must name the server's xkey.
        let id = server.public_key();
        let token = jwt_encode(
            &json!({ "aud": REQUEST_AUDIENCE, "exp": now() + 60, "iss": id, "nats": { "server_id": { "id": id, "xkey": server_x.public_key() }, "user_nkey": "UCLIENT", "type": "authorization_request" } }),
            &server,
        )
        .unwrap();
        assert!(handle(&callout, &decider, token.as_bytes(), None).await.is_none(), "plain request refused");
        let sealed = server_x.seal(token.as_bytes(), &nkeys::XKey::from_public_key(&own.public_key()).unwrap()).unwrap();
        let answer = handle(&callout, &decider, &sealed, Some(&server_x.public_key())).await.expect("answered");
        let opened = server_x.open(&answer, &nkeys::XKey::from_public_key(&own.public_key()).unwrap()).unwrap();
        let claims = jwt_claims(std::str::from_utf8(&opened).unwrap()).unwrap();
        assert_eq!(claims["nats"]["error"], DENIED);
        // Garbage that does not decrypt: no answer.
        assert!(handle(&callout, &decider, b"garbage", Some(&server_x.public_key())).await.is_none());
    }

    #[test]
    fn sessions_are_taken_by_name_and_a_current_key_is_kept() {
        let s = Sessions::default();
        let live = |cid, key: &[u8]| Session { server_id: "N1".into(), cid, key: key.to_vec(), expires: now() + 60 };
        s.record("agent:t/a", live(1, b"old"));
        s.record("agent:t/a", live(2, b"new"));
        s.record("agent:t/b", live(3, b"k"));
        s.record("agent:t/c", Session { expires: now() - 1, ..live(4, b"k") });
        assert_eq!(s.take(|n| n == "agent:t/a", Some(b"new")).iter().map(|x| x.cid).collect::<Vec<_>>(), vec![1]);
        assert_eq!(s.count("agent:t/a"), 1);
        assert_eq!(s.take(|n| n == "agent:t/c", None), vec![], "expired sessions are not kicked");
        assert_eq!(s.take(|n| n.starts_with("agent:t/"), None).len(), 2);
        assert_eq!(s.count("agent:t/b"), 0);
    }
}
