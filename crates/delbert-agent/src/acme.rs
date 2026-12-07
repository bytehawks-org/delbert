//! The `certificate` verb: a certificate the agent obtains and renews itself from an ACME CA
//! (RFC 8555; docs/CERTIFICATES.md, mode A).
//!
//! `check` never talks to the CA: it reads the two files and decides whether a new order is
//! needed (missing, key and certificate do not match, other names, other key type, inside the
//! renewal window), so steady cycles never touch the CA's rate limits. `apply` orders a new
//! certificate only then; otherwise it only fixes ownership and mode.
//!
//! The private key is made on the host and written (crash-safely, owner and mode set before the
//! rename) before the certificate, so a crash never leaves a new certificate with an old key.
//! The issuer comes from the signed policy, its External Account Binding key as a secret sealed
//! to this agent. The ACME account key and the failure memo live in the agent's data directory:
//! losing them only means a new account and an earlier retry (no state that needs a backup).

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use delbert_policy::{CertificateSpec, KeyType};
use delbert_wire::AcmeIssuer;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, ExternalAccountKey, HttpClient, Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use rcgen::PublicKeyData;
use serde_json::json;
use sha2::{Digest, Sha256};
use x509_parser::prelude::{FromDer, X509Certificate};

use crate::engine::Ctx;
use crate::fsutil::{Attrs, apply_attrs, attrs_drift, write_atomic};
use crate::verbs::{Check, Verb};

/// First wait after a failed order; doubled per failure, at most [`BACKOFF_MAX`].
const BACKOFF_MIN: i64 = 300;
const BACKOFF_MAX: i64 = 86_400;
/// How long one order may take, challenges included.
const ORDER_TIMEOUT: Duration = Duration::from_secs(300);

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

fn hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

fn key_attrs(spec: &CertificateSpec) -> Attrs<'_> {
    Attrs { owner: spec.owner.as_deref(), group: spec.group.as_deref(), mode: Some(spec.mode.as_deref().unwrap_or("0600")) }
}

fn cert_attrs(spec: &CertificateSpec) -> Attrs<'_> {
    Attrs { owner: spec.owner.as_deref(), group: spec.group.as_deref(), mode: Some("0644") }
}

fn algorithm(t: KeyType) -> &'static rcgen::SignatureAlgorithm {
    match t {
        KeyType::EcdsaP256 => &rcgen::PKCS_ECDSA_P256_SHA256,
        KeyType::EcdsaP384 => &rcgen::PKCS_ECDSA_P384_SHA384,
    }
}

/// The issuer of a resource, checked against its delegation: a name outside `allowed_domains`
/// is refused here too, whatever the policy says.
fn issuer<'a>(spec: &CertificateSpec, ctx: &'a Ctx) -> Result<&'a AcmeIssuer> {
    let issuer = ctx.acme.get(&spec.issuer).ok_or_else(|| anyhow!("ACME issuer '{}' was not delivered with the policy", spec.issuer))?;
    if let Some(d) = spec.domains.iter().find(|d| !delbert_policy::domain_allowed(d, &issuer.allowed_domains)) {
        bail!("'{d}' is outside the domains issuer '{}' may certify", spec.issuer);
    }
    if !issuer.directory.starts_with("https://") {
        bail!("issuer '{}': the directory must be an https URL", spec.issuer);
    }
    if spec.dns01.is_some() && issuer.dns.is_none() {
        bail!("issuer '{}' has no DNS settings for dns01", spec.issuer);
    }
    Ok(issuer)
}

/// What is on disk now, judged without any request. `Ok(drift)`: empty when nothing needs a new
/// order. The inventory entry is recorded on the way.
fn judge(spec: &CertificateSpec, ctx: &Ctx) -> Vec<String> {
    let cert_path = ctx.path(&spec.cert_path);
    let key_path = ctx.path(&spec.key_path);
    let cert = fs::read(&cert_path);
    let key = fs::read_to_string(&key_path);
    let mut inventory = json!({ "source": "certificate", "path": spec.cert_path });
    let drift = match (&cert, &key) {
        (Err(_), _) => {
            inventory["error"] = json!("missing");
            vec!["certificate missing".to_string()]
        }
        (Ok(_), Err(_)) => vec!["key missing".to_string()],
        (Ok(cert), Ok(key)) => match (crate::tlswatch::parse(cert), leaf_public_key(cert), rcgen::KeyPair::from_pem(key)) {
            (Ok(info), Ok(spki), Ok(pair)) => {
                let mut d = Vec::new();
                if pair.der_bytes() != spki.as_slice() {
                    d.push("key does not match the certificate".to_string());
                }
                if pair.algorithm() != algorithm(spec.key_type) {
                    d.push("other key type".to_string());
                }
                let mut want: Vec<&str> = spec.domains.iter().map(String::as_str).collect();
                let mut have: Vec<&str> = info.sans.iter().map(String::as_str).collect();
                want.sort_unstable();
                have.sort_unstable();
                if want != have {
                    d.push("other names".to_string());
                }
                let left = info.not_after - now();
                if left <= spec.renew_seconds().unwrap_or(30 * 86_400) {
                    d.push(format!("renewal due ({} days left)", left.div_euclid(86_400)));
                }
                inventory = json!({ "source": "certificate", "path": spec.cert_path, "sha256": info.sha256, "serial": info.serial, "subject": info.subject,
                                    "issuer": info.issuer, "sans": info.sans, "not_before": info.not_before, "not_after": info.not_after });
                d
            }
            (Err(e), _, _) | (_, Err(e), _) => {
                inventory["error"] = json!(e);
                vec![format!("certificate unreadable: {e}")]
            }
            (_, _, Err(e)) => vec![format!("key unreadable: {e}")],
        },
    };
    ctx.certificates.lock().expect("certificates lock").push(inventory);
    drift
}

/// Public key bits of the first certificate of a PEM chain.
fn leaf_public_key(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let pem = x509_parser::pem::Pem::iter_from_buffer(bytes).filter_map(Result::ok).find(|p| p.label == "CERTIFICATE").ok_or("no CERTIFICATE block")?;
    let (_, cert) = X509Certificate::from_der(&pem.contents).map_err(|e| format!("not a certificate: {e}"))?;
    Ok(cert.public_key().subject_public_key.data.to_vec())
}

impl Verb for CertificateSpec {
    fn check(&self, ctx: &Ctx) -> Result<Check> {
        issuer(self, ctx)?;
        let mut drift = judge(self, ctx);
        if drift.is_empty() {
            for (path, attrs) in [(&self.key_path, key_attrs(self)), (&self.cert_path, cert_attrs(self))] {
                let meta = fs::symlink_metadata(ctx.path(path)).with_context(|| path.clone())?;
                drift.extend(attrs_drift(ctx, &meta, attrs)?.into_iter().map(|d| format!("{path}: {d}")));
            }
        }
        Ok(if drift.is_empty() { Check::Compliant } else { Check::Drift(drift) })
    }

    fn apply(&self, ctx: &Ctx) -> Result<()> {
        let issuer = issuer(self, ctx)?;
        // `judge` recorded an inventory entry in `check`; this one replaces it after the order.
        let before = ctx.certificates.lock().expect("certificates lock").len();
        let needs_order = !judge(self, ctx).is_empty();
        ctx.certificates.lock().expect("certificates lock").truncate(before);
        if needs_order {
            let memo = Backoff::new(ctx, self);
            memo.wait()?;
            if let Err(e) = order(self, issuer, ctx) {
                let failures = memo.failed();
                return Err(e.context(format!("certificate order failed ({failures} in a row; next attempt in at most {} min)", Backoff::delay(failures) / 60)));
            }
            memo.clear();
        }
        apply_attrs(ctx, &ctx.path(&self.key_path), key_attrs(self))?;
        apply_attrs(ctx, &ctx.path(&self.cert_path), cert_attrs(self))
    }
}

/// Failure memo of one certificate (`<data_dir>/backoff/<hash of the cert path>`): `failures at`.
struct Backoff(Option<PathBuf>);

impl Backoff {
    fn new(ctx: &Ctx, spec: &CertificateSpec) -> Self {
        Backoff((!ctx.data_dir.as_os_str().is_empty()).then(|| ctx.data_dir.join("backoff").join(&hex(spec.cert_path.as_bytes())[..32])))
    }

    fn delay(failures: u32) -> i64 {
        (BACKOFF_MIN << failures.saturating_sub(1).min(16)).min(BACKOFF_MAX)
    }

    fn read(&self) -> (u32, i64) {
        let text = self.0.as_ref().and_then(|p| fs::read_to_string(p).ok()).unwrap_or_default();
        let mut parts = text.split_whitespace().map(|x| x.parse::<i64>().unwrap_or(0));
        (parts.next().unwrap_or(0) as u32, parts.next().unwrap_or(0))
    }

    /// Refuse to contact the CA again too soon after a failure.
    fn wait(&self) -> Result<()> {
        let (failures, at) = self.read();
        let next = at + Self::delay(failures);
        if failures > 0 && now() < next {
            bail!("waiting after {failures} failed order(s): next attempt in {} min", (next - now() + 59) / 60);
        }
        Ok(())
    }

    fn failed(&self) -> u32 {
        let failures = self.read().0 + 1;
        if let Some(p) = &self.0 {
            let _ = p.parent().map(fs::create_dir_all);
            let _ = delbert_fs::write_private(p, format!("{failures} {}", now()).as_bytes());
        }
        failures
    }

    fn clear(&self) {
        if let Some(p) = &self.0 {
            let _ = fs::remove_file(p);
        }
    }
}

/// Verbs are synchronous: run the order on the agent's runtime, or on a small one of its own.
fn order(spec: &CertificateSpec, issuer: &AcmeIssuer, ctx: &Ctx) -> Result<()> {
    let run = async { tokio::time::timeout(ORDER_TIMEOUT, order_async(spec, issuer, ctx)).await.map_err(|_| anyhow!("the order took longer than {} s", ORDER_TIMEOUT.as_secs()))? };
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => tokio::task::block_in_place(|| handle.block_on(run)),
        Err(_) => tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(run),
    }
}

async fn order_async(spec: &CertificateSpec, issuer: &AcmeIssuer, ctx: &Ctx) -> Result<()> {
    let account = account(issuer, ctx).await?;
    let identifiers: Vec<Identifier> = spec.domains.iter().map(|d| Identifier::Dns(d.clone())).collect();
    let mut order = account.new_order(&NewOrder::new(&identifiers)).await.context("new order")?;

    // HTTP-01: the answers by token, served from the webroot or by the agent itself.
    // DNS-01: the TXT values by name, published through the issuer's DNS settings.
    let kind = if spec.dns01.is_some() { ChallengeType::Dns01 } else { ChallengeType::Http01 };
    let mut answers: BTreeMap<String, String> = BTreeMap::new();
    let mut txt: Vec<(String, String)> = Vec::new();
    let mut authorizations = order.authorizations();
    while let Some(authz) = authorizations.next().await {
        let mut authz = authz.context("authorization")?;
        match authz.status {
            AuthorizationStatus::Valid => continue,
            AuthorizationStatus::Pending => {}
            other => bail!("authorization is {other:?}"),
        }
        let challenge = authz.challenge(kind.clone()).ok_or_else(|| anyhow!("the CA offers no {kind:?} challenge"))?;
        if spec.dns01.is_some() {
            txt.push((challenge.identifier().to_string(), challenge.key_authorization().dns_value()));
        } else {
            answers.insert(challenge.token.clone(), challenge.key_authorization().as_str().to_string());
        }
    }
    let responder = match (&issuer.dns, spec.dns01.is_some()) {
        (Some(dns), true) => Responder::Dns(crate::dns01::publish(dns, &ctx.secrets, &txt).await?),
        _ => Responder::start(spec, ctx, &answers).await?,
    };
    let mut authorizations = order.authorizations();
    while let Some(authz) = authorizations.next().await {
        let mut authz = authz.context("authorization")?;
        if authz.status != AuthorizationStatus::Pending {
            continue;
        }
        if let Some(mut challenge) = authz.challenge(kind.clone()) {
            challenge.set_ready().await.context("challenge")?;
        }
    }
    let retry = RetryPolicy::new().timeout(Duration::from_secs(120));
    let status = order.poll_ready(&retry).await;
    if let Some(note) = responder.stop().await {
        ctx.notes.lock().expect("notes lock").push(note);
    }
    match status.context("waiting for the validation")? {
        OrderStatus::Ready => {}
        other => {
            let problems: Vec<String> = authz_problems(&mut order).await;
            bail!("the order is {other:?}: {}", if problems.is_empty() { "no detail".to_string() } else { problems.join("; ") });
        }
    }

    let key = rcgen::KeyPair::generate_for(algorithm(spec.key_type))?;
    let mut params = rcgen::CertificateParams::new(spec.domains.clone())?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(rcgen::DnType::CommonName, spec.domains[0].clone());
    let csr = params.serialize_request(&key)?;
    order.finalize_csr(csr.der()).await.context("finalize")?;
    let chain = order.poll_certificate(&retry).await.context("downloading the certificate")?;
    crate::tlswatch::parse(chain.as_bytes()).map_err(|e| anyhow!("the CA returned no usable certificate: {e}"))?;
    if leaf_public_key(chain.as_bytes()).map_err(|e| anyhow!(e))? != key.der_bytes() {
        bail!("the CA returned a certificate for another key");
    }

    // Key first, then the certificate: a crash in between leaves drift ("key does not match"),
    // never a certificate whose key is gone.
    write_atomic(ctx, &ctx.path(&spec.key_path), key.serialize_pem().as_bytes(), key_attrs(spec))?;
    write_atomic(ctx, &ctx.path(&spec.cert_path), chain.as_bytes(), cert_attrs(spec))?;
    let info = crate::tlswatch::parse(chain.as_bytes()).map_err(|e| anyhow!(e))?;
    ctx.notes.lock().expect("notes lock").push(format!("issued serial {} valid until {}", info.serial, info.not_after));
    Ok(())
}

async fn authz_problems(order: &mut instant_acme::Order) -> Vec<String> {
    let mut out = Vec::new();
    let mut authorizations = order.authorizations();
    while let Some(Ok(authz)) = authorizations.next().await {
        for c in &authz.challenges {
            if let Some(p) = &c.error {
                out.push(format!("{}: {}", p.r#type.as_deref().unwrap_or("problem"), p.detail.as_deref().unwrap_or("")));
            }
        }
    }
    out
}

/// The agent's ACME account at this issuer: restored from `<data_dir>/accounts/`, or registered
/// (with the External Account Binding when the issuer has one).
async fn account(issuer: &AcmeIssuer, ctx: &Ctx) -> Result<Account> {
    let file = (!ctx.data_dir.as_os_str().is_empty()).then(|| account_file(&ctx.data_dir, &issuer.directory));
    if let Some(saved) = file.as_ref().and_then(|f| fs::read(f).ok()).and_then(|b| serde_json::from_slice::<AccountCredentials>(&b).ok())
        && let Ok(account) = Account::builder_with_http(http_client(issuer)?).from_credentials(saved).await
    {
        return Ok(account);
    }
    let eab = match (&issuer.eab_kid, &issuer.eab_secret) {
        (Some(kid), Some(secret)) => {
            let value = ctx.secrets.get(secret).ok_or_else(|| anyhow!("the EAB secret '{secret}' was not delivered"))?;
            Some(ExternalAccountKey::new(kid.clone(), &B64URL.decode(value.trim().trim_end_matches('=')).context("the EAB key must be base64url")?))
        }
        _ => None,
    };
    let contact: Vec<&str> = issuer.contact.iter().map(String::as_str).collect();
    let (account, credentials) = Account::builder_with_http(http_client(issuer)?)
        .create(&NewAccount { contact: &contact, terms_of_service_agreed: true, only_return_existing: false }, issuer.directory.clone(), eab.as_ref())
        .await
        .context("registering the ACME account")?;
    if let Some(f) = file {
        if let Some(dir) = f.parent() {
            delbert_fs::create_private_dir(dir).ok();
        }
        delbert_fs::write_private(&f, &serde_json::to_vec(&credentials)?).context("saving the ACME account")?;
    }
    Ok(account)
}

/// HTTP for the ACME client through `reqwest`: the system's trust store and proxy settings, or
/// only the issuer's own CA for a private ACME server.
struct Http(reqwest::Client);

fn http_client(issuer: &AcmeIssuer) -> Result<Box<dyn HttpClient>> {
    rustls::crypto::ring::default_provider().install_default().ok();
    let mut builder = reqwest::Client::builder().connect_timeout(Duration::from_secs(20)).timeout(Duration::from_secs(60));
    if let Some(pem) = &issuer.ca_pem {
        builder = builder.tls_certs_only(reqwest::Certificate::from_pem_bundle(pem.as_bytes()).context("issuer CA")?);
    }
    Ok(Box::new(Http(builder.build()?)))
}

impl HttpClient for Http {
    fn request(&self, req: http::Request<instant_acme::BodyWrapper<bytes::Bytes>>) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<instant_acme::BytesResponse, instant_acme::Error>> + Send>> {
        let client = self.0.clone();
        Box::pin(async move {
            use http_body_util::BodyExt;
            let other = |e: Box<dyn std::error::Error + Send + Sync>| instant_acme::Error::Other(e);
            let (parts, body) = req.into_parts();
            let body = body.collect().await.map_err(|e| other(Box::new(e)))?.to_bytes();
            let response = client.request(parts.method, parts.uri.to_string()).headers(parts.headers).body(body).send().await.map_err(|e| other(Box::new(e)))?;
            let mut out = http::Response::builder().status(response.status());
            for (k, v) in response.headers() {
                out = out.header(k, v);
            }
            let bytes = response.bytes().await.map_err(|e| other(Box::new(e)))?;
            let response = out.body(http_body_util::Full::new(bytes)).map_err(|e| other(Box::new(e)))?;
            Ok(instant_acme::BytesResponse::from(response))
        })
    }
}

/// What answers the HTTP-01 challenges while the order lasts.
enum Responder {
    /// Files written under `<webroot>/.well-known/acme-challenge/`, removed afterwards.
    Webroot(Vec<PathBuf>),
    /// A listener of the agent's own on the port.
    Port(tokio::task::JoinHandle<()>),
    /// DNS-01 TXT records.
    Dns(crate::dns01::Published),
}

impl Responder {
    async fn start(spec: &CertificateSpec, ctx: &Ctx, answers: &BTreeMap<String, String>) -> Result<Self> {
        let http01 = spec.http01.clone().unwrap_or(delbert_policy::Http01 { webroot: None, port: None });
        if let Some(webroot) = &http01.webroot {
            let dir = ctx.path(webroot).join(".well-known").join("acme-challenge");
            fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
            let mut files = Vec::new();
            for (token, answer) in answers {
                if token.is_empty() || !token.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                    bail!("the CA sent an unusable token");
                }
                let file = dir.join(token);
                write_atomic(ctx, &file, answer.as_bytes(), Attrs { mode: Some("0644"), ..Attrs::default() })?;
                files.push(file);
            }
            return Ok(Responder::Webroot(files));
        }
        let port = http01.port.unwrap_or(80);
        let listener = match tokio::net::TcpListener::bind(("::", port)).await {
            Ok(l) => l,
            Err(_) => tokio::net::TcpListener::bind(("0.0.0.0", port)).await.with_context(|| format!("port {port} is busy or not allowed"))?,
        };
        let answers = answers.clone();
        Ok(Responder::Port(tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(answer(stream, answers.clone()));
            }
        })))
    }

    /// Withdraw the answers; `Some(note)` when that failed.
    async fn stop(self) -> Option<String> {
        match self {
            Responder::Webroot(files) => files.iter().for_each(|f| drop(fs::remove_file(f))),
            Responder::Port(task) => task.abort(),
            Responder::Dns(published) => return published.cleanup().await,
        }
        None
    }
}

/// One HTTP/1 request: `GET /.well-known/acme-challenge/<token>` gets the key authorization,
/// anything else a 404. Nothing else is served, nothing is read beyond the request line.
async fn answer(mut stream: tokio::net::TcpStream, answers: BTreeMap<String, String>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buf)).await.ok().and_then(Result::ok).unwrap_or(0);
    let line = String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or_default().to_string();
    let token = line.strip_prefix("GET /.well-known/acme-challenge/").and_then(|r| r.split(' ').next()).unwrap_or_default();
    let reply = match answers.get(token) {
        Some(body) => format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()),
        None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
    };
    let _ = stream.write_all(reply.as_bytes()).await;
}

/// For tests and tools: the path an account of `directory` is kept at.
pub fn account_file(data_dir: &Path, directory: &str) -> PathBuf {
    data_dir.join("accounts").join(format!("{}.json", &hex(directory.as_bytes())[..32]))
}
