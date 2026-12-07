//! ACME (RFC 8555) for Delbert, shared by the agent (the `certificate` verb, mode A) and the Core
//! (central issuance into `tls` secrets, mode B): see docs/CERTIFICATES.md.
//!
//! * [`account`]: the ACME account at an issuer, restored from saved credentials or registered
//!   (with the External Account Binding when the issuer has one).
//! * [`order`]: one order for a set of names, answered by a [`Solver`]: HTTP-01 is the agent's own
//!   business (a webroot or its port), DNS-01 is [`DnsSolver`] (RFC 2136 or acme-dns, [`dns01`]).
//!   The private key is made here and returned with the chain; the caller stores both.
//!
//! The caller keeps the account credentials (the agent in its data directory, the Core sealed in
//! the database): nothing here writes to disk.

pub mod dns01;

use std::{collections::BTreeMap, future::Future, pin::Pin, time::Duration};

use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64URL};
use delbert_wire::{AcmeDns, AcmeIssuer};
pub use instant_acme::{Account, AccountCredentials};
use instant_acme::{AuthorizationStatus, ChallengeType, ExternalAccountKey, HttpClient, Identifier, NewAccount, NewOrder, OrderStatus, RetryPolicy};
use rcgen::PublicKeyData;
use x509_parser::prelude::{FromDer, X509Certificate};

/// A boxed future, so that [`Solver`] can be used as a trait object.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// What the CA asks to be published for one order.
pub enum Challenges {
    /// HTTP-01: the key authorization to serve at `/.well-known/acme-challenge/<token>`, by token.
    Http01(BTreeMap<String, String>),
    /// DNS-01: `(domain, TXT value)` pairs (the value is the digest of the key authorization).
    Dns01(Vec<(String, String)>),
}

/// Publishes the answers to the challenges while an order lasts, and withdraws them afterwards.
pub trait Solver: Send {
    /// `true` for DNS-01, `false` for HTTP-01.
    fn dns01(&self) -> bool;
    /// Make the answers reachable by the CA.
    fn publish(&mut self, challenges: Challenges) -> BoxFuture<'_, Result<()>>;
    /// Withdraw them; `Some(note)` when that failed (never an error: the order is already done).
    fn cleanup(&mut self) -> BoxFuture<'_, Option<String>>;
}

/// DNS-01 through the issuer's DNS settings; `secrets` must hold their credential.
pub struct DnsSolver<'a> {
    pub dns: &'a AcmeDns,
    pub secrets: &'a BTreeMap<String, String>,
    published: Option<dns01::Published>,
}

impl<'a> DnsSolver<'a> {
    pub fn new(dns: &'a AcmeDns, secrets: &'a BTreeMap<String, String>) -> Self {
        DnsSolver { dns, secrets, published: None }
    }
}

impl Solver for DnsSolver<'_> {
    fn dns01(&self) -> bool {
        true
    }

    fn publish(&mut self, challenges: Challenges) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let Challenges::Dns01(records) = challenges else { bail!("DNS-01 solver asked for HTTP-01") };
            self.published = Some(dns01::publish(self.dns, self.secrets, &records).await?);
            Ok(())
        })
    }

    fn cleanup(&mut self) -> BoxFuture<'_, Option<String>> {
        Box::pin(async move {
            match self.published.take() {
                Some(p) => p.cleanup().await,
                None => None,
            }
        })
    }
}

/// A new certificate and its key (PKCS#8 PEM).
pub struct Issued {
    pub key_pem: String,
    pub chain_pem: String,
    /// Remarks for the report (a failed cleanup).
    pub notes: Vec<String>,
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
    fn request(&self, req: http::Request<instant_acme::BodyWrapper<bytes::Bytes>>) -> Pin<Box<dyn Future<Output = Result<instant_acme::BytesResponse, instant_acme::Error>> + Send>> {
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

/// The account at `issuer`: from `saved` when the CA still accepts it, else a new registration.
/// Returns the credentials to keep when a new account was made.
pub async fn account(issuer: &AcmeIssuer, secrets: &BTreeMap<String, String>, saved: Option<AccountCredentials>) -> Result<(Account, Option<AccountCredentials>)> {
    if let Some(saved) = saved
        && let Ok(account) = Account::builder_with_http(http_client(issuer)?).from_credentials(saved).await
    {
        return Ok((account, None));
    }
    let eab = match (&issuer.eab_kid, &issuer.eab_secret) {
        (Some(kid), Some(secret)) => {
            let value = secrets.get(secret).ok_or_else(|| anyhow!("the EAB secret '{secret}' was not delivered"))?;
            Some(ExternalAccountKey::new(kid.clone(), &B64URL.decode(value.trim().trim_end_matches('=')).context("the EAB key must be base64url")?))
        }
        _ => None,
    };
    let contact: Vec<&str> = issuer.contact.iter().map(String::as_str).collect();
    let (account, credentials) = Account::builder_with_http(http_client(issuer)?)
        .create(&NewAccount { contact: &contact, terms_of_service_agreed: true, only_return_existing: false }, issuer.directory.clone(), eab.as_ref())
        .await
        .context("registering the ACME account")?;
    Ok((account, Some(credentials)))
}

/// Order a certificate for `domains` (the first is the subject's CN) with a new key of
/// `algorithm`, answering the challenges through `solver`. The chain is checked to be for the key.
pub async fn order(account: &Account, domains: &[String], algorithm: &'static rcgen::SignatureAlgorithm, solver: &mut dyn Solver) -> Result<Issued> {
    let identifiers: Vec<Identifier> = domains.iter().map(|d| Identifier::Dns(d.clone())).collect();
    let mut order = account.new_order(&NewOrder::new(&identifiers)).await.context("new order")?;

    let kind = if solver.dns01() { ChallengeType::Dns01 } else { ChallengeType::Http01 };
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
        if solver.dns01() {
            txt.push((challenge.identifier().to_string(), challenge.key_authorization().dns_value()));
        } else {
            answers.insert(challenge.token.clone(), challenge.key_authorization().as_str().to_string());
        }
    }
    solver.publish(if solver.dns01() { Challenges::Dns01(txt) } else { Challenges::Http01(answers) }).await?;
    let ready = async {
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
        order.poll_ready(&RetryPolicy::new().timeout(Duration::from_secs(120))).await.context("waiting for the validation")
    };
    let status = ready.await;
    let notes: Vec<String> = solver.cleanup().await.into_iter().collect();
    match status? {
        OrderStatus::Ready => {}
        other => {
            let problems = authz_problems(&mut order).await;
            bail!("the order is {other:?}: {}", if problems.is_empty() { "no detail".to_string() } else { problems.join("; ") });
        }
    }

    let key = rcgen::KeyPair::generate_for(algorithm)?;
    let mut params = rcgen::CertificateParams::new(domains.to_vec())?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(rcgen::DnType::CommonName, domains[0].clone());
    let csr = params.serialize_request(&key)?;
    order.finalize_csr(csr.der()).await.context("finalize")?;
    let chain = order.poll_certificate(&RetryPolicy::new().timeout(Duration::from_secs(120))).await.context("downloading the certificate")?;
    if leaf_public_key(chain.as_bytes()).map_err(|e| anyhow!("the CA returned no usable certificate: {e}"))? != key.der_bytes() {
        bail!("the CA returned a certificate for another key");
    }
    Ok(Issued { key_pem: key.serialize_pem(), chain_pem: chain, notes })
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

/// Public key bits of the first certificate of a PEM chain.
pub fn leaf_public_key(bytes: &[u8]) -> Result<Vec<u8>, String> {
    let pem = x509_parser::pem::Pem::iter_from_buffer(bytes).filter_map(Result::ok).find(|p| p.label == "CERTIFICATE").ok_or("no CERTIFICATE block")?;
    let (_, cert) = X509Certificate::from_der(&pem.contents).map_err(|e| format!("not a certificate: {e}"))?;
    Ok(cert.public_key().subject_public_key.data.to_vec())
}
