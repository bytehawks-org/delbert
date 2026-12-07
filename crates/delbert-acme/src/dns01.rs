//! DNS-01 (docs/CERTIFICATES.md parts 3 and 4), for the agent's `certificate` verb and the Core's
//! central issuance: the `_acme-challenge` TXT records go through the issuer's DNS settings and
//! are removed after the order.
//!
//! * **RFC 2136** (BIND, Knot, PowerDNS): a dynamic update signed with TSIG (RFC 8945) is sent
//!   over TCP to the zone's primary server, which is then asked for the records until it serves
//!   them (the CA asks the zone's authoritative servers; secondaries follow by NOTIFY/IXFR).
//! * **acme-dns**: `_acme-challenge.<name>` is a CNAME, set up once by the DNS administrator, to
//!   a subdomain of an acme-dns server; its credentials can only set that subdomain's TXT
//!   (acme-dns keeps the last two values, so nothing is removed).
//!
//! Credentials come as tenant secrets (sealed to the agent, or read by the Core); nothing is
//! written to disk.

use std::{collections::BTreeMap, time::Duration};

use anyhow::{Context, Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use delbert_wire::AcmeDns;
use hickory_proto::{
    op::{Message, Query, ResponseCode, update_message},
    rr::{Name, RData, RecordSet, RecordType, TSigner, rdata::TXT, rdata::tsig::TsigAlgorithm},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

/// How long the primary server is given to serve a record it accepted.
const PROPAGATION: Duration = Duration::from_secs(30);
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// The name that carries the TXT record of a domain: a wildcard is validated on its base name.
pub fn challenge_name(domain: &str) -> String {
    format!("_acme-challenge.{}", domain.strip_prefix("*.").unwrap_or(domain))
}

/// What was published, to remove it afterwards.
pub enum Published {
    Rfc2136 { update: Rfc2136, records: Vec<(String, String)> },
    AcmeDns,
}

impl Published {
    /// Remove the records; a failure is only noted (the record is harmless, the next order sets
    /// its own value).
    pub async fn cleanup(self) -> Option<String> {
        match self {
            Published::Rfc2136 { update, records } => update.delete(&records).await.err().map(|e| format!("DNS cleanup failed: {e:#}")),
            Published::AcmeDns => None,
        }
    }
}

/// Publish `(domain, value)` pairs (value: the base64url digest of the key authorization).
pub async fn publish(dns: &AcmeDns, secrets: &BTreeMap<String, String>, records: &[(String, String)]) -> Result<Published> {
    let secret = secrets.get(dns.secret()).ok_or_else(|| anyhow!("the DNS secret '{}' was not delivered", dns.secret()))?;
    match dns {
        AcmeDns::Rfc2136 { server, zone, tsig_name, tsig_algorithm, .. } => {
            let update = Rfc2136::new(server, zone, tsig_name, tsig_algorithm.as_deref(), secret)?;
            // Whatever was added stays only if everything is served.
            let added = async {
                update.add(records).await?;
                update.wait_visible(records).await
            };
            if let Err(e) = added.await {
                if let Err(c) = update.delete(records).await {
                    tracing::warn!("DNS cleanup failed: {c:#}");
                }
                return Err(e);
            }
            Ok(Published::Rfc2136 { update, records: records.to_vec() })
        }
        AcmeDns::AcmeDns { api, .. } => {
            acme_dns(api, secret, records).await?;
            Ok(Published::AcmeDns)
        }
    }
}

/// A TSIG-signed dynamic update channel to one zone's primary server.
pub struct Rfc2136 {
    server: String,
    zone: Name,
    signer: TSigner,
}

impl Rfc2136 {
    fn new(server: &str, zone: &str, key_name: &str, algorithm: Option<&str>, key_b64: &str) -> Result<Self> {
        let algorithm = match algorithm.unwrap_or("hmac-sha256") {
            "hmac-sha256" => TsigAlgorithm::HmacSha256,
            "hmac-sha384" => TsigAlgorithm::HmacSha384,
            "hmac-sha512" => TsigAlgorithm::HmacSha512,
            other => bail!("TSIG algorithm '{other}' is not supported (hmac-sha256, hmac-sha384, hmac-sha512)"),
        };
        let key = B64.decode(key_b64.trim()).context("the TSIG key must be base64")?;
        let mut zone = Name::from_ascii(zone).context("zone")?;
        zone.set_fqdn(true);
        let signer = TSigner::new(key, algorithm, Name::from_ascii(key_name).context("TSIG key name")?, 300).map_err(|e| anyhow!("TSIG: {e}"))?;
        Ok(Rfc2136 { server: server.to_string(), zone, signer })
    }

    fn rrset(&self, domain: &str, values: &[&String]) -> Result<RecordSet> {
        let mut name = Name::from_ascii(challenge_name(domain)).context("record name")?;
        name.set_fqdn(true);
        if !self.zone.zone_of(&name) {
            bail!("'{domain}' is not in the zone {}", self.zone);
        }
        let mut rrset = RecordSet::with_ttl(name, RecordType::TXT, 60);
        for v in values {
            let txt = TXT::try_new(std::iter::once(v.as_bytes().to_vec())).map_err(|e| anyhow!("TXT value: {e}"))?;
            rrset.add_rdata(RData::TXT(txt));
        }
        Ok(rrset)
    }

    /// The records grouped by name: a wildcard and its base share `_acme-challenge.<base>`.
    fn by_name(records: &[(String, String)]) -> BTreeMap<String, Vec<&String>> {
        let mut out: BTreeMap<String, Vec<&String>> = BTreeMap::new();
        for (domain, value) in records {
            out.entry(domain.strip_prefix("*.").unwrap_or(domain).to_string()).or_default().push(value);
        }
        out
    }

    async fn add(&self, records: &[(String, String)]) -> Result<()> {
        for (domain, values) in Self::by_name(records) {
            let message = update_message::append(self.rrset(&domain, &values)?, self.zone.clone(), false, false);
            self.send(message, true).await.with_context(|| format!("adding the TXT record of {domain}"))?;
        }
        Ok(())
    }

    async fn delete(&self, records: &[(String, String)]) -> Result<()> {
        for (domain, values) in Self::by_name(records) {
            let message = update_message::delete_by_rdata(self.rrset(&domain, &values)?, self.zone.clone(), false);
            self.send(message, true).await.with_context(|| format!("removing the TXT record of {domain}"))?;
        }
        Ok(())
    }

    /// Ask the primary until it serves every value.
    async fn wait_visible(&self, records: &[(String, String)]) -> Result<()> {
        let deadline = tokio::time::Instant::now() + PROPAGATION;
        for (domain, values) in Self::by_name(records) {
            let mut name = Name::from_ascii(challenge_name(&domain))?;
            name.set_fqdn(true);
            loop {
                let mut query = Message::query();
                query.add_query(Query::query(name.clone(), RecordType::TXT));
                let answer = self.send(query, false).await?;
                let served: Vec<String> = answer
                    .answers
                    .iter()
                    .filter_map(|r| match &r.data {
                        RData::TXT(t) => Some(t.txt_data.iter().map(|b| String::from_utf8_lossy(b).into_owned()).collect::<String>()),
                        _ => None,
                    })
                    .collect();
                if values.iter().all(|v| served.contains(v)) {
                    break;
                }
                if tokio::time::Instant::now() > deadline {
                    bail!("the server accepted the TXT record of {domain} but does not serve it after {} s", PROPAGATION.as_secs());
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
        Ok(())
    }

    /// One exchange over TCP (RFC 7766: a 2-byte length before each message).
    async fn send(&self, mut message: Message, sign: bool) -> Result<Message> {
        if sign {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
            message.finalize(&self.signer, now).map_err(|e| anyhow!("signing the update: {e}"))?;
        }
        let bytes = message.to_vec()?;
        let exchange = async {
            let mut stream = TcpStream::connect(&self.server).await.with_context(|| format!("connecting to {}", self.server))?;
            stream.write_all(&(bytes.len() as u16).to_be_bytes()).await?;
            stream.write_all(&bytes).await?;
            let mut len = [0u8; 2];
            stream.read_exact(&mut len).await?;
            let mut reply = vec![0u8; u16::from_be_bytes(len) as usize];
            stream.read_exact(&mut reply).await?;
            anyhow::Ok(reply)
        };
        let reply = tokio::time::timeout(IO_TIMEOUT, exchange).await.map_err(|_| anyhow!("{} did not answer in {} s", self.server, IO_TIMEOUT.as_secs()))??;
        let reply = Message::from_vec(&reply).map_err(|e| anyhow!("unreadable DNS answer: {e}"))?;
        if reply.metadata.id != message.metadata.id {
            bail!("the DNS answer does not match the request");
        }
        // The answer's TSIG is not verified: a forged success only makes the CA's validation fail.
        match reply.metadata.response_code {
            ResponseCode::NoError => Ok(reply),
            ResponseCode::NotAuth => bail!("the server refused the TSIG key (NOTAUTH)"),
            ResponseCode::Refused => bail!("the server refused the update (REFUSED: check its update policy)"),
            other => bail!("the server answered {other}"),
        }
    }
}

/// acme-dns: one `POST /update` per value, with the registration of the domain.
async fn acme_dns(api: &str, credentials: &str, records: &[(String, String)]) -> Result<()> {
    #[derive(serde::Deserialize)]
    struct Registration {
        username: String,
        password: String,
        subdomain: String,
    }
    let registrations: BTreeMap<String, Registration> = serde_json::from_str(credentials).context("the acme-dns credentials must be JSON keyed by domain")?;
    let client = reqwest::Client::builder().connect_timeout(Duration::from_secs(10)).timeout(Duration::from_secs(30)).build()?;
    for (domain, value) in records {
        let base = domain.strip_prefix("*.").unwrap_or(domain);
        let r = registrations.get(base).or_else(|| registrations.get(domain)).ok_or_else(|| anyhow!("no acme-dns registration for {base}"))?;
        let response = client
            .post(format!("{}/update", api.trim_end_matches('/')))
            .header("X-Api-User", &r.username)
            .header("X-Api-Key", &r.password)
            .json(&serde_json::json!({ "subdomain": r.subdomain, "txt": value }))
            .send()
            .await
            .with_context(|| format!("acme-dns update for {base}"))?;
        if !response.status().is_success() {
            bail!("acme-dns refused the update for {base}: {}", response.status());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_zones() {
        assert_eq!(challenge_name("*.example.com"), "_acme-challenge.example.com");
        assert_eq!(challenge_name("www.example.com"), "_acme-challenge.www.example.com");
        let u = Rfc2136::new("192.168.10.53:53", "example.com", "delbert", None, "c2VjcmV0").unwrap();
        assert!(u.rrset("www.example.com", &[&"v".to_string()]).is_ok());
        assert!(u.rrset("www.example.org", &[&"v".to_string()]).is_err(), "outside the zone");
        assert!(Rfc2136::new("x:53", "example.com", "k", Some("hmac-md5"), "c2VjcmV0").is_err());
        assert!(Rfc2136::new("x:53", "example.com", "k", None, "not base64!").is_err());
        let records = vec![("*.example.com".to_string(), "a".to_string()), ("example.com".to_string(), "b".to_string())];
        assert_eq!(Rfc2136::by_name(&records)["example.com"].len(), 2, "a wildcard and its base share one name");
    }
}
