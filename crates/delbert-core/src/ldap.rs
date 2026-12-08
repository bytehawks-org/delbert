//! Login against an LDAP directory or Active Directory (an `sso_providers` row of kind `ldap`).
//!
//! The Core binds with the service account (or anonymously), finds the user with the configured
//! filter, binds as that user with the password given, then reads the user's groups with the group
//! filter (on Active Directory the default follows nested groups with the `1.2.840.113556.1.4.1941`
//! matching rule). Groups map to roles exactly like OIDC groups (`sso_mappings`), and the account is
//! found or created from a stable attribute (`entryUUID`, `objectGUID`), never from its name.
//!
//! Safety rules:
//! - the connection is `ldaps://` or StartTLS with certificate checks; plain `ldap://` only in a
//!   development setup (`DELBERT_COOKIE_SECURE=false`, like an `http://` OIDC issuer);
//! - an empty password is refused before anything is sent (it would be an unauthenticated bind,
//!   which many servers accept as a success);
//! - user input is escaped in filters (RFC 4515), and exactly one entry must match;
//! - the directory does no second factor: these users follow the Core's MFA policy like local
//!   ones (`DELBERT_MFA`), which OIDC users do not.

use std::{collections::HashSet, sync::Arc, time::Duration};

use ldap3::{Ldap, LdapConnAsync, LdapConnSettings, Scope, SearchEntry, ldap_escape};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

const TIMEOUT: Duration = Duration::from_secs(10);

/// Directory settings of an LDAP provider.
#[derive(Serialize, Deserialize, ToSchema, Clone, Debug, PartialEq)]
pub struct LdapSettings {
    /// `ldaps://host[:636]` or `ldap://host[:389]` (then `start_tls` is required outside development).
    pub url: String,
    #[serde(default)]
    pub start_tls: bool,
    /// Service account used to find users; absent: anonymous search.
    #[serde(default)]
    pub bind_dn: Option<String>,
    /// Write-only: absent on update keeps the stored one, empty removes it.
    #[serde(default, skip_serializing)]
    pub bind_password: Option<String>,
    /// Where users live (searched with subtree scope).
    pub user_base: String,
    /// `{username}` is replaced by the escaped login name.
    #[serde(default = "default_user_filter")]
    pub user_filter: String,
    /// The login name the account gets (`uid`, `sAMAccountName`).
    #[serde(default = "default_username_attr")]
    pub username_attr: String,
    /// Stable identity of the entry (`entryUUID`; `objectGUID` on Active Directory).
    #[serde(default = "default_id_attr")]
    pub id_attr: String,
    /// Where groups live; absent: the user has no groups.
    #[serde(default)]
    pub group_base: Option<String>,
    /// `{dn}` is replaced by the user's escaped DN, `{username}` by the escaped login name.
    #[serde(default = "default_group_filter")]
    pub group_filter: String,
    /// The group name the mappings use (`cn`).
    #[serde(default = "default_group_attr")]
    pub group_name_attr: String,
    /// Extra CA certificates (PEM) for the directory's TLS certificate, besides the system ones.
    #[serde(default)]
    pub ca_pem: Option<String>,
}

fn default_user_filter() -> String {
    "(&(objectClass=person)(uid={username}))".into()
}
fn default_username_attr() -> String {
    "uid".into()
}
fn default_id_attr() -> String {
    "entryUUID".into()
}
fn default_group_filter() -> String {
    "(&(objectClass=groupOfNames)(member={dn}))".into()
}
fn default_group_attr() -> String {
    "cn".into()
}

/// What a successful login found.
#[derive(Debug)]
pub struct Found {
    pub subject: String,
    pub username: String,
    pub groups: HashSet<String>,
}

/// Why a login failed. `Denied` is the user's fault (wrong name or password) and is reported to
/// the client as invalid credentials; `Directory` is a configuration or connection problem.
#[derive(Debug)]
pub enum Failure {
    Denied,
    Directory(String),
}

impl From<ldap3::LdapError> for Failure {
    fn from(e: ldap3::LdapError) -> Self {
        Failure::Directory(e.to_string())
    }
}

/// Check settings before they are stored. `dev` allows plain `ldap://` without StartTLS.
pub fn check(s: &LdapSettings, dev: bool) -> Result<(), String> {
    match s.url.split_once("://").map(|(scheme, _)| scheme) {
        Some("ldaps") => {}
        Some("ldap") if s.start_tls || dev => {}
        Some("ldap") => return Err("ldap:// needs start_tls (or use ldaps://)".into()),
        _ => return Err("url must be ldaps:// or ldap://".into()),
    }
    if s.user_base.trim().is_empty() {
        return Err("user_base is required".into());
    }
    if !s.user_filter.contains("{username}") {
        return Err("user_filter must contain {username}".into());
    }
    if s.group_base.is_some() && !s.group_filter.contains("{dn}") && !s.group_filter.contains("{username}") {
        return Err("group_filter must contain {dn} or {username}".into());
    }
    for (name, v) in [("username_attr", &s.username_attr), ("id_attr", &s.id_attr), ("group_name_attr", &s.group_name_attr)] {
        if v.is_empty() || !v.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == ';') {
            return Err(format!("{name} is not an attribute name"));
        }
    }
    if let Some(pem) = &s.ca_pem {
        roots(Some(pem)).map_err(|e| format!("ca_pem: {e}"))?;
    }
    Ok(())
}

fn roots(extra: Option<&str>) -> Result<rustls::RootCertStore, String> {
    let mut store = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        store.add(cert).ok();
    }
    if let Some(pem) = extra {
        let mut n = 0;
        for cert in rustls::pki_types::pem::PemObject::pem_slice_iter(pem.as_bytes()) {
            let cert: rustls::pki_types::CertificateDer = cert.map_err(|e| e.to_string())?;
            store.add(cert).map_err(|e| e.to_string())?;
            n += 1;
        }
        if n == 0 {
            return Err("no certificate found".into());
        }
    }
    Ok(store)
}

async fn connect(s: &LdapSettings) -> Result<Ldap, Failure> {
    let config = rustls::ClientConfig::builder().with_root_certificates(roots(s.ca_pem.as_deref()).map_err(Failure::Directory)?).with_no_client_auth();
    let settings = LdapConnSettings::new().set_conn_timeout(TIMEOUT).set_starttls(s.start_tls && s.url.starts_with("ldap://")).set_config(Arc::new(config));
    let (conn, ldap) = LdapConnAsync::with_settings(settings, &s.url).await?;
    ldap3::drive!(conn);
    Ok(ldap)
}

/// Bind with the service account (or anonymously when there is none).
async fn service_bind(ldap: &mut Ldap, s: &LdapSettings, password: Option<&str>) -> Result<(), Failure> {
    if let Some(dn) = s.bind_dn.as_deref().filter(|d| !d.is_empty()) {
        let pw = password.unwrap_or_default();
        if pw.is_empty() {
            return Err(Failure::Directory("the service account has no password".into()));
        }
        ldap.with_timeout(TIMEOUT).simple_bind(dn, pw).await?.success().map_err(|e| Failure::Directory(format!("service bind failed: {e}")))?;
    }
    Ok(())
}

/// The first value of an attribute, case-insensitively; binary values (`objectGUID`) as hex.
fn first(entry: &SearchEntry, attr: &str) -> Option<String> {
    let text = entry.attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(attr)).and_then(|(_, v)| v.first().cloned());
    text.or_else(|| entry.bin_attrs.iter().find(|(k, _)| k.eq_ignore_ascii_case(attr)).and_then(|(_, v)| v.first()).map(|b| b.iter().map(|x| format!("{x:02x}")).collect()))
}

/// Authenticate `username` with `password` and read their groups.
pub async fn login(s: &LdapSettings, service_password: Option<&str>, username: &str, password: &str) -> Result<Found, Failure> {
    // An empty password is an unauthenticated bind: many directories answer it with success.
    if password.is_empty() || username.is_empty() || username.len() > 256 || username.chars().any(char::is_control) {
        return Err(Failure::Denied);
    }
    let mut ldap = connect(s).await?;
    let result = async {
        service_bind(&mut ldap, s, service_password).await?;
        let filter = s.user_filter.replace("{username}", &ldap_escape(username));
        let (entries, _) = ldap.with_timeout(TIMEOUT).search(&s.user_base, Scope::Subtree, &filter, vec![s.id_attr.as_str(), s.username_attr.as_str()]).await?.success()?;
        // Nobody, or more than one entry (an ambiguous filter): never guess who it is.
        let [entry] = <[_; 1]>::try_from(entries).map_err(|_| Failure::Denied)?;
        let entry = SearchEntry::construct(entry);
        let subject = first(&entry, &s.id_attr).ok_or_else(|| Failure::Directory(format!("the user entry has no {}", s.id_attr)))?;
        let name = first(&entry, &s.username_attr).unwrap_or_else(|| username.to_owned());

        // The password check: a bind as the user.
        let bound = ldap.with_timeout(TIMEOUT).simple_bind(&entry.dn, password).await?;
        if bound.rc != 0 {
            return Err(Failure::Denied);
        }

        let mut groups = HashSet::new();
        if let Some(base) = s.group_base.as_deref().filter(|b| !b.is_empty()) {
            // Read the groups with the service account again (the user may not be allowed to).
            service_bind(&mut ldap, s, service_password).await?;
            let filter = s.group_filter.replace("{dn}", &ldap_escape(entry.dn.as_str())).replace("{username}", &ldap_escape(username));
            let (found, _) = ldap.with_timeout(TIMEOUT).search(base, Scope::Subtree, &filter, vec![s.group_name_attr.as_str()]).await?.success()?;
            for g in found {
                if let Some(name) = first(&SearchEntry::construct(g), &s.group_name_attr) {
                    groups.insert(name);
                }
            }
        }
        Ok(Found { subject, username: name, groups })
    }
    .await;
    ldap.unbind().await.ok();
    result
}

/// Connect, bind with the service account and read the user base: what "test" reports.
pub async fn probe(s: &LdapSettings, service_password: Option<&str>) -> Result<(), String> {
    let err = |f: Failure| match f {
        Failure::Denied => "denied".to_string(),
        Failure::Directory(e) => e,
    };
    let mut ldap = connect(s).await.map_err(err)?;
    service_bind(&mut ldap, s, service_password).await.map_err(err)?;
    let r = ldap.with_timeout(TIMEOUT).search(&s.user_base, Scope::Base, "(objectClass=*)", vec!["1.1"]).await.map_err(|e| e.to_string())?.success().map_err(|e| format!("user_base: {e}"));
    ldap.unbind().await.ok();
    r.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(url: &str, start_tls: bool) -> LdapSettings {
        serde_json::from_value(serde_json::json!({ "url": url, "start_tls": start_tls, "user_base": "ou=people,dc=example,dc=com" })).unwrap()
    }

    #[test]
    fn plain_ldap_needs_start_tls_outside_development() {
        assert!(check(&settings("ldaps://dc.example.com", false), false).is_ok());
        assert!(check(&settings("ldap://dc.example.com", true), false).is_ok());
        assert!(check(&settings("ldap://dc.example.com", false), false).is_err());
        assert!(check(&settings("ldap://dc.example.com", false), true).is_ok());
        assert!(check(&settings("https://dc.example.com", false), true).is_err());
    }

    #[test]
    fn filters_and_attributes_are_checked() {
        let mut s = settings("ldaps://dc.example.com", false);
        s.user_filter = "(uid=admin)".into();
        assert!(check(&s, false).is_err(), "a filter without {{username}} logs everyone in as one entry");
        let mut s = settings("ldaps://dc.example.com", false);
        s.id_attr = "objectGUID)(x=*".into();
        assert!(check(&s, false).is_err());
        s.id_attr = "objectGUID".into();
        s.ca_pem = Some("not a certificate".into());
        assert!(check(&s, false).is_err());
    }

    #[tokio::test]
    async fn an_empty_password_is_refused_before_connecting() {
        // The URL is unreachable on purpose: the refusal must come first.
        let s = settings("ldaps://192.168.255.1:1", false);
        assert!(matches!(login(&s, None, "alice", "").await, Err(Failure::Denied)));
        assert!(matches!(login(&s, None, "a\u{0}b", "pw").await, Err(Failure::Denied)));
    }
}
