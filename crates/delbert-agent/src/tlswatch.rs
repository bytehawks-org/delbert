//! `tls_watch`: read certificate files and report them to the Core's inventory
//! (docs/CERTIFICATES.md, mode C). It never changes or runs anything: a certificate that is
//! missing, unreadable, expired or close to expiry is drift, and stays drift until somebody (or
//! certbot's own timer) replaces the file.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use delbert_policy::TlsWatchSpec;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use x509_parser::prelude::{FromDer, GeneralName, X509Certificate};

use crate::engine::Ctx;
use crate::verbs::{Check, Verb};

/// Largest certificate file read (a chain of a few certificates is a few KiB).
const MAX_FILE: u64 = 256 * 1024;

/// What the inventory learns about one certificate. Never anything secret: a certificate is public.
#[derive(Debug, Clone, PartialEq)]
pub struct CertInfo {
    pub sha256: String,
    pub serial: String,
    pub subject: String,
    pub issuer: String,
    pub sans: Vec<String>,
    pub not_before: i64,
    pub not_after: i64,
}

impl CertInfo {
    fn json(&self) -> Value {
        json!({
            "sha256": self.sha256, "serial": self.serial, "subject": self.subject, "issuer": self.issuer,
            "sans": self.sans, "not_before": self.not_before, "not_after": self.not_after,
        })
    }
}

fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

/// The first certificate of a PEM file, or a DER file.
pub fn parse(bytes: &[u8]) -> Result<CertInfo, String> {
    let der = if bytes.starts_with(b"-----") || bytes.trim_ascii_start().starts_with(b"-----") {
        let pem = x509_parser::pem::Pem::iter_from_buffer(bytes)
            .filter_map(Result::ok)
            .find(|p| p.label == "CERTIFICATE")
            .ok_or("no CERTIFICATE block in the PEM file")?;
        pem.contents
    } else {
        bytes.to_vec()
    };
    let (_, cert) = X509Certificate::from_der(&der).map_err(|e| format!("not a certificate: {e}"))?;
    let sans = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| {
            ext.value
                .general_names
                .iter()
                .filter_map(|n| match n {
                    GeneralName::DNSName(d) => Some((*d).to_string()),
                    GeneralName::IPAddress(ip) => match ip.len() {
                        4 => Some(std::net::Ipv4Addr::from(<[u8; 4]>::try_from(*ip).ok()?).to_string()),
                        16 => Some(std::net::Ipv6Addr::from(<[u8; 16]>::try_from(*ip).ok()?).to_string()),
                        _ => None,
                    },
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(CertInfo {
        sha256: Sha256::digest(&der).iter().map(|b| format!("{b:02x}")).collect(),
        serial: cert.raw_serial_as_string().replace(':', ""),
        subject: cert.subject().to_string(),
        issuer: cert.issuer().to_string(),
        sans,
        not_before: cert.validity().not_before.timestamp(),
        not_after: cert.validity().not_after.timestamp(),
    })
}

fn read(path: &std::path::Path) -> Result<CertInfo, String> {
    let meta = std::fs::metadata(path).map_err(|e| if e.kind() == std::io::ErrorKind::NotFound { "missing".to_string() } else { format!("unreadable: {e}") })?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return Err("not a certificate file".into());
    }
    let bytes = std::fs::read(path).map_err(|e| format!("unreadable: {e}"))?;
    parse(&bytes)
}

/// Drift for one certificate: expired, or expiring within `warn` seconds of `now`.
pub fn judge(info: &CertInfo, warn: i64, now: i64) -> Option<String> {
    let days = |s: i64| s.div_euclid(86_400);
    if info.not_after <= now {
        Some(format!("expired {} days ago", days(now - info.not_after)))
    } else if info.not_after - now <= warn {
        Some(format!("expires in {} days", days(info.not_after - now)))
    } else if info.not_before > now {
        Some("not valid yet".into())
    } else {
        None
    }
}

impl Verb for TlsWatchSpec {
    fn check(&self, ctx: &Ctx) -> Result<Check> {
        let warn = self.warn_seconds().unwrap_or(21 * 86_400);
        let at = now();
        let mut drift = Vec::new();
        let mut seen = Vec::new();
        for p in &self.paths {
            let entry = match read(&ctx.path(p)) {
                Ok(info) => {
                    if let Some(d) = judge(&info, warn, at) {
                        drift.push(format!("{p}: {d}"));
                    }
                    let mut v = info.json();
                    v["path"] = json!(p);
                    v
                }
                Err(e) => {
                    drift.push(format!("{p}: {e}"));
                    json!({ "path": p, "error": e })
                }
            };
            seen.push(entry);
        }
        ctx.certificates.lock().expect("certificates lock").extend(seen);
        Ok(if drift.is_empty() { Check::Compliant } else { Check::Drift(drift) })
    }

    fn apply(&self, _ctx: &Ctx) -> Result<()> {
        Ok(()) // never reached: the engine reports a watch's drift without applying it
    }

    fn is_watch(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{Mode, Status, run};

    fn cert(days_left: i64) -> String {
        let mut params = rcgen::CertificateParams::new(vec!["www.example.com".into(), "192.168.10.5".into()]).unwrap();
        let at = now();
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = time_from(at + days_left * 86_400);
        let key = rcgen::KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().pem()
    }

    fn time_from(unix: i64) -> time::OffsetDateTime {
        time::OffsetDateTime::from_unix_timestamp(unix).unwrap()
    }

    fn policy(paths: &str) -> Vec<delbert_policy::Resource> {
        let yaml = format!("apiVersion: delbert/v1\nkind: Policy\nmetadata: {{ name: t, tenant: example }}\nspec:\n  resources:\n    - id: watch\n      tls_watch: {{ paths: [{paths}], warn_before: 21d }}\n");
        delbert_policy::from_yaml(&yaml).unwrap().spec.resources
    }

    #[test]
    fn certificates_are_reported_and_judged_without_changing_anything() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("etc/ssl")).unwrap();
        std::fs::write(dir.path().join("etc/ssl/good.pem"), cert(90)).unwrap();
        std::fs::write(dir.path().join("etc/ssl/soon.pem"), cert(5)).unwrap();
        std::fs::write(dir.path().join("etc/ssl/junk.pem"), "hello").unwrap();
        let ctx = Ctx::new(dir.path().to_path_buf(), dir.path().join("artifacts"));

        // Only good: compliant, one entry with the names.
        let report = run(&policy("/etc/ssl/good.pem"), &ctx, Mode::Apply);
        assert_eq!(report.resources[0].status, Status::Compliant);
        assert_eq!(report.certificates.len(), 1);
        let c = &report.certificates[0];
        assert_eq!((c["resource"].as_str(), c["path"].as_str()), (Some("watch"), Some("/etc/ssl/good.pem")));
        assert_eq!(c["sans"], json!(["www.example.com", "192.168.10.5"]));
        assert_eq!(c["sha256"].as_str().map(str::len), Some(64));

        // Expiring, unreadable and missing: drift (not a failure), even in apply mode, nothing written.
        let report = run(&policy("/etc/ssl/good.pem, /etc/ssl/soon.pem, /etc/ssl/junk.pem, /etc/ssl/none.pem"), &ctx, Mode::Apply);
        let Status::Drifted(d) = &report.resources[0].status else { panic!("{:?}", report.resources[0].status) };
        assert_eq!(d.len(), 3, "{d:?}");
        assert!(d[0].starts_with("/etc/ssl/soon.pem: expires in 4 days") || d[0].starts_with("/etc/ssl/soon.pem: expires in 5 days"), "{d:?}");
        assert!(d[2].ends_with("missing"));
        assert!(!report.has_failures());
        assert_eq!(report.certificates.len(), 4);
        assert_eq!(report.certificates[3]["error"], "missing");
        assert!(!dir.path().join("etc/ssl/none.pem").exists());
    }

    #[test]
    fn expiry_is_judged_against_the_window() {
        let info = CertInfo { sha256: String::new(), serial: String::new(), subject: String::new(), issuer: String::new(), sans: vec![], not_before: 0, not_after: 100 * 86_400 };
        assert_eq!(judge(&info, 21 * 86_400, 10 * 86_400), None);
        assert_eq!(judge(&info, 21 * 86_400, 90 * 86_400).as_deref(), Some("expires in 10 days"));
        assert_eq!(judge(&info, 21 * 86_400, 103 * 86_400).as_deref(), Some("expired 3 days ago"));
    }
}
