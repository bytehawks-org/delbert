//! Compact JWS (EdDSA / Ed25519) over a JCS payload.
//!
//! `BASE64URL(header) "." BASE64URL(payload) "." BASE64URL(signature)`
//!
//! Verification order matters: algorithm and key are checked, then the
//! signature, and only then is the payload parsed.

use std::collections::HashMap;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use serde_json::{Value, json};

use crate::{
    EffectivePolicy, SCHEMA,
    canonical::{self, CanonError},
};

/// A new Ed25519 key from the randomness of the operating system.
pub fn new_signing_key() -> SigningKey {
    use rand_core::{OsRng, RngCore};
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed)
}

const TYP: &str = "delbert-policy+json";
/// Tolerated clock difference between Core and agent.
const SKEW_SECS: i64 = 300;

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("malformed token")]
    Malformed,
    #[error("unsupported header (alg must be EdDSA, typ {TYP})")]
    Header,
    #[error("unknown signing key '{0}'")]
    UnknownKey(String),
    #[error("bad signature")]
    Signature,
    #[error("payload is not canonical JCS")]
    NotCanonical,
    #[error("invalid payload: {0}")]
    Payload(String),
    #[error("policy is for tenant '{0}' / agent '{1}', not for this agent")]
    WrongTarget(String, String),
    #[error("policy expired or not yet valid")]
    Time,
    #[error("rollback: version {got} is older than the last applied {last}")]
    Rollback { got: u64, last: u64 },
    #[error("invalid resources: {0}")]
    Resources(String),
}

/// Remove `null`s so the payload only carries what is set.
fn strip_nulls(v: &mut Value) {
    match v {
        Value::Object(m) => {
            m.retain(|_, x| !x.is_null());
            m.values_mut().for_each(strip_nulls);
        }
        Value::Array(a) => a.iter_mut().for_each(strip_nulls),
        _ => {}
    }
}

/// The `kid` in a token's header, without trusting anything else in it.
pub fn token_kid(token: &str) -> Option<String> {
    let header = token.trim().split('.').next()?;
    let v: Value = serde_json::from_slice(&B64.decode(header).ok()?).ok()?;
    v["kid"].as_str().map(str::to_owned)
}

/// The `issued_at` claim of a token, read **before** verification and only to choose the instant
/// a verification is judged at (the agent's last known good policy is checked as of its own issue
/// time). Never trust it for anything else: verify the token.
pub fn token_issued_at(token: &str) -> Option<i64> {
    let payload = token.trim().split('.').nth(1)?;
    let v: Value = serde_json::from_slice(&B64.decode(payload).ok()?).ok()?;
    v["issued_at"].as_i64()
}

pub struct Signer {
    key: SigningKey,
    kid: String,
}

impl Signer {
    pub fn new(key: SigningKey, kid: impl Into<String>) -> Self {
        Signer { key, kid: kid.into() }
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Public key as expected in a trusted-keys file (base64url, no padding).
    pub fn public_key_b64(&self) -> String {
        B64.encode(self.key.verifying_key().to_bytes())
    }

    /// Detached Ed25519 signature (base64url) over `domain || 0x00 || message`.
    ///
    /// The domain string keeps a signature made for one purpose (for example an audit
    /// anchor) from being accepted for another (a policy), even with the same key.
    pub fn sign_detached(&self, domain: &str, message: &[u8]) -> String {
        B64.encode(self.key.sign(&domain_separated(domain, message)).to_bytes())
    }

    pub fn sign(&self, policy: &EffectivePolicy) -> Result<String, CanonError> {
        let header = canonical::to_vec(&json!({"alg": "EdDSA", "kid": self.kid, "typ": TYP}))?;
        let mut payload = serde_json::to_value(policy).expect("policy serializes");
        strip_nulls(&mut payload);
        let payload = canonical::to_vec(&payload)?;
        let input = format!("{}.{}", B64.encode(header), B64.encode(payload));
        let sig = self.key.sign(input.as_bytes());
        Ok(format!("{input}.{}", B64.encode(sig.to_bytes())))
    }
}

fn domain_separated(domain: &str, message: &[u8]) -> Vec<u8> {
    let mut input = Vec::with_capacity(domain.len() + 1 + message.len());
    input.extend_from_slice(domain.as_bytes());
    input.push(0);
    input.extend_from_slice(message);
    input
}

/// What the agent knows about itself and its history.
pub struct Expect<'a> {
    pub tenant: &'a str,
    pub agent: &'a str,
    /// Current Unix time in seconds.
    pub now: i64,
}

/// Trusted signing keys, anchored on the agent at onboarding.
#[derive(Default)]
pub struct Verifier {
    keys: HashMap<String, VerifyingKey>,
}

impl Verifier {
    pub fn add_key(&mut self, kid: &str, public_b64: &str) -> anyhow::Result<()> {
        let bytes: [u8; 32] = B64
            .decode(public_b64.trim())?
            .try_into()
            .map_err(|_| anyhow::anyhow!("public key must be 32 bytes"))?;
        self.keys.insert(kid.to_owned(), VerifyingKey::from_bytes(&bytes)?);
        Ok(())
    }

    /// Check a signature made by [`Signer::sign_detached`] with the key `kid`.
    pub fn verify_detached(&self, kid: &str, domain: &str, message: &[u8], signature_b64: &str) -> bool {
        let (Some(key), Ok(sig)) = (self.keys.get(kid), B64.decode(signature_b64)) else { return false };
        let Ok(sig) = Signature::from_slice(&sig) else { return false };
        key.verify_strict(&domain_separated(domain, message), &sig).is_ok()
    }

    /// Parse lines of `<kid> <base64 public key>`; blank lines and `#` comments are ignored.
    pub fn from_trusted_keys(text: &str) -> anyhow::Result<Self> {
        let mut v = Verifier::default();
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let (kid, key) = line.split_once(char::is_whitespace).ok_or_else(|| anyhow::anyhow!("bad key line: '{line}'"))?;
            v.add_key(kid, key)?;
        }
        Ok(v)
    }

    /// `last_version` maps a policy name to the highest version already applied
    /// (the name is only known once the payload is authenticated).
    pub fn verify(
        &self,
        token: &str,
        expect: &Expect,
        last_version: impl Fn(&str) -> Option<u64>,
    ) -> Result<EffectivePolicy, VerifyError> {
        let parts: Vec<&str> = token.trim().split('.').collect();
        let [h, p, s] = parts[..] else { return Err(VerifyError::Malformed) };
        let dec = |x: &str| B64.decode(x).map_err(|_| VerifyError::Malformed);

        let header: Value = serde_json::from_slice(&dec(h)?).map_err(|_| VerifyError::Malformed)?;
        if header["alg"] != "EdDSA" || header["typ"] != TYP {
            return Err(VerifyError::Header);
        }
        let kid = header["kid"].as_str().ok_or(VerifyError::Header)?;
        let key = self.keys.get(kid).ok_or_else(|| VerifyError::UnknownKey(kid.to_owned()))?;
        let sig = Signature::from_slice(&dec(s)?).map_err(|_| VerifyError::Malformed)?;
        key.verify_strict(format!("{h}.{p}").as_bytes(), &sig).map_err(|_| VerifyError::Signature)?;

        // Authentic from here on. Be strict anyway: exactly the canonical form.
        let payload = dec(p)?;
        let value: Value = serde_json::from_slice(&payload).map_err(|e| VerifyError::Payload(e.to_string()))?;
        if canonical::to_vec(&value).map_err(|e| VerifyError::Payload(e.to_string()))? != payload {
            return Err(VerifyError::NotCanonical);
        }
        let policy: EffectivePolicy = serde_json::from_value(value).map_err(|e| VerifyError::Payload(e.to_string()))?;

        if policy.schema != SCHEMA {
            return Err(VerifyError::Payload(format!("unsupported schema '{}'", policy.schema)));
        }
        if policy.tenant != expect.tenant || policy.agent != expect.agent {
            return Err(VerifyError::WrongTarget(policy.tenant, policy.agent));
        }
        if policy.expires_at <= policy.issued_at || expect.now + SKEW_SECS < policy.issued_at || expect.now >= policy.expires_at {
            return Err(VerifyError::Time);
        }
        // Same version again is fine (periodic pull); older is a rollback.
        if let Some(last) = last_version(&policy.name).filter(|l| policy.version < *l) {
            return Err(VerifyError::Rollback { got: policy.version, last });
        }
        delbert_policy::validate_resources(&policy.resources).map_err(|e| {
            VerifyError::Resources(e.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "))
        })?;
        Ok(policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> EffectivePolicy {
        let yaml = "apiVersion: delbert/v1\nkind: Policy\nmetadata: { name: p, tenant: t1 }\nspec:\n  resources:\n    - id: a\n      file: { path: /etc/a, mode: \"0644\" }\n";
        EffectivePolicy {
            schema: SCHEMA.into(),
            tenant: "t1".into(),
            agent: "agent-1".into(),
            name: "p".into(),
            version: 5,
            issued_at: 1_000,
            expires_at: 2_000,
            vars: Default::default(),
            artifacts: Default::default(),
            secrets: Default::default(),
            resources: delbert_policy::from_yaml(yaml).unwrap().spec.resources,
            trust: None,
            force: None,
        }
    }

    fn setup() -> (Signer, Verifier) {
        let key = new_signing_key();
        let mut v = Verifier::default();
        v.add_key("k1", &B64.encode(key.verifying_key().to_bytes())).unwrap();
        (Signer::new(key, "k1"), v)
    }

    fn expect(now: i64) -> Expect<'static> {
        Expect { tenant: "t1", agent: "agent-1", now }
    }

    #[test]
    fn round_trip() {
        let (s, v) = setup();
        let token = s.sign(&policy()).unwrap();
        assert_eq!(v.verify(&token, &expect(1_500), |_| Some(5)).unwrap(), policy());
    }

    #[test]
    fn tampered_payload_is_rejected() {
        let (s, v) = setup();
        let token = s.sign(&policy()).unwrap();
        let parts: Vec<&str> = token.split('.').collect();
        let evil = String::from_utf8(B64.decode(parts[1]).unwrap()).unwrap().replace("/etc/a", "/etc/b");
        let forged = format!("{}.{}.{}", parts[0], B64.encode(evil), parts[2]);
        assert!(matches!(v.verify(&forged, &expect(1_500), |_| None), Err(VerifyError::Signature)));
    }

    #[test]
    fn wrong_key_unknown_kid_and_alg_none_are_rejected() {
        let (s, _) = setup();
        let (_, other) = setup();
        let token = s.sign(&policy()).unwrap();
        assert!(matches!(other.verify(&token, &expect(1_500), |_| None), Err(VerifyError::Signature)));

        let parts: Vec<&str> = token.split('.').collect();
        let none = B64.encode(br#"{"alg":"none","kid":"k1","typ":"delbert-policy+json"}"#);
        let forged = format!("{none}.{}.", parts[1]);
        assert!(matches!(other.verify(&forged, &expect(1_500), |_| None), Err(VerifyError::Header)));

        let unknown = Signer::new(new_signing_key(), "other").sign(&policy()).unwrap();
        assert!(matches!(other.verify(&unknown, &expect(1_500), |_| None), Err(VerifyError::UnknownKey(_))));
    }

    #[test]
    fn expiry_target_and_rollback_are_enforced() {
        let (s, v) = setup();
        let token = s.sign(&policy()).unwrap();
        assert!(matches!(v.verify(&token, &expect(2_000), |_| None), Err(VerifyError::Time)));
        assert!(matches!(v.verify(&token, &expect(100), |_| None), Err(VerifyError::Time)));
        assert!(matches!(v.verify(&token, &expect(1_500), |_| Some(6)), Err(VerifyError::Rollback { got: 5, last: 6 })));
        let other_agent = Expect { agent: "agent-2", ..expect(1_500) };
        assert!(matches!(v.verify(&token, &other_agent, |_| None), Err(VerifyError::WrongTarget(..))));
    }

    #[test]
    fn invalid_resources_are_rejected_even_when_signed() {
        let (s, v) = setup();
        let mut p = policy();
        p.resources.push(p.resources[0].clone()); // duplicate id and path
        let token = s.sign(&p).unwrap();
        assert!(matches!(v.verify(&token, &expect(1_500), |_| None), Err(VerifyError::Resources(_))));
    }

    #[test]
    fn trusted_keys_file_is_parsed() {
        let key = new_signing_key();
        let line = format!("# comment\n\nk1 {}\n", B64.encode(key.verifying_key().to_bytes()));
        let v = Verifier::from_trusted_keys(&line).unwrap();
        let token = Signer::new(key, "k1").sign(&policy()).unwrap();
        assert!(v.verify(&token, &expect(1_500), |_| None).is_ok());
    }

    /// The whole rotation, as an agent lives it: learn the new key from a policy signed by the old
    /// one, then accept policies signed by the new one, then forget the old one.
    #[test]
    fn signing_key_rotation_end_to_end() {
        use crate::trust::{self, TrustUpdate, TrustedKey};
        let (k1, k2) = (new_signing_key(), new_signing_key());
        let pubkey = |k: &SigningKey| B64.encode(k.verifying_key().to_bytes());
        let (s1, s2) = (Signer::new(k1.clone(), "k1"), Signer::new(k2.clone(), "k2"));
        let mut file = format!("k1 {}\n", pubkey(&k1));
        let expect = Expect { tenant: "t1", agent: "agent-1", now: 1_500 };
        let check = |file: &str, token: &str| Verifier::from_trusted_keys(file).unwrap().verify(token, &expect, |_| None);

        // Before the rotation k2 is unknown.
        let plain = s2.sign(&policy()).unwrap();
        assert!(matches!(check(&file, &plain), Err(VerifyError::UnknownKey(_))));

        // Step 1: k1 signs a policy announcing k2; the agent verifies it and learns k2.
        let mut announce = policy();
        announce.trust = Some(TrustUpdate { add: vec![TrustedKey { kid: "k2".into(), public_key: pubkey(&k2) }], remove: vec![] , ..Default::default() });
        let token = s1.sign(&announce).unwrap();
        let verified = check(&file, &token).unwrap();
        file = trust::apply(&file, verified.trust.as_ref().unwrap(), &token_kid(&token).unwrap()).unwrap().unwrap();
        assert_eq!(trust::kids(&file), ["k1", "k2"]);

        // Step 2: policies signed by k2 are now accepted; step 3: k2 retires k1.
        assert!(check(&file, &plain).is_ok());
        let mut retire = policy();
        retire.trust = Some(TrustUpdate { add: vec![], remove: vec!["k1".into()] , ..Default::default() });
        let token = s2.sign(&retire).unwrap();
        let verified = check(&file, &token).unwrap();
        file = trust::apply(&file, verified.trust.as_ref().unwrap(), &token_kid(&token).unwrap()).unwrap().unwrap();
        assert_eq!(trust::kids(&file), ["k2"]);
        assert!(matches!(check(&file, &s1.sign(&policy()).unwrap()), Err(VerifyError::UnknownKey(_))), "the retired key no longer works");

        // An update inside a policy signed by an untrusted key never gets that far: the signature fails first.
        let rogue = Signer::new(new_signing_key(), "k2");
        assert!(matches!(check(&file, &rogue.sign(&announce).unwrap()), Err(VerifyError::Signature)));
    }
    #[test]
    fn issue_time_can_be_read_from_any_token_before_verifying_it() {
        let signer = Signer::new(new_signing_key(), "k1");
        // Different contents give payloads of every length modulo 4 and with '-' and '_' in
        // them: the encoding is base64url without padding, not the standard alphabet.
        for (i, name) in ["p", "pp", "ppp", "p\u{3ff}~\u{3fe}?"].into_iter().enumerate() {
            let mut p = policy();
            p.name = name.into();
            p.issued_at = 1_794_722_890 + i as i64;
            let token = signer.sign(&p).unwrap();
            assert_eq!(token_issued_at(&token), Some(p.issued_at), "{name}");
        }
        assert_eq!(token_issued_at("not a token"), None);
        assert_eq!(token_issued_at("a.b.c"), None);
    }
}
