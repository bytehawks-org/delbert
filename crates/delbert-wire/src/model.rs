//! The signed payload: what one agent must enforce.

use std::collections::BTreeMap;

use delbert_policy::Resource;

use crate::trust::TrustUpdate;
use serde::{Deserialize, Serialize};

/// Value of [`EffectivePolicy::schema`].
pub const SCHEMA: &str = "delbert-effective/v1";

/// An artifact pinned by content: agents download it and refuse anything else.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRef {
    /// Lowercase hex SHA-256.
    pub sha256: String,
    pub size: u64,
}

/// Output of the Core's compilation step for a single endpoint: variables,
/// artifacts and conflicts are already resolved. Agents never see YAML.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectivePolicy {
    pub schema: String,
    pub tenant: String,
    /// Identity of the only agent allowed to apply this policy.
    pub agent: String,
    pub name: String,
    /// Monotonic per (agent, name): agents refuse older versions (anti-rollback).
    pub version: u64,
    /// Unix seconds.
    pub issued_at: i64,
    /// Unix seconds; the agent refuses the policy afterwards.
    pub expires_at: i64,
    /// Variables available to templates (integers, strings, booleans, arrays, objects).
    #[serde(default)]
    pub vars: BTreeMap<String, serde_json::Value>,
    /// `artifact://<name>` references used by the resources, pinned by SHA-256.
    #[serde(default)]
    pub artifacts: BTreeMap<String, ArtifactRef>,
    /// Secret values encrypted (age) to this agent's key, base64 encoded.
    #[serde(default)]
    pub secrets: BTreeMap<String, String>,
    pub resources: Vec<Resource>,
    /// Signing-key rotation: keys to learn or forget (docs/ROTATION.md). Only honoured because the
    /// whole payload is signed by a key the agent already trusts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<TrustUpdate>,
    /// An operator's decision to apply a version again after the agent rolled it back
    /// (docs/REMEDIATION.md). Honoured once per `id`, only because the payload is signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub force: Option<Force>,
    /// ACME issuers named by `certificate` resources, by name (docs/CERTIFICATES.md).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub acme: BTreeMap<String, AcmeIssuer>,
}

/// An ACME CA as the agent needs it. Delivered only to agents whose policy asks for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcmeIssuer {
    /// Directory URL (`https://`).
    pub directory: String,
    #[serde(default)]
    pub contact: Vec<String>,
    /// Names the agent may request; it checks them again before ordering.
    pub allowed_domains: Vec<String>,
    /// External Account Binding: key id, and the name of the secret (delivered in `secrets`)
    /// holding the base64url HMAC key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eab_kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eab_secret: Option<String>,
    /// CA certificates (PEM) that alone are trusted for the directory's HTTPS: a private ACME CA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
}

/// Release of a quarantined version.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Force {
    /// The quarantined version this releases.
    pub version: u64,
    /// Unique per decision: the agent remembers the last one it obeyed.
    pub id: String,
}
