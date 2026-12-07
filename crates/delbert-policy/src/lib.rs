//! Delbert policy model (draft v0.1, see `docs/POLICY.md`).
//!
//! A policy is declarative YAML. It is parsed into strongly typed structures
//! (unknown keys are errors) and then semantically validated before the Core
//! accepts or distributes it.

mod validate;

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

pub use validate::{ValidationError, clash, managed_paths, split_drive, validate, validate_resources};

/// Only supported value of `apiVersion`.
pub const API_VERSION: &str = "delbert/v1";

/// Errors returned by [`from_yaml`].
#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("invalid YAML: {0}")]
    Yaml(#[from] serde_yaml_ng::Error),
    #[error("YAML too complex: {0}")]
    TooComplex(String),
    #[error("invalid policy: {}", .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "))]
    Invalid(Vec<ValidationError>),
}

/// Instructions one template rendering or `when` evaluation may execute.
///
/// MiniJinja has no limit of its own: `{% for a in range(100000) %}{% for b in range(100000) %}`
/// ran for ever (measured), which would freeze the Core's render preview and, worse, an agent
/// applying the policy on a managed host (docs/SECURITY-REVIEW.md F-12). A real template uses a
/// few thousand instructions; this ceiling is hit in well under a second.
pub const TEMPLATE_FUEL: u64 = 5_000_000;

/// The one way templates and `when` expressions are evaluated everywhere (Core preview, agent):
/// undefined variables are errors and the work is bounded by [`TEMPLATE_FUEL`].
pub fn template_env() -> minijinja::Environment<'static> {
    let mut env = minijinja::Environment::new();
    env.set_undefined_behavior(minijinja::UndefinedBehavior::Strict);
    env.set_fuel(Some(TEMPLATE_FUEL));
    env
}

/// Most `[` and `{` characters a YAML document may contain.
///
/// The YAML parser (libyaml) takes time **quadratic** in the nesting of flow collections: measured,
/// 80 KB of `[` kept a core busy for 15 s and 320 KB of `{a: ` for 37 s, so a request body of a few
/// MiB could stall a Core worker for minutes (docs/SECURITY-REVIEW.md F-10). Nesting needs one
/// bracket per level, so bounding their number bounds the work (about 10 ms at the limit). Real
/// policies, variables and tenant files have a handful; large inline text belongs in an artifact.
pub const MAX_FLOW_BRACKETS: usize = 2_000;

/// Refuse, before parsing, a document that could make the parser slow. Applied by [`from_yaml`] and
/// [`parse_yaml`]; call it yourself before any other `serde_yaml_ng` parse of untrusted text.
pub fn guard_yaml(input: &str) -> Result<(), PolicyError> {
    let brackets = input.bytes().filter(|b| matches!(b, b'[' | b'{')).count();
    if brackets > MAX_FLOW_BRACKETS {
        return Err(PolicyError::TooComplex(format!("{brackets} '[' or '{{' characters, at most {MAX_FLOW_BRACKETS} are accepted (move large inline text to an artifact)")));
    }
    Ok(())
}

/// Parse untrusted YAML into `T` after [`guard_yaml`].
pub fn parse_yaml<T: serde::de::DeserializeOwned>(input: &str) -> Result<T, PolicyError> {
    guard_yaml(input)?;
    Ok(serde_yaml_ng::from_str(input)?)
}

/// Parse and validate a policy. Nothing invalid is ever returned.
pub fn from_yaml(input: &str) -> Result<Policy, PolicyError> {
    let policy: Policy = parse_yaml(input)?;
    validate(&policy).map_err(PolicyError::Invalid)?;
    Ok(policy)
}

/// JSON Schema of the policy format (used by the UI editor and the API docs).
pub fn json_schema() -> schemars::schema::RootSchema {
    schemars::schema_for!(Policy)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Policy {
    pub api_version: String,
    pub kind: Kind,
    pub metadata: Metadata,
    pub spec: Spec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum Kind {
    Policy,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    pub name: String,
    pub tenant: String,
    /// Monotonic version, assigned (and signed) by the Core.
    #[serde(default)]
    pub version: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Spec {
    #[serde(default)]
    pub target: Target,
    #[serde(default)]
    pub vars: BTreeMap<String, serde_json::Value>,
    /// Names of tenant secrets this policy needs on the agent. Values never appear in
    /// policies: they live in the Core's secret store and reach the agent encrypted.
    #[serde(default)]
    pub secrets: Vec<String>,
    /// Used by the `priority` conflict strategy; higher wins. Default 0.
    #[serde(default)]
    pub priority: Option<i64>,
    /// How the Core resolves this policy's conflicts with other policies, instead of the tenant's
    /// default chain (docs/POLICY.md "Conflicts").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict: Option<ConflictSettings>,
    pub resources: Vec<Resource>,
}

/// A strategy of the conflict chain (docs/POLICY.md "Conflicts"). `error` is always the implicit
/// last resort.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ConflictStrategy {
    /// Neither side is applied.
    Error,
    /// The higher priority wins (the resource's own, else the policy's); ties fall through.
    Priority,
    /// The more specific target wins: a policy naming the agent, over one reaching it through a
    /// group, over one for the whole tenant; ties fall through.
    Specificity,
}

/// Conflict settings of a policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConflictSettings {
    /// The chain, tried in order (for example `[specificity, priority, error]`).
    pub strategy: Vec<ConflictStrategy>,
}

/// Conflict settings of one resource: they come before the policy's.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResourceConflict {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strategy: Option<Vec<ConflictStrategy>>,
    /// Priority of this resource for the `priority` strategy, instead of the policy's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<i64>,
}

/// Who receives the policy.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Target {
    /// Agents in any of these groups. With `agents` empty too: every agent of the tenant.
    #[serde(default)]
    pub groups: Vec<String>,
    /// Agents with these names (a policy for one host).
    #[serde(default)]
    pub agents: Vec<String>,
    /// Restricted expression over `facts` and `vars`.
    #[serde(default)]
    pub when: Option<String>,
}

/// One desired-state item: common fields plus exactly one verb.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Resource {
    pub id: String,
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// Handlers triggered when this resource changes something.
    #[serde(default)]
    pub notify: Vec<String>,
    /// A handler runs only when notified.
    #[serde(default)]
    pub handler: bool,
    /// When a later policy version no longer declares this file, link or directory, the agent
    /// removes it (only what it applied itself, after a clean cycle). `true` keeps it. For `file`
    /// (file, link, directory), `copy`, `template`, `get_url`, `cron` (the job's file) and
    /// `sysctl` (the boot file), `block_in_file` (the block and its markers) and `mount` (unmounted, its
    /// fstab line removed).
    #[serde(default)]
    pub keep_if_absent_in_policy: bool,
    /// What to do when this (service) resource fails or does not come up after a policy update
    /// (docs/REMEDIATION.md). Absent: nothing is verified and nothing is undone.
    #[serde(default)]
    pub remediation: Option<Remediation>,
    /// Condition evaluated by the agent on its own host: a MiniJinja expression over `facts` and
    /// `vars` (`facts.os_family == 'debian'`). False: the resource does not apply there. An
    /// expression that cannot be evaluated (undefined name) fails the resource: never applied by guess.
    #[serde(default)]
    pub when: Option<String>,
    /// How the Core resolves a conflict of this resource with another policy (it never reaches the
    /// agent: the Core removes it from the compiled policy).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conflict: Option<ResourceConflict>,

    // Verbs: exactly one must be set (checked by `validate`).
    #[serde(default)]
    pub file: Option<FileSpec>,
    #[serde(default)]
    pub copy: Option<CopySpec>,
    #[serde(default)]
    pub template: Option<TemplateSpec>,
    #[serde(default)]
    pub line_in_file: Option<LineInFileSpec>,
    #[serde(default)]
    pub package: Option<PackageSpec>,
    #[serde(default)]
    pub service: Option<ServiceSpec>,
    #[serde(default)]
    pub container: Option<ContainerSpec>,
    #[serde(default)]
    pub block_in_file: Option<BlockInFileSpec>,
    #[serde(default)]
    pub user: Option<UserSpec>,
    #[serde(default)]
    pub group: Option<GroupSpec>,
    #[serde(default)]
    pub cron: Option<CronSpec>,
    #[serde(default)]
    pub sysctl: Option<SysctlSpec>,
    #[serde(default)]
    pub get_url: Option<GetUrlSpec>,
    #[serde(default)]
    pub mount: Option<MountSpec>,
    #[serde(default)]
    pub command: Option<CommandSpec>,
    #[serde(default)]
    pub tls_watch: Option<TlsWatchSpec>,
    #[serde(default)]
    pub certificate: Option<CertificateSpec>,
}

impl Resource {
    /// Names of the verbs set on this resource.
    pub fn verbs(&self) -> Vec<&'static str> {
        [
            ("file", self.file.is_some()),
            ("copy", self.copy.is_some()),
            ("template", self.template.is_some()),
            ("line_in_file", self.line_in_file.is_some()),
            ("package", self.package.is_some()),
            ("service", self.service.is_some()),
            ("container", self.container.is_some()),
            ("block_in_file", self.block_in_file.is_some()),
            ("user", self.user.is_some()),
            ("group", self.group.is_some()),
            ("cron", self.cron.is_some()),
            ("sysctl", self.sysctl.is_some()),
            ("get_url", self.get_url.is_some()),
            ("mount", self.mount.is_some()),
            ("command", self.command.is_some()),
            ("tls_watch", self.tls_watch.is_some()),
            ("certificate", self.certificate.is_some()),
        ]
        .into_iter()
        .filter_map(|(name, set)| set.then_some(name))
        .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum FileState {
    #[default]
    File,
    Directory,
    Link,
    Absent,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FileSpec {
    pub path: String,
    #[serde(default)]
    pub state: FileState,
    pub owner: Option<String>,
    pub group: Option<String>,
    /// Octal string, e.g. "0644".
    pub mode: Option<String>,
    /// Link target (state: link).
    pub target: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CopySpec {
    /// `artifact://<name>`; the signed policy pins its SHA-256.
    pub src: Option<String>,
    /// Inline content (alternative to `src`).
    pub content: Option<String>,
    /// A tenant secret as the whole content (alternative to `src` and `content`): the Core seals
    /// it to the agent; it never appears in diffs or reports.
    pub content_secret: Option<String>,
    /// For a `tls` secret, the part to write: `fullchain` (default: leaf and chain), `cert`
    /// (leaf only), `chain` (without the leaf) or `key`.
    pub content_secret_field: Option<SecretField>,
    pub dest: String,
    pub owner: Option<String>,
    pub group: Option<String>,
    pub mode: Option<String>,
}

/// A part of a `tls` secret (a PEM bundle of a private key and its certificate chain).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SecretField {
    Fullchain,
    Cert,
    Chain,
    Key,
}

/// File rendered on the agent from a MiniJinja template artifact.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TemplateSpec {
    /// `artifact://<name>`.
    pub src: String,
    pub dest: String,
    /// Extra variables, overriding policy `vars`.
    #[serde(default)]
    pub vars: BTreeMap<String, serde_json::Value>,
    pub owner: Option<String>,
    pub group: Option<String>,
    pub mode: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Presence {
    #[default]
    Present,
    Absent,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct LineInFileSpec {
    pub path: String,
    pub line: String,
    /// Replaces the first matching line instead of appending.
    pub regexp: Option<String>,
    #[serde(default)]
    pub state: Presence,
    pub insert_after: Option<String>,
    pub insert_before: Option<String>,
}

/// A block of lines kept between two marker lines, so it can be found again, replaced and
/// removed without touching the rest of the file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BlockInFileSpec {
    pub path: String,
    /// The lines between the markers (required unless `state: absent`).
    #[serde(default)]
    pub block: String,
    /// Marker line; `{mark}` becomes `BEGIN` and `END`. Give each block of one file its own
    /// marker. Default: `# {mark} DELBERT MANAGED BLOCK`.
    #[serde(default)]
    pub marker: Option<String>,
    #[serde(default)]
    pub state: Presence,
}

impl BlockInFileSpec {
    pub const DEFAULT_MARKER: &'static str = "# {mark} DELBERT MANAGED BLOCK";

    /// The marker template in use.
    pub fn marker(&self) -> &str {
        self.marker.as_deref().unwrap_or(Self::DEFAULT_MARKER)
    }
}

/// A local group (`/etc/group`; directory services are not touched).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GroupSpec {
    pub name: String,
    #[serde(default)]
    pub state: Presence,
    #[serde(default)]
    pub gid: Option<u32>,
    /// Create it as a system group (only when it is created).
    #[serde(default)]
    pub system: bool,
}

/// A local user (`/etc/passwd`; directory services are not touched). No password is ever set:
/// the account is created locked, access comes from keys delivered with `copy`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct UserSpec {
    pub name: String,
    #[serde(default)]
    pub state: Presence,
    #[serde(default)]
    pub uid: Option<u32>,
    /// Primary group (must exist: declare it with `group` and `depends_on`).
    #[serde(default)]
    pub group: Option<String>,
    /// Supplementary groups the user must be a member of. Additive: memberships that are not
    /// listed are left alone.
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub shell: Option<String>,
    #[serde(default)]
    pub home: Option<String>,
    /// The GECOS field (full name).
    #[serde(default)]
    pub comment: Option<String>,
    /// Create it as a system account (only when it is created).
    #[serde(default)]
    pub system: bool,
    /// Create the home directory when the user is created (default: no).
    #[serde(default)]
    pub create_home: bool,
}

/// A scheduled job: one file in `/etc/cron.d`, run as `user`. The command is an argv (quoted
/// for cron, no shell syntax), and its executable must be on the agent's **local** allow-list:
/// without one the agent refuses every cron resource (docs/POLICY.md "Scheduled jobs").
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CronSpec {
    /// Name of the job: the file is `/etc/cron.d/<name>`.
    pub name: String,
    #[serde(default)]
    pub state: Presence,
    /// Five cron fields (`"30 2 * * 1-5"`) or `@hourly`, `@daily`, `@weekly`, `@monthly`,
    /// `@yearly`, `@reboot`. Required unless `state: absent`.
    #[serde(default)]
    pub schedule: Option<String>,
    /// Account the job runs as (default `root`).
    #[serde(default)]
    pub user: Option<String>,
    /// Executable (absolute path) and its arguments. Required unless `state: absent`.
    #[serde(default)]
    pub command: Vec<String>,
    /// Variables set for the job, from a closed list: `MAILTO`, `MAILFROM`, `CRON_TZ`, `TZ`,
    /// `LANG`, `LC_ALL`, `RANDOM_DELAY` (not `SHELL` or `PATH`: they would choose what runs).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

/// A kernel parameter: set now (`/proc/sys`) and, unless `persist: false`, at every boot
/// (`/etc/sysctl.d/90-delbert-<key>.conf`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SysctlSpec {
    /// Dotted name, e.g. `net.ipv4.ip_forward`.
    pub key: String,
    pub value: String,
    #[serde(default = "SysctlSpec::default_persist")]
    pub persist: bool,
}

impl SysctlSpec {
    fn default_persist() -> bool {
        true
    }
}

/// A file downloaded by the agent. The content is pinned: what does not hash to `sha256` is
/// never written. Prefer an artifact (`copy`) when the Core can hold the file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GetUrlSpec {
    /// `https://` (or `http://`: the hash protects the content, not its confidentiality).
    pub url: String,
    pub dest: String,
    /// SHA-256 of the file, 64 hexadecimal digits. Mandatory.
    pub sha256: String,
    pub owner: Option<String>,
    pub group: Option<String>,
    pub mode: Option<String>,
}

/// Certificates the agent reads and reports to the Core's inventory (docs/CERTIFICATES.md, mode
/// C: certbot and other tools). Read-only: it never changes or runs anything. The resource is
/// not compliant (drift, not a failure) while a certificate is missing, unreadable, expired or
/// expires within `warn_before`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TlsWatchSpec {
    /// Certificate files (PEM or DER; the first certificate of a PEM file is the one judged).
    pub paths: Vec<String>,
    /// How long before expiry the resource turns non-compliant: `<n>d` or `<n>h`. Default `21d`.
    #[serde(default)]
    pub warn_before: Option<String>,
}

impl TlsWatchSpec {
    /// Default of `warn_before`.
    pub const DEFAULT_WARN: &'static str = "21d";

    /// `warn_before` in seconds (the default when absent); `None` when it is not a valid duration.
    pub fn warn_seconds(&self) -> Option<i64> {
        parse_duration(self.warn_before.as_deref().unwrap_or(Self::DEFAULT_WARN))
    }
}

/// Key algorithm of a certificate requested by the agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum KeyType {
    #[default]
    EcdsaP256,
    EcdsaP384,
}

/// HTTP-01 challenge: exactly one of `webroot` (a directory a web server already serves as
/// `/.well-known/acme-challenge/`) or `port` (the agent answers itself, only while the order lasts).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Http01 {
    pub webroot: Option<String>,
    pub port: Option<u16>,
}

/// DNS-01 challenge (`dns01: {}`): the TXT records go through the issuer's DNS settings (RFC 2136
/// or acme-dns); the host needs no inbound port. The only way to wildcard names.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Dns01 {}

/// A certificate the agent obtains and renews itself from an ACME CA (docs/CERTIFICATES.md,
/// mode A). The private key is made on the host and never leaves it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CertificateSpec {
    /// Name of an ACME issuer of the tenant; its `allowed_domains` bound `domains`.
    pub issuer: String,
    /// DNS names, the first one is the subject. Wildcards (`*.example.com`) with DNS-01 only.
    pub domains: Vec<String>,
    #[serde(default)]
    pub key_type: KeyType,
    /// Exactly one of `http01` and `dns01`.
    #[serde(default)]
    pub http01: Option<Http01>,
    #[serde(default)]
    pub dns01: Option<Dns01>,
    /// Certificate chain (leaf first), mode 0644.
    pub cert_path: String,
    /// Private key (PKCS#8 PEM), written before the certificate; `mode` (default 0600).
    pub key_path: String,
    pub owner: Option<String>,
    pub group: Option<String>,
    pub mode: Option<String>,
    /// Renew when the certificate expires within this window: `<n>d` or `<n>h`. Default `30d`.
    #[serde(default)]
    pub renew_before: Option<String>,
}

impl CertificateSpec {
    pub const DEFAULT_RENEW: &'static str = "30d";

    pub fn renew_seconds(&self) -> Option<i64> {
        parse_duration(self.renew_before.as_deref().unwrap_or(Self::DEFAULT_RENEW))
    }
}

/// Is `domain` inside the delegation of an issuer? An entry is a name (that name only) or
/// `*.<zone>` (every name below the zone, at any depth, not the zone itself). Case is ignored.
pub fn domain_allowed(domain: &str, allowed: &[String]) -> bool {
    let d = domain.to_ascii_lowercase();
    allowed.iter().any(|a| {
        let a = a.to_ascii_lowercase();
        match a.strip_prefix("*.") {
            Some(zone) => d.len() > zone.len() + 1 && d.ends_with(zone) && d.as_bytes()[d.len() - zone.len() - 1] == b'.',
            None => d == a,
        }
    })
}

/// A DNS name a certificate may carry: labels of letters, digits and hyphens, at most 253 bytes;
/// `wildcard` allows a leading `*.`.
pub fn valid_dns_name(name: &str, wildcard: bool) -> bool {
    let name = if wildcard { name.strip_prefix("*.").unwrap_or(name) } else { name };
    !name.is_empty()
        && name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

/// A duration written `<n>d` (days) or `<n>h` (hours), at most 400 days, in seconds.
pub fn parse_duration(s: &str) -> Option<i64> {
    let (n, unit) = s.split_at(s.len().checked_sub(1)?);
    if n.is_empty() || n.len() > 5 || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: i64 = n.parse().ok()?;
    let seconds = match unit {
        "d" => n * 86_400,
        "h" => n * 3_600,
        _ => return None,
    };
    (seconds <= 400 * 86_400).then_some(seconds)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum MountState {
    /// In `/etc/fstab` and mounted (default).
    #[default]
    Mounted,
    /// In `/etc/fstab`; whether it is mounted now is left alone.
    Present,
    /// In `/etc/fstab`, not mounted.
    Unmounted,
    /// Not mounted and not in `/etc/fstab`.
    Absent,
}

/// A filesystem mounted at `path`: its `/etc/fstab` line and whether it is mounted now.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MountSpec {
    /// Mount point (must exist: declare it with `file` and `depends_on`).
    pub path: String,
    /// Device, `UUID=...`, `LABEL=...`, `server:/export`, `tmpfs`... Required unless `state: absent`.
    #[serde(default)]
    pub src: Option<String>,
    /// `ext4`, `xfs`, `nfs`, `tmpfs`... Required unless `state: absent`.
    #[serde(default)]
    pub fstype: Option<String>,
    /// Mount options (default `defaults`).
    #[serde(default)]
    pub opts: Option<String>,
    #[serde(default)]
    pub state: MountState,
    /// Fifth and sixth fstab fields (default 0 and 0).
    #[serde(default)]
    pub dump: u8,
    #[serde(default)]
    pub passno: u8,
}

/// The one verb that runs a program chosen by the policy (docs/POLICY.md "Commands").
/// The agent refuses it unless the executable is on its **local** allow-list; there is no shell;
/// a guard decides whether it has to run at all, and must say "no" after a successful run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CommandSpec {
    /// Executable (absolute path) and arguments, passed as they are: no shell, no expansion.
    pub argv: Vec<String>,
    /// Guard: run only while this path does not exist.
    #[serde(default)]
    pub creates: Option<String>,
    /// Guard: run only if this command (an argv, same rules) exits 0. It must not change anything.
    #[serde(default)]
    pub onlyif: Vec<String>,
    /// Guard: run only if this command exits non-zero. It must not change anything.
    #[serde(default)]
    pub unless: Vec<String>,
    /// Account the command (and its guards) run as. Mandatory, `root` included.
    pub user: String,
    /// The command is killed and the resource fails after this long. Mandatory (1 to 3600).
    pub timeout_seconds: u32,
    /// Working directory (default `/`).
    #[serde(default)]
    pub cwd: Option<String>,
    /// Extra environment; the command otherwise sees only `PATH`, `HOME`, `USER` and `LC_ALL=C`.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PackageState {
    #[default]
    Present,
    Absent,
    Latest,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PackageSpec {
    pub name: String,
    #[serde(default)]
    pub state: PackageState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    Started,
    Stopped,
    Restarted,
    Reloaded,
}

/// How a service resource is judged after a change, and what the agent does when it fails.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Remediation {
    /// How to tell it came up. Without it only a failing `systemctl` counts as a failure.
    #[serde(default)]
    pub verify: Option<Verify>,
    #[serde(default)]
    pub on_failure: OnFailure,
    /// Clean stop before a rollback or a stop (defaults: 30 s, never kill).
    #[serde(default)]
    pub stop: StopSpec,
    /// Clean start after a rollback (default: 60 s).
    #[serde(default)]
    pub start: StartSpec,
}

/// Judged on this host only: the service is active, stays active for `settle_seconds`, and
/// optionally accepts TCP connections on `127.0.0.1:port`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Verify {
    /// It must remain active this long (default 10).
    #[serde(default = "Verify::default_settle")]
    pub settle_seconds: u32,
    /// Give up waiting for it to come up after this long (default 60).
    #[serde(default = "Verify::default_timeout")]
    pub timeout_seconds: u32,
    /// Local TCP port that must accept a connection.
    #[serde(default)]
    pub port: Option<u16>,
}

impl Verify {
    fn default_settle() -> u32 {
        10
    }
    fn default_timeout() -> u32 {
        60
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OnFailure {
    /// Report only (default): what is not declared is not automated.
    #[default]
    None,
    /// Stop the service cleanly and leave the host as it is; the agent becomes inconsistent.
    Stop,
    /// Stop cleanly, re-apply the last known good policy as a whole, start cleanly.
    Rollback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum KillMode {
    /// Wait for the service forever (systemd's own timeout still applies).
    #[default]
    Never,
    /// SIGKILL once `graceful_seconds` have passed.
    AfterTimeout,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StopSpec {
    #[serde(default = "StopSpec::default_graceful")]
    pub graceful_seconds: u32,
    #[serde(default)]
    pub kill: KillMode,
}

impl StopSpec {
    fn default_graceful() -> u32 {
        30
    }
}

impl Default for StopSpec {
    fn default() -> Self {
        StopSpec { graceful_seconds: Self::default_graceful(), kill: KillMode::Never }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StartSpec {
    #[serde(default = "StartSpec::default_timeout")]
    pub timeout_seconds: u32,
}

impl StartSpec {
    fn default_timeout() -> u32 {
        60
    }
}

impl Default for StartSpec {
    fn default() -> Self {
        StartSpec { timeout_seconds: Self::default_timeout() }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceSpec {
    pub name: String,
    pub state: Option<ServiceState>,
    pub enabled: Option<bool>,
}

// --- container -------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ContainerState {
    /// Created and running (default).
    #[default]
    Running,
    /// Created, not running.
    Stopped,
    /// Removed, with its secret files.
    Absent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum RestartPolicy {
    #[serde(rename = "no")]
    No,
    #[serde(rename = "on-failure")]
    OnFailure,
    #[serde(rename = "always")]
    Always,
    #[serde(rename = "unless-stopped")]
    UnlessStopped,
}

impl RestartPolicy {
    pub fn as_arg(self) -> &'static str {
        match self {
            RestartPolicy::No => "no",
            RestartPolicy::OnFailure => "on-failure",
            RestartPolicy::Always => "always",
            RestartPolicy::UnlessStopped => "unless-stopped",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ContainerEngine {
    Podman,
    Docker,
}

/// A secret delivered to the container as a read-only file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SecretMount {
    /// Name of a secret listed in `spec.secrets`.
    pub secret: String,
    /// Absolute path inside the container.
    pub path: String,
    /// Octal mode of the file on the host (default "0400": the container user must be able to read it).
    #[serde(default)]
    pub mode: Option<String>,
}

/// A Podman or Docker container, managed through the engine's command line (an argv, no shell).
/// Nothing privileged can be declared: no `--privileged`, capabilities, devices or host networking.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ContainerSpec {
    pub name: String,
    /// Fully qualified image, a digest is recommended (`registry.example.com/app@sha256:...`).
    /// Required unless `state: absent`. The image is pulled only when the container is created.
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub state: ContainerState,
    /// `[ip:]host_port:container_port[/tcp|udp]`.
    #[serde(default)]
    pub ports: Vec<String>,
    /// `/host/path:/container/path[:ro|rw]`.
    #[serde(default)]
    pub volumes: Vec<String>,
    /// Literal environment variables.
    #[serde(default)]
    pub env: std::collections::BTreeMap<String, String>,
    /// Names of policy variables (`vars`, shared, tenant, group and agent layers) passed as
    /// environment variables of the same name. Variables are not secrets.
    #[serde(default)]
    pub env_from: Vec<String>,
    /// Secrets as read-only files: never environment variables (those show in `inspect`).
    #[serde(default)]
    pub secret_from: Vec<SecretMount>,
    #[serde(default)]
    pub restart: Option<RestartPolicy>,
    /// Arguments after the image: replaces the image's default command (an argv inside the container, no shell).
    #[serde(default)]
    pub command: Vec<String>,
    /// Default: Podman if present, else Docker.
    #[serde(default)]
    pub engine: Option<ContainerEngine>,
}
