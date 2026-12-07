//! Policy compiler: merges the policies that target one endpoint into a single
//! resource list and resolves conflicts (docs/ABSTRACT.md §3 "Conflitti").
//!
//! Resolution is deterministic and fail-closed: a conflict that no strategy
//! resolves leaves the conflicting resources out (the rest is still applied),
//! together with everything that depends on them.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use delbert_policy::{Resource, clash};
use delbert_wire::ArtifactRef;
use serde::Serialize;
use serde_json::Value;

/// A strategy of the conflict chain; the names are the ones the policy YAML uses.
pub use delbert_policy::ConflictStrategy as Strategy;

/// Parse a comma-separated chain such as `specificity,priority,error`.
pub fn parse_chain(text: &str) -> Result<Vec<Strategy>, String> {
    text.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| match s {
            "error" => Ok(Strategy::Error),
            "priority" => Ok(Strategy::Priority),
            "specificity" => Ok(Strategy::Specificity),
            other => Err(format!("unknown conflict strategy '{other}' (supported: specificity, priority, error)")),
        })
        .collect()
}

/// The chain as text, the inverse of [`parse_chain`].
pub fn chain_text(chain: &[Strategy]) -> String {
    chain.iter().map(|s| name(*s)).collect::<Vec<_>>().join(",")
}

fn name(s: Strategy) -> &'static str {
    match s {
        Strategy::Error => "error",
        Strategy::Priority => "priority",
        Strategy::Specificity => "specificity",
    }
}

/// How specifically a policy targets the agent being compiled (`specificity` strategy).
pub mod specificity {
    /// The policy names the agent in `target.agents`.
    pub const AGENT: u8 = 3;
    /// Reserved for dynamic groups (`target.when`, not supported yet).
    pub const DYNAMIC_GROUP: u8 = 2;
    /// The policy reaches the agent through one of its groups.
    pub const GROUP: u8 = 1;
    /// The policy targets the whole tenant.
    pub const TENANT: u8 = 0;
}

pub struct PolicyInput {
    pub name: String,
    pub priority: i64,
    /// Secret names the policy asks for.
    pub secrets: Vec<String>,
    pub vars: BTreeMap<String, Value>,
    pub resources: Vec<Resource>,
    /// See [`specificity`].
    pub specificity: u8,
    /// The policy's own chain (`spec.conflict.strategy`).
    pub chain: Option<Vec<Strategy>>,
}

impl PolicyInput {
    pub fn new(name: impl Into<String>, spec: delbert_policy::Spec, specificity: u8) -> Self {
        PolicyInput {
            name: name.into(),
            priority: spec.priority.unwrap_or(0),
            secrets: spec.secrets,
            vars: spec.vars,
            resources: spec.resources,
            specificity,
            chain: spec.conflict.map(|c| c.strategy),
        }
    }
}

/// An administrator's decision for one conflict (a resolution record), already narrowed to the
/// agent being compiled: the policy named `winner` keeps the conflicting key.
#[derive(Debug, Clone)]
pub struct Decision {
    pub id: i64,
    pub winner: String,
}

/// What resolves conflicts: the default chain (tenant setting, else the Core's) and the resolution
/// records, by conflict (`Conflict.what`). Policy and resource settings come in the inputs.
pub struct Rules<'a> {
    pub chain: &'a [Strategy],
    pub decisions: &'a BTreeMap<String, Decision>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq, utoipa::ToSchema)]
pub struct Conflict {
    pub what: String,
    pub resources: Vec<String>,
    pub resolution: String,
}

#[derive(Debug)]
pub struct Compiled {
    pub resources: Vec<Resource>,
    pub vars: BTreeMap<String, Value>,
    pub conflicts: Vec<Conflict>,
    /// Artifacts referenced by the remaining resources, pinned by hash.
    pub artifacts: BTreeMap<String, ArtifactRef>,
    /// Union of the secret names requested by the targeting policies.
    pub secrets: BTreeSet<String>,
    /// ACME issuers the remaining `certificate` resources use (set by the caller, which has them).
    pub acme: BTreeMap<String, delbert_wire::AcmeIssuer>,
}

/// Names of the artifacts a resource references (`artifact://<name>`).
fn artifact_names(r: &Resource) -> Vec<&str> {
    let srcs = [r.copy.as_ref().and_then(|c| c.src.as_deref()), r.template.as_ref().map(|t| t.src.as_str())];
    srcs.into_iter().flatten().filter_map(|s| s.strip_prefix("artifact://")).collect()
}

struct Entry {
    policy: usize,
    priority: i64,
    /// Level of the chain's setting (2 resource, 1 policy, 0 none) and the chain.
    chain: (u8, Option<Vec<Strategy>>),
    res: Resource,
    removed: bool,
}

fn qualify(policy: &str, id: &str) -> String {
    format!("{policy}/{id}")
}

/// Same desired state, ignoring identity and ordering metadata.
fn same_desired(a: &Resource, b: &Resource) -> bool {
    let strip = |r: &Resource| Resource { id: String::new(), depends_on: vec![], notify: vec![], handler: false, ..r.clone() };
    strip(a) == strip(b)
}

/// `catalog` holds the artifacts that exist (latest version of each name).
pub fn compile(inputs: &[PolicyInput], chain: &[Strategy], catalog: &BTreeMap<String, ArtifactRef>) -> Compiled {
    compile_with(inputs, &Rules { chain, decisions: &BTreeMap::new() }, catalog, &|_| None)
}

/// One side of a conflict, for [`decide`].
struct Side<'a> {
    policy: &'a str,
    specificity: u8,
    priority: i64,
}

/// The chain that applies to a conflict: the setting of the most specific level present on any
/// side (resource over policy over the default). Sides on that level that disagree: `None`
/// (fail closed).
fn pick_chain<'a>(sides: &[&'a (u8, Option<Vec<Strategy>>)], default: &'a [Strategy]) -> Option<&'a [Strategy]> {
    let top = sides.iter().map(|s| s.0).max().unwrap_or(0);
    if top == 0 {
        return Some(default);
    }
    let mut chains = sides.iter().filter(|s| s.0 == top).filter_map(|s| s.1.as_deref());
    let first = chains.next()?;
    chains.all(|c| c == first).then_some(first)
}

/// Resolve a conflict: a resolution record that names one of the sides' policies wins; otherwise the
/// chain narrows the sides strategy by strategy until one is left. Returns the winner and what
/// decided, or `None` (neither is applied).
fn decide(sides: &[Side], chain: &[Strategy], decision: Option<&Decision>) -> Option<(usize, String)> {
    if let Some(d) = decision
        && let Some(i) = sides.iter().position(|s| s.policy == d.winner)
    {
        return Some((i, format!("record #{}", d.id)));
    }
    let mut alive: Vec<usize> = (0..sides.len()).collect();
    for strategy in chain {
        let key = |i: &usize| match strategy {
            Strategy::Specificity => i64::from(sides[*i].specificity),
            _ => sides[*i].priority,
        };
        if *strategy == Strategy::Error {
            break;
        }
        let best = alive.iter().map(key).max()?;
        alive.retain(|i| key(i) == best);
        if alive.len() == 1 {
            return Some((alive[0], name(*strategy).to_owned()));
        }
    }
    None
}

/// Like [`compile`], with resolution records and `refuse`: a check of each resource on its own
/// (for example a `certificate` whose issuer is missing). `Some((what, why))` leaves the resource,
/// and its dependents, out with a conflict.
pub fn compile_with(inputs: &[PolicyInput], rules: &Rules, catalog: &BTreeMap<String, ArtifactRef>, refuse: &dyn Fn(&Resource) -> Option<(String, String)>) -> Compiled {
    let mut inputs: Vec<&PolicyInput> = inputs.iter().collect();
    inputs.sort_by(|a, b| a.name.cmp(&b.name));

    // Ids become `<policy>/<id>` so they stay unique across policies.
    let mut entries: Vec<Entry> = Vec::new();
    for (pi, p) in inputs.iter().enumerate() {
        for r in &p.resources {
            let mut res = r.clone();
            res.id = qualify(&p.name, &r.id);
            res.depends_on = r.depends_on.iter().map(|d| qualify(&p.name, d)).collect();
            res.notify = r.notify.iter().map(|d| qualify(&p.name, d)).collect();
            // Conflict settings are for the Core only: the agent never sees them.
            let own = res.conflict.take().unwrap_or_default();
            let chain = match (own.strategy, &p.chain) {
                (Some(c), _) => (2, Some(c)),
                (None, Some(c)) => (1, Some(c.clone())),
                (None, None) => (0, None),
            };
            entries.push(Entry { policy: pi, priority: own.priority.unwrap_or(p.priority), chain, res, removed: false });
        }
    }

    // A resource that needs a missing artifact cannot work: leave it (and its dependents) out.
    let mut conflicts = Vec::new();
    for e in entries.iter_mut() {
        if let Some(name) = artifact_names(&e.res).into_iter().find(|n| !catalog.contains_key(*n)) {
            conflicts.push(Conflict { what: format!("artifact '{name}'"), resources: vec![e.res.id.clone()], resolution: "missing: not applied".into() });
            e.removed = true;
        } else if let Some((what, resolution)) = refuse(&e.res) {
            conflicts.push(Conflict { what, resources: vec![e.res.id.clone()], resolution });
            e.removed = true;
        }
    }

    let mut alias: HashMap<String, String> = HashMap::new(); // merged duplicate -> kept resource

    for i in 0..entries.len() {
        for j in i + 1..entries.len() {
            if entries[i].removed {
                break;
            }
            let (a, b) = (&entries[i], &entries[j]);
            // Handlers are exempt: reloading the same service from two policies is fine.
            if b.removed || a.policy == b.policy || a.res.handler || b.res.handler {
                continue;
            }
            let Some(what) = clash(&a.res, &b.res) else { continue };
            let ids_pair = [a.res.id.clone(), b.res.id.clone()];

            if same_desired(&a.res, &b.res) {
                alias.insert(ids_pair[1].clone(), ids_pair[0].clone());
                entries[j].removed = true;
                continue;
            }

            // Different conditions: the agent decides on its own host. Both are kept; if both hold
            // there, the agent refuses them (the Core cannot see the host).
            if a.res.when.is_some() && b.res.when.is_some() {
                conflicts.push(Conflict { what, resources: ids_pair.to_vec(), resolution: "both kept: their 'when' conditions decide on each host".into() });
                continue;
            }

            let side = |e: &Entry| Side { policy: &inputs[e.policy].name, specificity: inputs[e.policy].specificity, priority: e.priority };
            let resolution = match pick_chain(&[&a.chain, &b.chain], rules.chain) {
                None => {
                    entries[i].removed = true;
                    entries[j].removed = true;
                    "error: the two sides set different conflict strategies".to_string()
                }
                Some(chain) => match decide(&[side(a), side(b)], chain, rules.decisions.get(&what)) {
                    Some((w, by)) => {
                        let (winner, loser) = if w == 0 { (i, j) } else { (j, i) };
                        entries[loser].removed = true;
                        format!("{by}: kept {}", entries[winner].res.id)
                    }
                    None => {
                        entries[i].removed = true;
                        entries[j].removed = true;
                        "error: neither applied".to_string()
                    }
                },
            };
            conflicts.push(Conflict { what, resources: ids_pair.to_vec(), resolution });
        }
    }

    // Resources kept alias targets stay; ones removed by a conflict take their dependents with them.
    let mut dead: HashSet<String> = entries.iter().filter(|e| e.removed && !alias.contains_key(&e.res.id)).map(|e| e.res.id.clone()).collect();
    loop {
        let mut changed = false;
        for e in entries.iter_mut().filter(|e| !e.removed) {
            e.res.depends_on = e.res.depends_on.iter().map(|d| alias.get(d).cloned().unwrap_or_else(|| d.clone())).collect();
            e.res.notify = e.res.notify.iter().map(|d| alias.get(d).cloned().unwrap_or_else(|| d.clone())).collect();
            if let Some(d) = e.res.depends_on.iter().find(|d| dead.contains(*d)) {
                conflicts.push(Conflict {
                    what: "dependency".into(),
                    resources: vec![e.res.id.clone()],
                    resolution: format!("blocked: depends on unresolved {d}"),
                });
                dead.insert(e.res.id.clone());
                e.removed = true;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut resources: Vec<Resource> = entries.into_iter().filter(|e| !e.removed).map(|e| e.res).collect();
    for r in &mut resources {
        r.notify.retain(|n| !dead.contains(n));
    }

    // Variables: same key with different values is a conflict too, resolved the same way (policy
    // settings only: variables have no resource).
    let mut vars = BTreeMap::new();
    let mut by_key: BTreeMap<&String, Vec<(&PolicyInput, &Value)>> = BTreeMap::new();
    for p in &inputs {
        for (k, v) in &p.vars {
            by_key.entry(k).or_default().push((p, v));
        }
    }
    for (key, defs) in by_key {
        if defs.iter().all(|(_, v)| *v == defs[0].1) {
            vars.insert(key.clone(), defs[0].1.clone());
            continue;
        }
        let what = format!("variable '{key}'");
        let levels: Vec<(u8, Option<Vec<Strategy>>)> = defs.iter().map(|(p, _)| (u8::from(p.chain.is_some()), p.chain.clone())).collect();
        let sides: Vec<Side> = defs.iter().map(|(p, _)| Side { policy: &p.name, specificity: p.specificity, priority: p.priority }).collect();
        let resolution = match pick_chain(&levels.iter().collect::<Vec<_>>(), rules.chain) {
            None => "error: the policies set different conflict strategies".to_string(),
            Some(chain) => match decide(&sides, chain, rules.decisions.get(&what)) {
                Some((w, by)) => {
                    vars.insert(key.clone(), defs[w].1.clone());
                    format!("{by}: kept value from {}", defs[w].0.name)
                }
                None => "error: variable not set".to_string(),
            },
        };
        conflicts.push(Conflict { what, resources: defs.iter().map(|d| d.0.name.clone()).collect(), resolution });
    }

    let artifacts = resources
        .iter()
        .flat_map(artifact_names)
        .filter_map(|n| catalog.get(n).map(|a| (n.to_owned(), a.clone())))
        .collect();
    // Named by the policies, and written as files by the resources that remain (`content_secret`).
    let mut secrets: BTreeSet<String> = inputs.iter().flat_map(|p| p.secrets.iter().cloned()).collect();
    secrets.extend(resources.iter().filter_map(|r| r.copy.as_ref()?.content_secret.clone()));

    Compiled { resources, vars, conflicts, artifacts, secrets, acme: BTreeMap::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile(inputs: &[PolicyInput], chain: &[Strategy]) -> Compiled {
        super::compile(inputs, chain, &BTreeMap::new())
    }

    fn input(name: &str, priority: i64, yaml_resources: &str) -> PolicyInput {
        let yaml = format!(
            "apiVersion: delbert/v1\nkind: Policy\nmetadata: {{ name: {name}, tenant: t }}\nspec:\n  resources:\n{yaml_resources}"
        );
        let p = delbert_policy::from_yaml(&yaml).unwrap();
        PolicyInput { priority, ..PolicyInput::new(name, p.spec, specificity::TENANT) }
    }

    fn ids(c: &Compiled) -> Vec<&str> {
        c.resources.iter().map(|r| r.id.as_str()).collect()
    }

    const A: &str = "    - id: motd\n      copy: { content: \"hello\\n\", dest: /etc/motd }\n";
    const B_DIFF: &str = "    - id: motd2\n      copy: { content: \"other\\n\", dest: /etc/motd }\n";

    #[test]
    fn disjoint_policies_are_concatenated_with_qualified_ids() {
        let c = compile(&[input("b", 0, "    - id: x\n      file: { path: /etc/x }\n"), input("a", 0, A)], &[Strategy::Error]);
        assert_eq!(ids(&c), vec!["a/motd", "b/x"]);
        assert!(c.conflicts.is_empty());
        assert!(delbert_policy::validate_resources(&c.resources).is_ok());
    }

    #[test]
    fn identical_declarations_merge_and_references_are_remapped() {
        let b = format!("{A}    - id: after\n      file: {{ path: /etc/after }}\n      depends_on: [motd]\n");
        let c = compile(&[input("a", 0, A), input("b", 0, &b)], &[Strategy::Error]);
        assert_eq!(ids(&c), vec!["a/motd", "b/after"]);
        assert_eq!(c.resources[1].depends_on, vec!["a/motd"]);
        assert!(c.conflicts.is_empty());
        assert!(delbert_policy::validate_resources(&c.resources).is_ok());
    }

    #[test]
    fn error_strategy_drops_both_and_blocks_dependents() {
        let dependent = format!("{B_DIFF}    - id: later\n      file: {{ path: /etc/later }}\n      depends_on: [motd2]\n");
        let c = compile(&[input("a", 0, A), input("b", 0, &dependent)], &[Strategy::Error]);
        assert!(ids(&c).is_empty(), "{:?}", ids(&c));
        assert_eq!(c.conflicts.len(), 2);
        assert_eq!(c.conflicts[0].resolution, "error: neither applied");
        assert!(c.conflicts[1].resolution.starts_with("blocked"));
    }

    #[test]
    fn priority_strategy_keeps_the_higher_priority_and_falls_back_to_error_on_ties() {
        let chain = [Strategy::Priority, Strategy::Error];
        let c = compile(&[input("a", 1, A), input("b", 5, B_DIFF)], &chain);
        assert_eq!(ids(&c), vec!["b/motd2"]);
        assert_eq!(c.conflicts[0].resolution, "priority: kept b/motd2");

        let tie = compile(&[input("a", 5, A), input("b", 5, B_DIFF)], &chain);
        assert!(ids(&tie).is_empty());
        assert_eq!(tie.conflicts[0].resolution, "error: neither applied");
    }

    #[test]
    fn empty_chain_is_still_fail_closed() {
        let c = compile(&[input("a", 1, A), input("b", 5, B_DIFF)], &[]);
        assert!(ids(&c).is_empty());
    }

    #[test]
    fn variable_conflicts_follow_the_same_rules() {
        let mut a = input("a", 1, A);
        let mut b = input("b", 5, "    - id: x\n      file: { path: /etc/x }\n");
        a.vars.insert("port".into(), serde_json::json!(80));
        a.vars.insert("same".into(), serde_json::json!("v"));
        b.vars.insert("port".into(), serde_json::json!(8080));
        b.vars.insert("same".into(), serde_json::json!("v"));

        let c = compile(&[a, b], &[Strategy::Error]);
        assert!(!c.vars.contains_key("port") && c.vars["same"] == "v");

        let mut a = input("a", 1, A);
        let mut b = input("b", 5, "    - id: x\n      file: { path: /etc/x }\n");
        a.vars.insert("port".into(), serde_json::json!(80));
        b.vars.insert("port".into(), serde_json::json!(8080));
        let c = compile(&[a, b], &[Strategy::Priority, Strategy::Error]);
        assert_eq!(c.vars["port"], 8080);
    }

    #[test]
    fn artifacts_are_pinned_and_missing_ones_block_dependents() {
        let res = "    - id: conf\n      copy: { src: \"artifact://app.conf\", dest: /etc/app.conf }\n    - id: after\n      file: { path: /etc/after }\n      depends_on: [conf]\n    - id: free\n      file: { path: /etc/free }\n";
        let mut catalog = BTreeMap::new();
        let none = super::compile(&[input("a", 0, res)], &[Strategy::Error], &catalog);
        assert_eq!(ids(&none), vec!["a/free"]);
        assert_eq!(none.conflicts[0].what, "artifact 'app.conf'");
        assert!(none.conflicts[1].resolution.starts_with("blocked"));
        assert!(none.artifacts.is_empty());

        catalog.insert("app.conf".to_string(), ArtifactRef { sha256: "ab".repeat(32), size: 3 });
        catalog.insert("unused".to_string(), ArtifactRef { sha256: "cd".repeat(32), size: 1 });
        let ok = super::compile(&[input("a", 0, res)], &[Strategy::Error], &catalog);
        assert_eq!(ids(&ok), vec!["a/conf", "a/after", "a/free"]);
        assert_eq!(ok.artifacts.keys().collect::<Vec<_>>(), vec!["app.conf"]);
    }

    #[test]
    fn parse_chain_rejects_unknown_strategies() {
        assert_eq!(parse_chain("priority, error").unwrap(), vec![Strategy::Priority, Strategy::Error]);
        assert_eq!(parse_chain("specificity").unwrap(), vec![Strategy::Specificity]);
        assert!(parse_chain("merge").is_err());
        assert_eq!(chain_text(&[Strategy::Specificity, Strategy::Error]), "specificity,error");
    }

    #[test]
    fn different_conditions_on_one_thing_keep_both_and_say_so() {
        let w = |cond: &str, body: &str| format!("    - id: motd\n      when: \"{cond}\"\n      copy: {{ content: \"{body}\\n\", dest: /etc/motd }}\n");
        let c = compile(&[input("a", 0, &w("facts.os_family == 'debian'", "d")), input("b", 0, &w("facts.os_family == 'rhel'", "r"))], &[Strategy::Error]);
        assert_eq!(ids(&c), vec!["a/motd", "b/motd"]);
        assert_eq!(c.conflicts.len(), 1);
        assert!(c.conflicts[0].resolution.starts_with("both kept"));
        // Without a condition on one side the usual rule applies.
        let c = compile(&[input("a", 0, &w("facts.os_family == 'debian'", "d")), input("b", 0, A)], &[Strategy::Error]);
        assert_eq!(c.conflicts[0].resolution, "error: neither applied");
    }

    #[test]
    fn specificity_prefers_the_policy_that_names_the_agent() {
        let chain = [Strategy::Specificity, Strategy::Priority, Strategy::Error];
        let mut host = input("host", 0, B_DIFF);
        host.specificity = specificity::AGENT;
        let mut group = input("group", 9, "    - id: g\n      copy: { content: \"g\\n\", dest: /etc/motd }\n");
        group.specificity = specificity::GROUP;
        let c = compile(&[input("base", 50, A), group, host], &chain);
        assert_eq!(ids(&c), vec!["host/motd2"]);
        // Pairwise: the group policy beats the tenant one, the host policy beats it in turn.
        let got: Vec<&str> = c.conflicts.iter().map(|x| x.resolution.as_str()).collect();
        assert_eq!(got, ["specificity: kept group/g", "specificity: kept host/motd2"]);
        // A tie in specificity falls through to the next strategy.
        let c = compile(&[input("a", 1, A), input("b", 5, B_DIFF)], &chain);
        assert_eq!(c.conflicts[0].resolution, "priority: kept b/motd2");
    }

    #[test]
    fn resource_settings_beat_policy_settings_beat_the_default() {
        let strong = "    - id: motd\n      conflict: { strategy: [priority], priority: 100 }\n      copy: { content: \"x\\n\", dest: /etc/motd }\n";
        // The default chain is `error`, but the resource asks for `priority` and outranks the other side.
        let c = compile(&[input("a", 0, strong), input("b", 5, B_DIFF)], &[Strategy::Error]);
        assert_eq!(ids(&c), vec!["a/motd"]);
        assert!(c.resources[0].conflict.is_none(), "settings never reach the agent");
        // Policy level: a chain set on the policy applies when no resource sets one.
        let mut b = input("b", 5, B_DIFF);
        b.chain = Some(vec![Strategy::Priority]);
        assert_eq!(ids(&compile(&[input("a", 1, A), b], &[Strategy::Error])), vec!["b/motd2"]);
        // Two policies that disagree on the chain: fail closed.
        let (mut a, mut b) = (input("a", 1, A), input("b", 5, B_DIFF));
        a.chain = Some(vec![Strategy::Specificity]);
        b.chain = Some(vec![Strategy::Priority]);
        let c = compile(&[a, b], &[Strategy::Error]);
        assert!(ids(&c).is_empty());
        assert!(c.conflicts[0].resolution.contains("different conflict strategies"));
    }

    #[test]
    fn a_resolution_record_decides_before_any_strategy() {
        let decisions = BTreeMap::from([("path '/etc/motd'".to_string(), Decision { id: 7, winner: "a".into() })]);
        let rules = Rules { chain: &[Strategy::Priority, Strategy::Error], decisions: &decisions };
        let c = compile_with(&[input("a", 1, A), input("b", 5, B_DIFF)], &rules, &BTreeMap::new(), &|_| None);
        assert_eq!(ids(&c), vec!["a/motd"]);
        assert_eq!(c.conflicts[0].resolution, "record #7: kept a/motd");
        // A record naming a policy that is not a side is ignored.
        let other = BTreeMap::from([("path '/etc/motd'".to_string(), Decision { id: 8, winner: "zzz".into() })]);
        let c = compile_with(&[input("a", 1, A), input("b", 5, B_DIFF)], &Rules { chain: &[Strategy::Error], decisions: &other }, &BTreeMap::new(), &|_| None);
        assert!(ids(&c).is_empty());
        // Variables too.
        let (mut a, mut b) = (input("a", 1, A), input("b", 5, "    - id: x\n      file: { path: /etc/x }\n"));
        a.vars.insert("port".into(), serde_json::json!(80));
        b.vars.insert("port".into(), serde_json::json!(8080));
        let vars = BTreeMap::from([("variable 'port'".to_string(), Decision { id: 9, winner: "a".into() })]);
        let c = compile_with(&[a, b], &Rules { chain: &[Strategy::Error], decisions: &vars }, &BTreeMap::new(), &|_| None);
        assert_eq!(c.vars["port"], 80);
    }
}
