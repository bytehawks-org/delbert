//! The resource examples the console's policy editor inserts (`web/src/lib/snippets.ts`) must
//! stay valid: each is parsed and validated as the only content of a policy.

#[test]
fn console_snippets_are_valid_policies() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../web/src/lib/snippets.ts");
    let Ok(source) = std::fs::read_to_string(path) else {
        eprintln!("{path} not found: skipped");
        return;
    };
    // Each snippet is a template literal: `<name>: \`...\`,` (no `${}` inside).
    let body = source.split_once("export const SNIPPETS").map_or("", |(_, b)| b);
    let mut found = 0;
    for (i, part) in body.split('`').enumerate().filter(|(i, _)| i % 2 == 1) {
        let snippet = part.replace("\\\\", "\\");
        let yaml = format!("apiVersion: delbert/v1\nkind: Policy\nmetadata: {{ name: snip, tenant: acme }}\nspec:\n  secrets: [web-tls]\n  resources:\n{snippet}");
        let policy = delbert_policy::from_yaml(&yaml).unwrap_or_else(|e| panic!("snippet {i}: {e}\n{snippet}"));
        assert!(!policy.spec.resources.is_empty(), "snippet {i}");
        found += 1;
    }
    assert!(found >= 17, "every verb has a snippet ({found})");
}
