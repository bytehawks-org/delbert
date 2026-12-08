//! Directory login against a real OpenLDAP (docs/RBAC.md "Directory login"): LDAPS and StartTLS
//! with a private CA, group mapping, refusals and the MFA policy.
//!
//! Runs when `DELBERT_TEST_LDAP_IMAGE` names an OpenLDAP image (`osixia/openldap:1.5.0`) and
//! Docker is available; skipped otherwise.

mod common;

use std::{process::Command, time::Duration};

use axum::http::StatusCode as S;
use common::{Client, admin_client, state};
use delbert_core::{api::MfaPolicy, compile::Strategy};
use serde_json::{Value, json};
use sqlx::PgPool;

const ADMIN_PW: &str = "admin-secret";

const LDIF: &str = "dn: ou=people,dc=example,dc=com
objectClass: organizationalUnit
ou: people

dn: ou=groups,dc=example,dc=com
objectClass: organizationalUnit
ou: groups

dn: uid=alice,ou=people,dc=example,dc=com
objectClass: inetOrgPerson
uid: alice
cn: Alice
sn: A
userPassword: alice-password

dn: uid=bob,ou=people,dc=example,dc=com
objectClass: inetOrgPerson
uid: bob
cn: Bob
sn: B
userPassword: bob-password

dn: uid=carol,ou=people,dc=example,dc=com
objectClass: inetOrgPerson
uid: carol
cn: Carol
sn: C
userPassword: carol-password

dn: cn=ops,ou=groups,dc=example,dc=com
objectClass: groupOfNames
cn: ops
member: uid=alice,ou=people,dc=example,dc=com

dn: cn=platform,ou=groups,dc=example,dc=com
objectClass: groupOfNames
cn: platform
member: uid=carol,ou=people,dc=example,dc=com
";

struct Container(String);

impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["rm", "-f", &self.0]).output();
    }
}

/// Start OpenLDAP with a certificate for 127.0.0.1 from a throwaway CA. Returns the container,
/// the LDAPS and plain ports, and the CA (PEM).
fn start_ldap(image: &str, dir: &std::path::Path) -> (Container, u16, u16, String) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.distinguished_name.push(rcgen::DnType::CommonName, "Test LDAP CA");
    let ca = ca_params.self_signed(&ca_key).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    params.subject_alt_names.push(rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap()));
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let cert = params.signed_by(&key, &issuer).unwrap();
    let certs = dir.join("certs");
    let ldif = dir.join("ldif");
    std::fs::create_dir_all(&certs).unwrap();
    std::fs::create_dir_all(&ldif).unwrap();
    std::fs::write(certs.join("ldap.crt"), cert.pem()).unwrap();
    std::fs::write(certs.join("ldap.key"), key.serialize_pem()).unwrap();
    std::fs::write(certs.join("ca.crt"), ca.pem()).unwrap();
    std::fs::write(ldif.join("50-people.ldif"), LDIF).unwrap();
    // The image runs slapd as an unprivileged user that must read the mounted files.
    for d in [&certs, &ldif] {
        Command::new("chmod").args(["-R", "a+rX", d.to_str().unwrap()]).status().unwrap();
    }

    let out = Command::new("docker")
        .args(["run", "-d", "-p", "127.0.0.1::636", "-p", "127.0.0.1::389"])
        .args(["-e", "LDAP_DOMAIN=example.com", "-e", &format!("LDAP_ADMIN_PASSWORD={ADMIN_PW}")])
        .args(["-e", "LDAP_TLS_CRT_FILENAME=ldap.crt", "-e", "LDAP_TLS_KEY_FILENAME=ldap.key", "-e", "LDAP_TLS_CA_CRT_FILENAME=ca.crt", "-e", "LDAP_TLS_VERIFY_CLIENT=never"])
        .args(["-v", &format!("{}:/container/service/slapd/assets/certs", certs.display())])
        .args(["-v", &format!("{}:/container/service/slapd/assets/config/bootstrap/ldif/custom", ldif.display())])
        .args([image, "--copy-service"])
        .output()
        .unwrap();
    assert!(out.status.success(), "docker run: {}", String::from_utf8_lossy(&out.stderr));
    let id = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    let port = |p: &str| -> u16 {
        let o = Command::new("docker").args(["port", &id, p]).output().unwrap();
        String::from_utf8_lossy(&o.stdout).lines().next().and_then(|l| l.rsplit(':').next()).and_then(|p| p.trim().parse().ok()).expect("mapped port")
    };
    let (ldaps, plain) = (port("636/tcp"), port("389/tcp"));
    (Container(id), ldaps, plain, ca.pem())
}

fn settings(url: String, start_tls: bool, ca: &str) -> Value {
    json!({
        "url": url, "start_tls": start_tls, "ca_pem": ca,
        "bind_dn": "cn=admin,dc=example,dc=com", "bind_password": ADMIN_PW,
        "user_base": "ou=people,dc=example,dc=com",
        "group_base": "ou=groups,dc=example,dc=com",
    })
}

async fn login(c: &Client, provider: &str, user: &str, pw: &str) -> (S, Value) {
    c.call("POST", &format!("/v1/auth/ldap/{provider}/login"), Some(json!({ "username": user, "password": pw }))).await
}

#[sqlx::test]
async fn directory_login_over_tls_maps_groups_and_follows_the_mfa_policy(pool: PgPool) {
    let Ok(image) = std::env::var("DELBERT_TEST_LDAP_IMAGE") else {
        eprintln!("DELBERT_TEST_LDAP_IMAGE not set: skipped");
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let (_container, ldaps, plain, ca) = start_ldap(&image, dir.path());

    // Same database, two policies: the test administrator has no second factor, and a second
    // router enforces MFA for administrators to check that directory users are subject to it.
    let base = state(pool, vec![Strategy::Error], None);
    let mut strict = base.clone();
    strict.auth.mfa = MfaPolicy::Admins;
    let strict = Client { app: delbert_core::api::router(strict), token: None };
    let admin = admin_client(base).await;
    let anon = Client { token: None, ..admin.clone() };
    admin.call("POST", "/v1/tenants", Some(json!({ "name": "acme" }))).await;

    // Administration: plain LDAP without StartTLS is refused in production settings.
    let body = |name: &str, ldap: Value| json!({ "name": name, "kind": "ldap", "display_name": "Directory", "ldap": ldap,
        "mappings": [{ "group": "ops", "role": "operator", "tenant": "acme" }, { "group": "platform", "role": "platform-admin" }] });
    let (s, e) = admin.call("POST", "/v1/sso/providers", Some(body("bad", settings(format!("ldap://127.0.0.1:{plain}"), false, &ca)))).await;
    assert_eq!(s, S::UNPROCESSABLE_ENTITY, "{e}");
    let (s, p) = admin.call("POST", "/v1/sso/providers", Some(body("dir", settings(format!("ldaps://127.0.0.1:{ldaps}"), false, &ca)))).await;
    assert_eq!(s, S::CREATED, "{p}");
    assert_eq!((p["kind"].clone(), p["has_client_secret"].clone()), (json!("ldap"), json!(true)));
    assert!(p["ldap"].get("bind_password").is_none(), "the bind password is never shown");
    // The login page offers it as a form, not a redirect.
    let (_, public) = anon.call("GET", "/v1/auth/sso/providers", None).await;
    assert_eq!(public[0]["kind"], "ldap");

    // slapd needs a few seconds to load the bootstrap data.
    let mut ready = false;
    for _ in 0..60 {
        let (_, t) = admin.call("POST", "/v1/sso/providers/dir/test", None).await;
        if t["ok"] == true {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert!(ready, "the directory did not come up");

    // A good login: the account is created from entryUUID and gets the mapped tenant role.
    let (s, l) = login(&anon, "dir", "alice", "alice-password").await;
    assert_eq!(s, S::OK, "{l}");
    assert_eq!(l["mfa_required"], false);
    let alice = Client { token: l["token"].as_str().map(str::to_owned), ..admin.clone() };
    let (_, me) = alice.call("GET", "/v1/me", None).await;
    assert_eq!((me["username"].clone(), me["assignments"].clone()), (json!("alice"), json!([{ "role": "operator", "tenant": "acme", "source": "sso:dir" }])));

    // Refusals: wrong password, empty password (an unauthenticated bind), an injected filter, no mapped group.
    assert_eq!(login(&anon, "dir", "alice", "wrong").await.0, S::UNAUTHORIZED);
    assert_eq!(login(&anon, "dir", "alice", "").await.0, S::UNAUTHORIZED);
    assert_eq!(login(&anon, "dir", "*", "alice-password").await.0, S::UNAUTHORIZED);
    assert_eq!(login(&anon, "dir", "alice)(uid=*", "alice-password").await.0, S::UNAUTHORIZED);
    assert_eq!(login(&anon, "dir", "bob", "bob-password").await.0, S::FORBIDDEN);
    // OIDC endpoints do not take a directory provider.
    assert_eq!(anon.call("GET", "/v1/auth/sso/dir/login", None).await.0, S::NOT_FOUND);

    // A directory administrator must enroll a second factor (the directory does not do MFA).
    let (s, l) = login(&strict, "dir", "carol", "carol-password").await;
    assert_eq!(s, S::OK, "{l}");
    let carol = Client { token: l["token"].as_str().map(str::to_owned), ..strict.clone() };
    assert_eq!(carol.call("GET", "/v1/tenants", None).await.0, S::FORBIDDEN);

    // StartTLS on the plain port works too, and checks the certificate.
    let ldap = settings(format!("ldap://127.0.0.1:{plain}"), true, &ca);
    assert_eq!(admin.call("PUT", "/v1/sso/providers/dir", Some(body("dir", ldap.clone()))).await.0, S::NO_CONTENT);
    assert_eq!(login(&anon, "dir", "alice", "alice-password").await.0, S::OK);
    let mut unknown = ldap.clone();
    unknown["ca_pem"] = Value::Null;
    assert_eq!(admin.call("PUT", "/v1/sso/providers/dir", Some(body("dir", unknown))).await.0, S::NO_CONTENT);
    assert_eq!(login(&anon, "dir", "alice", "alice-password").await.0, S::BAD_GATEWAY, "an unknown CA is refused");

    // Too many failures are throttled (a directory outage is not a failed guess).
    assert_eq!(admin.call("PUT", "/v1/sso/providers/dir", Some(body("dir", ldap))).await.0, S::NO_CONTENT);
    let mut last = S::OK;
    for _ in 0..12 {
        last = login(&anon, "dir", "mallory", "guess").await.0;
    }
    assert_eq!(last, S::TOO_MANY_REQUESTS);
}
