//! The `certificate` verb against a real ACME server: Pebble, Let's Encrypt's test CA, with its
//! DNS test server answering 127.0.0.1 for every name. Runs only when `PEBBLE_BIN`,
//! `PEBBLE_CHALLTESTSRV_BIN` and `PEBBLE_DIR` (Pebble's source tree, for `test/certs`) are set:
//!
//! ```sh
//! GOBIN=$PWD/bin go install github.com/letsencrypt/pebble/v2/cmd/{pebble,pebble-challtestsrv}@v2.10.3
//! PEBBLE_BIN=$PWD/bin/pebble PEBBLE_CHALLTESTSRV_BIN=$PWD/bin/pebble-challtestsrv \
//!   PEBBLE_DIR=$(go env GOMODCACHE)/github.com/letsencrypt/pebble/v2@v2.10.3 cargo test -p delbert-agent --test acme_pebble
//! ```

use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

use delbert_agent::{Ctx, Mode, Status, run};
use delbert_wire::{AcmeDns, AcmeIssuer};

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn env() -> Option<(String, String, PathBuf)> {
    Some((std::env::var("PEBBLE_BIN").ok()?, std::env::var("PEBBLE_CHALLTESTSRV_BIN").ok()?, std::env::var("PEBBLE_DIR").ok()?.into()))
}

/// `pebble-challtestsrv` as DNS server (every name is 127.0.0.1): its DNS and management ports.
fn start_challtestsrv(bin: &str) -> (u16, u16, Kill) {
    let (dns, mgmt) = (free_port(), free_port());
    let off = ["-doh", "", "-http01", "", "-https01", "", "-tlsalpn01", ""];
    let child = Command::new(bin)
        .args(["-dnsserver", &format!("127.0.0.1:{dns}"), "-management", &format!("127.0.0.1:{mgmt}"), "-defaultIPv6", ""])
        .args(off)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_port(mgmt);
    (dns, mgmt, Kill(child))
}

fn wait_port(port: u16) {
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Pebble resolving through `dns`: the directory URL, the HTTP-01 port it validates on, and the
/// CA that signs Pebble's own HTTPS certificate.
fn start_pebble(work: &Path, pebble: &str, dir: &Path, dns: &str) -> (String, u16, String, Kill) {
    let (api, mgmt, http) = (free_port(), free_port(), free_port());
    let config = serde_json::json!({ "pebble": {
        "listenAddress": format!("127.0.0.1:{api}"), "managementListenAddress": format!("127.0.0.1:{mgmt}"),
        "certificate": dir.join("test/certs/localhost/cert.pem"), "privateKey": dir.join("test/certs/localhost/key.pem"),
        "httpPort": http, "tlsPort": free_port(), "ocspResponderURL": "", "externalAccountBindingRequired": false,
    }});
    let config_file = work.join(format!("pebble-{api}.json"));
    std::fs::write(&config_file, config.to_string()).unwrap();
    let ca = Command::new(pebble)
        .args(["-config", config_file.to_str().unwrap(), "-dnsserver", dns])
        .env("PEBBLE_VA_NOSLEEP", "1")
        .env("PEBBLE_WFE_NONCEREJECT", "0")
        .env("PEBBLE_AUTHZREUSE", "0")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_port(api);
    let ca_pem = std::fs::read_to_string(dir.join("test/certs/pebble.minica.pem")).unwrap();
    (format!("https://localhost:{api}/dir"), http, ca_pem, Kill(ca))
}

/// Pebble and its DNS server; the directory URL, the HTTP-01 port, the CA, the processes.
fn start(work: &Path) -> Option<(String, u16, String, Vec<Kill>)> {
    let (pebble, challtestsrv, dir) = env()?;
    let (dns, _, dns_srv) = start_challtestsrv(&challtestsrv);
    let (directory, http, ca_pem, ca) = start_pebble(work, &pebble, &dir, &format!("127.0.0.1:{dns}"));
    Some((directory, http, ca_pem, vec![ca, dns_srv]))
}

fn issuer(directory: String, ca_pem: String) -> AcmeIssuer {
    AcmeIssuer { directory, contact: vec!["mailto:pki@example.com".into()], allowed_domains: vec!["*.example.com".into(), "example.com".into()], eab_kid: None, eab_secret: None, ca_pem: Some(ca_pem), dns: None }
}

fn policy(challenge: &str, domains: &str) -> Vec<delbert_policy::Resource> {
    let yaml = format!(
        "apiVersion: delbert/v1\nkind: Policy\nmetadata: {{ name: t, tenant: example }}\nspec:\n  resources:\n    - id: web\n      certificate: {{ issuer: pebble, domains: [{domains}], {challenge}, cert_path: /etc/ssl/web.crt, key_path: /etc/ssl/web.key }}\n"
    );
    delbert_policy::from_yaml(&yaml).unwrap().spec.resources
}

/// Serves `<dir>/.well-known/acme-challenge/*` on the port, like a web server with a webroot.
fn serve_webroot(port: u16, dir: PathBuf) {
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).unwrap_or(0);
            let line = String::from_utf8_lossy(&buf[..n]).lines().next().unwrap_or_default().to_string();
            let path = line.split(' ').nth(1).unwrap_or("/").trim_start_matches('/').to_string();
            let body = if path.contains("..") { None } else { std::fs::read(dir.join(&path)).ok() };
            let _ = match body {
                Some(b) => s.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", b.len()).as_bytes()).and_then(|_| s.write_all(&b)),
                None => s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
            };
        }
    });
}

#[test]
fn certificates_are_ordered_renewed_only_when_due_and_kept_inside_the_delegation() {
    let work = tempfile::tempdir().unwrap();
    let Some((directory, http, ca_pem, _procs)) = start(work.path()) else {
        eprintln!("PEBBLE_BIN, PEBBLE_CHALLTESTSRV_BIN and PEBBLE_DIR are not set: skipped");
        return;
    };
    let root = work.path().join("root");
    std::fs::create_dir_all(root.join("etc/ssl")).unwrap();
    let mut ctx = Ctx::new(root.clone(), work.path().join("artifacts"));
    ctx.data_dir = work.path().join("acme");
    ctx.acme = BTreeMap::from([("pebble".to_string(), issuer(directory, ca_pem))]);

    // HTTP-01 answered by the agent on the port: a certificate and its key, the key 0600.
    let report = run(&policy(&format!("http01: {{ port: {http} }}"), "www.example.com, api.example.com"), &ctx, Mode::Apply);
    assert!(matches!(&report.resources[0].status, Status::Changed(d) if d.iter().any(|x| x.starts_with("issued serial"))), "{:?}", report.resources[0].status);
    let chain = std::fs::read_to_string(root.join("etc/ssl/web.crt")).unwrap();
    assert!(chain.matches("BEGIN CERTIFICATE").count() >= 2, "leaf and chain");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(root.join("etc/ssl/web.key")).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert!(delbert_agent::acme::account_file(&ctx.data_dir, &ctx.acme["pebble"].directory).exists(), "the account is kept");
    assert_eq!(report.certificates.len(), 1);
    assert_eq!(report.certificates[0]["source"], "certificate");
    assert_eq!(report.certificates[0]["sans"].as_array().unwrap().len(), 2);
    let first_serial = report.certificates[0]["serial"].clone();

    // Nothing is due: no order (the same certificate stays).
    let report = run(&policy(&format!("http01: {{ port: {http} }}"), "www.example.com, api.example.com"), &ctx, Mode::Apply);
    assert_eq!(report.resources[0].status, Status::Compliant);
    assert_eq!(report.certificates[0]["serial"], first_serial);

    // Other names: a new order, this time through a webroot served by "the web server".
    serve_webroot(http, root.join("var/www/acme"));
    let report = run(&policy("http01: { webroot: /var/www/acme }", "www.example.com"), &ctx, Mode::Apply);
    assert!(matches!(&report.resources[0].status, Status::Changed(d) if d.contains(&"other names".to_string())), "{:?}", report.resources[0].status);
    assert_ne!(report.certificates[0]["serial"], first_serial);
    assert_eq!(std::fs::read_dir(root.join("var/www/acme/.well-known/acme-challenge")).unwrap().count(), 0, "tokens are removed");

    // A name outside the issuer's delegation: refused before any request.
    let report = run(&policy("http01: { webroot: /var/www/acme }", "www.example.org"), &ctx, Mode::Apply);
    assert!(matches!(&report.resources[0].status, Status::Failed(m) if m.contains("outside the domains")), "{:?}", report.resources[0].status);

    // A refused order (the name does not resolve to us: nobody answers on the port) is retried only
    // after a pause, without contacting the CA meanwhile.
    let report = run(&policy(&format!("http01: {{ port: {} }}", free_port()), "new.example.com"), &ctx, Mode::Apply);
    assert!(matches!(&report.resources[0].status, Status::Failed(m) if m.contains("certificate order failed (1 in a row")), "{:?}", report.resources[0].status);
    let report = run(&policy(&format!("http01: {{ port: {} }}", free_port()), "new.example.com"), &ctx, Mode::Apply);
    assert!(matches!(&report.resources[0].status, Status::Failed(m) if m.contains("waiting after 1 failed order")), "{:?}", report.resources[0].status);
}

/// A container removed on drop.
struct Container(String);
impl Drop for Container {
    fn drop(&mut self) {
        let _ = Command::new("docker").args(["rm", "-f", &self.0]).output();
    }
}

const TSIG_KEY: &str = "ZGVsYmVydC10ZXN0LXRzaWcta2V5LTAxMjM0NTY3ODk=";

/// BIND, primary for example.com (every name 127.0.0.1), TXT updates allowed with the TSIG key
/// `delbert`. Runs when `DELBERT_TEST_BIND_IMAGE` names an image (internetsystemsconsortium/bind9:9.20).
fn start_bind(work: &Path) -> Option<(u16, Container)> {
    let image = std::env::var("DELBERT_TEST_BIND_IMAGE").ok()?;
    let (etc, zones) = (work.join("bind-etc"), work.join("bind-zones"));
    std::fs::create_dir_all(&etc).unwrap();
    std::fs::create_dir_all(&zones).unwrap();
    std::fs::write(
        etc.join("named.conf"),
        format!(
            "options {{ directory \"/var/cache/bind\"; listen-on {{ any; }}; listen-on-v6 {{ none; }}; recursion no; allow-query {{ any; }}; dnssec-validation no; }};\n\
             key \"delbert\" {{ algorithm hmac-sha256; secret \"{TSIG_KEY}\"; }};\n\
             zone \"example.com\" {{ type primary; file \"/var/lib/bind/example.com.zone\"; update-policy {{ grant delbert subdomain example.com. TXT; }}; }};\n"
        ),
    )
    .unwrap();
    std::fs::write(
        zones.join("example.com.zone"),
        "$TTL 60\n@ IN SOA ns.example.com. admin.example.com. 1 60 60 600 60\n@ IN NS ns.example.com.\nns IN A 127.0.0.1\n@ IN A 127.0.0.1\n* IN A 127.0.0.1\n",
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&zones, std::fs::Permissions::from_mode(0o777)).unwrap();
        std::fs::set_permissions(zones.join("example.com.zone"), std::fs::Permissions::from_mode(0o666)).unwrap();
    }
    let port = free_port();
    let out = Command::new("docker")
        .args(["run", "-d", "-p", &format!("127.0.0.1:{port}:53/tcp"), "-p", &format!("127.0.0.1:{port}:53/udp")])
        .args(["-v", &format!("{}:/etc/bind:ro", etc.display()), "-v", &format!("{}:/var/lib/bind", zones.display()), &image, "-g", "-c", "/etc/bind/named.conf"])
        .output()
        .unwrap();
    assert!(out.status.success(), "docker run: {}", String::from_utf8_lossy(&out.stderr));
    let container = Container(String::from_utf8_lossy(&out.stdout).trim().to_string());
    for _ in 0..100 {
        if !dig(&container, "SOA", "example.com").is_empty() {
            return Some((port, container));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    panic!("BIND did not start");
}

fn dig(c: &Container, kind: &str, name: &str) -> String {
    let out = Command::new("docker").args(["exec", &c.0, "dig", "+short", kind, name, "@127.0.0.1"]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

#[test]
fn dns01_through_rfc2136_covers_wildcards_and_cleans_up() {
    let work = tempfile::tempdir().unwrap();
    let (Some((pebble, _, dir)), Some((port, bind))) = (env(), start_bind(work.path())) else {
        eprintln!("PEBBLE_* or DELBERT_TEST_BIND_IMAGE not set: skipped");
        return;
    };
    let (directory, _, ca_pem, _ca) = start_pebble(work.path(), &pebble, &dir, &format!("127.0.0.1:{port}"));
    let root = work.path().join("root");
    std::fs::create_dir_all(root.join("etc/ssl")).unwrap();
    let mut issuer = issuer(directory, ca_pem);
    issuer.dns = Some(AcmeDns::Rfc2136 { server: format!("127.0.0.1:{port}"), zone: "example.com".into(), tsig_name: "delbert".into(), tsig_algorithm: None, tsig_secret: "tsig".into() });
    let ctx = |data: &str, key: &str| {
        let mut ctx = Ctx::new(root.clone(), work.path().join("artifacts"));
        ctx.data_dir = work.path().join(data);
        ctx.acme = BTreeMap::from([("pebble".to_string(), issuer.clone())]);
        ctx.secrets = BTreeMap::from([("tsig".to_string(), key.to_string())]);
        ctx
    };

    // A wildcard and its base name: both TXT values at _acme-challenge.example.com, removed after.
    let report = run(&policy("dns01: {}", "\"*.example.com\", example.com"), &ctx("acme", TSIG_KEY), Mode::Apply);
    assert!(matches!(&report.resources[0].status, Status::Changed(d) if d.iter().any(|x| x.starts_with("issued serial"))), "{:?}", report.resources[0].status);
    assert_eq!(report.certificates[0]["sans"].as_array().unwrap().len(), 2);
    assert_eq!(dig(&bind, "TXT", "_acme-challenge.example.com"), "", "the records are removed");

    // A wrong key: the server refuses the update, nothing is ordered.
    let report = run(&policy("dns01: {}", "www.example.com"), &ctx("acme-2", "d3Jvbmcta2V5"), Mode::Apply);
    assert!(matches!(&report.resources[0].status, Status::Failed(m) if m.contains("TSIG") || m.contains("NOTAUTH")), "{:?}", report.resources[0].status);
}

/// One HTTP/1 POST with a JSON body to 127.0.0.1:`port`; the status line.
fn post(port: u16, path: &str, body: &serde_json::Value) -> String {
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    let body = body.to_string();
    write!(s, "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
    let mut reply = String::new();
    s.read_to_string(&mut reply).unwrap();
    reply.lines().next().unwrap_or_default().to_string()
}

/// A minimal acme-dns: `POST /update` with the right credentials sets the subdomain's TXT in
/// the challenge test server (as acme-dns would serve it).
fn fake_acme_dns(mgmt: u16) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            let mut data = Vec::new();
            let mut buf = [0u8; 4096];
            let (head, body) = loop {
                let n = s.read(&mut buf).unwrap_or(0);
                data.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&data).to_string();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let len = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length: ").map(|v| v.trim().parse::<usize>().unwrap())).unwrap_or(0);
                    if body.len() >= len || n == 0 {
                        break (head.to_ascii_lowercase(), body.to_string());
                    }
                }
                if n == 0 {
                    break (String::new(), String::new());
                }
            };
            let allowed = head.starts_with("post /update ") && head.contains("x-api-user: user-1") && head.contains("x-api-key: pass-1");
            let status = match serde_json::from_str::<serde_json::Value>(&body) {
                Ok(v) if allowed && v["subdomain"] == "abc" => {
                    post(mgmt, "/set-txt", &serde_json::json!({ "host": "abc.auth.example.com.", "value": v["txt"] }));
                    "200 OK"
                }
                _ => "401 Unauthorized",
            };
            let _ = write!(s, "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    port
}

#[test]
fn dns01_through_acme_dns_follows_the_cname() {
    let work = tempfile::tempdir().unwrap();
    let Some((pebble, challtestsrv, dir)) = env() else {
        eprintln!("PEBBLE_BIN, PEBBLE_CHALLTESTSRV_BIN and PEBBLE_DIR are not set: skipped");
        return;
    };
    let (dns, mgmt, _dns_srv) = start_challtestsrv(&challtestsrv);
    let (directory, _, ca_pem, _ca) = start_pebble(work.path(), &pebble, &dir, &format!("127.0.0.1:{dns}"));
    // Set up once by the DNS administrator: the delegation of the challenge name.
    assert!(post(mgmt, "/set-cname", &serde_json::json!({ "host": "_acme-challenge.api.example.com.", "target": "abc.auth.example.com." })).contains("200"));
    let api = fake_acme_dns(mgmt);

    let root = work.path().join("root");
    std::fs::create_dir_all(root.join("etc/ssl")).unwrap();
    let mut issuer = issuer(directory, ca_pem);
    issuer.dns = Some(AcmeDns::AcmeDns { api: format!("http://127.0.0.1:{api}"), credentials_secret: "acme-dns".into() });
    let mut ctx = Ctx::new(root.clone(), work.path().join("artifacts"));
    ctx.data_dir = work.path().join("acme");
    ctx.acme = BTreeMap::from([("pebble".to_string(), issuer)]);
    let registration = |user: &str| serde_json::json!({ "api.example.com": { "username": user, "password": "pass-1", "subdomain": "abc", "fulldomain": "abc.auth.example.com" } }).to_string();

    ctx.secrets = BTreeMap::from([("acme-dns".to_string(), registration("user-1"))]);
    let report = run(&policy("dns01: {}", "api.example.com"), &ctx, Mode::Apply);
    assert!(matches!(&report.resources[0].status, Status::Changed(d) if d.iter().any(|x| x.starts_with("issued serial"))), "{:?}", report.resources[0].status);

    // Wrong credentials: acme-dns refuses, the resource fails.
    ctx.data_dir = work.path().join("acme-2");
    std::fs::remove_file(root.join("etc/ssl/web.crt")).unwrap();
    ctx.secrets = BTreeMap::from([("acme-dns".to_string(), registration("someone-else"))]);
    let report = run(&policy("dns01: {}", "api.example.com"), &ctx, Mode::Apply);
    assert!(matches!(&report.resources[0].status, Status::Failed(m) if m.contains("acme-dns refused")), "{:?}", report.resources[0].status);
}
