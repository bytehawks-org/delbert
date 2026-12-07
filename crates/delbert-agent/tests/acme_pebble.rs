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
use delbert_wire::AcmeIssuer;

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

/// Pebble and its DNS server on free ports; the directory URL, the HTTP-01 port it validates on,
/// the CA that signs Pebble's own HTTPS certificate, and the processes.
fn start(work: &Path) -> Option<(String, u16, String, Vec<Kill>)> {
    let (pebble, challtestsrv, dir) = env()?;
    let (dns, api, mgmt, http) = (free_port(), free_port(), free_port(), free_port());
    let off = ["-doh", "", "-http01", "", "-https01", "", "-tlsalpn01", ""];
    let dns_srv = Command::new(challtestsrv)
        .args(["-dnsserver", &format!("127.0.0.1:{dns}"), "-management", &format!("127.0.0.1:{}", free_port()), "-defaultIPv6", ""])
        .args(off)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let config = serde_json::json!({ "pebble": {
        "listenAddress": format!("127.0.0.1:{api}"), "managementListenAddress": format!("127.0.0.1:{mgmt}"),
        "certificate": dir.join("test/certs/localhost/cert.pem"), "privateKey": dir.join("test/certs/localhost/key.pem"),
        "httpPort": http, "tlsPort": free_port(), "ocspResponderURL": "", "externalAccountBindingRequired": false,
    }});
    let config_file = work.join("pebble.json");
    std::fs::write(&config_file, config.to_string()).unwrap();
    let ca = Command::new(pebble)
        .args(["-config", config_file.to_str().unwrap(), "-dnsserver", &format!("127.0.0.1:{dns}")])
        .env("PEBBLE_VA_NOSLEEP", "1")
        .env("PEBBLE_WFE_NONCEREJECT", "0")
        .env("PEBBLE_AUTHZREUSE", "0")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", api)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let ca_pem = std::fs::read_to_string(dir.join("test/certs/pebble.minica.pem")).unwrap();
    Some((format!("https://localhost:{api}/dir"), http, ca_pem, vec![Kill(ca), Kill(dns_srv)]))
}

fn policy(challenge: &str, domains: &str) -> Vec<delbert_policy::Resource> {
    let yaml = format!(
        "apiVersion: delbert/v1\nkind: Policy\nmetadata: {{ name: t, tenant: example }}\nspec:\n  resources:\n    - id: web\n      certificate: {{ issuer: pebble, domains: [{domains}], http01: {challenge}, cert_path: /etc/ssl/web.crt, key_path: /etc/ssl/web.key }}\n"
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
    let issuer = AcmeIssuer { directory, contact: vec!["mailto:pki@example.com".into()], allowed_domains: vec!["*.example.com".into()], eab_kid: None, eab_secret: None, ca_pem: Some(ca_pem) };
    ctx.acme = BTreeMap::from([("pebble".to_string(), issuer)]);

    // HTTP-01 answered by the agent on the port: a certificate and its key, the key 0600.
    let report = run(&policy(&format!("{{ port: {http} }}"), "www.example.com, api.example.com"), &ctx, Mode::Apply);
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
    let report = run(&policy(&format!("{{ port: {http} }}"), "www.example.com, api.example.com"), &ctx, Mode::Apply);
    assert_eq!(report.resources[0].status, Status::Compliant);
    assert_eq!(report.certificates[0]["serial"], first_serial);

    // Other names: a new order, this time through a webroot served by "the web server".
    serve_webroot(http, root.join("var/www/acme"));
    let report = run(&policy("{ webroot: /var/www/acme }", "www.example.com"), &ctx, Mode::Apply);
    assert!(matches!(&report.resources[0].status, Status::Changed(d) if d.contains(&"other names".to_string())), "{:?}", report.resources[0].status);
    assert_ne!(report.certificates[0]["serial"], first_serial);
    assert_eq!(std::fs::read_dir(root.join("var/www/acme/.well-known/acme-challenge")).unwrap().count(), 0, "tokens are removed");

    // A name outside the issuer's delegation: refused before any request.
    let report = run(&policy("{ webroot: /var/www/acme }", "www.example.org"), &ctx, Mode::Apply);
    assert!(matches!(&report.resources[0].status, Status::Failed(m) if m.contains("outside the domains")), "{:?}", report.resources[0].status);

    // A refused order (the name does not resolve to us: nobody answers on the port) is retried only
    // after a pause, without contacting the CA meanwhile.
    let report = run(&policy(&format!("{{ port: {} }}", free_port()), "new.example.com"), &ctx, Mode::Apply);
    assert!(matches!(&report.resources[0].status, Status::Failed(m) if m.contains("certificate order failed (1 in a row")), "{:?}", report.resources[0].status);
    let report = run(&policy(&format!("{{ port: {} }}", free_port()), "new.example.com"), &ctx, Mode::Apply);
    assert!(matches!(&report.resources[0].status, Status::Failed(m) if m.contains("waiting after 1 failed order")), "{:?}", report.resources[0].status);
}
