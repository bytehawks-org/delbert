//! The callout against a real NATS server: mutual TLS, `xkey`-encrypted requests and responses,
//! confined permissions, and a revoked identity disconnected at once through the system account.
//!
//! Needs the `nats-server` binary (2.10 or later): `NATS_SERVER_BIN`, or `nats-server` on `PATH`.
//! Without it the test says so and passes (CI installs it).

use std::{
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use delbert_natsauth::{Callout, DENIED, agent_permissions, kick};
use delbert_pki::{CertIdentity, CertificateAuthority, RcgenCa};

fn nats_server() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("NATS_SERVER_BIN") {
        return Some(p.into());
    }
    std::env::var_os("PATH")?.to_str()?.split(':').map(|d| Path::new(d).join("nats-server")).find(|p| p.is_file())
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Write a certificate and key pair under `dir` and return their paths.
fn write_pair(dir: &Path, name: &str, cert: &str, key: &str) -> (PathBuf, PathBuf) {
    let (c, k) = (dir.join(format!("{name}.pem")), dir.join(format!("{name}.key")));
    std::fs::write(&c, cert).unwrap();
    std::fs::write(&k, key).unwrap();
    (c, k)
}

async fn connect(url: &str, ca: &Path, pair: &(PathBuf, PathBuf), user: Option<&str>) -> Result<async_nats::Client, async_nats::ConnectError> {
    let options = match user {
        Some(u) => async_nats::ConnectOptions::with_user_and_password(u.into(), "pw".into()),
        None => async_nats::ConnectOptions::new(),
    };
    options
        .require_tls(true)
        .add_root_certificates(ca.into())
        .add_client_certificate(pair.0.clone(), pair.1.clone())
        .max_reconnects(Some(3))
        .connection_timeout(Duration::from_secs(3))
        .connect(url)
        .await
}

async fn wait_for(mut cond: impl FnMut() -> bool) -> bool {
    for _ in 0..100 {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

#[tokio::test]
async fn encrypted_callout_confines_clients_and_kicks_a_revoked_one() {
    let Some(bin) = nats_server() else {
        eprintln!("SKIPPED: no nats-server (set NATS_SERVER_BIN)");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let ca = RcgenCa::create("Test CA", 1).unwrap();
    let ca_file = dir.join("ca.pem");
    std::fs::write(&ca_file, ca.cert_pem()).unwrap();
    let server = ca.issue_server("nats", &["localhost".into()], 1).unwrap();
    let server_pair = write_pair(dir, "server", &server.cert_pem, &server.key_pem);
    let component = |name: &str| {
        let i = ca.issue_client(name, &format!("urn:delbert:component:{name}"), 1).unwrap();
        write_pair(dir, name, &i.cert_pem, &i.key_pem)
    };
    let (auth_pair, sys_pair) = (component("core-nats"), component("system"));
    let a1 = ca.issue_client("a1", &delbert_pki::agent_uri("acme", "a1"), 1).unwrap();
    let a1_pair = write_pair(dir, "a1", &a1.cert_pem, &a1.key_pem);

    let issuer = nkeys::KeyPair::new_account();
    let xkey = nkeys::XKey::new();
    let port = free_port();
    let conf = format!(
        "port: {port}\nhost: 127.0.0.1\ntls {{\n  cert_file: \"{}\"\n  key_file: \"{}\"\n  ca_file: \"{}\"\n  verify: true\n}}\naccounts {{\n  AUTH {{ users: [ {{ user: auth, password: pw }} ] }}\n  APP {{}}\n  SYS {{ users: [ {{ user: sys, password: pw }} ] }}\n}}\nsystem_account: SYS\nauthorization {{\n  auth_callout {{\n    issuer: {}\n    auth_users: [ auth, sys ]\n    account: AUTH\n    xkey: {}\n  }}\n}}\n",
        server_pair.0.display(),
        server_pair.1.display(),
        ca_file.display(),
        issuer.public_key(),
        xkey.public_key()
    );
    std::fs::write(dir.join("nats.conf"), conf).unwrap();
    let _server = Server(Command::new(&bin).arg("-c").arg(dir.join("nats.conf")).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap());
    let url = format!("tls://localhost:{port}");
    assert!(wait_for(|| std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()).await, "nats-server did not start");

    // The callout: agent acme/a1 is allowed until it is revoked.
    let auth = connect(&url, &ca_file, &auth_pair, Some("auth")).await.expect("callout user connects");
    let callout = Arc::new(Callout::new(issuer, "APP", 900).with_xkey(Some(xkey)));
    let revoked = Arc::new(AtomicBool::new(false));
    let flag = revoked.clone();
    delbert_natsauth::start(auth, callout.clone(), move |cert| {
        let flag = flag.clone();
        async move {
            match delbert_pki::identity_from_pem(&cert) {
                Ok(CertIdentity::Agent { tenant, agent, .. }) if !flag.load(Ordering::SeqCst) => Ok((format!("agent:{tenant}/{agent}"), agent_permissions(&tenant, &agent))),
                _ => Err(DENIED),
            }
        }
    })
    .await
    .unwrap();

    // Authorized through the encrypted exchange, recorded, and confined to its own subjects.
    let agent = connect(&url, &ca_file, &a1_pair, None).await.expect("agent authorized");
    agent.publish("delbert.report.acme.a1", "{}".into()).await.unwrap();
    agent.flush().await.unwrap();
    assert_eq!(callout.sessions.count("agent:acme/a1"), 1);
    let mut foreign = agent.subscribe("delbert.notify.acme.a2").await.unwrap();
    agent.flush().await.unwrap();
    assert!(tokio::time::timeout(Duration::from_secs(1), futures::StreamExt::next(&mut foreign)).await.ok().flatten().is_none(), "no foreign subject");

    // A component the decider does not know is refused.
    let stranger = component("stranger");
    assert!(connect(&url, &ca_file, &stranger, None).await.is_err(), "unknown identity refused");

    // Revocation: the decider now refuses, and the system account closes the open connection.
    revoked.store(true, Ordering::SeqCst);
    let system = connect(&url, &ca_file, &sys_pair, Some("sys")).await.expect("system user connects");
    let sessions = callout.sessions.take(|n| n == "agent:acme/a1", None);
    assert_eq!(sessions.len(), 1);
    assert_eq!(kick(&system, &sessions).await, 1, "the server confirmed the kick");
    assert!(
        wait_for(|| agent.connection_state() != async_nats::connection::State::Connected).await,
        "the revoked agent is disconnected"
    );
    // Its reconnect goes through the callout again and is refused: it stays out.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_ne!(agent.connection_state(), async_nats::connection::State::Connected);
    assert_eq!(callout.sessions.count("agent:acme/a1"), 0);
}
