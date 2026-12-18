//! Controlled real-TLS authorization fixture. The release binary has no test
//! CA, DNS override or transport-injection configuration. No mock alias flags.
use super::*;
use bitcoin::{Address, CompressedPublicKey, Network};
use reqwest::{Client, StatusCode};
use satspath_core::{
    ownership::{build_signature_attestation, ProofType},
    BitcoinNetwork,
};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

const ALIAS: &str = "alice@example.com";
const TOKEN: &str = "abababababababababababababababababababababababababababababababab";

#[test]
fn claim_metadata_readers_never_initialize_missing_state() {
    let dir = tempfile::tempdir().unwrap();
    let absent = dir.path().join("not-created");
    assert!(
        TransactionalTransparencyStore::claimed_invite_read_only(&absent, "missing")
            .unwrap()
            .is_none()
    );
    assert!(
        TransactionalTransparencyStore::claimed_invites_read_only(&absent)
            .unwrap()
            .is_empty()
    );
    assert!(!absent.exists());
}

#[test]
fn claim_base_requires_the_served_path_and_a_safe_origin() {
    for bind in ["0.0.0.0:9737", "[::]:9737", "192.0.2.1:9737"] {
        for tls in [false, true] {
            let error = local_claim_base(bind.parse().unwrap(), tls).unwrap_err();
            assert!(error.to_string().contains("SATSPATH_CLAIM_BASE_URL"));
        }
    }
    assert_eq!(
        local_claim_base("127.0.0.1:9737".parse().unwrap(), false).unwrap(),
        "http://127.0.0.1:9737/claim"
    );
    let ipv6_base = local_claim_base("[::1]:9737".parse().unwrap(), false).unwrap();
    assert_eq!(ipv6_base, "http://[::1]:9737/claim");
    let url =
        url::Url::parse(&configured_claim_url(&ipv6_base, "id&injected=bad").unwrap()).unwrap();
    assert_eq!(
        url.query_pairs().collect::<Vec<_>>(),
        vec![("invite_id".into(), "id&injected=bad".into())]
    );
    for base in [
        "https://node.example.com/claim",
        "https://node.example.com/prefix/claim",
        "http://127.0.0.1:9737/claim",
        "http://[::1]:9737/claim",
    ] {
        let url = url::Url::parse(&configured_claim_url(base, "id&injected=bad").unwrap()).unwrap();
        assert_eq!(
            url.query_pairs().collect::<Vec<_>>(),
            vec![("invite_id".into(), "id&injected=bad".into())]
        );
    }
    for base in [
        "http://node.example.com/claim",
        "https://user:password@example.com/claim",
        "https://node.example.com/claim#fragment",
        "https://node.example.com/claim?other=value",
        "https://node.example.com/not-a-claim-page",
        "ftp://node.example.com/claim",
        "http://[::]:9737/claim",
        "http://[::2]:9737/claim",
    ] {
        assert!(configured_claim_url(base, "id").is_err(), "{base}");
    }
}

struct Domain {
    client: Client,
    untrusted_client: Client,
    body: Arc<Mutex<String>>,
    status: Arc<Mutex<u16>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Domain {
    fn start() -> Self {
        Self::for_host("example.com", None)
    }

    fn for_host(host: &str, proof_file: Option<std::path::PathBuf>) -> Self {
        let cert = rcgen::generate_simple_self_signed(vec![host.into()]).unwrap();
        let root = reqwest::Certificate::from_pem(cert.cert.pem().as_bytes()).unwrap();
        let server = tiny_http::Server::https(
            "127.0.0.1:0",
            tiny_http::SslConfig {
                certificate: cert.cert.pem().into_bytes(),
                private_key: cert.key_pair.serialize_pem().into_bytes(),
            },
        )
        .unwrap();
        let client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .add_root_certificate(root)
            .resolve(host, server.server_addr().to_ip().unwrap())
            .build()
            .unwrap();
        let untrusted_client = Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .resolve(host, server.server_addr().to_ip().unwrap())
            .build()
            .unwrap();
        let body = Arc::new(Mutex::new(String::new()));
        let status = Arc::new(Mutex::new(200));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (b, s, done) = (body.clone(), status.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            while !done.load(std::sync::atomic::Ordering::SeqCst) {
                if let Some(request) = server.recv_timeout(Duration::from_millis(50)).unwrap() {
                    assert!(request
                        .url()
                        .starts_with("/.well-known/satspath/authorization/"));
                    let body = match &proof_file {
                        Some(path) => std::fs::read_to_string(path).unwrap_or_default(),
                        None => b.lock().unwrap().clone(),
                    };
                    let response =
                        tiny_http::Response::from_string(body).with_status_code(*s.lock().unwrap());
                    let _ = request.respond(response);
                }
            }
        });
        Self {
            client,
            untrusted_client,
            body,
            status,
            stop,
            thread: Some(thread),
        }
    }
    fn publish(&self, body: &str) {
        *self.body.lock().unwrap() = body.into();
    }
}

impl Drop for Domain {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        self.thread.take().unwrap().join().unwrap();
    }
}

struct Daemon {
    home: Arc<tempfile::TempDir>,
    state: Arc<AppState>,
    server: Arc<tiny_http::Server>,
    task: tokio::task::JoinHandle<()>,
    base: String,
}

impl Daemon {
    fn start(client: Client) -> Self {
        Self::in_home(client, Arc::new(tempfile::tempdir().unwrap()))
    }
    fn in_home(client: Client, home: Arc<tempfile::TempDir>) -> Self {
        let server = Arc::new(tiny_http::Server::http("127.0.0.1:0").unwrap());
        let bind = server.server_addr().to_ip().unwrap();
        crate::handlers::wallet::load_or_create_identity(home.path()).unwrap();
        let state = Arc::new(AppState {
            payment_drafts: Default::default(),
            alias_test_client: Some(client),
            p2p: crate::p2p::Bridge::new(false),
            home: home.path().to_owned(),
            bind,
            allowed_hosts: vec![],
            network: "regtest".into(),
            open_ui: false,
            auth_token: TOKEN.into(),
            allow_mock_alias_verification: false,
            mutation_lock: Arc::new(tokio::sync::Mutex::new(())),
            anchor_lock: Arc::new(tokio::sync::Mutex::new(())),
            rate_limiter: Arc::new(crate::rate_limit::RateLimiter::new(
                crate::rate_limit::RateLimiterConfig {
                    burst_capacity: 1000,
                    ..Default::default()
                },
            )),
            is_tls: false,
        });
        recover_registration_wallet(&state).unwrap();
        let (s, app) = (server.clone(), state.clone());
        let task = tokio::spawn(async move {
            let _ = crate::server::serve_server(app, s).await;
        });
        Self {
            home,
            state,
            server,
            task,
            base: format!("http://{bind}"),
        }
    }
    fn restart(&mut self) {
        self.server.unblock();
        self.task.abort();
        *self = Self::in_home(
            self.state.alias_test_client.clone().unwrap(),
            self.home.clone(),
        );
    }
    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value) {
        let response = Client::new()
            .post(format!("{}{path}", self.base))
            .bearer_auth(TOKEN)
            .json(&body)
            .send()
            .await
            .unwrap();
        (response.status(), response.json().await.unwrap())
    }
    fn snapshot(&self) -> Value {
        let store = TransactionalTransparencyStore::open_read_only(self.home.path()).unwrap();
        json!({"wallet": load_wallet(self.home.path()).unwrap(),
            "events": store.load_log().unwrap().events(), "profile": store.profile(ALIAS).unwrap(),
            "claims": store.claimed_invites().unwrap(),
            "invite_mirror": std::fs::read_to_string(self.home.path().join(satspath_core::invite_store::INVITES_FILE)).ok()})
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.server.unblock();
        self.task.abort();
    }
}

fn address(byte: u8) -> String {
    let key = bitcoin::secp256k1::SecretKey::from_slice(&[byte; 32]).unwrap();
    let pk =
        bitcoin::secp256k1::PublicKey::from_secret_key(&bitcoin::secp256k1::Secp256k1::new(), &key);
    Address::p2wpkh(&CompressedPublicKey(pk), Network::Regtest).to_string()
}

async fn challenge(d: &Daemon, invite: Option<&str>) -> Value {
    let (status, body) = d
        .post(
            "/v1/onboarding/challenge",
            json!({"alias":ALIAS,
        "methods":{"onchain_address":address(1)}, "invite_id":invite}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

async fn verify(d: &Daemon, id: &Value) -> (StatusCode, Value) {
    d.post(
        "/v1/onboarding/verify",
        json!({"alias":ALIAS, "challenge_id":id}),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn claim_mirror_recovers_only_new_receipts_and_rebuilds_missing_or_legacy_mirrors() {
    let domain = Domain::start();
    let d = Daemon::start(domain.client.clone());
    let db = rusqlite::Connection::open(
        d.home
            .path()
            .join(satspath_core::transparency::TRANSPARENCY_DB_FILE),
    )
    .unwrap();
    let receiver = generate_identity_keypair();
    let receipts = ["alice@example.com", "bob@example.com"].map(|alias| {
        let mut receipt =
            satspath_core::create_invite_record(alias, 1000, None, "sender".into(), 3600);
        receipt.status = InviteStatus::ClaimedWithPublicProfile;
        receipt.claimed_at = Some(now());
        receipt.claimed_profile_pubkey = Some(hex::encode(receiver.public_key.serialize()));
        receipt
    });
    let insert = |receipt: &InviteRecord| {
        db.execute(
            "INSERT INTO claimed_invites VALUES (?1,?2)",
            rusqlite::params![receipt.invite_id, serde_json::to_string(receipt).unwrap()],
        )
        .unwrap();
    };
    insert(&receipts[0]);
    let notifications = crate::handlers::claim::list_notifications_handler(&d.state).unwrap();
    assert_eq!(notifications.len(), 1);
    crate::handlers::claim::mark_all_notifications_read_handler(&d.state).unwrap();
    let path = d
        .home
        .path()
        .join(satspath_core::invite_store::INVITES_FILE);
    let before = std::fs::read(&path).unwrap();
    // Old JSON must not even be parsed again after its durable cursor advances.
    db.execute(
        "UPDATE claimed_invites SET invite_json='invalid old JSON' WHERE invite_id=?1",
        [&receipts[0].invite_id],
    )
    .unwrap();
    assert!(crate::handlers::claim::list_notifications_handler(&d.state).unwrap()[0].read);
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "no new receipts means no mirror write"
    );
    insert(&receipts[1]);
    let notifications = crate::handlers::claim::list_notifications_handler(&d.state).unwrap();
    assert_eq!(notifications.len(), 2);
    assert!(notifications[0].read);
    assert!(!notifications[1].read);
    assert_eq!(
        InviteStore::open(d.home.path())
            .unwrap()
            .committed_claim_cursor(),
        2
    );
    db.execute(
        "UPDATE claimed_invites SET invite_json=?1 WHERE invite_id=?2",
        rusqlite::params![
            serde_json::to_string(&receipts[0]).unwrap(),
            receipts[0].invite_id
        ],
    )
    .unwrap();
    // Legacy mirrors replay once without resetting existing notification state.
    let mut legacy: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    legacy
        .as_object_mut()
        .unwrap()
        .remove("committed_claim_cursor");
    std::fs::write(&path, serde_json::to_vec(&legacy).unwrap()).unwrap();
    assert!(crate::handlers::claim::list_notifications_handler(&d.state).unwrap()[0].read);
    assert_eq!(
        InviteStore::open(d.home.path())
            .unwrap()
            .committed_claim_cursor(),
        2
    );
    std::fs::remove_file(&path).unwrap();
    assert_eq!(
        crate::handlers::claim::list_notifications_handler(&d.state)
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        InviteStore::open(d.home.path())
            .unwrap()
            .committed_claim_cursor(),
        2
    );
    // An older SQLite backup must not strand the mirror ahead of new claims.
    db.execute(
        "DELETE FROM claimed_invites WHERE invite_id=?1",
        [&receipts[1].invite_id],
    )
    .unwrap();
    assert_eq!(
        crate::handlers::claim::list_notifications_handler(&d.state)
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        InviteStore::open(d.home.path())
            .unwrap()
            .committed_claim_cursor(),
        1
    );
    let mut later = satspath_core::create_invite_record(
        "charlie@example.com",
        1000,
        None,
        "sender".into(),
        3600,
    );
    later.status = InviteStatus::ClaimedWithPublicProfile;
    later.claimed_at = Some(now());
    later.claimed_profile_pubkey = receipts[0].claimed_profile_pubkey.clone();
    insert(&later);
    assert_eq!(
        crate::handlers::claim::list_notifications_handler(&d.state)
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        InviteStore::open(d.home.path())
            .unwrap()
            .committed_claim_cursor(),
        2
    );
    // Simulate rowid renumbering; the receipt anchor invalidates the old cursor.
    db.execute(
        "UPDATE claimed_invites SET rowid=8 WHERE invite_id=?1",
        [&later.invite_id],
    )
    .unwrap();
    assert_eq!(
        crate::handlers::claim::list_notifications_handler(&d.state)
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        InviteStore::open(d.home.path())
            .unwrap()
            .committed_claim_cursor(),
        8
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_claim_preparation_leaves_neither_pending_challenge_nor_new_key() {
    let domain = Domain::start();
    let d = Daemon::start(domain.client.clone());
    let invite = satspath_core::create_invite_record(ALIAS, 1000, None, "sender".into(), 3600);
    let id = invite.invite_id.clone();
    InviteStore::open(d.home.path())
        .unwrap()
        .insert(invite)
        .unwrap();
    let keys = d.home.path().join(crate::config::IDENTITY_SUBDIR);
    let key_names = || {
        std::fs::read_dir(&keys)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let before_keys = key_names();
    let before = d.snapshot();
    let db = rusqlite::Connection::open(
        d.home
            .path()
            .join(satspath_core::transparency::TRANSPARENCY_DB_FILE),
    )
    .unwrap();
    db.execute_batch("CREATE TRIGGER refuse_pending BEFORE INSERT ON alias_challenges BEGIN SELECT RAISE(ABORT,'injected challenge failure'); END;").unwrap();
    let request = json!({"alias":ALIAS,"methods":{"onchain_address":address(1)},"invite_id":id});
    let (status, error) = d.post("/v1/onboarding/challenge", request.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(
        key_names(),
        before_keys,
        "only the newly written receiver key may be rolled back"
    );
    assert_eq!(d.snapshot(), before);
    let count: i64 = db
        .query_row("SELECT COUNT(*) FROM alias_challenges", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 0);
    db.execute_batch("DROP TRIGGER refuse_pending").unwrap();
    // A failed key write must happen before any challenge can be committed.
    let backup = d.home.path().join("identity-backup");
    std::fs::rename(&keys, &backup).unwrap();
    std::fs::write(&keys, b"not a directory").unwrap();
    let (status, error) = d.post("/v1/onboarding/challenge", request.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    let count: i64 = db
        .query_row("SELECT COUNT(*) FROM alias_challenges", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(count, 0);
    assert_eq!(d.snapshot(), before);
    std::fs::remove_file(&keys).unwrap();
    std::fs::rename(backup, &keys).unwrap();
    assert_eq!(key_names(), before_keys);
    assert_eq!(
        d.post("/v1/onboarding/challenge", request).await.0,
        StatusCode::OK
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn registration_recovery_preserves_intervening_edits_and_retries_applied_successors() {
    let domain = Domain::start();
    let d = Daemon::start(domain.client.clone());
    let predecessor = load_wallet(d.home.path()).unwrap();
    let pending = challenge(&d, None).await;
    let prepared: PendingRegistration = serde_json::from_str(
        &TransactionalTransparencyStore::open_read_only(d.home.path())
            .unwrap()
            .alias_challenge(pending["challenge_id"].as_str().unwrap(), now())
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    domain.publish(pending["body"].as_str().unwrap());
    let db = rusqlite::Connection::open(
        d.home
            .path()
            .join(satspath_core::transparency::TRANSPARENCY_DB_FILE),
    )
    .unwrap();
    // Keep the real commit's activation row by failing only its cleanup.
    db.execute_batch("CREATE TRIGGER refuse_activation_cleanup BEFORE DELETE ON registration_wallet BEGIN SELECT RAISE(ABORT,'injected cleanup failure'); END;").unwrap();
    let (status, published) = verify(&d, &pending["challenge_id"]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{published}");
    assert!(
        published.to_string().contains("injected cleanup failure"),
        "{published}"
    );
    db.execute_batch("DROP TRIGGER refuse_activation_cleanup")
        .unwrap();
    let successor = prepared.wallet;
    assert_eq!(
        serde_json::to_value(load_wallet(d.home.path()).unwrap()).unwrap(),
        serde_json::to_value(&successor).unwrap()
    );
    let activation = TransactionalTransparencyStore::open_read_only(d.home.path())
        .unwrap()
        .registration_wallet()
        .unwrap()
        .expect("real registration must commit its activation row");
    let wallet_json = activation.wallet_json;
    let profile_json = serde_json::to_string(&activation.profile).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&wallet_json).unwrap(),
        serde_json::to_value(&successor).unwrap()
    );
    assert_eq!(
        serde_json::from_str::<Value>(activation.predecessor_json.as_deref().unwrap()).unwrap(),
        serde_json::to_value(&predecessor).unwrap()
    );
    let mut edited = predecessor.clone();
    edited.lightning_address = Some("operator-edit@example.net".into());
    save_wallet(d.home.path(), &edited).unwrap();
    let path = crate::config::wallet_path(d.home.path());
    let edited_bytes = std::fs::read(&path).unwrap();
    assert!(recover_registration_wallet(&d.state).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), edited_bytes);
    assert!(
        TransactionalTransparencyStore::open_read_only(d.home.path())
            .unwrap()
            .registration_wallet()
            .unwrap()
            .is_some()
    );
    save_wallet(d.home.path(), &predecessor).unwrap();
    db.execute_batch("CREATE TRIGGER refuse_activation_cleanup BEFORE DELETE ON registration_wallet BEGIN SELECT RAISE(ABORT,'injected cleanup failure'); END;").unwrap();
    assert!(recover_registration_wallet(&d.state).is_err());
    assert_eq!(
        serde_json::to_value(load_wallet(d.home.path()).unwrap()).unwrap(),
        serde_json::to_value(&successor).unwrap()
    );
    db.execute_batch("DROP TRIGGER refuse_activation_cleanup")
        .unwrap();
    let applied_metadata = std::fs::metadata(&path).unwrap();
    recover_registration_wallet(&d.state).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            std::fs::metadata(&path).unwrap().ino(),
            applied_metadata.ino(),
            "already applied successor must not be rewritten"
        );
    }
    #[cfg(not(unix))]
    let _ = applied_metadata;
    assert!(
        TransactionalTransparencyStore::open_read_only(d.home.path())
            .unwrap()
            .registration_wallet()
            .unwrap()
            .is_none()
    );
    // Migrate the previous three-column format without inventing a predecessor.
    db.execute_batch("DROP TABLE registration_wallet; CREATE TABLE registration_wallet(id INTEGER PRIMARY KEY CHECK(id=1), wallet_json TEXT NOT NULL, profile_json TEXT NOT NULL);").unwrap();
    db.execute(
        "INSERT INTO registration_wallet VALUES (1,?1,?2)",
        rusqlite::params![wallet_json, profile_json],
    )
    .unwrap();
    save_wallet(d.home.path(), &predecessor).unwrap();
    let unchanged = std::fs::read(&path).unwrap();
    assert!(recover_registration_wallet(&d.state).is_err());
    assert_eq!(std::fs::read(&path).unwrap(), unchanged);
    save_wallet(d.home.path(), &successor).unwrap();
    recover_registration_wallet(&d.state).unwrap();
    assert!(
        TransactionalTransparencyStore::open_read_only(d.home.path())
            .unwrap()
            .registration_wallet()
            .unwrap()
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn registration_requires_an_explicit_additive_receive_method() {
    let domain = Domain::start();
    let d = Daemon::start(domain.client.clone());
    // Existing wallet methods cannot make a remove-only request acceptable.
    let mut wallet = load_wallet(d.home.path()).unwrap();
    wallet.onchain_address = Some(address(1));
    save_wallet(d.home.path(), &wallet).unwrap();
    let before = d.snapshot();
    for methods in [
        json!({"remove_methods": ["lightning"]}),
        json!({"onchain_pubkey": "public-hint"}),
        json!({"ark_server": "https://asp.example.com"}),
    ] {
        let (status, error) = d
            .post(
                "/v1/onboarding/challenge",
                json!({"alias": ALIAS, "methods": methods}),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
        assert!(
            error.to_string().contains("explicit receive method"),
            "{error}"
        );
        assert_eq!(d.snapshot(), before);
    }
    let (status, result) = d
        .post(
            "/v1/onboarding/challenge",
            json!({"alias": ALIAS, "methods": {
                "onchain_address": address(1), "remove_methods": ["lightning"]
            }}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{result}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_challenge_body_does_not_hold_the_mutation_lock() {
    use tokio::io::AsyncWriteExt;
    let domain = Domain::start();
    let d = Daemon::start(domain.client.clone());
    let mut stalled = tokio::net::TcpStream::connect(d.state.bind).await.unwrap();
    // tiny_http eagerly buffers bodies <= 1024 bytes before routing them.
    // A larger body reaches read_json while its remaining bytes are stalled.
    stalled.write_all(format!("POST /v1/onboarding/challenge HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 2048\r\n\r\n{{").as_bytes()).await.unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        while d.state.rate_limiter.stats().total_allowed == 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let other = tokio::time::timeout(
        Duration::from_secs(3),
        d.post(
            "/v1/onboarding/challenge",
            json!({"alias":ALIAS,"methods":{"onchain_address":address(1)}}),
        ),
    )
    .await;
    drop(stalled); // Always release the blocked body reader, even on a regression.
    let (status, body) = other.expect("a stalled body must not block other owner mutations");
    assert_eq!(status, StatusCode::OK, "{body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn standalone_https_registration_ownership_quote_cli_approval_and_restart() {
    let domain = Domain::start();
    let mut d = Daemon::start(domain.client.clone());
    let pending = challenge(&d, None).await;
    domain.publish(pending["body"].as_str().unwrap());
    d.restart(); // The pending authorization itself must survive restart.
    let prepared: PendingRegistration = serde_json::from_str(
        &TransactionalTransparencyStore::open_read_only(d.home.path())
            .unwrap()
            .alias_challenge(pending["challenge_id"].as_str().unwrap(), now())
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    let (status, registered) = verify(&d, &pending["challenge_id"]).await;
    assert_eq!(status, StatusCode::OK, "{registered}");
    assert_eq!(
        serde_json::to_value(load_wallet(d.home.path()).unwrap()).unwrap(),
        serde_json::to_value(&prepared.wallet).unwrap(),
        "successful real registration must activate the expected successor wallet"
    );
    let signed: SignedPaymentProfile =
        serde_json::from_value(registered["signed_profile"].clone()).unwrap();
    d.restart();
    assert_eq!(
        serde_json::to_value(load_wallet(d.home.path()).unwrap()).unwrap(),
        serde_json::to_value(&prepared.wallet).unwrap()
    );
    assert!(
        TransactionalTransparencyStore::open_read_only(d.home.path())
            .unwrap()
            .registration_wallet()
            .unwrap()
            .is_none()
    );
    let request = json!({"recipient":ALIAS,"amount_sats":21_001});
    let (_, before) = d.post("/v1/quote", request.clone()).await;
    assert_eq!(
        before["status"], "no_route",
        "identity authorization is not method ownership"
    );
    let issued = now() - 1;
    let proof = build_signature_attestation(
        &signed.profile.methods[0],
        &signed.profile.identity_pubkey,
        ProofType::OnchainAddressSignature,
        &secp256k1::SecretKey::from_slice(&[1; 32]).unwrap(),
        issued,
        Some(issued + 3600),
    )
    .unwrap();
    let (status, attached) = d
        .post("/v1/profile/methods/proof", json!({"verification":proof}))
        .await;
    assert_eq!(status, StatusCode::OK, "{attached}");
    let (status, resolved) = d.post("/v1/resolve", json!({"alias":ALIAS})).await;
    assert_eq!(status, StatusCode::OK, "{resolved}");
    for field in [
        "identifier_verified",
        "payment_methods_verified",
        "profile_signature_verified",
        "key_continuity_verified",
        "transparency_inclusion_verified",
        "checkpoint_consistency_verified",
    ] {
        assert_eq!(resolved["verification"][field], true, "{field}: {resolved}");
    }
    let (status, quote) = d.post("/v1/quote", request.clone()).await;
    assert_eq!(status, StatusCode::OK, "{quote}");
    assert_eq!(quote["status"], "ok", "{quote}");
    assert_eq!(quote["recipient"]["identifier_verified"], true);
    let payload = format!("bitcoin:{}?amount=0.00021001", address(1));
    assert_eq!(quote["qr"], payload);
    let (_, pay) = d.post("/v1/pay", request.clone()).await;
    assert_eq!(pay["status"], "wallet_handoff");
    assert_eq!(pay["payment_payload"], payload);
    assert_eq!(pay["handoff"]["daemon_executes_payment"], false);
    let (_, send) = d.post("/v1/send", request.clone()).await;
    assert_eq!(send["status"], "ok");
    assert_eq!(send["mode"], "preview_only");
    assert_eq!(send["payload"], payload);
    assert_eq!(send["identifier_verified"], true);

    // Independently consume the actual HTTP-emitted quote through the real CLI.
    let path = d.home.path().join("http-quote.json");
    std::fs::write(&path, serde_json::to_vec(&quote).unwrap()).unwrap();
    for (amount, network, success, tampered) in [
        (21_001, "regtest", true, false),
        (21_000, "regtest", false, false),
        (21_001, "mainnet", false, false),
        (21_001, "regtest", false, true),
    ] {
        let mut input = quote.clone();
        if tampered {
            input["qr"] = json!(format!("bitcoin:{}?amount=0.00021001", address(2)));
            input["selected_method"]["address"] = json!(address(2));
        }
        std::fs::write(&path, serde_json::to_vec(&input).unwrap()).unwrap();
        let output = std::process::Command::new("cargo")
            .args([
                "run",
                "--offline",
                "--quiet",
                "--locked",
                "-p",
                "satspath-cli",
                "--",
                "check-handoff",
            ])
            .arg(&path)
            .args([
                "--recipient",
                ALIAS,
                "--destination",
                &address(1),
                "--amount-sats",
                &amount.to_string(),
                "--network",
                network,
            ])
            .current_dir(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
            .output()
            .unwrap();
        assert_eq!(
            output.status.success(),
            success,
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        if success {
            let checked: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(checked["approval_granted"], false);
            assert_eq!(checked["requires_host_wallet_approval"], true);
            assert_eq!(checked["payment_payload"], payload);
        }
    }
    assert_intent_policy(&d, &quote).await;
    let snapshot = d.snapshot();
    let pin = satspath_core::CheckpointStore::new(d.home.path())
        .load()
        .unwrap();
    assert!(!pin.is_empty());
    d.restart();
    assert_eq!(d.snapshot(), snapshot);
    assert_eq!(
        serde_json::to_value(
            satspath_core::CheckpointStore::new(d.home.path())
                .load()
                .unwrap()
        )
        .unwrap(),
        serde_json::to_value(pin).unwrap()
    );
    let (_, again) = d.post("/v1/quote", request).await;
    assert_eq!(again["qr"], quote["qr"]);
    assert_eq!(again["recipient"]["identifier_verified"], true);
    assert_eq!(
        verify(&d, &pending["challenge_id"]).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(d.snapshot(), snapshot);
    let production_quote = quote_after_production_process_restart(&d).await;
    assert_eq!(production_quote["qr"], quote["qr"]);
    assert_eq!(production_quote["recipient"]["identifier_verified"], true);
    d.restart();
    let (status, unrelated) = d
        .post(
            "/v1/profile/methods",
            json!({"lightning_address":"alice@example.net"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{unrelated}");
    assert_eq!(
        unrelated["signed_profile"]["profile"]["method_verifications"],
        attached["signed_profile"]["profile"]["method_verifications"]
    );
    let (_, still_payable) = d
        .post("/v1/quote", json!({"recipient":ALIAS,"amount_sats":21_001}))
        .await;
    assert_eq!(still_payable["status"], "ok", "{still_payable}");
    assert_eq!(still_payable["recipient"]["identifier_verified"], true);
    let (status, replaced) = d
        .post("/v1/profile/methods", json!({"onchain_address":address(2)}))
        .await;
    assert_eq!(status, StatusCode::OK, "{replaced}");
    d.restart();
    for path in ["/v1/quote", "/v1/pay", "/v1/send"] {
        let (_, denied) = d
            .post(path, json!({"recipient":ALIAS,"amount_sats":21_001}))
            .await;
        assert_eq!(denied["status"], "no_route", "{path}: {denied}");
    }
}

async fn assert_intent_policy(d: &Daemon, wire_quote: &Value) {
    use satspath_core::{
        transparency::{GossipObservation, WitnessCosignature},
        ResolverSource,
    };
    use satspath_router::wallet_executor::{
        prepare_payment_intent, HandoffTransparencyEvidence, HandoffTrust,
    };
    let store = TransactionalTransparencyStore::open_read_only(d.home.path()).unwrap();
    let log = store.load_log().unwrap();
    let cp = log.checkpoints().last().unwrap();
    let pins_home = tempfile::tempdir().unwrap();
    let pins = satspath_core::CheckpointStore::new(pins_home.path());
    pins.pin_verified(cp).unwrap();
    let witness = generate_identity_keypair();
    let mut sig = WitnessCosignature {
        version: 1,
        witness_id: "fixture-witness".into(),
        witness_pubkey: hex::encode(witness.public_key.serialize()),
        checkpoint_hash: cp.checkpoint_hash().unwrap(),
        tree_size: cp.log_size,
        timestamp: now(),
        signature: String::new(),
    };
    sig.signature =
        satspath_core::crypto::sign_message(&sig.signing_message(), &witness.secret_key);
    let observer = generate_identity_keypair();
    let gossip = GossipObservation::sign(cp.clone(), &observer.secret_key, now()).unwrap();
    let trust = HandoffTrust {
        checkpoints: Mutex::new(pins),
        witness_quorum: 1,
        witness_pubkeys: vec![sig.witness_pubkey.clone()],
        observer_pubkeys: vec![gossip.observer_pubkey.clone()],
    };
    let evidence = HandoffTransparencyEvidence {
        current_state_proof: log.prove_state(&identifier_hash(ALIAS)).unwrap(),
        witness_cosignatures: vec![sig],
        gossip_observations: vec![gossip],
    };
    let quote: satspath_router::QuoteResponse = serde_json::from_value(wire_quote.clone()).unwrap();
    let intent = prepare_payment_intent(
        &store,
        &trust,
        &evidence,
        &quote,
        BitcoinNetwork::Regtest,
        21_001,
        100_000,
        vec![ResolverSource::LocalRegistry],
    )
    .unwrap();
    assert_eq!(intent.destination, address(1));
    assert_eq!(intent.amount_sats, 21_001);
    assert!(intent.verification_status.identifier_verified);
    assert!(intent.clone().approve(false).is_err());
    assert_eq!(intent.clone().approve(true).unwrap().intent(), &intent);
    for (key, value) in [
        (
            "qr",
            json!(format!("bitcoin:{}?amount=0.00021001", address(2))),
        ),
        (
            "qr",
            json!(format!("bitcoin:{}?amount=0.00021000", address(1))),
        ),
    ] {
        let mut changed = wire_quote.clone();
        changed[key] = value;
        let changed = serde_json::from_value(changed).unwrap();
        assert!(prepare_payment_intent(
            &store,
            &trust,
            &evidence,
            &changed,
            BitcoinNetwork::Regtest,
            21_001,
            100_000,
            vec![ResolverSource::LocalRegistry]
        )
        .is_err());
        let approved = intent.clone().approve(true).unwrap();
        assert!(
            satspath_router::wallet_executor::execute_quote_handoff(
                &NoSpend,
                &store,
                &trust,
                &evidence,
                &changed,
                approved,
                &satspath_core::execution::ExecutionGatePolicy::testnet_default(),
            )
            .await
            .is_err(),
            "post-approval changes must fail before any host call"
        );
    }
    assert!(prepare_payment_intent(
        &store,
        &trust,
        &evidence,
        &quote,
        BitcoinNetwork::Mainnet,
        21_001,
        100_000,
        vec![ResolverSource::LocalRegistry]
    )
    .is_err());
    let disabled = satspath_core::execution::ExecutionGatePolicy {
        allow_testnet_execution: false,
        ..Default::default()
    };
    assert!(satspath_router::wallet_executor::execute_quote_handoff(
        &NoSpend,
        &store,
        &trust,
        &evidence,
        &quote,
        intent.approve(true).unwrap(),
        &disabled,
    )
    .await
    .is_err());
}

/// Reopen the no-mock registration in the actual release-code daemon binary.
/// Its build has no test CA/client field, and it receives no mock/trust override.
async fn quote_after_production_process_restart(d: &Daemon) -> Value {
    use std::process::{Command, Stdio};
    let built = Command::new("cargo")
        .args([
            "build",
            "--offline",
            "--quiet",
            "--message-format=json",
            "--locked",
            "-p",
            "satspathd",
        ])
        .current_dir(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
        .output()
        .unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    d.server.unblock();
    d.task.abort();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let bind = listener.local_addr().unwrap();
    drop(listener);
    let executable = String::from_utf8_lossy(&built.stdout)
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .find_map(|message| {
            (message["reason"] == "compiler-artifact"
                && message["target"]["name"] == "satspathd"
                && message["target"]["kind"] == json!(["bin"]))
            .then(|| message["executable"].as_str().map(std::path::PathBuf::from))
            .flatten()
        })
        .expect("Cargo should report the production satspathd binary");
    struct Process(std::process::Child);
    impl Drop for Process {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut process = Process(
        Command::new(executable)
            .env_clear()
            .env("SATSPATHD_AUTH_TOKEN", TOKEN)
            .env("SATSPATH_FEE_SOURCES", "")
            .env("TOKIO_WORKER_THREADS", "2")
            .args([
                "--no-open",
                "--network",
                "regtest",
                "--bind",
                &bind.to_string(),
                "--home",
            ])
            .arg(d.home.path())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let client = Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let base = format!("http://{bind}");
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        assert!(
            process.0.try_wait().unwrap().is_none(),
            "production daemon exited during restart"
        );
        if client
            .get(format!("{base}/health"))
            .send()
            .await
            .is_ok_and(|response| response.status() == StatusCode::OK)
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "production daemon startup timed out"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let response = client
        .post(format!("{base}/v1/quote"))
        .bearer_auth(TOKEN)
        .json(&json!({"recipient":ALIAS,"amount_sats":21_001}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let quote: Value = response.json().await.unwrap();
    assert_eq!(quote["status"], "ok", "{quote}");
    quote
}

/// Contract sentinel, not a named-wallet adapter: reaching any callback fails
/// the test. No transaction, simulated receipt or settlement is manufactured.
struct NoSpend;
#[async_trait::async_trait]
impl satspath_core::execution::WalletExecutor for NoSpend {
    fn network(&self) -> BitcoinNetwork {
        BitcoinNetwork::Regtest
    }
    async fn pay_bolt11(
        &self,
        _: &str,
        _: Option<u64>,
    ) -> satspath_core::Result<satspath_core::execution::PaymentReceipt> {
        panic!("no host dispatch allowed")
    }
    async fn send_onchain(
        &self,
        _: &str,
        _: u64,
        _: Option<u64>,
    ) -> satspath_core::Result<satspath_core::execution::OnchainReceipt> {
        panic!("no host dispatch allowed")
    }
    async fn sign_and_broadcast_psbt(&self, _: &str) -> satspath_core::Result<String> {
        panic!("no host dispatch allowed")
    }
    async fn send_onchain_with_max_fee(
        &self,
        _: &str,
        _: u64,
        _: u64,
    ) -> satspath_core::Result<satspath_core::execution::OnchainReceipt> {
        panic!("no host dispatch allowed")
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_domain_challenge_wrong_alias_body_redirect_and_expiry_do_not_publish() {
    let domain = Domain::start();
    let d = Daemon::start(domain.client.clone());
    let pending = challenge(&d, None).await;
    let snapshot = d.snapshot();
    let (status, _) = d
        .post(
            "/v1/onboarding/verify",
            json!({"alias":"bob@example.com","challenge_id":pending["challenge_id"]}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    for body in ["{}".to_string(), "x".repeat(16 * 1024 + 1)] {
        domain.publish(&body);
        assert_eq!(
            verify(&d, &pending["challenge_id"]).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(d.snapshot(), snapshot);
    }
    domain.publish(pending["body"].as_str().unwrap());
    *domain.status.lock().unwrap() = 302;
    assert_eq!(
        verify(&d, &pending["challenge_id"]).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(d.snapshot(), snapshot);
    *domain.status.lock().unwrap() = 200;
    let connection =
        rusqlite::Connection::open(d.home.path().join("satspath-transparency-v1.sqlite3")).unwrap();
    connection
        .execute(
            "UPDATE alias_challenges SET expires_at=?1 WHERE challenge_id=?2",
            rusqlite::params![now() - 1, pending["challenge_id"].as_str().unwrap()],
        )
        .unwrap();
    assert_eq!(
        verify(&d, &pending["challenge_id"]).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(d.snapshot(), snapshot);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn untrusted_tls_private_aliases_and_supplied_evidence_cannot_authorize() {
    let domain = Domain::start();
    let d = Daemon::start(domain.untrusted_client.clone());
    let pending = challenge(&d, None).await;
    domain.publish(pending["body"].as_str().unwrap());
    let snapshot = d.snapshot();
    assert_eq!(
        verify(&d, &pending["challenge_id"]).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(d.snapshot(), snapshot);
    let (status, _) = d
        .post(
            "/v1/onboarding/verify",
            json!({"alias":ALIAS,
        "challenge_id":pending["challenge_id"],"body":pending["body"],"dnssec_validated":true}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    for alias in [
        "alice@127.0.0.1",
        "alice@169.254.169.254",
        "alice@localhost.localdomain",
        "alice@example.com:443",
        "alice@example.com/evil",
    ] {
        let (status, body) = d
            .post(
                "/v1/onboarding/challenge",
                json!({"alias":alias,"methods":{"onchain_address":address(1)}}),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(d.snapshot(), snapshot);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_commit_failure_rolls_back_profile_attestation_challenge_and_claim() {
    let domain = Domain::start();
    for claiming in [false, true] {
        let d = Daemon::start(domain.client.clone());
        let id = if claiming {
            let record = satspath_core::create_invite_record(
                ALIAS,
                21_001,
                None,
                "fixture-sender".into(),
                3600,
            );
            let id = record.invite_id.clone();
            InviteStore::open(d.home.path())
                .unwrap()
                .insert(record)
                .unwrap();
            Some(id)
        } else {
            None
        };
        let pending = challenge(&d, id.as_deref()).await;
        domain.publish(pending["body"].as_str().unwrap());
        let snapshot = d.snapshot();
        let db = rusqlite::Connection::open(d.home.path().join("satspath-transparency-v1.sqlite3"))
            .unwrap();
        db.execute_batch("CREATE TRIGGER refuse_checkpoint BEFORE INSERT ON checkpoints BEGIN SELECT RAISE(ABORT,'injected failure'); END;").unwrap();
        assert_eq!(
            verify(&d, &pending["challenge_id"]).await.0,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(d.snapshot(), snapshot);
        let store = TransactionalTransparencyStore::open_read_only(d.home.path()).unwrap();
        assert!(store
            .alias_challenge(pending["challenge_id"].as_str().unwrap(), now())
            .unwrap()
            .is_some());
        assert!(store.claimed_invites().unwrap().is_empty());
        assert!(store.registration_wallet().unwrap().is_none());
        let attestations: i64 = db
            .query_row("SELECT COUNT(*) FROM identifier_attestations", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(attestations, 0);
        db.execute_batch("DROP TRIGGER refuse_checkpoint").unwrap();
        assert_eq!(verify(&d, &pending["challenge_id"]).await.0, StatusCode::OK);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn consumed_authorization_cannot_be_rebound_to_another_signed_candidate() {
    let domain = Domain::start();
    let d = Daemon::start(domain.client.clone());
    let challenge = challenge(&d, None).await;
    let store = TransactionalTransparencyStore::open_read_only(d.home.path()).unwrap();
    let raw = store
        .alias_challenge(challenge["challenge_id"].as_str().unwrap(), now())
        .unwrap()
        .unwrap();
    let mut changed: PendingRegistration = serde_json::from_str(&raw).unwrap();
    changed.signed_profile.profile.nonce = Some(generate_nonce());
    changed.signed_profile = sign_profile(
        changed.signed_profile.profile.clone(),
        &load_identity_key(
            d.home.path(),
            &changed.signed_profile.profile.identity_pubkey,
        )
        .unwrap(),
    )
    .unwrap();
    changed.event.profile_hash = profile_hash(&changed.signed_profile).unwrap();
    let before = d.snapshot();
    assert!(finish_registration(&d.state, &raw, changed).is_err());
    assert_eq!(d.snapshot(), before);
    assert!(store
        .alias_challenge(challenge["challenge_id"].as_str().unwrap(), now())
        .unwrap()
        .is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expired_cancelled_wrong_alias_and_changed_wallet_claims_are_rejected() {
    let domain = Domain::start();
    let d = Daemon::start(domain.client.clone());
    let mut record =
        satspath_core::create_invite_record(ALIAS, 21_001, None, "fixture-sender".into(), 3600);
    let id = record.invite_id.clone();
    let mut invites = InviteStore::open(d.home.path()).unwrap();
    invites.insert(record.clone()).unwrap();
    let before = d.snapshot();
    let (status,_)=d.post("/v1/onboarding/challenge",json!({"alias":"bob@example.com","methods":{"onchain_address":address(1)},"invite_id":id})).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(d.snapshot(), before);
    let pending = challenge(&d, Some(&id)).await;
    domain.publish(pending["body"].as_str().unwrap());
    invites.cancel(&id).unwrap();
    let cancelled_before = d.snapshot();
    assert_eq!(
        verify(&d, &pending["challenge_id"]).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(d.snapshot(), cancelled_before);
    record.status = InviteStatus::Created;
    record.expires_at = now() - 1;
    invites.insert(record).unwrap();
    let expired_before = d.snapshot();
    let (status, _) = d
        .post(
            "/v1/onboarding/challenge",
            json!({"alias":ALIAS,"methods":{"onchain_address":address(1)},"invite_id":id}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(d.snapshot(), expired_before);
    let self_pending = challenge(&d, None).await;
    domain.publish(self_pending["body"].as_str().unwrap());
    let mut changed = load_wallet(d.home.path()).unwrap();
    changed.lightning_address = Some("other@example.com".into());
    save_wallet(d.home.path(), &changed).unwrap();
    let changed_before = d.snapshot();
    assert_eq!(
        verify(&d, &self_pending["challenge_id"]).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(d.snapshot(), changed_before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn real_domain_claim_is_atomic_separate_and_single_use() {
    let domain = Domain::start();
    let mut d = Daemon::start(domain.client.clone());
    let operator = load_wallet(d.home.path()).unwrap();
    let (_, sent) = d
        .post("/v1/send", json!({"recipient":ALIAS,"amount_sats":21_001}))
        .await;
    assert_eq!(sent["status"], "invite", "{sent}");
    let url = url::Url::parse(sent["claim_url"].as_str().unwrap()).unwrap();
    assert_eq!(url.path(), "/claim");
    assert_eq!(url.host_str(), Some("127.0.0.1"));
    let id = url
        .query_pairs()
        .find(|(key, _)| key == "invite_id")
        .unwrap()
        .1
        .into_owned();
    let pending = challenge(&d, Some(&id)).await;
    domain.publish(pending["body"].as_str().unwrap());
    let (a, b) = tokio::join!(
        verify(&d, &pending["challenge_id"]),
        verify(&d, &pending["challenge_id"])
    );
    assert_eq!(
        [a.0, b.0]
            .iter()
            .filter(|&&status| status == StatusCode::OK)
            .count(),
        1,
        "{a:?} {b:?}"
    );
    let body = if a.0 == StatusCode::OK { a.1 } else { b.1 };
    assert_ne!(
        body["signed_profile"]["profile"]["identity_pubkey"],
        json!(operator.identity_pubkey)
    );
    assert_eq!(
        serde_json::to_value(load_wallet(d.home.path()).unwrap()).unwrap(),
        serde_json::to_value(operator).unwrap()
    );
    let receiver: SignedPaymentProfile =
        serde_json::from_value(body["signed_profile"].clone()).unwrap();
    let issued = now() - 1;
    let proof = build_signature_attestation(
        &receiver.profile.methods[0],
        &receiver.profile.identity_pubkey,
        ProofType::OnchainAddressSignature,
        &secp256k1::SecretKey::from_slice(&[1; 32]).unwrap(),
        issued,
        Some(issued + 3600),
    )
    .unwrap();
    let operator_wallet = serde_json::to_value(load_wallet(d.home.path()).unwrap()).unwrap();
    let (status, attached) = d
        .post(
            "/v1/profile/methods/proof",
            json!({"alias":ALIAS,"verification":proof}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{attached}");
    assert_eq!(
        serde_json::to_value(load_wallet(d.home.path()).unwrap()).unwrap(),
        operator_wallet
    );
    // Recover a missing/stale JSON mirror from the committed SQLite receipt.
    std::fs::write(
        d.home
            .path()
            .join(satspath_core::invite_store::INVITES_FILE),
        b"{}",
    )
    .unwrap();
    d.restart();
    let (_, resolved) = d.post("/v1/resolve", json!({"alias":ALIAS})).await;
    assert_eq!(resolved["verification"]["identifier_verified"], true);
    assert_eq!(resolved["verification"]["payment_methods_verified"], true);
    let (_, quote) = d
        .post("/v1/quote", json!({"recipient":ALIAS,"amount_sats":21_001}))
        .await;
    assert_eq!(quote["status"], "ok", "{quote}");
    let response = Client::new()
        .get(format!("{}/v1/claim?invite_id={id}", d.base))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(response["is_claimable"], false);
    assert_eq!(response["status"], "claimed_with_public_profile");
    let (_, notifications) = d
        .post("/v1/invites/notifications/read-all", json!({}))
        .await;
    assert!(notifications.get("error").is_none(), "{notifications}");
    let mirror = InviteStore::open(d.home.path()).unwrap();
    assert_eq!(
        mirror.get(&id).unwrap().status,
        InviteStatus::ClaimedWithPublicProfile
    );
    assert_eq!(mirror.notifications().len(), 1);
    assert!(mirror.notifications()[0].read);
    for index in 0..8 {
        let recipient = format!("pending{index}@unknown.invalid");
        let get = Client::new()
            .get(format!("{}/v1/invites/notifications", d.base))
            .bearer_auth(TOKEN);
        let (sent, synced) = tokio::join!(
            d.post(
                "/v1/send",
                json!({"recipient":recipient,"amount_sats":1000})
            ),
            get.send()
        );
        assert_eq!(sent.1["status"], "invite", "{:?}", sent.1);
        assert_eq!(synced.unwrap().status(), StatusCode::OK);
    }
    let mut mirror = InviteStore::open(d.home.path()).unwrap();
    assert_eq!(
        mirror.list().unwrap().len(),
        9,
        "notification recovery cannot lose concurrent invites"
    );
    assert_eq!(mirror.notifications().len(), 1, "recovery is idempotent");
    let (_, failed) = d
        .post(
            "/v1/onboarding/challenge",
            json!({"alias":ALIAS,"methods":{"onchain_address":address(1)},"invite_id":id}),
        )
        .await;
    assert!(failed.get("error").is_some());
    // Public metadata inspection is a bounded indexed read, not a replay of all
    // unrelated history. Corruption must still block resolution/payment routes.
    let db = rusqlite::Connection::open(
        d.home
            .path()
            .join(satspath_core::transparency::TRANSPARENCY_DB_FILE),
    )
    .unwrap();
    db.execute("UPDATE checkpoints SET checkpoint_json='{}'", [])
        .unwrap();
    let inspection = Client::new()
        .get(format!("{}/v1/claim?invite_id={id}", d.base))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(inspection["status"], "claimed_with_public_profile");
    let (_, denied) = d
        .post("/v1/quote", json!({"recipient":ALIAS,"amount_sats":21_001}))
        .await;
    assert_eq!(
        denied["status"], "no_route",
        "corruption cannot authorize payment"
    );
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn methodless_onboarding_lifecycle_proofs_replacement_removal_and_restart() {
    let domain = Domain::start();
    let mut d = Daemon::start(domain.client.clone());

    let (status, pending) = d
        .post("/v1/onboarding/challenge", json!({"alias": ALIAS}))
        .await;
    assert_eq!(status, StatusCode::OK, "{pending}");
    domain.publish(pending["body"].as_str().unwrap());

    d.restart();
    let (status, registered) = verify(&d, &pending["challenge_id"]).await;
    assert_eq!(status, StatusCode::OK, "{registered}");

    let signed: SignedPaymentProfile =
        serde_json::from_value(registered["signed_profile"].clone()).unwrap();
    let identity_pubkey = signed.profile.identity_pubkey.clone();
    assert!(
        signed.profile.methods.is_empty(),
        "methodless registration must start with empty methods"
    );
    assert!(
        !signed.profile.revoked,
        "newly registered identity must not be revoked"
    );

    // Replay of the same challenge must be denied.
    let (replay_status, replay_body) = verify(&d, &pending["challenge_id"]).await;
    assert!(
        replay_status.is_client_error(),
        "replaying verified challenge must fail: {replay_status} {replay_body}"
    );

    // Quoting an identity with no methods must return no_route.
    let quote_req = json!({"recipient": ALIAS, "amount_sats": 21_001});
    let (_, quote_empty) = d.post("/v1/quote", quote_req.clone()).await;
    assert_eq!(quote_empty["status"], "no_route", "{quote_empty}");

    // Add an on-chain address; quote must remain no_route until ownership proof is attached.
    let (status, added_onchain) = d
        .post(
            "/v1/profile/methods",
            json!({"onchain_address": address(1)}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{added_onchain}");
    let (_, quote_unproven) = d.post("/v1/quote", quote_req.clone()).await;
    assert_eq!(
        quote_unproven["status"], "no_route",
        "unproven onchain method must not be routable: {quote_unproven}"
    );

    let after_onchain: SignedPaymentProfile =
        serde_json::from_value(added_onchain["signed_profile"].clone()).unwrap();
    let issued = now() - 1;
    let proof = build_signature_attestation(
        &after_onchain.profile.methods[0],
        &after_onchain.profile.identity_pubkey,
        ProofType::OnchainAddressSignature,
        &secp256k1::SecretKey::from_slice(&[1; 32]).unwrap(),
        issued,
        Some(issued + 3600),
    )
    .unwrap();
    let before_check = d.snapshot();
    let (status, result) = d
        .post(
            "/v1/profile/methods/proof",
            json!({"verification":proof,"verify_only":true}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result, json!({"verified":true,"activated":false}));
    assert_eq!(before_check, d.snapshot());
    let (_, still_empty) = d.post("/v1/quote", quote_req.clone()).await;
    assert_eq!(still_empty["status"], "no_route");
    let (status, attached) = d
        .post("/v1/profile/methods/proof", json!({"verification": proof}))
        .await;
    assert_eq!(status, StatusCode::OK, "{attached}");

    // Add a lightning address and verify the existing on-chain proof is preserved in read-only storage.
    let (status, added_ln) = d
        .post(
            "/v1/profile/methods",
            json!({"lightning_address": "test@example.com"}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{added_ln}");

    let stored_with_ln = TransactionalTransparencyStore::open_read_only(d.home.path())
        .unwrap()
        .profile(ALIAS)
        .unwrap()
        .unwrap();
    assert_eq!(stored_with_ln.profile.methods.len(), 2);
    assert_eq!(stored_with_ln.profile.method_verifications.len(), 1);
    let (status, replaced) = d
        .post(
            "/v1/profile/methods",
            json!({"onchain_address": address(2)}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{replaced}");
    let stored_replaced = TransactionalTransparencyStore::open_read_only(d.home.path())
        .unwrap()
        .profile(ALIAS)
        .unwrap()
        .unwrap();
    assert!(stored_replaced.profile.method_verifications.is_empty());
    assert_ne!(
        stored_replaced.profile.methods,
        stored_with_ln.profile.methods
    );
    let (status, removed) = d
        .post(
            "/v1/profile/methods",
            json!({"remove_methods": ["onchain", "lightning"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{removed}");
    let stored_empty = TransactionalTransparencyStore::open_read_only(d.home.path())
        .unwrap()
        .profile(ALIAS)
        .unwrap()
        .unwrap();
    assert_eq!(stored_empty.profile.identity_pubkey, identity_pubkey);
    assert!(stored_empty.profile.methods.is_empty());
    assert!(!stored_empty.profile.revoked);

    // Restart and confirm methods can be re-added under the same identity.
    d.restart();
    let (status, readded) = d
        .post(
            "/v1/profile/methods",
            json!({"onchain_address": address(1)}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{readded}");
    let stored_readded = TransactionalTransparencyStore::open_read_only(d.home.path())
        .unwrap()
        .profile(ALIAS)
        .unwrap()
        .unwrap();
    assert_eq!(stored_readded.profile.identity_pubkey, identity_pubkey);
    assert_eq!(stored_readded.profile.methods.len(), 1);
    assert_eq!(
        stored_readded.profile.methods,
        after_onchain.profile.methods
    );
    assert!(!stored_readded.profile.revoked);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn methodless_onboarding_rejects_null_or_empty_methods_and_does_not_inherit_wallet() {
    let domain = Domain::start();
    let d = Daemon::start(domain.client.clone());

    let mut wallet = load_wallet(d.home.path()).unwrap();
    wallet.onchain_address = Some(address(1));
    save_wallet(d.home.path(), &wallet).unwrap();
    let before = d.snapshot();

    for methods in [json!(null), json!({})] {
        let (status, error) = d
            .post(
                "/v1/onboarding/challenge",
                json!({"alias": ALIAS, "methods": methods}),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    }
    assert_eq!(d.snapshot(), before);
    let (status, error) = d
        .post("/v1/onboarding/challenge", json!({"alias":ALIAS}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{error}");
    assert_eq!(d.snapshot(), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn methodless_invite_can_add_destinations_without_changing_operator() {
    let domain = Domain::start();
    let d = Daemon::start(domain.client.clone());
    let operator = serde_json::to_value(load_wallet(d.home.path()).unwrap()).unwrap();
    let invite = satspath_core::create_invite_record(ALIAS, 1000, None, "sender".into(), 3600);
    let id = invite.invite_id.clone();
    InviteStore::open(d.home.path())
        .unwrap()
        .insert(invite)
        .unwrap();
    let (status, pending) = d
        .post(
            "/v1/onboarding/challenge",
            json!({"alias":ALIAS, "invite_id":id}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{pending}");
    domain.publish(pending["body"].as_str().unwrap());
    let (status, registered) = verify(&d, &pending["challenge_id"]).await;
    assert_eq!(status, StatusCode::OK, "{registered}");
    let (status, added) = d
        .post(
            "/v1/profile/methods",
            json!({"alias":ALIAS,"onchain_address":address(2)}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{added}");
    assert_eq!(
        added["signed_profile"]["profile"]["identity_pubkey"],
        registered["signed_profile"]["profile"]["identity_pubkey"]
    );
    assert_eq!(
        added["signed_profile"]["profile"]["methods"][0]["address"],
        address(2)
    );
    let (status, _) = d
        .post(
            "/v1/profile/methods",
            json!({"alias":"other@example.com","onchain_address":address(1)}),
        )
        .await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(
        operator,
        serde_json::to_value(load_wallet(d.home.path()).unwrap()).unwrap()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chello_alias_only_claim_uses_real_daemon_with_local_https() {
    let alias = "chello@satspath.com";
    let scratch = tempfile::tempdir().unwrap();
    let proof_path = scratch.path().join("proof.json");
    let sdk_node = std::env::var_os("SATSPATH_MANAGED_CLAIM_NODE");
    let domain = Domain::for_host(
        "satspath.com",
        sdk_node.as_ref().map(|_| proof_path.clone()),
    );
    let mut daemon = Daemon::start(domain.client.clone());
    if let Some(node) = sdk_node {
        let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../sdk/alias-claim/daemon-rehearsal.mjs");
        let daemon_url = daemon.base.clone();
        let output = tokio::task::spawn_blocking(move || {
            std::process::Command::new(node)
                .arg(script)
                .arg(daemon_url)
                .arg(proof_path)
                .env("SATSPATH_TEST_DAEMON_TOKEN", TOKEN)
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        daemon.restart();
        let registry = TransactionalTransparencyStore::open_read_only(daemon.home.path()).unwrap();
        let persisted = registry.profile(alias).unwrap().expect("alias committed");
        assert!(verify_signed_profile(&persisted).unwrap());
        assert!(persisted.profile.methods.is_empty());
        let (status, _) = daemon
            .post("/v1/onboarding/challenge", json!({"alias":alias}))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        return;
    }
    let (status, pending) = daemon
        .post("/v1/onboarding/challenge", json!({"alias":alias}))
        .await;
    assert_eq!(status, StatusCode::OK, "{pending}");
    domain.publish(pending["body"].as_str().unwrap());
    let (status, registered) = daemon
        .post(
            "/v1/onboarding/verify",
            json!({"alias":alias,"challenge_id":pending["challenge_id"]}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{registered}");
    assert_eq!(registered["signed_profile"]["profile"]["alias"], alias);
    assert_eq!(
        registered["signed_profile"]["profile"]["methods"],
        json!([])
    );
    assert_eq!(registered["moves_funds"], false);
    domain.publish("");
    daemon.restart();
    let (status, _) = daemon
        .post("/v1/onboarding/challenge", json!({"alias":alias}))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}
