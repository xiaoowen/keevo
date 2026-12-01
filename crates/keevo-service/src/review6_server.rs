// 第六轮评审补丁中的服务端测试（docs/reviews/2026-12-01-model-review-round6.md），由 server.rs 的测试模块 include!。
fn review6_login(svc: &VaultService) -> String {
    let mut vault = lock(&svc.vault);
    crate::write::apply(
        &mut vault,
        &WriteRequest {
            extension_public: [6; 32],
            pairing_name: "fixture".into(),
            browser: "fixture".into(),
            site: "https://github.com".into(),
            op: WriteOp::Save {
                title: "GitHub".into(),
                username: "fixture-user".into(),
                password: keevo_ipc::message::SecretText::new("fixture-original"),
            },
        },
    )
    .unwrap()
}

#[test]
fn review6_ip4_recent_reveals_usage_beyond_search_control() {
    let (svc, dir) = service();
    let first = review6_login(&svc);
    let second = review6_login(&svc);
    let mut vault = lock(&svc.vault);
    vault
        .record_use(crate::backend::parse_id(&first).unwrap(), 100)
        .unwrap();
    vault
        .record_use(crate::backend::parse_id(&second).unwrap(), 200)
        .unwrap();
    let search_before = CoreBackend::new(&vault).search("GitHub");
    let recent_before = CoreBackend::new(&vault).recent();
    vault
        .record_use(crate::backend::parse_id(&first).unwrap(), 300)
        .unwrap();
    assert_eq!(search_before, CoreBackend::new(&vault).search("GitHub"));
    assert_ne!(recent_before, CoreBackend::new(&vault).recent());
    drop(vault);
    fs::remove_dir_all(dir).unwrap();
}
fn review6_call(
    client: &mut ExtensionClient,
    socket: &mut UnixStream,
    call: keevo_ipc::message::Call,
) -> keevo_ipc::message::ServerMessage {
    let (_, frame) = client.request(call).unwrap();
    write_socket_frame(socket, &frame).unwrap();
    loop {
        let reply = read_socket_frame(socket).unwrap();
        let (_, events) = client.on_frame(&reply).unwrap();
        for e in events {
            if let ClientEvent::Message(m) = e
                && !matches!(m, keevo_ipc::message::ServerMessage::Event { .. })
            {
                return m;
            }
        }
    }
}
#[test]
fn review6_ip3_invalid_scheme_must_not_bypass_lookalike_quota() {
    use keevo_ipc::message::{Call, CallResult, ServerMessage};
    let (svc, dir) = service();
    review6_login(&svc);
    let (mut c, mut s) = pair_over_socket(&svc);
    for n in 0..60 {
        let _ = review6_call(
            &mut c,
            &mut s,
            Call::Candidates {
                url: format!("https://site{n}.example"),
            },
        );
    }
    let denied = review6_call(
        &mut c,
        &mut s,
        Call::Candidates {
            url: "https://githab.com".into(),
        },
    );
    assert!(matches!(
        denied,
        ServerMessage::Err {
            error: keevo_ipc::message::ErrorBody {
                code: keevo_ipc::message::ErrorCode::NotAuthorized
            },
            ..
        }
    ));
    let result = review6_call(
        &mut c,
        &mut s,
        Call::Candidates {
            url: "ftp://githab.com".into(),
        },
    );
    drop(s);
    fs::remove_dir_all(dir).unwrap();
    assert!(
        !matches!(
            result,
            ServerMessage::Ok {
                result: CallResult::Candidates {
                    lookalike: Some(_),
                    ..
                },
                ..
            }
        ),
        "non-http URL discloses saved domain after normal quota is exhausted: {result:?}"
    );
}
#[test]
fn review6_ip2_revoked_pairing_cannot_commit_update() {
    struct Revoke(Mutex<Option<VaultService>>);
    impl PairingPrompt for Revoke {
        fn confirm(&self, _: [u8; 6], _: &str, _: &str, _: Instant) -> bool {
            false
        }
        fn confirm_update(&self, r: &WriteRequest, _: bool, _: Instant) -> bool {
            lock(&self.0)
                .as_ref()
                .unwrap()
                .revoke(&r.extension_public)
                .unwrap();
            true
        }
    }
    let (mut svc, dir) = service();
    let id = review6_login(&svc);
    let (_, s) = pair_over_socket(&svc);
    let pk = svc.pairings()[0].extension_public;
    let prompt = Arc::new(Revoke(Mutex::new(None)));
    svc.prompt = prompt.clone();
    *lock(&prompt.0) = Some(svc.clone());
    let result = svc.write(&WriteRequest {
        extension_public: pk,
        pairing_name: "fixture".into(),
        browser: "fixture".into(),
        site: "https://github.com".into(),
        op: WriteOp::Update {
            item_id: id.clone(),
            title: "GitHub".into(),
            username: "fixture-user".into(),
            password: keevo_ipc::message::SecretText::new("fixture-new"),
        },
    });
    let value = CoreBackend::new(&lock(&svc.vault))
        .fill(&id)
        .unwrap()
        .password
        .clone();
    *lock(&prompt.0) = None;
    drop(s);
    fs::remove_dir_all(dir).unwrap();
    assert!(
        result.is_err() && value == "fixture-original",
        "revoked pairing still wrote: {result:?}"
    );
}
#[test]
fn review6_ip2_save_authorizes_only_the_new_item() {
    use keevo_ipc::service::PairingStore;
    let (svc, dir) = service();
    let old = review6_login(&svc);
    let (_, s) = pair_over_socket(&svc);
    let pk = svc.pairings()[0].extension_public;
    let new = svc
        .write(&WriteRequest {
            extension_public: pk,
            pairing_name: "fixture".into(),
            browser: "fixture".into(),
            site: "https://github.com".into(),
            op: WriteOp::Save {
                title: "github.com".into(),
                username: "fixture-user".into(),
                password: keevo_ipc::message::SecretText::new("fixture-new"),
            },
        })
        .unwrap();
    let mut cache = lock(&svc.pairings);
    assert_eq!(
        Live(&mut cache).fill_gate(&pk, &new, "https://github.com", Instant::now()),
        keevo_ipc::service::FillGate::Allowed
    );
    assert_eq!(
        Live(&mut cache).fill_gate(&pk, &old, "https://github.com", Instant::now()),
        keevo_ipc::service::FillGate::NeedsAuthorization
    );
    drop(cache);
    drop(s);
    fs::remove_dir_all(dir).unwrap();
}
#[test]
fn review6_ip6_deadline_lock_schedule_needs_pending_handoff() {
    let (svc, dir) = service();
    let (_, mut s) = pair_over_socket(&svc);
    let slot = Arc::clone(&lock(&svc.sessions).values().next().unwrap().1);
    // 处理记录 L4：handle() 中取连接锁一律经由 VaultService::conn（含读取 pairing_deadline 的短锁），放开时
    // 补发。评审原来用裸锁模拟这个短锁（修复后不会自动转绿，评审已说明）；这里改用生产代码同一个入口，
    // 检验的就是实际的交接点。
    let conn = svc.conn(&slot);
    let _deadline = conn.pairing_deadline();
    lock(&svc.vault).lock();
    svc.push_lock_state();
    assert!(slot.pending.load(Ordering::SeqCst));
    drop(conn);
    // This release site in handle() goes into read_socket_frame; it has no push_pending call.
    s.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let event = read_socket_frame(&mut s);
    drop(s);
    fs::remove_dir_all(dir).unwrap();
    assert!(
        event.is_ok(),
        "pending event has no sender until another frame or state change"
    );
}
/// L2 的第二条路径（处理记录）：等待确认期间锁定后又解锁，先前的确认不再有效。
#[test]
fn review6_ip2_relock_invalidates_pending_update() {
    struct Relock(Mutex<Option<(VaultService, keevo_crypto::AccountSecretKey)>>);
    impl PairingPrompt for Relock {
        fn confirm(&self, _: [u8; 6], _: &str, _: &str, _: Instant) -> bool {
            false
        }
        fn confirm_update(&self, _: &WriteRequest, _: bool, _: Instant) -> bool {
            let guard = lock(&self.0);
            let (svc, sk) = guard.as_ref().unwrap();
            let mut vault = lock(&svc.vault);
            vault.lock();
            vault.unlock("pw", sk).unwrap();
            drop(vault);
            svc.load_pairings().unwrap();
            true
        }
    }
    let (mut svc, dir, sk) = service_with_key();
    let id = review6_login(&svc);
    let (_, s) = pair_over_socket(&svc);
    let pk = svc.pairings()[0].extension_public;
    let prompt = Arc::new(Relock(Mutex::new(None)));
    svc.prompt = prompt.clone();
    *lock(&prompt.0) = Some((svc.clone(), sk));
    let result = svc.write(&WriteRequest {
        extension_public: pk,
        pairing_name: "fixture".into(),
        browser: "fixture".into(),
        site: "https://github.com".into(),
        op: WriteOp::Update {
            item_id: id.clone(),
            title: "GitHub".into(),
            username: "fixture-user".into(),
            password: keevo_ipc::message::SecretText::new("fixture-new"),
        },
    });
    let value = CoreBackend::new(&lock(&svc.vault))
        .fill(&id)
        .unwrap()
        .password
        .clone();
    *lock(&prompt.0) = None;
    drop(s);
    fs::remove_dir_all(dir).unwrap();
    assert!(
        result.is_err() && value == "fixture-original",
        "relocked vault still wrote: {result:?}"
    );
}
