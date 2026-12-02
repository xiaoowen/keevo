// 第六轮评审补丁中的服务端测试（docs/reviews/2026-12-01-model-review-round6.md），由 server.rs 的测试模块 include!。
/// 现在的解锁代次。放在函数里取：在写请求的字面量里直接 `lock(&svc.vault)`，锁守卫会活到整条语句结束，
/// 确认回调再拿保险库的锁就会死锁。
fn review6_epoch(svc: &VaultService) -> Option<u64> {
    lock(&svc.vault).unlock_epoch()
}

fn review6_login(svc: &VaultService) -> String {
    let mut vault = lock(&svc.vault);
    crate::write::apply(
        &mut vault,
        &WriteRequest {
            extension_public: [6; 32],
            pairing_name: "fixture".into(),
            browser: "fixture".into(),
            site: "https://github.com".into(),
            pairing_instance: 0,
            unlock_epoch: None,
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
        pairing_instance: svc.pairings()[0].instance, unlock_epoch: review6_epoch(&svc),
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
            pairing_instance: svc.pairings()[0].instance, unlock_epoch: review6_epoch(&svc),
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
        pairing_instance: svc.pairings()[0].instance, unlock_epoch: review6_epoch(&svc),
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


#[test]
#[allow(clippy::print_stderr)]
fn review6c_m2_equal_labels_do_not_disclose_usage() {
    use keevo_ipc::message::{Call, CallResult, ServerMessage};
    let (svc, dir) = service();
    let ids: Vec<_> = (0..21).map(|_| review6_login(&svc)).collect();
    let (mut client, mut socket) = pair_over_socket(&svc);
    let ask = |c: &mut ExtensionClient, s: &mut UnixStream| {
        match review6_call(c, s, Call::Candidates { url: "https://github.com/".into() }) {
            ServerMessage::Ok { result: CallResult::Candidates { items, .. }, .. } => {
                assert!(items.iter().all(|c| c.last_used.is_none()));
                items.into_iter().map(|c| c.item_id).collect::<Vec<_>>()
            }
            other => panic!("{other:?}"),
        }
    };
    let before = ask(&mut client, &mut socket);
    let omitted = ids.iter().find(|id| !before.contains(id)).unwrap();
    lock(&svc.vault).record_use(crate::backend::parse_id(omitted).unwrap(), 500).unwrap();
    let after = ask(&mut client, &mut socket);
    eprintln!("review6c M2: same order={} same membership={}", before == after,
        before.iter().all(|id| after.contains(id)));
    drop(socket);
    fs::remove_dir_all(dir).unwrap();
    assert_eq!(before, after, "unauthorized same-label candidates changed solely because of usage");
}

#[test]
fn review6c_l4_failed_drop_handoff_closes_without_deadlock() {
    let (svc, dir) = service();
    let (_, mut peer) = pair_over_socket(&svc);
    let slot = Arc::clone(&lock(&svc.sessions).values().next().unwrap().1);
    let svc2 = svc.clone();
    let slot2 = slot.clone();
    let (done_tx, done_rx) = std::sync::mpsc::channel();
    // Force a deterministic write error on the event socket. Its read half is
    // initially open; Drop must shut that half down too, waking the reader.
    slot.stream.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    slot.stream.shutdown(Shutdown::Write).unwrap();
    let t = std::thread::spawn(move || {
        let guard = svc2.conn(&slot2);
        slot2.pending.store(true, Ordering::SeqCst);
        drop(guard);
        done_tx.send(()).unwrap();
    });
    done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
    t.join().unwrap();
    assert!(slot.conn.try_lock().is_ok(), "connection mutex was not released");
    peer.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
    assert!(read_socket_frame(&mut peer).is_err());
    // The server-side read is shut down as well, not merely the failed write.
    let mut b = [0u8; 1];
    assert_eq!(std::io::Read::read(&mut &slot.stream, &mut b).unwrap(), 0);
    drop(peer);
    fs::remove_dir_all(dir).unwrap();
}


#[test]
fn review6c_m3_repairing_does_not_revive_pending_update() {
    struct Repair(Mutex<Option<VaultService>>);
    impl PairingPrompt for Repair {
        fn confirm(&self, _: [u8;6], _: &str, _: &str, _:Instant)->bool { true }
        fn confirm_update(&self, r:&WriteRequest, _:bool, _:Instant)->bool {
            use keevo_ipc::service::PairingStore;
            let svc = lock(&self.0).as_ref().unwrap().clone();
            let mut record = svc.pairings().into_iter().find(|p| p.extension_public == r.extension_public).unwrap();
            svc.revoke(&r.extension_public).unwrap();
            // Model completion of a new user-approved pairing with the same key,
            // through the exact durable store used by resolve_pairing.
            record.paired_at_ms += 1;
            record.name = "newly paired fixture".into();
            let mut vault = lock(&svc.vault);
            let mut cache = lock(&svc.pairings);
            Bound { vault:&mut vault, cache:&mut cache }.save(record).unwrap();
            true
        }
    }
    let (mut svc, dir) = service();
    let id = review6_login(&svc);
    let (_, socket) = pair_over_socket(&svc);
    let pk = svc.pairings()[0].extension_public;
    let prompt = Arc::new(Repair(Mutex::new(None)));
    svc.prompt = prompt.clone();
    *lock(&prompt.0) = Some(svc.clone());
    let result = svc.write(&WriteRequest { extension_public:pk, pairing_name:"fixture".into(),
        browser:"fixture".into(), site:"https://github.com".into(), pairing_instance: svc.pairings()[0].instance, unlock_epoch: review6_epoch(&svc), op:WriteOp::Update {
            item_id:id.clone(), title:"GitHub".into(), username:"fixture-user".into(),
            password:keevo_ipc::message::SecretText::new("synthetic replacement") } });
    let value = CoreBackend::new(&lock(&svc.vault)).fill(&id).unwrap().password.clone();
    *lock(&prompt.0)=None;
    drop(socket);
    fs::remove_dir_all(dir).unwrap();
    assert!(result.is_err() && value == "fixture-original", "old request committed across re-pairing: {result:?}");
}


#[test]
#[allow(clippy::print_stderr)]
fn review6c_m5_socket_timeout_bounds_whole_frame() {
    use std::io::{Read, Write};
    let (mut sender, mut receiver) = UnixStream::pair().unwrap();
    sender.set_nonblocking(true).unwrap();
    let mut queued = 0;
    loop {
        match sender.write(&[0;4096]) {
            Ok(n) => queued += n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            other => panic!("prefill: {other:?}"),
        }
    }
    sender.set_nonblocking(false).unwrap();
    // Scale 10 seconds down to 40 ms, using the production frame writer and
    // same set_write_timeout mechanism. Keep making partial progress.
    // 处理记录（确认评审 M5）：生产代码改为经由 DeadlineWriter 写入，每次底层写入前按整帧的绝对期限重算剩余
    // 时间。评审原来直接对 socket 设一次相对超时，检验的是系统机制本身，修复后不会转绿；这里改用生产代码的
    // DeadlineWriter，断言不变。
    let limit = Duration::from_millis(40);
    receiver.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
    let reader = std::thread::spawn(move || {
        let mut received = 0;
        while received < queued + 4 + 65519 {
            std::thread::sleep(Duration::from_millis(4));
            match receiver.read(&mut [0;1024]) {
                Ok(0) | Err(_) => break,
                Ok(n) => received += n,
            }
        }
    });
    let start = Instant::now();
    let mut writer = DeadlineWriter {
        stream: &sender,
        deadline: start + limit,
    };
    let result = write_socket_frame(&mut writer, &vec![0;65519]);
    let elapsed = start.elapsed();
    drop(sender);
    reader.join().unwrap();
    eprintln!("review6c M5: result={result:?} elapsed={elapsed:?} configured={limit:?}");
    assert!(result.is_err() || elapsed <= limit * 2,
        "a progressing slow reader reset the timeout; frame completed beyond its deadline");
}


#[test]
fn review6c2_m3_repeated_wall_clock_does_not_revive_update() {
    struct Repair(Mutex<Option<VaultService>>);
    impl PairingPrompt for Repair {
        fn confirm(&self, _: [u8;6], _: &str, _: &str, _:Instant)->bool { true }
        fn confirm_update(&self, r:&WriteRequest, _:bool, _:Instant)->bool {
            use keevo_ipc::service::PairingStore;
            let svc = lock(&self.0).as_ref().unwrap().clone();
            let mut record = svc.pairings().into_iter().find(|p| p.extension_public == r.extension_public).unwrap();
            svc.revoke(&r.extension_public).unwrap();
            // Model completion of a new user-approved pairing with the same key,
            // through the exact durable store used by resolve_pairing.
            // 同一毫秒值再次出现：模拟系统时钟回拨后新的确认完成。
            // 不调整主机时钟；实际 revoke / Bound::save / write 提交点照常执行。
            std::thread::sleep(Duration::from_millis(10));
            record.name = "newly paired fixture".into();
            let mut vault = lock(&svc.vault);
            let mut cache = lock(&svc.pairings);
            Bound { vault:&mut vault, cache:&mut cache }.save(record).unwrap();
            true
        }
    }
    let (mut svc, dir) = service();
    let id = review6_login(&svc);
    let (_, socket) = pair_over_socket(&svc);
    let pk = svc.pairings()[0].extension_public;
    let prompt = Arc::new(Repair(Mutex::new(None)));
    svc.prompt = prompt.clone();
    *lock(&prompt.0) = Some(svc.clone());
    let result = svc.write(&WriteRequest { extension_public:pk, pairing_name:"fixture".into(),
        browser:"fixture".into(), site:"https://github.com".into(), pairing_instance: svc.pairings()[0].instance, unlock_epoch: review6_epoch(&svc), op:WriteOp::Update {
            item_id:id.clone(), title:"GitHub".into(), username:"fixture-user".into(),
            password:keevo_ipc::message::SecretText::new("synthetic replacement") } });
    let value = CoreBackend::new(&lock(&svc.vault)).fill(&id).unwrap().password.clone();
    *lock(&prompt.0)=None;
    drop(socket);
    fs::remove_dir_all(dir).unwrap();
    assert!(result.is_err() && value == "fixture-original", "old request committed across re-pairing: {result:?}");
}

#[test]
#[allow(clippy::print_stderr)]
fn review6c2_m5_failure_also_respects_deadline() {
    use std::io::{Read, Write};
    // 涵盖小读、1 KiB 边界、不对齐读与接近期限才开始读；Err 同样必须及时返回。
    for (read_size, delay) in [(1, 1), (127, 1), (1023, 1), (1024, 4), (2047, 3), (4096, 10), (8192, 35)] {
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        sender.set_nonblocking(true).unwrap();
        loop {
            match sender.write(&[0; 4096]) {
                Ok(_) => {},
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                other => panic!("prefill: {other:?}"),
            }
        }
        sender.set_nonblocking(false).unwrap();
        let cancel = receiver.try_clone().unwrap();
        let peer = std::thread::spawn(move || {
            let mut buf = vec![0; read_size];
            loop {
                std::thread::sleep(Duration::from_millis(delay));
                match receiver.read(&mut buf) { Ok(0) | Err(_) => break, Ok(_) => {} }
            }
        });
        let start = Instant::now();
        let limit = Duration::from_millis(40);
        let mut writer = DeadlineWriter { stream: &sender, deadline: start + limit };
        let result = write_socket_frame(&mut writer, &vec![0; 65519]);
        let elapsed = start.elapsed();
        // 只关闭临时 socket，及时结束 reader，不把排空余下数据的时间算入发送时间。
        cancel.shutdown(Shutdown::Both).unwrap();
        peer.join().unwrap();
        eprintln!("review6c2 M5: read={read_size} delay={delay} result={result:?} elapsed={elapsed:?}");
        assert!(result.is_err(), "fixture should impose backpressure");
        assert!(elapsed <= limit * 3, "失败返回也不得无界地晚于整帧期限");
    }
}

#[test]
#[allow(clippy::print_stderr)]
fn review6c2_m5_production_time_limits() {
    use std::io::{Read, Write};
    for limit in [EVENT_WRITE_TIMEOUT, RESPONSE_WRITE_TIMEOUT] {
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        sender.set_nonblocking(true).unwrap();
        loop {
            match sender.write(&[0; 4096]) {
                Ok(_) => {},
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                other => panic!("prefill: {other:?}"),
            }
        }
        sender.set_nonblocking(false).unwrap();
        let cancel = receiver.try_clone().unwrap();
        let peer = std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_millis(200));
            match receiver.read(&mut [0; 1024]) { Ok(0) | Err(_) => break, Ok(_) => {} }
        });
        let start = Instant::now();
        let mut writer = DeadlineWriter { stream: &sender, deadline: start + limit };
        let result = write_socket_frame(&mut writer, &vec![0; 65519]);
        let elapsed = start.elapsed();
        cancel.shutdown(Shutdown::Both).unwrap();
        peer.join().unwrap();
        eprintln!("review6c2 production M5: limit={limit:?} result={result:?} elapsed={elapsed:?}");
        assert!(result.is_err());
        assert!(elapsed <= limit + Duration::from_millis(500));
    }
}

// Produce the request with the real Noise state machine, then schedule a lock/unlock
// at handle's boundary between on_frame and emit. No native UI or real credential.
fn review6c3_prepared_save_across_unlock(
    reload: bool,
) -> (Result<String, keevo_ipc::message::ErrorCode>, usize) {
    use keevo_ipc::message::{Call, SecretText};
    let (svc, dir, sk) = service_with_key();
    let (mut client, socket) = pair_over_socket(&svc);
    let slot = Arc::clone(&lock(&svc.sessions).values().next().unwrap().1);
    let (_, frame) = client
        .request(Call::Save {
            url: "https://fixture.example/".into(),
            username: "fixture".into(),
            password: SecretText::new("review6c3 synthetic"),
        })
        .unwrap();
    let mut conn = svc.conn(&slot);
    let request = {
        let vault = lock(&svc.vault);
        let mut cache = lock(&svc.pairings);
        let outputs = conn.on_frame(&frame, &mut Live(&mut cache), &CoreBackend::new(&vault));
        outputs
            .into_iter()
            .find_map(|o| match o {
                Output::Write(r) => Some(r),
                _ => None,
            })
            .unwrap()
    };
    {
        let mut vault = lock(&svc.vault);
        vault.lock();
        vault.unlock("pw", &sk).unwrap();
    }
    // FFI unlock releases the vault mutex before after_unlock -> load_pairings.
    // This is a valid pause there; the ordinary reload control must reject the request.
    if reload {
        svc.load_pairings().unwrap();
    }
    let result = svc.write(&request);
    let count = lock(&svc.vault).items().unwrap().len();
    drop(conn);
    drop(socket);
    fs::remove_dir_all(dir).unwrap();
    (result, count)
}

#[test]
#[allow(clippy::print_stderr)]
fn review6c3_n2_old_save_cannot_cross_unlock_before_reload() {
    let (result, count) = review6c3_prepared_save_across_unlock(false);
    eprintln!("review6c3 N2 before reload: result={result:?} items={count}");
    assert!(
        result.is_err() && count == 0,
        "a pre-lock request committed in the unlock-to-reload window"
    );
}

#[test]
fn review6c3_n2_old_save_rejected_after_reload() {
    let (result, count) = review6c3_prepared_save_across_unlock(true);
    assert!(result.is_err() && count == 0);
}

#[test]
fn review6c3_m5_expired_deadline_writes_nothing() {
    use std::io::{Read, Write};
    let (sender, mut receiver) = UnixStream::pair().unwrap();
    let mut writer = DeadlineWriter {
        stream: &sender,
        deadline: Instant::now() - Duration::from_millis(1),
    };
    assert_eq!(
        writer.write(b"fixture").unwrap_err().kind(),
        std::io::ErrorKind::TimedOut
    );
    receiver.set_nonblocking(true).unwrap();
    assert_eq!(
        receiver.read(&mut [0; 8]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
#[allow(clippy::print_stderr, clippy::unused_io_amount)]
fn review6c3_m5_fallback_timeout_uses_post_poll_time() {
    use std::io::{Read, Write};
    let (mut sender, mut receiver) = UnixStream::pair().unwrap();
    sender.set_nonblocking(true).unwrap();
    loop {
        match sender.write(&[0; 4096]) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            other => panic!("prefill: {other:?}"),
        }
    }
    sender.set_nonblocking(false).unwrap();
    // 100 毫秒后读空接收方。Linux 的 AF_UNIX 要等发送方占用的缓冲降到发送缓冲的四分之一以下才报告可写，
    // 只读 64 KiB 不够（macOS 按发送缓冲的低水位判断，读一次就可写）
    let peer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(100));
        receiver.set_nonblocking(true).unwrap();
        let mut buf = [0; 65536];
        loop {
            match receiver.read(&mut buf) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("drain: {e:?}"),
            }
        }
        receiver
    });
    let start = Instant::now();
    let limit = Duration::from_millis(500);
    let mut writer = DeadlineWriter {
        stream: &sender,
        deadline: start + limit,
    };
    assert_eq!(writer.write(b"x").unwrap(), 1);
    let elapsed = start.elapsed();
    let timeout = sender.write_timeout().unwrap().unwrap();
    let _receiver = peer.join().unwrap();
    eprintln!("review6c3 M5: elapsed={elapsed:?} SO_SNDTIMEO={timeout:?}");
    assert!(elapsed >= Duration::from_millis(80));
    assert!(timeout < limit - Duration::from_millis(70));
}

#[derive(Clone, Copy, Debug)]
enum Review6c4Step {
    Lock,
    Unlock,
    Reload,
    FailedReload,
    Revoke,
    Repair,
}
fn review6c4_steps(
    svc: &VaultService,
    sk: &keevo_crypto::AccountSecretKey,
    record: &PairingRecord,
    steps: &[Review6c4Step],
) {
    for step in steps {
        match step {
            Review6c4Step::Lock => lock(&svc.vault).lock(),
            Review6c4Step::Unlock => lock(&svc.vault).unlock("pw", sk).unwrap(),
            Review6c4Step::Reload => {
                svc.load_pairings().unwrap();
            }
            Review6c4Step::FailedReload => {
                assert!(svc.load_pairings().is_err());
            }
            Review6c4Step::Revoke => {
                let unlocked = lock(&svc.vault).is_unlocked();
                let result = svc.revoke(&record.extension_public);
                assert_eq!(result.is_ok(), unlocked);
            }
            Review6c4Step::Repair => {
                let mut vault = lock(&svc.vault);
                let mut cache = lock(&svc.pairings);
                Bound {
                    cache: &mut cache,
                    vault: &mut vault,
                }
                .save(record.clone())
                .unwrap();
            }
        }
    }
}
struct Review6c4Confirm {
    callback: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    count: std::sync::atomic::AtomicUsize,
}
impl PairingPrompt for Review6c4Confirm {
    fn confirm(&self, _: [u8; 6], _: &str, _: &str, _: Instant) -> bool {
        true
    }
    fn confirm_update(&self, _: &WriteRequest, _: bool, _: Instant) -> bool {
        self.count.fetch_add(1, Ordering::Relaxed);
        if let Some(f) = lock(&self.callback).take() {
            f();
        }
        true
    }
}
fn review6c4_schedules() -> Vec<Vec<Review6c4Step>> {
    use Review6c4Step::*;
    vec![
        vec![],
        vec![Lock],
        vec![Lock, Unlock],
        vec![Lock, Unlock, Reload],
        vec![Reload],
        vec![Revoke],
        vec![Revoke, Repair],
        vec![Repair],
        vec![Lock, Revoke, Unlock],
        vec![Lock, Revoke, Unlock, Repair],
        vec![Lock, Revoke, Unlock, Reload, Repair],
        vec![Revoke, Lock, Unlock, Repair, Reload],
        vec![Lock, FailedReload, Unlock],
        vec![Reload, Lock, Unlock],
        vec![Lock, Unlock, Revoke, Repair, Reload],
        vec![Lock, Unlock, Lock, Unlock],
    ]
}
#[allow(clippy::arithmetic_side_effects)]
fn review6c4_write_case(update: bool, in_confirmation: bool, steps: Vec<Review6c4Step>) {
    use keevo_ipc::message::{Call, ErrorCode, SecretText};
    let (mut svc, dir, sk) = service_with_key();
    let sk = Arc::new(sk);
    let item_id = update.then(|| review6_login(&svc));
    let (mut client, socket) = pair_over_socket(&svc);
    let record = svc.pairings()[0].clone();
    let slot = Arc::clone(&lock(&svc.sessions).values().next().unwrap().1);
    let call = if let Some(item_id) = &item_id {
        Call::Update {
            item_id: item_id.clone(),
            url: "https://github.com/".into(),
            password: SecretText::new("review6c4 replacement"),
        }
    } else {
        Call::Save {
            url: "https://github.com/".into(),
            username: "fixture-user".into(),
            password: SecretText::new("review6c4 replacement"),
        }
    };
    let (_, frame) = client.request(call).unwrap();
    let connection_owner = svc.clone();
    let mut conn = connection_owner.conn(&slot);
    let request = {
        let vault = lock(&svc.vault);
        let mut cache = lock(&svc.pairings);
        let request = conn
            .on_frame(&frame, &mut Live(&mut cache), &CoreBackend::new(&vault))
            .into_iter()
            .find_map(|o| {
                if let Output::Write(r) = o {
                    Some(r)
                } else {
                    None
                }
            })
            .unwrap();
        assert_eq!(request.unlock_epoch, vault.unlock_epoch());
        assert_eq!(request.pairing_instance, record.instance);
        request
    };
    let invalidated = !steps.is_empty();
    let callback: Box<dyn FnOnce() + Send> = if in_confirmation {
        let callback_sk = Arc::clone(&sk);
        let captured = svc.clone(); // Holds original prompt, avoiding an Arc cycle.
        let scheduled = steps.clone();
        Box::new(move || review6c4_steps(&captured, &callback_sk, &record, &scheduled))
    } else {
        review6c4_steps(&svc, &sk, &record, &steps);
        Box::new(|| {})
    };
    let prompt = Arc::new(Review6c4Confirm {
        callback: Mutex::new(Some(callback)),
        count: std::sync::atomic::AtomicUsize::new(0),
    });
    svc.prompt = prompt.clone();
    let result = svc.write(&request);
    let locked = !lock(&svc.vault).is_unlocked();
    if invalidated {
        assert_eq!(
            result,
            Err(if locked {
                ErrorCode::Locked
            } else {
                ErrorCode::NotAuthorized
            }),
            "update={update} callback={in_confirmation} steps={steps:?}"
        );
    } else {
        assert!(result.is_ok());
    }
    assert_eq!(prompt.count.load(Ordering::Relaxed), usize::from(update));
    // Unlock for inspection only AFTER the commit decision; no cache reload.
    let mut vault = lock(&svc.vault);
    if locked {
        vault.unlock("pw", &sk).unwrap();
    }
    assert_eq!(
        vault.items().unwrap().len(),
        usize::from(update) + usize::from(!update && !invalidated)
    );
    if let Some(id) = item_id {
        let fill = CoreBackend::new(&vault).fill(&id).unwrap();
        assert_eq!(
            fill.password,
            if invalidated {
                "fixture-original"
            } else {
                "review6c4 replacement"
            }
        );
    }
    drop(vault);
    drop(conn);
    drop(socket);
    fs::remove_dir_all(dir).unwrap();
}
#[test]
fn review6c4_n4_prepared_save_and_update_schedule_matrix() {
    for update in [false, true] {
        for steps in review6c4_schedules() {
            review6c4_write_case(update, false, steps);
        }
    }
}
#[test]
fn review6c4_n4_confirmation_schedule_matrix() {
    for steps in review6c4_schedules() {
        review6c4_write_case(true, true, steps);
    }
}
