//! 第六轮评审补丁中的 CLI 与 SSH 授权测试（docs/reviews/2026-12-01-model-review-round6.md）。
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]
use super::*;
use crate::origin::SessionKey;
use std::sync::atomic::{AtomicUsize, Ordering};
struct Reject {
    calls: AtomicUsize,
}
impl DeveloperPrompt for Reject {
    fn authorize_cli(&self, _: &Origin, _: Instant) -> bool {
        self.calls.fetch_add(1, Ordering::SeqCst);
        false
    }
}
fn origin() -> Origin {
    Origin {
        pid: 61,
        start_us: 610,
        command: "review6".into(),
        app: None,
        parent_name: "fixture".into(),
        parent_command: None,
        session: SessionKey {
            tty: Some(6),
            pid: 60,
            start_us: 600,
        },
    }
}
#[test]
fn review6_cl3_queued_requests_observe_denial_cooldown() {
    let p = keevo_core::KdfParams::new(65536, 3, 1, [6; 16]).unwrap();
    let (v, _) =
        Vault::create_with_store(keevo_core::Store::open_in_memory().unwrap(), "fixture", p)
            .unwrap();
    let prompt = Arc::new(Reject {
        calls: AtomicUsize::new(0),
    });
    let dev = Developer::new(Arc::new(Mutex::new(v)), prompt.clone());
    let held = lock(&dev.prompting);
    let ready = Arc::new(std::sync::Barrier::new(5));
    let workers: Vec<_> = (0..4)
        .map(|_| {
            let d = dev.clone();
            let b = ready.clone();
            std::thread::spawn(move || {
                b.wait();
                d.authorize_cli(&origin())
            })
        })
        .collect();
    ready.wait();
    // All workers can reach only the prompting mutex while it is held.
    std::thread::sleep(Duration::from_millis(200));
    drop(held);
    for w in workers {
        assert!(!w.join().unwrap());
    }
    assert_eq!(
        prompt.calls.load(Ordering::SeqCst),
        1,
        "queued requests prompted again immediately after first denial"
    );
}

#[test]
fn review6_sa2_forwarding_requires_a_declared_bind_control() {
    struct SshProbe(AtomicUsize);
    impl DeveloperPrompt for SshProbe {
        fn authorize_ssh(&self, _: &SshRequest, _: Instant) -> bool {
            self.0.fetch_add(1, Ordering::SeqCst);
            true
        }
    }
    let p = keevo_core::KdfParams::new(65536, 3, 1, [6; 16]).unwrap();
    let (v, _) =
        Vault::create_with_store(keevo_core::Store::open_in_memory().unwrap(), "fixture", p)
            .unwrap();
    let prompt = Arc::new(SshProbe(AtomicUsize::new(0)));
    let dev = Developer::new(Arc::new(Mutex::new(v)), prompt.clone());
    let item = Id128::from_bytes([6; 16]);
    let mut req = SshRequest {
        origin: origin(),
        item_id: item.to_hex(),
        key_title: "fixture".into(),
        fingerprint: "fixture".into(),
        host_fingerprint: None,
        host_verified: false,
        forwarded: false,
        policy: AgentPolicy::Unlocked,
    };
    assert!(dev.authorize_ssh(&req, item));
    assert_eq!(prompt.0.load(Ordering::SeqCst), 0);
    req.forwarded = true;
    assert!(dev.authorize_ssh(&req, item));
    assert!(dev.authorize_ssh(&req, item));
    assert_eq!(prompt.0.load(Ordering::SeqCst), 2);
}
