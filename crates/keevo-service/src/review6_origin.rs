//! 第六轮评审补丁中的来源识别测试（docs/reviews/2026-12-01-model-review-round6.md）。
#![allow(clippy::unwrap_used)]
use super::*;
struct Inconsistent;
impl ProcessTable for Inconsistent {
    fn info(&self, pid: u32) -> Option<ProcessInfo> {
        match pid {
            61 => Some(ProcessInfo {
                pid,
                ppid: 60,
                start_us: 100,
                tty: Some(6),
                name: "fixture-child".into(),
                path: None,
            }),
            60 => Some(ProcessInfo {
                pid,
                ppid: 1,
                start_us: 200,
                tty: Some(6),
                name: "replacement".into(),
                path: None,
            }),
            _ => None,
        }
    }
    fn args(&self, _: u32) -> Option<Vec<String>> {
        None
    }
}
#[test]
fn review6_cl2_rejects_parent_created_after_child() {
    assert!(
        origin_of(&Inconsistent, 61, NoTtyAnchor::Parent).is_none(),
        "mixed process snapshots accepted; alleged parent is younger than child"
    );
}

/// 处理记录 L14：采样完成后重读整条链，期间父进程变了（例如原来的父进程退出、pid 被复用）就不采信；
/// 进程实例变了时 `still_running` 为假。
#[test]
fn review6_cl2_rejects_changes_between_reads() {
    use std::cell::Cell;
    struct Changing(Cell<u32>);
    impl ProcessTable for Changing {
        fn info(&self, pid: u32) -> Option<ProcessInfo> {
            let n = self.0.get();
            self.0.set(n + 1);
            let p = |pid, ppid, start_us| ProcessInfo {
                pid,
                ppid,
                start_us,
                tty: Some(6),
                name: "fixture".into(),
                path: None,
            };
            match pid {
                61 => Some(p(61, 60, 300)),
                // 第一次读到原来的父进程，重读时已是另一个启动时间的进程
                60 if n < 2 => Some(p(60, 1, 200)),
                60 => Some(p(60, 1, 250)),
                _ => None,
            }
        }
        fn args(&self, _: u32) -> Option<Vec<String>> {
            None
        }
    }
    assert!(origin_of(&Changing(Cell::new(0)), 61, NoTtyAnchor::Parent).is_none());

    struct Stable;
    impl ProcessTable for Stable {
        fn info(&self, pid: u32) -> Option<ProcessInfo> {
            (pid == 61).then(|| ProcessInfo {
                pid,
                ppid: 1,
                start_us: 300,
                tty: None,
                name: "fixture".into(),
                path: None,
            })
        }
        fn args(&self, _: u32) -> Option<Vec<String>> {
            None
        }
    }
    let origin = origin_of(&Stable, 61, NoTtyAnchor::Parent).unwrap();
    assert!(origin.still_running(&Stable));
    let replaced = Origin {
        start_us: 299,
        ..origin
    };
    assert!(!replaced.still_running(&Stable));
}
