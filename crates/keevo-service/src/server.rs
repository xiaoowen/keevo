use std::collections::HashMap;
use std::fs;
use std::io::Read;
use std::net::Shutdown;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, TryLockError};
use std::thread;
use std::time::Duration;

use keevo_core::Vault;
use keevo_crypto::StaticKeypair;
use keevo_ipc::frame::{read_socket_frame, write_socket_frame};
use keevo_ipc::message::Event;
use keevo_ipc::service::{
    FILL_AUTHORIZATION_TIMEOUT, FillRequest, Output, PairingGate, PairingRecord, PairingStore,
    SEARCH_AUTHORIZATION_TIMEOUT, SearchRequest, ServiceConnection, UPDATE_CONFIRMATION_TIMEOUT,
    VaultBackend, WriteOp, WriteRequest,
};

use crate::backend::{CoreBackend, record_uses};
use crate::pairing::{
    Authorization, Bound, FillDecision, Live, LoadReport, PairingCache, ReadOnly,
};

/// socket 对端的校验策略（`spec/ipc.md` §3.1）。
#[derive(Debug, Clone)]
pub enum PeerPolicy {
    /// 对端必须满足该代码签名要求。正式构建只允许这一种。
    CodeRequirement(String),
    /// 只依赖 socket 目录的 0700 权限（同一用户的任何进程都能连接）。仅供开发，构建为 release 时拒绝使用。
    DevSameUserOnly,
}

/// 请用户确认配对：展示短认证串，返回用户是否确认。实现必须在 `deadline` 到达时关闭界面并返回 `false`
/// （`spec/ipc.md` §4.2）；状态机也会拒绝迟到的确认，但只有界面按时返回，连接与配对闸门才会按时释放。
pub trait PairingPrompt: Send + Sync {
    /// 收到配对请求的第 1 条消息时调用：立即告诉用户"有浏览器正在请求配对"，让每次尝试都可见
    /// （`spec/ipc.md` §4.2）。
    fn started(&self, browser: &str) {
        let _ = browser;
    }
    /// 展示并等待确认。
    fn confirm(
        &self,
        sas: [u8; 6],
        name: &str,
        browser: &str,
        deadline: std::time::Instant,
    ) -> bool;
    /// 某个配对第一次为某个条目在某个站点取用凭据：在原生界面显示站点、条目与配对，请用户确认
    /// （`spec/ipc.md` §5.2）。用户可以只允许这个站点，或允许这个配对在所有站点上取用。必须在 `deadline`
    /// 到达时关闭界面并返回 [`FillDecision::Deny`]。默认拒绝。
    fn authorize_fill(&self, request: &FillRequest, deadline: std::time::Instant) -> FillDecision {
        let _ = (request, deadline);
        FillDecision::Deny
    }
    /// 这个配对因频率限制被暂停（§5.2 第 3 条）：在 Keevo.app 中提示，用户确认后调用 [`VaultService::resume`]。
    fn fill_paused(&self, extension_public: &[u8; 32], name: &str, browser: &str) {
        let _ = (extension_public, name, browser);
    }
    /// 协议 v2：扩展请求更新已有登录的密码（`spec/ipc.md` §5.5）。在原生界面显示站点、条目与配对，请用户确认；
    /// `changed` 表示新密码与原来不同（只显示给用户，不告诉扩展）。必须在 `deadline` 到达时关闭界面并返回
    /// `false`。默认拒绝。
    fn confirm_update(
        &self,
        request: &WriteRequest,
        changed: bool,
        deadline: std::time::Instant,
    ) -> bool {
        let _ = (request, changed, deadline);
        false
    }
    /// 这个配对短时间内查询了太多不同的站点（`spec/ipc.md` §5.2）：在 Keevo.app 中提示，可能有人在冒用它枚举账户。
    fn queries_limited(&self, extension_public: &[u8; 32], name: &str, browser: &str) {
        let _ = (extension_public, name, browser);
    }
    /// 协议 v2：扩展保存了新的登录。在 Keevo.app 中提示，让每次写入都对用户可见（`spec/ipc.md` §5.5）。
    fn saved(&self, pairing_name: &str, browser: &str, title: &str) {
        let _ = (pairing_name, browser, title);
    }
    /// 协议 v3：这次解锁中第一次搜索全部条目（`spec/ipc.md` §5.6）。在原生界面显示配对与搜索词，请用户允许；
    /// 必须在 `deadline` 到达时关闭界面并返回 `false`。默认拒绝。
    fn authorize_search(&self, request: &SearchRequest, deadline: std::time::Instant) -> bool {
        let _ = (request, deadline);
        false
    }
    /// 协议 v3：扩展请求显示 Keevo 的主窗口；`item_id` 已核对存在（`spec/ipc.md` §5.6）。锁定时显示锁屏。
    fn open(&self, pairing_name: &str, browser: &str, item_id: Option<&str>) {
        let _ = (pairing_name, browser, item_id);
    }
    /// 协议 v3：扩展请求解锁（`spec/ipc.md` §5.6）。显示锁屏并说明是谁在等待；可以用 Touch ID 时直接请求验证。
    fn unlock_requested(&self, pairing_name: &str, browser: &str) {
        let _ = (pairing_name, browser);
    }
}

/// 推送事件时写入的时限：对端不读取时不让推送的线程一直等下去。
const EVENT_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// 普通回复的写入时限：处理线程写入时持有连接的锁，对端不读取时也不能无限期持有（第六轮评审 L4）。
const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// 一个连接中处理线程与推送事件的线程共用的部分。
///
/// Noise 传输消息按计数器加密，加密的先后必须与写入 socket 的先后一致，所以"加密并写入"始终在 `conn` 这把锁之内
/// 进行：处理线程从处理一帧到发完全部输出一直持有它，推送事件的一方只尝试加锁，拿不到时记下 `pending`，由持有者在
/// 放开之后补发（[`VaultService::push_pending`]）。加锁顺序："连接 → 保险库 → 配对记录 → 会话登记表"。
struct Slot {
    conn: Mutex<ServiceConnection>,
    /// 有尚未推送的锁定状态变化。
    pending: AtomicBool,
    /// 用于主动断开与推送事件的 socket 句柄。
    stream: UnixStream,
}

/// 连接的锁（[`VaultService::conn`]）。放开时补发持有期间到来的锁定状态变化：推送方拿不到锁时直接返回、
/// 由持有者补发，所以每一处放开连接锁的地方都必须交接（第六轮评审 L4）。补发失败时断开连接。
struct ConnGuard<'a> {
    service: &'a VaultService,
    slot: &'a Slot,
    conn: Option<MutexGuard<'a, ServiceConnection>>,
}

impl std::ops::Deref for ConnGuard<'_> {
    type Target = ServiceConnection;
    fn deref(&self) -> &ServiceConnection {
        // 只在 Drop 中取走
        self.conn.as_deref().unwrap_or_else(|| unreachable!())
    }
}

impl std::ops::DerefMut for ConnGuard<'_> {
    fn deref_mut(&mut self) -> &mut ServiceConnection {
        self.conn.as_deref_mut().unwrap_or_else(|| unreachable!())
    }
}

impl Drop for ConnGuard<'_> {
    fn drop(&mut self) {
        drop(self.conn.take());
        if !self.service.push_pending(self.slot) {
            let _ = self.slot.stream.shutdown(Shutdown::Both);
        }
    }
}

/// 已建立会话的登记表：连接编号 → (扩展公钥, 连接)。
type Sessions = Arc<Mutex<HashMap<u64, ([u8; 32], Arc<Slot>)>>>;

/// 本地 IPC 服务。加锁顺序固定为"保险库 → 配对记录 → 会话登记表"，任何路径都不反向加锁。
pub struct VaultService {
    vault: Arc<Mutex<Vault>>,
    key: Arc<StaticKeypair>,
    pairings: Arc<Mutex<PairingCache>>,
    prompt: Arc<dyn PairingPrompt>,
    policy: PeerPolicy,
    sessions: Sessions,
    next_conn: Arc<AtomicU64>,
    gate: Arc<PairingGate>,
}

impl Clone for VaultService {
    fn clone(&self) -> Self {
        Self {
            vault: Arc::clone(&self.vault),
            key: Arc::clone(&self.key),
            pairings: Arc::clone(&self.pairings),
            prompt: Arc::clone(&self.prompt),
            policy: self.policy.clone(),
            sessions: Arc::clone(&self.sessions),
            next_conn: Arc::clone(&self.next_conn),
            gate: Arc::clone(&self.gate),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl VaultService {
    /// 创建服务。配对记录在 [`VaultService::load_pairings`] 之前不可读（首次解锁前 IK 返回 `locked`）。
    ///
    /// # Errors
    /// release 构建中使用 [`PeerPolicy::DevSameUserOnly`] 时返回错误。
    pub fn new(
        vault: Arc<Mutex<Vault>>,
        key: StaticKeypair,
        prompt: Arc<dyn PairingPrompt>,
        policy: PeerPolicy,
    ) -> std::io::Result<Self> {
        if !cfg!(debug_assertions) && matches!(policy, PeerPolicy::DevSameUserOnly) {
            return Err(std::io::Error::other(
                "DevSameUserOnly is not allowed in release builds",
            ));
        }
        Ok(Self {
            vault,
            key: Arc::new(key),
            pairings: Arc::default(),
            prompt,
            policy,
            sessions: Arc::default(),
            next_conn: Arc::default(),
            gate: Arc::default(),
        })
    }

    /// 撤销配对（`spec/ipc.md` §4.4）：删除配对记录，并立即断开该扩展的全部已建立会话。
    ///
    /// # Errors
    /// 配对记录持久化失败时返回错误；此时内存中的记录已删除、会话已断开，但重启后撤销可能失效。
    pub fn revoke(&self, extension_public: &[u8; 32]) -> std::io::Result<()> {
        let result = {
            let mut vault = lock(&self.vault);
            let mut cache = lock(&self.pairings);
            Bound {
                cache: &mut cache,
                vault: &mut vault,
            }
            .revoke(extension_public)
        };
        for (pk, slot) in lock(&self.sessions).values() {
            if pk == extension_public {
                let _ = slot.stream.shutdown(Shutdown::Both);
            }
        }
        result
    }

    /// 保险库锁定或解锁之后调用：向全部已建立的会话推送 `locked` 或 `unlocked` 事件（`spec/ipc.md` §5.4）。
    /// 推送的是发送那一刻的状态，接连的几次变化可能合并成一个事件。调用时不得持有保险库的锁；写入最多等待
    /// 5 秒，界面线程请在后台调用。
    pub fn push_lock_state(&self) {
        let slots: Vec<Arc<Slot>> = lock(&self.sessions)
            .values()
            .map(|(_, slot)| Arc::clone(slot))
            .collect();
        for slot in slots {
            slot.pending.store(true, Ordering::SeqCst);
            if !self.push_pending(&slot) {
                let _ = slot.stream.shutdown(Shutdown::Both);
            }
        }
    }

    /// 取连接的锁。放开时自动补发期间到来的锁定状态变化（[`ConnGuard`]）；除了推送方的 `try_lock`，
    /// 取连接锁一律经由这里。
    fn conn<'a>(&'a self, slot: &'a Slot) -> ConnGuard<'a> {
        ConnGuard {
            service: self,
            slot,
            conn: Some(lock(&slot.conn)),
        }
    }

    /// 推送尚未送出的锁定状态变化。连接正被别的线程持有时直接返回：持有者放开之后会再调用一次，那时
    /// `pending` 仍然是 `true`（先置位、后尝试加锁）。返回 `false` 表示连接应关闭。
    ///
    /// 事件是取连接锁之后采样到的状态；采样之后状态又变化时，`pending` 已被重新置位，循环再发一个事件，
    /// 所以最后一个事件总是当前的状态（`spec/ipc.md` §5.4）。
    fn push_pending(&self, slot: &Slot) -> bool {
        while slot.pending.load(Ordering::SeqCst) {
            let mut conn = match slot.conn.try_lock() {
                Ok(conn) => conn,
                Err(TryLockError::Poisoned(e)) => e.into_inner(),
                Err(TryLockError::WouldBlock) => return true,
            };
            if !slot.pending.swap(false, Ordering::SeqCst) {
                continue;
            }
            let event = if lock(&self.vault).is_unlocked() {
                Event::Unlocked
            } else {
                Event::Locked
            };
            // 会话尚未建立时没有输出：扩展在会话建立后自己查询 `status`
            for output in conn.push_event(event) {
                match output {
                    Output::Send(frame) => {
                        let now = std::time::Instant::now();
                        let mut writer = DeadlineWriter {
                            stream: &slot.stream,
                            deadline: now.checked_add(EVENT_WRITE_TIMEOUT).unwrap_or(now),
                        };
                        if write_socket_frame(&mut writer, &frame).is_err() {
                            return false;
                        }
                    }
                    Output::Close => return false,
                    _ => {}
                }
            }
        }
        true
    }

    /// 解锁后调用：读入配对记录（先应用待提交的撤销）。
    ///
    /// # Errors
    /// 保险库已锁定或读取失败时返回错误。
    pub fn load_pairings(&self) -> std::io::Result<LoadReport> {
        let mut vault = lock(&self.vault);
        lock(&self.pairings).load(&mut vault)
    }

    /// 全部配对记录（"设置 → 浏览器"）。
    #[must_use]
    pub fn pairings(&self) -> Vec<PairingRecord> {
        lock(&self.pairings).records().to_vec()
    }

    /// 仍未写入数据库的撤销数（§4.4：大于 0 时提示"撤销可能在重启后失效"）。
    #[must_use]
    pub fn pending_revocations(&self) -> usize {
        lock(&self.pairings).pending_revocations()
    }

    /// 某个配对的全部站点授权（"设置 → 浏览器"）。
    #[must_use]
    pub fn authorizations(&self, extension_public: &[u8; 32]) -> Vec<Authorization> {
        lock(&self.pairings).authorizations(extension_public)
    }

    /// 这个配对是否选了"所有网站"（"设置 → 浏览器"）。
    #[must_use]
    pub fn fills_all_sites(&self, extension_public: &[u8; 32]) -> bool {
        lock(&self.pairings).fills_all_sites(extension_public)
    }

    /// 选择或取消"所有网站"（§5.2 第 1 条）。取消后，之前逐项授权的条目仍然有效。
    ///
    /// # Errors
    /// 配对不存在、已锁定或写入数据库失败时返回错误；此时设置不变。
    pub fn set_fills_all_sites(
        &self,
        extension_public: &[u8; 32],
        enabled: bool,
    ) -> std::io::Result<()> {
        let mut vault = lock(&self.vault);
        let mut cache = lock(&self.pairings);
        Bound {
            cache: &mut cache,
            vault: &mut vault,
        }
        .set_all_sites(extension_public, enabled)
    }

    /// 撤销一项站点授权（§5.2 第 2 条）。之后这个配对再为该条目在该站点取用凭据，需要重新确认。
    ///
    /// # Errors
    /// 写入数据库失败时返回错误；此时内存中已撤销，但重启后可能恢复。
    pub fn revoke_authorization(
        &self,
        extension_public: &[u8; 32],
        item_id: &str,
        site: &str,
    ) -> std::io::Result<()> {
        let mut vault = lock(&self.vault);
        let mut cache = lock(&self.pairings);
        Bound {
            cache: &mut cache,
            vault: &mut vault,
        }
        .revoke_authorization(extension_public, item_id, site)
    }

    /// 这个配对是否因频率限制被暂停。
    #[must_use]
    pub fn is_paused(&self, extension_public: &[u8; 32]) -> bool {
        lock(&self.pairings).is_paused(extension_public)
    }

    /// 用户确认后恢复被暂停的配对（§5.2 第 3 条）。
    pub fn resume(&self, extension_public: &[u8; 32]) {
        lock(&self.pairings).resume(extension_public);
    }

    /// 服务的静态公钥。
    #[must_use]
    pub fn public_key(&self) -> [u8; 32] {
        self.key.public_key()
    }

    /// 接受连接，直到监听器出错。每个连接一个线程。
    pub fn serve(&self, listener: &UnixListener) {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let svc = self.clone();
            thread::spawn(move || svc.handle(stream));
        }
    }

    /// 处理一个连接，直到对方断开或协议出错。
    pub fn handle(&self, mut stream: UnixStream) {
        if let PeerPolicy::CodeRequirement(req) = &self.policy
            && keevo_macos::verify_socket_peer(&stream, req) != Ok(true)
        {
            return;
        }
        let id = self.next_conn.fetch_add(1, Ordering::Relaxed);
        // 取不到用于主动断开的句柄时不提供服务（第二轮评审 G7）
        let Ok(handle) = stream.try_clone() else {
            return;
        };
        let slot = Arc::new(Slot {
            conn: Mutex::new(
                ServiceConnection::new(Arc::clone(&self.key))
                    .with_pairing_gate(Arc::clone(&self.gate)),
            ),
            pending: AtomicBool::new(false),
            stream: handle,
        });
        loop {
            // 配对进行中时，按绝对截止时间读取：到期即断开，释放连接与配对闸门（§4.2）
            // 这把短锁放开时同样补发（ConnGuard 的 Drop）
            let deadline = self.conn(&slot).pairing_deadline();
            let mut reader = DeadlineReader {
                stream: &stream,
                deadline,
            };
            let Ok(frame) = read_socket_frame(&mut reader) else {
                break;
            };
            let keep = {
                // 从处理这一帧到发完全部输出一直持有连接：加密与写入的先后一致（见 [`Slot`]）。放开时补发这一帧
                // 处理期间发生的锁定或解锁（ConnGuard 的 Drop；补发失败时断开，下一次读取随即失败）
                let mut conn = self.conn(&slot);
                let outputs = {
                    let mut vault = lock(&self.vault);
                    let mut pairings = lock(&self.pairings);
                    // 使用记录：匹配的条目按最近使用排序，v4 的 recent 也用它（锁定时读不到，不排序）
                    let _ = vault.load_usage();
                    let backend = CoreBackend::new(&vault);
                    let outputs = conn.on_frame(&frame, &mut Live(&mut pairings), &backend);
                    // 取用了凭据的条目记一次使用（列表排序）
                    let used = backend.take_used();
                    record_uses(&mut vault, &used);
                    outputs
                };
                // 会话一建立就登记，早于任何可能阻塞的发送（第二轮评审 G7）；
                // 配对确认发生在 emit 内，那里同样先登记再发送（第三轮评审 H6）
                self.register(id, &conn, &slot)
                    && self.emit(id, &mut stream, &slot, &mut conn, outputs)
            };
            if !keep {
                break;
            }
        }
        lock(&self.sessions).remove(&id);
        let _ = stream.shutdown(Shutdown::Both);
    }

    /// 会话建立后登记连接，供撤销时主动断开、锁定与解锁时推送事件。返回 `false` 表示连接必须关闭：
    /// 登记前发现配对已被撤销。
    fn register(&self, id: u64, conn: &ServiceConnection, slot: &Arc<Slot>) -> bool {
        let Some(pk) = conn.peer_public() else {
            return true;
        };
        let mut sessions = lock(&self.sessions);
        if sessions.contains_key(&id) {
            return true;
        }
        // 登记前再核对一次：若握手与撤销同时发生，确保不会留下未被断开的会话
        if ReadOnly(&lock(&self.pairings)).find(&pk).is_none() {
            return false;
        }
        sessions.insert(id, (pk, Arc::clone(slot)));
        true
    }

    /// 发出状态机的输出。返回 `false` 表示连接应关闭。
    fn emit(
        &self,
        id: u64,
        stream: &mut UnixStream,
        slot: &Arc<Slot>,
        conn: &mut ServiceConnection,
        outputs: Vec<Output>,
    ) -> bool {
        for output in outputs {
            match output {
                Output::Send(frame) => {
                    // 配对进行中时，写入同样服从绝对截止时间（§4.2，第四轮评审 §5.2）
                    // 整帧的绝对期限：配对进行中时服从配对的截止时间（§4.2，第四轮评审 §5.2），否则 10 秒
                    let now = std::time::Instant::now();
                    let deadline = conn
                        .pairing_deadline()
                        .unwrap_or_else(|| now.checked_add(RESPONSE_WRITE_TIMEOUT).unwrap_or(now));
                    let mut writer = DeadlineWriter {
                        stream: &*stream,
                        deadline,
                    };
                    if write_socket_frame(&mut writer, &frame).is_err() {
                        return false;
                    }
                }
                Output::PairingStarted { browser } => self.prompt.started(&browser),
                Output::ConfirmPairing { sas, name, browser } => {
                    // 等待用户确认期间不持有任何锁
                    let deadline = conn
                        .pairing_deadline()
                        .unwrap_or_else(std::time::Instant::now);
                    let accepted = self.prompt.confirm(sas, &name, &browser, deadline);
                    // 持有保险库锁读取解锁代次并提交：确认与锁定之间有确定的先后（第四轮评审 J5）
                    let more = {
                        let mut vault = lock(&self.vault);
                        let epoch = vault.unlock_epoch();
                        let mut cache = lock(&self.pairings);
                        conn.confirm_pairing(
                            accepted,
                            &mut Bound {
                                cache: &mut cache,
                                vault: &mut vault,
                            },
                            epoch,
                        )
                    };
                    // 确认后会话才建立：先登记，再发送 `paired`（第三轮评审 H6）
                    if !self.register(id, conn, slot) || !self.emit(id, stream, slot, conn, more) {
                        return false;
                    }
                }
                Output::AuthorizeFill(request) => {
                    // 等待用户确认期间不持有任何锁（§5.2）
                    let now = std::time::Instant::now();
                    let deadline = now.checked_add(FILL_AUTHORIZATION_TIMEOUT).unwrap_or(now);
                    let decision = self.prompt.authorize_fill(&request, deadline);
                    let in_time = std::time::Instant::now() <= deadline;
                    let more = {
                        let mut vault = lock(&self.vault);
                        let mut cache = lock(&self.pairings);
                        let mut bound = Bound {
                            cache: &mut cache,
                            vault: &mut vault,
                        };
                        // 先写入授权，成功后才放行；写入失败（如等待期间已锁定）按拒绝处理
                        let granted = in_time
                            && match decision {
                                FillDecision::Deny => false,
                                FillDecision::ThisSite => bound
                                    .authorize(
                                        &request.extension_public,
                                        &request.item_id,
                                        &request.site,
                                    )
                                    .is_ok(),
                                FillDecision::AllSites => {
                                    bound.set_all_sites(&request.extension_public, true).is_ok()
                                }
                            };
                        let backend = CoreBackend::new(&vault);
                        let more = conn.resolve_fill(granted, &mut Live(&mut cache), &backend);
                        let used = backend.take_used();
                        record_uses(&mut vault, &used);
                        more
                    };
                    if !self.emit(id, stream, slot, conn, more) {
                        return false;
                    }
                }
                Output::FillPaused {
                    extension_public,
                    pairing_name,
                    browser,
                } => self
                    .prompt
                    .fill_paused(&extension_public, &pairing_name, &browser),
                Output::QueriesLimited {
                    extension_public,
                    pairing_name,
                    browser,
                } => self
                    .prompt
                    .queries_limited(&extension_public, &pairing_name, &browser),
                Output::Write(request) => {
                    let result = self.write(&request);
                    let more = {
                        let mut cache = lock(&self.pairings);
                        conn.resolve_write(result.clone(), &mut Live(&mut cache))
                    };
                    if let (Ok(_), WriteOp::Save { title, .. }) = (&result, &request.op) {
                        self.prompt
                            .saved(&request.pairing_name, &request.browser, title);
                    }
                    if !self.emit(id, stream, slot, conn, more) {
                        return false;
                    }
                }
                Output::AuthorizeSearch(request) => {
                    // 等待用户允许期间不持有任何锁（§5.6）
                    let now = std::time::Instant::now();
                    let deadline = now.checked_add(SEARCH_AUTHORIZATION_TIMEOUT).unwrap_or(now);
                    let allowed = self.prompt.authorize_search(&request, deadline)
                        && std::time::Instant::now() <= deadline;
                    let more = {
                        let vault = lock(&self.vault);
                        let mut cache = lock(&self.pairings);
                        conn.resolve_search(
                            allowed,
                            &mut Live(&mut cache),
                            &CoreBackend::new(&vault),
                        )
                    };
                    if !self.emit(id, stream, slot, conn, more) {
                        return false;
                    }
                }
                Output::Open {
                    pairing_name,
                    browser,
                    item_id,
                } => self
                    .prompt
                    .open(&pairing_name, &browser, item_id.as_deref()),
                Output::UnlockRequested {
                    pairing_name,
                    browser,
                } => self.prompt.unlock_requested(&pairing_name, &browser),
                Output::Close => return false,
            }
        }
        true
    }
}

impl VaultService {
    /// 执行协议 v2 的写操作（`spec/ipc.md` §5.5）。更新先请用户确认，等待期间不持有任何锁；
    /// 保存成功后为这个配对记下该条目在该站点的授权（凭据本来就是扩展提供的）。
    ///
    /// 提交点在同时持有保险库与配对的锁时：处理请求时的那个配对实例仍然有效（实例编号相同）、解锁代次与
    /// 请求到达时相同，才写入（第六轮评审 L2、确认评审 M3）。等待确认期间撤销了配对（即使随后用同一公钥重新
    /// 配对），或锁定后又解锁，先前的确认都不再有效。
    fn write(&self, request: &WriteRequest) -> Result<String, keevo_ipc::message::ErrorCode> {
        use keevo_ipc::message::ErrorCode;
        // 解锁代次取自状态机处理请求的那一刻（WriteRequest::unlock_epoch），不在这里重新取：从处理请求到进入
        // write 之间可能已经锁定又解锁（第六轮第三次确认评审 N4）
        let epoch = request.unlock_epoch;
        if request.needs_confirmation() {
            let changed = match &request.op {
                WriteOp::Update {
                    item_id, password, ..
                } => {
                    let vault = lock(&self.vault);
                    CoreBackend::new(&vault)
                        .fill(item_id)
                        .is_none_or(|d| d.password != password.expose())
                }
                WriteOp::Save { .. } => true,
            };
            let now = std::time::Instant::now();
            let deadline = now.checked_add(UPDATE_CONFIRMATION_TIMEOUT).unwrap_or(now);
            if !(self.prompt.confirm_update(request, changed, deadline)
                && std::time::Instant::now() <= deadline)
            {
                return Err(ErrorCode::NotAuthorized);
            }
        }
        let mut vault = lock(&self.vault);
        let mut cache = lock(&self.pairings);
        if !vault.is_unlocked() {
            return Err(ErrorCode::Locked);
        }
        // 配对按实例比较：同一公钥撤销后重新配对是新的实例，旧的请求不能提交（第六轮确认评审 M3、
        // 第二次确认评审 N2）
        if epoch.is_none()
            || vault.unlock_epoch() != epoch
            || Live(&mut cache)
                .find(&request.extension_public)
                .is_none_or(|r| r.instance != request.pairing_instance)
        {
            return Err(ErrorCode::NotAuthorized);
        }
        let item_id = crate::write::apply(&mut vault, request)?;
        if matches!(request.op, WriteOp::Save { .. }) {
            // 授权写入失败不影响保存本身：之后第一次填充时再请用户确认
            let _ = Bound {
                cache: &mut cache,
                vault: &mut vault,
            }
            .authorize(&request.extension_public, &item_id, &request.site);
        }
        Ok(item_id)
    }
}

/// [`DeadlineWriter`] 每次写入的上限：不超过发送缓冲区的低水位（macOS 默认 2048 字节，Keevo 不改它）。
const WRITE_CHUNK: usize = 1024;

/// 按绝对截止时间写入：整帧（长度与内容）共用一个期限，到期即失败（调用方随即断开连接）。
///
/// 阻塞写入加 `SO_SNDTIMEO` 不够：它限制的是每一次等待，对端隔一会儿读走一点，一次 `write` 就能一直进行下去
/// （第六轮确认评审 M5）；macOS 的 Unix socket 也不理会 `MSG_DONTWAIT`。这里先用 `poll` 等待可写，最多等到期限；
/// 可写表示发送缓冲区至少空出了低水位，于是每次只写 [`WRITE_CHUNK`] 字节，这一次写入不必再等。`SO_SNDTIMEO`
/// 仍设为剩余时间作为兜底。不改变文件描述符的阻塞模式：处理线程可能正阻塞在同一个 socket 的读取上。
pub(crate) struct DeadlineWriter<'a> {
    pub(crate) stream: &'a UnixStream,
    pub(crate) deadline: std::time::Instant,
}

impl std::io::Write for DeadlineWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        use rustix::event::{PollFd, PollFlags, Timespec, poll};
        loop {
            let left = self
                .deadline
                .saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            let timeout = Timespec {
                tv_sec: i64::try_from(left.as_secs()).unwrap_or(i64::MAX),
                tv_nsec: left.subsec_nanos().into(),
            };
            let mut fds = [PollFd::new(self.stream, PollFlags::OUT)];
            match poll(&mut fds, Some(&timeout)) {
                // 超时：回到循环开头，期限已到即失败
                Ok(0) | Err(rustix::io::Errno::INTR) => continue,
                Ok(_) => {}
                Err(e) => return Err(e.into()),
            }
            // 可写，或对端已关闭、出错（写入随即报错）。兜底的超时按 poll 返回之后的剩余时间设置（第六轮第二次
            // 确认评审 M5 的说明）
            let left = self
                .deadline
                .saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            self.stream.set_write_timeout(Some(left))?;
            let chunk = buf.get(..buf.len().min(WRITE_CHUNK)).unwrap_or(buf);
            return (&*self.stream).write(chunk);
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        (&*self.stream).flush()
    }
}

/// 按绝对截止时间读取：每一次底层 `read` 之前都重新计算剩余时间（第三轮评审 H5）。
/// 只在读完整帧之前设一次相对超时不够：对端每隔一会儿送一个字节，就能让每次 `read` 都重新等待。
struct DeadlineReader<'a> {
    stream: &'a UnixStream,
    deadline: Option<std::time::Instant>,
}

impl Read for DeadlineReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let timeout = match self.deadline {
            Some(d) => {
                let left = d.saturating_duration_since(std::time::Instant::now());
                if left.is_zero() {
                    return Err(std::io::ErrorKind::TimedOut.into());
                }
                Some(left)
            }
            None => None,
        };
        self.stream.set_read_timeout(timeout)?;
        (&*self.stream).read(buf)
    }
}

/// 绑定 socket：父目录权限设为 0700，并清除上次运行遗留的 socket 文件。
///
/// # Errors
/// 目录或 socket 无法创建时返回错误。
pub fn bind(path: &Path) -> std::io::Result<UnixListener> {
    let dir = path
        .parent()
        .ok_or_else(|| std::io::Error::other("socket path has no parent"))?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    UnixListener::bind(path)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use std::io::Write;
    use std::time::{Duration, Instant};

    use keevo_crypto::KdfParams;
    use keevo_ipc::client::{ClientEvent, ExtensionClient};
    use keevo_ipc::frame::read_socket_frame;
    use keevo_ipc::message::HostHello;

    use super::*;

    struct Accept;
    impl PairingPrompt for Accept {
        fn confirm(&self, _: [u8; 6], _: &str, _: &str, _: Instant) -> bool {
            true
        }
        fn authorize_fill(&self, _: &FillRequest, _: Instant) -> FillDecision {
            FillDecision::ThisSite
        }
    }

    fn service() -> (VaultService, std::path::PathBuf) {
        let (svc, dir, _) = service_with_key();
        (svc, dir)
    }

    fn service_with_key() -> (
        VaultService,
        std::path::PathBuf,
        keevo_crypto::AccountSecretKey,
    ) {
        // 同一进程中并行的测试各用一个目录
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "keevo-svc-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let params = KdfParams::new(KdfParams::MIN_M_KIB, KdfParams::MIN_T, 1, [5; 16]).unwrap();
        let (vault, sk) = Vault::create(&dir.join("v.sqlite"), "pw", params).unwrap();
        let svc = VaultService::new(
            Arc::new(Mutex::new(vault)),
            StaticKeypair::generate().unwrap(),
            Arc::new(Accept),
            PeerPolicy::DevSameUserOnly,
        )
        .unwrap();
        svc.load_pairings().unwrap();
        (svc, dir, sk)
    }

    const ORIGIN: &str = "chrome-extension://abcdefghijklmnopabcdefghijklmnop/";

    fn host_hello() -> Vec<u8> {
        serde_json::to_vec(&HostHello {
            v: keevo_ipc::message::PROTOCOL_VERSION,
            client: "native-host".into(),
            extension_origin: ORIGIN.into(),
            browser: "dev".into(),
        })
        .unwrap()
    }

    /// 经真实 socket 完成配对，返回扩展一侧的状态机与 socket。
    fn pair_over_socket(svc: &VaultService) -> (ExtensionClient, UnixStream) {
        let (server_end, mut client_end) = UnixStream::pair().unwrap();
        let serving = svc.clone();
        std::thread::spawn(move || serving.handle(server_end));
        client_end
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut client = ExtensionClient::new(StaticKeypair::generate().unwrap(), ORIGIN, "x");
        write_socket_frame(&mut client_end, &host_hello()).unwrap();
        write_socket_frame(&mut client_end, &client.start_pairing().unwrap()).unwrap();
        loop {
            let frame = read_socket_frame(&mut client_end).unwrap();
            let (frames, events) = client.on_frame(&frame).unwrap();
            for f in frames {
                write_socket_frame(&mut client_end, &f).unwrap();
            }
            if events
                .iter()
                .any(|e| matches!(e, ClientEvent::Paired { .. }))
            {
                return (client, client_end);
            }
        }
    }

    fn next_event(client: &mut ExtensionClient, socket: &mut UnixStream) -> Event {
        let frame = read_socket_frame(socket).unwrap();
        let (_, events) = client.on_frame(&frame).unwrap();
        match &events[0] {
            ClientEvent::Message(keevo_ipc::message::ServerMessage::Event { event }) => *event,
            other => panic!("应收到事件：{other:?}"),
        }
    }

    /// 锁定与解锁之后，已建立的会话收到 `locked` 与 `unlocked` 事件，之后的请求仍能解密（加密与写入的先后一致）。
    #[test]
    fn lock_state_is_pushed_to_established_sessions() {
        let (svc, dir, sk) = service_with_key();
        let (mut client, mut socket) = pair_over_socket(&svc);

        lock(&svc.vault).lock();
        svc.push_lock_state();
        assert_eq!(next_event(&mut client, &mut socket), Event::Locked);

        lock(&svc.vault).unlock("pw", &sk).unwrap();
        svc.load_pairings().unwrap();
        svc.push_lock_state();
        assert_eq!(next_event(&mut client, &mut socket), Event::Unlocked);

        // 事件之后的请求与回答照常
        let (_, frame) = client.request(keevo_ipc::message::Call::Status).unwrap();
        write_socket_frame(&mut socket, &frame).unwrap();
        let reply = read_socket_frame(&mut socket).unwrap();
        let (_, events) = client.on_frame(&reply).unwrap();
        assert!(
            matches!(
                &events[0],
                ClientEvent::Message(keevo_ipc::message::ServerMessage::Ok { .. })
            ),
            "{events:?}"
        );
        drop(socket);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// 连接正被处理线程持有时（例如在等用户确认），推送不等待：记下来，由持有者放开之后补发；接连的变化只发最后的状态。
    #[test]
    fn lock_state_push_is_deferred_while_the_connection_is_busy() {
        let (svc, dir, sk) = service_with_key();
        let (mut client, mut socket) = pair_over_socket(&svc);
        let slot = {
            let sessions = lock(&svc.sessions);
            Arc::clone(&sessions.values().next().unwrap().1)
        };

        let busy = lock(&slot.conn);
        lock(&svc.vault).lock();
        svc.push_lock_state();
        lock(&svc.vault).unlock("pw", &sk).unwrap();
        svc.push_lock_state();
        assert!(slot.pending.load(Ordering::SeqCst));
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        assert!(read_socket_frame(&mut socket).is_err(), "持有期间不应发送");
        drop(busy);

        assert!(svc.push_pending(&slot));
        socket
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        assert_eq!(next_event(&mut client, &mut socket), Event::Unlocked);
        assert!(!slot.pending.load(Ordering::SeqCst));
        drop(socket);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// 第三轮评审 H5：对端每隔一会儿送一个字节，也不能把读取拖过截止时间。
    #[test]
    fn review3_h5_deadline_is_absolute_across_partial_reads() {
        let (a, mut b) = UnixStream::pair().unwrap();
        let writer = std::thread::spawn(move || {
            let _ = b.write_all(&8u32.to_be_bytes());
            for _ in 0..8 {
                std::thread::sleep(Duration::from_millis(30));
                if b.write_all(&[0]).is_err() {
                    break;
                }
            }
        });
        let start = Instant::now();
        let mut reader = DeadlineReader {
            stream: &a,
            deadline: Some(start + Duration::from_millis(100)),
        };
        assert!(read_socket_frame(&mut reader).is_err());
        assert!(
            start.elapsed() < Duration::from_millis(180),
            "{:?}",
            start.elapsed()
        );
        drop(a);
        writer.join().unwrap();
    }

    /// 第三轮评审 H6：XX 配对经用户确认建立会话后，先登记、再发送 `paired`。
    #[test]
    fn review3_h6_confirmed_pairing_registers_before_paired_is_sent() {
        let (svc, dir) = service();
        let (server_end, mut client_end) = UnixStream::pair().unwrap();
        let slot = Arc::new(Slot {
            conn: Mutex::new(ServiceConnection::new(Arc::clone(&svc.key))),
            pending: AtomicBool::new(false),
            stream: server_end.try_clone().unwrap(),
        });
        let mut conn = lock(&slot.conn);
        let hello = host_hello();
        let mut client = ExtensionClient::new(StaticKeypair::generate().unwrap(), ORIGIN, "x");
        let step = |conn: &mut ServiceConnection, frame: &[u8]| {
            let vault = lock(&svc.vault);
            let mut pairings = lock(&svc.pairings);
            conn.on_frame(frame, &mut Live(&mut pairings), &CoreBackend::new(&vault))
        };
        assert!(step(&mut conn, &hello).is_empty());
        let out = step(&mut conn, &client.start_pairing().unwrap());
        let Some(Output::Send(msg2)) = out.into_iter().find(|o| matches!(o, Output::Send(_)))
        else {
            panic!("应收到第 2 条消息")
        };
        let (frames, _) = client.on_frame(&msg2).unwrap();
        let out = step(&mut conn, &frames[0]);
        assert!(
            out.iter()
                .any(|o| matches!(o, Output::ConfirmPairing { .. }))
        );

        let mut server_stream = server_end.try_clone().unwrap();
        assert!(svc.emit(7, &mut server_stream, &slot, &mut conn, out));
        assert!(
            lock(&svc.sessions).contains_key(&7),
            "发送 paired 时会话必须已登记"
        );
        let paired = read_socket_frame(&mut client_end).unwrap();
        let (_, events) = client.on_frame(&paired).unwrap();
        assert!(
            matches!(events[0], ClientEvent::Paired { .. }),
            "{events:?}"
        );
        fs::remove_dir_all(&dir).unwrap();
    }
    include!("review6_server.rs");
}
