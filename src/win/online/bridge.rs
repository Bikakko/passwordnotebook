//! 后台线程 + 命令/事件通道 + PostMessage 桥。
//!
//! # 线程模型
//!
//! UI 线程只做两件事:`try_send` 命令、`try_recv` 事件;所有网络/TLS/WebSocket
//! 与 Argon2 都在 `pnb-online` 线程的 current_thread 运行时里跑,UI 线程绝不
//! `block_on`。每条命令的结果投递进事件队列后,用 `PostMessage(WM_ONLINE_NOTIFY)`
//! 唤醒主窗口,#10c 在消息处理里循环 `try_recv` 直到队列为空。
//!
//! # 事件通道背压(刻意选择阻塞 send)
//!
//! 事件通道是 `std::sync::mpsc::sync_channel(256)`,投递用阻塞 `send`。理由:
//! `Locked`/`Opened`/`RestoreRequired` 这类事件丢掉会让 UI 永远停在旧状态,
//! 所以宁可背压也不丢。后台任务是 current_thread 运行时上的协作式任务,UI 卡住
//! 时队列填满会让整个 worker 停摆 —— 这正是我们要的背压:UI 不消费就不继续
//! 产生更多结果。要求(也是 #10c 的契约):每收到一条 `WM_ONLINE_NOTIFY` 必须
//! 把队列清空(`while let Some(event) = bridge.try_recv()`),否则通道迟早填满。
//!
//! # 生命周期命令的优先级
//!
//! `Lock`/`Shutdown` 在命令循环里**同步**处理(不 spawn),它们先于队列里排队的
//! Sync 生效:UI 发出 Lock 之后,先前排队的同步结果即使回传,其代次也已过期,
//! UI 依代次过滤丢弃。`Logout` 作为独立任务运行(网络部分最长 3 秒,不能卡住
//! 命令循环);UI 侧的锁定另有 fail-closed 同步路径(session::lock 直接调门面),
//! 不依赖这里的命令队列。
//!
//! # 关闭路径
//!
//! [`OnlineBridge::shutdown`] / `Drop`:停实时驱动 → 已解锁则 `lock(Manual)`
//! (清内存、保留快速解锁缓存与高水位检查点)→ 尽力投递 `Shutdown` 并关闭命令通道
//! (循环随即退出)→ 轮询 join 最多 5 秒,超时 detach(进程退出时由系统回收)。
//! 后台线程收到 Shutdown 或通道关闭时,先 `abort_all` 在途任务,再重复一遍
//! 停实时/锁定(幂等),最后 `shutdown_timeout(2s)` 丢弃运行时。
//!
//! 关闭不是登出:用户只是关程序,下次启动仍应能用 DPAPI/Windows Hello 快速解锁;
//! 真正的登出走 [`OnlineCommand::Logout`],由 `SessionManager` 无条件清缓存。

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use pnb_client_core::{
    LockReason, RemoteClient, RemoteVaultService, ServiceError, SessionStatus, SyncEngineConfig,
};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::mpsc::{Sender, channel};
use tokio::sync::watch;
use tokio::task::JoinSet;
use windows::Win32::Foundation::HWND;
use zeroize::Zeroizing;

use super::events::{
    OnlineCommand, OnlineEvent, OnlineWrite, OpenSummary, RestoreSummary, SafeError,
    SafeErrorKind, recovery_reset_failure_kind, registration_failure_kind, vault_failure_kind,
};
use super::store::{
    self, DpapiSecretStore, DpapiSyncStateStore, StoreError, clear_quick_unlock, default_data_dir,
    load_quick_unlock, store_quick_unlock,
};
use super::write::WriteState;
use super::WM_ONLINE_NOTIFY;
use crate::online_sync::{RecoveryResetFailureKind, VaultFailureKind};
use crate::online_vault_key::{VaultKeyError, VaultKeyHeader};

/// 命令队列容量。UI 只会串行地把用户操作变成命令,16 足够且能尽早暴露滥用。
const COMMAND_QUEUE: usize = 16;
/// 事件队列容量(见文件头的背压说明)。
const EVENT_QUEUE: usize = 256;
/// 主线程等待后台线程结束的上限。超时后 detach,不拖住退出。
const SHUTDOWN_JOIN_TIMEOUT: Duration = Duration::from_secs(5);
/// 后台线程关闭运行时前给在途任务的收尾时间。
const RUNTIME_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
/// 退出登录的网络部分上限。本地内存与缓存清理在 await 之前就已完成,不应为了
/// 一次服务端请求把关闭流程拖过主线程的 join 超时。
const LOGOUT_NETWORK_TIMEOUT: Duration = Duration::from_secs(3);

/// 构建或驱动后台运行时失败的安全错误(不含端点凭据、令牌或载荷)。
#[derive(Debug)]
pub enum BridgeError {
    /// 主窗口句柄为空,无法投递唤醒消息。
    InvalidWindow,
    /// 端点非法(非 https,或 loopback http 未启用)。
    Config,
    /// 本地受保护存储初始化失败。
    Store(StoreError),
    /// 门面构建失败(配置/引擎校验)。
    Service(ServiceError),
    /// 命令队列已满:UI 应立即提示「稍后再试」,而不是静默丢弃。
    Busy,
    /// 后台线程已关闭。
    Closed,
    /// 无法创建后台线程(系统资源不足等)。
    Thread,
}

impl std::fmt::Display for BridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidWindow => f.write_str("online bridge requires a valid window handle"),
            Self::Config => f.write_str("online bridge endpoint configuration is invalid"),
            Self::Store(error) => write!(f, "online bridge store failed: {error}"),
            Self::Service(_) => f.write_str("online bridge service could not be created"),
            Self::Busy => f.write_str("online bridge command queue is full"),
            Self::Closed => f.write_str("online bridge is closed"),
            Self::Thread => f.write_str("online bridge background thread could not start"),
        }
    }
}

impl std::error::Error for BridgeError {}

impl BridgeError {
    /// 运行日志用的固定安全分类(不含端点、路径或底层错误文本)。
    #[must_use]
    pub fn log_code(&self) -> &'static str {
        match self {
            Self::InvalidWindow => "invalid_window",
            Self::Config => "config",
            Self::Store(error) => error.log_code(),
            Self::Service(_) => "service",
            Self::Busy => "busy",
            Self::Closed => "closed",
            Self::Thread => "thread",
        }
    }
}

fn lock_reason_name(reason: LockReason) -> &'static str {
    match reason {
        LockReason::Manual => "manual",
        LockReason::Idle => "idle",
        LockReason::ScreenLock => "screen_lock",
        LockReason::Logout => "logout",
        LockReason::DeviceRemoved => "device_removed",
        LockReason::AccountDeleted => "account_deleted",
        LockReason::SessionRevoked => "session_revoked",
        LockReason::CredentialGenerationChanged => "credential_generation_changed",
        LockReason::RefreshFailure => "refresh_failure",
        LockReason::InvalidCache => "invalid_cache",
    }
}

/// 事件投递端:阻塞入队 + 唤醒主窗口。可跨线程克隆。
#[derive(Clone)]
pub(crate) struct EventSink {
    events: SyncSender<OnlineEvent>,
    /// `HWND` 不是 `Send`,跨线程只传裸指针值,投递时重新包成句柄。
    hwnd: isize,
}

impl EventSink {
    pub(crate) fn emit(&self, event: OnlineEvent) {
        // 阻塞 send 是刻意的背压:关键事件不能丢;UI 卡住时挂起自己而不是
        // 让状态机与界面分叉(详见文件头)。
        if self.events.send(event).is_err() {
            // 接收端已销毁(桥被关闭):没有 UI 需要结果了,直接放弃。
            return;
        }
        let _ = crate::win::ui::post_message(
            HWND(self.hwnd as *mut core::ffi::c_void),
            WM_ONLINE_NOTIFY,
            0,
            0,
        );
    }
}

/// 可取消后台任务的令牌槽(注册与恢复码重置共用)。UI/锁屏可同步取消，
/// 不在命令队列里等待。
struct CancellationControl {
    sender: Mutex<Option<watch::Sender<bool>>>,
}

impl CancellationControl {
    fn new() -> Self {
        Self {
            sender: Mutex::new(None),
        }
    }

    fn new_token(&self) -> watch::Receiver<bool> {
        let mut sender = self
            .sender
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(previous) = sender.as_ref() {
            let _ = previous.send(true);
        }
        let (tx, rx) = watch::channel(false);
        *sender = Some(tx);
        rx
    }

    fn cancel(&self) {
        let sender = self
            .sender
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(tx) = sender.as_ref() {
            let _ = tx.send(true);
        }
    }
}

/// 在线模式后台运行时句柄(由 UI 线程持有,自身不是 `Send`)。
pub struct OnlineBridge {
    commands: Option<Sender<OnlineCommand>>,
    /// `None` 表示桥已关闭:接收端被丢弃,后台线程的投递会立即失败而不再阻塞。
    events: Mutex<Option<Receiver<OnlineEvent>>>,
    /// 置位后后台循环不再处理排队命令,立刻走收尾路径(退出不必等队尾的同步跑完)。
    closing: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    service: RemoteVaultService,
    /// 唤醒目标窗口。事件投递端另有同样的值,这里保留一份供 UI 侧查询。
    hwnd: HWND,
    device_id: String,
    device_name: String,
    /// 桥绑定到的服务端地址。换地址必须先关旧桥再新建,否则会把凭据发给旧服务器。
    endpoint: String,
    /// 写路径共享状态。UI 侧保留一份句柄,以便锁定/关闭时**同步**丢弃待重试
    /// 草稿(其中含条目明文),不等命令队列。
    write: Arc<WriteState>,
    /// 注册任务取消槽。锁定/登出/关闭可同步取消在途 OPAQUE 注册。
    registration: Arc<CancellationControl>,
    /// 恢复码重置任务取消槽。超时/锁定/登出/关闭可同步取消在途重置。
    recovery: Arc<CancellationControl>,
    /// 下一条写入的 UI 序号(单调递增,只增不减)。
    next_write_op: u64,
}

impl OnlineBridge {
    /// 构建 DPAPI 存储与门面并启动 `pnb-online` 线程。
    ///
    /// 只做本地准备(不发起网络请求),因此允许在 UI 线程执行;真正的 I/O 与
    /// 加解密都在后台线程的运行时里。
    pub fn start(
        hwnd: HWND,
        endpoint: &str,
        device_id: &str,
        device_name: &str,
    ) -> Result<Self, BridgeError> {
        if hwnd.is_invalid() {
            return Err(BridgeError::InvalidWindow);
        }

        let parsed_endpoint = pnb_client_core::RemoteEndpoint::parse(
            endpoint,
            super::DEV_LOOPBACK_HTTP,
        )
        .map_err(|_| BridgeError::Config)?;
        let endpoint_mode = if parsed_endpoint.is_loopback_http() {
            "dev-loopback"
        } else {
            "strict-https"
        };
        let dir = default_data_dir().map_err(BridgeError::Store)?;
        let data_dir = dir.clone();
        let cache_dir = store::cache_dir(&dir);
        let secret_store = std::sync::Arc::new(DpapiSecretStore::new(&cache_dir));
        let sync_store = std::sync::Arc::new(DpapiSyncStateStore::new(&cache_dir));

        let client = RemoteClient::from_url(endpoint, super::transport_config())
            .map_err(|_| BridgeError::Config)?;
        let service = RemoteVaultService::new(
            client,
            Some(secret_store),
            sync_store,
            SyncEngineConfig::default(),
        )
        .map_err(BridgeError::Service)?;

        let (command_tx, command_rx) = channel::<OnlineCommand>(COMMAND_QUEUE);
        let (event_tx, event_rx) = sync_channel::<OnlineEvent>(EVENT_QUEUE);
        let sink = EventSink {
            events: event_tx,
            hwnd: hwnd.0 as isize,
        };
        let closing = Arc::new(AtomicBool::new(false));
        // 写状态由后台线程独占持有:UI 侧只通过命令下发,不需要另存一份。
        let write = Arc::new(WriteState::new());
        let registration = Arc::new(CancellationControl::new());
        let recovery = Arc::new(CancellationControl::new());
        let background_service = service.clone();
        let background_closing = closing.clone();
        let background_write = write.clone();
        let background_registration = registration.clone();
        let background_recovery = recovery.clone();
        let thread = std::thread::Builder::new()
            .name("pnb-online".to_owned())
            .spawn(move || {
                run_background(
                    command_rx,
                    sink,
                    background_service,
                    background_closing,
                    background_write,
                    background_registration,
                    background_recovery,
                    data_dir,
                );
            })
            .map_err(|_| BridgeError::Thread)?;
        crate::logging::info(format!(
            "online_bridge_started mode={endpoint_mode}"
        ));

        Ok(Self {
            commands: Some(command_tx),
            events: Mutex::new(Some(event_rx)),
            closing,
            thread: Some(thread),
            service,
            hwnd,
            device_id: device_id.to_owned(),
            device_name: device_name.to_owned(),
            endpoint: endpoint.to_owned(),
            write,
            registration,
            recovery,
            next_write_op: 0,
        })
    }

    /// 同步丢弃待重试草稿并取消在途写任务(锁定/关闭路径调用,不等命令队列)。
    pub(crate) fn clear_pending_writes(&self) {
        self.write.clear();
    }

    /// 同步丢弃指定写入序号对应的待重试草稿(用户放弃覆盖时调用)。
    pub(crate) fn discard_pending_write(&self, op: u64) {
        self.write.discard(op);
    }

    /// 创建新的注册取消令牌；旧令牌立即失效。
    pub(crate) fn new_registration_token(&self) -> watch::Receiver<bool> {
        self.registration.new_token()
    }

    /// 同步取消在途注册任务(锁定/关闭路径调用)。
    pub(crate) fn cancel_registration(&self) {
        self.registration.cancel();
    }

    /// 创建新的恢复码重置取消令牌；旧令牌立即失效。
    pub(crate) fn new_recovery_token(&self) -> watch::Receiver<bool> {
        self.recovery.new_token()
    }

    /// 同步取消在途恢复码重置任务(超时/锁定/关闭路径调用)。
    pub(crate) fn cancel_recovery(&self) {
        self.recovery.cancel();
    }

    /// 事件唤醒目标窗口。
    #[must_use]
    pub fn hwnd(&self) -> HWND {
        self.hwnd
    }

    /// 只读门面句柄:同步状态/修订号/文档查询都走这里(不发起网络)。
    #[must_use]
    pub fn service(&self) -> &RemoteVaultService {
        &self.service
    }

    /// 本机设备标识(登录时随命令下发,避免每处都重读文件)。
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// 设备显示名。
    #[must_use]
    pub fn device_name(&self) -> &str {
        &self.device_name
    }

    /// 桥当前绑定的服务端地址。
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// 投递一条命令。
    ///
    /// 队列满返回 [`BridgeError::Busy`](而不是静默丢弃):UI 语义命令(登录、
    /// 同步、锁定)丢失会让界面与真实状态分叉。
    pub fn send(&self, command: OnlineCommand) -> Result<(), BridgeError> {
        let Some(commands) = self.commands.as_ref() else {
            return Err(BridgeError::Closed);
        };
        match commands.try_send(command) {
            Ok(()) => Ok(()),
            // 队列里的命令被退回时会连同凭据一起 drop,`Zeroizing` 负责清零。
            Err(TrySendError::Full(_)) => Err(BridgeError::Busy),
            Err(TrySendError::Closed(_)) => Err(BridgeError::Closed),
        }
    }

    /// 提交一条在线写入,返回 UI 侧的写入序号(用于把结果事件与请求配对)。
    ///
    /// 序号由桥自身单调递增;同一序号对应的结果事件一次写入只会产生一条
    /// (冲突后的覆盖重试会复用同一序号)。队列满时返回 `Busy`,调用方提示
    /// 「稍后重试」。
    pub fn send_write(&mut self, write: OnlineWrite) -> Result<u64, BridgeError> {
        if !self.service.session().is_unlocked() {
            return Err(BridgeError::Closed);
        }
        let start_generation = self.service.session().generation();
        self.next_write_op += 1;
        let op = self.next_write_op;
        self.send(OnlineCommand::Write {
            op,
            start_generation,
            write: Box::new(write),
        })?;
        Ok(op)
    }

    /// 提交一条冲突覆盖重试;必须仍在已解锁会话中,命令绑定当前代次。
    pub(crate) fn send_retry_write(&self, op: u64) -> Result<(), BridgeError> {
        if !self.service.session().is_unlocked() {
            return Err(BridgeError::Closed);
        }
        let start_generation = self.service.session().generation();
        self.send(OnlineCommand::RetryWrite {
            op,
            start_generation,
        })
    }

    /// 非阻塞取一条事件;`WM_ONLINE_NOTIFY` 处理里应循环取到 `None`。
    #[must_use]
    pub fn try_recv(&self) -> Option<OnlineEvent> {
        self.events_lock()
            .as_ref()
            .and_then(|events| events.try_recv().ok())
    }

    /// 当前会话代次。UI 接受事件前应与 `event.generation()` 比对。
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.service.session().generation()
    }

    /// 关闭后台线程(幂等;`Drop` 也会走同一条路径)。
    pub fn shutdown(mut self) {
        self.stop();
    }

    fn events_lock(&self) -> MutexGuard<'_, Option<Receiver<OnlineEvent>>> {
        self.events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn stop(&mut self) {
        if self.thread.is_none() {
            return;
        }
        // 先置关闭标记:后台循环即便还有排队命令也会立刻走收尾,不再逐条执行。
        self.closing.store(true, Ordering::SeqCst);
        crate::logging::info("online_bridge_stopping");
        self.registration.cancel();
        self.recovery.cancel();
        // 再丢弃事件接收端:后台线程若正卡在阻塞 send(UI 没消费导致队列满),
        // 会立刻拿到 Disconnected 而继续走到 Shutdown,避免 join 白等 5 秒。
        *self.events_lock() = None;
        // 停实时驱动并锁定:在途任务随后拿到的都是过期的会话代次,
        // 门面会自行丢弃结果。用 `Manual` 而不是 `Logout`:关程序不是登出,
        // 下次启动仍应能用 DPAPI 快速解锁(显式登出走 `OnlineCommand::Logout`)。
        self.service.stop_realtime();
        if self.service.session().is_unlocked() {
            self.service.lock(LockReason::Manual);
            crate::logging::info("online_bridge_lock_on_stop");
        }
        self.write.clear();
        // 尽力投递 Shutdown;队列满也没关系 —— drop 掉 Sender 会关闭通道,
        // 命令循环读到 None 同样会退出。
        if let Some(commands) = self.commands.take() {
            let _ = commands.try_send(OnlineCommand::Shutdown);
            drop(commands);
        }
        if let Some(thread) = self.thread.take()
            && join_with_timeout(thread, SHUTDOWN_JOIN_TIMEOUT)
        {
            crate::logging::info("online_bridge_stopped");
        }
    }
}

impl Drop for OnlineBridge {
    fn drop(&mut self) {
        self.stop();
    }
}

/// 轮询 `is_finished` 实现带超时的 join。
///
/// `std::thread::JoinHandle` 没有带超时的 join;进程退出路径上多等几毫秒可以
/// 接受,超时后直接 detach(句柄 drop 即分离,线程由系统在进程结束时回收)。
fn join_with_timeout(thread: JoinHandle<()>, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while !thread.is_finished() {
        if Instant::now() >= deadline {
            crate::logging::warn("online_bridge_detached");
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let _ = thread.join();
    true
}

/// 生命周期命令:在命令循环里同步执行,关闭时仍然要处理(至少要幂等收尾)。
fn is_lifecycle(command: &OnlineCommand) -> bool {
    matches!(
        command,
        OnlineCommand::Lock(_) | OnlineCommand::Logout | OnlineCommand::Shutdown
    )
}

/// 后台线程主体:建运行时、跑命令循环、退出时收尾。
#[allow(clippy::too_many_arguments)]
fn run_background(
    mut commands: tokio::sync::mpsc::Receiver<OnlineCommand>,
    sink: EventSink,
    service: RemoteVaultService,
    closing: Arc<AtomicBool>,
    write: Arc<WriteState>,
    registration: Arc<CancellationControl>,
    recovery: Arc<CancellationControl>,
    data_dir: PathBuf,
) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            sink.emit(OnlineEvent::SyncFailed {
                generation: service.session().generation(),
                error: SafeError {
                    kind: SafeErrorKind::Other,
                    retryable: false,
                    session_lost: false,
                },
            });
            return;
        }
    };

    runtime.block_on(async {
        let mut tasks: JoinSet<()> = JoinSet::new();
        loop {
            // 关闭标记优先:UI 收尾时不该再执行排在后面的同步/登录。
            if closing.load(Ordering::SeqCst) {
                break;
            }
            tokio::select! {
                maybe = commands.recv() => {
                    let Some(command) = maybe else { break };
                    // 收到命令后再看一次关闭标记:收尾时排在队尾的 Sync/Open
                    // 不应再启动,否则关闭会被一次完整网络往返拖住。
                    if closing.load(Ordering::SeqCst) && !is_lifecycle(&command) {
                        continue;
                    }
                    match command {
                        // 三个生命周期命令在此同步处理,先于排队命令生效。
                        OnlineCommand::Shutdown => break,
                        OnlineCommand::Lock(reason) => {
                            crate::logging::info(format!(
                                "online_lock_requested reason={}",
                                lock_reason_name(reason)
                            ));
                            registration.cancel();
                            recovery.cancel();
                            let keeps_account = reason.allows_cache_preservation()
                                && matches!(
                                    service.session().status(),
                                    SessionStatus::VaultLocked | SessionStatus::Unlocked
                                );
                            if keeps_account {
                                service.lock_vault(reason);
                            } else {
                                service.lock(reason);
                            }
                            write.clear();
                            let generation = service.session().generation();
                            if keeps_account {
                                sink.emit(OnlineEvent::VaultLocked { generation });
                            } else {
                                sink.emit(OnlineEvent::Locked { generation, reason });
                            }
                            sink.emit(OnlineEvent::StatusChanged {
                                generation,
                                status: service.status(),
                            });
                        }
                        OnlineCommand::Logout => {
                            // 登出作为独立任务跑:网络部分最长 3 秒,不能卡住
                            // 命令循环(期间的 Lock/Shutdown/关桥检查都得让路)。
                            registration.cancel();
                            recovery.cancel();
                            write.clear();
                            crate::logging::info("online_logout_requested");
                            let task_service = service.clone();
                            let task_sink = sink.clone();
                            tasks.spawn(async move {
                                logout(&task_service, &task_sink).await;
                            });
                            // 让登出任务先完成本地会话清理，避免紧随其后的登录命令
                            // 看到旧会话仍在内存中而被拒绝。
                            tokio::task::yield_now().await;
                        }
                        OnlineCommand::Register {
                            registration_id,
                            start_generation,
                            username,
                            master_password,
                            recovery_code,
                            cancel,
                        } => {
                            // 注册在未登录状态下执行；旧代次、已解锁或已取消时直接丢弃。
                            if service.session().generation() != start_generation
                                || service.session().is_unlocked()
                                || *cancel.borrow()
                            {
                                continue;
                            }
                            crate::logging::info(format!(
                                "online_registration_started registration_id={registration_id} generation={start_generation}"
                            ));
                            let task_service = service.clone();
                            let task_sink = sink.clone();
                            tasks.spawn(async move {
                                run_registration(
                                    task_service,
                                    task_sink,
                                    registration_id,
                                    start_generation,
                                    username,
                                    master_password,
                                    recovery_code,
                                    cancel,
                                )
                                .await;
                            });
                        }
                        OnlineCommand::Write {
                            op,
                            start_generation,
                            write: request,
                        } => {
                            // 队列里还没出队的旧会话写命令直接丢弃,不启动任务。
                            if !crate::online_write::session_matches(
                                start_generation,
                                service.session().generation(),
                                service.session().is_unlocked(),
                            ) {
                                continue;
                            }
                            crate::logging::info(format!(
                                "online_write_started write_op={op} generation={start_generation} label={}",
                                request.log_label()
                            ));
                            let task_service = service.clone();
                            let task_sink = sink.clone();
                            let task_write = write.clone();
                            let handle = tasks.spawn(async move {
                                super::write::perform_write(
                                    &task_service,
                                    &task_sink,
                                    &task_write,
                                    op,
                                    start_generation,
                                    *request,
                                )
                                .await;
                                // 写后补发当前状态快照,UI 不必等下一拍 1s 轮询
                                // 才知道引擎已进入 Reconnecting/Ready。
                                task_sink.emit(OnlineEvent::StatusChanged {
                                    generation: task_service.session().generation(),
                                    status: task_service.status(),
                                });
                            });
                            write.register_inflight(handle);
                        }
                        OnlineCommand::RetryWrite {
                            op,
                            start_generation,
                        } => {
                            if !crate::online_write::session_matches(
                                start_generation,
                                service.session().generation(),
                                service.session().is_unlocked(),
                            ) {
                                continue;
                            }
                            crate::logging::info(format!(
                                "online_write_retry write_op={op} generation={start_generation}"
                            ));
                            let task_service = service.clone();
                            let task_sink = sink.clone();
                            let task_write = write.clone();
                            let handle = tasks.spawn(async move {
                                super::write::retry_write(
                                    &task_service,
                                    &task_sink,
                                    &task_write,
                                    op,
                                    start_generation,
                                )
                                .await;
                                task_sink.emit(OnlineEvent::StatusChanged {
                                    generation: task_service.session().generation(),
                                    status: task_service.status(),
                                });
                            });
                            write.register_inflight(handle);
                        }
                        other => {
                            let generation = service.session().generation();
                            let task_service = service.clone();
                            let task_sink = sink.clone();
                            let task_dir = data_dir.clone();
                            tasks.spawn(async move {
                                dispatch(task_service, task_sink, other, generation, task_dir).await;
                            });
                        }
                    }
                }
                // 回收已结束的任务,避免 JoinSet 无限增长。空集合不轮询,免得
                // `join_next()` 立即返回 None 把 select 变成忙循环。
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }

        // 关闭:取消在途任务(它们持有的代次随之失效),再幂等收尾。
        // 注意 `abort_all` 只能打断 await 点;卡在阻塞 `emit` 里的任务要靠
        // `stop()` 丢弃事件接收端才会返回 —— 那条路径总是先于 Shutdown 发生。
        registration.cancel();
        recovery.cancel();
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
        write.clear();
        service.stop_realtime();
        if service.session().is_unlocked() {
            // 与 `stop()` 同一条语义:关程序≠登出,保留快速解锁缓存。
            service.lock(LockReason::Manual);
        }
    });

    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_TIMEOUT);
}

/// 后台注册任务:与取消信号竞速,完成时再核对会话代次/取消状态。
///
/// 注册不触碰 SessionManager；失败结果带 `account_may_exist` 供 UI 提示
/// 用户改用登录确认，而不是盲目重试注册。
#[allow(clippy::too_many_arguments)]
async fn run_registration(
    service: RemoteVaultService,
    sink: EventSink,
    registration_id: u64,
    start_generation: u64,
    username: String,
    master_password: Zeroizing<Vec<u8>>,
    recovery_code: Zeroizing<Vec<u8>>,
    mut cancel: watch::Receiver<bool>,
) {
    let client = service.session().client().clone();
    let result = tokio::select! {
        biased;
        _ = wait_cancelled(&mut cancel) => return,
        result = pnb_client_core::register_new_account(
            &client,
            &username,
            &master_password,
            &recovery_code,
        ) => result,
    };
    if service.session().generation() != start_generation
        || service.session().is_unlocked()
        || *cancel.borrow()
    {
        return;
    }
    match result {
        Ok(_account) => sink.emit(OnlineEvent::Registered {
            registration_id,
            generation: start_generation,
        }),
        Err(error) => {
            let kind = registration_failure_kind(&error);
            let account_may_exist =
                error.outcome() == pnb_client_core::RegistrationOutcome::Unknown;
            sink.emit(OnlineEvent::RegistrationFailed {
                registration_id,
                generation: start_generation,
                kind,
                account_may_exist,
            });
        }
    }
}

async fn wait_cancelled(cancel: &mut watch::Receiver<bool>) {
    loop {
        if *cancel.borrow() {
            return;
        }
        if cancel.changed().await.is_err() {
            return;
        }
    }
}

/// 退出登录:网络部分带超时(本地清理已在 `logout()` 入口完成)。
async fn logout(service: &RemoteVaultService, sink: &EventSink) {
    let start_generation = service.session().generation();
    let result = tokio::time::timeout(LOGOUT_NETWORK_TIMEOUT, service.logout()).await;
    // session.logout() 在发网络请求前同步把本地会话作废并递增代次。
    let generation = start_generation.saturating_add(1);
    // 网络期间若已开始新的登录/锁定,代次已前进:这次登出的迟到结果
    // 不得再清掉新会话的界面状态。
    if service.session().generation() != generation {
        return;
    }
    match result {
        Ok(Ok(())) => sink.emit(OnlineEvent::LoggedOut { generation }),
        Ok(Err(error)) => sink.emit(OnlineEvent::LogoutFailed {
            generation,
            error: SafeError::from_service(&error),
        }),
        Err(_) => sink.emit(OnlineEvent::LogoutFailed {
            generation,
            // 本地已登出,只是服务端请求超时;网络类错误可稍后由服务端过期兜底。
            error: SafeError {
                kind: SafeErrorKind::Client,
                retryable: true,
                session_lost: false,
            },
        }),
    }
    sink.emit(OnlineEvent::StatusChanged {
        generation,
        status: service.status(),
    });
}

/// 一条非生命周期命令的执行体。
async fn dispatch(
    service: RemoteVaultService,
    sink: EventSink,
    command: OnlineCommand,
    generation: u64,
    data_dir: PathBuf,
) {
    match command {
        OnlineCommand::OpenAccount {
            username,
            slot,
            secret,
            device_id,
            device_name,
            persist_cache,
        } => {
            let result = service
                .authenticate_account(
                    &username,
                    slot,
                    &secret,
                    &device_id,
                    &device_name,
                    persist_cache,
                )
                .await;
            match result {
                Ok(()) => emit_account_opened(&service, &sink),
                Err(error) => emit_account_failure(&service, &sink, &error),
            }
        }
        OnlineCommand::OpenPassword {
            username,
            slot,
            secret,
            device_id,
            device_name,
        } => {
            let result = service
                .open_with_password(&username, slot, &secret, &device_id, &device_name)
                .await;
            finish_open(&service, &sink, result);
        }
        OnlineCommand::OpenRecovery {
            username,
            secret,
            device_id,
            device_name,
        } => {
            let result = service
                .open_with_recovery(&username, &secret, &device_id, &device_name)
                .await;
            finish_open(&service, &sink, result);
        }
        OnlineCommand::UnlockCached => match service.restore_account_cached().await {
            Ok(()) => emit_account_opened(&service, &sink),
            Err(error) => emit_failure(
                &sink,
                service.session().generation(),
                &error,
                FailureKind::CachedUnlock,
            ),
        },
        OnlineCommand::UnlockVaultPassword { username, password } => {
            unlock_vault_with_password(
                &service, &sink, &data_dir, generation, &username, password,
            )
            .await;
        }
        OnlineCommand::SetupVaultPassword { username, password } => {
            setup_vault_password(&service, &sink, &data_dir, generation, &username, password)
                .await;
        }
        OnlineCommand::UnlockVaultCached { username } => {
            unlock_vault_cached(&service, &sink, &data_dir, generation, &username).await;
        }
        OnlineCommand::ResetAccountWithRecovery {
            username,
            recovery_code,
            new_login_password,
            new_vault_password,
            device_id,
            device_name,
            cancel,
        } => {
            reset_with_recovery(
                &service,
                &sink,
                &data_dir,
                &username,
                &recovery_code,
                &new_login_password,
                new_vault_password,
                &device_id,
                &device_name,
                cancel,
            )
            .await;
        }
        OnlineCommand::SyncOnce => {
            let result = service.sync_once().await;
            match result {
                Ok(report) => sink.emit(OnlineEvent::Synced {
                    generation,
                    full_sync: report.full_sync,
                    revision: service.revision().unwrap_or(report.applied_revision),
                    entries: service
                        .with_document(|vault| vault.entry_count())
                        .unwrap_or(report.records),
                }),
                Err(error) => emit_failure(&sink, generation, &error, FailureKind::Sync),
            }
        }
        OnlineCommand::AcceptRestore => {
            let result = service.accept_restore_snapshot().await;
            match result {
                Ok(report) => sink.emit(OnlineEvent::RestoreAccepted {
                    generation,
                    revision: report.applied_revision,
                }),
                Err(error) => emit_failure(&sink, generation, &error, FailureKind::Sync),
            }
        }
        OnlineCommand::StartRealtime => match service.start_realtime() {
            Ok(()) => sink.emit(OnlineEvent::RealtimeStarted { generation }),
            Err(error) => emit_failure(&sink, generation, &error, FailureKind::Sync),
        },
        OnlineCommand::StopRealtime => {
            service.stop_realtime();
            sink.emit(OnlineEvent::RealtimeStopped { generation });
        }
        // 生命周期命令、写命令与注册命令在命令循环里单独分派,不会走到这里。
        OnlineCommand::Lock(_)
        | OnlineCommand::Logout
        | OnlineCommand::Shutdown
        | OnlineCommand::Write { .. }
        | OnlineCommand::RetryWrite { .. }
        | OnlineCommand::Register { .. } => {}
    }

    // 每条命令都补一条状态快照,UI 不必自己推断状态机。状态在命令结束后采样,
    // 因此代次也取当前值:期间被 Lock/Logout 抢先时,这份快照描述的是真实
    // 当前状态,而不是已经作废的旧会话。
    sink.emit(OnlineEvent::StatusChanged {
        generation: service.session().generation(),
        status: service.status(),
    });
}

fn emit_account_opened(service: &RemoteVaultService, sink: &EventSink) {
    let Some(summary) = service.session().pending_vault_summary() else {
        sink.emit(OnlineEvent::AccountOpenFailed {
            generation: service.session().generation(),
            error: SafeError {
                kind: SafeErrorKind::State,
                retryable: false,
                session_lost: false,
            },
        });
        return;
    };
    sink.emit(OnlineEvent::AccountOpened {
        generation: service.session().generation(),
        vault_id: super::hex_lower(&summary.vault_id),
        key_version: summary.key_version,
    });
}

fn emit_account_failure(service: &RemoteVaultService, sink: &EventSink, error: &ServiceError) {
    if matches!(error, ServiceError::SessionChanged)
        || matches!(
            error,
            ServiceError::Client(pnb_client_core::ClientError::SessionState(_))
        )
    {
        return;
    }
    sink.emit(OnlineEvent::AccountOpenFailed {
        generation: service.session().generation(),
        error: SafeError::from_service(error),
    });
}

fn emit_vault_failure(
    service: &RemoteVaultService,
    sink: &EventSink,
    start_generation: u64,
    kind: VaultFailureKind,
    setup: bool,
) {
    if service.session().status() != SessionStatus::VaultLocked {
        return;
    }
    let generation = service.session().generation();
    // 起始代次：解锁前的本地校验失败；start+2：安装后首次同步失败并由
    // RemoteVaultService 自动锁回 VaultLocked。其它代次说明期间已被用户
    // 锁定/切换会话，丢弃过期失败，避免污染下一次解锁尝试。
    if generation != start_generation
        && generation != start_generation.saturating_add(2)
    {
        return;
    }
    sink.emit(OnlineEvent::VaultUnlockFailed {
        generation,
        kind,
        setup,
    });
}

fn emit_restore_required(
    service: &RemoteVaultService,
    sink: &EventSink,
    error: &ServiceError,
) -> bool {
    let Some(requirement) = error.restore_requirement() else {
        return false;
    };
    sink.emit(OnlineEvent::RestoreRequired {
        generation: service.session().generation(),
        requirement: RestoreSummary::from_requirement(requirement),
    });
    true
}

fn vault_error_is_stale(error: &ServiceError) -> bool {
    matches!(error, ServiceError::SessionChanged | ServiceError::SessionLocked)
        || matches!(
            error,
            ServiceError::Client(
                pnb_client_core::ClientError::SessionState(_)
                    | pnb_client_core::ClientError::SessionLocked
            )
        )
}

fn vault_key_failure(error: &VaultKeyError) -> VaultFailureKind {
    match error {
        VaultKeyError::WrongPassword => VaultFailureKind::WrongPassword,
        VaultKeyError::NotFound => VaultFailureKind::KeyFileMissing,
        VaultKeyError::Corrupt => VaultFailureKind::Other,
        // 读取 I/O 失败不是「未设置 key」,留在普通解锁页提示重试,不强送重新登录设置。
        VaultKeyError::Io => VaultFailureKind::Other,
        VaultKeyError::Crypto => VaultFailureKind::Other,
    }
}

fn vault_key_log_code(error: &VaultKeyError) -> &'static str {
    match error {
        VaultKeyError::NotFound => "not_found",
        VaultKeyError::WrongPassword => "wrong_password",
        VaultKeyError::Corrupt => "corrupt",
        VaultKeyError::Io => "io",
        VaultKeyError::Crypto => "crypto",
    }
}

async fn unlock_vault_with_password(
    service: &RemoteVaultService,
    sink: &EventSink,
    data_dir: &std::path::Path,
    start_generation: u64,
    username: &str,
    password: Zeroizing<String>,
) {
    let Some(summary) = service.session().pending_vault_summary() else {
        emit_vault_failure(service, sink, start_generation, VaultFailureKind::KeyFileMissing, false);
        return;
    };
    if service.session().status() != SessionStatus::VaultLocked
        || service.session().generation() != start_generation
    {
        return;
    }
    let origin = service.session().endpoint_origin().to_owned();
    let dir = data_dir.to_path_buf();
    let origin_in_file = origin.clone();
    let username_in_file = username.to_owned();
    let load_result = tokio::task::spawn_blocking(move || {
        store::load_vault_key(&dir, &origin_in_file, &username_in_file, password.as_str())
    })
    .await;
    let opened = match load_result {
        Ok(Ok(opened)) => opened,
        Ok(Err(error)) => {
            emit_vault_failure(service, sink, start_generation, vault_key_failure(&error), false);
            return;
        }
        Err(_) => {
            emit_vault_failure(service, sink, start_generation, VaultFailureKind::Other, false);
            return;
        }
    };
    if opened.header.origin != origin
        || opened.header.username != username
        || opened.header.vault_id != summary.vault_id
    {
        emit_vault_failure(service, sink, start_generation, VaultFailureKind::BindingMismatch, false);
        return;
    }
    if opened.header.key_version != summary.key_version {
        emit_vault_failure(service, sink, start_generation, VaultFailureKind::KeyVersionChanged, false);
        return;
    }
    if service.session().status() != SessionStatus::VaultLocked
        || service.session().generation() != start_generation
    {
        return;
    }
    let dek_for_cache = Zeroizing::new(*opened.dek);
    let result = service
        .unlock_vault_with_dek(opened.dek, summary.vault_id, summary.key_version)
        .await;
    match result {
        Ok(report) => {
            let expected = start_generation.saturating_add(1);
            if service.session().status() != SessionStatus::Unlocked
                || service.session().generation() != expected
            {
                return;
            }
            if let Err(error) = store_quick_unlock(
                data_dir,
                &origin,
                username,
                &summary.vault_id,
                summary.key_version,
                &dek_for_cache,
            )
            {
                crate::logging::warn(format!(
                    "online_quick_unlock_store_failed kind={}",
                    error.log_code()
                ));
            }
            if service.session().status() != SessionStatus::Unlocked
                || service.session().generation() != expected
            {
                return;
            }
            sink.emit(OnlineEvent::Opened {
                generation: expected,
                summary: OpenSummary::from_report(&report),
            });
        }
        Err(error) => {
            if !emit_restore_required(service, sink, &error)
                && !vault_error_is_stale(&error)
            {
                emit_vault_failure(service, sink, start_generation, vault_failure_kind(&error), false);
            }
        }
    }
}

async fn setup_vault_password(
    service: &RemoteVaultService,
    sink: &EventSink,
    data_dir: &std::path::Path,
    start_generation: u64,
    username: &str,
    password: Zeroizing<String>,
) {
    let Some(summary) = service.session().pending_vault_summary() else {
        emit_vault_failure(service, sink, start_generation, VaultFailureKind::KeyFileMissing, true);
        return;
    };
    if service.session().status() != SessionStatus::VaultLocked
        || service.session().generation() != start_generation
    {
        return;
    }
    let origin = service.session().endpoint_origin().to_owned();
    let vault_id = summary.vault_id;
    let key_version = summary.key_version;
    let keys = match service.derive_pending_vault_keys().await {
        Ok(keys) => keys,
        Err(error) => {
            emit_vault_failure(service, sink, start_generation, vault_failure_kind(&error), true);
            return;
        }
    };
    if service.session().status() != SessionStatus::VaultLocked
        || service.session().generation() != start_generation
    {
        return;
    }
    let dek_for_cache = keys.copy_dek();
    let dek_for_file = keys.copy_dek();
    let header = VaultKeyHeader {
        origin: origin.clone(),
        username: username.to_owned(),
        vault_id,
        key_version,
    };
    let dir = data_dir.to_path_buf();
    let write_result = tokio::task::spawn_blocking(move || {
        store::store_vault_key(&dir, &header, password.as_str(), &dek_for_file)
    })
    .await;
    match write_result {
        Ok(Ok(())) => {}
        Ok(Err(error)) => {
            if service.session().status() == SessionStatus::VaultLocked
                && service.session().generation() == start_generation
            {
                crate::logging::warn(format!(
                    "online_vault_key_store_failed kind={}",
                    vault_key_log_code(&error)
                ));
            }
            emit_vault_failure(service, sink, start_generation, VaultFailureKind::KeyFileMissing, true);
            return;
        }
        Err(_) => {
            if service.session().status() == SessionStatus::VaultLocked
                && service.session().generation() == start_generation
            {
                crate::logging::warn("online_vault_key_store_failed kind=task");
            }
            emit_vault_failure(service, sink, start_generation, VaultFailureKind::KeyFileMissing, true);
            return;
        }
    }
    let result = service
        .install_pending_vault_keys(keys, start_generation)
        .await;
    match result {
        Ok(report) => {
            let expected = start_generation.saturating_add(1);
            if service.session().status() != SessionStatus::Unlocked
                || service.session().generation() != expected
            {
                return;
            }
            if let Err(error) = store_quick_unlock(
                data_dir,
                &origin,
                username,
                &vault_id,
                key_version,
                &dek_for_cache,
            )
            {
                crate::logging::warn(format!(
                    "online_quick_unlock_store_failed kind={}",
                    error.log_code()
                ));
            }
            if service.session().status() != SessionStatus::Unlocked
                || service.session().generation() != expected
            {
                return;
            }
            sink.emit(OnlineEvent::Opened {
                generation: expected,
                summary: OpenSummary::from_report(&report),
            });
        }
        Err(error) => {
            if !emit_restore_required(service, sink, &error)
                && !vault_error_is_stale(&error)
            {
                emit_vault_failure(service, sink, start_generation, vault_failure_kind(&error), true);
            }
        }
    }
}

async fn unlock_vault_cached(
    service: &RemoteVaultService,
    sink: &EventSink,
    data_dir: &std::path::Path,
    start_generation: u64,
    username: &str,
) {
    let Some(summary) = service.session().pending_vault_summary() else {
        emit_vault_failure(service, sink, start_generation, VaultFailureKind::QuickUnlockUnavailable, false);
        return;
    };
    if service.session().status() != SessionStatus::VaultLocked
        || service.session().generation() != start_generation
    {
        return;
    }
    let origin = service.session().endpoint_origin().to_owned();
    let vault_id = summary.vault_id;
    let key_version = summary.key_version;
    let dir = data_dir.to_path_buf();
    let username_owned = username.to_owned();
    let origin_for_load = origin.clone();
    let load_result = tokio::task::spawn_blocking(move || {
        load_quick_unlock(&dir, &origin_for_load, &username_owned, &vault_id, key_version)
    })
    .await;
    let dek = match load_result {
        Ok(Ok(Some(dek))) => dek,
        Ok(Ok(None)) => {
            if service.session().status() == SessionStatus::VaultLocked
                && service.session().generation() == start_generation
            {
                crate::logging::info("online_quick_unlock_missing");
            }
            emit_vault_failure(service, sink, start_generation, VaultFailureKind::QuickUnlockUnavailable, false);
            return;
        }
        // 值域损坏的槽位已由 store::load_quick_unlock 在锁内局部清理并返回 Ok(None);
        // 走到 Err 分支说明容器读取/写回失败,绝不二次清槽(瞬时 I/O 抖动不应抹掉健康槽位)。
        Ok(Err(error)) => {
            if service.session().status() == SessionStatus::VaultLocked
                && service.session().generation() == start_generation
            {
                crate::logging::warn(format!(
                    "online_quick_unlock_load_failed kind={}",
                    error.log_code()
                ));
            }
            emit_vault_failure(service, sink, start_generation, VaultFailureKind::QuickUnlockUnavailable, false);
            return;
        }
        _ => {
            if service.session().status() == SessionStatus::VaultLocked
                && service.session().generation() == start_generation
            {
                crate::logging::warn("online_quick_unlock_load_failed kind=task");
            }
            emit_vault_failure(service, sink, start_generation, VaultFailureKind::QuickUnlockUnavailable, false);
            return;
        }
    };
    if service.session().status() != SessionStatus::VaultLocked
        || service.session().generation() != start_generation
    {
        return;
    }
    match service
        .unlock_vault_with_dek(dek, vault_id, key_version)
        .await
    {
        Ok(report) => {
            let expected = start_generation.saturating_add(1);
            if service.session().status() != SessionStatus::Unlocked
                || service.session().generation() != expected
            {
                return;
            }
            sink.emit(OnlineEvent::Opened {
                generation: expected,
                summary: OpenSummary::from_report(&report),
            });
        }
        Err(error) => {
            if !emit_restore_required(service, sink, &error)
                && !vault_error_is_stale(&error)
            {
                emit_vault_failure(service, sink, start_generation, vault_failure_kind(&error), false);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn reset_with_recovery(
    service: &RemoteVaultService,
    sink: &EventSink,
    data_dir: &std::path::Path,
    username: &str,
    recovery_code: &[u8],
    new_login_password: &str,
    new_vault_password: Zeroizing<String>,
    device_id: &str,
    device_name: &str,
    mut cancel: watch::Receiver<bool>,
) {
    let origin = service.session().endpoint_origin().to_owned();
    let client = service.session().client().clone();
    let work = async {
        let _ = tokio::time::timeout(LOGOUT_NETWORK_TIMEOUT, service.logout()).await;
        pnb_client_core::reset_account_password_with_recovery(
            &client,
            username,
            recovery_code,
            new_login_password.as_bytes(),
            device_id,
            device_name,
        )
        .await
    };
    let result = tokio::select! {
        biased;
        _ = wait_cancelled(&mut cancel) => return,
        result = work => result,
    };
    if *cancel.borrow() {
        return;
    }
    match result {
        Ok(outcome) => {
            let vault_id = outcome.vault_id();
            let key_version = outcome.key_version();
            let dek = outcome.copy_dek();
            let header = VaultKeyHeader {
                origin: origin.clone(),
                username: username.to_owned(),
                vault_id,
                key_version,
            };
            let dir = data_dir.to_path_buf();
            let write_result = tokio::task::spawn_blocking(move || {
                store::store_vault_key(&dir, &header, new_vault_password.as_str(), &dek)
            })
            .await;
            // 恢复重置已轮换主凭据，旧快速解锁缓存必须无条件清掉，即使本机
            // key 写入期间发生取消；取消只抑制迟到的日志/事件。
            let clear_error = clear_quick_unlock(data_dir, &origin, username).err();
            if *cancel.borrow() {
                return;
            }
            if let Some(error) = clear_error {
                crate::logging::warn(format!(
                    "online_quick_unlock_clear_failed kind={}",
                    error.log_code()
                ));
            }
            match write_result {
                Ok(Ok(())) => sink.emit(OnlineEvent::RecoveryResetDone {
                    generation: service.session().generation(),
                }),
                Ok(Err(error)) => {
                    crate::logging::warn(format!(
                        "online_recovery_key_store_failed kind={}",
                        vault_key_log_code(&error)
                    ));
                    sink.emit(OnlineEvent::RecoveryResetFailed {
                        generation: service.session().generation(),
                        kind: RecoveryResetFailureKind::Other,
                        account_password_changed: true,
                    });
                }
                Err(_) => {
                    crate::logging::warn("online_recovery_key_store_failed kind=task");
                    sink.emit(OnlineEvent::RecoveryResetFailed {
                        generation: service.session().generation(),
                        kind: RecoveryResetFailureKind::Other,
                        account_password_changed: true,
                    });
                }
            }
        }
        Err(error) => {
            if *cancel.borrow() {
                return;
            }
            sink.emit(OnlineEvent::RecoveryResetFailed {
                generation: service.session().generation(),
                kind: recovery_reset_failure_kind(&error),
                account_password_changed: false,
            });
        }
    }
}

/// 打开系列命令的结果收口(登录与缓存解锁共用)。
fn finish_open(
    service: &RemoteVaultService,
    sink: &EventSink,
    result: Result<pnb_client_core::OpenReport, ServiceError>,
) {
    match result {
        Ok(report) => sink.emit(OnlineEvent::Opened {
            generation: service.session().generation(),
            summary: OpenSummary::from_report(&report),
        }),
        // 打开失败与缓存解锁失败是不同事件(UI 文案不同),这里只处理登录路径。
        Err(error) => emit_failure(
            sink,
            service.session().generation(),
            &error,
            FailureKind::Open,
        ),
    }
}

/// 失败事件的分流:恢复要求单独成事件,其余按命令来源归类。
enum FailureKind {
    Open,
    CachedUnlock,
    Sync,
}

fn emit_failure(
    sink: &EventSink,
    generation: u64,
    error: &ServiceError,
    kind: FailureKind,
) {
    // SessionChanged 的含义是「操作期间代次变了、结果被丢弃」,不是真失败;
    // 跟着再弹一次错误只会让刚手动锁定/重新登录的用户莫名其妙。
    // 登录/缓存解锁在途被锁定/重新登录时,SessionManager 返回的是
    // ClientError::SessionState("session changed during login"),语义相同,一并吞掉,
    // 否则会贴着新代次发出一条「登录失败」。
    if matches!(error, ServiceError::SessionChanged)
        || matches!(
            error,
            ServiceError::Client(pnb_client_core::ClientError::SessionState(_))
        )
    {
        return;
    }
    // 恢复请求必须让 UI 弹确认框,不能被当成普通失败吞掉。
    if let Some(requirement) = error.restore_requirement() {
        sink.emit(OnlineEvent::RestoreRequired {
            generation,
            requirement: RestoreSummary::from_requirement(requirement),
        });
        return;
    }
    let safe = SafeError::from_service(error);
    match kind {
        FailureKind::Open => sink.emit(OnlineEvent::OpenFailed {
            generation,
            error: safe,
        }),
        FailureKind::CachedUnlock => sink.emit(OnlineEvent::CachedUnlockFailed {
            generation,
            error: safe,
        }),
        FailureKind::Sync => sink.emit(OnlineEvent::SyncFailed {
            generation,
            error: safe,
        }),
    }
}
