//! 在线会话协调:桥的生命周期、命令下发与事件应用。
//!
//! UI 线程只在这里触碰 [`OnlineBridge`]:启动/关闭、发命令、把事件应用成
//! [`VaultService`](crate::vault::VaultService) 的只读镜像与状态摘要。所有函数
//! 都是同步的,不 `block_on`;真实 I/O 在后台 `pnb-online` 线程。
//!
//! 事件→状态的判定规则(代次过滤、清镜像/装镜像、状态文案)放在不依赖
//! Windows 的 [`crate::online_sync`],这里只做 AppState 胶水。

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;

use pnb_client_core::{LockReason, ServiceStatus};
use pnb_protocol::keyslot::SlotType;
use zeroize::Zeroizing;

use crate::online_sync::{RegistrationFailureKind, event_matches_generation};
use crate::recovery;
use crate::win::app;
use crate::win::online::events::{OnlineCommand, OnlineEvent, OnlineWrite};
use crate::win::online::mirror::document_from_synced;
use crate::win::online::state::OnlineUiState;
use crate::win::online::{BridgeError, OnlineBridge};

/// 一次登录所需的非敏感输入 + 凭据(凭据 Drop 时清零)。
pub struct LoginInput {
    pub server: String,
    pub username: String,
    pub secret: Zeroizing<String>,
    pub recovery: bool,
}

/// 一次注册流程的 UI 侧上下文(仅 UI 线程访问,凭据 Drop 时清零)。
struct PendingRegistration {
    id: u64,
    server: String,
    username: String,
    password: Zeroizing<String>,
    display_code: Option<Zeroizing<String>>,
    registered: bool,
}

/// 注册失败后需在解锁页展示的固定提示信息。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistrationFailureNotice {
    pub kind: RegistrationFailureKind,
    pub account_may_exist: bool,
}

thread_local! {
    static PENDING_REGISTRATION: RefCell<Option<PendingRegistration>> = const { RefCell::new(None) };
    static REGISTRATION_NOTICES: RefCell<VecDeque<RegistrationFailureNotice>> =
        const { RefCell::new(VecDeque::new()) };
    static NEXT_REGISTRATION_ID: Cell<u64> = const { Cell::new(0) };
}

fn next_registration_id() -> u64 {
    NEXT_REGISTRATION_ID.with(|cell| {
        let next = cell.get().wrapping_add(1);
        let next = if next == 0 { 1 } else { next };
        cell.set(next);
        next
    })
}

fn clear_registration_thread_state() {
    PENDING_REGISTRATION.with(|slot| *slot.borrow_mut() = None);
    REGISTRATION_NOTICES.with(|queue| queue.borrow_mut().clear());
}

fn reset_registration_flags() {
    let state = app::state();
    state.online_state.registration_in_progress = false;
    state.online_state.registration_pending = false;
}

fn cancel_and_clear_registration() {
    if let Some(bridge) = app::state().online.as_ref() {
        bridge.cancel_registration();
    }
    clear_registration_thread_state();
    reset_registration_flags();
}

/// 开始创建在线账号:生成恢复码并提交后台 OPAQUE setup 注册命令。
///
/// 恢复码显示值只保存在 UI 侧 pending 里,后台只拿到规范化 32 字符值。
/// 成功后由 main_ui 等待事件;在后台确认前不会展示恢复码。
pub fn begin_registration(
    hwnd: windows::Win32::Foundation::HWND,
    server: String,
    username: String,
    password: Zeroizing<String>,
) -> Result<(), String> {
    if login_busy() {
        return Err("已有在线操作正在进行，请稍候。".to_string());
    }
    let display_code =
        recovery::generate().map_err(|_| "无法生成恢复码，请重试。".to_string())?;
    let normalized = recovery::normalize(&display_code)
        .ok_or_else(|| "无法生成恢复码，请重试。".to_string())?;
    ensure_bridge(hwnd, &server).map_err(|error| format!("无法连接在线服务：{error}"))?;
    let (registration_id, cancel, start_generation) = {
        let Some(bridge) = app::state().online.as_ref() else {
            return Err("在线后台未启动。".to_string());
        };
        (
            next_registration_id(),
            bridge.new_registration_token(),
            bridge.generation(),
        )
    };
    let command = OnlineCommand::Register {
        registration_id,
        start_generation,
        username: username.clone(),
        master_password: Zeroizing::new(password.as_bytes().to_vec()),
        recovery_code: Zeroizing::new(normalized.as_bytes().to_vec()),
        cancel,
    };
    let send_result = {
        let state = app::state();
        match state.online.as_ref() {
            Some(bridge) => bridge.send(command),
            None => Err(BridgeError::Closed),
        }
    };
    if let Err(error) = send_result {
        if let Some(bridge) = app::state().online.as_ref() {
            bridge.cancel_registration();
        }
        return Err(format!("无法开始创建在线账号：{error}"));
    }
    PENDING_REGISTRATION.with(|slot| {
        *slot.borrow_mut() = Some(PendingRegistration {
            id: registration_id,
            server,
            username,
            password,
            display_code: Some(display_code),
            registered: false,
        });
    });
    REGISTRATION_NOTICES.with(|queue| queue.borrow_mut().clear());
    let state = app::state();
    state.online_state.registration_in_progress = true;
    state.online_state.registration_pending = true;
    state.online_state.login_in_progress = false;
    state.online_state.login_failed = false;
    state.online_state.login_pending = false;
    state.online_state.auto_unlock_blocked = false;
    state.online_state.post_registration_login = false;
    Ok(())
}

/// 起一个后台桥(若尚未创建/或地址变了)并提交登录命令。
pub fn start_login(hwnd: windows::Win32::Foundation::HWND, input: LoginInput) -> Result<(), BridgeError> {
    ensure_bridge(hwnd, &input.server)?;
    let mut login = input;
    if login.recovery
        && let Some(normalized) = recovery::normalize(&login.secret)
    {
        // 展示的恢复码带分组连字符且可能小写;注册时 OPAQUE 收到的是规范化
        // 32 字符值,登录也必须用同一形式,否则服务端认证无法匹配。
        login.secret = normalized;
    }
    let slot = if login.recovery {
        SlotType::Recovery
    } else {
        SlotType::Master
    };
    submit_open(&login.username, slot, login.secret.as_str())?;
    let state = app::state();
    state.online_state.login_in_progress = true;
    state.online_state.login_failed = false;
    // 后台命令在途标记:UI 轮询超时后仍保持,直到收到任何终态事件。
    state.online_state.login_pending = true;
    // 用户显式重新登录:解除「锁定期间禁止自动解锁」。
    state.online_state.auto_unlock_blocked = false;
    state.online_state.post_registration_login = false;
    Ok(())
}

/// 起一个后台桥。同一时刻只允许一个桥,且**桥绑定 endpoint**:
///
/// - 没有桥:新建;
/// - 已有桥且 endpoint 相同:复用;
/// - 已有桥但 endpoint 不同:先关旧桥再新建。否则用户改了服务器地址后,
///   登录命令仍会发给旧桥的 `RemoteClient`,把 A 服务器的用户名/主密码发给
///   B 服务器。
pub fn ensure_bridge(
    hwnd: windows::Win32::Foundation::HWND,
    endpoint: &str,
) -> Result<(), BridgeError> {
    if let Some(existing) = app::state().online.as_ref() {
        if existing.endpoint() == endpoint {
            return Ok(());
        }
        // 换服务器:关掉旧桥(Manual 锁定、保留本地快速解锁缓存),再重建。
        shutdown_bridge();
    }
    let dir = super::store::default_data_dir().map_err(BridgeError::Store)?;
    let device_id = super::store::load_or_create_device_id(&dir).map_err(BridgeError::Store)?;
    let device_name = default_device_name();
    let bridge = OnlineBridge::start(hwnd, endpoint, &device_id, &device_name)?;
    app::state().online = Some(bridge);
    // 不在这里置 active=true:建桥≠登录成功。active 只由 Opened(镜像安装)或
    // StatusChanged(非 SignedOut/Locked)置真;否则复用旧桥重登时状态会被弄脏。
    Ok(())
}

fn default_device_name() -> String {
    std::env::var("COMPUTERNAME")
        .ok()
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| "Windows 设备".to_string())
}

/// 关闭并丢弃当前桥(锁定/登出/退出用)。幂等。
pub fn shutdown_bridge() {
    if let Some(bridge) = app::state().online.take() {
        bridge.shutdown();
    }
    clear_registration_thread_state();
    app::state().vault.clear_online_mirror();
    app::state().online_state = OnlineUiState::default();
    clear_write_notices();
}

/// 下发登录命令(主密码槽或恢复码槽)。
pub fn submit_open(username: &str, slot: SlotType, secret: &str) -> Result<(), BridgeError> {
    let Some(bridge) = app::state().online.as_ref() else {
        return Err(BridgeError::Closed);
    };
    let device_id = bridge.device_id().to_owned();
    let device_name = bridge.device_name().to_owned();
    let command = match slot {
        SlotType::Master => OnlineCommand::OpenPassword {
            username: username.to_owned(),
            slot: SlotType::Master,
            secret: Zeroizing::new(secret.as_bytes().to_vec()),
            device_id,
            device_name,
        },
        SlotType::Recovery => OnlineCommand::OpenRecovery {
            username: username.to_owned(),
            secret: Zeroizing::new(secret.as_bytes().to_vec()),
            device_id,
            device_name,
        },
    };
    bridge.send(command)
}

/// 主动锁定在线会话(保留快速解锁缓存),并停实时驱动。
///
/// **fail-closed**:直接同步调用门面停实时并锁定,而不是往命令队列里投
/// `Lock`。命令队列可能已关闭或已满(`try_send` 失败),那样界面显示「已锁定」
/// 而后台会话仍解锁、DEK 留在内存、实时驱动继续跑。门面是 `Clone` 的共享
/// `Arc` 句柄,从 UI 线程直接调用与后台线程操作同一份状态,可靠且幂等。
pub fn lock() {
    if let Some(bridge) = app::state().online.as_ref() {
        bridge.cancel_registration();
        let service = bridge.service();
        service.stop_realtime();
        // **无条件** lock:即使当前尚未解锁(登录在途),SessionManager 也会递增
        // 代次,使在途登录返回 SessionState 并放弃结果;锁定后新开始的登录则会
        // 被 auto_unlock_blocked 拦住,不会被自动装回界面。
        service.lock(LockReason::Manual);
        // 同步丢弃待重试草稿(含条目明文),不等命令队列。
        bridge.clear_pending_writes();
    }
    clear_registration_thread_state();
    app::state().vault.clear_online_mirror();
    let state = app::state();
    state.online_state.active = false;
    state.online_state.status = ServiceStatus::Locked;
    state.online_state.login_in_progress = false;
    state.online_state.login_failed = false;
    state.online_state.login_pending = false;
    state.online_state.registration_in_progress = false;
    state.online_state.registration_pending = false;
    state.online_state.post_registration_login = false;
    state.online_state.auto_unlock_blocked = true;
    clear_write_notices();
}

/// 打开成功后启动实时通知驱动:其它设备的改动经 WebSocket 通知拉取。
///
/// 失败(非就绪状态等)不打扰用户,状态栏会显示重连/错误;下一次进入主界面
/// (重新解锁)会再次尝试。驱动在后台线程把远端改动拉进引擎,UI 由
/// `poll_realtime` 的修订号比对重装镜像。
pub fn start_realtime() {
    if let Some(bridge) = app::state().online.as_ref() {
        let _ = bridge.send(OnlineCommand::StartRealtime);
    }
}

/// 接受服务端恢复快照并做全量同步(用户确认恢复后调用)。
pub fn accept_restore() {
    // 用户显式确认恢复:允许后台结果重新装回界面。
    app::state().online_state.auto_unlock_blocked = false;
    if let Some(bridge) = app::state().online.as_ref() {
        let _ = bridge.send(OnlineCommand::AcceptRestore);
    }
}

/// 提交一条在线写入;返回 UI 序号(用于结果配对)。非在线/队列满等返回错误。
///
/// 写入本身是异步的:成功/失败/冲突都经事件回传,UI 不在此等待。调用前应确认
/// 当前是就绪的在线镜像([`writable`]),否则给用户「正在同步/只读」提示。
pub fn submit_write(write: OnlineWrite) -> Result<u64, BridgeError> {
    let Some(bridge) = app::state().online.as_mut() else {
        return Err(BridgeError::Closed);
    };
    bridge.send_write(write)
}

/// 用户确认覆盖冲突后,带同一草稿重试一次(后台已 rebase 到服务器版本)。
pub fn retry_write(op: u64) -> Result<(), BridgeError> {
    let Some(bridge) = app::state().online.as_ref() else {
        return Err(BridgeError::Closed);
    };
    bridge.send_retry_write(op)
}

/// 同步丢弃一条待覆盖重试的暂存草稿(用户放弃覆盖或重试提交失败时调用)。
pub fn discard_pending_write(op: u64) {
    if let Some(bridge) = app::state().online.as_ref() {
        bridge.discard_pending_write(op);
    }
}

/// 请求后台立即向服务器同步一次(冲突/失败后尚未取得服务器最新版本时用)。
pub fn sync_now() -> Result<(), BridgeError> {
    let Some(bridge) = app::state().online.as_ref() else {
        return Err(BridgeError::Closed);
    };
    bridge.send(OnlineCommand::SyncOnce)
}

/// 当前是否可在线写入:镜像已装好、状态为就绪、编辑未被暂停。
pub fn writable() -> bool {
    let state = app::state();
    if !state.vault.is_online_mirror() || !state.online_state.active {
        return false;
    }
    matches!(state.online_state.status, ServiceStatus::Ready)
}

/// 消费队列里所有事件并应用到 UI 状态;返回是否需要重排列表。
pub fn pump_events() -> bool {
    let mut changed = false;
    loop {
        let event = {
            let Some(bridge) = app::state().online.as_ref() else {
                break;
            };
            let generation = bridge.generation();
            match bridge.try_recv() {
                Some(event) if event_matches_generation(event.generation(), generation) => event,
                Some(_) => continue,
                None => break,
            }
        };
        if apply_event(&event) {
            changed = true;
        }
    }
    changed
}

/// 把一条事件应用到 AppState。返回 `true` 表示列表/镜像需要重排。
fn apply_event(event: &OnlineEvent) -> bool {
    let kind = event.kind();
    use crate::online_sync::OnlineEventKind as K;

    // 写入结果只属于当前在线镜像会话:锁屏/解锁页/本地库已解锁时直接丢弃,
    // 不当成待提示塞进队列(锁定后重登不会弹出旧会话冲突/失败)。
    if matches!(
        kind,
        K::WriteApplied | K::WriteFailed | K::WriteConflict
    ) {
        let state = app::state();
        if state.online_state.auto_unlock_blocked || !state.vault.is_online_mirror() {
            return false;
        }
    }

    // 终态事件先清掉只读镜像:会话结束、失败、需要恢复都意味着现有文档不可信。
    if kind.clears_mirror() {
        app::state().vault.clear_online_mirror();
        if matches!(
            kind,
            K::Locked | K::LoggedOut | K::LogoutFailed
        ) {
            app::state().online_state.active = false;
        }
    }

    match event {
        OnlineEvent::Opened { .. } => {
            // 新会话开始:丢弃旧会话残留的写提示与暂存草稿(含明文)。
            if let Some(bridge) = app::state().online.as_ref() {
                bridge.clear_pending_writes();
            }
            clear_write_notices();
            let _ = install_opened();
            return true;
        }
        OnlineEvent::Synced { .. } | OnlineEvent::RestoreAccepted { .. } => {
            if !install_opened() {
                return kind.refreshes_status();
            }
        }
        OnlineEvent::StatusChanged { status, .. } => {
            if matches!(status, ServiceStatus::SignedOut | ServiceStatus::Locked) {
                if let Some(bridge) = app::state().online.as_ref() {
                    bridge.clear_pending_writes();
                }
                clear_write_notices();
            }
            let state = app::state();
            // 会话被远端撤销/刷新失败时,SessionManager 内部已经锁定并产生了新
            // 代次,但这里只收到一条 StatusChanged(Locked/SignedOut),不会再有
            // 独立的 Locked 事件来清镜像。必须在这里也清掉,否则 vault.is_unlocked()
            // 仍为真、列表明文继续展示。
            if matches!(status, ServiceStatus::SignedOut | ServiceStatus::Locked) {
                state.vault.clear_online_mirror();
                state.online_state.active = false;
                // 不在这里清 login_in_progress/login_pending:Locked 也是登录前的
                // 初始态(代次未变),其他在途任务收尾时用当前代次发的
                // StatusChanged(Locked) 可能恰好落在登录途中,提前清会让互斥按钮
                // 闪回可用。这两个标记只由 OnlineEvent::Locked、session::lock() 与
                // Open 终态事件清理。
            } else if state.online_state.auto_unlock_blocked {
                // 锁定期间不要因为一条非锁定状态把在线入口重新藏起来。
                state.online_state.active = false;
            } else {
                state.online_state.active = true;
            }
            state.online_state.status = status.clone();
        }
        OnlineEvent::Locked { .. } => {
            if let Some(bridge) = app::state().online.as_ref() {
                bridge.clear_pending_writes();
            }
            clear_write_notices();
            let state = app::state();
            state.online_state.active = false;
            state.online_state.status = ServiceStatus::Locked;
            state.online_state.login_in_progress = false;
            state.online_state.login_failed = false;
            state.online_state.login_pending = false;
        }
        OnlineEvent::LoggedOut { .. } | OnlineEvent::LogoutFailed { .. } => {
            if let Some(bridge) = app::state().online.as_ref() {
                bridge.clear_pending_writes();
            }
            clear_registration_thread_state();
            clear_write_notices();
            app::state().online_state = OnlineUiState::default();
        }
        OnlineEvent::OpenFailed { .. } | OnlineEvent::CachedUnlockFailed { .. } => {
            let state = app::state();
            state.online_state.active = false;
            state.online_state.login_in_progress = false;
            state.online_state.login_failed = true;
            state.online_state.login_pending = false;
        }
        OnlineEvent::RestoreRequired { .. } => {
            let state = app::state();
            // 登录命令已以「需要恢复」为终态结束,后台不再有在途 Open。
            state.online_state.login_pending = false;
            if state.online_state.auto_unlock_blocked {
                // 锁定期间不弹恢复确认(handle_restore_required 也会拦);
                // 后台已被 session::lock 锁回,这里保持未激活。
                state.online_state.active = false;
            } else {
                state.online_state.active = true;
            }
            // 状态由随后的 StatusChanged(RestoreRequired) 刷新。
        }
        OnlineEvent::Registered { registration_id, .. } => {
            let matched = PENDING_REGISTRATION.with(|slot| {
                let mut slot = slot.borrow_mut();
                match slot.as_mut() {
                    Some(pending) if pending.id == *registration_id => {
                        pending.registered = true;
                        true
                    }
                    _ => false,
                }
            });
            if matched && app::state().online_state.registration_in_progress {
                app::state().online_state.registration_pending = false;
            }
        }
        OnlineEvent::RegistrationFailed {
            registration_id,
            kind,
            account_may_exist,
            ..
        } => {
            let matched = PENDING_REGISTRATION.with(|slot| {
                let mut slot = slot.borrow_mut();
                if slot
                    .as_ref()
                    .is_some_and(|pending| pending.id == *registration_id)
                {
                    *slot = None;
                    true
                } else {
                    false
                }
            });
            if matched {
                reset_registration_flags();
                REGISTRATION_NOTICES.with(|queue| {
                    let mut queue = queue.borrow_mut();
                    queue.clear();
                    queue.push_back(RegistrationFailureNotice {
                        kind: *kind,
                        account_may_exist: *account_may_exist,
                    });
                });
            }
        }
        OnlineEvent::WriteApplied { label, .. } => {
            push_notice(WriteNotice::Applied { label });
        }
        OnlineEvent::WriteFailed { label, error, .. } => {
            push_notice(WriteNotice::Failed {
                label,
                error: *error,
            });
        }
        OnlineEvent::WriteConflict {
            op,
            kind,
            is_create,
            retry_staged,
            refreshed,
            ..
        } => {
            push_notice(WriteNotice::Conflict {
                op: *op,
                kind: *kind,
                is_create: *is_create,
                retry_staged: *retry_staged,
                refreshed: *refreshed,
            });
        }
        _ => {}
    }

    kind.refreshes_mirror() || kind.clears_mirror() || kind.refreshes_status()
}

/// Opened/Synced/RestoreAccepted 共用的镜像安装与互斥检查。
///
/// 返回 `false` 表示已按锁定/本地解锁互斥把后台锁回、未安装镜像。
fn install_opened() -> bool {
    // 锁定期间(含登录在途被锁)绝不把后台结果自动装成已解锁界面,
    // 并把迟到的后台成功会话一并锁回(否则 DEK 留在后台)。
    if app::state().online_state.auto_unlock_blocked {
        lock_online_backend_only();
        return false;
    }
    // 本地库若已解锁(极端交错),不装镜像也不把状态标成在线已激活;
    // 同时把在线后台锁回,避免 DEK 留在后台而界面展示的是本地库。
    if app::state().vault.is_unlocked() && !app::state().vault.is_online_mirror() {
        lock_online_backend_only();
        return false;
    }
    install_mirror();
    let state = app::state();
    state.online_state.active = true;
    state.online_state.login_in_progress = false;
    state.online_state.login_failed = false;
    state.online_state.login_pending = false;
    state.online_state.post_registration_login = false;
    true
}

/// 需要 UI 线程处理的写入结果提示。
///
/// `apply_event` 在 `WM_ONLINE_NOTIFY` 里被调用,不能在那里弹模态框(会重入),
/// 因此只把提示入队,由 `main_ui` 在 `pump_events` 之后统一弹一次。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteNotice {
    /// 写入成功(label 是操作名)。
    Applied { label: &'static str },
    /// 写入失败(未应用)。
    Failed {
        label: &'static str,
        error: crate::win::online::events::SafeError,
    },
    /// 写入冲突,需要用户决定是否覆盖重试。
    Conflict {
        op: u64,
        kind: crate::online_write::WriteConflictKind,
        is_create: bool,
        /// 后台是否确实暂存了已 rebase 的草稿;为假时只能刷新后重做。
        retry_staged: bool,
        /// 后台回传前是否已成功向服务器同步最新状态。
        refreshed: bool,
    },
}

thread_local! {
    /// 待 UI 处理的写入结果(只在 UI 线程读写)。
    static WRITE_NOTICES: std::cell::RefCell<std::collections::VecDeque<WriteNotice>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}

fn push_notice(notice: WriteNotice) {
    // 上限兜底:正常一次写入只产生一条,爆量说明消费侧卡死,保留最近若干条即可。
    // 被淘汰的冲突提示若还挂着暂存草稿,一并同步丢弃,避免明文草稿成孤儿。
    let evicted = WRITE_NOTICES.with(|queue| {
        let mut queue = queue.borrow_mut();
        let evicted = if queue.len() >= 64 {
            queue.pop_front()
        } else {
            None
        };
        queue.push_back(notice);
        evicted
    });
    if let Some(WriteNotice::Conflict { op, .. }) = evicted {
        discard_pending_for_op(op);
    }
}

fn discard_pending_for_op(op: u64) {
    if let Some(bridge) = app::state().online.as_ref() {
        bridge.discard_pending_write(op);
    }
}

/// 取出下一条待提示的写入结果(UI 线程在事件泵之后调用)。
pub fn take_write_notice() -> Option<WriteNotice> {
    WRITE_NOTICES.with(|queue| queue.borrow_mut().pop_front())
}

/// 查看队首待提示(不取出)。用于「当前不允许弹框时保留提示、稍后再处理」。
pub fn peek_write_notice() -> Option<WriteNotice> {
    WRITE_NOTICES.with(|queue| queue.borrow().front().copied())
}

/// 清空待提示队列(锁定/登出/清场时调用,丢弃属于旧会话的提示)。
///
/// 每条被清掉的冲突提示对应的暂存草稿也同步丢弃,避免提示没了草稿还留着。
pub fn clear_write_notices() {
    let drained: Vec<WriteNotice> =
        WRITE_NOTICES.with(|queue| queue.borrow_mut().drain(..).collect());
    for notice in drained {
        if let WriteNotice::Conflict { op, .. } = notice {
            discard_pending_for_op(op);
        }
    }
}

/// 把当前同步文档映射成只读镜像装进 `VaultService`。
///
/// 先把 `RemoteVaultService`(Clone 句柄)与本地设置拷出来,结束 `app::state()`
/// 借用后再做映射:映射回调里若再取 `app::state()`,与外层借用就是别名。
fn install_mirror() {
    // 本地库已解锁时绝不覆盖:在线素材只能装在「未解锁」或「已是在线镜像」上。
    // 否则一条迟到的在线事件会把用户刚本地解锁的会话顶掉(反之亦然)。
    {
        let state = app::state();
        if state.vault.is_unlocked() && !state.vault.is_online_mirror() {
            return;
        }
    }
    let (service, settings) = {
        let state = app::state();
        match state.online.as_ref() {
            Some(bridge) => (bridge.service().clone(), state.settings.clone()),
            None => return,
        }
    };
    let Some(document) =
        service.with_document(|vault| document_from_synced(vault, &settings))
    else {
        return;
    };
    let state = app::state();
    state.vault.install_online_mirror(document);
    if let Some(settings) = state.vault.document().map(|d| d.settings.clone()) {
        state.settings = settings;
    }
}

/// 当前门面里的文档修订号(用于判定是否需要重装镜像)。没有桥/无文档时为 `None`。
pub fn current_revision() -> Option<u64> {
    app::state()
        .online
        .as_ref()
        .and_then(|bridge| bridge.service().revision())
}

/// 实时驱动是否在跑;UI 定时器据此决定是否重新拉起。
fn realtime_running() -> bool {
    app::state()
        .online
        .as_ref()
        .is_some_and(|bridge| bridge.service().realtime_running())
}

thread_local! {
    /// 上一次映射进只读镜像的门面修订号;`None` 表示还没装过镜像。
    ///
    /// UI 定时器据此判断后台实时驱动是否已把新数据拉进引擎,从而重装镜像。
    /// 只在 UI 线程访问,用 thread_local 而非全局 `static` 即可。
    static LAST_MIRRORED_REVISION: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };

    /// `SnapshotRequired` 状态下距离下一次重发 SyncOnce 的轮询次数。
    ///
    /// 状态刚变化时立即发一次;若命令队列忙/同步失败而状态仍是
    /// SnapshotRequired,约 10 秒后重试,避免一次 Busy 就永远卡住。
    static SNAPSHOT_RETRY_TICKS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// 登录/首次同步成功后调用:记住当前修订号,作为后续「是否需要重装镜像」的基线。
pub fn mark_mirror_baseline() {
    let current = current_revision();
    LAST_MIRRORED_REVISION.with(|c| c.set(current));
}

/// 立即按门面当前文档重装一次只读镜像(不等 1s 轮询)。写入成功后调用。
pub fn reload_mirror_now() {
    if app::state().online.is_none() {
        return;
    }
    LAST_MIRRORED_REVISION.with(|c| c.set(current_revision()));
    install_mirror();
}

/// 后台会话是否处于解锁态(即使镜像已被清掉)。
///
/// 供空闲锁定/锁屏使用:登录在途、或 RestoreRequired 已清镜像时,后台仍可能
/// 握着 DEK;只看 vault.is_unlocked() 会漏掉这些情况,导致锁屏后后台仍解锁。
pub fn backend_unlocked() -> bool {
    app::state()
        .online
        .as_ref()
        .is_some_and(|bridge| bridge.service().session().is_unlocked())
}

/// 只锁在线后台会话,不碰本地已解锁的 VaultService 文档。
///
/// 用在「本地库已解锁、绝不覆盖」的互斥分支:清掉后台 DEK 与实时驱动,
/// 同时清登录标记并阻止后续自动解锁。
fn lock_online_backend_only() {
    if let Some(bridge) = app::state().online.as_ref() {
        bridge.cancel_registration();
        let service = bridge.service();
        service.stop_realtime();
        service.lock(LockReason::Manual);
        bridge.clear_pending_writes();
    }
    clear_registration_thread_state();
    clear_write_notices();
    let state = app::state();
    state.online_state.active = false;
    state.online_state.login_in_progress = false;
    state.online_state.login_failed = false;
    state.online_state.login_pending = false;
    state.online_state.registration_in_progress = false;
    state.online_state.registration_pending = false;
    state.online_state.post_registration_login = false;
    state.online_state.auto_unlock_blocked = true;
}

/// 清掉登录/注册进行中与失败标记、取消在途注册(锁定等收尾路径调用)。
pub fn clear_login_state() {
    cancel_and_clear_registration();
    let state = app::state();
    state.online_state.login_in_progress = false;
    state.online_state.login_failed = false;
    state.online_state.login_pending = false;
    state.online_state.post_registration_login = false;
}

/// 取消并清掉注册流程状态(锁定/清场路径调用)。
pub fn clear_registration_state() {
    cancel_and_clear_registration();
}

/// 后台登录命令是否仍在途(含 UI 轮询已超时的情况)。
pub fn login_pending() -> bool {
    app::state().online_state.login_pending
}

/// 注册流程是否仍在进行(含已成功但尚未展示恢复码/转入自动登录)。
pub fn registration_in_progress() -> bool {
    app::state().online_state.registration_in_progress
}

/// 后台注册命令是否仍在途。
pub fn registration_pending() -> bool {
    app::state().online_state.registration_pending
}

/// 注册流程是否占用解锁入口。
pub fn registration_busy() -> bool {
    let state = app::state();
    state.online_state.registration_in_progress || state.online_state.registration_pending
}

/// 当前 pending 注册的编号(用于事件/弹窗后重入校验)。
pub fn current_registration_id() -> Option<u64> {
    PENDING_REGISTRATION.with(|slot| slot.borrow().as_ref().map(|pending| pending.id))
}

/// 后台是否已确认注册成功、等待 UI 展示恢复码。
pub fn registration_display_ready() -> bool {
    app::state().online_state.registration_in_progress
        && PENDING_REGISTRATION.with(|slot| {
            slot.borrow()
                .as_ref()
                .is_some_and(|pending| pending.registered)
        })
}

/// 取出一次性恢复码显示值(仅当前注册 id 且已注册成功时可取)。
pub fn take_registration_display_code(registration_id: u64) -> Option<Zeroizing<String>> {
    PENDING_REGISTRATION.with(|slot| {
        let mut slot = slot.borrow_mut();
        match slot.as_mut() {
            Some(pending) if pending.id == registration_id && pending.registered => {
                pending.display_code.take()
            }
            _ => None,
        }
    })
}

/// 取出注册后的自动登录输入并清掉注册 pending/flags(恢复码展示结束后调用)。
pub fn take_registration_for_login(registration_id: u64) -> Option<LoginInput> {
    let pending = PENDING_REGISTRATION.with(|slot| {
        let mut slot = slot.borrow_mut();
        let matches = slot
            .as_ref()
            .is_some_and(|pending| pending.id == registration_id && pending.registered);
        if matches { slot.take() } else { None }
    });
    let pending = pending?;
    reset_registration_flags();
    Some(LoginInput {
        server: pending.server,
        username: pending.username,
        secret: pending.password,
        recovery: false,
    })
}

/// 取出下一条注册失败提示(UI 线程在事件泵之后调用)。
pub fn take_registration_failure_notice() -> Option<RegistrationFailureNotice> {
    REGISTRATION_NOTICES.with(|queue| queue.borrow_mut().pop_front())
}

/// 标记/清除「当前登录是注册后的自动登录」。
pub fn set_post_registration_login(value: bool) {
    app::state().online_state.post_registration_login = value;
}

/// 当前登录是否为注册后的自动登录(用于专属失败/超时文案)。
pub fn post_registration_login() -> bool {
    app::state().online_state.post_registration_login
}

/// 在线登录或注册是否占用着解锁入口(UI 正在等,或后台命令在途)。
///
/// 本地密码/Hello/新建/找回入口据此互斥:在线操作在途时若本地也解锁成功,
/// 后到的后台 Opened 会把在线镜像覆盖上去,丢掉刚解锁的本地会话。
pub fn login_busy() -> bool {
    let state = app::state();
    state.online_state.login_in_progress
        || state.online_state.login_pending
        || state.online_state.registration_in_progress
        || state.online_state.registration_pending
}

/// UI 定时器驱动的一次在线轮询(约每秒一次):
///
/// 1. 把门面的真实状态写回 online_state.status(否则断网/重连仍显示「已同步」);
/// 2. 实时驱动若已停、且门面处于 Ready,重新拉起(它自带重连与兜底轮询);
/// 3. 门面修订号与上次镜像不同 → 重装只读镜像,返回 true 让列表刷新。
///
/// 实时驱动在后台把远端改动拉进引擎,但不会自己 PostMessage;这里用「修订号
/// 变化」把后台进展转成界面刷新,避免界面永远停在登录时的快照。
pub fn poll_realtime() -> bool {
    let (has_bridge, status, revision, backend_unlocked) = {
        let state = app::state();
        match state.online.as_ref() {
            Some(bridge) => (
                true,
                bridge.service().status(),
                bridge.service().revision(),
                bridge.service().session().is_unlocked(),
            ),
            None => (false, ServiceStatus::SignedOut, None, false),
        }
    };
    if !has_bridge {
        return false;
    }
    // 锁定期不拉实时、不装镜像(状态栏交给锁定态文案)。
    if app::state().online_state.auto_unlock_blocked {
        return false;
    }

    // 状态回写:Reconnecting/SnapshotRequired/RestoreRequired/Error 都必须让状态栏
    // 如实反映,不能停在命令结束时留下的 Ready。先于 backend_unlocked 判断:
    // 实时驱动因会话致命错误内部锁定时,后台已未解锁,但界面必须知道并清镜像。
    let mut changed = {
        let state = app::state();
        if state.online_state.status == status {
            false
        } else {
            state.online_state.status = status.clone();
            if matches!(status, ServiceStatus::SignedOut | ServiceStatus::Locked) {
                state.vault.clear_online_mirror();
                state.online_state.active = false;
            }
            true
        }
    };

    // 会话已锁/登出:镜像清掉即可,不拉实时。
    if matches!(status, ServiceStatus::SignedOut | ServiceStatus::Locked) {
        return changed;
    }
    if !backend_unlocked {
        return changed;
    }

    // 门面要求全量快照(检查点落后):状态刚进入该态时触发一次 SyncOnce,
    // 若发送失败(队列忙)或同步失败后状态仍停在 SnapshotRequired,约 10 秒后重试。
    if matches!(status, ServiceStatus::SnapshotRequired) {
        let should_send = if changed {
            SNAPSHOT_RETRY_TICKS.with(|c| c.set(10));
            true
        } else {
            SNAPSHOT_RETRY_TICKS.with(|c| {
                let left = c.get();
                if left == 0 {
                    c.set(10);
                    true
                } else {
                    c.set(left - 1);
                    false
                }
            })
        };
        if should_send
            && let Some(bridge) = app::state().online.as_ref()
        {
            let _ = bridge.send(OnlineCommand::SyncOnce);
        }
        return changed;
    }
    SNAPSHOT_RETRY_TICKS.with(|c| c.set(0));

    // 恢复要求优先于一切数据展示:清镜像并让 handle_restore_required 弹确认框。
    if matches!(status, ServiceStatus::RestoreRequired(_)) {
        if app::state().vault.is_online_mirror() {
            app::state().vault.clear_online_mirror();
            let state = app::state();
            state.online_state.active = true;
            changed = true;
        }
        return changed;
    }

    // 实时驱动停了且门面就绪:重新拉起(StopRealtime 之后或将上下线后的恢复)。
    if matches!(status, ServiceStatus::Ready) && !realtime_running() {
        start_realtime();
    }

    let Some(revision) = revision else {
        return changed;
    };
    let last = LAST_MIRRORED_REVISION.with(std::cell::Cell::get);
    if last != Some(revision) {
        LAST_MIRRORED_REVISION.with(|c| c.set(Some(revision)));
        install_mirror();
        changed = true;
    }
    changed
}
