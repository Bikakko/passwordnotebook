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
use std::path::PathBuf;

use pnb_client_core::{LockReason, ServiceStatus, SessionStatus};
use pnb_protocol::keyslot::SlotType;
use zeroize::Zeroizing;

use crate::online_sync::{
    LocalKeyProbe, RecoveryResetFailureKind, RegistrationFailureKind, VaultFailureKind,
    VaultSetupResolution, apply_vault_setup_resolution, event_matches_generation,
    resolve_probe_setup_resolution, status_change_should_log, status_log_should_emit,
};
use crate::recovery;
use crate::win::app;
use crate::win::online::events::{OnlineCommand, OnlineEvent, OnlineWrite, write_label_name};
use crate::win::online::mirror::document_from_synced;
use crate::win::online::state::{OnlineUiState, status_kind};
use crate::win::online::{BridgeError, OnlineBridge, store};

/// 一次登录所需的非敏感输入 + 凭据(凭据 Drop 时清零)。
pub struct LoginInput {
    pub server: String,
    pub username: String,
    pub secret: Zeroizing<String>,
    pub recovery: bool,
    pub remember_password: bool,
    pub auto_login: bool,
}

struct PendingLogin {
    server: String,
    username: String,
    password: Zeroizing<String>,
    remember_password: bool,
    auto_login: bool,
    auto_restore: bool,
}

struct PendingRecovery {
    username: String,
}

/// 恢复码重置流程结束后交给 UI 的一次性提示。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryNotice {
    Done,
    Failed {
        kind: RecoveryResetFailureKind,
        account_password_changed: bool,
    },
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
    static PENDING_LOGIN: RefCell<Option<PendingLogin>> = const { RefCell::new(None) };
    static PENDING_RECOVERY: RefCell<Option<PendingRecovery>> = const { RefCell::new(None) };
    static RECOVERY_NOTICES: RefCell<VecDeque<RecoveryNotice>> = const { RefCell::new(VecDeque::new()) };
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

fn clear_pending_login() {
    PENDING_LOGIN.with(|slot| *slot.borrow_mut() = None);
}

fn clear_pending_recovery() {
    PENDING_RECOVERY.with(|slot| *slot.borrow_mut() = None);
    RECOVERY_NOTICES.with(|queue| queue.borrow_mut().clear());
}

/// 在线事件日志统一在事件收口处写:只记录固定事件名、代次和脱敏后的安全
/// 结果摘要,绝不写账号、服务器地址、条目内容或凭据。
fn log_online_event(event: &OnlineEvent) {
    let kind = event.kind();
    // 每条命令结束都会补一条 StatusChanged 快照;只有状态真的变了才写日志,
    // 否则 1 秒一次的命令/轮询会把 100 KiB 日志迅速冲成重复的 ready。
    if let OnlineEvent::StatusChanged { status, .. } = event {
        log_status_transition(event.generation(), status_kind(status));
        return;
    }
    let detail = match event {
        OnlineEvent::Opened { summary, .. } => format!(
            "vault_id={} revision={} entries={} tombstones={} password_generation={} recovery_generation={} pages={} full_sync={}",
            summary.vault_id,
            summary.revision,
            summary.entry_count,
            summary.tombstone_count,
            summary.password_generation,
            summary.recovery_generation,
            summary.pages,
            summary.full_sync
        ),
        OnlineEvent::OpenFailed { error, .. }
        | OnlineEvent::CachedUnlockFailed { error, .. }
        | OnlineEvent::LogoutFailed { error, .. }
        | OnlineEvent::SyncFailed { error, .. }
        | OnlineEvent::AccountOpenFailed { error, .. } => format!(
            "kind={:?} retryable={} session_lost={}",
            error.kind, error.retryable, error.session_lost
        ),
        OnlineEvent::AccountOpened {
            vault_id,
            key_version,
            ..
        } => format!("vault_id={vault_id} key_version={key_version}"),
        OnlineEvent::VaultUnlockFailed { kind, setup, .. } => {
            format!("kind={kind:?} setup={setup}")
        }
        OnlineEvent::RecoveryResetFailed {
            kind,
            account_password_changed,
            ..
        } => format!("kind={kind:?} account_password_changed={account_password_changed}"),
        OnlineEvent::RegistrationFailed {
            kind,
            account_may_exist,
            ..
        } => format!("kind={kind:?} account_may_exist={account_may_exist}"),
        OnlineEvent::Synced {
            full_sync,
            revision,
            entries,
            ..
        } => format!("full_sync={full_sync} revision={revision} entries={entries}"),
        OnlineEvent::StatusChanged { .. } => String::new(),
        OnlineEvent::Locked { reason, .. } => format!("reason={}", lock_reason_name(*reason)),
        OnlineEvent::RestoreRequired { requirement, .. } => format!(
            "reason={:?} revision={}->{} key_version={}->{} password_generation={}->{} recovery_generation={}->{}",
            requirement.reason,
            requirement.stored_applied_revision,
            requirement.observed_revision,
            requirement.stored_key_version,
            requirement.observed_key_version,
            requirement.stored_password_generation,
            requirement.observed_password_generation,
            requirement.stored_recovery_generation,
            requirement.observed_recovery_generation
        ),
        OnlineEvent::RestoreAccepted { revision, .. } => format!("revision={revision}"),
        OnlineEvent::WriteApplied { op, label, revision, .. } => {
            format!(
                "write_op={op} label={} revision={revision}",
                write_label_name(label)
            )
        }
        OnlineEvent::WriteConflict {
            op,
            kind,
            is_create,
            retry_staged,
            refreshed,
            ..
        } => format!(
            "write_op={op} kind={kind:?} is_create={is_create} retry_staged={retry_staged} refreshed={refreshed}"
        ),
        OnlineEvent::WriteFailed { op, label, error, .. } => format!(
            "write_op={op} label={} kind={:?} retryable={} session_lost={}",
            write_label_name(label),
            error.kind, error.retryable, error.session_lost
        ),
        OnlineEvent::Registered { registration_id, .. } => {
            format!("registration_id={registration_id}")
        }
        OnlineEvent::RealtimeStarted { .. }
        | OnlineEvent::RealtimeStopped { .. }
        | OnlineEvent::RecoveryResetDone { .. }
        | OnlineEvent::LoggedOut { .. }
        | OnlineEvent::VaultLocked { .. } => String::new(),
    };
    let event_name = if matches!(kind, crate::online_sync::OnlineEventKind::RestoreRequired) {
        "restore_required"
    } else {
        kind.log_name()
    };
    let line = if detail.is_empty() {
        format!(
            "event={} generation={}",
            event_name,
            event.generation()
        )
    } else {
        format!(
            "event={} generation={} {detail}",
            event_name,
            event.generation()
        )
    };
    if kind.is_warning() {
        crate::logging::warn(line);
    } else {
        crate::logging::info(line);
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

fn data_dir() -> Option<PathBuf> {
    store::default_data_dir().ok()
}

pub(crate) fn io_error_code(error: &std::io::Error) -> &'static str {
    match error.kind() {
        std::io::ErrorKind::NotFound => "not_found",
        std::io::ErrorKind::PermissionDenied => "permission_denied",
        std::io::ErrorKind::AlreadyExists => "already_exists",
        std::io::ErrorKind::InvalidInput | std::io::ErrorKind::InvalidData => "invalid_data",
        std::io::ErrorKind::OutOfMemory => "out_of_memory",
        _ => "io",
    }
}

fn account_origin() -> String {
    app::state()
        .online
        .as_ref()
        .map(|bridge| bridge.service().session().endpoint_origin().to_owned())
        .unwrap_or_default()
}

fn parse_hex_16(hex: &str) -> Option<[u8; 16]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for index in 0..16 {
        let high = (bytes[index * 2] as char).to_digit(16)? as u8;
        let low = (bytes[index * 2 + 1] as char).to_digit(16)? as u8;
        out[index] = (high << 4) | low;
    }
    Some(out)
}

fn local_key_probe(
    origin: &str,
    username: &str,
    vault_id_hex: &str,
    key_version: u64,
) -> LocalKeyProbe {
    let Some(vault_id) = parse_hex_16(vault_id_hex) else {
        return LocalKeyProbe::Missing;
    };
    let Some(dir) = data_dir() else {
        return LocalKeyProbe::Missing;
    };
    match store::peek_account_vault_key_header(&dir, origin, username) {
        Ok(Some(header))
            if header.origin == origin
                && header.username == username
                && header.vault_id == vault_id
                && header.key_version == key_version =>
        {
            LocalKeyProbe::Usable
        }
        Ok(Some(_)) | Ok(None) => LocalKeyProbe::Missing,
        Err(error) => {
            // 容器读取失败既不是确认可用也不是确认缺失:交由三态收口分别处理。
            warn_account_store("local_key_peek", error);
            LocalKeyProbe::Unreadable
        }
    }
}

fn warn_account_store(context: &str, error: store::StoreError) {
    crate::logging::warn(format!(
        "online_account_store_failed context={context} kind={}",
        error.log_code()
    ));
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
    ensure_bridge(hwnd, &server).map_err(|error| {
        crate::logging::warn(format!(
            "online_registration_bridge_failed code={}",
            error.log_code()
        ));
        format!("无法连接在线服务：{error}")
    })?;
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
    crate::logging::info(format!(
        "online_registration_requested registration_id={registration_id}"
    ));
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
        crate::logging::warn(format!(
            "online_registration_start_failed code={}",
            error.log_code()
        ));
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
    state.online_state.account_authenticated = false;
    state.online_state.vault_setup = false;
    state.online_state.vault_setup_unavailable = false;
    state.online_state.vault_in_progress = false;
    state.online_state.vault_pending = false;
    state.online_state.vault_failure = None;
    state.online_state.vault_failure_setup = false;
    state.online_state.recovery_in_progress = false;
    state.online_state.recovery_pending = false;
    state.online_state.recovery_failure = None;
    state.online_state.auto_login_requested = false;
    state.online_state.auto_login_restore = false;
    state.online_state.auto_hello_pending = false;
    Ok(())
}

/// 起一个后台桥(若尚未创建/或地址变了)并提交账号登录命令(第一阶段)。
pub fn start_login(hwnd: windows::Win32::Foundation::HWND, input: LoginInput) -> Result<(), BridgeError> {
    ensure_bridge(hwnd, &input.server).inspect_err(|error| {
        crate::logging::warn(format!(
            "online_login_bridge_failed code={}",
            error.log_code()
        ));
    })?;
    let mut login = input;
    if login.recovery
        && let Some(normalized) = recovery::normalize(&login.secret)
    {
        login.secret = normalized;
    }
    let slot = if login.recovery {
        SlotType::Recovery
    } else {
        SlotType::Master
    };
    let origin = account_origin();
    let send_result = {
        let Some(bridge) = app::state().online.as_ref() else {
            return Err(BridgeError::Closed);
        };
        bridge.send(OnlineCommand::OpenAccount {
            username: login.username.clone(),
            slot,
            secret: Zeroizing::new(login.secret.as_bytes().to_vec()),
            device_id: bridge.device_id().to_owned(),
            device_name: bridge.device_name().to_owned(),
            persist_cache: login.auto_login,
        })
    };
    send_result?;
    PENDING_LOGIN.with(|slot| {
        *slot.borrow_mut() = Some(PendingLogin {
            server: login.server.clone(),
            username: login.username.clone(),
            password: login.secret,
            remember_password: login.remember_password,
            auto_login: login.auto_login,
            auto_restore: false,
        });
    });
    let state = app::state();
    let st = &mut state.online_state;
    st.login_in_progress = true;
    st.login_failed = false;
    st.login_pending = true;
    st.auto_unlock_blocked = false;
    st.post_registration_login = false;
    st.account_authenticated = false;
    st.vault_setup = false;
    st.vault_setup_unavailable = false;
    st.vault_in_progress = false;
    st.vault_pending = false;
    st.vault_failure = None;
    st.vault_failure_setup = false;
    st.recovery_in_progress = false;
    st.recovery_pending = false;
    st.recovery_failure = None;
    st.recovery_account_changed = false;
    st.account_username = login.username;
    st.account_server = login.server;
    st.account_origin = origin;
    st.account_vault_id.clear();
    st.account_key_version = 0;
    st.auto_login_requested = login.auto_login;
    st.auto_login_restore = false;
    st.auto_hello_pending = false;
    Ok(())
}

/// 启动时的自动登录:只恢复账号会话，停在密码库解锁页。
pub fn start_auto_login(
    hwnd: windows::Win32::Foundation::HWND,
    server: &str,
    username: &str,
) -> Result<(), BridgeError> {
    ensure_bridge(hwnd, server).inspect_err(|error| {
        crate::logging::warn(format!(
            "online_auto_login_bridge_failed code={}",
            error.log_code()
        ));
    })?;
    let origin = account_origin();
    let send_result = {
        let Some(bridge) = app::state().online.as_ref() else {
            return Err(BridgeError::Closed);
        };
        bridge.send(OnlineCommand::UnlockCached)
    };
    send_result?;
    PENDING_LOGIN.with(|slot| {
        *slot.borrow_mut() = Some(PendingLogin {
            server: server.to_owned(),
            username: username.to_owned(),
            password: Zeroizing::new(String::new()),
            remember_password: false,
            auto_login: true,
            auto_restore: true,
        });
    });
    let state = app::state();
    let st = &mut state.online_state;
    st.login_in_progress = true;
    st.login_failed = false;
    st.login_pending = true;
    st.auto_unlock_blocked = false;
    st.post_registration_login = false;
    st.account_authenticated = false;
    st.vault_setup = false;
    st.vault_setup_unavailable = false;
    st.vault_in_progress = false;
    st.vault_pending = false;
    st.vault_failure = None;
    st.vault_failure_setup = false;
    st.account_username = username.to_owned();
    st.account_server = server.to_owned();
    st.account_origin = origin;
    st.account_vault_id.clear();
    st.account_key_version = 0;
    st.auto_login_requested = true;
    st.auto_login_restore = true;
    st.auto_hello_pending = false;
    Ok(())
}

pub fn start_vault_unlock_password(
    username: &str,
    password: Zeroizing<String>,
) -> Result<(), BridgeError> {
    let Some(bridge) = app::state().online.as_ref() else {
        return Err(BridgeError::Closed);
    };
    bridge.send(OnlineCommand::UnlockVaultPassword {
        username: username.to_owned(),
        password,
    })?;
    let st = &mut app::state().online_state;
    st.vault_in_progress = true;
    st.vault_pending = true;
    st.vault_failure = None;
    st.vault_failure_setup = false;
    Ok(())
}

pub fn start_vault_setup(
    username: &str,
    password: Zeroizing<String>,
) -> Result<(), BridgeError> {
    let Some(bridge) = app::state().online.as_ref() else {
        return Err(BridgeError::Closed);
    };
    bridge.send(OnlineCommand::SetupVaultPassword {
        username: username.to_owned(),
        password,
    })?;
    let st = &mut app::state().online_state;
    st.vault_in_progress = true;
    st.vault_pending = true;
    st.vault_failure = None;
    st.vault_failure_setup = true;
    Ok(())
}

pub fn start_vault_cached(username: &str) -> Result<(), BridgeError> {
    let Some(bridge) = app::state().online.as_ref() else {
        return Err(BridgeError::Closed);
    };
    bridge.send(OnlineCommand::UnlockVaultCached {
        username: username.to_owned(),
    })?;
    let st = &mut app::state().online_state;
    st.vault_in_progress = true;
    st.vault_pending = true;
    st.vault_failure = None;
    st.vault_failure_setup = false;
    Ok(())
}

pub fn start_recovery_reset(
    hwnd: windows::Win32::Foundation::HWND,
    server: String,
    username: String,
    recovery_code: Zeroizing<String>,
    new_login_password: Zeroizing<String>,
    new_vault_password: Zeroizing<String>,
) -> Result<(), String> {
    if login_busy() {
        return Err("已有在线操作正在进行，请稍候。".to_string());
    }
    let normalized = recovery::normalize(&recovery_code)
        .ok_or_else(|| "恢复码格式不正确，应为 32 位字符（可含连字符）。".to_string())?;
    ensure_bridge(hwnd, &server).map_err(|error| {
        crate::logging::warn(format!(
            "online_recovery_bridge_failed code={}",
            error.log_code()
        ));
        format!("无法连接在线服务：{error}")
    })?;
    let origin = account_origin();
    let send_result = {
        let Some(bridge) = app::state().online.as_ref() else {
            return Err("在线后台未启动。".to_string());
        };
        let cancel = bridge.new_recovery_token();
        bridge.send(OnlineCommand::ResetAccountWithRecovery {
            username: username.clone(),
            recovery_code: Zeroizing::new(normalized.as_bytes().to_vec()),
            new_login_password,
            new_vault_password,
            device_id: bridge.device_id().to_owned(),
            device_name: bridge.device_name().to_owned(),
            cancel,
        })
    };
    if let Err(error) = send_result {
        crate::logging::warn(format!(
            "online_recovery_start_failed code={}",
            error.log_code()
        ));
        return Err(format!("无法开始重置：{error}"));
    }
    PENDING_RECOVERY.with(|slot| {
        *slot.borrow_mut() = Some(PendingRecovery {
            username: username.clone(),
        });
    });
    RECOVERY_NOTICES.with(|queue| queue.borrow_mut().clear());
    clear_pending_login();
    if let Some(bridge) = app::state().online.as_ref() {
        bridge.clear_pending_writes();
    }
    app::state().vault.clear_online_mirror();
    let state = app::state();
    let st = &mut state.online_state;
    st.active = false;
    st.status = ServiceStatus::Locked;
    st.account_authenticated = false;
    st.vault_setup = false;
    st.vault_setup_unavailable = false;
    st.login_in_progress = false;
    st.login_failed = false;
    st.login_pending = false;
    st.auto_unlock_blocked = false;
    st.post_registration_login = false;
    st.vault_in_progress = false;
    st.vault_pending = false;
    st.vault_failure = None;
    st.vault_failure_setup = false;
    st.auto_login_requested = false;
    st.auto_login_restore = false;
    st.auto_hello_pending = false;
    st.recovery_in_progress = true;
    st.recovery_pending = true;
    st.recovery_failure = None;
    st.recovery_account_changed = false;
    st.account_username = username;
    st.account_server = server;
    st.account_origin = origin;
    st.account_vault_id.clear();
    st.account_key_version = 0;
    clear_write_notices();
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
    reset_status_log_baseline();
    if let Some(bridge) = app::state().online.take() {
        bridge.shutdown();
    }
    clear_registration_thread_state();
    clear_pending_login();
    clear_pending_recovery();
    app::state().vault.clear_online_mirror();
    app::state().online_state = OnlineUiState::default();
    clear_write_notices();
}

fn reset_status_log_baseline() {
    LAST_LOGGED_STATUS.with(|cell| cell.set(None));
    LAST_LOGGED_STATUS_GENERATION.with(|cell| cell.set(0));
}

/// 主动锁定在线会话(完全锁回登录页,清账号会话),并停实时驱动。
///
/// **fail-closed**:直接同步调用门面停实时并锁定,而不是往命令队列里投
/// `Lock`。
pub fn lock() {
    if let Some(bridge) = app::state().online.as_ref() {
        bridge.cancel_registration();
        bridge.cancel_recovery();
        let service = bridge.service();
        service.stop_realtime();
        service.lock(LockReason::Manual);
        bridge.clear_pending_writes();
    }
    let generation = app::state()
        .online
        .as_ref()
        .map(|bridge| bridge.generation())
        .unwrap_or(0);
    clear_registration_thread_state();
    clear_pending_login();
    clear_pending_recovery();
    app::state().vault.clear_online_mirror();
    let state = app::state();
    state.online_state = OnlineUiState::default();
    state.online_state.status = ServiceStatus::Locked;
    state.online_state.auto_unlock_blocked = true;
    log_status_transition(generation, crate::online_sync::OnlineStatusKind::Locked);
    clear_write_notices();
}

/// 锁定密码库但保留账号会话(手动锁定/空闲/锁屏),回到密码库解锁页。
pub fn lock_vault() {
    let backend_kept = if let Some(bridge) = app::state().online.as_ref() {
        bridge.cancel_registration();
        bridge.cancel_recovery();
        let service = bridge.service();
        service.stop_realtime();
        service.lock_vault(LockReason::Manual);
        bridge.clear_pending_writes();
        service.session().status() == SessionStatus::VaultLocked
    } else {
        false
    };
    let lock_generation = app::state()
        .online
        .as_ref()
        .map(|bridge| bridge.generation())
        .unwrap_or(0);
    clear_registration_thread_state();
    clear_pending_login();
    app::state().vault.clear_online_mirror();
    clear_write_notices();
    let setup_binding = if backend_kept {
        let state = app::state();
        state.online_state.vault_setup.then(|| {
            (
                state.online_state.account_origin.clone(),
                state.online_state.account_username.clone(),
                state.online_state.account_vault_id.clone(),
                state.online_state.account_key_version,
            )
        })
    } else {
        None
    };
    let setup_resolution = setup_binding
        .as_ref()
        .map(|(origin, username, vault_id, key_version)| {
            let probe = local_key_probe(origin, username, vault_id, *key_version);
            resolve_probe_setup_resolution(probe, has_pending_export_key())
        });
    let state = app::state();
    if backend_kept {
        let st = &mut state.online_state;
        st.active = false;
        st.status = ServiceStatus::VaultLocked;
        st.account_authenticated = true;
        // 新设备设置途中被锁回时，本地 key 可能已写好(或导出密钥已被安装
        // 步骤消耗):据此改为「用刚设的密码解锁」或明确标出无法再设置，
        // 避免停在无法重试的设置页。
        if let Some(resolution) = setup_resolution {
            let mut setup = st.vault_setup;
            let mut unavailable = st.vault_setup_unavailable;
            apply_vault_setup_resolution(resolution, &mut setup, &mut unavailable);
            st.vault_setup = setup;
            st.vault_setup_unavailable = unavailable;
        }
        st.vault_in_progress = false;
        st.vault_pending = false;
        st.vault_failure = None;
        st.vault_failure_setup = false;
        st.login_in_progress = false;
        st.login_failed = false;
        st.login_pending = false;
        st.registration_in_progress = false;
        st.registration_pending = false;
        st.post_registration_login = false;
        st.auto_unlock_blocked = false;
        st.auto_hello_pending = false;
        log_status_transition(
            lock_generation,
            crate::online_sync::OnlineStatusKind::VaultLocked,
        );
    } else {
        state.online_state = OnlineUiState::default();
        state.online_state.status = ServiceStatus::Locked;
        log_status_transition(lock_generation, crate::online_sync::OnlineStatusKind::Locked);
    }
}

/// 登出账号:后台清理会话/缓存/检查点,本地保留账号历史、记住密码与本机解锁密钥。
pub fn logout() -> Result<(), BridgeError> {
    let mut result = Ok(());
    if let Some(bridge) = app::state().online.as_ref() {
        bridge.cancel_registration();
        bridge.cancel_recovery();
        if let Err(error) = bridge.send(OnlineCommand::Logout) {
            let service = bridge.service();
            service.stop_realtime();
            service.lock(LockReason::Logout);
            if let Ok(dir) = store::default_data_dir()
                && let Err(error) = store::clear_session_cache(&dir)
            {
                crate::logging::warn(format!(
                    "online_session_cache_clear_failed kind={}",
                    error.log_code()
                ));
            }
            result = Err(error);
        }
        bridge.clear_pending_writes();
    }
    clear_registration_thread_state();
    clear_pending_login();
    clear_pending_recovery();
    app::state().vault.clear_online_mirror();
    app::state().online_state = OnlineUiState::default();
    clear_write_notices();
    if let Some(dir) = data_dir()
        && let Err(error) = store::clear_all_auto_login(&dir)
    {
        warn_account_store("logout_clear_auto_login", error);
    }
    result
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
        log_online_event(&event);
        if apply_event(&event) {
            changed = true;
        }
    }
    changed
}

/// 把一条事件应用到 AppState。返回 `true` 表示列表/镜像需要重排。
fn apply_account_opened(vault_id: &str, key_version: u64) -> bool {
    let pending = PENDING_LOGIN.with(|slot| slot.borrow_mut().take());
    let (post_registration, (server, username, password, remember_password, auto_login, auto_restore)) = {
        let state = app::state();
        let post_registration = state.online_state.post_registration_login;
        let fields = match pending {
            Some(pending) => (
                pending.server,
                pending.username,
                pending.password,
                pending.remember_password,
                pending.auto_login,
                pending.auto_restore,
            ),
            None => (
                state.online_state.account_server.clone(),
                state.online_state.account_username.clone(),
                Zeroizing::new(String::new()),
                false,
                state.online_state.auto_login_requested,
                state.online_state.auto_login_restore,
            ),
        };
        (post_registration, fields)
    };
    let origin = account_origin();
    if let Some(dir) = data_dir()
        && let Err(error) = store::record_login(&dir, &origin, &username, |rec| {
            if remember_password && !password.is_empty() {
                rec.remembered_password = Some(Zeroizing::new(password.to_string()));
            } else if !auto_restore {
                rec.remembered_password = None;
            }
            if !auto_restore {
                rec.auto_login = false;
            }
        })
    {
        warn_account_store("account_opened_record_login", error);
    }
    drop(password);
    let key_probe = local_key_probe(&origin, &username, vault_id, key_version);
    let has_export_key = app::state()
        .online
        .as_ref()
        .is_some_and(|bridge| bridge.service().session().has_pending_export_key());
    // 确认缺失才进新设备设置页;读取未知(`Unreadable`)留在普通解锁页,但不自动弹 Hello。
    let vault_missing = matches!(key_probe, LocalKeyProbe::Missing);
    let vault_usable = matches!(key_probe, LocalKeyProbe::Usable);
    let state = app::state();
    let st = &mut state.online_state;
    st.active = false;
    st.status = ServiceStatus::VaultLocked;
    st.login_in_progress = false;
    st.login_pending = false;
    st.login_failed = false;
    st.account_authenticated = true;
    st.vault_setup = vault_missing;
    st.vault_setup_unavailable = vault_missing && !has_export_key;
    st.vault_in_progress = false;
    st.vault_pending = false;
    st.vault_failure = None;
    st.vault_failure_setup = false;
    st.account_username = username;
    st.account_server = server;
    st.account_origin = origin;
    st.account_vault_id = vault_id.to_owned();
    st.account_key_version = key_version;
    st.auto_login_requested = auto_login;
    st.auto_login_restore = auto_restore;
    st.auto_hello_pending = auto_restore && vault_usable;
    st.post_registration_login = post_registration;
    true
}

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
            K::Locked | K::LoggedOut | K::LogoutFailed | K::VaultLocked | K::RecoveryResetDone
        ) {
            app::state().online_state.active = false;
        }
    }

    match event {
        OnlineEvent::Opened { .. } => {
            if let Some(bridge) = app::state().online.as_ref() {
                bridge.clear_pending_writes();
            }
            clear_write_notices();
            let auto_login = app::state().online_state.auto_login_requested;
            if install_opened()
                && let Some(dir) = data_dir()
            {
                let (origin, username) = {
                    let state = app::state();
                    (
                        state.online_state.account_origin.clone(),
                        state.online_state.account_username.clone(),
                    )
                };
                let result = if auto_login {
                    store::set_account_auto_login(&dir, &origin, &username, true)
                } else {
                    store::clear_all_auto_login(&dir)
                };
                if let Err(error) = result {
                    warn_account_store("vault_opened_auto_login", error);
                }
            }
            return true;
        }
        OnlineEvent::Synced { .. } | OnlineEvent::RestoreAccepted { .. } => {
            if !install_opened() {
                return kind.refreshes_status();
            }
        }
        OnlineEvent::AccountOpened {
            vault_id,
            key_version,
            ..
        } => {
            if let Some(bridge) = app::state().online.as_ref() {
                bridge.clear_pending_writes();
            }
            clear_write_notices();
            return apply_account_opened(vault_id, *key_version);
        }
        OnlineEvent::AccountOpenFailed { .. } => {
            clear_pending_login();
            let auto_restore = app::state().online_state.auto_login_restore;
            let state = app::state();
            state.online_state.active = false;
            state.online_state.login_in_progress = false;
            state.online_state.login_failed = true;
            state.online_state.login_pending = false;
            state.online_state.account_authenticated = false;
            state.online_state.vault_setup = false;
            state.online_state.vault_setup_unavailable = false;
            state.online_state.vault_in_progress = false;
            state.online_state.vault_pending = false;
            state.online_state.vault_failure = None;
            state.online_state.auto_login_requested = false;
            state.online_state.auto_hello_pending = false;
            if auto_restore
                && let Some(dir) = data_dir()
                && let Err(error) = store::clear_all_auto_login(&dir)
            {
                warn_account_store("account_open_failed_clear_auto_login", error);
            }
        }
        OnlineEvent::CachedUnlockFailed { .. } => {
            clear_pending_login();
            if let Some(dir) = data_dir()
                && let Err(error) = store::clear_all_auto_login(&dir)
            {
                warn_account_store("cached_unlock_failed_clear_auto_login", error);
            }
            let state = app::state();
            state.online_state.active = false;
            state.online_state.login_in_progress = false;
            state.online_state.login_failed = true;
            state.online_state.login_pending = false;
            state.online_state.account_authenticated = false;
            state.online_state.vault_setup = false;
            state.online_state.vault_setup_unavailable = false;
            state.online_state.vault_in_progress = false;
            state.online_state.vault_pending = false;
            state.online_state.vault_failure = None;
            state.online_state.auto_login_requested = false;
            state.online_state.auto_hello_pending = false;
        }
        OnlineEvent::OpenFailed { .. } => {
            clear_pending_login();
            let state = app::state();
            state.online_state.active = false;
            state.online_state.login_in_progress = false;
            state.online_state.login_failed = true;
            state.online_state.login_pending = false;
            state.online_state.account_authenticated = false;
            state.online_state.vault_setup = false;
            state.online_state.vault_setup_unavailable = false;
            state.online_state.auto_login_requested = false;
        }
        OnlineEvent::VaultLocked { .. } => {
            clear_pending_login();
            if let Some(bridge) = app::state().online.as_ref() {
                bridge.clear_pending_writes();
            }
            clear_write_notices();
            let state = app::state();
            state.online_state.active = false;
            state.online_state.status = ServiceStatus::VaultLocked;
            log_status_transition(
                event.generation(),
                crate::online_sync::OnlineStatusKind::VaultLocked,
            );
            state.online_state.account_authenticated = true;
            state.online_state.vault_setup = false;
            state.online_state.vault_setup_unavailable = false;
            state.online_state.vault_in_progress = false;
            state.online_state.vault_pending = false;
            state.online_state.vault_failure = None;
            state.online_state.vault_failure_setup = false;
            state.online_state.login_in_progress = false;
            state.online_state.login_failed = false;
            state.online_state.login_pending = false;
            state.online_state.auto_hello_pending = false;
        }
        OnlineEvent::VaultUnlockFailed {
            kind: failure,
            setup,
            ..
        } => {
            let resolution = if *setup {
                let binding = {
                    let state = app::state();
                    (
                        state.online_state.account_origin.clone(),
                        state.online_state.account_username.clone(),
                        state.online_state.account_vault_id.clone(),
                        state.online_state.account_key_version,
                    )
                };
                let probe = local_key_probe(
                    &binding.0,
                    &binding.1,
                    &binding.2,
                    binding.3,
                );
                Some(resolve_probe_setup_resolution(
                    probe,
                    has_pending_export_key(),
                ))
            } else {
                None
            };
            let state = app::state();
            state.online_state.vault_in_progress = false;
            state.online_state.vault_pending = false;
            state.online_state.vault_failure = Some(*failure);
            state.online_state.vault_failure_setup = *setup;
            state.online_state.auto_hello_pending = false;
            if let Some(resolution) = resolution {
                let mut setup = state.online_state.vault_setup;
                let mut unavailable = state.online_state.vault_setup_unavailable;
                apply_vault_setup_resolution(resolution, &mut setup, &mut unavailable);
                state.online_state.vault_setup = setup;
                state.online_state.vault_setup_unavailable = unavailable;
                match resolution {
                    VaultSetupResolution::KeepSetup => {}
                    VaultSetupResolution::SwitchToUnlock => {
                        state.online_state.vault_failure = Some(
                            crate::online_sync::switch_to_unlock_failure(*failure),
                        );
                        state.online_state.vault_failure_setup = false;
                    }
                    VaultSetupResolution::Unavailable => {
                        state.online_state.vault_failure =
                            Some(VaultFailureKind::SetupKeyUnavailable);
                        state.online_state.vault_failure_setup = true;
                    }
                }
            }
        }
        OnlineEvent::RecoveryResetDone { .. } => {
            let pending = PENDING_RECOVERY.with(|slot| slot.borrow_mut().take());
            if let (Some(dir), Some(pending)) = (data_dir(), pending.as_ref()) {
                let origin = account_origin();
                if let Err(error) = store::record_login(
                    &dir,
                    &origin,
                    &pending.username,
                    |rec| {
                        rec.remembered_password = None;
                        rec.auto_login = false;
                    },
                ) {
                    warn_account_store("recovery_reset_done", error);
                }
            }
            clear_pending_login();
            let state = app::state();
            state.online_state = OnlineUiState::default();
            state.online_state.status = ServiceStatus::SignedOut;
            log_status_transition(
                event.generation(),
                crate::online_sync::OnlineStatusKind::SignedOut,
            );
            RECOVERY_NOTICES.with(|queue| {
                let mut queue = queue.borrow_mut();
                queue.clear();
                queue.push_back(RecoveryNotice::Done);
            });
        }
        OnlineEvent::RecoveryResetFailed {
            kind: failure,
            account_password_changed,
            ..
        } => {
            let pending = PENDING_RECOVERY.with(|slot| slot.borrow_mut().take());
            if *account_password_changed
                && let (Some(dir), Some(pending)) = (data_dir(), pending.as_ref())
            {
                let origin = account_origin();
                if let Err(error) = store::record_login(
                    &dir,
                    &origin,
                    &pending.username,
                    |rec| {
                        rec.remembered_password = None;
                        rec.auto_login = false;
                        rec.quick_unlock = None;
                    },
                ) {
                    warn_account_store("recovery_reset_password_changed", error);
                }
            }
            clear_pending_login();
            let generation = app::state()
                .online
                .as_ref()
                .map(|bridge| bridge.generation())
                .unwrap_or(event.generation());
            let state = app::state();
            state.online_state.active = false;
            state.online_state.status = ServiceStatus::SignedOut;
            log_status_transition(
                generation,
                crate::online_sync::OnlineStatusKind::SignedOut,
            );
            state.online_state.recovery_in_progress = false;
            state.online_state.recovery_pending = false;
            state.online_state.recovery_failure = Some(*failure);
            state.online_state.recovery_account_changed = *account_password_changed;
            RECOVERY_NOTICES.with(|queue| {
                let mut queue = queue.borrow_mut();
                queue.clear();
                queue.push_back(RecoveryNotice::Failed {
                    kind: *failure,
                    account_password_changed: *account_password_changed,
                });
            });
        }
        OnlineEvent::StatusChanged { status, .. } => {
            log_status_transition(event.generation(), status_kind(status));
            if matches!(
                status,
                ServiceStatus::SignedOut | ServiceStatus::Locked | ServiceStatus::VaultLocked
            ) {
                if let Some(bridge) = app::state().online.as_ref() {
                    bridge.clear_pending_writes();
                }
                clear_write_notices();
            }
            let state = app::state();
            if matches!(
                status,
                ServiceStatus::SignedOut | ServiceStatus::Locked | ServiceStatus::VaultLocked
            ) {
                state.vault.clear_online_mirror();
                state.online_state.active = false;
                if matches!(status, ServiceStatus::SignedOut | ServiceStatus::Locked) {
                    state.online_state.vault_in_progress = false;
                    state.online_state.vault_pending = false;
                    state.online_state.vault_failure = None;
                    state.online_state.vault_failure_setup = false;
                    state.online_state.recovery_in_progress = false;
                    state.online_state.recovery_pending = false;
                    if state.online_state.account_authenticated {
                        state.online_state.account_authenticated = false;
                        state.online_state.vault_setup = false;
                        state.online_state.vault_setup_unavailable = false;
                        state.online_state.auto_login_requested = false;
                        state.online_state.auto_hello_pending = false;
                    }
                }
            } else {
                state.online_state.active = !state.online_state.auto_unlock_blocked;
            }
            state.online_state.status = status.clone();
        }
        OnlineEvent::Locked { .. } => {
            if let Some(bridge) = app::state().online.as_ref() {
                bridge.clear_pending_writes();
            }
            clear_pending_login();
            clear_write_notices();
            let state = app::state();
            state.online_state.active = false;
            state.online_state.status = ServiceStatus::Locked;
            log_status_transition(
                event.generation(),
                crate::online_sync::OnlineStatusKind::Locked,
            );
            state.online_state.login_in_progress = false;
            state.online_state.login_failed = false;
            state.online_state.login_pending = false;
            state.online_state.account_authenticated = false;
            state.online_state.vault_setup = false;
            state.online_state.vault_setup_unavailable = false;
            state.online_state.vault_in_progress = false;
            state.online_state.vault_pending = false;
            state.online_state.auto_login_requested = false;
        }
        OnlineEvent::LoggedOut { .. } | OnlineEvent::LogoutFailed { .. } => {
            log_status_transition(
                event.generation(),
                crate::online_sync::OnlineStatusKind::SignedOut,
            );
            if let Some(bridge) = app::state().online.as_ref() {
                bridge.clear_pending_writes();
            }
            clear_registration_thread_state();
            clear_pending_login();
            clear_pending_recovery();
            clear_write_notices();
            app::state().online_state = OnlineUiState::default();
        }
        OnlineEvent::RestoreRequired { .. } => {
            let state = app::state();
            state.online_state.login_pending = false;
            state.online_state.vault_in_progress = false;
            state.online_state.vault_pending = false;
            state.online_state.auto_hello_pending = false;
            state.online_state.active = !state.online_state.auto_unlock_blocked;
            log_status_transition(
                event.generation(),
                crate::online_sync::OnlineStatusKind::RestoreRequired,
            );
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
    let generation = app::state()
        .online
        .as_ref()
        .map(|bridge| bridge.generation())
        .unwrap_or(0);
    let state = app::state();
    state.online_state.active = true;
    state.online_state.status = ServiceStatus::Ready;
    log_status_transition(generation, crate::online_sync::OnlineStatusKind::Ready);
    state.online_state.login_in_progress = false;
    state.online_state.login_failed = false;
    state.online_state.login_pending = false;
    state.online_state.post_registration_login = false;
    state.online_state.account_authenticated = true;
    state.online_state.vault_setup = false;
    state.online_state.vault_setup_unavailable = false;
    state.online_state.vault_in_progress = false;
    state.online_state.vault_pending = false;
    state.online_state.vault_failure = None;
    state.online_state.vault_failure_setup = false;
    state.online_state.auto_hello_pending = false;
    state.online_state.auto_login_restore = false;
    true
}

/// 需要 UI 线程处理的写入结果提示。
///
/// `apply_event` 在 `WM_ONLINE_NOTIFY` 里被调用,不能在那里弹模态框(会重入),
/// 因此只把提示入队,由 `main_ui` 在 `pump_events` 之后统一弹一次。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteNotice {
    /// 写入成功(label 是稳定操作 token)。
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
    /// 上一次真正写入日志的在线状态分类。
    ///
    /// 不能拿 UI 的 `online_state.status` 当去重基准:锁定/恢复取消等路径会
    /// 直接改写 UI 字段，之后旧事件被代次过滤时会漏掉真实状态迁移。
    static LAST_LOGGED_STATUS: Cell<Option<crate::online_sync::OnlineStatusKind>> =
        const { Cell::new(None) };
    static LAST_LOGGED_STATUS_GENERATION: Cell<u64> = const { Cell::new(0) };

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

fn log_status_transition(generation: u64, status: crate::online_sync::OnlineStatusKind) {
    let previous = LAST_LOGGED_STATUS.with(Cell::get);
    let previous_generation = LAST_LOGGED_STATUS_GENERATION.with(Cell::get);
    if !status_log_should_emit(previous_generation, previous, generation, status) {
        return;
    }
    let line = format!(
        "event=status_changed generation={generation} status={}",
        status.log_name()
    );
    if status.is_warning() {
        crate::logging::warn(line);
    } else {
        crate::logging::info(line);
    }
    LAST_LOGGED_STATUS.with(|cell| cell.set(Some(status)));
    LAST_LOGGED_STATUS_GENERATION.with(|cell| cell.set(generation));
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
        bridge.cancel_recovery();
        let service = bridge.service();
        service.stop_realtime();
        service.lock(LockReason::Manual);
        bridge.clear_pending_writes();
    }
    clear_registration_thread_state();
    clear_pending_login();
    clear_write_notices();
    let state = app::state();
    state.online_state.active = false;
    state.online_state.login_in_progress = false;
    state.online_state.login_failed = false;
    state.online_state.login_pending = false;
    state.online_state.registration_in_progress = false;
    state.online_state.registration_pending = false;
    state.online_state.post_registration_login = false;
    state.online_state.account_authenticated = false;
    state.online_state.vault_setup = false;
    state.online_state.vault_setup_unavailable = false;
    state.online_state.vault_in_progress = false;
    state.online_state.vault_pending = false;
    state.online_state.auto_login_requested = false;
    state.online_state.auto_hello_pending = false;
    state.online_state.auto_unlock_blocked = true;
}

/// 清掉登录/注册进行中与失败标记、取消在途注册(锁定等收尾路径调用)。
pub fn clear_login_state() {
    cancel_and_clear_registration();
    if let Some(bridge) = app::state().online.as_ref() {
        bridge.cancel_recovery();
    }
    clear_pending_login();
    clear_pending_recovery();
    let state = app::state();
    state.online_state.login_in_progress = false;
    state.online_state.login_failed = false;
    state.online_state.login_pending = false;
    state.online_state.post_registration_login = false;
    state.online_state.vault_in_progress = false;
    state.online_state.vault_pending = false;
    state.online_state.recovery_in_progress = false;
    state.online_state.recovery_pending = false;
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
        remember_password: false,
        auto_login: false,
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
        || state.online_state.vault_busy()
        || state.online_state.recovery_busy()
}

/// 密码库解锁/设置是否在途。
pub fn vault_busy() -> bool {
    app::state().online_state.vault_busy()
}

/// 恢复码重置是否在途。
pub fn recovery_busy() -> bool {
    app::state().online_state.recovery_busy()
}

/// 当前在线会话是否已通过账号认证(处于密码库解锁页或已解锁)。
pub fn account_authenticated() -> bool {
    app::state().online_state.account_authenticated
}

/// 当前账号是否存在可用的本机 DPAPI 快速解锁缓存(用于显示 Hello 按钮)。
pub fn quick_unlock_available() -> bool {
    let state = app::state();
    let Some(vault_id) = parse_hex_16(&state.online_state.account_vault_id) else {
        return false;
    };
    let origin = state.online_state.account_origin.as_str();
    let username = state.online_state.account_username.as_str();
    let key_version = state.online_state.account_key_version;
    data_dir().is_some_and(|dir| {
        store::quick_unlock_exists(&dir, origin, username, &vault_id, key_version)
    })
}

/// 当前账号是否还有可用于新设备设置密码的登录导出密钥。
pub fn has_pending_export_key() -> bool {
    app::state()
        .online
        .as_ref()
        .is_some_and(|bridge| bridge.service().session().has_pending_export_key())
}

/// 取出下一条恢复码重置提示(UI 线程事件泵后调用)。
pub fn take_recovery_notice() -> Option<RecoveryNotice> {
    RECOVERY_NOTICES.with(|queue| queue.borrow_mut().pop_front())
}

/// 当前自动登录恢复失败标记(供 UI 选择提示文案)。
pub fn auto_login_restore() -> bool {
    app::state().online_state.auto_login_restore
}

/// 清除自动登录恢复标记。
pub fn clear_auto_login_restore() {
    app::state().online_state.auto_login_restore = false;
}

/// 取出自动登录后待弹出的 Windows Hello 标记。
pub fn take_auto_hello_pending() -> bool {
    let state = app::state();
    if state.online_state.auto_hello_pending {
        state.online_state.auto_hello_pending = false;
        true
    } else {
        false
    }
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
    let status_change = {
        let state = app::state();
        if state.online_state.status == status {
            None
        } else {
            let previous = state.online_state.status.clone();
            state.online_state.status = status.clone();
            if matches!(
                status,
                ServiceStatus::SignedOut | ServiceStatus::Locked | ServiceStatus::VaultLocked
            ) {
                state.vault.clear_online_mirror();
                state.online_state.active = false;
            }
            if matches!(status, ServiceStatus::SignedOut | ServiceStatus::Locked) {
                state.online_state.vault_in_progress = false;
                state.online_state.vault_pending = false;
                state.online_state.recovery_in_progress = false;
                state.online_state.recovery_pending = false;
                if state.online_state.account_authenticated {
                    state.online_state.account_authenticated = false;
                    state.online_state.vault_setup = false;
                    state.online_state.vault_setup_unavailable = false;
                    state.online_state.auto_login_requested = false;
                    state.online_state.auto_hello_pending = false;
                }
            }
            if matches!(status, ServiceStatus::VaultLocked) {
                state.online_state.account_authenticated = true;
            }
            Some((previous, status.clone()))
        }
    };
    let mut changed = status_change.is_some();
    if let Some((previous, current)) = status_change {
        let previous_kind = status_kind(&previous);
        let current_kind = status_kind(&current);
        if status_change_should_log(previous_kind, current_kind) {
            let generation = app::state()
                .online
                .as_ref()
                .map(|bridge| bridge.generation())
                .unwrap_or(0);
            log_status_transition(generation, current_kind);
        }
    }

    // 会话已锁/登出/等待本地解锁:镜像清掉即可,不拉实时。
    if matches!(
        status,
        ServiceStatus::SignedOut | ServiceStatus::Locked | ServiceStatus::VaultLocked
    ) {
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
        crate::logging::info(format!("event=mirrored_revision revision={revision}"));
        install_mirror();
        changed = true;
    }
    changed
}
