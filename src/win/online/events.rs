//! 跨线程命令与事件。
//!
//! 命令由 UI 线程构造、后台线程执行;事件由后台线程投递、UI 线程消费。
//! 所有类型都不携带密码/恢复码/令牌等秘密:命令里的凭据是零化的字节缓冲,
//! 事件的 `Debug` 只含状态、版本与安全错误分类。

use std::fmt;

use pnb_client_core::{
    ClientError, EntryPayload, LockReason, OpenReport, RegisterNewAccountError, RestoreReason,
    RestoreRequirement, ServiceError, ServiceStatus, codes,
};
use pnb_protocol::keyslot::SlotType;
use zeroize::Zeroizing;

use crate::online_sync::{RecoveryResetFailureKind, RegistrationFailureKind, VaultFailureKind};
use crate::online_write::WriteConflictKind;

/// 一次在线写入的意图(条目级或 Manifest 级)。
///
/// 负载(`EntryPayload`)含零化敏感字段,命令执行完或任务被取消即清零;手写
/// `Debug` 只显示标识、计数与意图,永不打印密码/API 密钥。
pub enum OnlineWrite {
    /// 新建条目(`payload.id` 已由 UI 生成,作为新记录 ID)。
    Create { payload: EntryPayload },
    /// 整条替换现有条目(`payload.id` 即目标记录 ID)。
    Replace { payload: EntryPayload },
    /// 切换收藏状态。
    SetFavorite { ids: Vec<String>, favorite: bool },
    /// 移到回收站(可恢复)。
    MoveToBin { ids: Vec<String> },
    /// 从回收站恢复。
    RestoreFromBin { ids: Vec<String> },
    /// 彻底删除(写永久墓碑)。
    Purge { ids: Vec<String> },
    /// 写入共享 Manifest(分类、标签、`bin_retention_days`)。
    Manifest {
        categories: Vec<String>,
        tags: Vec<String>,
        bin_retention_days: i64,
    },
}

impl OnlineWrite {
    /// 展示用的操作名(不含任何负载)。
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Create { .. } => "新建条目",
            Self::Replace { .. } => "修改条目",
            Self::SetFavorite { .. } => "收藏",
            Self::MoveToBin { .. } => "删除",
            Self::RestoreFromBin { .. } => "恢复",
            Self::Purge { .. } => "彻底删除",
            Self::Manifest { .. } => "分类与标签",
        }
    }

    /// 运行日志用的稳定 ASCII 操作名(不随界面文案变化)。
    #[must_use]
    pub fn log_label(&self) -> &'static str {
        match self {
            Self::Create { .. } => "create_entry",
            Self::Replace { .. } => "replace_entry",
            Self::SetFavorite { .. } => "favorite",
            Self::MoveToBin { .. } => "move_to_bin",
            Self::RestoreFromBin { .. } => "restore_from_bin",
            Self::Purge { .. } => "purge",
            Self::Manifest { .. } => "manifest",
        }
    }

    /// 事件与 UI 提示共用的稳定操作名。
    #[must_use]
    pub fn stable_label(&self) -> &'static str {
        self.log_label()
    }

    /// 界面提示用中文操作名(事件 label 只存稳定 token，UI 在这里翻译)。
    #[must_use]
    pub fn display_label(token: &str) -> &'static str {
        match token {
            "create_entry" => "新建条目",
            "replace_entry" => "修改条目",
            "favorite" => "收藏",
            "move_to_bin" => "删除",
            "restore_from_bin" => "恢复",
            "purge" => "彻底删除",
            "manifest" => "分类与标签",
            "retry_write" => "覆盖保存",
            _ => "操作",
        }
    }
}

/// 把事件携带的稳定 token/旧中文展示名映射成稳定 ASCII 日志名。
#[must_use]
pub(crate) fn write_label_name(label: &str) -> &'static str {
    match label {
        "create_entry" => "create_entry",
        "replace_entry" => "replace_entry",
        "favorite" => "favorite",
        "move_to_bin" => "move_to_bin",
        "restore_from_bin" => "restore_from_bin",
        "purge" => "purge",
        "manifest" => "manifest",
        "新建条目" => "create_entry",
        "修改条目" => "replace_entry",
        "收藏" => "favorite",
        "删除" => "move_to_bin",
        "恢复" => "restore_from_bin",
        "彻底删除" => "purge",
        "分类与标签" => "manifest",
        "覆盖保存" | "retry_write" => "retry_write",
        _ => "unknown",
    }
}

impl fmt::Debug for OnlineWrite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Create { payload } | Self::Replace { payload } => f
                .debug_struct(match self {
                    Self::Create { .. } => "Create",
                    _ => "Replace",
                })
                .field("id", &payload.id)
                .field("payload", &"<redacted>")
                .finish(),
            Self::SetFavorite { ids, favorite } => f
                .debug_struct("SetFavorite")
                .field("ids", &ids.len())
                .field("favorite", favorite)
                .finish(),
            Self::MoveToBin { ids } => f.debug_struct("MoveToBin").field("ids", &ids.len()).finish(),
            Self::RestoreFromBin { ids } => f
                .debug_struct("RestoreFromBin")
                .field("ids", &ids.len())
                .finish(),
            Self::Purge { ids } => f.debug_struct("Purge").field("ids", &ids.len()).finish(),
            Self::Manifest {
                categories,
                tags,
                bin_retention_days,
            } => f
                .debug_struct("Manifest")
                .field("categories", &categories.len())
                .field("tags", &tags.len())
                .field("bin_retention_days", bin_retention_days)
                .finish(),
        }
    }
}

#[must_use]
pub(crate) fn registration_error_kind(error: &ClientError) -> RegistrationFailureKind {
    if let Some(api) = error.api() {
        match api.code.as_str() {
            codes::USERNAME_TAKEN => return RegistrationFailureKind::UsernameTaken,
            codes::INVALID_INPUT | codes::VAULT_ID_TAKEN => {
                return RegistrationFailureKind::InvalidInput;
            }
            codes::RATE_LIMITED => return RegistrationFailureKind::RateLimited,
            _ => {}
        }
        if api.status == 429 {
            return RegistrationFailureKind::RateLimited;
        }
        if matches!(api.status, 408 | 500..=599) {
            return RegistrationFailureKind::Network;
        }
        return RegistrationFailureKind::Other;
    }
    match error {
        ClientError::Transport(_) => RegistrationFailureKind::Network,
        ClientError::Protocol(_) | ClientError::InvalidResponse(_) => {
            RegistrationFailureKind::Protocol
        }
        ClientError::InvalidInput(_)
        | ClientError::InvalidEndpoint(_)
        | ClientError::InsecureEndpoint => RegistrationFailureKind::InvalidInput,
        _ => RegistrationFailureKind::Other,
    }
}

#[must_use]
pub(crate) fn registration_failure_kind(error: &RegisterNewAccountError) -> RegistrationFailureKind {
    registration_error_kind(error.error())
}

fn vault_failure_kind_client(client: &ClientError) -> VaultFailureKind {
    if let Some(api) = client.api() {
        if api.status == 429 {
            return VaultFailureKind::Other;
        }
        if matches!(api.status, 408 | 500..=599) {
            return VaultFailureKind::Network;
        }
        if api.code == codes::KEY_VERSION_MISMATCH {
            return VaultFailureKind::KeyVersionChanged;
        }
        if api.code == codes::CREDENTIAL_GENERATION_CHANGED {
            return VaultFailureKind::BindingMismatch;
        }
        return VaultFailureKind::Protocol;
    }
    match client {
        ClientError::Transport(_) => VaultFailureKind::Network,
        ClientError::Protocol(_) | ClientError::InvalidResponse(_) => VaultFailureKind::Protocol,
        ClientError::InvalidCache(_) => VaultFailureKind::BindingMismatch,
        _ => VaultFailureKind::Other,
    }
}

#[must_use]
pub(crate) fn vault_failure_kind(error: &ServiceError) -> VaultFailureKind {
    match error {
        ServiceError::Client(client) => vault_failure_kind_client(client),
        ServiceError::Sync(sync) => match sync {
            pnb_client_core::SyncError::Client(client) => vault_failure_kind_client(client),
            pnb_client_core::SyncError::InvalidData(_) => VaultFailureKind::Protocol,
            _ => VaultFailureKind::Other,
        },
        ServiceError::Protocol(_) => VaultFailureKind::Protocol,
        _ => VaultFailureKind::Other,
    }
}

#[must_use]
pub(crate) fn recovery_reset_failure_kind(error: &ClientError) -> RecoveryResetFailureKind {
    if let Some(api) = error.api() {
        match api.code.as_str() {
            codes::INVALID_CREDENTIALS | codes::INVALID_LOGIN | codes::UNAUTHORIZED => {
                return RecoveryResetFailureKind::InvalidRecoveryCode;
            }
            codes::INVALID_INPUT | codes::VAULT_ID_TAKEN => {
                return RecoveryResetFailureKind::InvalidInput;
            }
            codes::RATE_LIMITED => return RecoveryResetFailureKind::RateLimited,
            _ => {}
        }
        if api.status == 429 {
            return RecoveryResetFailureKind::RateLimited;
        }
        if matches!(api.status, 408 | 500..=599) {
            return RecoveryResetFailureKind::Network;
        }
        return RecoveryResetFailureKind::Other;
    }
    match error {
        ClientError::Transport(_) => RecoveryResetFailureKind::Network,
        ClientError::Protocol(_) | ClientError::InvalidResponse(_) => {
            RecoveryResetFailureKind::Protocol
        }
        ClientError::InvalidInput(_) | ClientError::InvalidEndpoint(_) => {
            RecoveryResetFailureKind::InvalidInput
        }
        _ => RecoveryResetFailureKind::Other,
    }
}

/// 一条发往后台线程的命令。
///
/// `secret` 用 [`Zeroizing`] 包裹,命令执行完(或任务被取消)即清零;
/// 手写 `Debug` 永不打印凭据内容。
pub enum OnlineCommand {
    /// 第一阶段账号登录:OPAQUE 认证成功后停在密码库解锁页。
    OpenAccount {
        username: String,
        slot: SlotType,
        secret: Zeroizing<Vec<u8>>,
        device_id: String,
        device_name: String,
        persist_cache: bool,
    },
    /// 用主密码/恢复码登录并做首次全量同步。
    OpenPassword {
        username: String,
        slot: SlotType,
        secret: Zeroizing<Vec<u8>>,
        device_id: String,
        device_name: String,
    },
    /// 用恢复码登录(槽位固定为恢复码槽)。
    OpenRecovery {
        username: String,
        secret: Zeroizing<Vec<u8>>,
        device_id: String,
        device_name: String,
    },
    /// 用本地 DPAPI 缓存恢复账号会话(仍停在密码库解锁页)。
    UnlockCached,
    /// 用本机二级密码解开 vault-key 文件并解锁密码库。
    UnlockVaultPassword {
        username: String,
        password: Zeroizing<String>,
    },
    /// 新设备首次登录:用登录导出的密钥设置二级密码并写入 vault-key 文件。
    SetupVaultPassword {
        username: String,
        password: Zeroizing<String>,
    },
    /// 用 DPAPI 快速解锁缓存(已通过 Windows Hello 验证)解锁密码库。
    UnlockVaultCached { username: String },
    /// 用恢复码重置登录密码与本机密码库解锁密码。
    ResetAccountWithRecovery {
        username: String,
        recovery_code: Zeroizing<Vec<u8>>,
        new_login_password: Zeroizing<String>,
        new_vault_password: Zeroizing<String>,
        device_id: String,
        device_name: String,
        cancel: tokio::sync::watch::Receiver<bool>,
    },
    /// 创建新的在线账号并激活空库(不改当前会话/文档，完成后由 UI 展示恢复码再自动登录)。
    Register {
        registration_id: u64,
        start_generation: u64,
        username: String,
        master_password: Zeroizing<Vec<u8>>,
        recovery_code: Zeroizing<Vec<u8>>,
        cancel: tokio::sync::watch::Receiver<bool>,
    },
    /// 执行一次同步(全量或增量由引擎状态决定)。
    SyncOnce,
    /// 启动实时通知驱动。
    StartRealtime,
    /// 停止实时通知驱动。
    StopRealtime,
    /// 显式接受服务端恢复快照。
    AcceptRestore,
    /// 锁定会话(保留本地快速解锁缓存)。
    Lock(LockReason),
    /// 执行一次在线写入(条目或 Manifest)。
    Write {
        /// UI 侧写入序号:结果事件原样带回,用于配对并在乱序时丢弃旧结果。
        op: u64,
        /// 提交时的会话代次;后台每一步都必须核对仍然一致。
        start_generation: u64,
        /// 装箱以缩小命令枚举(OnlineWrite 含完整条目负载)。
        write: Box<OnlineWrite>,
    },
    /// 用户确认覆盖冲突:用同一个草稿再重试一次。
    RetryWrite {
        /// 与首次尝试相同的写入序号。
        op: u64,
        /// 提交覆盖时的会话代次;草稿与事件都绑定这一代次。
        start_generation: u64,
    },
    /// 退出登录(清空本地缓存)。
    Logout,
    /// 结束后台线程。
    Shutdown,
}

impl fmt::Debug for OnlineCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OpenAccount {
                username,
                slot,
                device_id,
                device_name,
                persist_cache,
                ..
            } => f
                .debug_struct("OpenAccount")
                .field("username", username)
                .field("slot", slot)
                .field("secret", &"<redacted>")
                .field("device_id", device_id)
                .field("device_name", device_name)
                .field("persist_cache", persist_cache)
                .finish(),
            Self::OpenPassword {
                username,
                slot,
                device_id,
                device_name,
                ..
            } => f
                .debug_struct("OpenPassword")
                .field("username", username)
                .field("slot", slot)
                .field("secret", &"<redacted>")
                .field("device_id", device_id)
                .field("device_name", device_name)
                .finish(),
            Self::OpenRecovery {
                username,
                device_id,
                device_name,
                ..
            } => f
                .debug_struct("OpenRecovery")
                .field("username", username)
                .field("secret", &"<redacted>")
                .field("device_id", device_id)
                .field("device_name", device_name)
                .finish(),
            Self::UnlockCached => f.write_str("UnlockCached"),
            Self::UnlockVaultPassword { username, .. } => f
                .debug_struct("UnlockVaultPassword")
                .field("username", username)
                .field("password", &"<redacted>")
                .finish(),
            Self::SetupVaultPassword { username, .. } => f
                .debug_struct("SetupVaultPassword")
                .field("username", username)
                .field("password", &"<redacted>")
                .finish(),
            Self::UnlockVaultCached { username } => f
                .debug_struct("UnlockVaultCached")
                .field("username", username)
                .finish(),
            Self::ResetAccountWithRecovery {
                username,
                device_id,
                device_name,
                ..
            } => f
                .debug_struct("ResetAccountWithRecovery")
                .field("username", username)
                .field("recovery_code", &"<redacted>")
                .field("new_login_password", &"<redacted>")
                .field("new_vault_password", &"<redacted>")
                .field("device_id", device_id)
                .field("device_name", device_name)
                .finish(),
            Self::Register {
                registration_id,
                start_generation,
                username,
                ..
            } => f
                .debug_struct("Register")
                .field("registration_id", registration_id)
                .field("start_generation", start_generation)
                .field("username", username)
                .field("master_password", &"<redacted>")
                .field("recovery_code", &"<redacted>")
                .finish(),
            Self::SyncOnce => f.write_str("SyncOnce"),
            Self::StartRealtime => f.write_str("StartRealtime"),
            Self::StopRealtime => f.write_str("StopRealtime"),
            Self::AcceptRestore => f.write_str("AcceptRestore"),
            Self::Lock(reason) => f.debug_tuple("Lock").field(reason).finish(),
            Self::Write {
                op,
                start_generation,
                write,
            } => f
                .debug_struct("Write")
                .field("op", op)
                .field("start_generation", start_generation)
                .field("write", write)
                .finish(),
            Self::RetryWrite {
                op,
                start_generation,
            } => f
                .debug_struct("RetryWrite")
                .field("op", op)
                .field("start_generation", start_generation)
                .finish(),
            Self::Logout => f.write_str("Logout"),
            Self::Shutdown => f.write_str("Shutdown"),
        }
    }
}

/// 后台线程回传 UI 的事件。
///
/// 每个变体都带 `generation`:UI 只接受与 `service.session().generation()`
/// 相同的事件,丢弃锁定/重新登录前的旧结果。
#[derive(Clone, Debug, PartialEq)]
pub enum OnlineEvent {
    /// 登录/缓存解锁成功并完成首次全量同步。
    Opened { generation: u64, summary: OpenSummary },
    /// 登录失败。
    OpenFailed { generation: u64, error: SafeError },
    /// 本地缓存在线解锁失败。
    CachedUnlockFailed { generation: u64, error: SafeError },
    /// 账号认证成功，等待本机密码库解锁。
    AccountOpened {
        generation: u64,
        vault_id: String,
        key_version: u64,
    },
    /// 账号认证失败。
    AccountOpenFailed { generation: u64, error: SafeError },
    /// 密码库被锁定(保留账号会话，等待二级解锁)。
    VaultLocked { generation: u64 },
    /// 密码库解锁或新设备解锁密码设置失败。
    VaultUnlockFailed {
        generation: u64,
        kind: VaultFailureKind,
        setup: bool,
    },
    /// 恢复码重置登录密码与解锁密码完成。
    RecoveryResetDone { generation: u64 },
    /// 恢复码重置失败；`account_password_changed` 为真时登录密码已改变。
    RecoveryResetFailed {
        generation: u64,
        kind: RecoveryResetFailureKind,
        account_password_changed: bool,
    },
    /// 在线注册已完成（服务端账号与空库已激活）。
    Registered {
        registration_id: u64,
        generation: u64,
    },
    /// 在线注册失败（`account_may_exist` 为真时表示结果未能确认）。
    RegistrationFailed {
        registration_id: u64,
        generation: u64,
        kind: RegistrationFailureKind,
        account_may_exist: bool,
    },
    /// 一次同步成功。
    Synced {
        generation: u64,
        full_sync: bool,
        revision: u64,
        entries: usize,
    },
    /// 同步失败(也用于启动实时驱动失败)。
    SyncFailed { generation: u64, error: SafeError },
    /// 服务状态变化(每条命令执行完都会补一条,便于 UI 刷新指示)。
    StatusChanged {
        generation: u64,
        status: StatusSummary,
    },
    /// 会话已锁定。
    Locked { generation: u64, reason: LockReason },
    /// 已退出登录。
    LoggedOut { generation: u64 },
    /// 退出登录失败(内存与缓存已在本地清理)。
    LogoutFailed { generation: u64, error: SafeError },
    /// 服务端要求用户确认恢复快照。
    RestoreRequired {
        generation: u64,
        requirement: RestoreSummary,
    },
    /// 恢复快照已接受并完成全量同步。
    RestoreAccepted { generation: u64, revision: u64 },
    /// 实时通知驱动已启动。
    RealtimeStarted { generation: u64 },
    /// 实时通知驱动已停止。
    RealtimeStopped { generation: u64 },
    /// 一次在线写入已成功应用。`revision` 是刷新后的门面修订号。
    WriteApplied {
        generation: u64,
        op: u64,
        label: &'static str,
        revision: u64,
    },
    /// 一次在线写入失败(未应用)。
    WriteFailed {
        generation: u64,
        op: u64,
        label: &'static str,
        error: SafeError,
    },
    /// 写入遇到 CAS 冲突。
    ///
    /// `retry_staged` 为真表示后台确实暂存了已 rebase 的草稿,UI 才允许
    /// 进入「覆盖保存」确认;否则只能刷新并提示用户重新操作。
    WriteConflict {
        generation: u64,
        op: u64,
        kind: WriteConflictKind,
        is_create: bool,
        retry_staged: bool,
        /// 后台回传前是否已成功把引擎文档同步到服务器最新版本。
        refreshed: bool,
    },
}

impl OnlineEvent {
    /// 事件所属的会话代次。
    #[must_use]
    pub fn generation(&self) -> u64 {
        match self {
            Self::Opened { generation, .. }
            | Self::OpenFailed { generation, .. }
            | Self::CachedUnlockFailed { generation, .. }
            | Self::Synced { generation, .. }
            | Self::SyncFailed { generation, .. }
            | Self::StatusChanged { generation, .. }
            | Self::Locked { generation, .. }
            | Self::LoggedOut { generation }
            | Self::LogoutFailed { generation, .. }
            | Self::RestoreRequired { generation, .. }
            | Self::RestoreAccepted { generation, .. }
            | Self::RealtimeStarted { generation }
            | Self::RealtimeStopped { generation }
            | Self::AccountOpened { generation, .. }
            | Self::AccountOpenFailed { generation, .. }
            | Self::VaultLocked { generation }
            | Self::VaultUnlockFailed { generation, .. }
            | Self::RecoveryResetDone { generation }
            | Self::RecoveryResetFailed { generation, .. } => *generation,
            Self::WriteApplied { generation, .. }
            | Self::WriteFailed { generation, .. }
            | Self::WriteConflict { generation, .. }
            | Self::Registered { generation, .. }
            | Self::RegistrationFailed { generation, .. } => *generation,
        }
    }

    /// 事件种类(供不依赖 Windows 的规则模块复用)。
    #[must_use]
    pub(crate) fn kind(&self) -> crate::online_sync::OnlineEventKind {
        use crate::online_sync::OnlineEventKind as K;
        match self {
            Self::Opened { .. } => K::Opened,
            Self::OpenFailed { .. } => K::OpenFailed,
            Self::CachedUnlockFailed { .. } => K::CachedUnlockFailed,
            Self::Synced { .. } => K::Synced,
            Self::SyncFailed { .. } => K::SyncFailed,
            Self::StatusChanged { .. } => K::StatusChanged,
            Self::Locked { .. } => K::Locked,
            Self::LoggedOut { .. } => K::LoggedOut,
            Self::LogoutFailed { .. } => K::LogoutFailed,
            Self::RestoreRequired { .. } => K::RestoreRequired,
            Self::RestoreAccepted { .. } => K::RestoreAccepted,
            Self::RealtimeStarted { .. } => K::RealtimeStarted,
            Self::RealtimeStopped { .. } => K::RealtimeStopped,
            Self::WriteApplied { .. } => K::WriteApplied,
            Self::WriteFailed { .. } => K::WriteFailed,
            Self::WriteConflict { .. } => K::WriteConflict,
            Self::Registered { .. } => K::Registered,
            Self::RegistrationFailed { .. } => K::RegistrationFailed,
            Self::AccountOpened { .. } => K::AccountOpened,
            Self::AccountOpenFailed { .. } => K::AccountOpenFailed,
            Self::VaultLocked { .. } => K::VaultLocked,
            Self::VaultUnlockFailed { .. } => K::VaultUnlockFailed,
            Self::RecoveryResetDone { .. } => K::RecoveryResetDone,
            Self::RecoveryResetFailed { .. } => K::RecoveryResetFailed,
        }
    }
}

/// 状态摘要:直接复用门面的 [`ServiceStatus`](pnb_client_core::ServiceStatus)。
///
/// 它是 `Clone + Debug + PartialEq + Send + Sync` 且只含标识/版本/恢复元数据,
/// 复制一份映射枚举只会在两处维护同一套状态机,故用别名。
pub type StatusSummary = ServiceStatus;

/// 成功登录后的安全摘要(不含账号令牌、DEK 或任何凭据)。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenSummary {
    /// 库标识,32 位小写十六进制。
    pub vault_id: String,
    /// 同步完成后的已应用 revision。
    pub revision: u64,
    pub entry_count: usize,
    pub tombstone_count: usize,
    pub password_generation: u64,
    pub recovery_generation: u64,
    /// 本次打开抓取的快照页数。
    pub pages: usize,
    /// 是否走了全量快照(当前打开路径恒为 true)。
    pub full_sync: bool,
}

impl OpenSummary {
    #[must_use]
    pub(crate) fn from_report(report: &OpenReport) -> Self {
        Self {
            vault_id: super::hex_lower(&report.vault_id),
            revision: report.revision,
            entry_count: report.entry_count,
            tombstone_count: report.tombstone_count,
            password_generation: report.password_generation,
            recovery_generation: report.recovery_generation,
            pages: report.pages,
            full_sync: report.full_sync,
        }
    }
}

/// 需要用户确认恢复快照的安全摘要。
///
/// 只含原因、epoch(十六进制)、revision 与各代次,不含任何记录明文。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreSummary {
    pub reason: RestoreReason,
    pub stored_restore_epoch: String,
    pub observed_restore_epoch: String,
    pub stored_applied_revision: u64,
    pub observed_revision: u64,
    pub stored_key_version: u64,
    pub observed_key_version: u64,
    pub stored_password_generation: u64,
    pub observed_password_generation: u64,
    pub stored_recovery_generation: u64,
    pub observed_recovery_generation: u64,
}

impl RestoreSummary {
    #[must_use]
    pub(crate) fn from_requirement(requirement: &RestoreRequirement) -> Self {
        Self {
            reason: requirement.reason,
            stored_restore_epoch: super::hex_lower(&requirement.stored_restore_epoch),
            observed_restore_epoch: super::hex_lower(&requirement.observed_restore_epoch),
            stored_applied_revision: requirement.stored_applied_revision,
            observed_revision: requirement.observed_revision,
            stored_key_version: requirement.stored_key_version,
            observed_key_version: requirement.observed_key_version,
            stored_password_generation: requirement.stored_password_generation,
            observed_password_generation: requirement.observed_password_generation,
            stored_recovery_generation: requirement.stored_recovery_generation,
            observed_recovery_generation: requirement.observed_recovery_generation,
        }
    }
}

/// 安全错误分类:UI 按 kind 映射中文文案。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SafeErrorKind {
    /// 会话已锁定(需要重新登录/解锁)。
    SessionLocked,
    /// 操作期间会话代次变化,结果被丢弃。
    SessionChanged,
    /// 需要用户确认恢复快照。
    RestoreRequired,
    /// 库处于非活动状态。
    Inactive,
    /// 内存中没有已同步文档。
    NoDocument,
    /// 当前状态不允许该操作。
    State,
    /// HTTP/网络/协议客户端错误。
    Client,
    /// 同步引擎错误。
    Sync,
    /// 记录协议校验失败。
    Protocol,
    /// 覆盖重试找不到仍有效的暂存草稿(已失效/已丢弃)。
    RetryUnavailable,
    /// 其它固定分类(预留给后续新增错误)。
    Other,
}

/// 跨线程传递的安全错误(不含任何底层文本、令牌或载荷)。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SafeError {
    pub kind: SafeErrorKind,
    pub retryable: bool,
    pub session_lost: bool,
}

impl SafeError {
    #[must_use]
    pub(crate) fn from_service(error: &ServiceError) -> Self {
        let kind = match error {
            ServiceError::SessionLocked => SafeErrorKind::SessionLocked,
            ServiceError::SessionChanged => SafeErrorKind::SessionChanged,
            ServiceError::RestoreRequired(_) => SafeErrorKind::RestoreRequired,
            ServiceError::Inactive(_) => SafeErrorKind::Inactive,
            ServiceError::NoDocument => SafeErrorKind::NoDocument,
            ServiceError::State(_) => SafeErrorKind::State,
            ServiceError::Client(_) => SafeErrorKind::Client,
            ServiceError::Sync(_) => SafeErrorKind::Sync,
            ServiceError::Protocol(_) => SafeErrorKind::Protocol,
        };
        Self {
            kind,
            retryable: error.is_retryable(),
            session_lost: error.is_session_lost(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pnb_client_core::ServiceError;

    /// 命令 Debug 只显示非秘密字段;凭据一律 `<redacted>`。
    #[test]
    fn command_debug_never_contains_the_secret() {
        let secret = b"master-password-marker".to_vec();
        let command = OnlineCommand::OpenPassword {
            username: "alice".to_owned(),
            slot: SlotType::Master,
            secret: Zeroizing::new(secret),
            device_id: "device-1".to_owned(),
            device_name: "Device One".to_owned(),
        };
        let rendered = format!("{command:?}");
        assert!(rendered.contains("alice"));
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("master-password-marker"), "{rendered}");

        let recovery = OnlineCommand::OpenRecovery {
            username: "alice".to_owned(),
            secret: Zeroizing::new(b"recovery-code-marker".to_vec()),
            device_id: "device-1".to_owned(),
            device_name: "Device One".to_owned(),
        };
        let rendered = format!("{recovery:?}");
        assert!(!rendered.contains("recovery-code-marker"), "{rendered}");

        let (_tx, cancel) = tokio::sync::watch::channel(false);
        let register = OnlineCommand::Register {
            registration_id: 11,
            start_generation: 3,
            username: "bob".to_owned(),
            master_password: Zeroizing::new(b"register-password-marker".to_vec()),
            recovery_code: Zeroizing::new(b"register-recovery-marker".to_vec()),
            cancel,
        };
        let rendered = format!("{register:?}");
        assert!(rendered.contains("bob"), "{rendered}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
        assert!(!rendered.contains("register-password-marker"), "{rendered}");
        assert!(!rendered.contains("register-recovery-marker"), "{rendered}");

        let account = OnlineCommand::OpenAccount {
            username: "alice".to_owned(),
            slot: SlotType::Master,
            secret: Zeroizing::new(b"account-password-marker".to_vec()),
            device_id: "device-1".to_owned(),
            device_name: "Device One".to_owned(),
            persist_cache: true,
        };
        let rendered = format!("{account:?}");
        assert!(rendered.contains("persist_cache: true"), "{rendered}");
        assert!(!rendered.contains("account-password-marker"), "{rendered}");

        let unlock = OnlineCommand::UnlockVaultPassword {
            username: "alice".to_owned(),
            password: Zeroizing::new("vault-unlock-marker".to_owned()),
        };
        let rendered = format!("{unlock:?}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
        assert!(!rendered.contains("vault-unlock-marker"), "{rendered}");

        let setup = OnlineCommand::SetupVaultPassword {
            username: "alice".to_owned(),
            password: Zeroizing::new("vault-setup-marker".to_owned()),
        };
        let rendered = format!("{setup:?}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
        assert!(!rendered.contains("vault-setup-marker"), "{rendered}");

        let (_tx, cancel) = tokio::sync::watch::channel(false);
        let reset = OnlineCommand::ResetAccountWithRecovery {
            username: "carol".to_owned(),
            recovery_code: Zeroizing::new(b"reset-recovery-marker".to_vec()),
            new_login_password: Zeroizing::new("reset-login-marker".to_owned()),
            new_vault_password: Zeroizing::new("reset-vault-marker".to_owned()),
            device_id: "device-1".to_owned(),
            device_name: "Device One".to_owned(),
            cancel,
        };
        let rendered = format!("{reset:?}");
        assert!(rendered.contains("carol"), "{rendered}");
        assert!(!rendered.contains("reset-recovery-marker"), "{rendered}");
        assert!(!rendered.contains("reset-login-marker"), "{rendered}");
        assert!(!rendered.contains("reset-vault-marker"), "{rendered}");
    }

    /// 写入命令/负载的 Debug 不打印条目标题明文,覆盖重试不带冗余字段。
    #[test]
    fn write_debug_redacts_title_and_keeps_generation() {
        let payload = EntryPayload {
            schema_version: pnb_protocol::SCHEMA_VERSION,
            record_kind: pnb_protocol::envelope::RecordKind::Entry,
            id: "00112233445566778899aabbccddeeff".to_owned(),
            title: "secret-entry-title".to_owned(),
            username: "alice".to_owned(),
            password: Zeroizing::new("secret-password".to_owned()),
            url: "https://example.test".to_owned(),
            api_key: Zeroizing::new("secret-api-key".to_owned()),
            api_endpoint: "https://api.example.test".to_owned(),
            notes: "notes".to_owned(),
            category: "Work".to_owned(),
            tags: vec![],
            favorite: false,
            created: 1,
            updated: 2,
            deleted: None,
        };
        let write = OnlineWrite::Create { payload };
        let command = OnlineCommand::Write {
            op: 9,
            start_generation: 42,
            write: Box::new(write),
        };
        let rendered = format!("{command:?}");
        assert!(rendered.contains("start_generation: 42"), "{rendered}");
        assert!(!rendered.contains("secret-entry-title"), "{rendered}");
        assert!(!rendered.contains("secret-password"), "{rendered}");
        assert!(!rendered.contains("secret-api-key"), "{rendered}");
        let retry = OnlineCommand::RetryWrite {
            op: 9,
            start_generation: 42,
        };
        assert!(format!("{retry:?}").contains("start_generation: 42"));
    }

    /// 事件代次可从任意变体读取,UI 靠它过滤旧结果。
    #[test]
    fn event_generation_is_exposed_for_every_variant() {
        let status = StatusSummary::Locked;
        let event = OnlineEvent::StatusChanged {
            generation: 7,
            status,
        };
        assert_eq!(event.generation(), 7);
        assert_eq!(
            OnlineEvent::LoggedOut { generation: 3 }.generation(),
            3
        );
    }

    /// 安全错误只暴露分类与两个布尔标志,不携带底层文本。
    #[test]
    fn safe_error_classifies_without_payload_text() {
        let safe = SafeError::from_service(&ServiceError::SessionLocked);
        assert_eq!(safe.kind, SafeErrorKind::SessionLocked);
        assert!(safe.session_lost);
        assert!(!safe.retryable);

        let safe = SafeError::from_service(&ServiceError::State("internal detail"));
        assert_eq!(safe.kind, SafeErrorKind::State);
        assert!(!safe.session_lost);
        let rendered = format!("{safe:?}");
        assert!(!rendered.contains("internal detail"), "{rendered}");
    }

    /// vault_id/epoch 的十六进制展示固定小写、双字符。
    #[test]
    fn hex_lower_is_stable() {
        assert_eq!(super::super::hex_lower(&[0x00, 0xab, 0xff]), "00abff");
        assert_eq!(super::super::hex_lower(&[]), "");
    }
}
