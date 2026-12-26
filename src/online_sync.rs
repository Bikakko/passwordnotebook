//! 在线事件/状态的**不依赖 Windows** 的纯逻辑。
//!
//! 这些规则原先散在 `win::online::{session,state,bridge}` 里,只能 Windows
//! 真机跑、Linux `cargo test` 与跨目标 check 都覆盖不到。抽出来之后:
//!
//! - 事件代次过滤(`event_matches_generation`)、镜像清除判据
//!   ([`clears_mirror`](OnlineEventKind::clears_mirror))与状态栏文案
//!   ([`status_label`])都能在任何平台做回归测试;
//! - Win32 层只保留「把结果搬进 AppState」的胶水,不再自己维护第二套规则。
//!
//! 本模块不引用 `windows`、DPAPI、HWND 或任何异步运行时。

/// 事件种类:与 `win::online::events::OnlineEvent` 的变体一一对应。
///
/// 之所以再列一份而不直接用它,是因为那个类型在 `win` 下(只有 Windows 才
/// 编译),而本模块要能被 Linux 测试。变体增删时 `win` 侧有穷尽的 `kind()`
/// 映射,漏一个就编译不过。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnlineEventKind {
    Opened,
    OpenFailed,
    CachedUnlockFailed,
    Synced,
    SyncFailed,
    StatusChanged,
    Locked,
    LoggedOut,
    LogoutFailed,
    RestoreRequired,
    RestoreAccepted,
    RealtimeStarted,
    RealtimeStopped,
    WriteApplied,
    WriteFailed,
    WriteConflict,
    Registered,
    RegistrationFailed,
    AccountOpened,
    AccountOpenFailed,
    VaultLocked,
    VaultUnlockFailed,
    RecoveryResetDone,
    RecoveryResetFailed,
}

impl OnlineEventKind {
    /// 写入运行日志时使用的固定事件名(不含账号、路径、令牌或服务器地址)。
    #[must_use]
    pub fn log_name(self) -> &'static str {
        match self {
            Self::Opened => "opened",
            Self::OpenFailed => "open_failed",
            Self::CachedUnlockFailed => "cached_unlock_failed",
            Self::Synced => "synced",
            Self::SyncFailed => "sync_failed",
            Self::StatusChanged => "status_changed",
            Self::Locked => "locked",
            Self::LoggedOut => "logged_out",
            Self::LogoutFailed => "logout_failed",
            Self::RestoreRequired => "restore_required",
            Self::RestoreAccepted => "restore_accepted",
            Self::RealtimeStarted => "realtime_started",
            Self::RealtimeStopped => "realtime_stopped",
            Self::WriteApplied => "write_applied",
            Self::WriteFailed => "write_failed",
            Self::WriteConflict => "write_conflict",
            Self::Registered => "registered",
            Self::RegistrationFailed => "registration_failed",
            Self::AccountOpened => "account_opened",
            Self::AccountOpenFailed => "account_open_failed",
            Self::VaultLocked => "vault_locked",
            Self::VaultUnlockFailed => "vault_unlock_failed",
            Self::RecoveryResetDone => "recovery_reset_done",
            Self::RecoveryResetFailed => "recovery_reset_failed",
        }
    }

    /// 事件日志的固定安全类别:成功事件为 `info`,失败/冲突为 `warn`。
    #[must_use]
    pub fn is_warning(self) -> bool {
        matches!(
            self,
            Self::OpenFailed
            | Self::CachedUnlockFailed
            | Self::SyncFailed
            | Self::LogoutFailed
            | Self::RestoreRequired
            | Self::WriteFailed
            | Self::WriteConflict
            | Self::RegistrationFailed
            | Self::AccountOpenFailed
            | Self::VaultUnlockFailed
            | Self::RecoveryResetFailed
        )
    }
}

impl OnlineEventKind {
    /// 该事件是否意味着「当前会话的文档不再可用」,必须清掉只读镜像。
    ///
    /// - `Locked` / `LoggedOut` / `LogoutFailed`:会话结束;
    /// - `OpenFailed` / `CachedUnlockFailed`:没有可展示的文档;
    /// - `RestoreRequired`:服务端要求确认恢复,旧文档已不可信。
    ///
    /// `SyncFailed` 不在此列:可重试的网络失败(`Reconnecting`)仍应保留
    /// 现有文档只读展示。
    #[must_use]
    pub fn clears_mirror(self) -> bool {
        matches!(
            self,
            Self::Locked
                | Self::LoggedOut
                | Self::LogoutFailed
                | Self::OpenFailed
                | Self::CachedUnlockFailed
                | Self::RestoreRequired
                | Self::VaultLocked
                | Self::RecoveryResetDone
        )
    }

    /// 该事件是否安装/替换镜像(即后台文档出现了新内容)。
    ///
    /// `WriteApplied` 不在此列:事件本身只把提示入队,随后由 UI 的
    /// `handle_write_notices` 统一重装镜像并刷新,避免先装旧镜像再装一次。
    #[must_use]
    pub fn refreshes_mirror(self) -> bool {
        matches!(self, Self::Opened | Self::Synced | Self::RestoreAccepted)
    }

    /// 该事件是否应立即刷新状态栏文字。
    #[must_use]
    pub fn refreshes_status(self) -> bool {
        matches!(
            self,
            Self::StatusChanged
                | Self::Locked
                | Self::LoggedOut
                | Self::LogoutFailed
                | Self::Opened
                | Self::Synced
                | Self::OpenFailed
                | Self::CachedUnlockFailed
                | Self::SyncFailed
                | Self::RestoreRequired
                | Self::WriteFailed
                | Self::WriteConflict
                | Self::AccountOpened
                | Self::AccountOpenFailed
                | Self::VaultLocked
                | Self::VaultUnlockFailed
                | Self::RecoveryResetDone
                | Self::RecoveryResetFailed
        )
    }
}

/// 事件代次是否与当前会话一致。
///
/// **不再给 `Locked`/`LoggedOut` 开特例**:后台在 `lock()`/`logout()` 之后
/// 才读 `generation()`,它们本来就等于当前值;而队列里残留的旧代次
/// `Locked{g=3}` 若被无条件放行,会把已经推进到 `g=5` 的新会话镜像清掉。
/// 锁定事件丢失也不要紧:UI 侧 `session::lock()` 同步锁定、不走队列。
#[must_use]
pub fn event_matches_generation(event: u64, current: u64) -> bool {
    event == current
}

/// 在线注册失败的安全分类(UI 按固定中文文案展示，不暴露底层错误文本)。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistrationFailureKind {
    UsernameTaken,
    InvalidInput,
    RateLimited,
    Network,
    Protocol,
    Other,
}

/// 注册失败提示文案。`account_may_exist` 为真时优先强调「可能已创建」，
/// 引导用户改用登录确认，而不是盲目重试注册。
#[must_use]
pub fn registration_failure_text(
    kind: RegistrationFailureKind,
    account_may_exist: bool,
) -> &'static str {
    if account_may_exist {
        return "注册结果未能确认，账号可能已创建；请用该用户名和主密码尝试在线登录。";
    }
    match kind {
        RegistrationFailureKind::UsernameTaken => "用户名已被占用，请换一个用户名。",
        RegistrationFailureKind::InvalidInput => "用户名或密码不符合要求，请检查后重试。",
        RegistrationFailureKind::RateLimited => "操作过于频繁，请稍后再试。",
        RegistrationFailureKind::Network => "网络连接失败或服务器暂时不可用，请稍后重试。",
        RegistrationFailureKind::Protocol => "服务器响应异常，请稍后重试。",
        RegistrationFailureKind::Other => "创建在线账号失败，请稍后重试。",
    }
}

/// 注册超时提示:结果无法确认时不能自动重试注册。
pub const REGISTRATION_TIMEOUT_TEXT: &str =
    "创建账号超时，无法确认账号是否已创建；请检查网络后用该用户名和主密码尝试登录（若提示用户名被占用则账号已创建）。";

/// 注册成功后的自动登录失败/超时提示(恢复码已在登录前展示)。
#[must_use]
pub fn post_registration_login_failure_text(timed_out: bool) -> &'static str {
    if timed_out {
        "账号已创建，但自动登录超时；请用刚才的用户名和主密码登录。"
    } else {
        "账号已创建，但自动登录失败；请用刚才的用户名和主密码登录。"
    }
}

/// 本地密码库解锁/设置失败的固定分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultFailureKind {
    WrongPassword,
    KeyFileMissing,
    KeyVersionChanged,
    BindingMismatch,
    QuickUnlockUnavailable,
    Network,
    Protocol,
    /// 新设备设置密码库解锁密码时，本地 key 已写好但首次同步失败。
    SetupSavedSyncFailed,
    /// 新设备设置失败后本机 key 缺失且登录导出密钥已不可用。
    SetupKeyUnavailable,
    Other,
}

/// 新设备设置密码库解锁密码失败/锁回后，界面应如何对齐本机 key 状态。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultSetupResolution {
    /// 本地 key 尚未写出但导出密钥仍可用：保留设置表单允许重试。
    KeepSetup,
    /// 本地 key 已写出：切回密码解锁页，直接用刚设置的密码解锁。
    SwitchToUnlock,
    /// 本地 key 不存在且导出密钥已丢失：只能退出登录重新登录。
    Unavailable,
}

/// 根据本机 key 是否可用与登录导出密钥是否仍存在，决定 VaultSetup 的收口。
#[must_use]
pub fn resolve_vault_setup_state(
    key_usable: bool,
    export_key_available: bool,
) -> VaultSetupResolution {
    if key_usable {
        VaultSetupResolution::SwitchToUnlock
    } else if !export_key_available {
        VaultSetupResolution::Unavailable
    } else {
        VaultSetupResolution::KeepSetup
    }
}

/// 本机内嵌 vault-key 探测的三态结果:读取失败(`Unreadable`)既不是确认可用,也不是确认缺失。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalKeyProbe {
    Usable,
    Missing,
    Unreadable,
}

/// 按三态探测结果决定设置页收口,避免容器 I/O 读取失败被误判成「key 已保存到本机」。
#[must_use]
pub fn resolve_probe_setup_resolution(
    probe: LocalKeyProbe,
    export_key_available: bool,
) -> VaultSetupResolution {
    match probe {
        LocalKeyProbe::Usable => VaultSetupResolution::SwitchToUnlock,
        LocalKeyProbe::Missing => resolve_vault_setup_state(false, export_key_available),
        LocalKeyProbe::Unreadable => {
            if export_key_available {
                VaultSetupResolution::KeepSetup
            } else {
                VaultSetupResolution::Unavailable
            }
        }
    }
}

/// 切回普通解锁页时保留的失败原因:密钥代次变更/绑定不符不能被误报成「已保存到本机」。
#[must_use]
pub fn switch_to_unlock_failure(failure: VaultFailureKind) -> VaultFailureKind {
    match failure {
        VaultFailureKind::KeyVersionChanged | VaultFailureKind::BindingMismatch => failure,
        _ => VaultFailureKind::SetupSavedSyncFailed,
    }
}

/// 把 VaultSetup 收口结果应用到 UI 状态标志。
pub fn apply_vault_setup_resolution(
    resolution: VaultSetupResolution,
    vault_setup: &mut bool,
    vault_setup_unavailable: &mut bool,
) {
    match resolution {
        VaultSetupResolution::KeepSetup => *vault_setup_unavailable = false,
        VaultSetupResolution::SwitchToUnlock => {
            *vault_setup = false;
            *vault_setup_unavailable = false;
        }
        VaultSetupResolution::Unavailable => *vault_setup_unavailable = true,
    }
}

const SETUP_SAVED_SYNC_FAILED_TEXT: &str =
    "密码库解锁密码已保存到本机，但首次同步失败；请直接输入刚设置的密码解锁。";
const SETUP_KEY_UNAVAILABLE_TEXT: &str =
    "本机密码库解锁密钥缺失且无法重新获取，请退出登录后重新登录。";

/// 密码库解锁/设置失败文案。
#[must_use]
pub fn vault_failure_text(kind: VaultFailureKind, setup: bool) -> &'static str {
    if setup {
        return match kind {
            VaultFailureKind::SetupSavedSyncFailed => SETUP_SAVED_SYNC_FAILED_TEXT,
            VaultFailureKind::SetupKeyUnavailable => SETUP_KEY_UNAVAILABLE_TEXT,
            VaultFailureKind::KeyFileMissing => "无法保存本地密码库密钥文件，请检查磁盘空间和权限后重试。",
            VaultFailureKind::Network => "网络连接失败或服务器暂时不可用，请稍后重试。",
            VaultFailureKind::Protocol => "服务器响应异常，请稍后重试。",
            VaultFailureKind::BindingMismatch | VaultFailureKind::KeyVersionChanged => {
                "账号或密码库信息不匹配，请退出登录后重新登录。"
            }
            VaultFailureKind::QuickUnlockUnavailable => "快速解锁缓存不可用，请设置密码库解锁密码。",
            VaultFailureKind::WrongPassword => "密码库解锁密码设置失败，请重试。",
            VaultFailureKind::Other => "设置密码库解锁密码失败，请稍后重试。",
        };
    }
    match kind {
        VaultFailureKind::SetupSavedSyncFailed => SETUP_SAVED_SYNC_FAILED_TEXT,
        VaultFailureKind::SetupKeyUnavailable => SETUP_KEY_UNAVAILABLE_TEXT,
        VaultFailureKind::WrongPassword => "密码库解锁密码错误，请重试。",
        VaultFailureKind::KeyFileMissing => {
            "本机尚未设置密码库解锁密码，请退出登录后重新登录以完成设置。"
        }
        VaultFailureKind::KeyVersionChanged => {
            "密码库密钥已更新，请退出登录后重新登录以重新设置密码库解锁密码。"
        }
        VaultFailureKind::BindingMismatch => {
            "本地密码库密钥与本账号不匹配，请使用恢复码重置或重新登录。"
        }
        VaultFailureKind::QuickUnlockUnavailable => {
            "Windows Hello 快速解锁缓存不可用，请输入密码库解锁密码。"
        }
        VaultFailureKind::Network => "网络连接失败或服务器暂时不可用，请稍后重试。",
        VaultFailureKind::Protocol => "服务器响应异常，请稍后重试。",
        VaultFailureKind::Other => "解锁密码库失败，请稍后重试。",
    }
}

/// 恢复码重置失败的固定分类。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryResetFailureKind {
    InvalidRecoveryCode,
    InvalidInput,
    RateLimited,
    Network,
    Protocol,
    Other,
}

/// 恢复码重置失败文案；若登录密码已改动必须明确提醒。
#[must_use]
pub fn recovery_reset_failure_text(
    kind: RecoveryResetFailureKind,
    account_password_changed: bool,
) -> &'static str {
    if account_password_changed {
        return "登录密码已重置，但密码库解锁密码保存失败；请重新登录后用恢复码重试设置解锁密码。";
    }
    match kind {
        RecoveryResetFailureKind::InvalidRecoveryCode => "恢复码无效，请检查后重试。",
        RecoveryResetFailureKind::InvalidInput => "用户名、新登录密码或解锁密码不符合要求。",
        RecoveryResetFailureKind::RateLimited => "操作过于频繁，请稍后再试。",
        RecoveryResetFailureKind::Network => "网络连接失败或服务器暂时不可用，请稍后重试。",
        RecoveryResetFailureKind::Protocol => "服务器响应异常，请稍后重试。",
        RecoveryResetFailureKind::Other => "重置登录密码或密码库解锁密码失败，请稍后重试。",
    }
}

/// 状态栏在线指示文案。`None` 表示在线模式未激活(返回空串)。
///
/// 传入的是与 `pnb_client_core::ServiceStatus` 对齐的简单分类,避免本模块
/// 依赖 client-core(它只在 Windows 目标的依赖里)。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnlineStatusKind {
    SignedOut,
    Locked,
    VaultLocked,
    FullSync,
    Ready,
    Reconnecting,
    SnapshotRequired,
    RestoreRequired,
    Inactive,
    Error,
}

impl OnlineStatusKind {
    /// 写入运行日志时使用的固定状态名(不打印恢复元数据等结构细节)。
    #[must_use]
    pub fn log_name(self) -> &'static str {
        match self {
            Self::SignedOut => "signed_out",
            Self::Locked => "locked",
            Self::VaultLocked => "vault_locked",
            Self::FullSync => "full_sync",
            Self::Ready => "ready",
            Self::Reconnecting => "reconnecting",
            Self::SnapshotRequired => "snapshot_required",
            Self::RestoreRequired => "restore_required",
            Self::Inactive => "inactive",
            Self::Error => "error",
        }
    }

    /// 状态日志是否需要 `WARN`:可恢复断网/需要恢复/错误态才升级级别。
    #[must_use]
    pub fn is_warning(self) -> bool {
        matches!(
            self,
            Self::Reconnecting | Self::SnapshotRequired | Self::RestoreRequired | Self::Error
        )
    }
}

/// 判断一条 `StatusChanged` 快照是否需要写入日志。
///
/// 门面在每条命令结束后都会补一条状态快照;只有分类真正变化时才记录,
/// 避免大量重复的 `ready` 把 100 KiB 日志冲掉。
#[must_use]
pub fn status_change_should_log(
    previous: OnlineStatusKind,
    current: OnlineStatusKind,
) -> bool {
    previous != current
}

/// 判断一条已落盘状态日志的基线是否需要再写一行。
///
/// 基线包含上次真实写日志的分类与代次；首次记录、换代会话或分类变化
/// 都必须记录，同一代会话的重复 `ready` 则跳过。
#[must_use]
pub fn status_log_should_emit(
    previous_generation: u64,
    previous: Option<OnlineStatusKind>,
    generation: u64,
    current: OnlineStatusKind,
) -> bool {
    match previous {
        None => true,
        Some(previous) => {
            previous_generation != generation || status_change_should_log(previous, current)
        }
    }
}

/// 在线状态文案;`active == false` 时返回空串。
#[must_use]
pub fn status_label(active: bool, status: OnlineStatusKind) -> &'static str {
    if !active {
        return "";
    }
    match status {
        OnlineStatusKind::SignedOut => "在线：未登录",
        OnlineStatusKind::Locked => "在线：已锁定",
        OnlineStatusKind::VaultLocked => "在线：等待解锁密码库",
        OnlineStatusKind::FullSync => "在线：正在同步",
        OnlineStatusKind::Ready => "在线：已同步",
        OnlineStatusKind::Reconnecting => "在线：重连中（只读）",
        OnlineStatusKind::SnapshotRequired => "在线：需要全量同步",
        OnlineStatusKind::RestoreRequired => "在线：需要确认恢复",
        OnlineStatusKind::Inactive => "在线：库不可用",
        OnlineStatusKind::Error => "在线：错误",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 旧代次的锁定/登出事件必须被丢弃 —— 否则会把新会话的镜像清掉。
    #[test]
    fn stale_lock_events_are_rejected() {
        assert!(!event_matches_generation(3, 5));
        assert!(event_matches_generation(5, 5));
    }

    /// 会话结束/失败/恢复要求都清镜像;可重试的同步失败保留只读文档。
    #[test]
    fn mirror_cleanup_covers_terminal_events_but_not_retryable_sync() {
        for kind in [
            OnlineEventKind::Locked,
            OnlineEventKind::LoggedOut,
            OnlineEventKind::LogoutFailed,
            OnlineEventKind::OpenFailed,
            OnlineEventKind::CachedUnlockFailed,
            OnlineEventKind::RestoreRequired,
        ] {
            assert!(kind.clears_mirror(), "{kind:?} 应当清镜像");
        }
        assert!(!OnlineEventKind::SyncFailed.clears_mirror());
        assert!(OnlineEventKind::SyncFailed.refreshes_status());
    }

    /// 安装镜像的事件集与清镜像互斥。
    #[test]
    fn refresh_and_clear_are_disjoint() {
        for kind in [
            OnlineEventKind::Opened,
            OnlineEventKind::Synced,
            OnlineEventKind::RestoreAccepted,
            OnlineEventKind::WriteApplied,
            OnlineEventKind::StatusChanged,
            OnlineEventKind::Locked,
        ] {
            assert!(
                !(kind.clears_mirror() && kind.refreshes_mirror()),
                "{kind:?} 不能同时清镜像又装镜像"
            );
        }
        // 写入成功由提示处理器显式重装镜像,事件本身不触发第二次刷新;
        // 写入失败/冲突不清镜像(只提示)。
        assert!(!OnlineEventKind::WriteApplied.refreshes_mirror());
        assert!(!OnlineEventKind::WriteFailed.clears_mirror());
        assert!(!OnlineEventKind::WriteConflict.clears_mirror());
        assert!(OnlineEventKind::WriteFailed.refreshes_status());
        assert!(OnlineEventKind::WriteConflict.refreshes_status());
        // 注册结果只更新 UI 注册流程，不安装/清除在线镜像。
        for kind in [OnlineEventKind::Registered, OnlineEventKind::RegistrationFailed] {
            assert!(!kind.clears_mirror(), "{kind:?} 不应清镜像");
            assert!(!kind.refreshes_mirror(), "{kind:?} 不应装镜像");
            assert!(!kind.refreshes_status(), "{kind:?} 不应刷新在线状态栏");
        }
    }

    /// 状态栏文案只在其激活时出现。
    #[test]
    fn status_label_respects_active_flag() {
        assert_eq!(status_label(false, OnlineStatusKind::Ready), "");
        assert_eq!(status_label(true, OnlineStatusKind::Ready), "在线：已同步");
        assert_eq!(
            status_label(true, OnlineStatusKind::Reconnecting),
            "在线：重连中（只读）"
        );
    }

    /// 日志事件名/状态名必须固定、唯一、适合单行键值日志;不能带空格或敏感字段。
    #[test]
    fn log_names_are_fixed_and_unique() {
        let kinds = [
            OnlineEventKind::Opened,
            OnlineEventKind::OpenFailed,
            OnlineEventKind::CachedUnlockFailed,
            OnlineEventKind::Synced,
            OnlineEventKind::SyncFailed,
            OnlineEventKind::StatusChanged,
            OnlineEventKind::Locked,
            OnlineEventKind::LoggedOut,
            OnlineEventKind::LogoutFailed,
            OnlineEventKind::RestoreRequired,
            OnlineEventKind::RestoreAccepted,
            OnlineEventKind::RealtimeStarted,
            OnlineEventKind::RealtimeStopped,
            OnlineEventKind::WriteApplied,
            OnlineEventKind::WriteFailed,
            OnlineEventKind::WriteConflict,
            OnlineEventKind::Registered,
            OnlineEventKind::RegistrationFailed,
            OnlineEventKind::AccountOpened,
            OnlineEventKind::AccountOpenFailed,
            OnlineEventKind::VaultLocked,
            OnlineEventKind::VaultUnlockFailed,
            OnlineEventKind::RecoveryResetDone,
            OnlineEventKind::RecoveryResetFailed,
        ];
        let mut names = std::collections::BTreeSet::new();
        for kind in kinds {
            let name = kind.log_name();
            assert!(
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte == b'_'),
                "{kind:?} 的日志名不合法: {name:?}"
            );
            assert!(names.insert(name), "日志事件名重复: {name}");
        }
        for kind in [
            OnlineEventKind::OpenFailed,
            OnlineEventKind::CachedUnlockFailed,
            OnlineEventKind::SyncFailed,
            OnlineEventKind::LogoutFailed,
            OnlineEventKind::RestoreRequired,
            OnlineEventKind::WriteFailed,
            OnlineEventKind::WriteConflict,
            OnlineEventKind::RegistrationFailed,
            OnlineEventKind::AccountOpenFailed,
            OnlineEventKind::VaultUnlockFailed,
            OnlineEventKind::RecoveryResetFailed,
        ] {
            assert!(kind.is_warning(), "{kind:?} 应为 WARN");
        }
        assert!(!OnlineEventKind::StatusChanged.is_warning());
        assert!(!OnlineEventKind::Synced.is_warning());

        let statuses = [
            OnlineStatusKind::SignedOut,
            OnlineStatusKind::Locked,
            OnlineStatusKind::VaultLocked,
            OnlineStatusKind::FullSync,
            OnlineStatusKind::Ready,
            OnlineStatusKind::Reconnecting,
            OnlineStatusKind::SnapshotRequired,
            OnlineStatusKind::RestoreRequired,
            OnlineStatusKind::Inactive,
            OnlineStatusKind::Error,
        ];
        let mut status_names = std::collections::BTreeSet::new();
        for status in statuses {
            let name = status.log_name();
            assert!(
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_lowercase() || byte == b'_'),
                "{status:?} 的日志名不合法: {name:?}"
            );
            assert!(status_names.insert(name), "状态日志名重复: {name}");
        }
        assert!(OnlineStatusKind::Reconnecting.is_warning());
        assert!(OnlineStatusKind::Error.is_warning());
        assert!(!OnlineStatusKind::Ready.is_warning());
        assert!(status_change_should_log(
            OnlineStatusKind::FullSync,
            OnlineStatusKind::Ready
        ));
        assert!(!status_change_should_log(
            OnlineStatusKind::Ready,
            OnlineStatusKind::Ready
        ));
    }

    /// 状态日志去重必须同时看代次与上次真实落盘的分类，换桥重置后不能吞首条。
    #[test]
    fn status_log_baseline_handles_generation_and_reset() {
        assert!(status_log_should_emit(
            0,
            None,
            0,
            OnlineStatusKind::Locked
        ));
        assert!(!status_log_should_emit(
            4,
            Some(OnlineStatusKind::Ready),
            4,
            OnlineStatusKind::Ready
        ));
        assert!(status_log_should_emit(
            4,
            Some(OnlineStatusKind::Ready),
            4,
            OnlineStatusKind::Reconnecting
        ));
        assert!(status_log_should_emit(
            4,
            Some(OnlineStatusKind::Locked),
            5,
            OnlineStatusKind::Locked
        ));

        let reset_previous = None;
        assert!(status_log_should_emit(
            0,
            reset_previous,
            0,
            OnlineStatusKind::Ready
        ));
    }

    #[test]
    fn local_key_probe_never_confuses_unreadable_with_saved_or_missing() {
        assert_eq!(
            resolve_probe_setup_resolution(LocalKeyProbe::Usable, true),
            VaultSetupResolution::SwitchToUnlock
        );
        assert_eq!(
            resolve_probe_setup_resolution(LocalKeyProbe::Usable, false),
            VaultSetupResolution::SwitchToUnlock
        );
        assert_eq!(
            resolve_probe_setup_resolution(LocalKeyProbe::Missing, true),
            VaultSetupResolution::KeepSetup
        );
        assert_eq!(
            resolve_probe_setup_resolution(LocalKeyProbe::Missing, false),
            VaultSetupResolution::Unavailable
        );
        assert_eq!(
            resolve_probe_setup_resolution(LocalKeyProbe::Unreadable, true),
            VaultSetupResolution::KeepSetup
        );
        assert_eq!(
            resolve_probe_setup_resolution(LocalKeyProbe::Unreadable, false),
            VaultSetupResolution::Unavailable
        );
        assert_eq!(
            switch_to_unlock_failure(VaultFailureKind::KeyVersionChanged),
            VaultFailureKind::KeyVersionChanged
        );
        assert_eq!(
            switch_to_unlock_failure(VaultFailureKind::BindingMismatch),
            VaultFailureKind::BindingMismatch
        );
        assert_eq!(
            switch_to_unlock_failure(VaultFailureKind::KeyFileMissing),
            VaultFailureKind::SetupSavedSyncFailed
        );
        assert_eq!(
            switch_to_unlock_failure(VaultFailureKind::Other),
            VaultFailureKind::SetupSavedSyncFailed
        );
    }

    /// 注册失败固定文案:未确认结果优先提醒账号可能已创建，其余按分类区分。
    #[test]
    fn registration_failure_text_is_fixed_and_prioritizes_unknown() {
        for kind in [
            RegistrationFailureKind::UsernameTaken,
            RegistrationFailureKind::InvalidInput,
            RegistrationFailureKind::RateLimited,
            RegistrationFailureKind::Network,
            RegistrationFailureKind::Protocol,
            RegistrationFailureKind::Other,
        ] {
            let text = registration_failure_text(kind, false);
            assert!(!text.is_empty());
            assert_eq!(
                registration_failure_text(kind, true),
                "注册结果未能确认，账号可能已创建；请用该用户名和主密码尝试在线登录。"
            );
        }
        assert!(registration_failure_text(RegistrationFailureKind::UsernameTaken, false)
            .contains("用户名已被占用"));
        assert!(registration_failure_text(RegistrationFailureKind::InvalidInput, false)
            .contains("不符合要求"));
        assert!(registration_failure_text(RegistrationFailureKind::RateLimited, false)
            .contains("稍后再试"));
    }

    /// 注册超时与注册后自动登录失败均明确提示「账号可能/已创建」，不诱导重复注册。
    #[test]
    fn registration_timeout_and_post_login_texts_are_actionable() {
        assert!(REGISTRATION_TIMEOUT_TEXT.contains("无法确认账号是否已创建"));
        assert!(REGISTRATION_TIMEOUT_TEXT.contains("尝试登录"));
        assert!(!post_registration_login_failure_text(false).is_empty());
        assert!(post_registration_login_failure_text(false).contains("账号已创建"));
        assert!(post_registration_login_failure_text(true).contains("自动登录超时"));
    }

    /// 两阶段登录/恢复码重置事件只更新解锁流程或清理旧镜像，不误装镜像。
    #[test]
    fn two_stage_event_kinds_have_expected_mirror_rules() {
        for kind in [
            OnlineEventKind::VaultLocked,
            OnlineEventKind::RecoveryResetDone,
        ] {
            assert!(kind.clears_mirror(), "{kind:?} 应当清镜像");
            assert!(!kind.refreshes_mirror(), "{kind:?} 不应装镜像");
        }
        for kind in [
            OnlineEventKind::AccountOpened,
            OnlineEventKind::AccountOpenFailed,
            OnlineEventKind::VaultUnlockFailed,
            OnlineEventKind::RecoveryResetFailed,
        ] {
            assert!(!kind.clears_mirror(), "{kind:?} 不应清镜像");
            assert!(!kind.refreshes_mirror(), "{kind:?} 不应装镜像");
            assert!(kind.refreshes_status(), "{kind:?} 应刷新状态栏");
        }
        assert_eq!(
            status_label(true, OnlineStatusKind::VaultLocked),
            "在线：等待解锁密码库"
        );
    }

    /// 密码库解锁/恢复码重置失败文案按分类给出可操作提示，且不暴露底层错误。
    #[test]
    fn vault_and_recovery_failure_texts_are_actionable() {
        let vault_kinds = [
            VaultFailureKind::WrongPassword,
            VaultFailureKind::KeyFileMissing,
            VaultFailureKind::KeyVersionChanged,
            VaultFailureKind::BindingMismatch,
            VaultFailureKind::QuickUnlockUnavailable,
            VaultFailureKind::Network,
            VaultFailureKind::Protocol,
            VaultFailureKind::SetupSavedSyncFailed,
            VaultFailureKind::SetupKeyUnavailable,
            VaultFailureKind::Other,
        ];
        for kind in vault_kinds {
            assert!(!vault_failure_text(kind, false).is_empty(), "{kind:?}");
            assert!(!vault_failure_text(kind, true).is_empty(), "{kind:?}");
        }
        assert!(vault_failure_text(VaultFailureKind::WrongPassword, false).contains("错误"));
        assert!(vault_failure_text(VaultFailureKind::BindingMismatch, false).contains("恢复码"));
        let recovery_kinds = [
            RecoveryResetFailureKind::InvalidRecoveryCode,
            RecoveryResetFailureKind::InvalidInput,
            RecoveryResetFailureKind::RateLimited,
            RecoveryResetFailureKind::Network,
            RecoveryResetFailureKind::Protocol,
            RecoveryResetFailureKind::Other,
        ];
        for kind in recovery_kinds {
            assert!(!recovery_reset_failure_text(kind, false).is_empty(), "{kind:?}");
        }
        assert!(recovery_reset_failure_text(RecoveryResetFailureKind::InvalidRecoveryCode, false)
            .contains("恢复码无效"));
        let changed = recovery_reset_failure_text(
            RecoveryResetFailureKind::Other,
            true,
        );
        assert!(changed.contains("登录密码已重置"));
        assert!(changed.contains("恢复码"));
    }

    /// 新设备设置首次同步失败/被锁回后，必须离开可重试死循环：
    /// key 已写好则切回解锁页；key 缺失且无导出密钥则明确标为不可用。
    #[test]
    fn vault_setup_failure_resolution_never_stays_retry_loop() {
        let resolution = resolve_vault_setup_state(true, false);
        assert_eq!(resolution, VaultSetupResolution::SwitchToUnlock);
        let (mut setup, mut unavailable) = (true, false);
        apply_vault_setup_resolution(resolution, &mut setup, &mut unavailable);
        assert!(!setup);
        assert!(!unavailable);
        assert!(
            vault_failure_text(VaultFailureKind::SetupSavedSyncFailed, false)
                .contains("已保存到本机")
        );

        let resolution = resolve_vault_setup_state(false, false);
        assert_eq!(resolution, VaultSetupResolution::Unavailable);
        let (mut setup, mut unavailable) = (true, false);
        apply_vault_setup_resolution(resolution, &mut setup, &mut unavailable);
        assert!(setup);
        assert!(unavailable);
        assert!(
            vault_failure_text(VaultFailureKind::SetupKeyUnavailable, true)
                .contains("退出登录")
        );

        let resolution = resolve_vault_setup_state(false, true);
        assert_eq!(resolution, VaultSetupResolution::KeepSetup);
        let (mut setup, mut unavailable) = (true, true);
        apply_vault_setup_resolution(resolution, &mut setup, &mut unavailable);
        assert!(setup);
        assert!(!unavailable);

        assert_eq!(
            resolve_vault_setup_state(true, true),
            VaultSetupResolution::SwitchToUnlock
        );
    }
}
