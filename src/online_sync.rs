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

/// 状态栏在线指示文案。`None` 表示在线模式未激活(返回空串)。
///
/// 传入的是与 `pnb_client_core::ServiceStatus` 对齐的简单分类,避免本模块
/// 依赖 client-core(它只在 Windows 目标的依赖里)。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnlineStatusKind {
    SignedOut,
    Locked,
    FullSync,
    Ready,
    Reconnecting,
    SnapshotRequired,
    RestoreRequired,
    Inactive,
    Error,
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
}
