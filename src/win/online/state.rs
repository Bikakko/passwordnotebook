//! 在线模式会话的 UI 侧状态。
//!
//! 后台运行时由 [`OnlineBridge`](super::OnlineBridge) 持有;这里只保存 UI 线程
//! 需要的少量派生状态:当前状态摘要。所有到 `vault` 的镜像安装都在 UI 线程完成,
//! 读取仍是同步的。

use pnb_client_core::ServiceStatus;

use crate::online_sync::{
    OnlineStatusKind, RecoveryResetFailureKind, VaultFailureKind, status_label,
};

/// 在线解锁页当前显示的表单阶段。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnlineStage {
    /// 账号登录页(账号历史、密码、记住密码、自动登录)。
    Login,
    /// 已登录账号，等待本机密码库解锁密码或 Windows Hello。
    VaultLocked,
    /// 新设备首次登录:强制设置本机密码库解锁密码。
    VaultSetup,
}

/// 在线模式的会话显示状态(不含任何凭据)。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnlineUiState {
    /// `true` 表示当前文档来自在线会话,本地写接口应只读。
    pub active: bool,
    /// 门面当前状态摘要(已脱敏,可直接展示)。
    pub status: ServiceStatus,
    /// 一次登录命令已提交、尚未得到终态(Opened/OpenFailed/超时)。
    ///
    /// 不能再用 `!active` 反推登录失败:复用同地址旧桥重登时 active 本来就是
    /// 假的,会立刻被误判成失败;登录成功(Opened)前镜像也尚未安装。
    pub login_in_progress: bool,
    /// 本次登录已经明确失败(OpenFailed/CachedUnlockFailed),等待 UI 提示并放行重试。
    pub login_failed: bool,
    /// 锁定期间禁止把后台成功结果自动装成已解锁界面。
    ///
    /// 锁定发生在后台登录真正开始之前时,登录会用锁定后的新代次完成,代次
    /// 过滤拦不住;没有这个标志就会出现「锁屏/手动锁定后,后台登录成功并把
    /// 明文列表装回界面」。start_login/accept_restore 会清除它。
    pub auto_unlock_blocked: bool,
    /// 后台登录命令仍在途(已发出、尚未收到终态)。
    ///
    /// 与 login_in_progress 的区别:UI 30 秒轮询超时后 login_in_progress 归零,
    /// 但网络请求可能仍在跑。锁屏/空闲锁定必须看这个标志,否则「超时之后、
    /// 后台成功之前」的窗口里锁屏会漏掉,后台登录成功再把明文装回锁屏界面。
    pub login_pending: bool,
    /// UI 注册流程已开始，直到恢复码确认并转入自动登录（或失败/锁屏清场）。
    pub registration_in_progress: bool,
    /// 后台注册命令仍在途。
    pub registration_pending: bool,
    /// 当前登录是注册成功后的自动登录（用于专属失败提示）。
    pub post_registration_login: bool,
    /// 账号 OPAQUE 认证成功(处于 VaultLocked 或 Unlocked)。
    pub account_authenticated: bool,
    /// 当前账号在本机还没有可用的 vault-key 文件，需要设置二级密码。
    pub vault_setup: bool,
    /// 自动登录恢复的会话缺少本机 vault-key 文件且没有登录导出密钥，只能退出重新登录。
    pub vault_setup_unavailable: bool,
    /// 当前账号的登录信息(非敏感,用于本地文件绑定与界面展示)。
    pub account_username: String,
    pub account_server: String,
    pub account_origin: String,
    pub account_vault_id: String,
    pub account_key_version: u64,
    /// 密码库解锁/设置请求已提交、尚未得到终态。
    pub vault_in_progress: bool,
    pub vault_pending: bool,
    pub vault_failure: Option<VaultFailureKind>,
    pub vault_failure_setup: bool,
    /// 恢复码重置请求已提交/在途及失败信息。
    pub recovery_in_progress: bool,
    pub recovery_pending: bool,
    pub recovery_failure: Option<RecoveryResetFailureKind>,
    pub recovery_account_changed: bool,
    /// 本次登录勾选了自动登录；密码库成功解锁后才落盘。
    pub auto_login_requested: bool,
    /// 本次账号恢复来自启动时自动登录。
    pub auto_login_restore: bool,
    /// 自动登录后待弹出的 Windows Hello 验证。
    pub auto_hello_pending: bool,
}

impl Default for OnlineUiState {
    fn default() -> Self {
        Self {
            active: false,
            status: ServiceStatus::SignedOut,
            login_in_progress: false,
            login_failed: false,
            auto_unlock_blocked: false,
            login_pending: false,
            registration_in_progress: false,
            registration_pending: false,
            post_registration_login: false,
            account_authenticated: false,
            vault_setup: false,
            vault_setup_unavailable: false,
            account_username: String::new(),
            account_server: String::new(),
            account_origin: String::new(),
            account_vault_id: String::new(),
            account_key_version: 0,
            vault_in_progress: false,
            vault_pending: false,
            vault_failure: None,
            vault_failure_setup: false,
            recovery_in_progress: false,
            recovery_pending: false,
            recovery_failure: None,
            recovery_account_changed: false,
            auto_login_requested: false,
            auto_login_restore: false,
            auto_hello_pending: false,
        }
    }
}

impl OnlineUiState {
    /// 状态栏文案;未启用在线模式时返回空串。
    pub fn label(&self) -> &'static str {
        status_label(self.active, status_kind(&self.status))
    }

    /// 解锁页当前阶段(未登录 / 密码库解锁 / 新设备设置)。
    #[must_use]
    pub fn stage(&self) -> OnlineStage {
        if !self.account_authenticated {
            OnlineStage::Login
        } else if self.vault_setup {
            OnlineStage::VaultSetup
        } else {
            OnlineStage::VaultLocked
        }
    }

    /// 密码库解锁/设置是否在途。
    #[must_use]
    pub fn vault_busy(&self) -> bool {
        self.vault_in_progress || self.vault_pending
    }

    /// 恢复码重置是否在途。
    #[must_use]
    pub fn recovery_busy(&self) -> bool {
        self.recovery_in_progress || self.recovery_pending
    }
}

/// 把门面的 [`ServiceStatus`] 折叠成不依赖 client-core 的分类。
pub(crate) fn status_kind(status: &ServiceStatus) -> OnlineStatusKind {
    match status {
        ServiceStatus::SignedOut => OnlineStatusKind::SignedOut,
        ServiceStatus::Locked => OnlineStatusKind::Locked,
        ServiceStatus::VaultLocked => OnlineStatusKind::VaultLocked,
        ServiceStatus::FullSync => OnlineStatusKind::FullSync,
        ServiceStatus::Ready => OnlineStatusKind::Ready,
        ServiceStatus::Reconnecting => OnlineStatusKind::Reconnecting,
        ServiceStatus::SnapshotRequired => OnlineStatusKind::SnapshotRequired,
        ServiceStatus::RestoreRequired(_) => OnlineStatusKind::RestoreRequired,
        ServiceStatus::Inactive(_) => OnlineStatusKind::Inactive,
        ServiceStatus::Error => OnlineStatusKind::Error,
    }
}
