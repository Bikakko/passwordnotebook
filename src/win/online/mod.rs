//! 在线模式后台运行时。
//!
//! 本模块只负责「后台线程 + 命令/事件通道 + DPAPI 受保护存储 + PostMessage
//! 桥」这层胶水:UI 线程只做 `try_send`/`try_recv`,网络、TLS、WebSocket 与
//! Argon2 全部在 `pnb-online` 线程的 current_thread 运行时里执行,绝不阻塞
//! Win32 消息循环。登录对话框、列表界面与草稿编辑属于后续里程碑,不在本模块。

pub mod events;
pub mod mirror;
pub mod session;
pub mod state;
pub mod store;
pub mod write;

mod bridge;

pub use bridge::{BridgeError, OnlineBridge};
pub use events::{
    OnlineCommand, OnlineEvent, OnlineWrite, OpenSummary, RestoreSummary, SafeError, SafeErrorKind,
    StatusSummary,
};
pub use state::OnlineUiState;

use crate::win::sys::WM_APP;

/// 后台线程投递完事件后唤醒主窗口的自定义消息号。
///
/// wparam/lparam 固定为 0:事件本体在 [`OnlineBridge`] 的事件队列里,UI 在消息
/// 处理中循环 `try_recv` 直到队列为空(背压说明见 `bridge.rs` 文件头)。
pub const WM_ONLINE_NOTIFY: u32 = WM_APP + 32;

/// 小写十六进制编码(vault_id / restore epoch 展示用,不含任何秘密)。
pub(crate) fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}
