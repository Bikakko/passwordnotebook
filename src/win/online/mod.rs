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

/// 开发版回环 HTTP 开关:由编译期 feature 决定,正式构建始终为 false。
pub(crate) const DEV_LOOPBACK_HTTP: bool = cfg!(feature = "dev-loopback-http");

/// 校验服务器地址(与建桥使用同一套端点规则)。
///
/// 默认只接受 https://;启用 dev-loopback-http 时额外接受回环 http://。
pub(crate) fn server_url_allowed(server: &str) -> bool {
    pnb_client_core::RemoteEndpoint::parse(server, DEV_LOOPBACK_HTTP).is_ok()
}

/// 规范化服务器 origin(与后台会话绑定/DPAPI 记住密码使用同一拼写)。
pub(crate) fn server_origin(server: &str) -> Option<String> {
    pnb_client_core::RemoteEndpoint::parse(server, DEV_LOOPBACK_HTTP)
        .ok()
        .map(|endpoint| endpoint.origin().to_owned())
}

/// 对话框显示的服务器地址校验提示。
pub(crate) fn server_url_hint() -> &'static str {
    if DEV_LOOPBACK_HTTP {
        "服务器地址必须是 https:// 开头；开发版也允许 http://127.0.0.1[:端口]、http://[::1][:端口] 或 http://localhost[:端口]。"
    } else {
        "当前客户端未配置可用的服务端连接，请使用官方发布版本。"
    }
}

/// 正式版编译期固化的服务端地址(`PNB_OFFICIAL_SERVER_URL`);开发版或未配置返回 None。
/// 正式版绝不回退读取 `server.txt` 或界面输入框。
pub(crate) fn fixed_server_url() -> Option<String> {
    let candidate = crate::online_settings::official_server_url(
        option_env!("PNB_OFFICIAL_SERVER_URL"),
        DEV_LOOPBACK_HTTP,
    )?;
    if server_url_allowed(&candidate) {
        Some(candidate)
    } else {
        None
    }
}

/// 在线桥的传输配置:回环 HTTP 只随 dev-loopback-http feature 开启。
pub(crate) fn transport_config() -> pnb_client_core::TransportConfig {
    pnb_client_core::TransportConfig {
        allow_loopback_http: DEV_LOOPBACK_HTTP,
        ..Default::default()
    }
}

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
