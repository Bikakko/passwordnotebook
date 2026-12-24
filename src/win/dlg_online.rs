//! 在线登录对话框:服务器地址 + 用户名 + 主密码/恢复码。
//!
//! 纯输入对话框:收集并返回输入,真正的登录与同步由主窗口在后台桥上进行,
//! 事件再经 `WM_ONLINE_NOTIFY` 回到 UI。密码/恢复码输入框拦复制并解除输入法
//! 关联,与单机解锁一致。

use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::DefWindowProcW;
use zeroize::Zeroizing;

use crate::win::tokens::MASK_CHAR;
use crate::win::{app, dialog, sys::*, ui};

const CLASS: &str = "PnbDlgOnline";

// 避开框架保留的 IDOK=1 / IDCANCEL=2。
const ID_HINT: usize = 20;
const ID_SERVER_LABEL: usize = 21;
const ID_SERVER: usize = 22;
const ID_USER_LABEL: usize = 23;
const ID_USER: usize = 24;
const ID_SECRET_LABEL: usize = 25;
const ID_SECRET: usize = 26;
const ID_SHOW: usize = 27;
const ID_RECOVERY: usize = 28;
const ID_ERROR: usize = 29;
const ID_LOGIN: usize = 30;
const ID_CANCEL: usize = 31;

/// 用户在对话框里填写的内容。`Drop` 时密码/恢复码自动清零。
pub struct OnlineLogin {
    pub server: String,
    pub username: String,
    pub secret: Zeroizing<String>,
    /// `true` 表示用恢复码槽登录。
    pub recovery: bool,
}

struct LoginState {
    server_text: String,
    server: HWND,
    user: HWND,
    secret: HWND,
    secret_label: HWND,
    show: HWND,
    recovery: HWND,
    error: HWND,
    recovery_mode: bool,
    result: Option<OnlineLogin>,
}

impl LoginState {
    fn take_result(&mut self) -> Option<OnlineLogin> {
        self.result.take()
    }
}

/// 弹在线登录对话框;确定返回输入,取消返回 `None`。
pub fn show(owner: HWND, default_server: &str) -> Option<OnlineLogin> {
    let state = Box::new(LoginState {
        server_text: default_server.to_owned(),
        server: HWND::default(),
        user: HWND::default(),
        secret: HWND::default(),
        secret_label: HWND::default(),
        show: HWND::default(),
        recovery: HWND::default(),
        error: HWND::default(),
        recovery_mode: false,
        result: None,
    });
    let mut state = dialog::open(CLASS, "在线登录", owner, wnd_proc, state, 620, 440);
    state.take_result()
}

fn st(hwnd: HWND) -> &'static mut LoginState {
    unsafe { ui::state_ref::<LoginState>(hwnd) }
}

unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_CREATE => {
            on_create(hwnd, lparam);
            LRESULT(0)
        }
        WM_CTLCOLORSTATIC => LRESULT(ui::static_label_reply(wparam.0)),
        WM_COMMAND => {
            let (id, code) = dialog::command_params(wparam);
            on_command(hwnd, id, code);
            LRESULT(0)
        }
        WM_CLOSE => {
            ui::destroy_window(hwnd);
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn on_create(hwnd: HWND, lparam: LPARAM) {
    unsafe { ui::attach_state::<LoginState>(hwnd, lparam) };
    let s = st(hwnd);

    ui::label(hwnd, "数据保存在你自建的密码本服务端。请填写服务器地址与账号。", ID_HINT, (20, 16, 580, 24));
    ui::label(hwnd, "服务器地址", ID_SERVER_LABEL, (20, 52, 200, 20));
    let default_server = s.server_text.clone();
    s.server = ui::ctl(
        "EDIT",
        &default_server,
        WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL,
        WS_EX_CLIENTEDGE,
        hwnd,
        ID_SERVER,
        (20, 76, 580, 30),
    );
    ui::label(hwnd, "用户名", ID_USER_LABEL, (20, 118, 200, 20));
    s.user = ui::ctl(
        "EDIT",
        "",
        WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL,
        WS_EX_CLIENTEDGE,
        hwnd,
        ID_USER,
        (20, 142, 580, 30),
    );
    s.secret_label = ui::label(hwnd, "主密码", ID_SECRET_LABEL, (20, 184, 200, 20));
    s.secret = ui::ctl(
        "EDIT",
        "",
        WS_BORDER | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
        WS_EX_CLIENTEDGE,
        hwnd,
        ID_SECRET,
        (20, 208, 580, 30),
    );
    ui::block_sensitive_copy(s.secret);
    ui::disable_ime(s.secret);
    ui::set_password_char(s.secret, Some(MASK_CHAR));
    s.show = ui::ctl(
        "BUTTON",
        "显示密码",
        WS_TABSTOP | BS_AUTOCHECKBOX,
        0,
        hwnd,
        ID_SHOW,
        (20, 248, 140, 24),
    );
    s.recovery = ui::ctl(
        "BUTTON",
        "改用恢复码登录",
        WS_TABSTOP | BS_AUTOCHECKBOX,
        0,
        hwnd,
        ID_RECOVERY,
        (180, 248, 180, 24),
    );
    s.error = ui::label(hwnd, "", ID_ERROR, (20, 280, 580, 56));
    ui::accent_button(hwnd, "登录", BS_DEFPUSHBUTTON, ID_LOGIN, (20, 364, 150, 36));
    ui::ctl(
        "BUTTON",
        "取消",
        WS_TABSTOP | BS_PUSHBUTTON,
        0,
        hwnd,
        ID_CANCEL,
        (186, 364, 150, 36),
    );

    let font = app::state().font;
    ui::apply_font_to(
        hwnd,
        &[
            ID_HINT, ID_SERVER_LABEL, ID_SERVER, ID_USER_LABEL, ID_USER, ID_SECRET_LABEL,
            ID_SECRET, ID_SHOW, ID_RECOVERY, ID_ERROR, ID_LOGIN, ID_CANCEL,
        ],
        font,
    );
    ui::set_focus(s.user);
}

fn on_command(hwnd: HWND, id: usize, code: u16) {
    match id {
        ID_SHOW if code == BN_CLICKED => {
            let s = st(hwnd);
            let reveal = ui::is_checked(s.show);
            ui::set_password_char(s.secret, if reveal { None } else { Some(MASK_CHAR) });
        }
        ID_RECOVERY if code == BN_CLICKED => {
            let s = st(hwnd);
            s.recovery_mode = ui::is_checked(s.recovery);
            // 恢复码可重置主密码,属于高敏感凭据:切到恢复码时**保持遮蔽**,
            // 需要明文时由用户显式勾「显示密码」,不要自动取消遮蔽。
            ui::set_checked(s.show, false);
            ui::set_password_char(s.secret, Some(MASK_CHAR));
            // 标签切到「恢复码」;提示写进独立的提示标签,不占用错误标签。
            ui::set_text(s.secret_label, if s.recovery_mode { "恢复码" } else { "主密码" });
            ui::set_text(s.error, "");
        }
        ID_LOGIN if code == BN_CLICKED => accept(hwnd),
        ID_CANCEL if code == BN_CLICKED => ui::destroy_window(hwnd),
        _ => {}
    }
}

fn accept(hwnd: HWND) {
    let (server, username, secret, recovery) = {
        let s = st(hwnd);
        (
            ui::get_text(s.server).trim().to_string(),
            ui::get_text(s.user).trim().to_string(),
            ui::get_secret(s.secret),
            s.recovery_mode,
        )
    };
    // 协议前缀按 ASCII 大小写不敏感判:HTTPS:// 也应接受。真正的 URL 校验交给
    // 建桥时的 RemoteClient::from_url,这里只挡明显缺失的前缀。
    if !server
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
    {
        ui::set_text(st(hwnd).error, "服务器地址必须是 https:// 开头的完整 URL。");
        return;
    }
    if username.is_empty() {
        ui::set_text(st(hwnd).error, "请输入用户名。");
        return;
    }
    if secret.is_empty() {
        ui::set_text(st(hwnd).error, "请输入主密码或恢复码。");
        return;
    }
    st(hwnd).result = Some(OnlineLogin {
        server,
        username,
        secret,
        recovery,
    });
    ui::destroy_window(hwnd);
}
