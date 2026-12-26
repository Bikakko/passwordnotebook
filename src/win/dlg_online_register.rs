//! 创建在线账号对话框:开发版含服务器地址,正式版隐藏服务器行;收集用户名与登录密码(两次确认)。
//!
//! 纯输入对话框:收集并返回输入,真正的 OPAQUE setup 注册、恢复码生成与
//! 自动登录由主窗口在后台桥上进行。密码框拦复制并解除输入法关联。

use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::DefWindowProcW;
use zeroize::Zeroizing;

use crate::win::tokens::MASK_CHAR;
use crate::win::{app, dialog, sys::*, ui};

use super::main_ui;

const CLASS: &str = "PnbDlgOnlineRegister";

// 避开框架保留的 IDOK=1 / IDCANCEL=2。
const ID_HINT: usize = 20;
const ID_SERVER_LABEL: usize = 21;
const ID_SERVER: usize = 22;
const ID_USER_LABEL: usize = 23;
const ID_USER: usize = 24;
const ID_PW_LABEL: usize = 25;
const ID_PW: usize = 26;
const ID_PW2_LABEL: usize = 27;
const ID_PW2: usize = 28;
const ID_SHOW: usize = 29;
const ID_ERROR: usize = 30;
const ID_REGISTER: usize = 31;
const ID_CANCEL: usize = 32;

/// 用户在创建账号对话框里填写的内容。`Drop` 时密码自动清零。
pub struct OnlineRegistration {
    pub server: String,
    pub username: String,
    pub password: Zeroizing<String>,
}

struct RegisterState {
    server_text: String,
    server: HWND,
    user: HWND,
    pw: HWND,
    pw2: HWND,
    show: HWND,
    error: HWND,
    result: Option<OnlineRegistration>,
}

impl RegisterState {
    fn take_result(&mut self) -> Option<OnlineRegistration> {
        self.result.take()
    }
}

/// 弹创建在线账号对话框;确定返回输入,取消返回 `None`。
pub fn show(owner: HWND, default_server: &str) -> Option<OnlineRegistration> {
    let state = Box::new(RegisterState {
        server_text: default_server.to_owned(),
        server: HWND::default(),
        user: HWND::default(),
        pw: HWND::default(),
        pw2: HWND::default(),
        show: HWND::default(),
        error: HWND::default(),
        result: None,
    });
    let height = if super::online::DEV_LOOPBACK_HTTP {
        520
    } else {
        456
    };
    let mut state = dialog::open(CLASS, "创建在线账号", owner, wnd_proc, state, 620, height);
    state.take_result()
}

fn st(hwnd: HWND) -> &'static mut RegisterState {
    unsafe { ui::state_ref::<RegisterState>(hwnd) }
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
    unsafe { ui::attach_state::<RegisterState>(hwnd, lparam) };
    let s = st(hwnd);

    ui::label(
        hwnd,
        "创建一个新的在线账号，数据加密后保存在你选择的自建服务端。\n创建成功后会一次性展示恢复码，请提前准备保存。",
        ID_HINT,
        (20, 14, 580, 44),
    );
    let off = if super::online::DEV_LOOPBACK_HTTP { 0 } else { 64 };
    let server_label = ui::label(hwnd, "服务器地址", ID_SERVER_LABEL, (20, 66, 200, 20));
    ui::set_visible(server_label, super::online::DEV_LOOPBACK_HTTP);
    let default_server = if super::online::DEV_LOOPBACK_HTTP {
        s.server_text.clone()
    } else {
        String::new()
    };
    s.server = ui::ctl(
        "EDIT",
        &default_server,
        WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL,
        WS_EX_CLIENTEDGE,
        hwnd,
        ID_SERVER,
        (20, 88, 580, 30),
    );
    ui::set_visible(s.server, super::online::DEV_LOOPBACK_HTTP);
    ui::enable(s.server, super::online::DEV_LOOPBACK_HTTP);
    ui::label(hwnd, "用户名", ID_USER_LABEL, (20, 130 - off, 200, 20));
    s.user = ui::ctl(
        "EDIT",
        "",
        WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL,
        WS_EX_CLIENTEDGE,
        hwnd,
        ID_USER,
        (20, 152 - off, 580, 30),
    );
    ui::label(hwnd, "登录密码", ID_PW_LABEL, (20, 194 - off, 200, 20));
    s.pw = ui::ctl(
        "EDIT",
        "",
        WS_BORDER | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
        WS_EX_CLIENTEDGE,
        hwnd,
        ID_PW,
        (20, 216 - off, 580, 30),
    );
    ui::block_sensitive_copy(s.pw);
    ui::disable_ime(s.pw);
    ui::set_password_char(s.pw, Some(MASK_CHAR));
    ui::label(hwnd, "确认登录密码", ID_PW2_LABEL, (20, 258 - off, 200, 20));
    s.pw2 = ui::ctl(
        "EDIT",
        "",
        WS_BORDER | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
        WS_EX_CLIENTEDGE,
        hwnd,
        ID_PW2,
        (20, 280 - off, 580, 30),
    );
    ui::block_sensitive_copy(s.pw2);
    ui::disable_ime(s.pw2);
    ui::set_password_char(s.pw2, Some(MASK_CHAR));
    s.show = ui::ctl(
        "BUTTON",
        "显示密码",
        WS_TABSTOP | BS_AUTOCHECKBOX,
        0,
        hwnd,
        ID_SHOW,
        (20, 322 - off, 140, 24),
    );
    s.error = ui::label(hwnd, "", ID_ERROR, (20, 354 - off, 580, 60));
    ui::accent_button(hwnd, "创建账号", BS_DEFPUSHBUTTON, ID_REGISTER, (20, 430 - off, 150, 36));
    ui::ctl(
        "BUTTON",
        "取消",
        WS_TABSTOP | BS_PUSHBUTTON,
        0,
        hwnd,
        ID_CANCEL,
        (186, 430 - off, 150, 36),
    );

    let font = app::state().font;
    ui::apply_font_to(
        hwnd,
        &[
            ID_HINT,
            ID_SERVER_LABEL,
            ID_SERVER,
            ID_USER_LABEL,
            ID_USER,
            ID_PW_LABEL,
            ID_PW,
            ID_PW2_LABEL,
            ID_PW2,
            ID_SHOW,
            ID_ERROR,
            ID_REGISTER,
            ID_CANCEL,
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
            let ch = if reveal { None } else { Some(MASK_CHAR) };
            ui::set_password_char(s.pw, ch);
            ui::set_password_char(s.pw2, ch);
        }
        ID_REGISTER if code == BN_CLICKED => accept(hwnd),
        ID_CANCEL if code == BN_CLICKED => ui::destroy_window(hwnd),
        _ => {}
    }
}

fn accept(hwnd: HWND) {
    let (server, username, password, confirm) = {
        let s = st(hwnd);
        (
            if super::online::DEV_LOOPBACK_HTTP { ui::get_text(s.server).trim().to_string() } else { s.server_text.clone() },
            ui::get_text(s.user).trim().to_string(),
            ui::get_secret(s.pw),
            ui::get_secret(s.pw2),
        )
    };
    if !super::online::server_url_allowed(&server) {
        ui::set_text(st(hwnd).error, super::online::server_url_hint());
        return;
    }
    if username.is_empty() {
        ui::set_text(st(hwnd).error, "请输入用户名。");
        return;
    }
    if username.len() > 64
        || username
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        ui::set_text(
            st(hwnd).error,
            "用户名长度需为 1–64 字节（中文通常每字 3 字节），且不能包含空白或控制字符。",
        );
        return;
    }
    if let Err(message) = main_ui::validate_new_password("登录密码", &password, &confirm) {
        ui::set_text(st(hwnd).error, &message);
        return;
    }
    st(hwnd).result = Some(OnlineRegistration {
        server,
        username,
        password,
    });
    ui::destroy_window(hwnd);
}
