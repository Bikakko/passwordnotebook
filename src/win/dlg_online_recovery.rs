//! 恢复码重置对话框:服务器 + 用户名 + 恢复码 + 新登录密码 + 新密码库解锁密码。
//!
//! 恢复码可同时重置账号登录密码与本机密码库解锁密码。对话框只收集输入,
//! 真正的恢复登录、主凭据轮换与本地密钥文件重写由后台桥完成。

use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::DefWindowProcW;
use zeroize::Zeroizing;

use crate::recovery;
use crate::win::tokens::MASK_CHAR;
use crate::win::{app, dialog, sys::*, ui};

use super::main_ui;

const CLASS: &str = "PnbDlgOnlineRecovery";

// 避开框架保留的 IDOK=1 / IDCANCEL=2。
const ID_HINT: usize = 20;
const ID_SERVER_LABEL: usize = 21;
const ID_SERVER: usize = 22;
const ID_USER_LABEL: usize = 23;
const ID_USER: usize = 24;
const ID_CODE_LABEL: usize = 25;
const ID_CODE: usize = 26;
const ID_LOGIN_LABEL: usize = 27;
const ID_LOGIN: usize = 28;
const ID_LOGIN2_LABEL: usize = 29;
const ID_LOGIN2: usize = 30;
const ID_VAULT_LABEL: usize = 31;
const ID_VAULT: usize = 32;
const ID_VAULT2_LABEL: usize = 33;
const ID_VAULT2: usize = 34;
const ID_SHOW: usize = 35;
const ID_ERROR: usize = 36;
const ID_SUBMIT: usize = 37;
const ID_CANCEL: usize = 38;

/// 恢复码重置表单内容。凭据字段 Drop 时自动清零。
pub struct OnlineRecoveryReset {
    pub server: String,
    pub username: String,
    pub recovery_code: Zeroizing<String>,
    pub new_login_password: Zeroizing<String>,
    pub new_vault_password: Zeroizing<String>,
}

struct RecoveryState {
    server_text: String,
    user_text: String,
    server: HWND,
    user: HWND,
    code: HWND,
    login_pw: HWND,
    login_pw2: HWND,
    vault_pw: HWND,
    vault_pw2: HWND,
    show: HWND,
    error: HWND,
    result: Option<OnlineRecoveryReset>,
}

impl RecoveryState {
    fn take_result(&mut self) -> Option<OnlineRecoveryReset> {
        self.result.take()
    }
}

/// 弹恢复码重置对话框;确定返回输入,取消返回 `None`。
pub fn show(
    owner: HWND,
    default_server: &str,
    default_username: &str,
) -> Option<OnlineRecoveryReset> {
    let state = Box::new(RecoveryState {
        server_text: default_server.to_owned(),
        user_text: default_username.to_owned(),
        server: HWND::default(),
        user: HWND::default(),
        code: HWND::default(),
        login_pw: HWND::default(),
        login_pw2: HWND::default(),
        vault_pw: HWND::default(),
        vault_pw2: HWND::default(),
        show: HWND::default(),
        error: HWND::default(),
        result: None,
    });
    let height = if super::online::DEV_LOOPBACK_HTTP {
        640
    } else {
        582
    };
    let mut state = dialog::open(CLASS, "使用恢复码重置密码", owner, wnd_proc, state, 620, height);
    state.take_result()
}

fn st(hwnd: HWND) -> &'static mut RecoveryState {
    unsafe { ui::state_ref::<RecoveryState>(hwnd) }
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

fn masked_edit(hwnd: HWND, id: usize, y: i32) -> HWND {
    let ctl = ui::ctl(
        "EDIT",
        "",
        WS_BORDER | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
        WS_EX_CLIENTEDGE,
        hwnd,
        id,
        (20, y, 580, 28),
    );
    ui::block_sensitive_copy(ctl);
    ui::disable_ime(ctl);
    ui::set_password_char(ctl, Some(MASK_CHAR));
    ctl
}

fn on_create(hwnd: HWND, lparam: LPARAM) {
    unsafe { ui::attach_state::<RecoveryState>(hwnd, lparam) };
    let s = st(hwnd);

    ui::label(
        hwnd,
        "用恢复码重置账号登录密码与本机密码库解锁密码。\n重置后请使用新登录密码登录，并用新密码库解锁密码进入密码库。",
        ID_HINT,
        (20, 12, 580, 40),
    );
    let off = if super::online::DEV_LOOPBACK_HTTP { 0 } else { 58 };
    let server_label = ui::label(hwnd, "服务器地址", ID_SERVER_LABEL, (20, 58, 200, 20));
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
        (20, 80, 580, 28),
    );
    ui::set_visible(s.server, super::online::DEV_LOOPBACK_HTTP);
    ui::enable(s.server, super::online::DEV_LOOPBACK_HTTP);
    ui::label(hwnd, "用户名", ID_USER_LABEL, (20, 116 - off, 200, 20));
    let default_user = s.user_text.clone();
    s.user = ui::ctl(
        "EDIT",
        &default_user,
        WS_BORDER | WS_TABSTOP | ES_AUTOHSCROLL,
        WS_EX_CLIENTEDGE,
        hwnd,
        ID_USER,
        (20, 138 - off, 580, 28),
    );
    ui::label(hwnd, "恢复码", ID_CODE_LABEL, (20, 174 - off, 200, 20));
    s.code = masked_edit(hwnd, ID_CODE, 196 - off);
    ui::label(hwnd, "新登录密码", ID_LOGIN_LABEL, (20, 232 - off, 200, 20));
    s.login_pw = masked_edit(hwnd, ID_LOGIN, 254 - off);
    ui::label(hwnd, "确认新登录密码", ID_LOGIN2_LABEL, (20, 290 - off, 200, 20));
    s.login_pw2 = masked_edit(hwnd, ID_LOGIN2, 312 - off);
    ui::label(hwnd, "新密码库解锁密码", ID_VAULT_LABEL, (20, 348 - off, 260, 20));
    s.vault_pw = masked_edit(hwnd, ID_VAULT, 370 - off);
    ui::label(hwnd, "确认新密码库解锁密码", ID_VAULT2_LABEL, (20, 406 - off, 260, 20));
    s.vault_pw2 = masked_edit(hwnd, ID_VAULT2, 428 - off);
    s.show = ui::ctl(
        "BUTTON",
        "显示恢复码与密码",
        WS_TABSTOP | BS_AUTOCHECKBOX,
        0,
        hwnd,
        ID_SHOW,
        (20, 466 - off, 180, 24),
    );
    s.error = ui::label(hwnd, "", ID_ERROR, (20, 496 - off, 580, 48));
    ui::accent_button(
        hwnd,
        "重置登录密码与解锁密码",
        BS_DEFPUSHBUTTON,
        ID_SUBMIT,
        (20, 566 - off, 240, 36),
    );
    ui::ctl(
        "BUTTON",
        "取消",
        WS_TABSTOP | BS_PUSHBUTTON,
        0,
        hwnd,
        ID_CANCEL,
        (276, 566 - off, 150, 36),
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
            ID_CODE_LABEL,
            ID_CODE,
            ID_LOGIN_LABEL,
            ID_LOGIN,
            ID_LOGIN2_LABEL,
            ID_LOGIN2,
            ID_VAULT_LABEL,
            ID_VAULT,
            ID_VAULT2_LABEL,
            ID_VAULT2,
            ID_SHOW,
            ID_ERROR,
            ID_SUBMIT,
            ID_CANCEL,
        ],
        font,
    );
    ui::set_focus(s.code);
}

fn on_command(hwnd: HWND, id: usize, code: u16) {
    match id {
        ID_SHOW if code == BN_CLICKED => {
            let s = st(hwnd);
            let reveal = ui::is_checked(s.show);
            let ch = if reveal { None } else { Some(MASK_CHAR) };
            for ctl in [s.code, s.login_pw, s.login_pw2, s.vault_pw, s.vault_pw2] {
                ui::set_password_char(ctl, ch);
            }
        }
        ID_SUBMIT if code == BN_CLICKED => accept(hwnd),
        ID_CANCEL if code == BN_CLICKED => ui::destroy_window(hwnd),
        _ => {}
    }
}

fn accept(hwnd: HWND) {
    let (server, username, code, login_pw, login_pw2, vault_pw, vault_pw2) = {
        let s = st(hwnd);
        (
            if super::online::DEV_LOOPBACK_HTTP { ui::get_text(s.server).trim().to_string() } else { s.server_text.clone() },
            ui::get_text(s.user).trim().to_string(),
            ui::get_secret(s.code),
            ui::get_secret(s.login_pw),
            ui::get_secret(s.login_pw2),
            ui::get_secret(s.vault_pw),
            ui::get_secret(s.vault_pw2),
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
    let Some(normalized_code) = recovery::normalize(&code) else {
        ui::set_text(
            st(hwnd).error,
            "恢复码格式不正确，应为 32 位字符（可含连字符）。",
        );
        return;
    };
    if let Err(message) = main_ui::validate_new_password("新登录密码", &login_pw, &login_pw2) {
        ui::set_text(st(hwnd).error, &message);
        return;
    }
    if let Err(message) =
        main_ui::validate_new_password("新密码库解锁密码", &vault_pw, &vault_pw2)
    {
        ui::set_text(st(hwnd).error, &message);
        return;
    }
    st(hwnd).result = Some(OnlineRecoveryReset {
        server,
        username,
        recovery_code: normalized_code,
        new_login_password: login_pw,
        new_vault_password: vault_pw,
    });
    ui::destroy_window(hwnd);
}
