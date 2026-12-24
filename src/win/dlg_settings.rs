//! 设置对话框(含修改登录密码与重新生成恢复码)。

use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::DefWindowProcW;

use super::app;
use super::tokens::*;
use super::{dialog, dlg_recovery, dpapi, hello, sys::*, ui::{self, ctl, label}};

const CLASS: &str = "PnbDlgSettings";
const CLASS_SECURITY: &str = "PnbDlgSecurity";

// 避开框架保留的 IDOK=1 / IDCANCEL=2,否则回车发出的 IDOK 会误触勾选联动。
const ID_QUICK: usize = 23;
const ID_HELLO: usize = 3;
const ID_IDLE_LABEL: usize = 5;
const ID_IDLE: usize = 6;
const ID_CLIP_LABEL: usize = 7;
const ID_CLIP: usize = 8;
const ID_BIN_LABEL: usize = 9;
const ID_BIN: usize = 10;
const ID_PATH: usize = 19;
const ID_ERROR: usize = 20;
const ID_SAVE: usize = 21;
const ID_CANCEL: usize = 22;
const ID_LOGGING: usize = 24;
const ID_SECURITY: usize = 105;
const ID_SECTION_1: usize = 100;
const ID_SECTION_2: usize = 101;
const ID_SECTION_3: usize = 102;
const ID_SECTION_4: usize = 103;

// 二级对话框「登录密码与恢复码」的控件 id(同样避开 IDOK=1 / IDCANCEL=2)。
const S_SECTION_PW: usize = 101;
const S_CUR_PW_LABEL: usize = 102;
const S_CUR_PW: usize = 103;
const S_NEW_PW_LABEL: usize = 104;
const S_NEW_PW: usize = 105;
const S_CONFIRM_PW_LABEL: usize = 106;
const S_CONFIRM_PW: usize = 107;
const S_CHANGE_PW: usize = 108;
const S_SECTION_RECOVERY: usize = 109;
const S_RECOVERY_NOTE: usize = 110;
const S_REGEN: usize = 111;
const S_STATUS: usize = 112;
const S_CLOSE: usize = 113;

const IDLE_LABELS: [&str; 6] = [
    "跟随系统屏保",
    "不自动锁定",
    "空闲 5 分钟",
    "空闲 15 分钟",
    "空闲 30 分钟",
    "空闲 60 分钟",
];
const IDLE_VALUES: [i32; 6] = [0, -1, 5, 15, 30, 60];

const CLIP_LABELS: [&str; 5] = ["不自动清空", "10 秒", "20 秒", "30 秒", "60 秒"];
const CLIP_VALUES: [u32; 5] = [0, 10, 20, 30, 60];

const BIN_LABELS: [&str; 4] = ["永久保留", "7 天", "30 天", "90 天"];
const BIN_VALUES: [i64; 4] = [0, 7, 30, 90];

struct SettingsState {
    quick: HWND,
    hello: HWND,
    idle: HWND,
    clipboard: HWND,
    bin: HWND,
    logging: HWND,
    error: HWND,
}

struct SecurityState {
    current_pw: HWND,
    new_pw: HWND,
    confirm_pw: HWND,
    status: HWND,
}

pub fn show(owner: HWND) {
    let state = Box::new(SettingsState {
        quick: HWND::default(),
        hello: HWND::default(),
        idle: HWND::default(),
        clipboard: HWND::default(),
        bin: HWND::default(),
        logging: HWND::default(),
        error: HWND::default(),
    });
    let _ = dialog::open(
        CLASS,
        &format!("设置 — {}", super::app_title()),
        owner,
        wnd_proc,
        state,
        380,
        562,
    );
}

/// 打开二级对话框:登录密码与恢复码。
fn show_security(owner: HWND) {
    let state = Box::new(SecurityState {
        current_pw: HWND::default(),
        new_pw: HWND::default(),
        confirm_pw: HWND::default(),
        status: HWND::default(),
    });
    let _ = dialog::open(
        CLASS_SECURITY,
        "登录密码与恢复码",
        owner,
        security_proc,
        state,
        380,
        512,
    );
}

fn st_security(hwnd: HWND) -> &'static mut SecurityState {
    unsafe { ui::state_ref::<SecurityState>(hwnd) }
}

fn st(hwnd: HWND) -> &'static mut SettingsState {
    unsafe { ui::state_ref::<SettingsState>(hwnd) }
}

/// 路径标签放不下时的缩略:只保留末尾,前面用省略号。
fn short_path(path: &str) -> String {
    const MAX_CHARS: usize = 20;
    let count = path.chars().count();
    if count <= MAX_CHARS {
        return path.to_string();
    }
    let tail: String = path.chars().skip(count - (MAX_CHARS - 1)).collect();
    format!("…{tail}")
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
    unsafe { ui::attach_state::<SettingsState>(hwnd, lparam) };
    let s = st(hwnd);
    let settings = app::state().settings.clone();

    label(hwnd, "解锁与安全", ID_SECTION_1, (MARGIN, 20, 200, SECTION_TITLE_H));
    s.quick = ctl("BUTTON", "记住解锁状态，系统锁定后失效", WS_TABSTOP | BS_AUTOCHECKBOX, 0, hwnd, ID_QUICK, (MARGIN, 50, 340, CHECK_H));
    s.hello = ctl(
        "BUTTON",
        "使用 Windows Hello 验证",
        WS_TABSTOP | BS_AUTOCHECKBOX,
        0,
        hwnd,
        ID_HELLO,
        (MARGIN + 20, 80, 300, CHECK_H),
    );
    // 启动时已在后台测过;设备不支持时选项直接置灰(不再单独铺一行说明)。
    let available = hello::availability().unwrap_or(false);
    if !available {
        ui::enable(s.hello, false);
    }

    label(hwnd, "自动锁定", ID_SECTION_2, (MARGIN, 116, 200, SECTION_TITLE_H));
    label(hwnd, "空闲多久后自动锁定密码本", ID_IDLE_LABEL, (MARGIN, 142, 300, LABEL_H));
    s.idle = ctl("COMBOBOX", "", WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST, 0, hwnd, ID_IDLE, (MARGIN, 164, 340, COMBO_DROP_H));
    fill_combo(s.idle, &IDLE_LABELS, &IDLE_VALUES, settings.idle_lock_minutes, 0);

    label(hwnd, "剪贴板", ID_SECTION_3, (MARGIN, 194, 200, SECTION_TITLE_H));
    label(hwnd, "复制密码后自动清空剪贴板", ID_CLIP_LABEL, (MARGIN, 220, 300, LABEL_H));
    s.clipboard = ctl("COMBOBOX", "", WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST, 0, hwnd, ID_CLIP, (MARGIN, 242, 340, COMBO_DROP_H));
    fill_combo(s.clipboard, &CLIP_LABELS, &CLIP_VALUES, settings.clipboard_clear_seconds, 2);

    label(hwnd, "回收站", ID_SECTION_4, (MARGIN, 272, 200, SECTION_TITLE_H));
    label(hwnd, "回收站条目保留时长", ID_BIN_LABEL, (MARGIN, 298, 340, LABEL_H));
    s.bin = ctl("COMBOBOX", "", WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST, 0, hwnd, ID_BIN, (MARGIN, 320, 340, COMBO_DROP_H));
    fill_combo(s.bin, &BIN_LABELS, &BIN_VALUES, settings.bin_retention_days, 2);

    // 日志开关与二级对话框按钮共用一行:保持整个设置窗不超过 562(1080p@175% 可完整放下)。
    s.logging = ctl(
        "BUTTON",
        "记录运行日志",
        WS_TABSTOP | BS_AUTOCHECKBOX,
        0,
        hwnd,
        ID_LOGGING,
        (MARGIN, 366, 140, CHECK_H),
    );
    ctl(
        "BUTTON",
        "登录密码与恢复码…",
        WS_TABSTOP | BS_PUSHBUTTON,
        0,
        hwnd,
        ID_SECURITY,
        (168, 360, 192, BUTTON_H),
    );

    label(
        hwnd,
        &format!("密码本文件：{}", short_path(&crate::paths::vault_display_path())),
        ID_PATH,
        (MARGIN, 412, 340, LABEL_H),
    );

    s.error = label(hwnd, "", ID_ERROR, (MARGIN, 438, 340, 36));
    ui::accent_button(hwnd, "保存", BS_DEFPUSHBUTTON, ID_SAVE, (152, 486, BUTTON_W, BUTTON_H));
    ctl("BUTTON", "取消", WS_TABSTOP | BS_PUSHBUTTON, 0, hwnd, ID_CANCEL, (260, 486, BUTTON_W, BUTTON_H));

    ui::set_checked(s.quick, settings.quick_unlock_enabled);
    ui::set_checked(s.logging, settings.logging_enabled);
    // 忠实显示库里的值:设备不支持 Hello 时只置灰、不改勾选状态 ——
    // 显示成未勾选会让「保存其它设置」把库里的 require_windows_hello 静默清掉。
    ui::set_checked(s.hello, settings.require_windows_hello);

    let font = app::state().font;
    ui::apply_font_to(
        hwnd,
        &[
            ID_QUICK, ID_HELLO, ID_IDLE_LABEL, ID_IDLE, ID_CLIP_LABEL,
            ID_CLIP, ID_BIN_LABEL, ID_BIN, ID_LOGGING, ID_SECURITY, ID_PATH, ID_ERROR, ID_SAVE,
            ID_CANCEL,
            // 分节标题(必须一起套用字体,否则会比正文小一号)
            ID_SECTION_1, ID_SECTION_2, ID_SECTION_3, ID_SECTION_4,
        ],
        font,
    );

    // 区块标题改用粗体,与正文拉开层级。
    ui::apply_font_to(
        hwnd,
        &[ID_SECTION_1, ID_SECTION_2, ID_SECTION_3, ID_SECTION_4],
        app::state().font_bold,
    );

    on_quick_changed(hwnd);
    show_cache_state(hwnd);
    // on_quick_changed 会重新 st(hwnd),不能复用上面那把引用。
    ui::set_focus(st(hwnd).quick);
}

/// 免密缓存当前是否真的可用。
///
/// 「设置里勾着」不等于「缓存写得进去」:目录被安全策略拒绝、磁盘满、
/// 账户配置异常都会让写入失败。用户勾了却永远不生效、界面还一声不吭,
/// 是在骗人 —— 打开设置时就把实情摆出来。
fn show_cache_state(hwnd: HWND) {
    if !app::state().settings.quick_unlock_enabled {
        return;
    }
    let Some((id, generation, _)) = app::state().vault.quick_unlock_material() else {
        return;
    };
    if dpapi::load(id, generation).is_none() {
        ui::set_text(
            st(hwnd).error,
            "免密缓存不可用，下次启动仍需输入登录密码（点「保存」重试）。",
        );
    }
}

fn on_command(hwnd: HWND, id: usize, code: u16) {
    match id {
        ID_QUICK if code == BN_CLICKED => on_quick_changed(hwnd),
        ID_SAVE if code == BN_CLICKED => save(hwnd),
        ID_CANCEL if code == BN_CLICKED => ui::destroy_window(hwnd),
        ID_SECURITY if code == BN_CLICKED => show_security(hwnd),
        _ => {}
    }
}

fn on_quick_changed(hwnd: HWND) {
    let s = st(hwnd);
    let enabled = ui::is_checked(s.quick);
    // 「记住解锁状态」没勾、或设备不支持 Hello 时,验证选项都不可用。
    // 只置灰、绝不改勾选状态:否则打开设置或取消再勾回「记住解锁状态」时,
    // 会把库里原本的 require_windows_hello 静默清掉(保存其它设置时一起写回)。
    let available = hello::availability().unwrap_or(false);
    ui::enable(s.hello, enabled && available);
}

/// 填充下拉框并按值选中(表里找不到当前值时退回 `fallback` 下标)。
fn fill_combo<T: PartialEq + Copy>(
    combo: HWND,
    labels: &[&str],
    values: &[T],
    current: T,
    fallback: usize,
) {
    for text in labels {
        ui::combo_add(combo, text);
    }
    let index = values.iter().position(|v| *v == current).unwrap_or(fallback);
    ui::combo_set_index(combo, index as i32);
}

fn save(hwnd: HWND) {
    let s = st(hwnd);
    let idle_index = ui::combo_index(s.idle).max(0) as usize;
    let clip_index = ui::combo_index(s.clipboard).max(0) as usize;
    let bin_index = ui::combo_index(s.bin).max(0) as usize;

    let updated = crate::model::Settings {
        quick_unlock_enabled: ui::is_checked(s.quick),
        require_windows_hello: ui::is_checked(s.hello),
        idle_lock_minutes: IDLE_VALUES.get(idle_index).copied().unwrap_or(0),
        clipboard_clear_seconds: CLIP_VALUES.get(clip_index).copied().unwrap_or(20),
        bin_retention_days: BIN_VALUES.get(bin_index).copied().unwrap_or(30),
        favorites_only: app::state().settings.favorites_only,
        logging_enabled: ui::is_checked(s.logging),
        column_widths: app::state().settings.column_widths.clone(),
    };

    // 设置加密写回库里(磁盘上不会出现额外的配置文件)。
    let result = app::state().vault.update_settings(updated.clone());
    // update_settings 是「先改内存再落盘」:写盘失败时库内存里已经是新值。
    // 运行时设置必须跟着同步(只有尚未解锁的 Locked 才会连内存都没改),
    // 否则本次会话行为、设置窗口显示与内存/之后落盘的值会三头不一致。
    // Locked:连内存都没改到;ReadOnly(在线镜像):本地设置写路径整体不可用。
    // 这两种都不能当成「已改内存、仅落盘失败」——否则会把 ReadOnly 当成成功,
    // 覆盖 app::state().settings 甚至 dpapi::clear() 删掉本地免密缓存。
    let settings_applied = !matches!(
        result,
        Err(crate::error::VaultError::Locked) | Err(crate::error::VaultError::ReadOnly)
    );
    if settings_applied {
        app::state().settings = updated.clone();
    }
    // 让免密缓存的「是否允许 / 是否要求 Hello」立即生效。
    // 即使库文件落盘失败(settings_applied == true),内存状态已经生效,
    // 这里也必须同步更新或清除 quickunlock.dat,避免用户关闭免密或开启 Hello
    // 后退出程序,下次启动仍被旧缓存无验证放行。
    let mut cache_error = None;
    if settings_applied {
        if updated.quick_unlock_enabled {
            if let Some((id, generation, dek)) = app::state().vault.quick_unlock_material()
                && let Err(e) = dpapi::store(id, generation, &dek, updated.require_windows_hello)
            {
                cache_error = Some(e);
            }
        } else {
            dpapi::clear();
        }
    }

    if let Err(e) = result {
        // 写盘失败时设置已改在内存里,只是没进文件 —— 这里也要如实说明。
        // 仅同步运行时日志开关,不改注册表启动引导项(磁盘上的库仍保持旧值)。
        if settings_applied {
            let prev = crate::logging::enabled();
            if updated.logging_enabled {
                crate::logging::set_enabled(true);
                crate::logging::error(format!("保存设置失败：{e}"));
            } else {
                crate::logging::set_enabled(prev);
                crate::logging::error(format!("保存设置失败：{e}"));
                crate::logging::set_enabled(false);
            }
        } else {
            crate::logging::error(format!("保存设置失败：{e}"));
        }
        let mut message = super::main_ui::save_failure_inline(&e);
        if let Some(ce) = cache_error {
            message.push_str(&format!("；且免密缓存更新失败：{ce}"));
        }
        ui::set_text(st(hwnd).error, &message);
        return;
    }

    if settings_applied {
        super::diag::apply_enabled(updated.logging_enabled);
    }

    if let Some(e) = cache_error {
        crate::logging::warn(format!("设置已保存，但免密缓存写入失败：{e}"));
        ui::set_text(
            st(hwnd).error,
            &format!("设置已保存，但免密缓存写入失败，下次仍需输入登录密码：{e}"),
        );
        return;
    }

    crate::logging::info("设置已保存");
    ui::destroy_window(hwnd);
}

/// 按当前设置重写一次免密缓存;失败返回原因,成功或未启用返回 `None`。
fn refresh_cache() -> Option<String> {
    if !app::state().settings.quick_unlock_enabled {
        return None;
    }
    let (id, generation, dek) = app::state().vault.quick_unlock_material()?;
    let require_hello = app::state().settings.require_windows_hello;
    let err = dpapi::store(id, generation, &dek, require_hello).err();
    if err.is_some() {
        // 重写新代数缓存失败时清掉旧代数残留。
        dpapi::clear();
    }
    err
}

// ============ 二级对话框:登录密码与恢复码 ============

unsafe extern "system" fn security_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_CREATE => {
            on_security_create(hwnd, lparam);
            LRESULT(0)
        }
        WM_CTLCOLORSTATIC => LRESULT(ui::static_label_reply(wparam.0)),
        WM_COMMAND => {
            let (id, code) = dialog::command_params(wparam);
            on_security_command(hwnd, id, code);
            LRESULT(0)
        }
        WM_CLOSE => {
            ui::destroy_window(hwnd);
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

fn on_security_create(hwnd: HWND, lparam: LPARAM) {
    unsafe { ui::attach_state::<SecurityState>(hwnd, lparam) };
    let s = st_security(hwnd);

    label(hwnd, "修改登录密码", S_SECTION_PW, (MARGIN, 20, 200, SECTION_TITLE_H));
    label(hwnd, "当前登录密码", S_CUR_PW_LABEL, (MARGIN, 50, 200, LABEL_H));
    s.current_pw = ctl(
        "EDIT",
        "",
        WS_BORDER | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
        WS_EX_CLIENTEDGE,
        hwnd,
        S_CUR_PW,
        (MARGIN, 72, 340, FIELD_H),
    );
    label(hwnd, "新的登录密码", S_NEW_PW_LABEL, (MARGIN, 110, 200, LABEL_H));
    s.new_pw = ctl(
        "EDIT",
        "",
        WS_BORDER | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
        WS_EX_CLIENTEDGE,
        hwnd,
        S_NEW_PW,
        (MARGIN, 132, 340, FIELD_H),
    );
    label(hwnd, "确认新的登录密码", S_CONFIRM_PW_LABEL, (MARGIN, 170, 200, LABEL_H));
    s.confirm_pw = ctl(
        "EDIT",
        "",
        WS_BORDER | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL,
        WS_EX_CLIENTEDGE,
        hwnd,
        S_CONFIRM_PW,
        (MARGIN, 192, 340, FIELD_H),
    );
    for field in [s.current_pw, s.new_pw, s.confirm_pw] {
        ui::set_password_char(field, Some(MASK_CHAR));
        ui::block_sensitive_copy(field);
        ui::disable_ime(field);
    }
    ctl("BUTTON", "修改登录密码", WS_TABSTOP | BS_PUSHBUTTON, 0, hwnd, S_CHANGE_PW, (MARGIN, 232, 140, BUTTON_H));

    label(hwnd, "恢复码", S_SECTION_RECOVERY, (MARGIN, 288, 200, SECTION_TITLE_H));
    label(hwnd, "重新生成后，旧的恢复码将立即失效。", S_RECOVERY_NOTE, (MARGIN, 314, 340, LABEL_H));
    ctl("BUTTON", "重新生成恢复码", WS_TABSTOP | BS_PUSHBUTTON, 0, hwnd, S_REGEN, (MARGIN, 340, 160, BUTTON_H));

    s.status = label(hwnd, "", S_STATUS, (MARGIN, 390, 340, 36));
    ctl("BUTTON", "关闭", WS_TABSTOP | BS_DEFPUSHBUTTON, 0, hwnd, S_CLOSE, (260, 436, BUTTON_W, BUTTON_H));

    let font = app::state().font;
    ui::apply_font_to(
        hwnd,
        &[
            S_SECTION_PW, S_CUR_PW_LABEL, S_CUR_PW, S_NEW_PW_LABEL, S_NEW_PW, S_CONFIRM_PW_LABEL,
            S_CONFIRM_PW, S_CHANGE_PW, S_SECTION_RECOVERY, S_RECOVERY_NOTE, S_REGEN, S_STATUS,
            S_CLOSE,
        ],
        font,
    );
    ui::apply_font_to(hwnd, &[S_SECTION_PW, S_SECTION_RECOVERY], app::state().font_bold);
    ui::set_focus(st_security(hwnd).current_pw);
}

fn on_security_command(hwnd: HWND, id: usize, code: u16) {
    if code != BN_CLICKED {
        return;
    }
    match id {
        S_CHANGE_PW => change_password(hwnd),
        S_REGEN => regenerate_recovery(hwnd),
        S_CLOSE => ui::destroy_window(hwnd),
        _ => {}
    }
}

fn change_password(hwnd: HWND) {
    let s = st_security(hwnd);
    let current = ui::get_secret(s.current_pw);
    let new = ui::get_secret(s.new_pw);
    let confirm = ui::get_secret(s.confirm_pw);

    if current.is_empty() {
        ui::set_text(s.status, "请输入当前登录密码。");
        return;
    }
    if let Err(message) = super::main_ui::validate_new_password("新的登录密码", &new, &confirm) {
        ui::set_text(s.status, &message);
        return;
    }

    ui::set_text(s.status, "正在修改…");
    ui::redraw_all(hwnd);

    match app::state().vault.change_master_password(&current, &new) {
        Ok(()) => {
            // 改密会让旧缓存作废,这里用新密钥重写一份;写失败也要说。
            let cache_warning = refresh_cache();
            let s = st_security(hwnd);
            ui::set_text(s.current_pw, "");
            ui::set_text(s.new_pw, "");
            ui::set_text(s.confirm_pw, "");
            ui::set_text(s.status, "登录密码已修改。");
            crate::logging::info("登录密码已修改");

            let message = match cache_warning {
                Some(e) => format!("登录密码已修改。\n\n但免密缓存写入失败，下次仍需输入登录密码：{e}"),
                None => "登录密码已修改。".to_string(),
            };
            ui::info(hwnd, &message, "修改登录密码完成");
        }
        Err(e) => {
            crate::logging::warn(format!("修改登录密码失败：{e}"));
            ui::set_text(st_security(hwnd).status, &e.to_string());
        }
    }
}

fn regenerate_recovery(hwnd: HWND) {
    let confirmed = ui::confirm(
        hwnd,
        "重新生成后，旧的恢复码将立即失效。确定继续吗？",
        "重新生成恢复码",
    );
    if !dialog::still_open(hwnd) {
        return;
    }
    if !confirmed {
        return;
    }

    match app::state().vault.regenerate_recovery_code() {
        Ok(code) => {
            let cache_warning = refresh_cache();
            let status = match cache_warning {
                Some(e) => format!("恢复码已更新，但免密缓存写入失败：{e}"),
                None => String::new(),
            };
            ui::set_text(st_security(hwnd).status, &status);
            crate::logging::info("恢复码已重新生成");
            let _ = dlg_recovery::show_code(hwnd, &code, false);
        }
        Err(e) => {
            crate::logging::warn(format!("重新生成恢复码失败：{e}"));
            ui::set_text(st_security(hwnd).status, &format!("生成失败：{e}"));
        }
    }
}
