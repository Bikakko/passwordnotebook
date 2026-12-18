//! 模态对话框框架。

use std::cell::RefCell;
use std::ffi::c_void;
use std::sync::atomic::{AtomicU32, Ordering};

use windows::core::BOOL;
use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::Input::KeyboardAndMouse::{GetFocus, IsWindowEnabled};
use windows::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, EnumChildWindows, GetDlgCtrlID, GetMessageW, GetWindowLongPtrW, IsChild,
    IsDialogMessageW, IsWindow, IsWindowVisible, MSG, PostQuitMessage, SendMessageW,
    TranslateMessage, WINDOW_LONG_PTR_INDEX,
};

use super::sys::*;
use super::ui::{self, WndProc};

thread_local! {
    /// 当前打开的模态对话框(可能嵌套,后进先出)。
    static MODAL_WINDOWS: RefCell<Vec<HWND>> = const { RefCell::new(Vec::new()) };
}

/// 当前打开的模态对话框层数。对话框可以嵌套(如编辑条目里再开密码生成器),
/// 所以用计数而非布尔。
static MODAL_DEPTH: AtomicU32 = AtomicU32::new(0);

/// 是否有模态对话框正开着。
///
/// 空闲自动锁定据此让路:对话框开着时把库锁掉,对话框还在、随后的保存必然
/// 失败,用户填了一半的内容就白填了。
pub fn is_modal_open() -> bool {
    MODAL_DEPTH.load(Ordering::Relaxed) > 0
}

/// 立即销毁所有打开的模态对话框(锁屏/会话锁定时用,防止锁定被对话框绕开)。
///
/// 返回是否确实有关闭过窗口。嵌套对话框按登记顺序销毁即可:销毁父窗口会
/// 连带销毁其拥有的子窗口,各自的 `run_modal` 循环检测到窗口已不存在后退出。
pub fn close_all() -> bool {
    let windows: Vec<HWND> = MODAL_WINDOWS.with(|list| list.borrow_mut().drain(..).collect());
    let mut closed = false;
    for hwnd in windows {
        if unsafe { IsWindow(Some(hwnd)).as_bool() } {
            ui::destroy_window(hwnd);
            closed = true;
        }
    }
    closed
}

/// 模态对话框在某次可能泵消息的调用(MessageBox / 文件对话框 / 嵌套模态)返回后
/// 是否还应继续执行。
///
/// 锁屏会经 `close_all` 把模态窗口连同其状态一起销毁,而调用栈此时还卡在系统
/// 模态循环里;返回后必须重新确认窗口仍存在、且密码本仍处于解锁状态,否则
/// `st(hwnd)` 会取到已被销毁窗口的空状态指针。
pub fn still_open(hwnd: HWND) -> bool {
    ui::is_window_alive(hwnd) && super::app::state().vault.is_unlocked()
}

/// 解码 `WM_COMMAND` 的 wparam:(控件 id, 通知码)。
///
/// 各对话框的窗口过程都按这个约定分派,统一在这里解开,免得每处都写
/// 一遍低位/高位的位运算(顺带消掉一批 `as usize` 噪音)。
pub fn command_params(wparam: WPARAM) -> (usize, u16) {
    (wparam.0 & 0xFFFF, ((wparam.0 >> 16) & 0xFFFF) as u16)
}

/// 运行对话框自己的消息循环,直到该窗口被销毁。
///
/// 自带回车处理:这些自定义窗口类不归对话框管理器管,`IsDialogMessageW`
/// 找不到默认按钮;这里自己找到 `BS_DEFPUSHBUTTON` 并投递点击。
pub fn run_modal(hwnd: HWND) {
    run_modal_with(hwnd, |msg| default_enter(hwnd, msg));
}

/// 找到对话框里可见且启用的默认按钮并触发它。
fn default_enter(hwnd: HWND, msg: &MSG) -> bool {
    if msg.message != WM_KEYDOWN || msg.wParam.0 as u32 != VK_RETURN {
        return false;
    }

    let focus = unsafe { GetFocus() };
    // 焦点必须属于本对话框:否则回车会点中别的窗口(例如被禁用的属主)上的按钮。
    if !focus.is_invalid() && unsafe { IsChild(hwnd, focus) }.as_bool() {
        let style = unsafe { GetWindowLongPtrW(focus, WINDOW_LONG_PTR_INDEX(GWL_STYLE)) } as u32;
        // 只有**推送按钮**才吃掉回车(Win32 惯例)。复选框/单选框/分组框同样是
        // Button 类,但回车点它们只是翻转勾选,会让「回车确认」永远按不到默认按钮
        // —— 恢复码弹窗的初始焦点就在「我已妥善保存」复选框上,回车只会反复勾选。
        if ui::is_button(focus)
            && matches!(style & BS_TYPEMASK, BS_PUSHBUTTON | BS_DEFPUSHBUTTON)
            && unsafe { IsWindowEnabled(focus) }.as_bool()
        {
            ui::send_msg(focus, BM_CLICK, 0, 0);
            return true;
        }
        // 多行编辑框(备注)里回车留给控件自行换行,不触发默认按钮。
        if style & ES_MULTILINE != 0 && style & ES_WANTRETURN != 0 {
            return false;
        }
    }

    let mut target = HWND::default();
    unsafe {
        let _ = EnumChildWindows(
            Some(hwnd),
            Some(find_default_button),
            LPARAM(&mut target as *mut HWND as isize),
        );
    }
    if target.is_invalid() {
        return false;
    }
    let id = unsafe { GetDlgCtrlID(target) };
    if id <= 0 {
        return false;
    }
    unsafe {
        SendMessageW(
            hwnd,
            WM_COMMAND,
            Some(WPARAM(id as usize)),
            Some(LPARAM(target.0 as isize)),
        );
    }
    true
}

unsafe extern "system" fn find_default_button(child: HWND, lparam: LPARAM) -> BOOL {
    let target = unsafe { &mut *(lparam.0 as *mut HWND) };
    if target.is_invalid()
        && unsafe { IsWindowVisible(child).as_bool() }
        && unsafe { IsWindowEnabled(child).as_bool() }
    {
        let style = unsafe { GetWindowLongPtrW(child, WINDOW_LONG_PTR_INDEX(GWL_STYLE)) } as u32;
        if style & BS_TYPEMASK == BS_DEFPUSHBUTTON {
            *target = child;
            return BOOL(0);
        }
    }
    BOOL(1)
}

/// 同上,但每条消息先交给 `intercept` 看一眼;它返回 true 表示已处理、不再派发。
///
/// 主窗口用它接住回车:这些自定义窗口类不归对话框管理器管,`IsDialogMessageW`
/// 的「回车触发默认按钮」对它们不生效(详见 `main_ui::intercept_key`)。
pub fn run_modal_with(hwnd: HWND, mut intercept: impl FnMut(&MSG) -> bool) {
    let mut msg = MSG::default();
    while unsafe { IsWindow(Some(hwnd)).as_bool() } {
        let result = unsafe { GetMessageW(&mut msg, None, 0, 0) };
        if result.0 <= 0 {
            // 收到 WM_QUIT 或 GetMessageW 出错时必须先销毁窗口,否则外层
            // `dialog::open` 紧接着 `Box::from_raw(ptr)` 会让存活窗口持有悬垂指针。
            if unsafe { IsWindow(Some(hwnd)).as_bool() } {
                ui::destroy_window(hwnd);
            }
            // WM_QUIT 要重新投递给外层消息循环,避免被嵌套模态吞掉。
            if result.0 == 0 {
                unsafe {
                    PostQuitMessage(msg.wParam.0 as i32);
                }
            }
            break;
        }
        if intercept(&msg) {
            continue;
        }
        unsafe {
            // IsDialogMessageW 负责 Tab 切换焦点、回车触发默认按钮。
            if !IsDialogMessageW(hwnd, &msg).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
}

/// 相对所有者窗口居中的左上角坐标。
///
/// 弹窗比所有者还大时也按「中心对中心」摆放:曾经把负偏移截断成 0,结果退化成
/// 贴所有者左上角 —— 从详情弹窗里打开编辑器(编辑器 800 宽,比详情弹窗的 600
/// 宽还大)时看起来就是「位置偏移」。结果还会**夹进显示器工作区**:至少保证
/// 标题栏与尽可能多的内容留在屏幕内。
pub fn centered_position(owner: HWND, w: i32, h: i32) -> (i32, i32) {
    if owner.is_invalid() {
        return (0, 0);
    }
    let (ox, oy, ow, oh) = ui::window_rect(owner);
    let (x, y) = (ox + (ow - w) / 2, oy + (oh - h) / 2);

    let Some((left, top, right, bottom)) = ui::work_area(owner) else {
        return (x, y);
    };
    (
        x.clamp(left, (right - w).max(left)),
        y.clamp(top, (bottom - h).max(top)),
    )
}

/// 打开一个模态对话框,返回其状态(窗口销毁后归还所有权)。
pub fn open<T>(
    class: &str,
    title: &str,
    owner: HWND,
    proc: WndProc,
    state: Box<T>,
    width: i32,
    height: i32,
) -> Box<T> {
    let _ = ui::register_class(class, proc);

    let w = ui::scale(width);
    let h = ui::scale(height);
    let (x, y) = centered_position(owner, w, h);

    let ptr = Box::into_raw(state);
    let hwnd = ui::create_window_with_param(
        class,
        title,
        DIALOG_WINDOW | WS_CLIPCHILDREN,
        WS_EX_DLGMODALFRAME | WS_EX_CONTROLPARENT,
        owner,
        0,
        x,
        y,
        w,
        h,
        ptr as *const c_void,
    );

    if hwnd.is_invalid() {
        return unsafe { Box::from_raw(ptr) };
    }

    // 动作类控件(推送按钮、分类页签)统一加粗;WM_CREATE 里套的是正文字体,这里盖过。
    // 自检的模态探针会在 AppState 建立之前打开对话框,这时还没有字体可套。
    if super::app::is_ready() {
        ui::apply_bold_actions(hwnd, super::app::state().font_bold);
    }

    if !owner.is_invalid() {
        ui::enable(owner, false);
    }

    ui::show_window(hwnd, SW_SHOW);
    ui::update_window(hwnd);

    MODAL_WINDOWS.with(|list| list.borrow_mut().push(hwnd));
    MODAL_DEPTH.fetch_add(1, Ordering::Relaxed);
    run_modal(hwnd);
    MODAL_WINDOWS.with(|list| list.borrow_mut().retain(|w| *w != hwnd));
    MODAL_DEPTH.fetch_sub(1, Ordering::Relaxed);

    if !owner.is_invalid() && unsafe { IsWindow(Some(owner)).as_bool() } {
        ui::enable(owner, true);
        ui::set_foreground(owner);
        if super::app::is_ready() {
            super::main_ui::restore_focus_after_modal(owner);
        }
    }

    unsafe { Box::from_raw(ptr) }
}
