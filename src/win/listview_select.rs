//! 列表视图的多选与拖拽框选子类。
//!
//! 原因:`SysListView32` 在 `LVS_REPORT | LVS_EX_FULLROWSELECT` 模式下,
//! 原生框选只在「空白区域」按下拖拽时触发;一旦指针落在任意行上(包括行右侧
//! 空白像素),控件会进入内部拖拽模态循环而不是拉出复选框。列表铺满视口时,
//! 几乎没有可拖拽的空白区。
//!
//! 这里通过 `SetWindowSubclass` 接管客户区内的鼠标点击/拖拽/双击与边缘自动
//! 滚动,统一提供:
//! - 普通左键单击:仅选中该行(点空白处清空)
//! - `Ctrl+左键` 单击:切换选中态(已选→取消,未选→选中)
//! - `Shift+左键` 单击:选中锚点到当前行的连续区间
//! - 左键拖拽(任意位置起手):拉出复选框实时选中相交行
//! - `Ctrl+左键` 拖拽:在按下瞬间的选中快照上做并集追加
//! - `Esc` / 丢失捕获 / 失焦 / 隐藏 / 锁定:安全取消拖拽并释放捕获
//!
//! 并发与重入安全:
//! - 状态仅存在于 GUI 主线程的 `thread_local!` + `Rc<RefCell<SelectState>>` 中;
//! - **不在持有任何 `Ref` / `RefMut` 时调用 `DefSubclassProc`、`SendMessageW` 或
//!   `ReleaseCapture` 等可能同步重入窗口过程的 Win32 API**,彻底消除 Rust aliasing UB。

use std::cell::RefCell;
use std::collections::HashSet;
use std::rc::Rc;

use windows::Win32::Foundation::{COLORREF, HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    AlphaBlend, ClientToScreen, CreateCompatibleBitmap, CreateCompatibleDC, CreatePen,
    CreateSolidBrush, DeleteDC, DeleteObject, FillRect, GetStockObject, InvalidateRect,
    IntersectClipRect, Rectangle, RestoreDC, SaveDC, SelectObject, AC_SRC_OVER, BLENDFUNCTION,
    HDC, HGDIOBJ, NULL_BRUSH, PS_SOLID,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    ReleaseCapture, SetCapture, SetFocus, VK_DOWN, VK_END, VK_ESCAPE, VK_HOME, VK_NEXT, VK_PRIOR,
    VK_SHIFT, VK_SPACE, VK_UP,
};
use windows::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
use windows::Win32::UI::WindowsAndMessaging::{
    GetClientRect, GetCursorPos, GetParent, GetScrollPos, GetSystemMetrics, GetWindowRect,
    KillTimer, SetTimer, SB_HORZ, SM_CXDRAG, SM_CYDRAG,
};

use super::sys::*;
use super::tokens::{ACCENT, LIST_ROW_H};
use super::ui;

const SUBCLASS_ID: usize = 0x504E_4253; // "PNBS"
const TIMER_AUTO_SCROLL: usize = 0x504E_4254;
const AUTO_SCROLL_INTERVAL_MS: u32 = 40;
/// 选框填充透明度(0..=255),约 16%,贴近资源管理器视觉观感。
const MARQUEE_FILL_ALPHA: u8 = 42;

thread_local! {
    static STATES: RefCell<Vec<(usize, Rc<RefCell<SelectState>>)>> = const { RefCell::new(Vec::new()) };
}

struct SelectState {
    anchor_row: Option<i32>,
    pressing: bool,
    dragging: bool,
    finishing: bool,
    ctrl_down: bool,
    shift_down: bool,
    down_client: POINT,
    drag_anchor_content: POINT,
    drag_current_content: POINT,
    snapshot: HashSet<i32>,
    snapshot_focused: i32,
    snapshot_anchor: Option<i32>,
    drag_initialized: bool,
    last_hit_range: Option<(i32, i32)>,
    /// 上一次渲染的选框客户区矩形,用于最小化重绘并清干净旧边框。
    last_painted_rect: Option<RECT>,
    auto_scroll_timer: bool,
    row_height: i32,
    header_height: i32,
    last_count_notified: Option<usize>,
}

impl SelectState {
    fn new() -> Self {
        Self {
            anchor_row: None,
            pressing: false,
            dragging: false,
            finishing: false,
            ctrl_down: false,
            shift_down: false,
            down_client: POINT { x: 0, y: 0 },
            drag_anchor_content: POINT { x: 0, y: 0 },
            drag_current_content: POINT { x: 0, y: 0 },
            snapshot: HashSet::new(),
            snapshot_focused: -1,
            snapshot_anchor: None,
            drag_initialized: false,
            last_hit_range: None,
            last_painted_rect: None,
            auto_scroll_timer: false,
            row_height: 0,
            header_height: 0,
            last_count_notified: None,
        }
    }
}

/// 给 `SysListView32` 安装多选与拖拽框选子类。
pub fn install(list: HWND) {
    if unsafe { SetWindowSubclass(list, Some(subclass_proc), SUBCLASS_ID, 0) }.as_bool() {
        STATES.with(|states| {
            states
                .borrow_mut()
                .push((list.0 as usize, Rc::new(RefCell::new(SelectState::new()))));
        });
    }
}

/// 同步自定义锚点与控件内部 selection mark(供 Shift+单击 / Shift+方向键共用)。
pub fn set_anchor(list: HWND, anchor: Option<i32>) {
    if let Some(rc) = lookup_state(list) {
        rc.borrow_mut().anchor_row = anchor;
    }
    ui::listview_set_selection_mark(list, anchor.unwrap_or(-1));
}

/// 在列表数据刷新后,按恢复出来的焦点行重新同步锚点与控件内部 selection mark。
pub fn sync_anchor(list: HWND, item_count: usize, focused: Option<i32>) {
    let valid_anchor = focused.filter(|&row| row >= 0 && (row as usize) < item_count);
    if let Some(rc) = lookup_state(list) {
        let mut s = rc.borrow_mut();
        s.anchor_row = valid_anchor;
        s.last_count_notified = None;
    }
    ui::listview_set_selection_mark(list, valid_anchor.unwrap_or(-1));
}

/// 取消正在进行的按下/拖拽(锁定、锁屏等路径调用),确保鼠标捕获不卡死。
pub fn cancel_drag(list: HWND) {
    let Some(rc) = lookup_state(list) else {
        return;
    };
    let capturing = {
        let s = rc.borrow();
        s.pressing || s.dragging
    };
    if capturing {
        abort_state(list, &rc, false);
        unsafe {
            let _ = ReleaseCapture();
        }
    }
}

/// 供 `NM_CUSTOMDRAW` 的 `CDDS_POSTPAINT` 查询当前选框矩形与表头高度。
pub fn active_marquee(list: HWND) -> Option<(RECT, i32)> {
    let rc = lookup_state(list)?;
    let (anchor, current, header_h, row_h) = {
        let s = rc.try_borrow().ok()?;
        if !s.dragging {
            return None;
        }
        (
            s.drag_anchor_content,
            s.drag_current_content,
            s.header_height,
            s.row_height,
        )
    };
    let rect = marquee_client_rect(list, anchor, current, header_h, row_h);
    Some((rect, header_h))
}

/// 在 `CDDS_POSTPAINT` 的 `HDC` 上绘制半透明蓝框选矩形(裁剪掉表头区域)。
pub fn paint_marquee(hdc: HDC, rect: &RECT, clip_top: i32) {
    let rc = normalize_rect(rect.left, rect.top, rect.right, rect.bottom);
    if rc.right <= rc.left || rc.bottom <= rc.top {
        return;
    }
    let width = rc.right - rc.left;
    let height = rc.bottom - rc.top;

    unsafe {
        let saved = SaveDC(hdc);
        // 裁剪在表头之下,避免拖出顶部时覆盖列头文字。
        let _ = IntersectClipRect(hdc, 0, clip_top, rc.right + 16, rc.bottom + 16);

        // 1x1 强调色位图通过 AlphaBlend 拉出半透明底色(无锯齿,无 XOR 残影)。
        let mem_dc = CreateCompatibleDC(Some(hdc));
        if !mem_dc.is_invalid() {
            let bmp = CreateCompatibleBitmap(hdc, 1, 1);
            if !bmp.is_invalid() {
                let old_bmp = SelectObject(mem_dc, HGDIOBJ(bmp.0));
                let brush = CreateSolidBrush(COLORREF(ACCENT));
                let pixel = RECT {
                    left: 0,
                    top: 0,
                    right: 1,
                    bottom: 1,
                };
                FillRect(mem_dc, &pixel, brush);
                let _ = DeleteObject(HGDIOBJ(brush.0));

                let blend = BLENDFUNCTION {
                    BlendOp: AC_SRC_OVER as u8,
                    BlendFlags: 0,
                    SourceConstantAlpha: MARQUEE_FILL_ALPHA,
                    AlphaFormat: 0,
                };
                let _ = AlphaBlend(
                    hdc, rc.left, rc.top, width, height, mem_dc, 0, 0, 1, 1, blend,
                );
                SelectObject(mem_dc, old_bmp);
                let _ = DeleteObject(HGDIOBJ(bmp.0));
            }
            let _ = DeleteDC(mem_dc);
        }

        // 1px 主题强调色描边。
        let pen = CreatePen(PS_SOLID, 1, COLORREF(ACCENT));
        let old_pen = SelectObject(hdc, HGDIOBJ(pen.0));
        let old_brush = SelectObject(hdc, GetStockObject(NULL_BRUSH));
        let _ = Rectangle(hdc, rc.left, rc.top, rc.right, rc.bottom);
        SelectObject(hdc, old_brush);
        SelectObject(hdc, old_pen);
        let _ = DeleteObject(HGDIOBJ(pen.0));

        let _ = RestoreDC(hdc, saved);
    }
}

/// 当父窗口在列表获得焦点时拦截到 `Ctrl+A`,全选并同步焦点/锚点与状态栏。
pub fn select_all_and_notify(list: HWND) {
    // 若正在按下/拖拽框选,先干净中止并释放捕获,防止后续鼠标移动/松开覆盖全选。
    cancel_drag(list);
    let count = ui::listview_item_count(list);
    if count == 0 {
        return;
    }
    ui::listview_select_all(list);
    let focused = ui::listview_focused_index(list);
    let anchor = if focused >= 0 && (focused as usize) < count {
        focused
    } else {
        ui::listview_set_focused(list, 0);
        0
    };
    set_anchor(list, Some(anchor));
    notify_selection_changed(list);
}

fn lookup_state(list: HWND) -> Option<Rc<RefCell<SelectState>>> {
    let target = list.0 as usize;
    STATES.with(|states| {
        states
            .borrow()
            .iter()
            .find(|(h, _)| *h == target)
            .map(|(_, rc)| Rc::clone(rc))
    })
}

fn remove_state(list: HWND) -> Option<Rc<RefCell<SelectState>>> {
    let target = list.0 as usize;
    STATES.with(|states| {
        let mut guard = states.borrow_mut();
        let pos = guard.iter().position(|(h, _)| *h == target)?;
        Some(guard.swap_remove(pos).1)
    })
}

unsafe extern "system" fn subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    _id: usize,
    _data: usize,
) -> LRESULT {
    let Some(rc) = lookup_state(hwnd) else {
        return unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) };
    };

    match msg {
        WM_LBUTTONDOWN => {
            let pt = point_from_lparam(lparam);
            let header_h = measure_header_height(hwnd);
            if pt.y < header_h {
                return unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) };
            }
            // 若上次捕获异常残留,先干净复位。
            let stale = {
                let s = rc.borrow();
                s.pressing || s.dragging
            };
            if stale {
                abort_state(hwnd, &rc, false);
            }

            let row_h = measure_row_height(hwnd);
            let content_pt = client_to_content(hwnd, header_h, row_h, pt);
            let snapshot: HashSet<i32> = ui::listview_selected_indices(hwnd).into_iter().collect();
            let snapshot_focused = ui::listview_focused_index(hwnd);
            {
                let mut s = rc.borrow_mut();
                s.header_height = header_h;
                s.row_height = row_h;
                s.pressing = true;
                s.dragging = false;
                s.finishing = false;
                s.ctrl_down = (wparam.0 & MK_CONTROL_FLAG) != 0;
                s.shift_down = (wparam.0 & MK_SHIFT_FLAG) != 0;
                s.down_client = pt;
                s.drag_anchor_content = content_pt;
                s.drag_current_content = content_pt;
                s.snapshot = snapshot;
                s.snapshot_focused = snapshot_focused;
                s.snapshot_anchor = s.anchor_row;
                s.drag_initialized = false;
                s.last_hit_range = None;
                s.last_painted_rect = None;
                s.last_count_notified = None;
            }

            unsafe {
                let _ = SetFocus(Some(hwnd));
                SetCapture(hwnd);
            }
            LRESULT(0)
        }
        WM_MOUSEMOVE => {
            let (pressing, dragging, down_client) = {
                let s = rc.borrow();
                (s.pressing, s.dragging, s.down_client)
            };
            if !pressing {
                return unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) };
            }
            let pt = point_from_lparam(lparam);
            if !dragging {
                let threshold_x = unsafe { GetSystemMetrics(SM_CXDRAG) }.max(4);
                let threshold_y = unsafe { GetSystemMetrics(SM_CYDRAG) }.max(4);
                if (pt.x - down_client.x).abs() < threshold_x
                    && (pt.y - down_client.y).abs() < threshold_y
                {
                    return LRESULT(0);
                }
                rc.borrow_mut().dragging = true;
            }
            update_drag(hwnd, &rc, pt);
            update_auto_scroll_timer(hwnd, &rc, pt);
            LRESULT(0)
        }
        WM_TIMER if wparam.0 == TIMER_AUTO_SCROLL => {
            let (dragging, header_h, row_h) = {
                let s = rc.borrow();
                (s.dragging, s.header_height, s.row_height.max(1))
            };
            if !dragging {
                stop_auto_scroll(hwnd, &rc);
                return LRESULT(0);
            }
            let pt = cursor_client(hwnd);
            let client_h = client_rect(hwnd).bottom;
            let dy = if pt.y < header_h {
                -row_h
            } else if pt.y > client_h {
                row_h
            } else {
                stop_auto_scroll(hwnd, &rc);
                return LRESULT(0);
            };
            let before_top = ui::listview_top_index(hwnd);
            ui::listview_scroll_by(hwnd, 0, dy);
            let after_top = ui::listview_top_index(hwnd);
            update_drag(hwnd, &rc, pt);
            if after_top != before_top {
                invalidate_body(hwnd, header_h);
            }
            LRESULT(0)
        }
        WM_LBUTTONUP => {
            let (pressing, was_dragging, down_client, ctrl, shift, old_rect, last_range, anchor_y, current_y) = {
                let mut s = rc.borrow_mut();
                if !s.pressing {
                    drop(s);
                    return unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) };
                }
                let info = (
                    true,
                    s.dragging,
                    s.down_client,
                    s.ctrl_down,
                    s.shift_down,
                    s.last_painted_rect.take(),
                    s.last_hit_range,
                    s.drag_anchor_content.y,
                    s.drag_current_content.y,
                );
                s.finishing = true;
                s.pressing = false;
                s.dragging = false;
                s.drag_initialized = false;
                s.last_hit_range = None;
                s.snapshot.clear();
                info
            };
            let _ = pressing;
            stop_auto_scroll(hwnd, &rc);
            unsafe {
                let _ = ReleaseCapture();
            }
            rc.borrow_mut().finishing = false;

            if was_dragging {
                if let Some(rect) = old_rect {
                    invalidate_expanded(hwnd, &rect);
                }
                // 拖拽结束后把焦点、锚点与原生 selection mark 同步到结束侧行。
                if let Some((from, to)) = last_range {
                    let focus_row = if current_y >= anchor_y { to } else { from };
                    ui::listview_set_focused(hwnd, focus_row);
                    set_anchor(hwnd, Some(focus_row));
                } else if !ctrl {
                    ui::listview_set_focused(hwnd, -1);
                    set_anchor(hwnd, None);
                }
                notify_selection_changed(hwnd);
            } else {
                apply_click(hwnd, &rc, down_client, ctrl, shift);
                notify_selection_changed(hwnd);
            }
            LRESULT(0)
        }
        WM_LBUTTONDBLCLK => {
            let pt = point_from_lparam(lparam);
            let header_h = measure_header_height(hwnd);
            if pt.y < header_h {
                return unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) };
            }
            let ctrl = (wparam.0 & MK_CONTROL_FLAG) != 0;
            let shift = (wparam.0 & MK_SHIFT_FLAG) != 0;
            if ctrl || shift {
                // 快速连续 Ctrl+左键(选中→取消)时,系统会把第二次点击发成 WM_LBUTTONDBLCLK;
                // 这里必须按普通复选/区间点击处理,不能误弹条目详情。
                apply_click(hwnd, &rc, pt, ctrl, shift);
                notify_selection_changed(hwnd);
                return LRESULT(0);
            }
            let screen_pt = client_to_screen(hwnd, pt);
            let hit = ui::listview_item_at(hwnd, screen_pt);
            if hit >= 0 {
                ui::listview_select_only(hwnd, hit);
                set_anchor(hwnd, Some(hit));
                notify_selection_changed(hwnd);
                if let Some(parent) = parent_window(hwnd) {
                    // 同步捕获此刻行号对应的条目 id,再异步弹出详情,避免刷新重排竞态。
                    super::main_ui::queue_list_activate(parent, hwnd, hit as usize);
                }
            }
            LRESULT(0)
        }
        WM_KEYDOWN => {
            let vk = wparam.0 as u32;
            let (pressing, dragging) = {
                let s = rc.borrow();
                (s.pressing, s.dragging)
            };
            if vk == VK_ESCAPE.0 as u32 && (pressing || dragging) {
                abort_state(hwnd, &rc, dragging);
                unsafe {
                    let _ = ReleaseCapture();
                }
                if dragging {
                    notify_selection_changed(hwnd);
                }
                return LRESULT(0);
            }
            let result = unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) };
            if matches!(
                vk,
                x if x == VK_UP.0 as u32
                    || x == VK_DOWN.0 as u32
                    || x == VK_HOME.0 as u32
                    || x == VK_END.0 as u32
                    || x == VK_PRIOR.0 as u32
                    || x == VK_NEXT.0 as u32
                    || x == VK_SPACE.0 as u32
            ) {
                if !ui::key_down(VK_SHIFT.0 as u32) {
                    let focused = ui::listview_focused_index(hwnd);
                    if focused >= 0 {
                        set_anchor(hwnd, Some(focused));
                    }
                }
                notify_selection_changed(hwnd);
            }
            result
        }
        WM_CAPTURECHANGED => {
            let should_abort = {
                let s = rc.borrow();
                !s.finishing && (s.pressing || s.dragging)
            };
            if should_abort {
                abort_state(hwnd, &rc, false);
                notify_selection_changed(hwnd);
            }
            unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
        }
        WM_KILLFOCUS => {
            let should_abort = {
                let s = rc.borrow();
                s.pressing || s.dragging
            };
            if should_abort {
                abort_state(hwnd, &rc, false);
                unsafe {
                    let _ = ReleaseCapture();
                }
                notify_selection_changed(hwnd);
            }
            unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
        }
        WM_SHOWWINDOW => {
            let should_abort = if wparam.0 == 0 {
                let s = rc.borrow();
                s.pressing || s.dragging
            } else {
                false
            };
            if should_abort {
                abort_state(hwnd, &rc, false);
                unsafe {
                    let _ = ReleaseCapture();
                }
                notify_selection_changed(hwnd);
            }
            unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
        }
        WM_NCDESTROY => {
            stop_auto_scroll(hwnd, &rc);
            let _ = remove_state(hwnd);
            let _ = unsafe { RemoveWindowSubclass(hwnd, Some(subclass_proc), SUBCLASS_ID) };
            unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
        }
        _ => unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) },
    }
}

fn apply_click(hwnd: HWND, rc: &Rc<RefCell<SelectState>>, client_pt: POINT, ctrl: bool, shift: bool) {
    let screen_pt = client_to_screen(hwnd, client_pt);
    let hit = ui::listview_item_at(hwnd, screen_pt);
    let count = ui::listview_item_count(hwnd);

    if hit < 0 || hit as usize >= count {
        if !ctrl && !shift {
            ui::listview_clear_selection(hwnd);
            set_anchor(hwnd, None);
        }
        return;
    }

    if shift && count > 0 {
        let anchor = rc
            .borrow()
            .anchor_row
            .unwrap_or(hit)
            .clamp(0, (count - 1) as i32);
        let (from, to) = (anchor.min(hit), anchor.max(hit));
        if !ctrl {
            ui::listview_clear_selection(hwnd);
        }
        for row in from..=to {
            ui::listview_set_selected(hwnd, row, true);
        }
        ui::listview_set_focused(hwnd, hit);
        set_anchor(hwnd, Some(anchor));
    } else if ctrl {
        let next = !ui::listview_is_selected(hwnd, hit);
        ui::listview_set_selected(hwnd, hit, next);
        ui::listview_set_focused(hwnd, hit);
        set_anchor(hwnd, Some(hit));
    } else {
        ui::listview_select_only(hwnd, hit);
        set_anchor(hwnd, Some(hit));
    }
}

fn update_drag(hwnd: HWND, rc: &Rc<RefCell<SelectState>>, client_pt: POINT) {
    let (header_h, row_h, anchor_content) = {
        let s = rc.borrow();
        (s.header_height, s.row_height.max(1), s.drag_anchor_content)
    };
    let client = client_rect(hwnd);
    let clamped = POINT {
        x: client_pt.x.clamp(0, client.right),
        y: client_pt.y.clamp(header_h, client.bottom),
    };
    let current_content = client_to_content(hwnd, header_h, row_h, clamped);
    let hit_range = marquee_row_range(
        anchor_content.y,
        current_content.y,
        row_h,
        ui::listview_item_count(hwnd),
    );

    let (old_rect, need_notify) = {
        let mut s = rc.borrow_mut();
        s.drag_current_content = current_content;
        (s.last_painted_rect, s.last_count_notified)
    };

    apply_marquee_diff(hwnd, rc, hit_range);

    let new_rect = marquee_client_rect(hwnd, anchor_content, current_content, header_h, row_h);
    if let Some(prev) = old_rect {
        let dirty = union_rect(&prev, &new_rect);
        invalidate_expanded(hwnd, &dirty);
    } else {
        invalidate_expanded(hwnd, &new_rect);
    }
    rc.borrow_mut().last_painted_rect = Some(new_rect);

    let selected_count = ui::listview_selected_count(hwnd);
    if need_notify != Some(selected_count) {
        rc.borrow_mut().last_count_notified = Some(selected_count);
        notify_selection_changed(hwnd);
    }
}

/// 增量更新拖拽框选的选中态(只处理相对上一帧发生进/出的行):
/// - 普通拖拽:仅选中选框相交行;
/// - `Ctrl+拖拽`:按下瞬间快照 ∪ 选框相交行(并集追加)。
fn apply_marquee_diff(hwnd: HWND, rc: &Rc<RefCell<SelectState>>, hit_range: Option<(i32, i32)>) {
    let (clear_all_first, to_clear_first, to_add_first) = {
        let mut s = rc.borrow_mut();
        if s.drag_initialized && s.last_hit_range == hit_range {
            return;
        }
        let in_hit = |row: i32| hit_range.is_some_and(|(from, to)| row >= from && row <= to);
        if !s.drag_initialized {
            let hit_count = hit_range.map_or(0usize, |(from, to)| (to - from + 1).max(0) as usize);
            let clear_count = if s.ctrl_down {
                0
            } else {
                s.snapshot.iter().filter(|&&row| !in_hit(row)).count()
            };
            let use_clear_all = !s.ctrl_down && clear_count > hit_count;
            let mut clear = Vec::new();
            let mut add = Vec::new();
            if use_clear_all {
                if let Some((from, to)) = hit_range {
                    add.extend(from..=to);
                }
            } else {
                if !s.ctrl_down {
                    for &row in &s.snapshot {
                        if !in_hit(row) {
                            clear.push(row);
                        }
                    }
                }
                if let Some((from, to)) = hit_range {
                    for row in from..=to {
                        if !s.snapshot.contains(&row) {
                            add.push(row);
                        }
                    }
                }
            }
            s.drag_initialized = true;
            s.last_hit_range = hit_range;
            (use_clear_all, clear, add)
        } else {
            let prev = s.last_hit_range;
            let in_prev = |row: i32| prev.is_some_and(|(from, to)| row >= from && row <= to);
            let mut clear = Vec::new();
            let mut add = Vec::new();
            if let Some((pfrom, pto)) = prev {
                for row in pfrom..=pto {
                    if !in_hit(row) && !(s.ctrl_down && s.snapshot.contains(&row)) {
                        clear.push(row);
                    }
                }
            }
            if let Some((from, to)) = hit_range {
                for row in from..=to {
                    if !in_prev(row) && !(s.ctrl_down && s.snapshot.contains(&row)) {
                        add.push(row);
                    }
                }
            }
            s.last_hit_range = hit_range;
            (false, clear, add)
        }
    };

    if clear_all_first {
        ui::listview_clear_selected_only(hwnd);
    } else {
        for row in to_clear_first {
            ui::listview_set_selected(hwnd, row, false);
        }
    }
    for row in to_add_first {
        ui::listview_set_selected(hwnd, row, true);
    }
}

fn marquee_row_range(y0: i32, y1: i32, row_height: i32, item_count: usize) -> Option<(i32, i32)> {
    if item_count == 0 || row_height <= 0 {
        return None;
    }
    let min_y = y0.min(y1);
    let max_y = y0.max(y1);
    let total_h = (item_count as i32).saturating_mul(row_height);
    if max_y < 0 || min_y >= total_h {
        return None;
    }
    let eff_bottom = if max_y > min_y { max_y - 1 } else { max_y };
    let first = (min_y.max(0) / row_height).min((item_count - 1) as i32);
    let last = (eff_bottom.max(0) / row_height).min((item_count - 1) as i32);
    if first <= last {
        Some((first, last))
    } else {
        None
    }
}

fn abort_state(hwnd: HWND, rc: &Rc<RefCell<SelectState>>, restore_snapshot: bool) {
    let (old_rect, snapshot_rows, snapshot_focused, snapshot_anchor) = {
        let mut s = rc.borrow_mut();
        let old = s.last_painted_rect.take();
        s.pressing = false;
        s.dragging = false;
        s.drag_initialized = false;
        s.last_hit_range = None;
        s.finishing = true;
        let rows: Vec<i32> = if restore_snapshot {
            s.snapshot.iter().copied().collect()
        } else {
            Vec::new()
        };
        let focused = s.snapshot_focused;
        let anchor = s.snapshot_anchor;
        s.snapshot.clear();
        (old, rows, focused, anchor)
    };
    stop_auto_scroll(hwnd, rc);
    if restore_snapshot {
        ui::listview_clear_selection(hwnd);
        for row in snapshot_rows {
            ui::listview_set_selected(hwnd, row, true);
        }
        if snapshot_focused >= 0 {
            ui::listview_set_focused(hwnd, snapshot_focused);
        }
        set_anchor(hwnd, snapshot_anchor);
    }
    rc.borrow_mut().finishing = false;
    if let Some(rect) = old_rect {
        invalidate_expanded(hwnd, &rect);
    }
}

fn update_auto_scroll_timer(hwnd: HWND, rc: &Rc<RefCell<SelectState>>, client_pt: POINT) {
    let (header_h, has_timer) = {
        let s = rc.borrow();
        (s.header_height, s.auto_scroll_timer)
    };
    let client_h = client_rect(hwnd).bottom;
    let out_of_bounds = client_pt.y < header_h || client_pt.y > client_h;
    if out_of_bounds && !has_timer {
        rc.borrow_mut().auto_scroll_timer = true;
        unsafe {
            SetTimer(Some(hwnd), TIMER_AUTO_SCROLL, AUTO_SCROLL_INTERVAL_MS, None);
        }
    } else if !out_of_bounds && has_timer {
        stop_auto_scroll(hwnd, rc);
    }
}

fn stop_auto_scroll(hwnd: HWND, rc: &Rc<RefCell<SelectState>>) {
    let had_timer = {
        let mut s = rc.borrow_mut();
        let had = s.auto_scroll_timer;
        s.auto_scroll_timer = false;
        had
    };
    if had_timer {
        unsafe {
            let _ = KillTimer(Some(hwnd), TIMER_AUTO_SCROLL);
        }
    }
}

fn client_to_content(hwnd: HWND, header_h: i32, row_h: i32, pt: POINT) -> POINT {
    let scroll_x = unsafe { GetScrollPos(hwnd, SB_HORZ) };
    let top_index = ui::listview_top_index(hwnd);
    let row_h = row_h.max(1);
    POINT {
        x: pt.x + scroll_x,
        y: (pt.y - header_h) + top_index.saturating_mul(row_h),
    }
}

fn marquee_client_rect(
    hwnd: HWND,
    anchor_content: POINT,
    current_content: POINT,
    header_h: i32,
    row_h: i32,
) -> RECT {
    let scroll_x = unsafe { GetScrollPos(hwnd, SB_HORZ) };
    let top_index = ui::listview_top_index(hwnd);
    let row_h = row_h.max(1);
    let to_client = |p: POINT| POINT {
        x: p.x - scroll_x,
        y: (p.y - top_index.saturating_mul(row_h)) + header_h,
    };
    let a = to_client(anchor_content);
    let b = to_client(current_content);
    normalize_rect(a.x, a.y, b.x, b.y)
}

fn measure_header_height(list: HWND) -> i32 {
    let header = ui::listview_get_header(list);
    if header.0.is_null() {
        return 0;
    }
    let mut rc = RECT::default();
    if unsafe { GetWindowRect(header, &mut rc) }.is_err() {
        return 0;
    }
    let bottom = ui::screen_to_client(
        list,
        POINT {
            x: rc.left,
            y: rc.bottom,
        },
    );
    bottom.y.max(0)
}

fn measure_row_height(list: HWND) -> i32 {
    if ui::listview_item_count(list) > 0 {
        let top = ui::listview_top_index(list);
        if let Some(rc) = ui::listview_item_rect(list, top)
            && rc.bottom > rc.top
        {
            return rc.bottom - rc.top;
        }
    }
    ui::scale(LIST_ROW_H).max(1)
}

fn client_rect(hwnd: HWND) -> RECT {
    let mut rc = RECT::default();
    unsafe {
        let _ = GetClientRect(hwnd, &mut rc);
    }
    rc
}

fn client_to_screen(hwnd: HWND, pt: POINT) -> POINT {
    let mut p = pt;
    unsafe {
        let _ = ClientToScreen(hwnd, &mut p);
    }
    p
}

fn cursor_client(hwnd: HWND) -> POINT {
    let mut pt = POINT::default();
    unsafe {
        let _ = GetCursorPos(&mut pt);
    }
    ui::screen_to_client(hwnd, pt)
}

fn parent_window(hwnd: HWND) -> Option<HWND> {
    let parent = unsafe { GetParent(hwnd) }.unwrap_or_default();
    if parent.0.is_null() {
        None
    } else {
        Some(parent)
    }
}

fn notify_selection_changed(hwnd: HWND) {
    if let Some(parent) = parent_window(hwnd) {
        ui::post_message(parent, TSM_LIST_SELECTION_CHANGED, 0, 0);
    }
}

fn invalidate_expanded(hwnd: HWND, rc: &RECT) {
    let expanded = RECT {
        left: rc.left - 2,
        top: rc.top - 2,
        right: rc.right + 2,
        bottom: rc.bottom + 2,
    };
    unsafe {
        // 必须传 true 擦除背景:空白区(末行下方/末列右侧)不会被行绘制覆盖,
        // 否则上一帧选框的半透明蓝底与边框会残留并逐帧叠加;配合 LVS_EX_DOUBLEBUFFER 防闪烁。
        let _ = InvalidateRect(Some(hwnd), Some(&expanded), true);
    }
}

fn invalidate_body(hwnd: HWND, header_height: i32) {
    let mut rc = client_rect(hwnd);
    rc.top = header_height.max(0);
    unsafe {
        let _ = InvalidateRect(Some(hwnd), Some(&rc), true);
    }
}

fn point_from_lparam(lparam: LPARAM) -> POINT {
    let bits = lparam.0 as u32;
    POINT {
        x: (bits & 0xFFFF) as i16 as i32,
        y: ((bits >> 16) & 0xFFFF) as i16 as i32,
    }
}

fn normalize_rect(x0: i32, y0: i32, x1: i32, y1: i32) -> RECT {
    RECT {
        left: x0.min(x1),
        top: y0.min(y1),
        right: x0.max(x1),
        bottom: y0.max(y1),
    }
}

fn union_rect(a: &RECT, b: &RECT) -> RECT {
    RECT {
        left: a.left.min(b.left),
        top: a.top.min(b.top),
        right: a.right.max(b.right),
        bottom: a.bottom.max(b.bottom),
    }
}

const MK_SHIFT_FLAG: usize = 0x0004;
const MK_CONTROL_FLAG: usize = 0x0008;
