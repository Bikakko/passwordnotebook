//! 主窗口:锁定 / 创建 / 已解锁 / 回收站 四种形态共用同一个顶层窗口。

use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::HBRUSH;
use windows::Win32::UI::Controls::NMHDR;
use windows::Win32::UI::WindowsAndMessaging::MSG;

use zeroize::Zeroizing;

use crate::model::Entry;
use crate::strength;
use crate::vault::VaultService;
use crate::vaultfile::VaultFile;

use super::app::{self, Mode};
use super::clipboard::ClearOutcome;
use super::sys::*;
use super::timefmt;
use super::tokens::*;
use super::ui;
use super::ui::{scale, unscale};
use super::{
    clipboard, dialog, dlg_detail, dlg_editor, dlg_generator, dlg_input, dlg_online_register,
    dlg_online_recovery, dlg_recovery, dpapi, hello, idle, listview_select,
};

/// 列表列定义:(列标题, 96 DPI 基准逻辑像素宽度, 默认百分比分配)
pub type ListColDef = (&'static str, i32, i32);

/// 主列表列配置
pub const MAIN_LIST_COLUMNS: &[ListColDef] = &[
    ("标题", 147, 17),
    ("用户名", 113, 13),
    ("网址", 170, 21),
    ("分类", 80, 9),
    ("标签", 160, 20),
    ("更新时间", 150, 20),
];

/// 回收站列表列配置
pub const BIN_LIST_COLUMNS: &[ListColDef] = &[
    ("标题", 220, 28),
    ("用户名", 170, 20),
    ("分类", 120, 14),
    ("删除时间", 170, 20),
    ("保留", 120, 18),
];

// ---------- 控件 ID ----------
const ID_UNLOCK_TITLE: usize = 2001;
const ID_UNLOCK_HINT: usize = 2002;
const ID_UNLOCK_PATH_LABEL: usize = 2003;
/// 只读显示数据库位置(固定路径,不可选)。
const ID_UNLOCK_PATH: usize = 2004;
const ID_UNLOCK_PW_LABEL: usize = 2006;
const ID_UNLOCK_PW: usize = 2007;
const ID_UNLOCK_SHOW: usize = 2008;
pub const ID_UNLOCK_BTN: usize = 2009;
pub const ID_HELLO_BTN: usize = 2010;
const ID_FORGOT_BTN: usize = 2011;
pub const ID_GOTO_CREATE_BTN: usize = 2012;
const ID_UNLOCK_ERROR: usize = 2013;
/// 解锁页「在线登录…」入口。
pub const ID_ONLINE_BTN: usize = 2014;
/// 解锁页「创建在线账号…」入口。
pub const ID_ONLINE_REGISTER_BTN: usize = 2015;

// 在线登录页控件(账号历史下拉、密码、记住密码、自动登录、服务器地址)。
const ID_ONLINE_ACCOUNT_LABEL: usize = 2401;
pub const ID_ONLINE_ACCOUNT: usize = 2402;
const ID_ONLINE_PW_LABEL: usize = 2403;
pub const ID_ONLINE_PW: usize = 2404;
const ID_ONLINE_SHOW: usize = 2405;
const ID_ONLINE_REMEMBER: usize = 2406;
const ID_ONLINE_AUTO_LOGIN: usize = 2407;
const ID_ONLINE_SERVER_LABEL: usize = 2408;
pub const ID_ONLINE_SERVER: usize = 2409;
const ID_ONLINE_RECOVERY_BTN: usize = 2410;
// 在线密码库解锁页(二级密码 / 新设备设置 / Windows Hello / 登出)。
const ID_VAULT_ACCOUNT_LABEL: usize = 2420;
const ID_VAULT_PW_LABEL: usize = 2422;
pub const ID_VAULT_PW: usize = 2423;
const ID_VAULT_PW2_LABEL: usize = 2424;
pub const ID_VAULT_PW2: usize = 2425;
const ID_VAULT_SHOW: usize = 2426;
pub const ID_VAULT_UNLOCK_BTN: usize = 2427;
pub const ID_VAULT_HELLO_BTN: usize = 2428;
pub const ID_VAULT_RECOVERY_BTN: usize = 2429;
pub const ID_VAULT_LOGOUT_BTN: usize = 2430;
/// 主界面工具栏「登出」按钮(在线版专属)。
const ID_LOGOUT_BTN: usize = 2431;

const ID_CREATE_TITLE: usize = 2101;
const ID_CREATE_HINT: usize = 2102;
const ID_CREATE_PATH_LABEL: usize = 2103;
/// 只读显示数据库位置。
const ID_CREATE_PATH: usize = 2104;
const ID_CREATE_PW_LABEL: usize = 2106;
const ID_CREATE_PW: usize = 2107;
const ID_CREATE_SHOW: usize = 2108;
const ID_CREATE_PW2_LABEL: usize = 2109;
const ID_CREATE_PW2: usize = 2110;
const ID_CREATE_STRENGTH: usize = 2111;
const ID_CREATE_BTN: usize = 2112;
const ID_CREATE_ERROR: usize = 2114;

const ID_GEN_BTN: usize = 2204;
const ID_BIN_BTN: usize = 2205;
const ID_LOCK_BTN: usize = 2207;
const ID_SEARCH: usize = 2208;
const ID_CAT_TABS: usize = 2210;

/// 分类标签页的下标约定:0 = 全部,1 起对应 known_categories()。
/// 未分类的条目直接显示在「全部」里,不再单独占一个页签。
const TAB_ALL: i32 = 0;
const TAB_CATEGORY_BASE: i32 = 1;
const ID_TAG_LABEL: usize = 2211;
const ID_TAG_LIST: usize = 2212;
const ID_LIST: usize = 2213;
const ID_SORT_COMBO: usize = 2217;
const ID_STATUS: usize = 2218;
/// 「只看收藏」开关(可叠加在分类 / 标签 / 搜索之上)。
const ID_FAV_ONLY_BTN: usize = 2221;
/// 工具栏「新建」按钮(与右键菜单共用 `new_entry`)。
const ID_NEW_BTN: usize = 2222;
/// 主列表没有可显示的条目时的空状态提示。
const ID_EMPTY_HINT: usize = 2223;
/// 空状态的大图标。
const ID_EMPTY_ICON: usize = 2224;
/// 搜索框左侧的放大镜(点击等同于点搜索框)。
const ID_SEARCH_ICON: usize = 2225;
/// 回收站空状态的大图标。
const ID_BIN_EMPTY_ICON: usize = 2226;

/// 空状态与搜索框用的图标字形(Segoe MDL2 与 Segoe Fluent Icons 码位一致)。
const GLYPH_KEY: &str = "\u{E8D7}"; // Permissions(钥匙)
const GLYPH_STAR: &str = "\u{E734}"; // FavoriteStar
const GLYPH_SEARCH: &str = "\u{E721}"; // Search
const GLYPH_TRASH: &str = "\u{E74D}"; // Delete

/// 「标签」在 MAIN_LIST_COLUMNS 里的下标(该列文本置空,整列自绘微标签)。
const TAGS_COLUMN: usize = 4;

const ID_BIN_TITLE: usize = 2301;
const ID_BIN_LIST: usize = 2303;
const ID_BIN_RESTORE_BTN: usize = 2304;
const ID_BIN_PURGE_BTN: usize = 2305;
const ID_BIN_EMPTY_BTN: usize = 2306;
const ID_BIN_BACK_BTN: usize = 2307;
/// 回收站为空的提示(没有条目时才显示)。
const ID_BIN_EMPTY_HINT: usize = 2308;

const TIMER_CLIPBOARD: usize = 2;
const TIMER_IDLE: usize = 3;
const TIMER_HELLO: usize = 4;
/// 一次性短定时器:等后台的 Hello 可用性检测出结果,刷新按钮后即停。
const TIMER_HELLO_PROBE: usize = 5;
/// 在线密码库解锁页的 Windows Hello 轮询定时器。
const TIMER_ONLINE_HELLO: usize = 6;
const TIMER_IDLE_PERIOD: u32 = 5000;

/// `OpenClipboard` 被占用时,到期清空最多再重试这么多拍(每秒一拍)。
const MAX_CLIPBOARD_CLEAR_RETRIES: u32 = 30;

/// Hello 可用性探测超时(单次 30 秒)后最多再重探几次。
/// 冷启动时 WinRT 组件偶尔慢到超时,一次超时就让 Hello 整会话不可用太苛刻;
/// 但也不能无限重探 —— 到上限就停掉探测定时器,本会话按「不可用」收尾。
const MAX_HELLO_PROBE_RETRIES: u32 = 3;

/// 自检用的临时窗口:关闭时不保存窗口位置/大小,避免覆盖用户真实的 WindowPlacement。
static EPHEMERAL_WINDOW: AtomicBool = AtomicBool::new(false);

pub(crate) fn set_ephemeral_window(ephemeral: bool) {
    EPHEMERAL_WINDOW.store(ephemeral, Ordering::Relaxed);
}

const ALL_CATEGORIES: &str = "全部";
const ALL_TAGS: &str = "全部标签";
const FAV_ONLY_LABEL: &str = "只看收藏";

/// 主窗口的全部控件句柄与运行期状态。
pub struct MainUi {
    pub unlock_title: HWND,
    pub unlock_hint: HWND,
    pub unlock_path_label: HWND,
    /// 只读显示数据库位置。
    pub unlock_path: HWND,
    pub unlock_pw_label: HWND,
    pub unlock_pw: HWND,
    pub unlock_show: HWND,
    pub unlock_btn: HWND,
    pub hello_btn: HWND,
    pub forgot_btn: HWND,
    pub goto_create_btn: HWND,
    /// 解锁页「在线登录…」:走后台桥登录自建服务端。
    pub online_btn: HWND,
    /// 解锁页「创建在线账号…」:走后台桥注册并自动登录。
    pub online_register_btn: HWND,
    pub unlock_error: HWND,
    // 在线账号登录页控件。
    pub online_account_label: HWND,
    pub online_account: HWND,
    pub online_pw_label: HWND,
    pub online_pw: HWND,
    pub online_show: HWND,
    pub online_remember: HWND,
    pub online_auto_login: HWND,
    pub online_server_label: HWND,
    pub online_server: HWND,
    pub online_recovery_btn: HWND,
    // 在线密码库解锁页控件。
    pub vault_account_label: HWND,
    pub vault_pw_label: HWND,
    pub vault_pw: HWND,
    pub vault_pw2_label: HWND,
    pub vault_pw2: HWND,
    pub vault_show: HWND,
    pub vault_unlock_btn: HWND,
    pub vault_hello_btn: HWND,
    pub vault_recovery_btn: HWND,
    pub vault_logout_btn: HWND,

    pub create_title: HWND,
    pub create_hint: HWND,
    pub create_path_label: HWND,
    /// 只读显示数据库位置。
    pub create_path: HWND,
    pub create_pw_label: HWND,
    pub create_pw: HWND,
    pub create_show: HWND,
    pub create_pw2_label: HWND,
    pub create_pw2: HWND,
    pub create_strength: HWND,
    pub create_btn: HWND,
    pub create_error: HWND,

    /// 工具栏「新建」:不依赖列表空白区,任何时候都点得到。
    pub new_btn: HWND,
    pub gen_btn: HWND,
    pub bin_btn: HWND,
    /// 「只看收藏」开关:和分类 / 标签 / 搜索是叠加关系,不是页签。
    pub fav_only_btn: HWND,
    pub lock_btn: HWND,
    pub logout_btn: HWND,
    pub search: HWND,
    /// 搜索框左侧的放大镜图标。
    pub search_icon: HWND,
    pub cat_tabs: HWND,
    pub tag_label: HWND,
    pub tag_list: HWND,
    pub list: HWND,
    pub sort_combo: HWND,
    pub status: HWND,
    /// 主列表为空时居中显示的引导文字。
    pub empty_hint: HWND,
    /// 主列表空状态的大图标(钥匙 / 星 / 放大镜,随空的原因切换)。
    pub empty_icon: HWND,

    pub bin_title: HWND,
    pub bin_list: HWND,
    pub bin_restore_btn: HWND,
    pub bin_purge_btn: HWND,
    pub bin_empty_btn: HWND,
    pub bin_back_btn: HWND,
    /// 回收站为空时居中显示的提示文字。
    pub bin_empty_hint: HWND,
    /// 回收站空状态的大图标(垃圾桶)。
    pub bin_empty_icon: HWND,

    /// 条目列表当前显示顺序对应的条目 id。
    rows: Vec<String>,
    /// 回收站列表当前显示顺序对应的条目 id。
    bin_rows: Vec<String>,
    /// 分类页签当前对应的分类名(与页签一一对应,`refresh_filters` 时更新)。
    /// `refresh_list` 直接取用 —— 不然每个按键都要重建整份分类表。
    category_names: Vec<String>,
    /// 网格线画刷:建一次用到底,不在自定义绘制里每行现建现删。
    grid_brush: HBRUSH,
    /// 列头背景画刷(列头自绘用)。
    header_brush: HBRUSH,
    /// 网格线的列宽缓存:每个绘制周期由自定义绘制的预绘制阶段量一次。
    grid_columns: Vec<i32>,
    /// 主列表每行的显示单元格(与 `rows` 同序)。
    /// 列表是虚拟列表(`LVS_OWNERDATA`),行文本在控件索取时才由这里提供。
    row_cells: Vec<[String; 6]>,
    /// 主列表每行的标签(与 `rows` 同序):「标签」列整列自绘微标签,
    /// 文本不再经 `LVN_GETDISPINFO` 提供,绘制时直接取这里。
    row_chips: Vec<Vec<String>>,
    /// 创建表单强度行的分档(None = 还没填密码;决定文字颜色)。
    create_strength_score: Option<u8>,
    /// 回收站列表每行的显示单元格(与 `bin_rows` 同序)。
    bin_row_cells: Vec<[String; 5]>,
    /// `LVN_GETDISPINFO` 的复用缓冲:控件在本条消息返回前复制文本。
    disp_buffers: [Vec<u16>; 4],
    disp_next: usize,
    /// 剪贴板自动清空:到期时间与期望内容。
    /// 内容可能是密码,用 `Zeroizing` 让它到期后自动抹掉。
    clipboard_deadline: Option<(Instant, Zeroizing<String>)>,
    /// 剪贴板被占用导致到期清空失败的重试计数(到上限就停止定时器)。
    clipboard_retries: u32,
    /// 设备是否支持 Windows Hello(启动时探测一次)。
    hello_available: bool,
    /// 本地形态启动时缓存要求 Hello;等可用性探测成功后再自动弹出验证。
    local_auto_hello_pending: bool,
    /// Hello 可用性探测超时后的重探次数(到上限就停掉探测定时器)。
    hello_probe_retries: u32,
    /// 正在等待指纹验证的数据密钥(验证通过后才用它解锁)。
    /// 用 `Zeroizing`:验证失败或界面切走时会被抹掉,而不是留在堆上。
    pending_hello_dek: Option<Zeroizing<Vec<u8>>>,
    /// 双击时同步捕获的待打开详情条目 id(避免异步消息期间列表重排错开)。
    pending_activate_id: Option<String>,
    /// 账号历史下拉当前显示项对应的下标→用户名快照(只含纯用户名,不含服务器)。
    ///
    /// 第 i 项始终对应这里第 i 个用户名;选中时按快照用户名与当前全局服务器 origin
    /// 重新读取 `.pnb` 记录,避免下拉打开期间列表顺序变化导致下标错位。
    online_account_entries: Vec<crate::online_settings::OnlineAccountEntry>,
    /// 程序化写入账号框（填充/回填）期间置位，避免 CBN_EDITCHANGE 误清配对。
    online_account_programmatic: std::cell::Cell<bool>,
    /// 下拉展开态由 CBN_DROPDOWN / CBN_CLOSEUP 维护；Win11 收起态方向键也会
    /// 发 CBN_SELENDOK 且 CB_GETDROPPEDSTATE 已为假，不能用它区分确认来源。
    online_account_dropdown_open: std::cell::Cell<bool>,
}

impl MainUi {
    pub fn new() -> Self {
        let zero = HWND::default();
        Self {
            unlock_title: zero,
            unlock_hint: zero,
            unlock_path_label: zero,
            unlock_path: zero,
            unlock_pw_label: zero,
            unlock_pw: zero,
            unlock_show: zero,
            unlock_btn: zero,
            hello_btn: zero,
            forgot_btn: zero,
            goto_create_btn: zero,
            online_btn: zero,
            online_register_btn: zero,
            unlock_error: zero,
            online_account_label: zero,
            online_account: zero,
            online_pw_label: zero,
            online_pw: zero,
            online_show: zero,
            online_remember: zero,
            online_auto_login: zero,
            online_server_label: zero,
            online_server: zero,
            online_recovery_btn: zero,
            vault_account_label: zero,
            vault_pw_label: zero,
            vault_pw: zero,
            vault_pw2_label: zero,
            vault_pw2: zero,
            vault_show: zero,
            vault_unlock_btn: zero,
            vault_hello_btn: zero,
            vault_recovery_btn: zero,
            vault_logout_btn: zero,
            create_title: zero,
            create_hint: zero,
            create_path_label: zero,
            create_path: zero,
            create_pw_label: zero,
            create_pw: zero,
            create_show: zero,
            create_pw2_label: zero,
            create_pw2: zero,
            create_strength: zero,
            create_btn: zero,
            create_error: zero,
            new_btn: zero,
            gen_btn: zero,
            bin_btn: zero,
            fav_only_btn: zero,
            lock_btn: zero,
            logout_btn: zero,
            search: zero,
            search_icon: zero,
            cat_tabs: zero,
            tag_label: zero,
            tag_list: zero,
            list: zero,
            sort_combo: zero,
            status: zero,
            empty_hint: zero,
            empty_icon: zero,
            bin_title: zero,
            bin_list: zero,
            bin_restore_btn: zero,
            bin_purge_btn: zero,
            bin_empty_btn: zero,
            bin_back_btn: zero,
            bin_empty_hint: zero,
            bin_empty_icon: zero,
            rows: Vec::new(),
            bin_rows: Vec::new(),
            category_names: Vec::new(),
            grid_brush: HBRUSH::default(),
            header_brush: HBRUSH::default(),
            grid_columns: Vec::new(),
            row_cells: Vec::new(),
            row_chips: Vec::new(),
            create_strength_score: None,
            bin_row_cells: Vec::new(),
            disp_buffers: [Vec::new(), Vec::new(), Vec::new(), Vec::new()],
            disp_next: 0,
            clipboard_deadline: None,
            clipboard_retries: 0,
            hello_available: false,
            local_auto_hello_pending: false,
            hello_probe_retries: 0,
            pending_hello_dek: None,
            pending_activate_id: None,
            online_account_entries: Vec::new(),
            online_account_programmatic: std::cell::Cell::new(false),
            online_account_dropdown_open: std::cell::Cell::new(false),
        }
    }
}

/// 程序化写入在线账号编辑框的作用域守卫。
struct OnlineAccountWriteGuard<'a>(&'a std::cell::Cell<bool>);

impl Drop for OnlineAccountWriteGuard<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

fn set_online_account_text(hwnd: HWND, text: &str) {
    let account = st(hwnd).online_account;
    st(hwnd).online_account_programmatic.set(true);
    let _guard = OnlineAccountWriteGuard(&st(hwnd).online_account_programmatic);
    ui::set_text(account, text);
}

fn st(hwnd: HWND) -> &'static mut MainUi {
    unsafe { ui::state_ref::<MainUi>(hwnd) }
}

/// 主窗口全部控件的 ID(用于统一设置字体)。
const ALL_CONTROL_IDS: &[usize] = &[
    ID_UNLOCK_TITLE, ID_UNLOCK_HINT, ID_UNLOCK_PATH_LABEL, ID_UNLOCK_PATH, ID_UNLOCK_PW_LABEL,
    ID_UNLOCK_PW, ID_UNLOCK_SHOW, ID_UNLOCK_BTN, ID_HELLO_BTN, ID_FORGOT_BTN, ID_GOTO_CREATE_BTN,
    ID_ONLINE_BTN, ID_ONLINE_REGISTER_BTN, ID_UNLOCK_ERROR,
    ID_ONLINE_ACCOUNT_LABEL, ID_ONLINE_ACCOUNT, ID_ONLINE_PW_LABEL, ID_ONLINE_PW,
    ID_ONLINE_SHOW, ID_ONLINE_REMEMBER, ID_ONLINE_AUTO_LOGIN, ID_ONLINE_SERVER_LABEL,
    ID_ONLINE_SERVER, ID_ONLINE_RECOVERY_BTN,
    ID_VAULT_ACCOUNT_LABEL, ID_VAULT_PW_LABEL, ID_VAULT_PW,
    ID_VAULT_PW2_LABEL, ID_VAULT_PW2, ID_VAULT_SHOW, ID_VAULT_UNLOCK_BTN,
    ID_VAULT_HELLO_BTN, ID_VAULT_RECOVERY_BTN, ID_VAULT_LOGOUT_BTN,
    ID_CREATE_TITLE, ID_CREATE_HINT, ID_CREATE_PATH_LABEL, ID_CREATE_PATH, ID_CREATE_PW_LABEL,
    ID_CREATE_PW, ID_CREATE_SHOW, ID_CREATE_PW2_LABEL, ID_CREATE_PW2, ID_CREATE_STRENGTH,
    ID_CREATE_BTN, ID_CREATE_ERROR,
    ID_GEN_BTN, ID_BIN_BTN, ID_FAV_ONLY_BTN, ID_NEW_BTN, ID_LOCK_BTN, ID_LOGOUT_BTN,
    ID_SEARCH, ID_CAT_TABS, ID_TAG_LABEL, ID_TAG_LIST, ID_LIST, ID_SORT_COMBO,
    ID_STATUS, ID_EMPTY_HINT,
    ID_BIN_TITLE, ID_BIN_LIST, ID_BIN_RESTORE_BTN, ID_BIN_PURGE_BTN,
    ID_BIN_EMPTY_BTN, ID_BIN_BACK_BTN, ID_BIN_EMPTY_HINT,
];

/// 给所有控件套用当前字体(DPI 变化时重新调用)。
pub fn apply_fonts(hwnd: HWND) {
    let (font, bold, font_icon_lg, font_icon_sm) = {
        let state = app::state();
        (
            state.font,
            state.font_bold,
            state.font_icon_lg,
            state.font_icon_sm,
        )
    };
    let (title_controls, list, bin_list) = {
        let s = st(hwnd);
        ([s.unlock_title, s.create_title, s.bin_title], s.list, s.bin_list)
    };

    ui::apply_font_to(hwnd, ALL_CONTROL_IDS, font);
    for control in title_controls {
        ui::send_msg(control, WM_SETFONT, bold.0 as usize, 1);
    }
    // 图标控件用专门的图标字体;字体不可用时图标由显示逻辑统一跳过。
    ui::apply_font_to(hwnd, &[ID_EMPTY_ICON, ID_BIN_EMPTY_ICON], font_icon_lg);
    ui::apply_font_to(hwnd, &[ID_SEARCH_ICON], font_icon_sm);
    // 按钮与分类页签用粗体,列表列头也加粗:动作/标题类信息与正文拉开层级。
    ui::apply_bold_actions(hwnd, bold);
    ui::listview_bold_header(list, bold);
    ui::listview_bold_header(bin_list, bold);

    for list in [list, bin_list] {
        if !list.0.is_null() {
            ui::listview_set_row_height(list, scale(LIST_ROW_H));
        }
    }
}

/// 静态文本统一画成透明背景;错误提示用红色。
///
/// 颜色是 COLORREF(0x00BBGGRR):#1F2430 → 0x0030241F,#C0392B → 0x002B39C0。
pub fn on_ctlcolor_static(hwnd: HWND, hdc_raw: usize, control_raw: isize) -> isize {
    use windows::Win32::Graphics::Gdi::HDC;

    let hdc = HDC(hdc_raw as *mut std::ffi::c_void);
    let control = HWND(control_raw as *mut std::ffi::c_void);

    let s = st(hwnd);
    let is_error = control == s.unlock_error || control == s.create_error;
    let is_empty_icon = control == s.empty_icon || control == s.bin_empty_icon;
    let is_muted =
        control == s.empty_hint || control == s.bin_empty_hint || control == s.search_icon;
    let color = if is_error {
        ERROR_TEXT
    } else if is_empty_icon {
        EMPTY_ICON
    } else if control == s.create_strength {
        strength_color(s.create_strength_score)
    } else if is_muted {
        MUTED_TEXT
    } else {
        TEXT
    };

    ui::paint_static_label(hdc, color)
}

fn text(parent: HWND, s: &str, id: usize) -> HWND {
    ui::create_window("STATIC", s, WS_CHILD | SS_LEFT, 0, parent, id, 0, 0, 10, 10)
}

/// 空状态提示:文本在整行宽度里居中。
fn center_text(parent: HWND, s: &str, id: usize) -> HWND {
    ui::create_window("STATIC", s, WS_CHILD | SS_CENTER, 0, parent, id, 0, 0, 10, 10)
}

/// 空状态(提示 + 图标)一起显隐。两者都漂浮在列表之上,必须走
/// [`ui::set_overlay_visible`]:显示时提到最顶层,否则列表一重绘就会盖掉它们
/// (切页签后提示消失的根源)。图标缺字体时不显示。
fn show_empty_state(hint: HWND, icon: HWND, visible: bool) {
    ui::set_overlay_visible(hint, visible);
    ui::set_overlay_visible(icon, visible && !app::state().font_icon_lg.is_invalid());
}

fn button(parent: HWND, s: &str, style: u32, id: usize) -> HWND {
    let hwnd = ui::create_window("BUTTON", s, WS_CHILD | WS_TABSTOP | style, 0, parent, id, 0, 0, 10, 10);
    // 推送按钮统一换成自绘圆角样式(复选框等不受影响,内部按样式判断)。
    ui::style_flat_button(hwnd);
    hwnd
}

fn edit(parent: HWND, style: u32, id: usize) -> HWND {
    ui::create_window(
        "EDIT",
        "",
        WS_CHILD | WS_BORDER | WS_TABSTOP | ES_LEFT | style,
        WS_EX_CLIENTEDGE,
        parent,
        id,
        0,
        0,
        10,
        10,
    )
}

fn checkbox(parent: HWND, s: &str, id: usize) -> HWND {
    ui::create_window("BUTTON", s, WS_CHILD | WS_TABSTOP | BS_AUTOCHECKBOX, 0, parent, id, 0, 0, 10, 10)
}

fn listbox(parent: HWND, id: usize) -> HWND {
    ui::create_window(
        "LISTBOX",
        "",
        WS_CHILD | WS_BORDER | WS_VSCROLL | WS_HSCROLL | WS_TABSTOP | LBS_NOTIFY
            | LBS_NOINTEGRALHEIGHT | LBS_OWNERDRAWFIXED | LBS_HASSTRINGS,
        0,
        parent,
        id,
        0,
        0,
        10,
        10,
    )
}

fn listview(parent: HWND, id: usize) -> HWND {
    ui::create_window(
        "SysListView32",
        "",
        WS_CHILD | WS_BORDER | WS_VSCROLL | WS_TABSTOP | WS_CLIPSIBLINGS | LVS_REPORT
            | LVS_SHOWSELALWAYS | LVS_OWNERDATA,
        WS_EX_CLIENTEDGE,
        parent,
        id,
        0,
        0,
        10,
        10,
    )
}

/// 列表控件初始化:整行选中;网格线全部由自绘负责(LVS_EX_GRIDLINES 关掉 ——
/// 控件自带的那条与自绘线错位,会在边缘出现「断裂」)。
fn init_list(list: HWND, columns: &[ListColDef]) {
    ui::listview_set_extended_style(list, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER);
    for (i, &(title, width, _)) in columns.iter().enumerate() {
        ui::listview_add_column(list, i as i32, scale(width), title);
    }
}

/// `WM_CREATE`:创建全部控件。
pub fn on_create(hwnd: HWND, lparam: LPARAM) {
    unsafe { ui::attach_state::<MainUi>(hwnd, lparam) };
    let (list, bin_list, sort_combo) = {
        let s = st(hwnd);

        let (unlock_title_text, unlock_hint_text) = if super::ONLINE_CLIENT {
            ("在线密码本", "登录在线账号以同步你的密码本。\n首次使用请创建在线账号。")
        } else {
            ("解锁密码本", "输入登录密码解锁。")
        };
    s.unlock_title = text(hwnd, unlock_title_text, ID_UNLOCK_TITLE);
    s.unlock_hint = text(
        hwnd,
        unlock_hint_text,
        ID_UNLOCK_HINT,
    );
    s.unlock_path_label = text(hwnd, "密码本文件", ID_UNLOCK_PATH_LABEL);
    s.unlock_path = text(hwnd, "", ID_UNLOCK_PATH);
    s.unlock_pw_label = text(hwnd, "登录密码", ID_UNLOCK_PW_LABEL);
    s.unlock_pw = edit(hwnd, ES_PASSWORD, ID_UNLOCK_PW);
    ui::block_sensitive_copy(s.unlock_pw);
    ui::disable_ime(s.unlock_pw);
    ui::set_password_char(s.unlock_pw, Some(MASK_CHAR));
    s.unlock_show = checkbox(hwnd, "显示密码", ID_UNLOCK_SHOW);
    s.unlock_btn = ui::accent_button(hwnd, "解锁", BS_DEFPUSHBUTTON, ID_UNLOCK_BTN, (0, 0, 10, 10));
    s.hello_btn = button(hwnd, "使用 Windows Hello 解锁", BS_PUSHBUTTON, ID_HELLO_BTN);
    s.forgot_btn = button(hwnd, "忘记登录密码？", BS_PUSHBUTTON, ID_FORGOT_BTN);
    s.goto_create_btn = button(hwnd, "创建新密码本", BS_PUSHBUTTON, ID_GOTO_CREATE_BTN);
    s.online_btn = if super::ONLINE_CLIENT {
        ui::accent_button(hwnd, "在线登录…", BS_PUSHBUTTON, ID_ONLINE_BTN, (0, 0, 10, 10))
    } else {
        button(hwnd, "在线登录…", BS_PUSHBUTTON, ID_ONLINE_BTN)
    };
    s.online_register_btn = button(hwnd, "创建在线账号…", BS_PUSHBUTTON, ID_ONLINE_REGISTER_BTN);
    s.unlock_error = text(hwnd, "", ID_UNLOCK_ERROR);

    // 在线登录页(类似 QQ 登录:账号在上、密码在下)。
    s.online_account_label = text(hwnd, "账号", ID_ONLINE_ACCOUNT_LABEL);
    s.online_account = ui::create_window(
        "COMBOBOX",
        "",
        WS_CHILD | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWN,
        0,
        hwnd,
        ID_ONLINE_ACCOUNT,
        0,
        0,
        10,
        10,
    );
    s.online_pw_label = text(hwnd, "登录密码", ID_ONLINE_PW_LABEL);
    s.online_pw = edit(hwnd, ES_PASSWORD, ID_ONLINE_PW);
    ui::block_sensitive_copy(s.online_pw);
    ui::disable_ime(s.online_pw);
    ui::set_password_char(s.online_pw, Some(MASK_CHAR));
    s.online_show = checkbox(hwnd, "显示密码", ID_ONLINE_SHOW);
    s.online_remember = checkbox(hwnd, "记住密码", ID_ONLINE_REMEMBER);
    s.online_auto_login = checkbox(hwnd, "自动登录", ID_ONLINE_AUTO_LOGIN);
    s.online_server_label = text(hwnd, "服务器地址", ID_ONLINE_SERVER_LABEL);
    s.online_server = edit(hwnd, ES_AUTOHSCROLL, ID_ONLINE_SERVER);
    if !super::online::DEV_LOOPBACK_HTTP {
        ui::set_visible(s.online_server_label, false);
        ui::set_visible(s.online_server, false);
        ui::enable(s.online_server, false);
    }
    s.online_recovery_btn = button(hwnd, "使用恢复码重置…", BS_PUSHBUTTON, ID_ONLINE_RECOVERY_BTN);

    // 在线密码库解锁页(二级密码 / 新设备设置 / Windows Hello)。
    s.vault_account_label = text(hwnd, "", ID_VAULT_ACCOUNT_LABEL);
    s.vault_pw_label = text(hwnd, "密码库解锁密码", ID_VAULT_PW_LABEL);
    s.vault_pw = edit(hwnd, ES_PASSWORD, ID_VAULT_PW);
    ui::block_sensitive_copy(s.vault_pw);
    ui::disable_ime(s.vault_pw);
    ui::set_password_char(s.vault_pw, Some(MASK_CHAR));
    s.vault_pw2_label = text(hwnd, "确认密码库解锁密码", ID_VAULT_PW2_LABEL);
    s.vault_pw2 = edit(hwnd, ES_PASSWORD, ID_VAULT_PW2);
    ui::block_sensitive_copy(s.vault_pw2);
    ui::disable_ime(s.vault_pw2);
    ui::set_password_char(s.vault_pw2, Some(MASK_CHAR));
    s.vault_show = checkbox(hwnd, "显示密码", ID_VAULT_SHOW);
    s.vault_unlock_btn =
        ui::accent_button(hwnd, "解锁密码库", BS_DEFPUSHBUTTON, ID_VAULT_UNLOCK_BTN, (0, 0, 10, 10));
    s.vault_hello_btn = button(hwnd, "使用 Windows Hello 解锁", BS_PUSHBUTTON, ID_VAULT_HELLO_BTN);
    s.vault_recovery_btn = button(hwnd, "使用恢复码重置…", BS_PUSHBUTTON, ID_VAULT_RECOVERY_BTN);
    s.vault_logout_btn = button(hwnd, "登出 / 切换账号", BS_PUSHBUTTON, ID_VAULT_LOGOUT_BTN);

    s.create_title = text(hwnd, "创建新密码本", ID_CREATE_TITLE);
    s.create_hint = text(
        hwnd,
        "密码本用登录密码加密，拷到任意电脑都能打开。登录密码不会被保存，请务必牢记。",
        ID_CREATE_HINT,
    );
    s.create_path_label = text(hwnd, "密码本文件", ID_CREATE_PATH_LABEL);
    s.create_path = text(hwnd, "", ID_CREATE_PATH);
    s.create_pw_label = text(hwnd, "登录密码", ID_CREATE_PW_LABEL);
    s.create_pw = edit(hwnd, ES_PASSWORD, ID_CREATE_PW);
    ui::block_sensitive_copy(s.create_pw);
    ui::disable_ime(s.create_pw);
    ui::set_password_char(s.create_pw, Some(MASK_CHAR));
    s.create_show = checkbox(hwnd, "显示登录密码", ID_CREATE_SHOW);
    s.create_pw2_label = text(hwnd, "确认登录密码", ID_CREATE_PW2_LABEL);
    s.create_pw2 = edit(hwnd, ES_PASSWORD, ID_CREATE_PW2);
    ui::block_sensitive_copy(s.create_pw2);
    ui::disable_ime(s.create_pw2);
    ui::set_password_char(s.create_pw2, Some(MASK_CHAR));
    s.create_strength = text(hwnd, "", ID_CREATE_STRENGTH);
    s.create_btn =
        ui::accent_button(hwnd, "创建并开始使用", BS_DEFPUSHBUTTON, ID_CREATE_BTN, (0, 0, 10, 10));
    s.create_error = text(hwnd, "", ID_CREATE_ERROR);

    s.new_btn = button(hwnd, "新建", BS_PUSHBUTTON, ID_NEW_BTN);
    s.gen_btn = button(hwnd, "生成密码", BS_PUSHBUTTON, ID_GEN_BTN);
    s.bin_btn = button(hwnd, "回收站", BS_PUSHBUTTON, ID_BIN_BTN);
    s.fav_only_btn = button(hwnd, FAV_ONLY_LABEL, BS_AUTOCHECKBOX, ID_FAV_ONLY_BTN);
    s.lock_btn = button(hwnd, "锁定", BS_PUSHBUTTON, ID_LOCK_BTN);
    s.logout_btn = button(hwnd, "登出", BS_PUSHBUTTON, ID_LOGOUT_BTN);
    s.search = edit(hwnd, ES_AUTOHSCROLL, ID_SEARCH);
    ui::set_cue_banner(s.search, "搜索标题、用户名、网址…");
    s.search_icon = ui::create_window(
        "STATIC",
        GLYPH_SEARCH,
        WS_CHILD | SS_CENTER | SS_NOTIFY,
        0,
        hwnd,
        ID_SEARCH_ICON,
        0,
        0,
        10,
        10,
    );
    ui::register_tab_strip_class();
    s.cat_tabs = ui::create_window(
        "PnbTabStrip",
        "",
        WS_CHILD | WS_TABSTOP | TCS_MULTILINE,
        0,
        hwnd,
        ID_CAT_TABS,
        0,
        0,
        10,
        10,
    );
    s.tag_label = text(hwnd, "标签", ID_TAG_LABEL);
    s.tag_list = listbox(hwnd, ID_TAG_LIST);
    s.list = listview(hwnd, ID_LIST);
    s.sort_combo = ui::create_window(
        "COMBOBOX",
        "",
        WS_CHILD | WS_TABSTOP | WS_VSCROLL | CBS_DROPDOWNLIST,
        0,
        hwnd,
        ID_SORT_COMBO,
        0,
        0,
        10,
        10,
    );
    s.status = text(hwnd, "", ID_STATUS);
    // 空状态:默认隐藏,列表为空时由 refresh_list / refresh_bin 显示出来。
    s.empty_hint = center_text(hwnd, "还没有条目。点「新建」开始记录。", ID_EMPTY_HINT);
    s.empty_icon = center_text(hwnd, GLYPH_KEY, ID_EMPTY_ICON);

    s.bin_title = text(hwnd, "回收站", ID_BIN_TITLE);
    s.bin_list = listview(hwnd, ID_BIN_LIST);
    s.bin_restore_btn = button(hwnd, "恢复", BS_PUSHBUTTON, ID_BIN_RESTORE_BTN);
    s.bin_purge_btn = button(hwnd, "彻底删除", BS_PUSHBUTTON, ID_BIN_PURGE_BTN);
    s.bin_empty_btn = button(hwnd, "清空回收站", BS_PUSHBUTTON, ID_BIN_EMPTY_BTN);
    s.bin_back_btn = button(hwnd, "返回列表", BS_PUSHBUTTON, ID_BIN_BACK_BTN);
    // 空状态:默认隐藏,由 refresh_bin 按回收站条数显示。
    s.bin_empty_hint = center_text(hwnd, "回收站是空的。", ID_BIN_EMPTY_HINT);
    s.bin_empty_icon = center_text(hwnd, GLYPH_TRASH, ID_BIN_EMPTY_ICON);

        // 网格线与列头画刷是固定色的 GDI 对象:建一次用到底。
        s.grid_brush = ui::create_solid_brush(GRIDLINE);
        s.header_brush = ui::create_solid_brush(HEADER_BG);

        (s.list, s.bin_list, s.sort_combo)
    };

    // 插列会像设列宽一样同步向父窗口回发 WM_NOTIFY → on_notify 取 st(hwnd),
    // 列头子类化与下拉框填充也放到借用结束后。
    init_list(list, MAIN_LIST_COLUMNS);
    init_list(bin_list, BIN_LIST_COLUMNS);
    // 列头套一层子类化:系统主题的列头接近白色,整块自绘成浅灰底。
    ui::subclass_header(ui::listview_get_header(list), header_proc);
    ui::subclass_header(ui::listview_get_header(bin_list), header_proc);
    // 列表套一层多选与框选子类:保留整行高亮的同时支持任意位置拖拽拉出复选框。
    listview_select::install(list);
    listview_select::install(bin_list);

    ui::combo_add(sort_combo, "更新时间");
    ui::combo_add(sort_combo, "标题");
    ui::combo_add(sort_combo, "分类");
    ui::combo_set_index(sort_combo, 0);

    // 统一套用界面字体(标题用半粗体)。
    apply_fonts(hwnd);

    // 可用性检测要问系统、可能要几百毫秒:放后台跑,先让窗口正常起来;
    // 结果就绪后由 TIMER_HELLO_PROBE 刷新 Hello 按钮的可见性。
    hello::probe_availability();
    st(hwnd).hello_available = hello::availability().unwrap_or(false);
    ui::set_timer(hwnd, TIMER_HELLO_PROBE, 200);

    ui::set_timer(hwnd, TIMER_IDLE, TIMER_IDLE_PERIOD);

    if super::ONLINE_CLIENT {
        populate_online_login_form(hwnd);
    }
    refresh_all(hwnd);
    apply_mode(hwnd);
}

// ---------- 形态切换 ----------

pub fn apply_mode(hwnd: HWND) {
    let online_client = super::ONLINE_CLIENT;
    let (
        mode,
        online_stage,
        online_login_stage,
        online_vault_stage,
        vault_setup,
        vault_unavailable,
        account_username,
        account_server,
    ) = {
        let state = app::state();
        let mode = state.mode;
        let unlock = mode == Mode::Unlock;
        let online_stage = if online_client
            && unlock
            && !state.online_state.active
            && !state.vault.is_unlocked()
        {
            Some(state.online_state.stage())
        } else {
            None
        };
        let online_login_stage =
            online_stage == Some(crate::win::online::state::OnlineStage::Login);
        let online_vault_stage = matches!(
            online_stage,
            Some(
                crate::win::online::state::OnlineStage::VaultLocked
                    | crate::win::online::state::OnlineStage::VaultSetup
            )
        );
        let vault_setup = online_vault_stage
            && state.online_state.vault_setup
            && !state.online_state.vault_setup_unavailable;
        let vault_unavailable =
            online_vault_stage && state.online_state.vault_setup_unavailable;
        (
            mode,
            online_stage,
            online_login_stage,
            online_vault_stage,
            vault_setup,
            vault_unavailable,
            state.online_state.account_username.clone(),
            state.online_state.account_server.clone(),
        )
    };

    let unlock = mode == Mode::Unlock;
    let create = mode == Mode::Create && !online_client;
    let main = mode == Mode::Unlocked;
    let bin = mode == Mode::Bin;

    let online_busy = crate::win::online::session::login_busy();
    let hello_pending = ONLINE_HELLO_PENDING.with(std::cell::Cell::get);
    let ui_busy = online_busy || hello_pending;
    let quick_unlock = crate::win::online::session::quick_unlock_available();
    let hello_ready = st(hwnd).hello_available && quick_unlock;
    let account_label = if online_vault_stage {
        if super::online::DEV_LOOPBACK_HTTP {
            format!("账号：{account_username} @ {account_server}")
        } else {
            format!("账号：{account_username}")
        }
    } else {
        String::new()
    };
    let local_title = if online_client {
        "在线密码本"
    } else {
        "解锁密码本"
    };
    let local_hint = if online_client {
        "登录在线账号以同步你的密码本。\n首次使用请创建在线账号。"
    } else {
        "输入登录密码解锁。"
    };
    let (title_text, hint_text) = if online_client && unlock {
        match online_stage {
            Some(crate::win::online::state::OnlineStage::Login) => (local_title, local_hint),
            Some(crate::win::online::state::OnlineStage::VaultSetup) => {
                if vault_unavailable {
                    (
                        "无法解锁密码库",
                        "本地密码库解锁密钥不存在，请退出登录后重新登录。",
                    )
                } else {
                    (
                        "设置密码库解锁密码",
                        "首次在本设备登录，需要设置本机密码库解锁密码（与账号登录密码不同）。\n恢复码可重置登录密码与解锁密码。",
                    )
                }
            }
            Some(crate::win::online::state::OnlineStage::VaultLocked) => {
                if hello_ready {
                    (
                        "解锁密码库",
                        "输入本机密码库解锁密码，或使用 Windows Hello 解锁。",
                    )
                } else {
                    ("解锁密码库", "输入本机密码库解锁密码。")
                }
            }
            None => (local_title, local_hint),
        }
    } else {
        (local_title, local_hint)
    };

    // 先拷出句柄与状态布尔,避免跨 set_visible/set_text/layout 等可能重入的消息。
    let (
        unlock_common,
        unlock_local,
        goto_create_btn,
        create_ctls,
        main_ctls,
        logout_btn,
        search_icon,
        bin_ctls,
        empty_hint,
        empty_icon,
        rows_empty,
        bin_empty_hint,
        bin_empty_icon,
        bin_rows_empty,
        hello_btn,
        unlock_btn,
        forgot_btn,
        create_btn,
        hello_available,
        unlock_path,
        create_path,
        unlock_pw,
        create_pw,
        list,
        bin_list,
        online_login_ctls,
        online_editable,
        online_account,
        vault_ctls,
        vault_account_label,
        vault_pw_label,
        vault_pw,
        vault_pw2_label,
        vault_pw2,
        vault_show,
        vault_unlock_btn,
        vault_hello_btn,
        vault_recovery_btn,
        vault_logout_btn,
        online_btn,
    ) = {
        let s = st(hwnd);
        (
            [s.unlock_title, s.unlock_hint, s.unlock_error],
            [
                s.unlock_path_label, s.unlock_path, s.unlock_pw_label, s.unlock_pw,
                s.unlock_show, s.unlock_btn, s.forgot_btn,
            ],
            s.goto_create_btn,
            [
                s.create_title, s.create_hint, s.create_path_label, s.create_path,
                s.create_pw_label, s.create_pw, s.create_show, s.create_pw2_label, s.create_pw2,
                s.create_strength, s.create_btn, s.create_error,
            ],
            [
                s.new_btn, s.gen_btn, s.bin_btn, s.lock_btn, s.search, s.cat_tabs,
                s.fav_only_btn, s.tag_label, s.tag_list, s.list, s.sort_combo, s.status,
            ],
            s.logout_btn,
            s.search_icon,
            [
                s.bin_title, s.bin_list, s.bin_restore_btn, s.bin_purge_btn, s.bin_empty_btn,
                s.bin_back_btn,
            ],
            s.empty_hint,
            s.empty_icon,
            s.rows.is_empty(),
            s.bin_empty_hint,
            s.bin_empty_icon,
            s.bin_rows.is_empty(),
            s.hello_btn,
            s.unlock_btn,
            s.forgot_btn,
            s.create_btn,
            s.hello_available,
            s.unlock_path,
            s.create_path,
            s.unlock_pw,
            s.create_pw,
            s.list,
            s.bin_list,
            [
                s.online_account_label,
                s.online_account,
                s.online_pw_label,
                s.online_pw,
                s.online_show,
                s.online_remember,
                s.online_auto_login,
                s.online_server_label,
                s.online_server,
                s.online_btn,
                s.online_register_btn,
                s.online_recovery_btn,
            ],
            [
                s.online_account,
                s.online_pw,
                s.online_show,
                s.online_remember,
                s.online_auto_login,
                s.online_server,
                s.online_btn,
                s.online_register_btn,
                s.online_recovery_btn,
            ],
            s.online_account,
            [
                s.vault_account_label,
                s.vault_pw_label,
                s.vault_pw,
                s.vault_pw2_label,
                s.vault_pw2,
                s.vault_show,
                s.vault_unlock_btn,
                s.vault_hello_btn,
                s.vault_recovery_btn,
                s.vault_logout_btn,
            ],
            s.vault_account_label,
            s.vault_pw_label,
            s.vault_pw,
            s.vault_pw2_label,
            s.vault_pw2,
            s.vault_show,
            s.vault_unlock_btn,
            s.vault_hello_btn,
            s.vault_recovery_btn,
            s.vault_logout_btn,
            s.online_btn,
        )
    };

    for c in unlock_common {
        ui::set_visible(c, unlock);
    }
    let title_ctl = st(hwnd).unlock_title;
    let hint_ctl = st(hwnd).unlock_hint;
    ui::set_text(title_ctl, title_text);
    ui::set_text(hint_ctl, hint_text);
    // 在线版解锁页不显示本地密码本路径、密码解锁、找回、Hello 与创建新密码本入口。
    for c in unlock_local {
        ui::set_visible(c, unlock && !online_client);
    }

    ui::set_visible(goto_create_btn, unlock && !online_client && !crate::paths::vault_exists());
    for c in create_ctls {
        ui::set_visible(c, create);
    }
    for c in main_ctls {
        ui::set_visible(c, main);
    }
    ui::set_visible(logout_btn, main && online_client);
    ui::set_visible(search_icon, main && !app::state().font_icon_sm.is_invalid());
    for c in bin_ctls {
        ui::set_visible(c, bin);
    }
    show_empty_state(empty_hint, empty_icon, main && rows_empty);
    show_empty_state(bin_empty_hint, bin_empty_icon, bin && bin_rows_empty);

    // 在线登录页控件。
    for c in online_login_ctls {
        ui::set_visible(c, online_login_stage);
    }
    for c in online_editable {
        ui::enable(c, online_login_stage && !ui_busy);
    }
    if !super::online::DEV_LOOPBACK_HTTP {
        // 正式版完全隐藏并禁用服务器地址控件(必须在 online_editable 启用循环之后执行)。
        ui::set_visible(st(hwnd).online_server_label, false);
        ui::set_visible(st(hwnd).online_server, false);
        ui::enable(st(hwnd).online_server, false);
    }
    if online_login_stage {
        ui::set_text(online_btn, "登录");
    }

    // 在线密码库解锁页控件。
    for c in vault_ctls {
        ui::set_visible(c, online_vault_stage);
    }
    if online_vault_stage {
        ui::set_text(vault_account_label, &account_label);
        ui::set_text(
            vault_pw_label,
            if vault_setup {
                "设置密码库解锁密码"
            } else {
                "密码库解锁密码"
            },
        );
        let show_password_fields = !vault_unavailable;
        ui::set_visible(vault_pw_label, show_password_fields);
        ui::set_visible(vault_pw, show_password_fields);
        ui::set_visible(vault_show, show_password_fields);
        ui::set_visible(vault_pw2_label, vault_setup && show_password_fields);
        ui::set_visible(vault_pw2, vault_setup && show_password_fields);
        ui::set_visible(vault_unlock_btn, show_password_fields);
        let hello_visible = !vault_setup
            && show_password_fields
            && hello_available
            && quick_unlock;
        ui::set_visible(vault_hello_btn, hello_visible);
        ui::set_text(
            vault_unlock_btn,
            if vault_setup {
                "设置并进入密码库"
            } else {
                "解锁密码库"
            },
        );
        let editable = !ui_busy;
        ui::enable(vault_pw, editable);
        ui::enable(vault_pw2, editable);
        ui::enable(vault_show, editable);
        ui::enable(vault_unlock_btn, editable);
        ui::enable(vault_hello_btn, editable);
        ui::enable(vault_recovery_btn, editable);
        ui::enable(vault_logout_btn, editable);
        if !hello_visible {
            ui::kill_timer(hwnd, TIMER_ONLINE_HELLO);
            hello::cancel();
            ONLINE_HELLO_PENDING.with(|c| c.set(false));
        }
    } else {
        ui::kill_timer(hwnd, TIMER_ONLINE_HELLO);
        hello::cancel();
        ONLINE_HELLO_PENDING.with(|c| c.set(false));
    }

    // 本地版 Windows Hello 按钮。
    ui::enable(unlock_btn, !online_busy);
    ui::enable(forgot_btn, !online_busy);
    ui::enable(goto_create_btn, !online_busy);
    ui::enable(create_btn, !online_busy);

    if unlock && !online_client {
        let cached = has_quick_unlock_cache();
        ui::set_visible(hello_btn, hello_available && cached);
        ui::enable(hello_btn, !online_busy);
    } else {
        ui::set_visible(hello_btn, false);
        ui::kill_timer(hwnd, TIMER_HELLO);
        // 在线模式的 Windows Hello 解锁复用同一个 hello 模块，不能在这里
        // 无条件 cancel；否则发起后紧接着的 apply_mode 会把刚创建的请求
        // 从 PENDING 里拿走，系统验证通过后轮询也永远收不到结果。
        if !online_client {
            hello::cancel();
        }
        st(hwnd).pending_hello_dek = None;
    }

    if !online_client {
        let display = crate::paths::vault_display_path();
        ui::set_text(unlock_path, &display);
        ui::set_text(create_path, &display);
    }

    ui::set_text(hwnd, &super::app_title());
    layout(hwnd);

    if unlock {
        if online_client {
            if online_login_stage && !ui_busy {
                ui::set_focus(online_account);
            } else if online_vault_stage && !ui_busy && !vault_unavailable {
                ui::set_focus(vault_pw);
            } else {
                ui::set_focus(hwnd);
            }
        } else {
            ui::set_focus(unlock_pw);
        }
    } else if create {
        ui::set_focus(create_pw);
    } else if main {
        ui::set_focus(list);
    } else if bin {
        ui::set_focus(bin_list);
    }
}

pub fn layout(hwnd: HWND) {
    layout_inner(hwnd);
    // 排完版立刻强制整窗(含子控件)重画。从最大化还原时窗口缩小,
    // 新暴露出来的区域必须马上擦掉,否则会残留旧画面的碎片。
    ui::redraw_all(hwnd);
}

/// 表单形态排版所需的控件句柄快照(先拷出、结束 `st(hwnd)` 借用再排版)。
struct FormControls {
    title: HWND,
    hint: HWND,
    path_label: HWND,
    path: HWND,
    pw_label: HWND,
    pw: HWND,
    show: HWND,
    btn: HWND,
    error: HWND,
    hello_btn: HWND,
    forgot_btn: HWND,
    goto_create_btn: HWND,
    online_btn: HWND,
    online_register_btn: HWND,
    strength: HWND,
    pw2_label: HWND,
    pw2: HWND,
}

struct OnlineFormControls {
    title: HWND,
    hint: HWND,
    error: HWND,
    account_label: HWND,
    account: HWND,
    pw_label: HWND,
    pw: HWND,
    show: HWND,
    remember: HWND,
    auto_login: HWND,
    server_label: HWND,
    server: HWND,
    online_btn: HWND,
    online_register_btn: HWND,
    online_recovery_btn: HWND,
    vault_account_label: HWND,
    vault_pw_label: HWND,
    vault_pw: HWND,
    vault_pw2_label: HWND,
    vault_pw2: HWND,
    vault_show: HWND,
    vault_unlock_btn: HWND,
    vault_hello_btn: HWND,
    vault_recovery_btn: HWND,
    vault_logout_btn: HWND,
}

fn layout_online_login(c: &OnlineFormControls, x: i32, mut y: i32, w: i32) {
    let label_h = scale(18);
    let field_h = scale(28);
    ui::move_to(c.title, x, y, w, scale(30));
    y += scale(36);
    ui::move_to(c.hint, x, y, w, scale(44));
    y += scale(52);
    ui::move_to(c.account_label, x, y, w, label_h);
    y += label_h + scale(2);
    // 组合框高度包含下拉列表区域。
    ui::move_to(c.account, x, y, w, scale(150));
    y += scale(36);
    ui::move_to(c.pw_label, x, y, w, label_h);
    y += label_h + scale(2);
    ui::move_to(c.pw, x, y, w, field_h);
    y += field_h + scale(6);
    ui::move_to(c.show, x, y, scale(140), scale(22));
    y += scale(24);
    ui::move_to(c.remember, x, y, scale(140), scale(22));
    ui::move_to(c.auto_login, x + scale(150), y, scale(140), scale(22));
    y += scale(28);
    if super::online::DEV_LOOPBACK_HTTP {
        ui::move_to(c.server_label, x, y, w, label_h);
        y += label_h + scale(2);
        ui::move_to(c.server, x, y, w, field_h);
        y += field_h + scale(10);
    }
    ui::move_to(c.online_btn, x, y, scale(150), scale(34));
    ui::move_to(c.online_register_btn, x + scale(158), y, scale(150), scale(34));
    y += scale(42);
    ui::move_to(c.online_recovery_btn, x, y, scale(200), scale(28));
    y += scale(38);
    ui::move_to(c.error, x, y, w, scale(44));
}

fn layout_online_vault(
    c: &OnlineFormControls,
    x: i32,
    mut y: i32,
    w: i32,
    setup: bool,
    unavailable: bool,
) {
    let label_h = scale(20);
    let field_h = scale(30);
    ui::move_to(c.title, x, y, w, scale(32));
    y += scale(42);
    ui::move_to(c.hint, x, y, w, scale(56));
    y += scale(66);
    ui::move_to(c.vault_account_label, x, y, w, scale(22));
    y += scale(30);
    if !unavailable {
        ui::move_to(c.vault_pw_label, x, y, w, label_h);
        y += label_h + scale(4);
        ui::move_to(c.vault_pw, x, y, w, field_h);
        y += field_h + scale(8);
        ui::move_to(c.vault_show, x, y, scale(140), scale(24));
        y += scale(32);
        if setup {
            ui::move_to(c.vault_pw2_label, x, y, w, label_h);
            y += label_h + scale(4);
            ui::move_to(c.vault_pw2, x, y, w, field_h);
            y += field_h + scale(14);
        }
    }
    if !unavailable {
        if w >= scale(420) {
            ui::move_to(c.vault_unlock_btn, x, y, scale(170), scale(36));
            ui::move_to(c.vault_hello_btn, x + scale(186), y, scale(220), scale(36));
            y += scale(44);
        } else {
            ui::move_to(c.vault_unlock_btn, x, y, scale(170), scale(36));
            y += scale(42);
            ui::move_to(c.vault_hello_btn, x, y, scale(220), scale(36));
            y += scale(44);
        }
    }
    ui::move_to(c.vault_recovery_btn, x, y, scale(150), scale(30));
    ui::move_to(c.vault_logout_btn, x + scale(158), y, scale(150), scale(30));
    y += scale(40);
    ui::move_to(c.error, x, y, w, scale(56));
}

fn layout_inner(hwnd: HWND) {
    let (cw, ch) = ui::client_size(hwnd);

    let (mode, font, font_icon_sm, column_widths) = {
        let state = app::state();
        (
            state.mode,
            state.font,
            state.font_icon_sm,
            state.settings.column_widths.clone(),
        )
    };

    // 先拷出句柄并结束 st(hwnd) 借用再排版:ui::move_to 会同步重绘可见控件,
    // STATIC 的 WM_PAINT 会向父窗口发 WM_CTLCOLORSTATIC → on_ctlcolor_static
    // 再次 st(hwnd);设列宽也会同步回发 WM_NOTIFY。持有 &mut MainUi 跨过这些
    // 调用会形成别名,所以统一先完成快照。
    if super::ONLINE_CLIENT && mode == Mode::Unlock {
        let online_layout = {
            let state = app::state();
            if !state.vault.is_unlocked() && !state.online_state.active {
                Some((
                    state.online_state.stage(),
                    state.online_state.vault_setup
                        && !state.online_state.vault_setup_unavailable,
                    state.online_state.vault_setup_unavailable,
                ))
            } else {
                None
            }
        };
        if let Some((stage, setup, unavailable)) = online_layout {
            let controls = {
                let s = st(hwnd);
                OnlineFormControls {
                    title: s.unlock_title,
                    hint: s.unlock_hint,
                    error: s.unlock_error,
                    account_label: s.online_account_label,
                    account: s.online_account,
                    pw_label: s.online_pw_label,
                    pw: s.online_pw,
                    show: s.online_show,
                    remember: s.online_remember,
                    auto_login: s.online_auto_login,
                    server_label: s.online_server_label,
                    server: s.online_server,
                    online_btn: s.online_btn,
                    online_register_btn: s.online_register_btn,
                    online_recovery_btn: s.online_recovery_btn,
                    vault_account_label: s.vault_account_label,
                    vault_pw_label: s.vault_pw_label,
                    vault_pw: s.vault_pw,
                    vault_pw2_label: s.vault_pw2_label,
                    vault_pw2: s.vault_pw2,
                    vault_show: s.vault_show,
                    vault_unlock_btn: s.vault_unlock_btn,
                    vault_hello_btn: s.vault_hello_btn,
                    vault_recovery_btn: s.vault_recovery_btn,
                    vault_logout_btn: s.vault_logout_btn,
                }
            };
            let content_h = match stage {
                crate::win::online::state::OnlineStage::Login => 450,
                _ if setup && !unavailable => 480,
                _ => 400,
            };
            let panel_w = scale(520).min((cw - scale(48)).max(scale(320)));
            let x = ((cw - panel_w) / 2).max(scale(16));
            let top = ((ch - scale(content_h)) / 2).clamp(scale(16), scale(140));
            match stage {
                crate::win::online::state::OnlineStage::Login => {
                    layout_online_login(&controls, x, top, panel_w);
                }
                _ => {
                    layout_online_vault(
                        &controls,
                        x,
                        top,
                        panel_w,
                        setup && !unavailable,
                        unavailable,
                    );
                }
            }
            return;
        }
    }

    if mode == Mode::Unlock || mode == Mode::Create {
        let create = mode == Mode::Create;
        let controls = {
            let s = st(hwnd);
            if create {
                FormControls {
                    title: s.create_title,
                    hint: s.create_hint,
                    path_label: s.create_path_label,
                    path: s.create_path,
                    pw_label: s.create_pw_label,
                    pw: s.create_pw,
                    show: s.create_show,
                    btn: s.create_btn,
                    error: s.create_error,
                    hello_btn: HWND::default(),
                    forgot_btn: HWND::default(),
                    goto_create_btn: HWND::default(),
                    online_btn: HWND::default(),
                    online_register_btn: HWND::default(),
                    strength: s.create_strength,
                    pw2_label: s.create_pw2_label,
                    pw2: s.create_pw2,
                }
            } else {
                FormControls {
                    title: s.unlock_title,
                    hint: s.unlock_hint,
                    path_label: s.unlock_path_label,
                    path: s.unlock_path,
                    pw_label: s.unlock_pw_label,
                    pw: s.unlock_pw,
                    show: s.unlock_show,
                    btn: s.unlock_btn,
                    error: s.unlock_error,
                    hello_btn: s.hello_btn,
                    forgot_btn: s.forgot_btn,
                    goto_create_btn: s.goto_create_btn,
                    online_btn: s.online_btn,
                    online_register_btn: s.online_register_btn,
                    strength: HWND::default(),
                    pw2_label: HWND::default(),
                    pw2: HWND::default(),
                }
            }
        };
        // 表单形态:面板限宽并居中,避免最大化后控件被拉得又扁又长。
        let online_only = super::ONLINE_CLIENT && mode == Mode::Unlock;
        let content_h = if online_only {
            240
        } else if mode == Mode::Unlock {
            500
        } else {
            560
        };
        let panel_w = scale(560).min((cw - scale(48)).max(scale(320)));
        let x = ((cw - panel_w) / 2).max(scale(16));
        let top = ((ch - scale(content_h)) / 2).clamp(scale(16), scale(140));
        layout_form(&controls, x, top, panel_w, create, online_only);
        return;
    }

    let pad = scale(20);

    if mode == Mode::Bin {
        let (
            bin_title,
            bin_restore_btn,
            bin_purge_btn,
            bin_empty_btn,
            bin_back_btn,
            bin_list,
            bin_empty_hint,
            bin_empty_icon,
        ) = {
            let s = st(hwnd);
            (
                s.bin_title,
                s.bin_restore_btn,
                s.bin_purge_btn,
                s.bin_empty_btn,
                s.bin_back_btn,
                s.bin_list,
                s.bin_empty_hint,
                s.bin_empty_icon,
            )
        };
        let w = cw - pad * 2;
        ui::move_to(bin_title, pad, pad, w, scale(30));
        // 操作按钮上移到原来说明文字的位置,列表随之向上扩展。
        let by = pad + scale(36);
        ui::move_to(bin_restore_btn, pad, by, scale(110), scale(34));
        ui::move_to(bin_purge_btn, pad + scale(122), by, scale(120), scale(34));
        ui::move_to(bin_empty_btn, pad + scale(254), by, scale(130), scale(34));
        ui::move_to(bin_back_btn, pad + scale(396), by, scale(120), scale(34));
        let list_y = pad + scale(78);
        let list_h = (ch - list_y - pad).max(scale(80));
        ui::move_to(bin_list, pad, list_y, w, list_h);
        // 同主列表:空状态提示内缩,避免盖住列表边框(见上面的注释)。
        let overlay_x = pad + scale(3);
        let overlay_w = (w - scale(6)).max(scale(40));
        ui::move_to(
            bin_empty_hint,
            overlay_x,
            list_y + list_h / 2 - scale(12),
            overlay_w,
            scale(24),
        );
        ui::move_to(
            bin_empty_icon,
            overlay_x,
            list_y + list_h / 2 - scale(60),
            overlay_w,
            scale(40),
        );
        let bin_percents: Vec<i32> = BIN_LIST_COLUMNS.iter().map(|c| c.2).collect();
        set_list_columns(bin_list, w, &bin_percents);
        return;
    }

    let (
        new_btn,
        gen_btn,
        bin_btn,
        lock_btn,
        logout_btn,
        sort_combo,
        search_icon,
        search,
        tag_label,
        tag_list,
        cat_tabs,
        fav_only_btn,
        list,
        empty_hint,
        empty_icon,
        status,
    ) = {
        let s = st(hwnd);
        (
            s.new_btn,
            s.gen_btn,
            s.bin_btn,
            s.lock_btn,
            s.logout_btn,
            s.sort_combo,
            s.search_icon,
            s.search,
            s.tag_label,
            s.tag_list,
            s.cat_tabs,
            s.fav_only_btn,
            s.list,
            s.empty_hint,
            s.empty_icon,
            s.status,
        )
    };

    // 已解锁形态
    let margin = scale(10);
    let btn_w = scale(88);
    let btn_h = scale(30);
    let gap = scale(6);
    let mut x = margin;
    for b in [new_btn, gen_btn, bin_btn] {
        ui::move_to(b, x, margin, btn_w, btn_h);
        x += btn_w + gap;
    }
    let right = cw - margin - btn_w;
    ui::move_to(lock_btn, right, margin, btn_w, btn_h);

    // 在线版排序下拉与登出/锁定同排;无登出按钮的本地回退形态贴近锁定按钮。
    let sort_w = scale(140);
    let sort_x = if super::ONLINE_CLIENT {
        ui::move_to(logout_btn, right - btn_w - gap, margin, btn_w, btn_h);
        right - btn_w - gap - sort_w - scale(16)
    } else {
        right - sort_w - scale(16)
    };
    ui::move_to(sort_combo, sort_x, margin, sort_w, btn_h);

    let search_y = margin + btn_h + scale(8);
    // 放大镜放在搜索框**外**的左侧:叠在框内会挡住占位文字。
    // 没有图标字体时不显示放大镜,搜索框贴回左缘。
    let search_icon_w = scale(20);
    let icon_ok = !font_icon_sm.is_invalid();
    let lead = if icon_ok { search_icon_w + scale(6) } else { 0 };
    ui::move_to(search_icon, margin, search_y + scale(4), search_icon_w, search_icon_w);
    ui::move_to(
        search,
        margin + lead,
        search_y,
        cw - margin * 2 - lead,
        scale(28),
    );

    let top = search_y + scale(28) + scale(8);
    let status_h = scale(STATUS_H);
    let body_h = (ch - top - status_h - margin).max(scale(80));

    // 左侧:标签
    let pane_w = scale(190);
    ui::move_to(tag_label, margin, top, pane_w, scale(20));
    ui::move_to(
        tag_list,
        margin,
        top + scale(22),
        pane_w,
        (body_h - scale(22)).max(scale(40)),
    );

    // 右侧:分类标签页只占顶部一条(页签那一行),条目列表放在它下面、
    // **不与标签控件重叠** —— 标签控件会绘制自己的页面边框,重叠时会把列表盖住。
    let tabs_x = margin + pane_w + scale(10);
    let tabs_w = (cw - tabs_x - margin).max(scale(200));
    let tabs_h = scale(36);

    // 「只看收藏」开关贴在页签条右侧,单独占一块:页签条是自绘的、只排一行,放不下时
    // 会把多余的页签直接裁掉,所以这个开关**不能**做成页签。
    // 文字宽度按当前字号量;字体还没就绪时量出 0,用下限兜住,免得标题被裁。
    let fav_text_w = ui::text_width(hwnd, font, FAV_ONLY_LABEL).max(scale(56));
    let fav_h = scale(30);
    let fav_w = (scale(24) + fav_text_w + scale(12)).min(tabs_w / 3);
    let strip_w = (tabs_w - fav_w - scale(10)).max(scale(120));
    ui::move_to(cat_tabs, tabs_x, top, strip_w, tabs_h);
    ui::move_to(
        fav_only_btn,
        tabs_x + tabs_w - fav_w,
        top + (tabs_h - fav_h) / 2,
        fav_w,
        fav_h,
    );

    let list_y = top + tabs_h + scale(4);
    let list_h = (body_h - tabs_h - scale(4)).max(scale(60));
    // 列表占满整行宽度(开关只占页签那一行,不与列表抢位置)。
    ui::move_to(list, tabs_x, list_y, tabs_w, list_h);
    // 空状态提示内缩几像素:它是漂浮在列表之上的,铺满整宽会把它盖在
    // 列表自绘边框上的那一段擦成缺口(「边缘断裂」的根源)。
    let overlay_x = tabs_x + scale(3);
    let overlay_w = (tabs_w - scale(6)).max(scale(40));
    ui::move_to(
        empty_hint,
        overlay_x,
        list_y + list_h / 2 - scale(12),
        overlay_w,
        scale(24),
    );
    ui::move_to(
        empty_icon,
        overlay_x,
        list_y + list_h / 2 - scale(60),
        overlay_w,
        scale(40),
    );
    ui::move_to(status, margin, ch - status_h, cw - margin * 2, status_h);

    if column_widths.len() == MAIN_LIST_COLUMNS.len() {
        for (index, &logical_w) in column_widths.iter().enumerate() {
            let target_w = scale(logical_w).max(scale(20));
            if ui::listview_get_column_width(list, index as i32) != target_w {
                ui::listview_set_column_width(list, index as i32, target_w);
            }
        }
    } else {
        let percents: Vec<i32> = MAIN_LIST_COLUMNS.iter().map(|c| c.2).collect();
        set_list_columns(list, tabs_w, &percents);
    }
}

/// 表单形态的排版:一个限宽的竖直列。
fn layout_form(s: &FormControls, x: i32, mut y: i32, w: i32, create: bool, online_only: bool) {
    let label_h = scale(20);
    let field_h = scale(30);

    if online_only {
        ui::move_to(s.title, x, y, w, scale(32));
        y += scale(42);
        ui::move_to(s.hint, x, y, w, scale(56));
        y += scale(72);
        ui::move_to(s.online_btn, x, y, scale(150), scale(36));
        ui::move_to(s.online_register_btn, x + scale(158), y, scale(150), scale(36));
        y += scale(52);
        ui::move_to(s.error, x, y, w, scale(48));
        return;
    }

    if !create {
        ui::move_to(s.title, x, y, w, scale(32));
        y += scale(42);
        ui::move_to(s.hint, x, y, w, scale(44));
        y += scale(54);
        ui::move_to(s.path_label, x, y, w, label_h);
        y += label_h + scale(4);
        ui::move_to(s.path, x, y, w, scale(22));
        y += scale(36);
        ui::move_to(s.pw_label, x, y, w, label_h);
        y += label_h + scale(4);
        ui::move_to(s.pw, x, y, w, field_h);
        y += field_h + scale(8);
        ui::move_to(s.show, x, y, scale(140), scale(24));
        y += scale(42);
        ui::move_to(s.btn, x, y, scale(150), scale(36));
        ui::move_to(s.hello_btn, x + scale(166), y, scale(250), scale(36));
        y += scale(50);
        ui::move_to(s.forgot_btn, x, y, scale(150), scale(30));
        ui::move_to(s.goto_create_btn, x + scale(166), y, scale(160), scale(30));
        // 面板最窄可到 320:在线登录与创建账号并排,各 150 宽 + 8 间隔,
        // 放在第三行左起(不再外推到 x+342,会超出窄面板右缘)。
        y += scale(36);
        ui::move_to(s.online_btn, x, y, scale(150), scale(30));
        ui::move_to(s.online_register_btn, x + scale(158), y, scale(150), scale(30));
        y += scale(44);
        ui::move_to(s.error, x, y, w, scale(48));
    } else {
        ui::move_to(s.title, x, y, w, scale(32));
        y += scale(42);
        ui::move_to(s.hint, x, y, w, scale(44));
        y += scale(54);
        ui::move_to(s.path_label, x, y, w, label_h);
        y += label_h + scale(4);
        ui::move_to(s.path, x, y, w, scale(22));
        y += scale(36);
        ui::move_to(s.pw_label, x, y, w, label_h);
        y += label_h + scale(4);
        ui::move_to(s.pw, x, y, w, field_h);
        y += field_h + scale(8);
        ui::move_to(s.show, x, y, scale(140), scale(24));
        y += scale(32);
        ui::move_to(s.strength, x, y, w, scale(22));
        y += scale(32);
        ui::move_to(s.pw2_label, x, y, w, label_h);
        y += label_h + scale(4);
        ui::move_to(s.pw2, x, y, w, field_h);
        y += field_h + scale(18);
        ui::move_to(s.btn, x, y, scale(180), scale(36));
        y += scale(50);
        ui::move_to(s.error, x, y, w, scale(48));
    }
}

/// 按百分比分配列表列宽,最后一列吃掉剩余宽度。
fn set_list_columns(list: HWND, total: i32, percents: &[i32]) {
    let mut used = 0;
    for (index, percent) in percents.iter().enumerate() {
        let width = if index + 1 == percents.len() {
            (total - used - scale(4)).max(scale(60))
        } else {
            (total * percent / 100).max(scale(60))
        };
        used += width;
        ui::listview_set_column_width(list, index as i32, width);
    }
}

// ---------- 数据刷新 ----------

fn vault_path() -> String {
    crate::paths::vault_path().to_string_lossy().into_owned()
}

fn has_quick_unlock_cache() -> bool {
    if super::ONLINE_CLIENT {
        return false;
    }
    let path = vault_path();
    let Ok(header) = VaultService::peek_header(Path::new(&path)) else {
        return false;
    };
    dpapi::load(header.vault_id, header.key_generation).is_some()
}

fn display_title(entry: &Entry) -> String {
    let title = if entry.title.trim().is_empty() {
        "(无标题)".to_string()
    } else {
        entry.title.clone()
    };
    if entry.favorite {
        format!("★ {title}")
    } else {
        title
    }
}

fn display_category(entry: &Entry) -> String {
    if entry.category.trim().is_empty() {
        UNCATEGORIZED.to_string()
    } else {
        entry.category.clone()
    }
}

fn refresh_filters(hwnd: HWND) {
    if !app::state().vault.is_unlocked() {
        return;
    }
    // 先拷出控件句柄并结束 st(hwnd) 借用,避免跨 tabs_*/listbox_*/send_msg 持有 &mut MainUi。
    let (cat_tabs, tag_list) = {
        let s = st(hwnd);
        (s.cat_tabs, s.tag_list)
    };

    // 分类 → 横向标签页(全部 / 各分类);按分类名恢复选中,不按旧下标 ——
    // 增删/重命名分类后下标会漂到别的分类上。
    let previous_index = ui::tabs_index(cat_tabs);
    let previous_category = if previous_index >= TAB_CATEGORY_BASE {
        st(hwnd)
            .category_names
            .get((previous_index - TAB_CATEGORY_BASE) as usize)
            .cloned()
    } else {
        None
    };
    let categories = app::state().vault.known_categories();
    ui::tabs_clear(cat_tabs);
    ui::tabs_add(cat_tabs, ALL_CATEGORIES);
    for name in &categories {
        ui::tabs_add(cat_tabs, name);
    }
    let selected_tab = previous_category
        .and_then(|name| categories.iter().position(|c| *c == name))
        .map(|i| TAB_CATEGORY_BASE + i as i32)
        .unwrap_or(TAB_ALL);
    ui::tabs_set_index(cat_tabs, selected_tab);
    // 缓存给 refresh_list 用:页签与它一一对应,搜索时不必每次按键都重算。
    st(hwnd).category_names = categories;

    // 标签 → 左侧列表(第 0 项为哨兵「全部标签」,仅下标 >= 1 按真实标签名恢复)。
    let previous_tag_index = ui::listbox_index(tag_list);
    let previous_tag = (previous_tag_index >= 1)
        .then(|| ui::listbox_text(tag_list, previous_tag_index));
    let tags = app::state().vault.known_tags();
    ui::listbox_clear(tag_list);
    ui::listbox_add(tag_list, ALL_TAGS);
    for name in &tags {
        ui::listbox_add(tag_list, name);
    }
    // 精确匹配且跳过哨兵下标 0:即使存在名为「全部标签」的真实标签也不会误跳回全部。
    let tag_index = previous_tag
        .and_then(|prev| tags.iter().position(|t| t == &prev).map(|i| i + 1))
        .unwrap_or(0);
    ui::send_msg(tag_list, LB_SETCURSEL, tag_index, 0);

    // 标签名可能很长:量出最宽的一项,让列表框能横向滚动。
    let max_w = std::iter::once(ALL_TAGS)
        .chain(tags.iter().map(|t| t.as_str()))
        .map(|t| ui::text_width(hwnd, app::state().font, t))
        .max()
        .unwrap_or(0);
    ui::listbox_set_horizontal_extent(tag_list, max_w + scale(20));
}

/// 筛选区与主列表总是一起重建:`refresh_filters` 必须在前,
/// `refresh_list` 要读页签与标签列表的当前选中值。
fn refresh_all(hwnd: HWND) {
    if !app::state().vault.is_unlocked() {
        return;
    }
    refresh_filters(hwnd);
    refresh_list(hwnd);
}

fn refresh_list(hwnd: HWND) {
    refresh_list_inner(hwnd, true);
}

/// 切换筛选视图(分类页签/标签/搜索/只看收藏)时统一清空选中与锚点,
/// 避免出现「切到有交集的视图保留旧框选、切到无交集视图又消失」的不一致。
fn refresh_list_clearing_selection(hwnd: HWND) {
    refresh_list_inner(hwnd, false);
}

fn refresh_list_inner(hwnd: HWND, keep_selection: bool) {
    if !app::state().vault.is_unlocked() {
        return;
    }
    // 先问"当前选中是哪些条目"并拷出控件句柄,避免跨 Win32 同步消息重入持有 &mut MainUi。
    let (selected_ids, focused_id): (HashSet<String>, Option<String>) = if keep_selection {
        (
            selected_entry_ids(hwnd).into_iter().collect(),
            focused_entry_id(hwnd),
        )
    } else {
        (HashSet::new(), None)
    };
    let (cat_tabs, tag_list, search, sort_combo, fav_only_btn, list, empty_hint, empty_icon) = {
        let s = st(hwnd);
        (
            s.cat_tabs, s.tag_list, s.search, s.sort_combo, s.fav_only_btn, s.list, s.empty_hint,
            s.empty_icon,
        )
    };

    // 空状态的提示语要区分原因,先把两份计数取出来(条目引用借到手后就不好再取)。
    let (vault_empty, no_favorites) = {
        let vault = &app::state().vault;
        (vault.entry_count() == 0, !vault.active_entries().any(|e| e.favorite))
    };

    let tab = ui::tabs_index(cat_tabs);
    let tag_index = ui::listbox_index(tag_list);
    let tag = (tag_index >= 1).then(|| ui::listbox_text(tag_list, tag_index));
    let query = ui::get_text(search).trim().to_lowercase();
    let sort = ui::combo_index(sort_combo);
    let favorites_only = ui::is_checked(fav_only_btn);

    // 分类筛选要的名字从 `refresh_filters` 的缓存里取(页签与它一一对应)。
    let category_filter = if tab == TAB_ALL {
        None
    } else {
        st(hwnd)
            .category_names
            .get((tab - TAB_CATEGORY_BASE) as usize)
            .cloned()
    };

    // 分类页签 × 标签 × 搜索词 × 只看收藏,四项「与」关系叠加;
    // 判定规则放在可移植核心 `search` 里,单测覆盖叠加语义。
    let filter = crate::search::ListFilter {
        category: category_filter.as_deref(),
        tag: tag.as_deref().filter(|t| !t.is_empty()),
        query: &query,
        favorites_only,
    };

    // 只借引用,不 clone 整个 Entry —— 否则每个条目的密码副本也会跟着复制一遍。
    // 命中评分跟着条目一起收好:筛选时算过一次,排序不再重算。
    let mut items: Vec<(&Entry, i32)> = app::state()
        .vault
        .active_entries()
        .filter_map(|e| filter.score(e).map(|score| (e, score)))
        .collect();

    // 收藏置顶、搜索命中优先这些规则都在可移植核心 `search` 里(那样才测得到);
    // 界面只负责把下拉框下标翻译成排序方式。
    crate::search::sort_scored(&mut items, crate::search::SortMode::from_combo(sort));

    let (count, selected_indices, focused_index) = {
        let s = st(hwnd);
        s.rows.clear();
        s.row_cells.clear();
        s.row_chips.clear();
        let mut sel = Vec::new();
        let mut foc = None;
        for (idx, &(entry, _)) in items.iter().enumerate() {
            if selected_ids.contains(&entry.id) {
                sel.push(idx as i32);
            }
            if focused_id.as_deref() == Some(entry.id.as_str()) {
                foc = Some(idx as i32);
            }
            s.rows.push(entry.id.clone());
            s.row_cells.push([
                display_title(entry),
                entry.username.clone(),
                entry.url.clone(),
                display_category(entry),
                entry.tags.join("、"),
                timefmt::local_string(entry.updated),
            ]);
            s.row_chips.push(entry.tags.clone());
        }
        (s.rows.len(), sel, foc)
    };

    ui::listview_set_item_count(list, count);
    // 行数没变但内容变了(比如编辑条目)时控件不会自动重画,这里显式刷新。
    ui::listview_refresh(list);

    // 先清掉旧选中:虚拟列表按索引保留控件的选中状态,原条目已被筛掉/删除时,
    // 高亮会留在别的行上;仅在同视图数据刷新/排序时按 id 恢复选中与焦点。
    if !keep_selection {
        listview_select::cancel_drag(list);
    }
    ui::listview_clear_selection(list);
    if keep_selection {
        if count > 0 && selected_indices.len() == count {
            ui::listview_select_all(list);
        } else {
            for index in selected_indices {
                ui::listview_set_selected(list, index, true);
            }
        }
        if let Some(index) = focused_index {
            ui::listview_set_focused(list, index);
        }
        listview_select::sync_anchor(list, count, focused_index);
    } else {
        listview_select::sync_anchor(list, count, None);
    }

    // 空状态:提示要说清"为什么空"。库是空的才引导新建;
    // 勾了「只看收藏」又确实没有收藏,就说明收藏;其余都是筛选没命中。
    let empty = count == 0;
    if empty {
        let (hint, glyph) = if vault_empty {
            ("还没有条目。点「新建」开始记录。", GLYPH_KEY)
        } else if favorites_only && no_favorites {
            ("还没有收藏的条目。", GLYPH_STAR)
        } else {
            ("没有符合条件的条目。", GLYPH_SEARCH)
        };
        ui::set_text(empty_hint, hint);
        ui::set_text(empty_icon, glyph);
    }
    show_empty_state(empty_hint, empty_icon, empty);
    if empty {
        // 行数变少/清空时旧网格线可能残留:整块擦除重画一次。
        ui::listview_clean_repaint(list);
    }

    update_status(hwnd);
}

fn refresh_bin(hwnd: HWND) {
    if !app::state().vault.is_unlocked() {
        return;
    }
    // 同 refresh_list:先取当前全部选中并拷出句柄(st 引用不能跨 Win32 重入调用)。
    let selected_ids: HashSet<String> = selected_bin_entry_ids(hwnd).into_iter().collect();
    let focused_id = focused_bin_entry_id(hwnd);
    let (bin_list, bin_empty_hint, bin_empty_icon) = {
        let s = st(hwnd);
        (s.bin_list, s.bin_empty_hint, s.bin_empty_icon)
    };
    let retention = app::state().settings.bin_retention_days;
    let now = crate::model::now_secs();

    // 同 refresh_list:只借引用,不 clone —— 回收站条目里也有密码副本。
    let mut items: Vec<&Entry> = app::state().vault.deleted_entries().collect();
    items.sort_by_key(|a| std::cmp::Reverse(a.deleted));

    let (count, selected_indices, focused_index) = {
        let s = st(hwnd);
        s.bin_rows.clear();
        s.bin_row_cells.clear();
        let mut sel = Vec::new();
        let mut foc = None;
        for (idx, &entry) in items.iter().enumerate() {
            if selected_ids.contains(&entry.id) {
                sel.push(idx as i32);
            }
            if focused_id.as_deref() == Some(entry.id.as_str()) {
                foc = Some(idx as i32);
            }
            let deleted = entry.deleted.unwrap_or(now);
            let remaining = if retention <= 0 {
                "永久保留".to_string()
            } else {
                // 天数参与乘法:库里的值一旦异常(被手改成天文数字),普通乘法
                // 回绕后可能算出「已过期」,解锁时把回收站整块清掉 —— 用饱和运算兜住。
                let days = (deleted
                    .saturating_add(retention.saturating_mul(86_400))
                    .saturating_sub(now) as f64
                    / 86_400.0)
                    .ceil();
                format!("剩余 {} 天", days.max(0.0) as i64)
            };
            s.bin_rows.push(entry.id.clone());
            s.bin_row_cells.push([
                display_title(entry),
                entry.username.clone(),
                display_category(entry),
                timefmt::local_string(deleted),
                remaining,
            ]);
        }
        (s.bin_rows.len(), sel, foc)
    };

    ui::listview_set_item_count(bin_list, count);
    ui::listview_refresh(bin_list);

    // 选中按 id 恢复;原条目已被恢复/彻底删除时显式清除,
    // 否则虚拟列表会把高亮按索引留在别的行上。
    ui::listview_clear_selection(bin_list);
    if count > 0 && selected_indices.len() == count {
        ui::listview_select_all(bin_list);
    } else {
        for index in selected_indices {
            ui::listview_set_selected(bin_list, index, true);
        }
    }
    if let Some(index) = focused_index {
        ui::listview_set_focused(bin_list, index);
    }
    listview_select::sync_anchor(bin_list, count, focused_index);

    let empty = count == 0;
    show_empty_state(bin_empty_hint, bin_empty_icon, empty);
    if empty {
        ui::listview_clean_repaint(bin_list);
    }

    update_status(hwnd);
}

fn update_status(hwnd: HWND) {
    let s = st(hwnd);
    let vault = &app::state().vault;
    let total = vault.entry_count();
    let bin = vault.deleted_count();
    let bin_part = if bin > 0 {
        format!(" · 回收站 {bin} 条")
    } else {
        String::new()
    };
    // 开关打开时才报收藏总数;一条都没有时顺手告诉用户怎么收藏。
    let favorites = vault.active_entries().filter(|e| e.favorite).count();
    let fav_part = if ui::is_checked(s.fav_only_btn) {
        if favorites == 0 {
            " · 还没有收藏：在列表里右键选「收藏」".to_string()
        } else {
            format!(" · 收藏 {favorites} 条")
        }
    } else {
        String::new()
    };
    let selected_count = if app::state().mode == Mode::Bin {
        ui::listview_selected_count(s.bin_list)
    } else {
        ui::listview_selected_count(s.list)
    };
    let sel_part = if selected_count >= 2 {
        format!(" · 已选中 {selected_count} 条")
    } else {
        String::new()
    };
    // 在线模式在状态栏第一行末尾挂一个状态指示(单机模式为空串)。
    let online_part = {
        let label = app::state().online_state.label();
        if label.is_empty() {
            String::new()
        } else {
            format!(" · {label}")
        }
    };
    // 有改动没能落盘:必须一直挂在状态栏上,不能只在出错那一下弹个框。
    // 这些改动**不丢数据**(下次任何一次成功保存都会一并写出),但会随锁定消失,
    // 也不能说成「已保存」——两边都不能骗用户。
    ui::set_text(
        s.status,
        &format!(
            "共 {total} 条，显示 {}{bin_part}{fav_part}{sel_part}{online_part}\r\n{}{}",
            s.rows.len(),
            vault_path_text(),
            unsaved_note(),
        ),
    );
}

/// 状态栏第二行显示的密码本路径(未解锁时为空串)。
fn vault_path_text() -> String {
    app::state()
        .vault
        .path()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// 「有改动未落盘」的提示片段;没有就返回空串。
///
/// 单拎出来是因为**每一条**状态栏文字都得带上它 ——「已复制密码」「已收藏」这类
/// 临时反馈是直接 `set_text` 覆盖整行的,顺手就把警告抹掉了,而那正是最不该
/// 消失的时刻(用户刚看到一条「保存失败」,下一手操作就把提示擦掉,等于没提示)。
fn unsaved_note() -> &'static str {
    if app::state().vault.has_unsaved_changes() {
        " · ⚠ 有改动未保存；锁定或退出会丢失"
    } else {
        ""
    }
}

/// 覆盖状态栏显示一条临时反馈,并保留「未落盘」警告与路径行。
fn flash_status(hwnd: HWND, message: &str) {
    ui::set_text(
        st(hwnd).status,
        &format!("{message}{}\r\n{}", unsaved_note(), vault_path_text()),
    );
}

/// 有未落盘改动时,先试着补一次保存;成功就当无事发生。
///
/// 返回 `false` 表示用户选择放弃(丢掉这些改动),调用方应当中止当前动作。
fn confirm_discard_unsaved(hwnd: HWND, what: &str) -> bool {
    if !app::state().vault.has_unsaved_changes() {
        return true;
    }
    // 先给一次机会:很多时候失败是暂时的(杀软占住文件、同步冲突刚过去)。
    match app::state().vault.save() {
        Ok(()) => true,
        Err(e) => ui::confirm(
            hwnd,
            &format!(
                "有改动未保存（{e}）。\n\n{what}会丢弃这些改动，确定继续吗？"
            ),
            "改动未保存",
        ),
    }
}

fn selected_entry_ids(hwnd: HWND) -> Vec<String> {
    let s = st(hwnd);
    ui::listview_selected_indices(s.list)
        .into_iter()
        .filter_map(|index| s.rows.get(index as usize).cloned())
        .collect()
}

fn selected_entry_id(hwnd: HWND) -> Option<String> {
    let ids = selected_entry_ids(hwnd);
    if ids.len() == 1 {
        ids.into_iter().next()
    } else {
        None
    }
}

fn focused_entry_id(hwnd: HWND) -> Option<String> {
    let s = st(hwnd);
    let index = ui::listview_focused_index(s.list);
    if index < 0 {
        return None;
    }
    s.rows.get(index as usize).cloned()
}

/// 回收站列表当前选中的全部条目 id。
fn selected_bin_entry_ids(hwnd: HWND) -> Vec<String> {
    let s = st(hwnd);
    ui::listview_selected_indices(s.bin_list)
        .into_iter()
        .filter_map(|index| s.bin_rows.get(index as usize).cloned())
        .collect()
}

/// 当前回收站(已删除)条目的全部 id(清空回收站用)。
fn deleted_entry_ids() -> Vec<String> {
    app::state()
        .vault
        .deleted_entries()
        .map(|entry| entry.id.clone())
        .collect()
}

fn focused_bin_entry_id(hwnd: HWND) -> Option<String> {
    let s = st(hwnd);
    let index = ui::listview_focused_index(s.bin_list);
    if index < 0 {
        return None;
    }
    s.bin_rows.get(index as usize).cloned()
}

/// 列表选中集合变化通知:刷新状态栏的「已选中 N 条」计数。
pub fn on_list_selection_changed(hwnd: HWND) {
    if !app::state().vault.is_unlocked() {
        return;
    }
    update_status(hwnd);
}

/// 双击某行时由列表子类**同步**调用:立刻把当前行号对应的条目 id 存下来,
/// 再投递 `TSM_LIST_ACTIVATE` 异步弹出详情(既不在鼠标 handler 里跑模态,又避免重排竞态)。
pub(crate) fn queue_list_activate(hwnd: HWND, list: HWND, row: usize) {
    if app::state().mode != Mode::Unlocked || !app::state().vault.is_unlocked() {
        return;
    }
    let s = st(hwnd);
    if list != s.list {
        return;
    }
    let Some(id) = s.rows.get(row).cloned() else {
        return;
    };
    s.pending_activate_id = Some(id);
    ui::post_message(hwnd, TSM_LIST_ACTIVATE, 0, 0);
}

/// 异步消费双击捕获的条目 id 并打开只读详情。
pub fn on_list_activate(hwnd: HWND) {
    let id = st(hwnd).pending_activate_id.take();
    if app::state().mode != Mode::Unlocked || !app::state().vault.is_unlocked() {
        return;
    }
    if let Some(id) = id {
        show_detail_by_id(hwnd, &id);
    }
}

/// 单次扫描条目表,计算选中集合的 `(all_fav, common_category)`。
///
/// 避免右键批量菜单和批量收藏对每个选中 id 反复线性扫描全部条目(O(N×M))。
fn summarize_selected(ids: &[String]) -> (bool, Option<String>) {
    if ids.is_empty() {
        return (false, None);
    }
    let Some(doc) = app::state().vault.document() else {
        return (false, None);
    };
    let targets: HashSet<&str> = ids.iter().map(String::as_str).collect();
    let mut matched = 0usize;
    let mut all_fav = true;
    let mut common_cat: Option<&str> = None;
    let mut mixed_cat = false;

    for entry in &doc.entries {
        if !targets.contains(entry.id.as_str()) {
            continue;
        }
        matched += 1;
        if !entry.favorite {
            all_fav = false;
        }
        if !mixed_cat {
            match common_cat {
                None => common_cat = Some(entry.category.as_str()),
                Some(prev) if prev != entry.category.as_str() => {
                    mixed_cat = true;
                    common_cat = None;
                }
                Some(_) => {}
            }
        }
        if matched >= targets.len() {
            break;
        }
    }

    if matched < targets.len() {
        all_fav = false;
        common_cat = None;
    }
    (all_fav, common_cat.map(str::to_string))
}

pub(crate) fn with_entry<R>(id: &str, f: impl FnOnce(&Entry) -> R) -> Option<R> {
    app::state()
        .vault
        .document()?
        .entries
        .iter()
        .find(|e| e.id == id)
        .map(f)
}

/// 模态对话框返回后检查库是否仍处于可操作状态(对话框打开期间可能发生锁屏锁定)。
fn is_unlocked_mode() -> bool {
    let state = app::state();
    state.mode == Mode::Unlocked && state.vault.is_unlocked()
}

/// 模态对话框关闭并重新启用主窗口后,若库已在对话框期间被锁,把焦点还给解锁密码框。
pub(crate) fn restore_focus_after_modal(owner: HWND) {
    let (same_window, needs_focus, online_active) = {
        let state = app::state();
        (
            owner == state.main,
            state.mode == Mode::Unlock && !state.vault.is_unlocked(),
            state.online_state.active,
        )
    };
    if same_window && needs_focus {
        if super::ONLINE_CLIENT {
            if !crate::win::online::session::login_busy() && !online_active {
                ui::set_focus(st(owner).online_btn);
            }
        } else {
            ui::set_focus(st(owner).unlock_pw);
        }
    }
}

// ---------- 命令处理 ----------

pub fn on_command(hwnd: HWND, id: usize, code: u16) {
    match id {
        // --- 解锁 ---
        ID_UNLOCK_SHOW if code == BN_CLICKED && !super::ONLINE_CLIENT => {
            let s = st(hwnd);
            let reveal = ui::is_checked(s.unlock_show);
            ui::set_password_char(s.unlock_pw, if reveal { None } else { Some(MASK_CHAR) });
        }
        ID_UNLOCK_BTN if code == BN_CLICKED && !super::ONLINE_CLIENT => unlock_with_password(hwnd),
        ID_HELLO_BTN if code == BN_CLICKED && !super::ONLINE_CLIENT => unlock_with_hello(hwnd),
        ID_FORGOT_BTN if code == BN_CLICKED => {
            if super::ONLINE_CLIENT {
                return;
            }
            if crate::win::online::session::login_busy() {
                set_unlock_error(hwnd, "在线操作正在进行，请稍候…");
                return;
            }
            let path = vault_path();
            if dlg_recovery::show_recover(hwnd, &path) {
                after_unlock(hwnd);
            }
        }
        ID_ONLINE_SHOW if code == BN_CLICKED && super::ONLINE_CLIENT => {
            let s = st(hwnd);
            let reveal = ui::is_checked(s.online_show);
            ui::set_password_char(s.online_pw, if reveal { None } else { Some(MASK_CHAR) });
        }
        ID_ONLINE_ACCOUNT if code == CBN_DROPDOWN && super::ONLINE_CLIENT => {
            st(hwnd).online_account_dropdown_open.set(true);
        }
        ID_ONLINE_ACCOUNT if code == CBN_CLOSEUP && super::ONLINE_CLIENT => {
            st(hwnd).online_account_dropdown_open.set(false);
        }
        ID_ONLINE_ACCOUNT if code == CBN_SELCHANGE && super::ONLINE_CLIENT => {
            if !st(hwnd).online_account_dropdown_open.get()
                && !st(hwnd).online_account_programmatic.get()
            {
                online_account_selected(hwnd, false);
            }
        }
        ID_ONLINE_ACCOUNT if code == CBN_SELENDOK && super::ONLINE_CLIENT => {
            if st(hwnd).online_account_dropdown_open.get() {
                online_account_selected(hwnd, true);
            }
        }
        ID_ONLINE_ACCOUNT if code == CBN_SELENDCANCEL && super::ONLINE_CLIENT => {}
        ID_ONLINE_ACCOUNT if code == CBN_EDITCHANGE && super::ONLINE_CLIENT => {
            online_account_edited(hwnd);
        }
        ID_ONLINE_BTN if code == BN_CLICKED => online_login(hwnd),
        ID_ONLINE_REGISTER_BTN if code == BN_CLICKED => online_register(hwnd),
        ID_ONLINE_RECOVERY_BTN if code == BN_CLICKED && super::ONLINE_CLIENT => {
            online_recovery(hwnd);
        }
        ID_VAULT_SHOW if code == BN_CLICKED && super::ONLINE_CLIENT => {
            let s = st(hwnd);
            let reveal = ui::is_checked(s.vault_show);
            let ch = if reveal { None } else { Some(MASK_CHAR) };
            ui::set_password_char(s.vault_pw, ch);
            ui::set_password_char(s.vault_pw2, ch);
        }
        ID_VAULT_UNLOCK_BTN if code == BN_CLICKED && super::ONLINE_CLIENT => {
            online_vault_submit(hwnd);
        }
        ID_VAULT_HELLO_BTN if code == BN_CLICKED && super::ONLINE_CLIENT => {
            online_vault_hello(hwnd);
        }
        ID_VAULT_RECOVERY_BTN if code == BN_CLICKED && super::ONLINE_CLIENT => {
            online_recovery(hwnd);
        }
        ID_VAULT_LOGOUT_BTN if code == BN_CLICKED && super::ONLINE_CLIENT => {
            online_logout(hwnd, false);
        }
        ID_LOGOUT_BTN if code == BN_CLICKED && super::ONLINE_CLIENT => {
            online_logout(hwnd, true);
        }
        ID_GOTO_CREATE_BTN if code == BN_CLICKED => {
            if super::ONLINE_CLIENT {
                return;
            }
            if crate::win::online::session::login_busy() {
                set_unlock_error(hwnd, "在线操作正在进行，请稍候…");
                return;
            }
            {
                let state = app::state();
                // 只有尚未解锁的形态才允许切到创建页;已解锁时绝不能把界面切走。
                if state.vault.is_unlocked() || !matches!(state.mode, Mode::Unlock | Mode::Create)
                {
                    return;
                }
                state.mode = Mode::Create;
            }
            apply_mode(hwnd);
            ui::set_focus(st(hwnd).create_pw);
        }

        // --- 创建(本地版专属)---
        ID_CREATE_SHOW if code == BN_CLICKED && !super::ONLINE_CLIENT => {
            let s = st(hwnd);
            let reveal = ui::is_checked(s.create_show);
            let ch = if reveal { None } else { Some(MASK_CHAR) };
            ui::set_password_char(s.create_pw, ch);
            ui::set_password_char(s.create_pw2, ch);
        }
        ID_CREATE_PW if code == EN_CHANGE && !super::ONLINE_CLIENT => {
            let s = st(hwnd);
            let value = ui::get_secret(s.create_pw);
            let (hint, score) =
                strength_line(&value, "建议至少 12 位，混合大小写字母、数字与符号。");
            ui::set_text(s.create_strength, &hint);
            s.create_strength_score = score;
            ui::invalidate(s.create_strength);
        }
        ID_CREATE_BTN if code == BN_CLICKED && !super::ONLINE_CLIENT => create_vault(hwnd),

        // --- 列表 ---
        ID_NEW_BTN if code == BN_CLICKED => new_entry(hwnd),
        ID_SEARCH if code == EN_CHANGE => refresh_list_clearing_selection(hwnd),
        // 点在放大镜上等同于点搜索框。
        ID_SEARCH_ICON => ui::set_focus(st(hwnd).search),
        ID_FAV_ONLY_BTN if code == BN_CLICKED => {
            save_favorites_only(hwnd);
            refresh_list_clearing_selection(hwnd);
        }
        ID_TAG_LIST if code == LBN_SELCHANGE => refresh_list_clearing_selection(hwnd),
        ID_SORT_COMBO if code == CBN_SELCHANGE => refresh_list(hwnd),
        ID_GEN_BTN if code == BN_CLICKED => {
            dlg_generator::show(hwnd, false);
        }
        ID_BIN_BTN if code == BN_CLICKED => {
            if !app::state().vault.is_unlocked() {
                return;
            }
            app::state().mode = Mode::Bin;
            refresh_bin(hwnd);
            apply_mode(hwnd);
        }
        ID_LOCK_BTN if code == BN_CLICKED => lock_vault(hwnd, true, "manual"),

        // --- 回收站 ---
        ID_BIN_RESTORE_BTN if code == BN_CLICKED => {
            let online = app::state().vault.is_online_mirror();
            if online && !online_write_ready(hwnd) {
                return;
            }
            let ids = selected_bin_entry_ids(hwnd);
            if !ids.is_empty() {
                if online {
                    submit_online_write(
                        hwnd,
                        crate::win::online::OnlineWrite::RestoreFromBin { ids },
                        "恢复",
                    );
                    return;
                }
                if let Err(e) = app::state().vault.restore_entries_from_bin(&ids) {
                    report_op_failed(hwnd, &e, "恢复失败");
                }
                refresh_filters(hwnd);
                refresh_bin(hwnd);
            }
        }
        ID_BIN_PURGE_BTN if code == BN_CLICKED => {
            let online = app::state().vault.is_online_mirror();
            if online && !online_write_ready(hwnd) {
                return;
            }
            let ids = selected_bin_entry_ids(hwnd);
            let prompt = if ids.len() == 1 {
                "彻底删除后无法恢复，确定继续吗？".to_string()
            } else {
                format!("彻底删除选中的 {} 个条目后无法恢复，确定继续吗？", ids.len())
            };
            if !ids.is_empty() && ui::confirm(hwnd, &prompt, "彻底删除") {
                if app::state().mode != Mode::Bin || !app::state().vault.is_unlocked() {
                    apply_mode(hwnd);
                    return;
                }
                if online {
                    submit_online_write(
                        hwnd,
                        crate::win::online::OnlineWrite::Purge { ids },
                        "彻底删除",
                    );
                    return;
                }
                if let Err(e) = app::state().vault.purge_entries(&ids) {
                    report_save_failed(hwnd, &e);
                }
                refresh_bin(hwnd);
            }
        }
        ID_BIN_EMPTY_BTN if code == BN_CLICKED => {
            let online = app::state().vault.is_online_mirror();
            if online && !online_write_ready(hwnd) {
                return;
            }
            if app::state().vault.deleted_count() == 0 {
                return;
            }
            if ui::confirm(hwnd, "将彻底删除回收站中的所有条目，确定继续吗？", "清空回收站") {
                if app::state().mode != Mode::Bin || !app::state().vault.is_unlocked() {
                    apply_mode(hwnd);
                    return;
                }
                if online {
                    // 在线:回收站里所有条目的 ID 逐条彻底删除(在线镜像的回收站条目
                    // 就是 deleted != None 的那些)。
                    let ids = deleted_entry_ids();
                    if !ids.is_empty() {
                        submit_online_write(
                            hwnd,
                            crate::win::online::OnlineWrite::Purge { ids },
                            "清空回收站",
                        );
                    }
                    return;
                }
                if let Err(e) = app::state().vault.empty_bin() {
                    report_op_failed(hwnd, &e, "清空失败");
                }
                refresh_bin(hwnd);
            }
        }
        ID_BIN_BACK_BTN if code == BN_CLICKED => {
            if !app::state().vault.is_unlocked() {
                return;
            }
            app::state().mode = Mode::Unlocked;
            refresh_all(hwnd);
            apply_mode(hwnd);
        }
        _ => {}
    }
}

/// 「标签」列的微标签绘制:一排描边小圆角块,选中行改用白色描边与文字。
///
/// 单元格放不下时在末尾画「…」;行内没有标签就保持空白。
fn paint_tag_chips(
    hwnd: HWND,
    list: HWND,
    hdc: windows::Win32::Graphics::Gdi::HDC,
    row_rect: &RECT,
    row: usize,
) {
    use windows::Win32::Foundation::COLORREF;
    use windows::Win32::Graphics::Gdi::{
        CreatePen, DeleteObject, DrawTextW, GetStockObject, RoundRect, SelectObject, SetBkMode,
        SetTextColor, BACKGROUND_MODE, DRAW_TEXT_FORMAT, HGDIOBJ, NULL_BRUSH, PS_SOLID,
    };

    let s = st(hwnd);
    let Some(tags) = s.row_chips.get(row) else {
        return;
    };
    if tags.is_empty() || s.grid_columns.len() <= TAGS_COLUMN {
        return;
    }

    // 标签列左右边界 = 行左缘 + 前面几列的宽度之和。
    let mut left = row_rect.left;
    for width in &s.grid_columns[..TAGS_COLUMN] {
        left += *width;
    }
    let right = left + s.grid_columns[TAGS_COLUMN];

    let selected = ui::send_msg(list, LVM_GETITEMSTATE, row, LVIS_SELECTED as isize) as u32
        & LVIS_SELECTED
        != 0;
    // 选中且列表持有焦点时,系统把行底画成主色蓝、行文字变白,芯片跟着反白;
    // 列表失焦后的选中行是浅色底+深色字,再沿用白芯片就看不见了。
    let (border, text_color) = if selected && ui::has_focus(list) {
        (ACCENT_TEXT, ACCENT_TEXT)
    } else {
        (CHIP_BORDER, CHIP_TEXT)
    };

    let font = app::state().font;
    let pad = scale(6);
    let gap = scale(4);
    let chip_h = scale(20);
    let y = row_rect.top + (row_rect.bottom - row_rect.top - chip_h) / 2;
    let limit = right - scale(6);
    let mut x = left + scale(6);

    unsafe {
        let pen = CreatePen(PS_SOLID, 1, COLORREF(border));
        let old_pen = SelectObject(hdc, HGDIOBJ(pen.0));
        let old_brush = SelectObject(hdc, GetStockObject(NULL_BRUSH));
        SetBkMode(hdc, BACKGROUND_MODE(1)); // TRANSPARENT
        SetTextColor(hdc, COLORREF(text_color));
        let old_font = SelectObject(hdc, HGDIOBJ(font.0));

        let mut overflow = false;
        for tag in tags {
            let chip_w = ui::text_width(list, font, tag).max(1) + pad * 2;
            if x + chip_w > limit {
                overflow = true;
                break;
            }
            let _ = RoundRect(hdc, x, y, x + chip_w, y + chip_h, scale(6), scale(6));
            let mut wide: Vec<u16> = tag.encode_utf16().collect();
            let mut cell = RECT {
                left: x,
                top: y,
                right: x + chip_w,
                bottom: y + chip_h,
            };
            DrawTextW(
                hdc,
                &mut wide,
                &mut cell,
                DRAW_TEXT_FORMAT(DT_CENTER | DT_VCENTER | DT_SINGLELINE),
            );
            x += chip_w + gap;
        }
        if overflow && x + scale(10) <= limit {
            let mut wide: Vec<u16> = "…".encode_utf16().collect();
            let mut cell = RECT {
                left: x,
                top: y,
                right: limit,
                bottom: y + chip_h,
            };
            DrawTextW(
                hdc,
                &mut wide,
                &mut cell,
                DRAW_TEXT_FORMAT(DT_LEFT | DT_VCENTER | DT_SINGLELINE),
            );
        }

        SelectObject(hdc, old_font);
        SelectObject(hdc, old_brush);
        SelectObject(hdc, old_pen);
        let _ = DeleteObject(HGDIOBJ(pen.0));
    }
}

/// 左侧标签列表的自绘:每一项是一个圆角小芯片(与列表里的标签同款画法);
/// 当前筛选中的那一项用主色填充,其余是描边样式。
pub fn on_draw_item(lparam: LPARAM) -> isize {
    use windows::Win32::Foundation::COLORREF;
    use windows::Win32::Graphics::Gdi::{
        CreatePen, CreateSolidBrush, DeleteObject, DrawTextW, FillRect, GetStockObject, RoundRect,
        SelectObject, SetBkMode, SetTextColor, BACKGROUND_MODE, DRAW_TEXT_FORMAT, HGDIOBJ,
        NULL_BRUSH, PS_SOLID,
    };
    use windows::Win32::UI::Controls::{DRAWITEMSTRUCT, ODS_SELECTED};

    let dis = unsafe { &*(lparam.0 as *const DRAWITEMSTRUCT) };
    if dis.CtlID != ID_TAG_LIST as u32 || dis.itemID == u32::MAX {
        return 0;
    }
    let list = dis.hwndItem;
    let text = ui::listbox_text(list, dis.itemID as i32);
    let selected = dis.itemState.0 & ODS_SELECTED.0 != 0;
    let rc = dis.rcItem;

    let font = app::state().font;
    let pad = scale(7);
    let chip_h = scale(20);
    let x = rc.left + scale(2);
    let y = rc.top + ((rc.bottom - rc.top) - chip_h) / 2;
    let w = ui::text_width(list, font, &text).max(1) + pad * 2;

    unsafe {
        // 行底色:整行铺白,芯片之外保持列表背景。
        let bg = CreateSolidBrush(COLORREF(0x00FF_FFFF));
        FillRect(dis.hDC, &rc, bg);
        let _ = DeleteObject(HGDIOBJ(bg.0));

        let old_font = SelectObject(dis.hDC, HGDIOBJ(font.0));
        if selected {
            let brush = CreateSolidBrush(COLORREF(ACCENT));
            let pen = CreatePen(PS_SOLID, 1, COLORREF(ACCENT));
            let old_brush = SelectObject(dis.hDC, HGDIOBJ(brush.0));
            let old_pen = SelectObject(dis.hDC, HGDIOBJ(pen.0));
            let _ = RoundRect(dis.hDC, x, y, x + w, y + chip_h, scale(8), scale(8));
            SelectObject(dis.hDC, old_pen);
            SelectObject(dis.hDC, old_brush);
            let _ = DeleteObject(HGDIOBJ(pen.0));
            let _ = DeleteObject(HGDIOBJ(brush.0));
        } else {
            let pen = CreatePen(PS_SOLID, 1, COLORREF(CHIP_BORDER));
            let old_pen = SelectObject(dis.hDC, HGDIOBJ(pen.0));
            let old_brush = SelectObject(dis.hDC, GetStockObject(NULL_BRUSH));
            let _ = RoundRect(dis.hDC, x, y, x + w, y + chip_h, scale(8), scale(8));
            SelectObject(dis.hDC, old_brush);
            SelectObject(dis.hDC, old_pen);
            let _ = DeleteObject(HGDIOBJ(pen.0));
        }

        SetBkMode(dis.hDC, BACKGROUND_MODE(1)); // TRANSPARENT
        SetTextColor(dis.hDC, COLORREF(if selected { ACCENT_TEXT } else { CHIP_TEXT }));
        let mut wide: Vec<u16> = text.encode_utf16().collect();
        let mut cell = RECT {
            left: x,
            top: y,
            right: x + w,
            bottom: y + chip_h,
        };
        DrawTextW(
            dis.hDC,
            &mut wide,
            &mut cell,
            DRAW_TEXT_FORMAT(DT_CENTER | DT_VCENTER | DT_SINGLELINE),
        );
        SelectObject(dis.hDC, old_font);
    }
    0
}

/// `WM_MEASUREITEM`:标签列表的固定行高(比文字高一点,给圆角留呼吸)。
pub fn on_measure_item(lparam: LPARAM) -> isize {
    use windows::Win32::UI::Controls::MEASUREITEMSTRUCT;

    let mis = unsafe { &mut *(lparam.0 as *mut MEASUREITEMSTRUCT) };
    if mis.CtlID == ID_TAG_LIST as u32 {
        mis.itemHeight = scale(26).max(1) as u32;
    }
    0
}

pub fn on_notify(hwnd: HWND, lparam: LPARAM) -> isize {
    let header = unsafe { &*(lparam.0 as *const NMHDR) };
    let code = header.code as i32;
    let list = st(hwnd).list;
    let bin_list = st(hwnd).bin_list;

    // 自定义绘制:增强列表网格线(水平分隔线与垂直列分隔线)
    if code == NM_CUSTOMDRAW && (header.hwndFrom == list || header.hwndFrom == bin_list) {
        use windows::Win32::Graphics::Gdi::FillRect;
        use windows::Win32::UI::Controls::{
            CDDS_ITEMPOSTPAINT, CDDS_ITEMPREPAINT, CDDS_POSTPAINT, CDDS_PREPAINT, CDRF_DODEFAULT,
            CDRF_NOTIFYITEMDRAW, CDRF_NOTIFYPOSTPAINT, NMLVCUSTOMDRAW,
        };

        let lvcd = unsafe { &*(lparam.0 as *const NMLVCUSTOMDRAW) };
        let stage = lvcd.nmcd.dwDrawStage;

        if stage == CDDS_PREPAINT {
            // 列宽一个绘制周期内不会变:在预绘制阶段量一次,逐行绘制时直接用,
            // 不再每行每列各向控件问一次。
            let s = st(hwnd);
            let col_count = if header.hwndFrom == bin_list {
                BIN_LIST_COLUMNS.len()
            } else {
                MAIN_LIST_COLUMNS.len()
            };
            s.grid_columns.clear();
            for col in 0..col_count {
                s.grid_columns.push(ui::listview_get_column_width(header.hwndFrom, col as i32));
            }
            return (CDRF_NOTIFYITEMDRAW | CDRF_NOTIFYPOSTPAINT) as isize;
        }
        if stage == CDDS_POSTPAINT {
            if let Some((rc, clip_top)) = listview_select::active_marquee(header.hwndFrom) {
                listview_select::paint_marquee(lvcd.nmcd.hdc, &rc, clip_top);
            }
            return CDRF_DODEFAULT as isize;
        }
        if stage == CDDS_ITEMPREPAINT {
            return CDRF_NOTIFYPOSTPAINT as isize;
        }
        if stage == CDDS_ITEMPOSTPAINT {
            let hdc = lvcd.nmcd.hdc;
            let rc = lvcd.nmcd.rc;
            // 控件偶尔会在某些内部重绘里送来一个空的行矩形(实测 rc=(0,0,0,0),
            // 鼠标划过时偶发):照常绘制会把网格线和标签芯片画到列表顶部,
            // 留下一个错位的「标签残影」。空矩形直接跳过 —— 没有可画的区域,
            // 也就没有可残留的像素。
            if rc.right <= rc.left || rc.bottom <= rc.top {
                return CDRF_DODEFAULT as isize;
            }
            let s = st(hwnd);
            let brush = s.grid_brush;

            // 1. 下方水平网格线
            let bottom_line = RECT {
                left: rc.left,
                top: rc.bottom - 1,
                right: rc.right,
                bottom: rc.bottom,
            };
            unsafe {
                FillRect(hdc, &bottom_line, brush);
            }

            // 2. 垂直列分隔线(画刷与列宽都在上面备好,这里只画)
            let separators = s.grid_columns.len().saturating_sub(1);
            let mut cur_x = rc.left;
            for &width in s.grid_columns.iter().take(separators) {
                cur_x += width;
                let col_line = RECT {
                    left: cur_x - 1,
                    top: rc.top,
                    right: cur_x,
                    bottom: rc.bottom,
                };
                unsafe {
                    FillRect(hdc, &col_line, brush);
                }
            }

            // 3. 「标签」列整列自绘微标签:文本在 LVN_GETDISPINFO 里被置空,
            //    这里按缓存的列宽在单元格内排一排描边小圆角块。
            if header.hwndFrom == list {
                paint_tag_chips(hwnd, header.hwndFrom, hdc, &rc, lvcd.nmcd.dwItemSpec);
            }
            return CDRF_DODEFAULT as isize;
        }
        return CDRF_DODEFAULT as isize;
    }

    // 虚拟列表:控件按需索取某行某列的文本(列表建出来时带了 LVS_OWNERDATA)。
    if code == LVN_GETDISPINFOW && (header.hwndFrom == list || header.hwndFrom == bin_list) {
        use windows::core::PWSTR;
        use windows::Win32::UI::Controls::{LVIF_TEXT, NMLVDISPINFOW};

        let info = unsafe { &mut *(lparam.0 as *mut NMLVDISPINFOW) };
        if info.item.mask.0 & LVIF_TEXT.0 != 0 {
            let s = st(hwnd);
            let text = if info.item.iItem < 0 || info.item.iSubItem < 0 {
                ""
            } else {
                let row = info.item.iItem as usize;
                let col = info.item.iSubItem as usize;
                // 一律带界检查:陈旧索引(模态对话框期间库可能变)宁可显示空白,也不能 panic。
                if header.hwndFrom == bin_list {
                    s.bin_row_cells.get(row).and_then(|cells| cells.get(col))
                } else if col == TAGS_COLUMN {
                    // 「标签」列整列自绘微标签(见 CDDS_ITEMPOSTPAINT),不提供文本。
                    None
                } else {
                    s.row_cells.get(row).and_then(|cells| cells.get(col))
                }
                .map(String::as_str)
                .unwrap_or("")
            };

            // 轮转复用 4 个缓冲,避免 ListView 连续引用两次返回的 pszText 时互相覆盖。
            let slot = s.disp_next;
            s.disp_next = (s.disp_next + 1) % s.disp_buffers.len();
            let buf = &mut s.disp_buffers[slot];
            buf.clear();
            buf.extend(text.encode_utf16());
            let capacity = info.item.cchTextMax.max(1) as usize;
            let mut limit = (capacity - 1).min(buf.len());
            // 不要把非 BMP 字符的高代理项(0xD800..=0xDBFF)孤立留在末尾。
            if limit > 0 && (0xD800..=0xDBFF).contains(&buf[limit - 1]) {
                limit -= 1;
            }
            buf.truncate(limit);
            buf.push(0);
            info.item.pszText = PWSTR(buf.as_mut_ptr());
        }
        return 0;
    }

    let is_list_header = {
        let list_hdr = ui::listview_get_header(list);
        header.hwndFrom == list_hdr
            || (list_hdr.0.is_null() && header.hwndFrom == list)
            || unsafe { windows::Win32::UI::WindowsAndMessaging::GetParent(header.hwndFrom) }.unwrap_or_default() == list
    };

    if is_list_header
        && (code == HDN_ENDTRACKW
            || code == HDN_ENDTRACKA
            || code == HDN_DIVIDERDBLCLICKW
            || code == HDN_DIVIDERDBLCLICKA)
    {
        ui::post_message(hwnd, TSM_COLUMN_RESIZED, 0, 0);
    }

    0
}

/// 列头的窗口过程(子类化):整块自绘,系统主题的画面一概不用。
unsafe extern "system" fn header_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    _id: usize,
    _data: usize,
) -> LRESULT {
    match msg {
        WM_PAINT => {
            paint_header(hwnd);
            LRESULT(0)
        }
        // 背景由 WM_PAINT 整块覆盖,不让默认擦除先行绘制(避免闪烁)。
        WM_ERASEBKGND => LRESULT(1),
        _ => unsafe { windows::Win32::UI::Shell::DefSubclassProc(hwnd, msg, wparam, lparam) },
    }
}

/// 画整条列头:浅灰底、每列的标题与右侧分隔线。
fn paint_header(hwnd: HWND) {
    use windows::Win32::Graphics::Gdi::{BeginPaint, EndPaint, FillRect, PAINTSTRUCT};

    let s = st(app::state().main);
    let (back, separator) = (s.header_brush, s.grid_brush);

    let mut ps = PAINTSTRUCT::default();
    let hdc = unsafe { BeginPaint(hwnd, &mut ps) };

    let (client_w, client_h) = ui::client_size(hwnd);
    let full = RECT {
        left: 0,
        top: 0,
        right: client_w,
        bottom: client_h,
    };
    unsafe {
        FillRect(hdc, &full, back);
    }
    for index in 0..ui::header_item_count(hwnd) {
        if let Some(rect) = ui::header_item_rect(hwnd, index) {
            ui::draw_header_item(hwnd, hdc, &rect, index, back, separator);
        }
    }

    unsafe {
        let _ = EndPaint(hwnd, &ps);
    }
}

/// 用户在主列表中调整了某一列的宽度:读取全部列的物理宽度并转换为 96 DPI 逻辑像素持久化到 data.pkk
pub fn on_column_resized(hwnd: HWND) {
    if app::state().mode != Mode::Unlocked || !app::state().vault.is_unlocked() {
        return;
    }
    // 在线镜像下设置不可写:列宽只在内存里变,不要落盘、也不要弹失败框。
    if app::state().vault.is_online_mirror() {
        return;
    }
    let s = st(hwnd);
    let logical_widths: Vec<i32> = (0..MAIN_LIST_COLUMNS.len())
        .map(|i| {
            let phys_w = ui::listview_get_column_width(s.list, i as i32);
            unscale(phys_w).max(20)
        })
        .collect();
    if logical_widths.iter().all(|&w| w > 0) && app::state().settings.column_widths != logical_widths {
        app::state().settings.column_widths = logical_widths.clone();
        if let Err(e) = app::state().vault.update_settings(app::state().settings.clone()) {
            report_save_failed(hwnd, &e);
        }
    }
}

/// 「只看收藏」的勾选状态跟着库走:写进设置并落盘,下次打开保持原样。
fn save_favorites_only(hwnd: HWND) {
    let checked = ui::is_checked(st(hwnd).fav_only_btn);
    if app::state().settings.favorites_only == checked {
        return;
    }
    app::state().settings.favorites_only = checked;
    // 在线镜像下设置不可写:只在内存里记住筛选状态,不落盘也不弹失败框。
    if app::state().vault.is_online_mirror() {
        return;
    }
    let settings = app::state().settings.clone();
    if let Err(e) = app::state().vault.update_settings(settings) {
        // 勾选状态已改在内存里,状态栏的未落盘警告会如实提示。
        report_save_failed(hwnd, &e);
    }
}

// ---------- 自绘标签页 ----------

/// 标签条通知:用户点了另一个分类标签,清空选中并重新筛选列表。
pub fn on_tab_changed(hwnd: HWND) {
    refresh_list_clearing_selection(hwnd);
}

// ---------- 右键菜单 ----------

const CMD_COPY_PW: usize = 3001;
const CMD_COPY_USER: usize = 3002;
const CMD_OPEN_URL: usize = 3003;
const CMD_NEW: usize = 3004;
const CMD_EDIT: usize = 3005;
const CMD_DELETE: usize = 3006;
const CMD_FAVORITE: usize = 3007;
/// 用系统默认浏览器打开选中条目的网址。
const CMD_OPEN_BROWSER: usize = 3008;
/// 3010 起被分类页签菜单占用,这两个复制命令从 3020 起取空位。
const CMD_COPY_KEY: usize = 3020;
const CMD_COPY_ENDPOINT: usize = 3021;

/// 主列表的右键菜单:复制类操作放最上面。
pub fn on_context_menu(hwnd: HWND) -> bool {
    if app::state().mode != Mode::Unlocked {
        return false;
    }

    let cursor = ui::cursor_pos();
    let (list, tabs, tag_list, tag_label) = {
        let s = st(hwnd);
        (s.list, s.cat_tabs, s.tag_list, s.tag_label)
    };

    // 1) 分类标签页条上右键 → 分类的增删改
    if ui::point_in_window(tabs, cursor) {
        let hit = ui::tabs_hit_test(tabs, cursor);
        let is_category = hit >= TAB_CATEGORY_BASE;
        if is_category {
            let changed = ui::tabs_index(tabs) != hit;
            ui::tabs_set_index(tabs, hit);
            if changed {
                refresh_list_clearing_selection(hwnd);
            }
        }

        let mut menu = ui::PopupMenu::new();
        menu.add(CMD_CAT_NEW, "新建分类…");
        menu.add_item(CMD_CAT_RENAME, "重命名当前分类…", is_category);
        menu.add_item(CMD_CAT_DELETE, "删除当前分类", is_category);
        // 页签条只有一行;分类多到溢出时被裁掉的页签无法右键。
        // 子菜单列出全部真实分类,保证溢出项也能被选中后重命名/删除。
        let categories = app::state().vault.known_categories();
        if !categories.is_empty() {
            let mut manage = menu.submenu("管理分类");
            let max_manage_items = CMD_MOVE_BASE - CMD_CAT_MANAGE_BASE;
            let online_readonly = app::state().vault.is_online_mirror();
            for (index, name) in categories.iter().enumerate().take(max_manage_items) {
                manage.add_item(
                    CMD_CAT_MANAGE_BASE + index,
                    name,
                    !online_readonly,
                );
            }
        }
        let choice = menu.track(hwnd);
        if !ui::is_window_alive(hwnd) {
            return true;
        }
        if !is_unlocked_mode() {
            apply_mode(hwnd);
            return true;
        }
        match choice {
            Some(CMD_CAT_NEW) => category_add(hwnd),
            Some(CMD_CAT_RENAME) => category_rename(hwnd),
            Some(CMD_CAT_DELETE) => category_delete(hwnd),
            Some(id) if id >= CMD_CAT_MANAGE_BASE => {
                let index = id - CMD_CAT_MANAGE_BASE;
                let target = categories.get(index).cloned();
                if let Some(target) = target
                    && !app::state().vault.is_online_mirror()
                {
                    let mut manage = ui::PopupMenu::new();
                    manage.add(CMD_CAT_RENAME, "重命名此分类…");
                    manage.add(CMD_CAT_DELETE, "删除此分类");
                    let choice = manage.track(hwnd);
                    if !ui::is_window_alive(hwnd) {
                        return true;
                    }
                    if !is_unlocked_mode() {
                        apply_mode(hwnd);
                        return true;
                    }
                    match choice {
                        Some(CMD_CAT_RENAME) => category_rename_target(hwnd, &target),
                        Some(CMD_CAT_DELETE) => category_delete_target(hwnd, &target),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        return true;
    }

    // 2) 左侧标签列表(及「标签」标题)上右键 → 标签的增删改
    let on_tag_list = ui::point_in_window(tag_list, cursor);
    if on_tag_list || ui::point_in_window(tag_label, cursor) {
        let hit = if on_tag_list {
            ui::listbox_item_at(tag_list, cursor)
        } else {
            -1
        };
        // 第 0 项是「全部」,只有下标 >= 1 才是真实标签。
        let is_tag = hit >= 1;
        if is_tag && ui::listbox_index(tag_list) != hit {
            ui::send_msg(tag_list, LB_SETCURSEL, hit as usize, 0);
            refresh_list_clearing_selection(hwnd);
        }

        let mut menu = ui::PopupMenu::new();
        menu.add(CMD_TAG_NEW, "新建标签…");
        menu.add_item(CMD_TAG_RENAME, "重命名当前标签…", is_tag);
        menu.add_item(CMD_TAG_DELETE, "删除当前标签", is_tag);
        let choice = menu.track(hwnd);
        if !ui::is_window_alive(hwnd) {
            return true;
        }
        if !is_unlocked_mode() {
            apply_mode(hwnd);
            return true;
        }
        match choice {
            Some(CMD_TAG_NEW) => tag_add(hwnd),
            Some(CMD_TAG_RENAME) => tag_rename(hwnd),
            Some(CMD_TAG_DELETE) => tag_delete(hwnd),
            _ => {}
        }
        return true;
    }

    // 只有右键落在**条目列表**范围内才响应;在工具栏、搜索框等区域右键一律不弹菜单。
    if !ui::point_in_window(list, cursor) {
        return true;
    }

    let index = ui::listview_item_at(list, cursor);

    let mut menu = ui::PopupMenu::new();

    if index < 0 {
        // 原生空白区右键可能已清空多选,也可能未清空(如键盘呼出菜单时鼠标停在空白处);
        // 按控件实际选中态同步锚点与状态栏。
        if ui::listview_selected_count(list) == 0 {
            listview_select::set_anchor(list, None);
        }
        update_status(hwnd);
        // 空白处:只在没有针对具体条目时才给「新建」。
        menu.add(CMD_NEW, "新建");
    } else {
        // 若右键的行已在当前多选中,保留多选弹批量菜单;
        // 否则清空旧选中,仅选中当前行并同步锚点/selection mark,弹单条菜单。
        if !ui::listview_is_selected(list, index) {
            ui::listview_select_only(list, index);
        }

        let selected_ids = selected_entry_ids(hwnd);
        if selected_ids.len() == 1 {
            // 原生 WM_RBUTTONDOWN 在 WM_CONTEXTMENU 前就可能已改选并清掉原多选,
            // 这里无条件同步锚点/selection mark 并刷新状态栏。
            listview_select::set_anchor(list, Some(index));
            update_status(hwnd);
        }
        if selected_ids.len() >= 2 {
            let count = selected_ids.len();
            let (all_fav, common_category) = summarize_selected(&selected_ids);
            menu.add(
                CMD_FAVORITE,
                &if all_fav {
                    format!("取消收藏（{count} 条）")
                } else {
                    format!("收藏（{count} 条）")
                },
            );
            menu.add_separator();

            // 仅当所有选中项同属一个分类时才隐藏该分类;混合分类时保留全部以便一键归拢。
            let categories = app::state().vault.known_categories();
            let mut sub = menu.submenu("移动到分类");
            let max_move_items = CMD_MOVE_NONE - CMD_MOVE_BASE;
            for (cat_index, name) in categories.iter().enumerate().take(max_move_items) {
                if common_category.as_deref() == Some(name.as_str()) {
                    continue;
                }
                sub.add(CMD_MOVE_BASE + cat_index, name);
            }
            if common_category.as_deref() != Some("") {
                sub.add(CMD_MOVE_NONE, UNCATEGORIZED);
            }

            menu.add_separator();
            menu.add(CMD_DELETE, &format!("删除（{count} 条）"));
            menu.add_separator();
            menu.add(CMD_NEW, "新建");
        } else {
            let (has_password, has_username, has_url, has_api_key, has_api_endpoint, is_favorite) =
                selected_ids
                    .first()
                    .and_then(|id| {
                        with_entry(id, |e| {
                            (
                                !e.password.is_empty(),
                                !e.username.trim().is_empty(),
                                !e.url.trim().is_empty(),
                                !e.api_key.is_empty(),
                                !e.api_endpoint.trim().is_empty(),
                                e.favorite,
                            )
                        })
                    })
                    .unwrap_or((false, false, false, false, false, false));

            // 没有内容的复制项灰显,点不动。打开网址只按「有没有填」来灰显:
            // 填了但不是 http(s) 的话,点了会给出具体原因,而不是灰着不给解释。
            menu.add_item(CMD_COPY_PW, "复制密码", has_password);
            menu.add_item(CMD_COPY_USER, "复制用户名", has_username);
            menu.add_item(CMD_OPEN_BROWSER, "打开网址", has_url);
            menu.add_item(CMD_OPEN_URL, "复制网址", has_url);
            menu.add_item(CMD_COPY_KEY, "复制 API 密钥", has_api_key);
            menu.add_item(CMD_COPY_ENDPOINT, "复制 API 端点", has_api_endpoint);
            menu.add_separator();
            menu.add(
                CMD_FAVORITE,
                if is_favorite {
                    "取消收藏"
                } else {
                    "收藏"
                },
            );
            menu.add_separator();

            // 移动到分类
            let categories = app::state().vault.known_categories();
            let current_category = selected_ids
                .first()
                .and_then(|id| with_entry(id, |e| e.category.clone()))
                .unwrap_or_default();
            let mut sub = menu.submenu("移动到分类");
            let max_move_items = CMD_MOVE_NONE - CMD_MOVE_BASE;
            for (cat_index, name) in categories.iter().enumerate().take(max_move_items) {
                if *name == current_category {
                    continue;
                }
                sub.add(CMD_MOVE_BASE + cat_index, name);
            }
            if !current_category.is_empty() {
                sub.add(CMD_MOVE_NONE, UNCATEGORIZED);
            }

            menu.add_separator();
            menu.add(CMD_EDIT, "编辑");
            menu.add(CMD_DELETE, "删除");
            // 条目上也给「新建」:列表铺满视口时下方没有空白可点,只靠空白区右键
            // 会让新建彻底没有入口。
            menu.add_separator();
            menu.add(CMD_NEW, "新建");
        }
    }

    let choice = menu.track(hwnd);
    if !is_unlocked_mode() {
        apply_mode(hwnd);
        return true;
    }
    match choice {
        Some(CMD_COPY_PW) => copy_field(hwnd, &COPY_PASSWORD),
        Some(CMD_COPY_USER) => copy_field(hwnd, &COPY_USERNAME),
        Some(CMD_COPY_KEY) => copy_field(hwnd, &COPY_API_KEY),
        Some(CMD_COPY_ENDPOINT) => copy_field(hwnd, &COPY_API_ENDPOINT),
        Some(CMD_OPEN_URL) => copy_field(hwnd, &COPY_URL),
        Some(CMD_OPEN_BROWSER) => open_selected_url(hwnd),
        Some(CMD_FAVORITE) => toggle_favorite_selected(hwnd),
        Some(CMD_NEW) => new_entry(hwnd),
        Some(CMD_EDIT) => edit_selected(hwnd),
        Some(CMD_DELETE) => delete_selected(hwnd),
        Some(id) if id >= CMD_MOVE_BASE => {
            if id == CMD_MOVE_NONE {
                move_selected_to_category(hwnd, String::new());
            } else if let Some(name) = app::state()
                .vault
                .known_categories()
                .get(id - CMD_MOVE_BASE)
                .cloned()
            {
                move_selected_to_category(hwnd, name);
            }
        }
        _ => {}
    }
    true
}

// ---------- 分类的增删改 / 移动条目 ----------

const CMD_CAT_NEW: usize = 3010;
const CMD_CAT_RENAME: usize = 3011;
const CMD_CAT_DELETE: usize = 3012;
/// 「管理分类」子菜单项:3500 起是各分类。
const CMD_CAT_MANAGE_BASE: usize = 3500;
const CMD_TAG_NEW: usize = 3030;
const CMD_TAG_RENAME: usize = 3031;
const CMD_TAG_DELETE: usize = 3032;
/// 「移动到分类」子菜单项:4000 起是各分类,CMD_MOVE_NONE 表示「未分类」。
const CMD_MOVE_BASE: usize = 4000;
const CMD_MOVE_NONE: usize = 4999;

/// 判断分类/标签修改是否在「内存已改、仅落盘失败」的情况下报错。
///
/// 校验/未找到/锁定等错误不会修改内存;即使库内**此前**已有未保存改动,
/// 也不应据此刷新或跳转选中项。
fn taxonomy_mutated_before_save_error(err: &crate::error::VaultError) -> bool {
    app::state().vault.has_unsaved_changes()
        && !matches!(
            err,
            crate::error::VaultError::Invalid(_)
                | crate::error::VaultError::NotFound
                | crate::error::VaultError::Locked
                | crate::error::VaultError::WrongSecret(_)
        )
}

fn category_add(hwnd: HWND) {
    let Some(name) = dlg_input::show(hwnd, "新建分类", "请输入分类名称：", "") else {
        return;
    };
    if !is_unlocked_mode() {
        apply_mode(hwnd);
        return;
    }
    // 在线:新增分类只改共享 Manifest(不级联条目),可直接走在线写路径。
    if try_online_taxonomy_add(hwnd, Some(&name), None) {
        return;
    }
    match app::state().vault.add_category(&name) {
        Ok(()) => refresh_all(hwnd),
        Err(e) => {
            report_op_failed(hwnd, &e, "新建分类失败");
            if taxonomy_mutated_before_save_error(&e) {
                refresh_all(hwnd);
            }
        }
    }
}

/// 当前选中的标签页对应的分类名(不是分类页则为空)。
fn current_category(hwnd: HWND) -> Option<String> {
    let tab = ui::tabs_index(st(hwnd).cat_tabs);
    if tab < TAB_CATEGORY_BASE {
        return None;
    }
    app::state()
        .vault
        .known_categories()
        .get((tab - TAB_CATEGORY_BASE) as usize)
        .cloned()
}

fn category_rename(hwnd: HWND) {
    if block_online_write(hwnd) {
        return;
    }
    let Some(old) = current_category(hwnd) else {
        ui::info(hwnd, "请先选中一个分类。", "提示");
        return;
    };
    category_rename_target(hwnd, &old);
}

fn category_rename_target(hwnd: HWND, old: &str) {
    if !ui::is_window_alive(hwnd) || !is_unlocked_mode() {
        if ui::is_window_alive(hwnd) {
            apply_mode(hwnd);
        }
        return;
    }
    if block_online_write(hwnd) {
        return;
    }
    let old = old.to_owned();
    let Some(new) = dlg_input::show(hwnd, "重命名分类", "新的分类名称：", &old) else {
        return;
    };
    if !ui::is_window_alive(hwnd) {
        return;
    }
    if !is_unlocked_mode() {
        apply_mode(hwnd);
        return;
    }
    match app::state().vault.rename_category(&old, &new) {
        Ok(()) => refresh_all(hwnd),
        Err(e) => {
            report_op_failed(hwnd, &e, "重命名失败");
            if taxonomy_mutated_before_save_error(&e) {
                refresh_all(hwnd);
            }
        }
    }
}

fn category_delete(hwnd: HWND) {
    if block_online_write(hwnd) {
        return;
    }
    let Some(name) = current_category(hwnd) else {
        ui::info(hwnd, "请先选中一个分类。", "提示");
        return;
    };
    category_delete_target(hwnd, &name);
}

fn category_delete_target(hwnd: HWND, name: &str) {
    if !ui::is_window_alive(hwnd) || !is_unlocked_mode() {
        if ui::is_window_alive(hwnd) {
            apply_mode(hwnd);
        }
        return;
    }
    if block_online_write(hwnd) {
        return;
    }
    let name = name.to_owned();
    let affected = app::state()
        .vault
        .active_entries()
        .filter(|e| e.category == name)
        .count();

    let message = if affected == 0 {
        format!("确定删除分类「{name}」吗？")
    } else {
        format!("确定删除分类「{name}」吗？该分类下的 {affected} 个条目会移到「{}」。", UNCATEGORIZED)
    };
    if !ui::confirm(hwnd, &message, "删除分类") {
        return;
    }
    if !ui::is_window_alive(hwnd) {
        return;
    }
    if !is_unlocked_mode() {
        apply_mode(hwnd);
        return;
    }

    match app::state().vault.remove_category(&name) {
        Ok(()) => {
            refresh_all(hwnd);
        }
        Err(e) => {
            // 失败时分类其实已从内存里移除,要重绘才能与提示一致。
            report_op_failed(hwnd, &e, "删除失败");
            refresh_all(hwnd);
        }
    }
}

// ---------- 标签的增删改 ----------

fn tag_add(hwnd: HWND) {
    let Some(name) = dlg_input::show(hwnd, "新建标签", "请输入标签名称：", "") else {
        return;
    };
    if !is_unlocked_mode() {
        apply_mode(hwnd);
        return;
    }
    // 在线:新增标签只改共享 Manifest(不级联条目),可直接走在线写路径。
    if try_online_taxonomy_add(hwnd, None, Some(&name)) {
        return;
    }
    match app::state().vault.add_tag(&name) {
        Ok(()) => refresh_all(hwnd),
        Err(e) => {
            report_op_failed(hwnd, &e, "新建标签失败");
            if taxonomy_mutated_before_save_error(&e) {
                refresh_all(hwnd);
            }
        }
    }
}

/// 当前选中的列表项对应的标签名(不是真实标签则返回 `None`)。
fn current_tag(hwnd: HWND) -> Option<String> {
    let tag_list = st(hwnd).tag_list;
    let index = ui::listbox_index(tag_list);
    if index < 1 {
        return None;
    }
    let name = ui::listbox_text(tag_list, index);
    (!name.is_empty()).then_some(name)
}

fn refresh_and_select_tag(hwnd: HWND, target: &str) {
    // 重命名后尽量跟住新名字,而不是退回「全部」。
    refresh_filters(hwnd);
    if let Some(pos) = app::state()
        .vault
        .known_tags()
        .iter()
        .position(|t| t == target)
    {
        let tag_list = st(hwnd).tag_list;
        ui::send_msg(tag_list, LB_SETCURSEL, pos + 1, 0);
    }
    refresh_list(hwnd);
}

fn tag_rename(hwnd: HWND) {
    if block_online_write(hwnd) {
        return;
    }
    let Some(old) = current_tag(hwnd) else {
        ui::info(hwnd, "请先选中一个标签。", "提示");
        return;
    };
    let Some(new) = dlg_input::show(hwnd, "重命名标签", "新的标签名称：", &old) else {
        return;
    };
    if !is_unlocked_mode() {
        apply_mode(hwnd);
        return;
    }
    match app::state().vault.rename_tag(&old, &new) {
        Ok(()) => refresh_and_select_tag(hwnd, new.trim()),
        Err(e) => {
            report_op_failed(hwnd, &e, "重命名失败");
            if taxonomy_mutated_before_save_error(&e) {
                refresh_and_select_tag(hwnd, new.trim());
            }
        }
    }
}

fn tag_delete(hwnd: HWND) {
    if block_online_write(hwnd) {
        return;
    }
    let Some(name) = current_tag(hwnd) else {
        ui::info(hwnd, "请先选中一个标签。", "提示");
        return;
    };

    let trimmed = name.trim();
    let affected = app::state()
        .vault
        .active_entries()
        .filter(|e| e.tags.iter().any(|t| t.trim().eq_ignore_ascii_case(trimmed)))
        .count();

    let message = if affected == 0 {
        format!("确定删除标签「{name}」吗？")
    } else {
        format!("确定删除标签「{name}」吗？会从 {affected} 个条目中移除该标签。")
    };
    if !ui::confirm(hwnd, &message, "删除标签") {
        return;
    }
    if !is_unlocked_mode() {
        apply_mode(hwnd);
        return;
    }

    match app::state().vault.remove_tag(&name) {
        Ok(()) => {
            refresh_filters(hwnd);
            refresh_list_clearing_selection(hwnd);
        }
        Err(e) => {
            // 失败时标签其实已从内存里移除,要重绘才能与提示一致。
            report_op_failed(hwnd, &e, "删除失败");
            refresh_filters(hwnd);
            refresh_list_clearing_selection(hwnd);
        }
    }
}

fn move_selected_to_category(hwnd: HWND, category: String) {
    if block_online_write(hwnd) {
        return;
    }
    let ids = selected_entry_ids(hwnd);
    if ids.is_empty() {
        return;
    }
    if !is_unlocked_mode() {
        apply_mode(hwnd);
        return;
    }

    match app::state().vault.move_entries_to_category(&ids, &category) {
        Ok(changed) => {
            if changed > 0 {
                refresh_all(hwnd);
            }
        }
        Err(e) => {
            // 内存里的分类已经改了,重绘一次才能与提示一致。
            report_op_failed(hwnd, &e, "移动失败");
            refresh_all(hwnd);
        }
    }
}

pub fn on_timer(hwnd: HWND, id: usize) {
    match id {
        ONLINE_LOGIN_TIMER => {
            on_online_timer(hwnd);
        }
        ONLINE_REFRESH_TIMER => {
            on_online_refresh_timer(hwnd);
        }
        ONLINE_REGISTER_TIMER => {
            on_online_register_timer(hwnd);
        }
        ONLINE_VAULT_TIMER => {
            on_online_vault_timer(hwnd);
        }
        ONLINE_RECOVERY_TIMER => {
            on_online_recovery_timer(hwnd);
        }
        TIMER_ONLINE_HELLO => {
            if !ONLINE_HELLO_PENDING.with(std::cell::Cell::get) {
                ui::kill_timer(hwnd, TIMER_ONLINE_HELLO);
            } else if let Some(verified) = hello::poll() {
                finish_online_hello(hwnd, verified);
            }
        }
        TIMER_CLIPBOARD => {
            let s = st(hwnd);

            // 先看是否到期。没到期就直接走人 —— 原来这里每一拍都 clone 一次存着的
            // 期望内容(多半就是密码),纯属白白多造一份明文副本。
            let due = match &s.clipboard_deadline {
                None => {
                    ui::kill_timer(hwnd, TIMER_CLIPBOARD);
                    return;
                }
                Some((deadline, _)) => Instant::now() >= *deadline,
            };
            if !due {
                return;
            }

            // 到期了才比对;比对与清空在同一次 OpenClipboard 会话里完成。
            let outcome = match &s.clipboard_deadline {
                Some((_, expected)) => clipboard::clear_if_equals(expected.as_str()),
                None => return,
            };
            match outcome {
                ClearOutcome::Cleared | ClearOutcome::Mismatch => {
                    s.clipboard_deadline = None;
                    s.clipboard_retries = 0;
                    ui::kill_timer(hwnd, TIMER_CLIPBOARD);
                    update_status(hwnd);
                }
                ClearOutcome::Unavailable => {
                    // 别的程序 (剪贴板管理器/远程桌面等) 正占着剪贴板:下一拍再试。
                    // 重试带上限,避免定时器无限空转。
                    s.clipboard_retries = s.clipboard_retries.saturating_add(1);
                    if s.clipboard_retries >= MAX_CLIPBOARD_CLEAR_RETRIES {
                        s.clipboard_deadline = None;
                        s.clipboard_retries = 0;
                        ui::kill_timer(hwnd, TIMER_CLIPBOARD);
                        update_status(hwnd);
                    }
                }
            }
        }
        TIMER_HELLO => {
            if let Some(verified) = hello::poll() {
                ui::kill_timer(hwnd, TIMER_HELLO);
                finish_hello(hwnd, verified);
            }
        }
        TIMER_IDLE => {
            // 模态对话框(编辑条目、设置等)开着时不锁定:库被锁而对话框仍在,
            // 保存必然失败、用户填的内容白填。对话框关闭后定时器会再评估。
            // 判据用「库是否解锁」而不是形态:回收站页(Bin)同样握着解锁键,
            // 原来按 `mode != Unlocked` 判断会把整个回收站页漏掉。
            if dialog::is_modal_open() {
                return;
            }
            // 同锁屏:在线登录/解锁/Hello 验证在途或后台已解锁时,即使镜像尚未安装也要能锁。
            let online_pending = online_lock_pending();
            if !app::state().vault.is_unlocked() && !online_pending {
                return;
            }
            // `is_none_or`:拿不到输入信息(检测失败)时按已超时处理 ——
            // 安全看门狗宁可误锁一次,也不能永不锁定(fail-closed)。
            if let Some(timeout) = idle_timeout_seconds()
                && idle::idle_seconds().is_none_or(|idle| idle >= timeout)
            {
                // 空闲锁定不能弹窗打断,未落盘的改动只能靠状态栏提示。
                lock_vault(hwnd, false, "idle");
            }
        }
        TIMER_HELLO_PROBE => {
            // 后台可用性检测出结果了就刷新一次,然后停掉这个短命定时器。
            let Some(available) = hello::availability() else {
                // 还没出结果:仍在探测中就继续等;已经超时则限次重探,
                // 重探几次都超时就停表 —— 否则这个 200ms 定时器会整会话空转,
                // 而 Hello 也会因为一次慢启动整会话不可用。
                if hello::probe_timed_out() {
                    let retries = {
                        let s = st(hwnd);
                        s.hello_probe_retries = s.hello_probe_retries.saturating_add(1);
                        s.hello_probe_retries
                    };
                    if retries > MAX_HELLO_PROBE_RETRIES {
                        ui::kill_timer(hwnd, TIMER_HELLO_PROBE);
                        crate::logging::warn("hello_probe_timeout");
                        app::state().online_state.auto_hello_pending = false;
                        let local_pending = st(hwnd).local_auto_hello_pending;
                        st(hwnd).local_auto_hello_pending = false;
                        let s = st(hwnd);
                        if s.hello_available {
                            s.hello_available = false;
                            apply_mode(hwnd);
                        }
                        if local_pending {
                            set_unlock_error(
                                hwnd,
                                "Windows Hello 当前不可用，请输入登录密码。",
                            );
                            apply_mode(hwnd);
                        }
                    } else {
                        hello::probe_availability();
                    }
                }
                return;
            };
            // 有模态对话框开着就先不动主窗口(apply_mode 会重排布局、还可能抢焦
            // 点),等它关掉再刷新 —— 反正定时器还在跳。
            if dialog::is_modal_open() {
                return;
            }
            ui::kill_timer(hwnd, TIMER_HELLO_PROBE);
            let changed = {
                let s = st(hwnd);
                let changed = s.hello_available != available;
                s.hello_available = available;
                changed
            };
            crate::logging::info(format!("hello_probe_available={available}"));
            if changed {
                apply_mode(hwnd);
            }
            if available {
                let local_pending = st(hwnd).local_auto_hello_pending;
                if local_pending {
                    st(hwnd).local_auto_hello_pending = false;
                    if app::state().mode == Mode::Unlock && !app::state().vault.is_unlocked() {
                        unlock_with_hello(hwnd);
                    }
                }
            } else {
                app::state().online_state.auto_hello_pending = false;
                let local_pending = st(hwnd).local_auto_hello_pending;
                if local_pending {
                    st(hwnd).local_auto_hello_pending = false;
                    set_unlock_error(hwnd, "Windows Hello 当前不可用，请输入登录密码。");
                    apply_mode(hwnd);
                }
            }
            maybe_start_auto_hello(hwnd);
        }
        _ => {}
    }
}

fn idle_timeout_seconds() -> Option<u64> {
    let minutes = app::state().settings.idle_lock_minutes;
    if minutes < 0 {
        return None;
    }
    if minutes > 0 {
        return Some(minutes as u64 * 60);
    }
    if idle::screen_saver_active() {
        let t = idle::screen_saver_timeout_seconds();
        if t > 0 {
            return Some(t as u64);
        }
    }
    // 在线模式尚无本地安全设置（§11.4 的 LocalSettings 拆分在 M7/#10c2）：
    // Settings::default() 的 0 = 跟随屏保，而系统未启用屏保时会落到「永不锁定」。
    // 在设置可写之前先回退到固定保守值，避免在线库长时间不锁。
    if app::state().vault.is_online_mirror() || crate::win::online::session::login_busy() {
        return Some(5 * 60);
    }
    None
}

/// 锁屏/空闲锁定是否需要执行在线清理(含在途认证、密码库解锁、Hello 与恢复重置)。
fn online_lock_pending() -> bool {
    ONLINE_LOGIN_POLLS.get() > 0
        || ONLINE_REGISTER_POLLS.get() > 0
        || ONLINE_VAULT_POLLS.get() > 0
        || ONLINE_RECOVERY_POLLS.get() > 0
        || ONLINE_HELLO_PENDING.with(std::cell::Cell::get)
        || app::state().online_state.auto_hello_pending
        || crate::win::online::session::login_pending()
        || crate::win::online::session::login_busy()
        || crate::win::online::session::backend_unlocked()
}

pub fn on_session_locked(hwnd: HWND) {
    // 不能只看 vault.is_unlocked():在线登录/解锁/Hello 在途(镜像未装)或
    // RestoreRequired 已清镜像时 vault 未解锁,但后台会话可能已经/即将解锁。
    // 锁屏必须 fail-closed,否则后台成功后会把明文装进锁屏状态的界面。
    let online_pending = online_lock_pending();
    if app::state().vault.is_unlocked() || online_pending {
        // 锁屏是系统事件,不能弹窗 —— 未落盘的改动会随这次锁定丢失。
        lock_vault(hwnd, false, "screen_lock");
    }
}

/// 消息循环的按键拦截:回车在这里处理。
///
/// 主窗口是自定义窗口类,不归对话框管理器管 —— `IsDialogMessageW` 拿不到默认
/// 按钮,`BS_DEFPUSHBUTTON` 那套「回车确认」对它就失效了,回车会直接落到获得
/// 焦点的控件上(密码框对回车无反应)。所以在派发前接住,按形态执行确认动作。
pub fn intercept_key(msg: &MSG) -> bool {
    if msg.message != WM_KEYDOWN {
        return false;
    }
    let hwnd = app::state().main;
    let vk = msg.wParam.0 as u32;
    // Ctrl+A 全选当前聚焦的列表(主列表或回收站);排除 Alt/AltGr(如欧洲键盘布局)。
    {
        use windows::Win32::UI::Input::KeyboardAndMouse::{VK_CONTROL, VK_MENU};
        if vk == b'A' as u32
            && ui::key_down(VK_CONTROL.0 as u32)
            && !ui::key_down(VK_MENU.0 as u32)
        {
            let focus = ui::focused_window();
            let (list, bin_list) = {
                let s = st(hwnd);
                (s.list, s.bin_list)
            };
            match app::state().mode {
                Mode::Unlocked if focus == list => {
                    listview_select::select_all_and_notify(list);
                    return true;
                }
                Mode::Bin if focus == bin_list => {
                    listview_select::select_all_and_notify(bin_list);
                    return true;
                }
                _ => {}
            }
        }
    }
    if vk != VK_RETURN {
        return false;
    }
    // 焦点在按钮/复选框上时,回车应当点击它,而不是无条件执行解锁/创建。
    let focus = ui::focused_window();
    // 账号历史是可编辑下拉框（焦点可能落在其内部编辑子控件上）：下拉展开时
    // 回车交给系统控件确认选择；收起时继续走下面的登录分支。
    if super::ONLINE_CLIENT && !focus.is_invalid() {
        let account = st(hwnd).online_account;
        let focus_on_account =
            focus == account
                || unsafe { windows::Win32::UI::WindowsAndMessaging::GetParent(focus) }
                    .unwrap_or_default()
                    == account;
        if focus_on_account && ui::combo_dropped(account) {
            return false;
        }
    }
    if !focus.is_invalid() && focus != hwnd && ui::is_button(focus) {
        ui::send_msg(focus, BM_CLICK, 0, 0);
        return true;
    }
    match app::state().mode {
        Mode::Unlock => {
            if super::ONLINE_CLIENT {
                match app::state().online_state.stage() {
                    crate::win::online::state::OnlineStage::Login => online_login(hwnd),
                    crate::win::online::state::OnlineStage::VaultLocked
                    | crate::win::online::state::OnlineStage::VaultSetup => {
                        online_vault_submit(hwnd);
                    }
                }
                return true;
            }
            unlock_with_password(hwnd);
        }
        Mode::Create => {
            if super::ONLINE_CLIENT {
                return false;
            }
            create_vault(hwnd);
        }
        _ => return false,
    }
    true
}

// ---------- 解锁 / 创建 / 锁定 ----------

fn set_unlock_error(hwnd: HWND, message: &str) {
    ui::set_text(st(hwnd).unlock_error, message);
}

/// 解锁表单复位:清空输入与错误、恢复遮蔽、取消「显示密码」勾选。
///
/// 解锁成功与锁定是仅有的两个出口,复位内容必须一致 —— 否则上次「显示密码」
/// 的勾选会一直留到下一次解锁界面。
fn reset_unlock_form(hwnd: HWND) {
    let (unlock_pw, unlock_error, unlock_show) = {
        let s = st(hwnd);
        (s.unlock_pw, s.unlock_error, s.unlock_show)
    };
    ui::set_text(unlock_pw, "");
    ui::set_text(unlock_error, "");
    ui::set_password_char(unlock_pw, Some(MASK_CHAR));
    ui::set_checked(unlock_show, false);
}

fn unlock_with_password(hwnd: HWND) {
    if super::ONLINE_CLIENT {
        return;
    }
    // 在线登录在途时不允许同时本地解锁:两边都成功时,后到的在线镜像会覆盖
    // 本地会话。等在线登录成功/失败后再操作。
    if crate::win::online::session::login_busy() {
        set_unlock_error(hwnd, "在线操作正在进行，请稍候…");
        return;
    }
    let path = vault_path();
    let password = ui::get_secret(st(hwnd).unlock_pw);
    if password.is_empty() {
        set_unlock_error(hwnd, "请输入登录密码。");
        return;
    }

    let s = st(hwnd);
    ui::set_text(s.unlock_error, "正在解锁…");
    ui::set_text(s.unlock_btn, "正在解锁…");
    ui::redraw_all(hwnd);

    match app::state().vault.open(Path::new(&path), &password) {
        Ok(()) => after_unlock(hwnd),
        Err(e) => {
            crate::logging::warn(format!("密码解锁失败：{e}"));
            let s = st(hwnd);
            ui::set_text(s.unlock_btn, "解锁");
            ui::set_text(s.unlock_error, &e.to_string());
        }
    }
}

fn unlock_with_hello(hwnd: HWND) {
    if super::ONLINE_CLIENT {
        return;
    }
    if hello::availability() == Some(false) {
        st(hwnd).local_auto_hello_pending = false;
        set_unlock_error(hwnd, "Windows Hello 当前不可用，请输入登录密码。");
        apply_mode(hwnd);
        return;
    }
    if crate::win::online::session::login_busy() {
        set_unlock_error(hwnd, "在线操作正在进行，请稍候…");
        return;
    }
    let path = vault_path();
    let header = match VaultService::peek_header(Path::new(&path)) {
        Ok(header) => header,
        Err(e) => {
            crate::logging::warn(format!("读取密码本文件头失败：{e}"));
            set_unlock_error(hwnd, "无法读取密码本文件。");
            return;
        }
    };
    let Some((dek, _, _)) = dpapi::load(header.vault_id, header.key_generation) else {
        // 缓存(此刻)不可用:直接作废,免得同一个坏缓存每次都被重新读到。
        dpapi::clear();
        crate::logging::warn("Windows Hello 免密缓存不可用");
        set_unlock_error(hwnd, "免密缓存已失效，请输入登录密码。");
        apply_mode(hwnd);
        return;
    };

    // 先取消可能挂起的旧 Hello 验证,避免重叠弹窗或定时器继续轮询旧操作。
    ui::kill_timer(hwnd, TIMER_HELLO);
    hello::cancel();

    // 记下密钥,等验证结果回来再用(验证界面由系统弹出,不阻塞这里)。
    st(hwnd).pending_hello_dek = Some(dek);
    set_unlock_error(hwnd, "等待 Windows Hello 验证…");

    if !hello::request(app::state().main, "验证身份以解锁登录密码") {
        st(hwnd).pending_hello_dek = None;
        crate::logging::warn("无法启动 Windows Hello 验证");
        set_unlock_error(hwnd, "无法启动 Windows Hello 验证，请输入登录密码。");
        apply_mode(hwnd);
        return;
    }

    ui::set_timer(hwnd, TIMER_HELLO, 150);
}

/// 定时器轮询到验证结果后继续收尾。
fn finish_hello(hwnd: HWND, verified: bool) {
    if super::ONLINE_CLIENT {
        return;
    }
    let dek = st(hwnd).pending_hello_dek.take();
    if app::state().mode != Mode::Unlock || app::state().vault.is_unlocked() {
        return;
    }
    // 指纹框是异步的:验证期间用户可能已发起在线登录。此时不能再本地解锁,
    // 否则要走到 Opened 才被互斥挡住(还会留下 30 秒空轮询)。dek 随 Drop 清零。
    if crate::win::online::session::login_busy() {
        return;
    }

    if !verified {
        crate::logging::warn("Windows Hello 验证未通过");
        set_unlock_error(hwnd, "验证未通过，请输入登录密码。");
        apply_mode(hwnd);
        return;
    }

    let Some(dek) = dek else {
        return;
    };

    match app::state()
        .vault
        .open_with_cached_key(Path::new(&vault_path()), dek)
    {
        Ok(()) => after_unlock(hwnd),
        Err(e) => {
            dpapi::clear();
            crate::logging::warn(format!("免密解锁失败：{e}"));
            set_unlock_error(hwnd, &e.to_string());
            apply_mode(hwnd);
        }
    }
}

/// 启动时尝试静默免密解锁(仅当缓存不要求 Windows Hello)。
pub fn try_auto_unlock(hwnd: HWND) {
    if super::ONLINE_CLIENT {
        return;
    }
    if app::state().mode != Mode::Unlock {
        return;
    }
    if crate::win::online::session::login_busy() {
        return;
    }
    let path = vault_path();
    if !VaultFile::looks_like_vault(Path::new(&path)) {
        return;
    }

    let header = match VaultService::peek_header(Path::new(&path)) {
        Ok(header) => header,
        Err(e) => {
            crate::logging::warn(format!("启动时读取密码本文件头失败：{e}"));
            return;
        }
    };
    let Some((dek, require_hello, locked)) = dpapi::load(header.vault_id, header.key_generation)
    else {
        return;
    };

    // 只有**真的发生过**锁屏或手动锁定(缓存被打上标记)才需要验证。
    // 没锁过屏就直接进入功能界面,不做任何验证。
    if locked {
        if require_hello {
            match hello::availability() {
                Some(false) => {
                    set_unlock_error(hwnd, "Windows Hello 当前不可用，请输入登录密码。");
                    apply_mode(hwnd);
                }
                Some(true) => {
                    ui::set_visible(st(hwnd).hello_btn, true);
                    unlock_with_hello(hwnd);
                }
                None => {
                    st(hwnd).local_auto_hello_pending = true;
                    apply_mode(hwnd);
                }
            }
        } else {
            dpapi::clear();
        }
        return;
    }

    match app::state().vault.open_with_cached_key(Path::new(&path), dek) {
        Ok(()) => after_unlock(hwnd),
        Err(e) => {
            dpapi::clear();
            crate::logging::warn(format!("启动静默免密解锁失败：{e}"));
            apply_mode(hwnd);
        }
    }
}

fn after_unlock(hwnd: HWND) {
    // 解锁流程中途可能被锁屏打断(例如创建密码本后的恢复码弹窗),这时库已锁上,
    // 不能把界面推进「已解锁」形态。
    st(hwnd).local_auto_hello_pending = false;
    if !app::state().vault.is_unlocked() {
        apply_mode(hwnd);
        return;
    }

    // 设置是加密存在库里的,解锁后同步到内存。
    // 先把值拷出来再写回:不能一边借着 document(它来自 app::state()),
    // 一边在同一句里再取一次 app::state() —— 那是两个可变引用别名。
    let unlocked_settings = app::state().vault.document().map(|d| d.settings.clone());
    if let Some(settings) = unlocked_settings {
        app::state().settings = settings;
    }

    let settings = app::state().settings.clone();
    super::diag::apply_enabled(settings.logging_enabled);
    crate::logging::info(format!(
        "已解锁：{} 条活跃条目{}",
        app::state().vault.entry_count(),
        if app::state().vault.unlocked_with_recovery() {
            "（恢复码会话）"
        } else {
            ""
        }
    ));

    {
        let vault = &app::state().vault;
        if let Some((id, generation, dek)) = vault.quick_unlock_material() {
            if settings.quick_unlock_enabled {
                // 失败不在这里打扰用户(解锁流程刚走完),但设置界面会如实显示
                // 「免密缓存当前不可用」,不会让人以为它开着。
                let _ = dpapi::store(id, generation, &dek, settings.require_windows_hello);
            } else {
                dpapi::clear();
            }
        }
    }

    if let Err(e) = app::state()
        .vault
        .purge_expired_bin_entries(settings.bin_retention_days)
    {
        crate::logging::warn(format!("自动清理过期回收站条目失败：{e}"));
    }

    {
        let state = app::state();
        state.mode = Mode::Unlocked;
    }

    let (unlock_btn, fav_only_btn) = {
        let s = st(hwnd);
        (s.unlock_btn, s.fav_only_btn)
    };
    ui::set_text(unlock_btn, "解锁");
    reset_unlock_form(hwnd);
    // 「只看收藏」的上次状态跟着库走;下面的 refresh_list 会按它筛选。
    ui::set_checked(fav_only_btn, settings.favorites_only);

    refresh_all(hwnd);
    apply_mode(hwnd);
}

// ---------- 在线模式 ----------

/// 在线镜像模式下拦截本地写入口:写入只能走后台草稿命令(下一子任务接入)。
///
/// 返回 `true` 表示已拦截并给了提示,调用方应直接返回。放在每个写入口最前面,
/// 而不是靠 `VaultService` 的 `ReadOnly` 报错兜底 —— 后者会让用户走到确认框
/// 之后才看到「不能修改」,还会调用 `refresh_*` 重绘一个并未变化的列表。
/// 在线镜像模式下拦截尚未接入在线写路径的本地写入口。
///
/// 条目新建/编辑/删除/收藏/回收站已改走后台草稿(见 [`submit_online_write`]);
/// 这里剩下的是分类/标签管理与「移动到分类」——它们会级联改写多条记录,在
/// Manifest 写入(#10c2b)与批量移动接入前先整体拦截,给出明确提示。
fn block_online_write(hwnd: HWND) -> bool {
    if !app::state().vault.is_online_mirror() {
        return false;
    }
    ui::info(
        hwnd,
        "在线模式下暂不支持在此管理分类/标签或批量移动。\n条目本身可以新建、编辑、删除、收藏与彻底删除。",
        "在线模式",
    );
    true
}

/// 在线写入口的前置检查:只有「已就绪」的在线镜像可写。
///
/// `Reconnecting`/`FullSync`/`RestoreRequired` 等状态不允许编辑(与门面
/// `ensure_editable` 一致);不满足时给出提示并返回 false,调用方直接返回。
fn online_write_ready(hwnd: HWND) -> bool {
    if crate::win::online::session::writable() {
        return true;
    }
    flash_status(hwnd, &format!("{}，暂不能修改", online_status_hint()));
    false
}

/// 不可写时的具体原因(状态栏提示用)。
pub(crate) fn online_status_hint() -> &'static str {
    match app::state().online_state.status {
        pnb_client_core::ServiceStatus::Reconnecting => "在线正在重连（只读）",
        pnb_client_core::ServiceStatus::FullSync => "在线正在同步",
        pnb_client_core::ServiceStatus::SnapshotRequired => "在线需要全量同步",
        pnb_client_core::ServiceStatus::RestoreRequired(_) => "在线需要确认恢复",
        pnb_client_core::ServiceStatus::Inactive(_) => "在线库不可用",
        pnb_client_core::ServiceStatus::Error => "在线状态错误",
        _ => "在线尚未就绪",
    }
}

/// 提交一条在线写入;失败(桥关闭/队列满)时提示而不静默丢弃。
///
/// 真正的成功/失败/冲突结果在 `WriteApplied`/`WriteFailed`/`WriteConflict`
/// 事件里回传,由 [`handle_write_notices`] 处理。
pub(crate) fn submit_online_write(hwnd: HWND, write: crate::win::online::OnlineWrite, action: &str) {
    match crate::win::online::session::submit_write(write) {
        Ok(_op) => flash_status(hwnd, &format!("正在提交{action}…")),
        Err(crate::win::online::BridgeError::Busy) => {
            flash_status(hwnd, "在线写入队列忙，请稍后重试")
        }
        Err(_) => flash_status(hwnd, "在线会话已关闭，无法写入"),
    }
}

/// 在线新增分类/标签:只改共享 Manifest(不级联改写条目),合并进当前集合后提交。
///
/// 返回 `true` 表示已走在线路径(调用方不要再走本地写)。重命名/删除会级联改写
/// 条目,本函数不处理,调用方仍在 `block_online_write` 里拦截。
fn try_online_taxonomy_add(hwnd: HWND, category: Option<&str>, tag: Option<&str>) -> bool {
    if !app::state().vault.is_online_mirror() {
        return false;
    }
    if !online_write_ready(hwnd) {
        return true;
    }
    if category.is_none() && tag.is_none() {
        return true;
    }
    let action = if category.is_some() {
        "新建分类失败"
    } else {
        "新建标签失败"
    };
    // 以门面最新 Manifest 为准(含 bin_retention_days),而不是可能滞后的
    // 界面缓存;空名/重名/标签分隔符在提交前按本地同一套规则拒绝,集合
    // 没有真正变化时绝不发出一次无操作 Manifest 写入。
    let manifest = app::state()
        .online
        .as_ref()
        .and_then(|bridge| {
            bridge
                .service()
                .with_document(|vault| vault.manifest_payload().cloned())
        })
        .flatten();
    let Some(manifest) = manifest else {
        report_op_failed(hwnd, &crate::error::VaultError::Locked, action);
        return true;
    };
    let mut categories = manifest.categories.clone();
    let mut tags = manifest.tags.clone();
    let result = (|| -> Result<(), crate::error::VaultError> {
        if let Some(raw) = category {
            let name = crate::vault::trimmed_name(raw)?;
            crate::vault::reject_duplicate(&categories, name, "该分类已存在。")?;
            categories = crate::online_write::merge_names(&categories, &[name.to_owned()]);
        }
        if let Some(raw) = tag {
            let name = crate::vault::trimmed_name(raw)?;
            crate::vault::reject_tag_separators(name)?;
            crate::vault::reject_duplicate(&tags, name, "该标签已存在。")?;
            tags = crate::online_write::merge_names(&tags, &[name.to_owned()]);
        }
        Ok(())
    })();
    if let Err(error) = result {
        report_op_failed(hwnd, &error, action);
        return true;
    }
    submit_online_write(
        hwnd,
        crate::win::online::OnlineWrite::Manifest {
            categories,
            tags,
            bin_retention_days: manifest.settings.bin_retention_days,
        },
        "分类与标签",
    );
    true
}

/// 处理后台回传的写入提示(成功/失败/冲突)。
///
/// 在事件泵之后调用:成功刷新列表、失败弹出错误、冲突弹确认框并决定是否覆盖
/// 重试。`ui::confirm`/`ui::error` 是裸 `MessageBoxW`(自带消息泵却不登记
/// `MODAL_DEPTH`),消息泵会重入 `WM_ONLINE_NOTIFY` 再调本函数,因此用
/// `WRITE_NOTICE_OPEN` 防重入,避免弹框叠加。
pub fn handle_write_notices(hwnd: HWND) {
    use crate::win::online::session::WriteNotice;
    thread_local! {
        static WRITE_NOTICE_OPEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    struct Guard;
    impl Drop for Guard {
        fn drop(&mut self) {
            WRITE_NOTICE_OPEN.with(|c| c.set(false));
        }
    }
    if WRITE_NOTICE_OPEN.with(std::cell::Cell::get) {
        return;
    }
    WRITE_NOTICE_OPEN.with(|c| c.set(true));
    let _guard = Guard;
    loop {
        if crate::win::online::session::peek_write_notice().is_none() {
            break;
        }
        // 成功/失败/冲突都在同一规则下让路:锁屏、解锁页、已有模态框时保留
        // 队首稍后再处理(1s 刷新定时器与登录轮询都会再次调用本函数)。
        if !online_write_dialog_allowed() {
            return;
        }
        let Some(notice) = crate::win::online::session::take_write_notice() else {
            break;
        };
        match notice {
            WriteNotice::Applied { label } => {
                let label = crate::win::online::OnlineWrite::display_label(label);
                // 写入成功后引擎已增量刷新;立刻重装镜像让列表反映最新数据,
                // 不依赖下一次 1s 轮询。若刷新本身失败(引擎重连/需全量),
                // 如实提示「已保存，正在同步最新状态」而不是假装已同步。
                refresh_from_mirror_now(hwnd);
                let synced = app::state()
                    .online
                    .as_ref()
                    .is_some_and(|bridge| {
                        matches!(
                            bridge.service().status(),
                            pnb_client_core::ServiceStatus::Ready
                        )
                    });
                if synced {
                    flash_status(hwnd, &format!("{label}已保存"));
                } else {
                    flash_status(hwnd, &format!("{label}已保存，正在同步最新状态"));
                }
            }
            WriteNotice::Failed { label, error } => {
                let label = crate::win::online::OnlineWrite::display_label(label);
                // 批量操作可能已提交了前面若干条:先按服务器真实状态刷新,再提示。
                refresh_from_mirror_now(hwnd);
                ui::error(
                    hwnd,
                    &format!("{label}失败：{}", online_write_error_text(error)),
                    label,
                );
            }
            WriteNotice::Conflict {
                op,
                kind,
                is_create,
                retry_staged,
                refreshed,
            } => {
                let advice =
                    crate::online_write::conflict_advice(kind, is_create, retry_staged);
                let (title, body) = crate::online_write::conflict_message(
                    kind,
                    is_create,
                    retry_staged,
                    refreshed,
                );
                if matches!(advice, crate::online_write::ConflictAdvice::OverwriteOnRetry) {
                    let confirmed = ui::confirm(hwnd, body, title);
                    // 确认框是自带消息泵的 MessageBoxW:期间可能已锁屏/锁定
                    // 或清掉在线镜像。此时只静默丢弃暂存草稿,不在锁定后的
                    // 界面上继续弹错误或刷状态栏。
                    if !dialog::still_open(hwnd)
                        || !online_write_dialog_allowed()
                        || !app::state().vault.is_online_mirror()
                    {
                        crate::win::online::session::discard_pending_write(op);
                        return;
                    }
                    if confirmed {
                        match crate::win::online::session::retry_write(op) {
                            Ok(()) => flash_status(hwnd, "正在覆盖保存…"),
                            Err(error) => {
                                crate::win::online::session::discard_pending_write(op);
                                refresh_from_mirror_now(hwnd);
                                let hint = match error {
                                    crate::win::online::BridgeError::Busy => {
                                        "在线写入队列忙，请稍后重新操作。"
                                    }
                                    _ => "在线会话已关闭，无法覆盖保存。",
                                };
                                ui::error(hwnd, hint, "保存冲突");
                            }
                        }
                    } else {
                        // 放弃本次修改:同步丢弃后台暂存的明文草稿。后台
                        // 回传冲突前已尝试向服务器同步;若当时同步失败,
                        // 这里再请求一次并如实提示尚未取得最新版本。
                        crate::win::online::session::discard_pending_write(op);
                        if refreshed {
                            refresh_from_mirror_now(hwnd);
                            flash_status(hwnd, "已放弃本次修改");
                        } else {
                            let _ = crate::win::online::session::sync_now();
                            refresh_from_mirror_now(hwnd);
                            flash_status(
                                hwnd,
                                "已放弃本次修改；尚未取得服务器最新版本，请等待同步完成",
                            );
                        }
                    }
                } else {
                    // 终态/无草稿可重试:后台回传前已尝试同步服务器最新
                    // 状态;若未成功,再请求一次同步,文案也会说明尚未刷新,
                    // 不引导用户立刻基于旧列表重做。
                    if !refreshed {
                        let _ = crate::win::online::session::sync_now();
                    }
                    refresh_from_mirror_now(hwnd);
                    ui::info(hwnd, body, title);
                }
            }
        }
    }
}

/// 弹冲突/失败框前的安全检查:无锁屏、无自动锁定、无其它模态。
fn online_write_dialog_allowed() -> bool {
    let state = app::state();
    if state.online_state.auto_unlock_blocked || state.mode == Mode::Unlock {
        return false;
    }
    !dialog::is_modal_open()
}

fn online_write_error_text(error: crate::win::online::SafeError) -> &'static str {
    use crate::win::online::SafeErrorKind;
    match error.kind {
        SafeErrorKind::SessionLocked => "会话已锁定，请重新登录",
        SafeErrorKind::SessionChanged => "会话已变化，请重试",
        SafeErrorKind::RestoreRequired => "需要确认恢复快照",
        SafeErrorKind::Inactive => "库当前不可用",
        SafeErrorKind::NoDocument => "尚未同步完成",
        SafeErrorKind::State => "当前状态不允许修改，请稍后重试",
        SafeErrorKind::Protocol => "条目数据不合法",
        SafeErrorKind::RetryUnavailable => "待覆盖的草稿已失效，请刷新后重新操作",
        SafeErrorKind::Client | SafeErrorKind::Sync | SafeErrorKind::Other => {
            "网络或服务器错误，请稍后重试"
        }
    }
}

/// 立即从门面重装只读镜像并刷新界面(写入成功后用,不等 1s 轮询)。
fn refresh_from_mirror_now(hwnd: HWND) {
    crate::win::online::session::reload_mirror_now();
    refresh_after_online_change(hwnd);
}

const ONLINE_LOGIN_TIMER: usize = 90;
const ONLINE_LOGIN_POLL_MS: u32 = 50;
const ONLINE_LOGIN_MAX_POLLS: u32 = 600; // 约 30 秒
/// 在线就绪后周期拉取后台修订号的定时器(实时驱动把远端改动拉进引擎但不
/// PostMessage,UI 靠它把后台进展转成界面刷新)。
const ONLINE_REFRESH_TIMER: usize = 91;
const ONLINE_REFRESH_PERIOD_MS: u32 = 1000;
const ONLINE_REGISTER_TIMER: usize = 92;
const ONLINE_REGISTER_POLL_MS: u32 = 50;
const ONLINE_REGISTER_MAX_POLLS: u32 = 3600; // 约 180 秒
const ONLINE_VAULT_TIMER: usize = 93;
const ONLINE_VAULT_POLL_MS: u32 = 50;
const ONLINE_VAULT_MAX_POLLS: u32 = 1200; // 约 60 秒(含 Argon2 与首次同步)
const ONLINE_RECOVERY_TIMER: usize = 94;
const ONLINE_RECOVERY_POLL_MS: u32 = 50;
const ONLINE_RECOVERY_MAX_POLLS: u32 = 1200; // 约 60 秒(恢复登录与主凭据轮换)

thread_local! {
    /// 在线登录等待后台握手的轮询状态:剩余轮询次数。
    static ONLINE_LOGIN_POLLS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    /// 在线注册等待后台确认的轮询状态:剩余轮询次数(独立于登录的 30 秒上限)。
    static ONLINE_REGISTER_POLLS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    /// 密码库解锁/设置等待后台确认的轮询状态:剩余轮询次数。
    static ONLINE_VAULT_POLLS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    /// 恢复码重置等待后台确认的轮询状态:剩余轮询次数。
    static ONLINE_RECOVERY_POLLS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    /// Windows Hello 验证请求是否在途(在线密码库解锁页)。
    static ONLINE_HELLO_PENDING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// 恢复码展示弹窗是否开着(防注册事件/定时器重入叠框)。
    static REGISTRATION_PROMPT_OPEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct RegistrationPromptGuard;

impl Drop for RegistrationPromptGuard {
    fn drop(&mut self) {
        REGISTRATION_PROMPT_OPEN.with(|flag| flag.set(false));
    }
}

/// 登录失败/超时后停表并让「在线登录…」入口重新可用,以便重试或换服务器。
///
/// 只负责清 UI 轮询与登录进行中标记;后台在途标记(login_pending)由事件终态
/// 或 session::lock 清理 —— 否则「UI 超时但后台仍在途」的窗口会被误当成可重试。
fn online_login_failed(hwnd: HWND, message: &str) {
    ONLINE_LOGIN_POLLS.set(0);
    ui::kill_timer(hwnd, ONLINE_LOGIN_TIMER);
    {
        let state = app::state();
        state.online_state.login_in_progress = false;
        state.online_state.login_failed = false;
        state.online_state.post_registration_login = false;
        state.online_state.auto_hello_pending = false;
    }
    crate::win::online::session::clear_auto_login_restore();
    ui::set_text(st(hwnd).unlock_error, message);
    apply_mode(hwnd);
}

/// 用本地设置与服务端记录填充在线登录页(账号历史、记住的密码、自动登录)。
///
/// 只在窗口创建、登出、自动登录/恢复码重置收尾时调用，不覆盖正在输入的表单。
fn populate_online_login_form(hwnd: HWND) {
    if !super::ONLINE_CLIENT || EPHEMERAL_WINDOW.load(Ordering::Relaxed) {
        return;
    }
    use crate::win::online::store;
    let dir = store::default_data_dir().ok();
    let records = dir.as_deref().map(store::list_accounts).unwrap_or_default();
    let entries: Vec<crate::online_settings::OnlineAccountEntry> =
        records.iter().map(|record| record.entry()).collect();
    // 服务器只来自全局连接配置(开发版:服务器框已有输入或 cache\server.txt;正式版:编译期固化),
    // 绝不来自任何账号 .pnb 记录。
    let server = server_for_request(hwnd);
    let server = if super::online::DEV_LOOPBACK_HTTP && server.is_empty() {
        dir.as_deref().and_then(read_online_server).unwrap_or_default()
    } else {
        server
    };
    let current_origin = super::online::server_origin(&server);
    // 只有 origin 与当前全局服务器完全一致的账号记录才允许采用其记住密码与自动登录开关。
    let chosen = match &current_origin {
        Some(co) => records.iter().find(|r| &r.origin == co),
        None => None,
    };
    let username = chosen
        .map(|r| r.username.clone())
        .or_else(|| records.first().map(|r| r.username.clone()))
        .unwrap_or_default();
    let remembered = chosen.and_then(|r| r.remembered_password.clone());
    let auto_checked = chosen.is_some_and(|r| r.auto_login);
    let (account, pw, show, remember, auto_login, server_ctl) = {
        let s = st(hwnd);
        (
            s.online_account,
            s.online_pw,
            s.online_show,
            s.online_remember,
            s.online_auto_login,
            s.online_server,
        )
    };
    ui::combo_clear(account);
    st(hwnd).online_account_dropdown_open.set(false);
    for entry in &entries {
        ui::combo_add(account, &entry.display_label());
    }
    st(hwnd).online_account_entries = entries;
    set_online_account_text(hwnd, &username);
    if super::online::DEV_LOOPBACK_HTTP {
        ui::set_text(server_ctl, &server);
    } else {
        ui::set_text(server_ctl, "");
    }
    if let Some(secret) = remembered {
        ui::set_text(pw, secret.as_str());
        ui::set_checked(remember, true);
    } else {
        ui::set_text(pw, "");
        ui::set_checked(remember, false);
    }
    ui::set_password_char(pw, Some(MASK_CHAR));
    ui::set_checked(show, false);
    ui::set_checked(auto_login, auto_checked);
}

/// 用户在账号框里真正手动编辑（打字/粘贴）时，保留服务器框，只清密码与
/// 记住密码/自动登录勾选。程序化回填与系统写回显示串都不触发清空。
fn online_account_edited(hwnd: HWND) {
    let s = st(hwnd);
    if s.online_account_programmatic.get() {
        ui::set_text(s.unlock_error, "");
        return;
    }
    let index = ui::combo_index(s.online_account);
    if index >= 0
        && let Some(entry) = s.online_account_entries.get(index as usize)
        && ui::get_text(s.online_account) == entry.display_label()
    {
        return;
    }
    ui::set_text(s.online_pw, "");
    ui::set_checked(s.online_remember, false);
    ui::set_checked(s.online_auto_login, false);
    ui::set_text(s.unlock_error, "");
}

/// 从账号历史下拉里选中一项:带出当前服务器下同账号的记住密码与自动登录勾选。
/// 绝不修改服务器地址框;`.pnb` 的 `origin` 与当前全局服务器不一致时也不采用其密码。
///
/// `move_focus` 仅在确认列表选择时为真；收起态方向键改选会回填但不移
/// 焦点，避免打断连续选择。
fn online_account_selected(hwnd: HWND, move_focus: bool) {
    let index = ui::combo_index(st(hwnd).online_account);
    if index < 0 {
        return;
    }
    let Some(entry) = st(hwnd)
        .online_account_entries
        .get(index as usize)
        .cloned()
    else {
        return;
    };
    let username = entry.username.clone();
    let current_server = server_for_request(hwnd);
    let record = crate::win::online::store::default_data_dir()
        .ok()
        .and_then(|dir| {
            let origin = super::online::server_origin(&current_server)?;
            crate::win::online::store::load_account(&dir, &origin, &username)
        });
    let remembered = record
        .as_ref()
        .and_then(|rec| rec.remembered_password.clone());
    let auto_login_matches = record.as_ref().is_some_and(|rec| rec.auto_login);
    let (pw, show, remember, auto_login, error) = {
        let s = st(hwnd);
        (
            s.online_pw,
            s.online_show,
            s.online_remember,
            s.online_auto_login,
            s.unlock_error,
        )
    };
    set_online_account_text(hwnd, &username);
    if let Some(secret) = remembered {
        ui::set_text(pw, secret.as_str());
        ui::set_checked(remember, true);
    } else {
        ui::set_text(pw, "");
        ui::set_checked(remember, false);
    }
    ui::set_password_char(pw, Some(MASK_CHAR));
    ui::set_checked(show, false);
    ui::set_checked(auto_login, auto_login_matches);
    ui::set_text(error, "");
    if move_focus {
        ui::set_focus(pw);
    }
}

/// 提交在线账号登录(第一阶段 OPAQUE 账号认证)。
fn online_login(hwnd: HWND) {
    if !super::ONLINE_CLIENT {
        return;
    }
    if app::state().vault.is_unlocked() {
        return;
    }
    if crate::win::online::session::login_busy() {
        return;
    }
    let server = server_for_request(hwnd);
    let (username, password, remember_password, auto_login) = {
        let s = st(hwnd);
        let raw_account = ui::get_text(s.online_account);
        let username =
            crate::online_settings::resolve_login_username(&raw_account, &s.online_account_entries);
        (
            username,
            ui::get_secret(s.online_pw),
            ui::is_checked(s.online_remember),
            ui::is_checked(s.online_auto_login),
        )
    };
    if !super::online::server_url_allowed(&server) {
        set_unlock_error(hwnd, super::online::server_url_hint());
        return;
    }
    if username.is_empty() {
        set_unlock_error(hwnd, "请输入账号。");
        return;
    }
    if username.len() > 64
        || username
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        set_unlock_error(
            hwnd,
            "账号长度需为 1–64 字节（中文通常每字 3 字节），且不能包含空白或控制字符。",
        );
        return;
    }
    if password.is_empty() {
        set_unlock_error(hwnd, "请输入登录密码。");
        return;
    }
    crate::logging::info(format!(
        "online_login_started remember={} auto_login={}",
        remember_password, auto_login
    ));
    let login = crate::win::online::session::LoginInput {
        server: server.clone(),
        username,
        secret: password,
        recovery: false,
        remember_password,
        auto_login,
    };
    if let Err(error) = crate::win::online::session::start_login(hwnd, login) {
        crate::logging::warn(format!(
            "online_login_start_failed code={}",
            error.log_code()
        ));
        set_unlock_error(hwnd, &format!("无法开始在线登录：{error}"));
        apply_mode(hwnd);
        return;
    }
    if super::online::DEV_LOOPBACK_HTTP
        && let Ok(dir) = crate::win::online::store::default_data_dir()
        && let Err(error) = write_online_server(&dir, &server)
    {
        crate::logging::warn(format!(
            "online_server_file_save_failed kind={}",
            crate::win::online::session::io_error_code(&error)
        ));
    }
    ui::kill_timer(hwnd, TIMER_HELLO);
    ui::kill_timer(hwnd, TIMER_ONLINE_HELLO);
    hello::cancel();
    st(hwnd).pending_hello_dek = None;
    ONLINE_HELLO_PENDING.with(|c| c.set(false));
    ONLINE_LOGIN_POLLS.set(ONLINE_LOGIN_MAX_POLLS);
    set_unlock_error(hwnd, "正在登录在线账号，请稍候……");
    ui::set_timer(hwnd, ONLINE_LOGIN_TIMER, ONLINE_LOGIN_POLL_MS);
    apply_mode(hwnd);
}

/// 清空密码库解锁/设置表单里的密码与显示勾选。
fn clear_vault_password_fields(hwnd: HWND) {
    let (pw, pw2, show) = {
        let s = st(hwnd);
        (s.vault_pw, s.vault_pw2, s.vault_show)
    };
    ui::set_text(pw, "");
    ui::set_text(pw2, "");
    ui::set_password_char(pw, Some(MASK_CHAR));
    ui::set_password_char(pw2, Some(MASK_CHAR));
    ui::set_checked(show, false);
}

/// 二级密码库解锁/新设备设置提交。
fn online_vault_submit(hwnd: HWND) {
    if !super::ONLINE_CLIENT {
        return;
    }
    let (mode, unlocked, authenticated, setup, unavailable, username) = {
        let state = app::state();
        (
            state.mode,
            state.vault.is_unlocked(),
            state.online_state.account_authenticated,
            state.online_state.vault_setup,
            state.online_state.vault_setup_unavailable,
            state.online_state.account_username.clone(),
        )
    };
    if mode != Mode::Unlock || unlocked || !authenticated || unavailable {
        return;
    }
    if crate::win::online::session::login_busy() || ONLINE_HELLO_PENDING.with(std::cell::Cell::get) {
        return;
    }
    let (password, confirm) = {
        let s = st(hwnd);
        (ui::get_secret(s.vault_pw), ui::get_secret(s.vault_pw2))
    };
    if setup {
        if let Err(message) =
            validate_new_password("密码库解锁密码", &password, &confirm)
        {
            set_unlock_error(hwnd, &message);
            return;
        }
        crate::logging::info("online_vault_setup_started");
        if let Err(error) =
            crate::win::online::session::start_vault_setup(&username, password)
        {
            crate::logging::warn(format!(
                "online_vault_setup_start_failed code={}",
                error.log_code()
            ));
            set_unlock_error(hwnd, &format!("无法开始设置密码库解锁密码：{error}"));
            apply_mode(hwnd);
            return;
        }
    } else {
        if password.is_empty() {
            set_unlock_error(hwnd, "请输入密码库解锁密码。");
            return;
        }
        crate::logging::info("online_vault_unlock_started");
        if let Err(error) =
            crate::win::online::session::start_vault_unlock_password(&username, password)
        {
            crate::logging::warn(format!(
                "online_vault_unlock_start_failed code={}",
                error.log_code()
            ));
            set_unlock_error(hwnd, &format!("无法开始解锁密码库：{error}"));
            apply_mode(hwnd);
            return;
        }
    }
    clear_vault_password_fields(hwnd);
    app::state().online_state.auto_hello_pending = false;
    ui::kill_timer(hwnd, TIMER_ONLINE_HELLO);
    hello::cancel();
    ONLINE_HELLO_PENDING.with(|c| c.set(false));
    ONLINE_VAULT_POLLS.set(ONLINE_VAULT_MAX_POLLS);
    set_unlock_error(
        hwnd,
        if setup {
            "正在设置密码库解锁密码并同步，请稍候……"
        } else {
            "正在解锁密码库并同步，请稍候……"
        },
    );
    ui::set_timer(hwnd, ONLINE_VAULT_TIMER, ONLINE_VAULT_POLL_MS);
    apply_mode(hwnd);
}

/// 在线密码库解锁页发起 Windows Hello 验证。
fn online_vault_hello(hwnd: HWND) {
    if !super::ONLINE_CLIENT {
        return;
    }
    let (mode, unlocked, authenticated, setup, unavailable) = {
        let state = app::state();
        (
            state.mode,
            state.vault.is_unlocked(),
            state.online_state.account_authenticated,
            state.online_state.vault_setup,
            state.online_state.vault_setup_unavailable,
        )
    };
    if mode != Mode::Unlock || unlocked || !authenticated || setup || unavailable {
        return;
    }
    if crate::win::online::session::login_busy()
        || ONLINE_HELLO_PENDING.with(std::cell::Cell::get)
    {
        return;
    }
    if !crate::win::online::session::quick_unlock_available() {
        crate::logging::info("online_hello_skipped reason=no_quick_unlock_cache");
        set_unlock_error(hwnd, "快速解锁缓存不可用，请输入密码库解锁密码。");
        apply_mode(hwnd);
        return;
    }
    if hello::availability() == Some(false) || !st(hwnd).hello_available {
        crate::logging::warn("online_hello_unavailable");
        set_unlock_error(hwnd, "Windows Hello 当前不可用，请输入密码库解锁密码。");
        apply_mode(hwnd);
        return;
    }
    ui::kill_timer(hwnd, TIMER_ONLINE_HELLO);
    hello::cancel();
    if !hello::request(hwnd, "验证身份以解锁密码库") {
        crate::logging::warn("online_hello_start_failed");
        set_unlock_error(hwnd, "无法启动 Windows Hello 验证，请输入密码库解锁密码。");
        apply_mode(hwnd);
        return;
    }
    ONLINE_HELLO_PENDING.with(|c| c.set(true));
    set_unlock_error(hwnd, "等待 Windows Hello 验证…");
    ui::set_timer(hwnd, TIMER_ONLINE_HELLO, 150);
    apply_mode(hwnd);
}

/// Windows Hello 验证结果收尾:通过后让后台读取 DPAPI 快速解锁缓存。
fn finish_online_hello(hwnd: HWND, verified: bool) {
    ui::kill_timer(hwnd, TIMER_ONLINE_HELLO);
    ONLINE_HELLO_PENDING.with(|c| c.set(false));
    if !super::ONLINE_CLIENT {
        return;
    }
    let (mode, unlocked, authenticated, setup, unavailable, username) = {
        let state = app::state();
        (
            state.mode,
            state.vault.is_unlocked(),
            state.online_state.account_authenticated,
            state.online_state.vault_setup,
            state.online_state.vault_setup_unavailable,
            state.online_state.account_username.clone(),
        )
    };
    if mode != Mode::Unlock || unlocked || !authenticated || setup || unavailable {
        apply_mode(hwnd);
        return;
    }
    if !verified {
        crate::logging::warn("online_hello_failed");
        set_unlock_error(hwnd, "Windows Hello 验证未通过，请输入密码库解锁密码。");
        apply_mode(hwnd);
        return;
    }
    if crate::win::online::session::login_busy() {
        apply_mode(hwnd);
        return;
    }
    if let Err(error) = crate::win::online::session::start_vault_cached(&username) {
        crate::logging::warn("online_hello_unlock_start_failed");
        set_unlock_error(hwnd, &format!("无法开始解锁密码库：{error}"));
        apply_mode(hwnd);
        return;
    }
    ONLINE_VAULT_POLLS.set(ONLINE_VAULT_MAX_POLLS);
    set_unlock_error(hwnd, "正在使用 Windows Hello 解锁密码库并同步，请稍候……");
    ui::set_timer(hwnd, ONLINE_VAULT_TIMER, ONLINE_VAULT_POLL_MS);
    apply_mode(hwnd);
}

/// 自动登录停在密码库解锁页后，若 Hello 可用则自动弹出系统验证。
fn maybe_start_auto_hello(hwnd: HWND) {
    if !super::ONLINE_CLIENT {
        return;
    }
    let pending = app::state().online_state.auto_hello_pending;
    if !pending {
        return;
    }
    let availability = hello::availability();
    if availability == Some(false) {
        crate::logging::warn("online_auto_hello_unavailable");
        app::state().online_state.auto_hello_pending = false;
        return;
    }
    if availability != Some(true) || !st(hwnd).hello_available {
        return;
    }
    if dialog::is_modal_open() {
        return;
    }
    let stage_ok = {
        let state = app::state();
        state.mode == Mode::Unlock
            && !state.vault.is_unlocked()
            && state.online_state.account_authenticated
            && !state.online_state.vault_setup
            && !state.online_state.vault_setup_unavailable
    };
    let quick = crate::win::online::session::quick_unlock_available();
    if !stage_ok || !quick {
        crate::logging::info("online_auto_hello_skipped");
        app::state().online_state.auto_hello_pending = false;
        return;
    }
    if crate::win::online::session::login_busy()
        || ONLINE_HELLO_PENDING.with(std::cell::Cell::get)
    {
        return;
    }
    if !crate::win::online::session::take_auto_hello_pending() {
        return;
    }
    online_vault_hello(hwnd);
}

/// 恢复码重置入口(登录页与密码库解锁页共用):收集输入并交给后台桥。
fn online_recovery(hwnd: HWND) {
    if !super::ONLINE_CLIENT {
        return;
    }
    if crate::win::online::session::login_busy() {
        return;
    }
    let (mode, unlocked, authenticated, account_user, account_server) = {
        let state = app::state();
        (
            state.mode,
            state.vault.is_unlocked(),
            state.online_state.account_authenticated,
            state.online_state.account_username.clone(),
            state.online_state.account_server.clone(),
        )
    };
    if mode != Mode::Unlock || unlocked {
        return;
    }
    let default_server = if !super::online::DEV_LOOPBACK_HTTP {
        let Some(fixed) = super::online::fixed_server_url() else {
            set_unlock_error(hwnd, super::online::server_url_hint());
            return;
        };
        fixed
    } else if authenticated && !account_server.is_empty() {
        account_server
    } else {
        let typed = ui::get_text(st(hwnd).online_server).trim().to_string();
        if super::online::server_url_allowed(&typed) {
            typed
        } else {
            crate::win::online::store::default_data_dir()
                .ok()
                .and_then(|dir| read_online_server(&dir))
                .unwrap_or_default()
        }
    };
    let default_user = if authenticated {
        account_user
    } else {
        ui::get_text(st(hwnd).online_account).trim().to_string()
    };
    let Some(input) =
        dlg_online_recovery::show(hwnd, &default_server, &default_user)
    else {
        return;
    };
    let still_unlock = {
        let state = app::state();
        state.mode == Mode::Unlock && !state.vault.is_unlocked()
    };
    if !still_unlock || crate::win::online::session::login_busy() {
        return;
    }
    let server = input.server.clone();
    crate::logging::info("online_recovery_reset_started");
    if let Err(error) = crate::win::online::session::start_recovery_reset(
        hwnd,
        input.server,
        input.username,
        input.recovery_code,
        input.new_login_password,
        input.new_vault_password,
    ) {
        set_unlock_error(hwnd, &format!("无法开始重置：{error}"));
        apply_mode(hwnd);
        return;
    }
    if super::online::DEV_LOOPBACK_HTTP
        && let Ok(dir) = crate::win::online::store::default_data_dir()
        && let Err(error) = write_online_server(&dir, &server)
    {
        crate::logging::warn(format!(
            "online_server_file_save_failed kind={}",
            crate::win::online::session::io_error_code(&error)
        ));
    }
    clear_online_login_password(hwnd);
    clear_vault_password_fields(hwnd);
    ui::kill_timer(hwnd, TIMER_HELLO);
    ui::kill_timer(hwnd, TIMER_ONLINE_HELLO);
    hello::cancel();
    st(hwnd).pending_hello_dek = None;
    ONLINE_HELLO_PENDING.with(|c| c.set(false));
    ONLINE_RECOVERY_POLLS.set(ONLINE_RECOVERY_MAX_POLLS);
    set_unlock_error(hwnd, "正在重置登录密码与密码库解锁密码，请稍候……");
    ui::set_timer(hwnd, ONLINE_RECOVERY_TIMER, ONLINE_RECOVERY_POLL_MS);
    apply_mode(hwnd);
}

/// 登出在线账号:保留账号历史、记住密码与本机解锁密钥，清除自动登录。
fn online_logout(hwnd: HWND, may_prompt: bool) {
    if !super::ONLINE_CLIENT {
        return;
    }
    if may_prompt && !confirm_discard_unsaved(hwnd, "登出") {
        return;
    }
    crate::logging::info("online_logout");
    app::state().vault.lock();
    let logout_result = crate::win::online::session::logout();
    ui_clear_to_unlock(hwnd);
    populate_online_login_form(hwnd);
    if logout_result.is_err() {
        set_unlock_error(hwnd, "已在本机登出，但未能通知服务器结束会话。");
    } else {
        set_unlock_error(hwnd, "");
    }
    apply_mode(hwnd);
}

/// 启动时按本地设置与 DPAPI 会话缓存自动恢复账号会话(停在密码库解锁页)。
pub fn try_auto_login(hwnd: HWND) {
    if !super::ONLINE_CLIENT {
        return;
    }
    let ready_for_auto_login = {
        let state = app::state();
        state.mode == Mode::Unlock && !state.vault.is_unlocked()
    };
    if !ready_for_auto_login || crate::win::online::session::login_busy() {
        return;
    }
    use crate::win::online::store;
    let Ok(dir) = store::default_data_dir() else {
        crate::logging::warn("online_auto_login_store_unavailable");
        return;
    };
    let Some(target) = store::auto_login_target(&dir) else {
        return;
    };
    let server = if super::online::DEV_LOOPBACK_HTTP {
        target.origin.clone()
    } else {
        let Some(fixed) = super::online::fixed_server_url() else {
            return;
        };
        if super::online::server_origin(&fixed).as_deref() != Some(target.origin.as_str()) {
            return;
        }
        fixed
    };
    let username = target.username.clone();
    if !store::session_cache_exists(&dir) {
        crate::logging::warn("online_auto_login_cache_missing");
        if let Err(error) = store::clear_all_auto_login(&dir) {
            crate::logging::warn(format!(
                "online_auto_login_clear_failed kind={}",
                error.log_code()
            ));
        }
        populate_online_login_form(hwnd);
        set_unlock_error(hwnd, "自动登录信息已失效，请重新输入账号与密码登录。");
        apply_mode(hwnd);
        return;
    }
    match crate::win::online::session::start_auto_login(hwnd, &server, &username) {
        Ok(()) => {
            crate::logging::info("online_auto_login_started");
            if super::online::DEV_LOOPBACK_HTTP
                && let Err(error) = write_online_server(&dir, &server)
            {
                crate::logging::warn(format!(
                    "online_server_file_save_failed kind={}",
                    crate::win::online::session::io_error_code(&error)
                ));
            }
            ui::kill_timer(hwnd, TIMER_HELLO);
            ui::kill_timer(hwnd, TIMER_ONLINE_HELLO);
            hello::cancel();
            st(hwnd).pending_hello_dek = None;
            ONLINE_HELLO_PENDING.with(|c| c.set(false));
            ONLINE_LOGIN_POLLS.set(ONLINE_LOGIN_MAX_POLLS);
            set_unlock_error(hwnd, "正在自动登录，请稍候……");
            ui::set_timer(hwnd, ONLINE_LOGIN_TIMER, ONLINE_LOGIN_POLL_MS);
            apply_mode(hwnd);
        }
        Err(error) => {
            crate::logging::warn(format!(
                "online_auto_login_start_failed code={}",
                error.log_code()
            ));
            if let Err(error) = store::clear_all_auto_login(&dir) {
                crate::logging::warn(format!(
                    "online_auto_login_clear_failed kind={}",
                    error.log_code()
                ));
            }
            populate_online_login_form(hwnd);
            set_unlock_error(
                hwnd,
                &format!("自动登录未能开始：{error}，请重新输入账号与密码登录。"),
            );
            apply_mode(hwnd);
        }
    }
}

/// 解锁页「创建在线账号…」:收集输入,生成恢复码并交给后台桥注册。
///
/// 成功后先等待后台确认,再由 advance_online_registration 展示一次性恢复码
/// 并转入自动登录;整个网络流程在 pnb-online 线程执行。
fn online_register(hwnd: HWND) {
    {
        let state = app::state();
        if state.mode != Mode::Unlock || state.vault.is_unlocked() {
            return;
        }
    }
    if crate::win::online::session::login_busy() {
        return;
    }
    let default_server = if !super::online::DEV_LOOPBACK_HTTP {
        let Some(fixed) = super::online::fixed_server_url() else {
            set_unlock_error(hwnd, super::online::server_url_hint());
            return;
        };
        fixed
    } else {
        let typed = ui::get_text(st(hwnd).online_server).trim().to_string();
        if super::online::server_url_allowed(&typed) {
            typed
        } else {
            crate::win::online::store::default_data_dir()
                .ok()
                .and_then(|dir| read_online_server(&dir))
                .unwrap_or_default()
        }
    };
    let Some(input) = dlg_online_register::show(hwnd, &default_server) else {
        return;
    };
    let still_unlock = {
        let state = app::state();
        state.mode == Mode::Unlock && !state.vault.is_unlocked()
    };
    if !still_unlock || crate::win::online::session::login_busy() {
        return;
    }
    let server = input.server.clone();
    if let Err(error) = crate::win::online::session::begin_registration(
        hwnd,
        input.server,
        input.username,
        input.password,
    ) {
        ui::error(hwnd, &error, "创建在线账号");
        apply_mode(hwnd);
        return;
    }
    // 开发版桥成功建起来(且已绑定该地址)后再记全局默认服务器,正式版不落任何服务器文件。
    if super::online::DEV_LOOPBACK_HTTP
        && let Ok(dir) = crate::win::online::store::default_data_dir()
        && let Err(error) = write_online_server(&dir, &server)
    {
        crate::logging::warn(format!(
            "online_server_file_save_failed kind={}",
            crate::win::online::session::io_error_code(&error)
        ));
    }
    ui::kill_timer(hwnd, TIMER_HELLO);
    hello::cancel();
    st(hwnd).pending_hello_dek = None;
    ONLINE_REGISTER_POLLS.set(ONLINE_REGISTER_MAX_POLLS);
    ui::set_text(st(hwnd).unlock_error, "正在创建在线账号，请稍候……");
    ui::set_timer(hwnd, ONLINE_REGISTER_TIMER, ONLINE_REGISTER_POLL_MS);
    apply_mode(hwnd);
}

/// WM_ONLINE_NOTIFY:应用所有事件;登录/注册进行中时推进轮询。
pub fn on_online_notify(hwnd: HWND) {
    let changed = crate::win::online::session::pump_events();
    if changed {
        refresh_after_online_change(hwnd);
    }
    sync_online_mode(hwnd);
    handle_restore_required(hwnd);
    advance_online_login(hwnd);
    advance_online_registration(hwnd);
    advance_online_vault(hwnd);
    advance_online_recovery(hwnd);
    maybe_start_auto_hello(hwnd);
    // 写入结果提示最后统一处理:它可能弹模态框,放在其它事件收口之后可避免
    // 弹框期间再次触发这些路径。
    handle_write_notices(hwnd);
}

/// WM_TIMER 分支:在线登录轮询。
pub fn on_online_timer(hwnd: HWND) {
    if ONLINE_LOGIN_POLLS.get() == 0 {
        ui::kill_timer(hwnd, ONLINE_LOGIN_TIMER);
        return;
    }
    let changed = crate::win::online::session::pump_events();
    if changed {
        refresh_after_online_change(hwnd);
    }
    sync_online_mode(hwnd);
    handle_restore_required(hwnd);
    advance_online_login(hwnd);
    advance_online_registration(hwnd);
    advance_online_vault(hwnd);
    advance_online_recovery(hwnd);
    maybe_start_auto_hello(hwnd);
    handle_write_notices(hwnd);
}

/// WM_TIMER 分支:在线密码库解锁/设置等待确认。
pub fn on_online_vault_timer(hwnd: HWND) {
    if ONLINE_VAULT_POLLS.get() == 0 && !crate::win::online::session::vault_busy() {
        ui::kill_timer(hwnd, ONLINE_VAULT_TIMER);
        return;
    }
    let changed = crate::win::online::session::pump_events();
    if changed {
        refresh_after_online_change(hwnd);
    }
    sync_online_mode(hwnd);
    handle_restore_required(hwnd);
    advance_online_vault(hwnd);
    maybe_start_auto_hello(hwnd);
    handle_write_notices(hwnd);
}

/// WM_TIMER 分支:恢复码重置等待确认。
pub fn on_online_recovery_timer(hwnd: HWND) {
    if ONLINE_RECOVERY_POLLS.get() == 0 && !crate::win::online::session::recovery_busy() {
        ui::kill_timer(hwnd, ONLINE_RECOVERY_TIMER);
        return;
    }
    let changed = crate::win::online::session::pump_events();
    if changed {
        refresh_after_online_change(hwnd);
    }
    advance_online_recovery(hwnd);
}

/// WM_TIMER 分支:在线注册等待确认。
pub fn on_online_register_timer(hwnd: HWND) {
    if ONLINE_REGISTER_POLLS.get() == 0
        && !crate::win::online::session::registration_in_progress()
        && !crate::win::online::session::registration_pending()
    {
        ui::kill_timer(hwnd, ONLINE_REGISTER_TIMER);
        return;
    }
    let changed = crate::win::online::session::pump_events();
    if changed {
        refresh_after_online_change(hwnd);
    }
    advance_online_registration(hwnd);
}

/// 在线就绪后的周期刷新:实时驱动把远端改动拉进引擎后,靠修订号变化重装镜像。
pub fn on_online_refresh_timer(hwnd: HWND) {
    if app::state().online.is_none() {
        ui::kill_timer(hwnd, ONLINE_REFRESH_TIMER);
        return;
    }
    let changed = crate::win::online::session::poll_realtime();
    if changed {
        refresh_after_online_change(hwnd);
    } else {
        update_online_status(hwnd);
    }
    sync_online_mode(hwnd);
    handle_restore_required(hwnd);
    // 后台已彻底锁定且没有待确认恢复:定时器没有存在意义,停掉避免空转。
    let keep = crate::win::online::session::backend_unlocked()
        || ONLINE_LOGIN_POLLS.get() > 0;
    if !keep {
        ui::kill_timer(hwnd, ONLINE_REFRESH_TIMER);
    }
    // 让路保留的写入提示(尤其是冲突/失败)不能只等新在线事件:实时拉取
    // 本身不 PostMessage,这里每个 1s 周期重试一次。
    handle_write_notices(hwnd);
}

/// 镜像已经装好但界面还停在解锁页时,推进到主界面。
///
/// 覆盖登录轮询结束后的非登录路径(典型是接受恢复快照后的 RestoreAccepted):
/// 没有这一步就会留下「解锁页挂着一份已解锁镜像」的错乱态。
fn sync_online_mode(hwnd: HWND) {
    // 登录轮询期间由 advance_online_login 统一收口,避免重复 after_online_unlock。
    if ONLINE_LOGIN_POLLS.get() > 0 {
        return;
    }
    let should_enter = {
        let state = app::state();
        state.mode == Mode::Unlock
            && state.vault.is_unlocked()
            && state.online_state.active
            && !state.online_state.auto_unlock_blocked
    };
    if should_enter {
        after_online_unlock(hwnd);
    }
}

thread_local! {
    /// 恢复确认框是否正在弹出(防重入)。
    ///
    /// ui::confirm 是裸 MessageBoxW,不登记 MODAL_DEPTH 却自带消息泵;50ms 登录
    /// 定时器与 WM_ONLINE_NOTIFY 会在它内部再次触发本函数,没有这个标志就会
    /// 每 50ms 叠一层确认框。
    static RESTORE_PROMPT_OPEN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

struct RestorePromptGuard;

impl Drop for RestorePromptGuard {
    fn drop(&mut self) {
        RESTORE_PROMPT_OPEN.with(|c| c.set(false));
    }
}

/// 服务端要求确认恢复快照时弹一次确认框;同意就发 AcceptRestore。
///
/// 状态机在 RestoreRequired 里不会应用任何数据(旧文档已不可信),必须用户
/// 显式确认才能继续。这里用 status 判断是否已处于该态,避免每个事件都重复弹。
fn handle_restore_required(hwnd: HWND) {
    let needs = {
        let state = app::state();
        if state.online.is_none() {
            return;
        }
        matches!(
            state.online_state.status,
            pnb_client_core::ServiceStatus::RestoreRequired(_)
        )
    };
    if !needs
        || RESTORE_PROMPT_OPEN.with(std::cell::Cell::get)
        || app::state().online_state.auto_unlock_blocked
    {
        return;
    }
    // 已经有本程序的模态在开着(登录对话框/设置窗)就不要叠一个确认框。
    if dialog::is_modal_open() {
        return;
    }
    RESTORE_PROMPT_OPEN.with(|c| c.set(true));
    let _guard = RestorePromptGuard;
    let confirmed = ui::confirm(
        hwnd,
        "服务器要求确认恢复到一份新的快照。\n\n确认后会以服务器当前快照为准重新全量同步；本地尚未同步的在线改动会丢失。\n是否继续？",
        "确认恢复",
    );
    if !dialog::still_open(hwnd) {
        return;
    }
    // 弹框期间用户可能锁屏/锁定或桥被关掉:此时不能再 accept,也不要再提示。
    let still_waiting = {
        let state = app::state();
        state.online.is_some()
            && matches!(
                state.online_state.status,
                pnb_client_core::ServiceStatus::RestoreRequired(_)
            )
            && crate::win::online::session::backend_unlocked()
    };
    if !still_waiting {
        return;
    }
    if confirmed {
        crate::win::online::session::accept_restore();
    } else {
        // 取消恢复必须显式把后台会话锁回:RestoreRequired 已清掉镜像,若只置
        // active=false,屏幕空白而后台仍握着 DEK,空闲/锁屏还会因 vault 未解锁
        // 而跳过锁定。
        crate::win::online::session::lock();
        online_login_failed(hwnd, "已取消恢复，在线会话已锁定。");
    }
}

/// 推进在线注册流程:失败提示、已确认后展示恢复码、再转入自动登录、超时取消。
///
/// 所有模态框都在事件泵之后由这里弹出,且用 REGISTRATION_PROMPT_OPEN 防重入。
fn advance_online_registration(hwnd: HWND) {
    if REGISTRATION_PROMPT_OPEN.with(std::cell::Cell::get) {
        return;
    }
    // 其它模态开着时先不推进(定时器继续跳,关掉后再处理),避免叠框/抢焦点。
    if dialog::is_modal_open() {
        return;
    }
    use crate::win::online::session;
    if let Some(notice) = session::take_registration_failure_notice() {
        ONLINE_REGISTER_POLLS.set(0);
        ui::kill_timer(hwnd, ONLINE_REGISTER_TIMER);
        let text =
            crate::online_sync::registration_failure_text(notice.kind, notice.account_may_exist);
        ui::set_text(st(hwnd).unlock_error, text);
        apply_mode(hwnd);
        return;
    }
    if session::registration_display_ready() {
        // 后台已确认注册:先停注册超时,再一次性展示恢复码(必须在自动登录前)。
        ONLINE_REGISTER_POLLS.set(0);
        ui::kill_timer(hwnd, ONLINE_REGISTER_TIMER);
        let Some(registration_id) = session::current_registration_id() else {
            return;
        };
        let Some(code) = session::take_registration_display_code(registration_id) else {
            session::clear_registration_state();
            ui::set_text(
                st(hwnd).unlock_error,
                "账号已创建，但未能取得恢复码；请稍后尝试登录。",
            );
            apply_mode(hwnd);
            return;
        };
        REGISTRATION_PROMPT_OPEN.with(|flag| flag.set(true));
        let _guard = RegistrationPromptGuard;
        let confirmed = dlg_recovery::show_code(hwnd, code.as_str(), true);
        drop(code);
        if !ui::is_window_alive(hwnd) {
            return;
        }
        // 弹窗期间可能发生锁屏/手动锁定:必须重新确认同一注册仍有效且仍在解锁页。
        let still_valid = {
            let state = app::state();
            session::current_registration_id() == Some(registration_id)
                && state.mode == Mode::Unlock
                && !state.vault.is_unlocked()
        };
        if !still_valid {
            apply_mode(hwnd);
            return;
        }
        if !confirmed {
            // 用户知情放弃保存恢复码:账号保持已创建,但不自动登录;转手动登录。
            session::clear_registration_state();
            ui::set_text(
                st(hwnd).unlock_error,
                "账号已创建，但恢复码未确认保存；请用刚才的用户名和主密码登录。",
            );
            apply_mode(hwnd);
            return;
        }
        let Some(login) = session::take_registration_for_login(registration_id) else {
            apply_mode(hwnd);
            return;
        };
        {
            let (server, pw, show) = {
                let s = st(hwnd);
                (s.online_server, s.online_pw, s.online_show)
            };
            set_online_account_text(hwnd, &login.username);
            ui::set_text(server, &login.server);
            ui::set_text(pw, "");
            ui::set_password_char(pw, Some(MASK_CHAR));
            ui::set_checked(show, false);
        }
        if let Err(error) = session::start_login(hwnd, login) {
            crate::logging::warn(format!(
                "online_registration_auto_login_start_failed code={}",
                error.log_code()
            ));
            ui::set_text(
                st(hwnd).unlock_error,
                &format!(
                    "账号已创建，但自动登录未能开始：{error}；请用刚才的用户名和主密码登录。"
                ),
            );
            apply_mode(hwnd);
            return;
        }
        session::set_post_registration_login(true);
        crate::logging::info("online_registration_auto_login_started");
        ui::kill_timer(hwnd, TIMER_HELLO);
        hello::cancel();
        st(hwnd).pending_hello_dek = None;
        ONLINE_LOGIN_POLLS.set(ONLINE_LOGIN_MAX_POLLS);
        ui::set_text(st(hwnd).unlock_error, "账号已创建，正在自动登录并同步，请稍候……");
        ui::set_timer(hwnd, ONLINE_LOGIN_TIMER, ONLINE_LOGIN_POLL_MS);
        apply_mode(hwnd);
        return;
    }
    if !session::registration_in_progress() && !session::registration_pending() {
        ONLINE_REGISTER_POLLS.set(0);
        ui::kill_timer(hwnd, ONLINE_REGISTER_TIMER);
        return;
    }
    let remaining = ONLINE_REGISTER_POLLS.get();
    if remaining == 0 {
        ui::kill_timer(hwnd, ONLINE_REGISTER_TIMER);
        return;
    }
    if remaining == 1 {
        // 超时即取消在途注册(session::lock 会取消令牌并清 pending/flags),
        // 不自动重试登记,提示用户改用登录确认结果。
        crate::logging::warn("online_registration_timeout");
        session::lock();
        ONLINE_REGISTER_POLLS.set(0);
        ui::kill_timer(hwnd, ONLINE_REGISTER_TIMER);
        ui::set_text(st(hwnd).unlock_error, crate::online_sync::REGISTRATION_TIMEOUT_TEXT);
        apply_mode(hwnd);
        return;
    }
    ONLINE_REGISTER_POLLS.set(remaining - 1);
}

/// 根据登录终态推进:成功进入主界面,失败/超时给出提示并停表。
///
/// `ONLINE_LOGIN_POLLS > 0` 表示 UI 正在等待登录结果;没有等待时
/// `WM_ONLINE_NOTIFY`(每次同步都会发)不得再次触发 `after_online_unlock`,
/// 否则会在设置等模态对话框打开期间重排主界面。后台在途登录另由
/// `login_pending` 跟踪,UI 30 秒超时会调 `session::lock()` 取消它。
/// 账号认证成功离开登录页时清掉密码框中的登录密码副本。
fn clear_online_login_password(hwnd: HWND) {
    let (pw, show) = {
        let s = st(hwnd);
        (s.online_pw, s.online_show)
    };
    ui::set_text(pw, "");
    ui::set_password_char(pw, Some(MASK_CHAR));
    ui::set_checked(show, false);
}

fn advance_online_login(hwnd: HWND) {
    // 恢复确认框开着时不要动登录进度:MessageBoxW 自带消息泵会把这里重入。
    if RESTORE_PROMPT_OPEN.with(std::cell::Cell::get) {
        return;
    }
    let remaining = ONLINE_LOGIN_POLLS.get();
    if remaining == 0 {
        ui::kill_timer(hwnd, ONLINE_LOGIN_TIMER);
        return;
    }
    // 先拷出状态再结束 app::state() 借用:after_online_unlock 会再次取
    // &mut AppState,持有 state 跨过去就是别名。
    let (unlocked, active, account_authenticated) = {
        let state = app::state();
        (
            state.vault.is_unlocked(),
            state.online_state.active,
            state.online_state.account_authenticated,
        )
    };
    if unlocked && active {
        ONLINE_LOGIN_POLLS.set(0);
        ui::kill_timer(hwnd, ONLINE_LOGIN_TIMER);
        ui::set_text(st(hwnd).unlock_error, "");
        after_online_unlock(hwnd);
        return;
    }
    if account_authenticated && !unlocked {
        ONLINE_LOGIN_POLLS.set(0);
        ui::kill_timer(hwnd, ONLINE_LOGIN_TIMER);
        clear_online_login_password(hwnd);
        ui::set_text(st(hwnd).unlock_error, "");
        apply_mode(hwnd);
        maybe_start_auto_hello(hwnd);
        return;
    }
    // 后台已明确失败(AccountOpenFailed/CachedUnlockFailed 写入 login_failed):
    // 立即停表、放出重试按钮,不必空等满 30 秒。不要用 !active 反推 ——
    // 复用同地址旧桥重登时 active 本来就是假的,会被误判成失败。
    let failed = app::state().online_state.login_failed;
    if failed && !unlocked {
        let post_registration = crate::win::online::session::post_registration_login();
        let was_auto_restore = crate::win::online::session::auto_login_restore();
        let message = if post_registration {
            crate::online_sync::post_registration_login_failure_text(false)
        } else if was_auto_restore {
            "自动登录失败，请重新输入账号与密码登录。"
        } else {
            if super::online::DEV_LOOPBACK_HTTP {
                "在线登录失败，请检查服务器地址、用户名与密码后重试。"
            } else {
                "在线登录失败，请检查用户名与密码后重试，或稍后重试。"
            }
        };
            crate::logging::warn(format!(
                "online_login_terminal post_registration={post_registration} auto_restore={was_auto_restore}"
            ));
        if was_auto_restore {
            populate_online_login_form(hwnd);
        }
        online_login_failed(hwnd, message);
        return;
    }
    // 否则继续等:登录刚发出时状态还是 Locked,真正的失败由后台事件负责,
    // 这里只做轮询上限兜底。
    ONLINE_LOGIN_POLLS.set(remaining - 1);
    if remaining == 1 {
        // 超时即取消在途登录:同步锁定后台并递增代次,让后台 Open 以
        // SessionState 丢弃结果;同时清掉 pending,不占着本地解锁入口。
        let post_registration = crate::win::online::session::post_registration_login();
        let was_auto_restore = crate::win::online::session::auto_login_restore();
        crate::logging::warn(format!(
            "online_login_timeout post_registration={post_registration} auto_restore={was_auto_restore}"
        ));
        if was_auto_restore
            && let Ok(dir) = crate::win::online::store::default_data_dir()
        {
            if let Err(error) = crate::win::online::store::clear_all_auto_login(&dir) {
                crate::logging::warn(format!(
                    "online_auto_login_clear_failed kind={}",
                    error.log_code()
                ));
            }
            if let Err(error) = crate::win::online::store::clear_session_cache(&dir) {
                crate::logging::warn(format!(
                    "online_session_cache_clear_failed kind={}",
                    error.log_code()
                ));
            }
        }
        crate::win::online::session::lock();
        let message = if post_registration {
            crate::online_sync::post_registration_login_failure_text(true)
        } else if was_auto_restore {
            "自动登录超时，请重新输入账号与密码登录。"
        } else {
            "在线登录超时，请稍后重试。"
        };
        if was_auto_restore {
            populate_online_login_form(hwnd);
        }
        online_login_failed(hwnd, message);
    }
}

/// 推进密码库解锁/新设备设置:成功进主界面，失败/超时给出提示并停表。
fn advance_online_vault(hwnd: HWND) {
    if !super::ONLINE_CLIENT {
        return;
    }
    if RESTORE_PROMPT_OPEN.with(std::cell::Cell::get) {
        return;
    }
    let (unlocked, active, mode, authenticated) = {
        let state = app::state();
        (
            state.vault.is_unlocked(),
            state.online_state.active,
            state.mode,
            state.online_state.account_authenticated,
        )
    };
    if unlocked && active {
        ONLINE_VAULT_POLLS.set(0);
        ui::kill_timer(hwnd, ONLINE_VAULT_TIMER);
        ui::set_text(st(hwnd).unlock_error, "");
        if mode == Mode::Unlock {
            after_online_unlock(hwnd);
        } else {
            apply_mode(hwnd);
        }
        return;
    }
    let remaining = ONLINE_VAULT_POLLS.get();
    if remaining == 0 {
        ui::kill_timer(hwnd, ONLINE_VAULT_TIMER);
        return;
    }
    if !authenticated {
        ONLINE_VAULT_POLLS.set(0);
        ui::kill_timer(hwnd, ONLINE_VAULT_TIMER);
        return;
    }
    if matches!(
        app::state().online_state.status,
        pnb_client_core::ServiceStatus::RestoreRequired(_)
    ) {
        ONLINE_VAULT_POLLS.set(0);
        ui::kill_timer(hwnd, ONLINE_VAULT_TIMER);
        return;
    }
    let failure = {
        let state = app::state();
        match state.online_state.vault_failure.take() {
            Some(kind) => {
                let setup = state.online_state.vault_failure_setup;
                state.online_state.vault_failure_setup = false;
                state.online_state.vault_in_progress = false;
                state.online_state.vault_pending = false;
                state.online_state.auto_hello_pending = false;
                Some((kind, setup))
            }
            None => None,
        }
    };
    if let Some((kind, setup)) = failure {
        ONLINE_VAULT_POLLS.set(0);
        ui::kill_timer(hwnd, ONLINE_VAULT_TIMER);
        set_unlock_error(hwnd, crate::online_sync::vault_failure_text(kind, setup));
        apply_mode(hwnd);
        return;
    }
    if !crate::win::online::session::vault_busy() {
        ONLINE_VAULT_POLLS.set(0);
        ui::kill_timer(hwnd, ONLINE_VAULT_TIMER);
        set_unlock_error(hwnd, "解锁操作未完成，请重试。");
        apply_mode(hwnd);
        return;
    }
    ONLINE_VAULT_POLLS.set(remaining - 1);
    if remaining == 1 {
        let setup = app::state().online_state.vault_setup;
        crate::logging::warn(format!("online_vault_timeout setup={setup}"));
        crate::win::online::session::lock_vault();
        ONLINE_VAULT_POLLS.set(0);
        ui::kill_timer(hwnd, ONLINE_VAULT_TIMER);
        set_unlock_error(
            hwnd,
            if setup {
                "设置密码库解锁密码超时，请重试。"
            } else {
                "解锁密码库超时，请重试。"
            },
        );
        apply_mode(hwnd);
    }
}

/// 推进恢复码重置:成功/失败回到登录页并提示；超时锁回并清掉可能失效的凭据。
fn advance_online_recovery(hwnd: HWND) {
    if !super::ONLINE_CLIENT {
        return;
    }
    if let Some(notice) = crate::win::online::session::take_recovery_notice() {
        ONLINE_RECOVERY_POLLS.set(0);
        ui::kill_timer(hwnd, ONLINE_RECOVERY_TIMER);
        populate_online_login_form(hwnd);
        let done = matches!(
            notice,
            crate::win::online::session::RecoveryNotice::Done
        );
        crate::logging::info(format!("online_ui_recovery outcome={}", if done { "done" } else { "failed" }));
        let (text, focus_password) = match notice {
            crate::win::online::session::RecoveryNotice::Done => (
                "登录密码与密码库解锁密码已重置，请使用新登录密码登录。".to_string(),
                true,
            ),
            crate::win::online::session::RecoveryNotice::Failed {
                kind,
                account_password_changed,
            } => (
                crate::online_sync::recovery_reset_failure_text(
                    kind,
                    account_password_changed,
                )
                .to_string(),
                false,
            ),
        };
        set_unlock_error(hwnd, &text);
        apply_mode(hwnd);
        if focus_password {
            ui::set_focus(st(hwnd).online_pw);
        }
        return;
    }
    if !crate::win::online::session::recovery_busy() {
        ONLINE_RECOVERY_POLLS.set(0);
        ui::kill_timer(hwnd, ONLINE_RECOVERY_TIMER);
        return;
    }
    let remaining = ONLINE_RECOVERY_POLLS.get();
    if remaining == 0 {
        ui::kill_timer(hwnd, ONLINE_RECOVERY_TIMER);
        return;
    }
    if remaining == 1 {
        crate::logging::warn("online_recovery_timeout");
        let (username, origin) = {
            let state = app::state();
            (
                state.online_state.account_username.clone(),
                state.online_state.account_origin.clone(),
            )
        };
        if let Ok(dir) = crate::win::online::store::default_data_dir() {
            if let Err(error) = crate::win::online::store::clear_all_auto_login(&dir) {
                crate::logging::warn(format!(
                    "online_auto_login_clear_failed kind={}",
                    error.log_code()
                ));
            }
            if !origin.is_empty()
                && !username.is_empty()
                && let Err(error) =
                    crate::win::online::store::forget_password(&dir, &origin, &username)
            {
                crate::logging::warn(format!(
                    "online_remembered_password_clear_failed kind={}",
                    error.log_code()
                ));
            }
        }
        crate::win::online::session::lock();
        ONLINE_RECOVERY_POLLS.set(0);
        ui::kill_timer(hwnd, ONLINE_RECOVERY_TIMER);
        populate_online_login_form(hwnd);
        set_unlock_error(
            hwnd,
            "重置操作超时，结果未知；请尝试用原登录密码或新登录密码登录，必要时重新使用恢复码重置。",
        );
        apply_mode(hwnd);
        return;
    }
    ONLINE_RECOVERY_POLLS.set(remaining - 1);
}

/// 在线解锁成功后进入主界面(与单机 `after_unlock` 对齐,但不碰本地缓存/设置落盘)。
fn after_online_unlock(hwnd: HWND) {
    ONLINE_VAULT_POLLS.set(0);
    ui::kill_timer(hwnd, ONLINE_VAULT_TIMER);
    ONLINE_LOGIN_POLLS.set(0);
    ui::kill_timer(hwnd, ONLINE_LOGIN_TIMER);
    clear_online_login_password(hwnd);
    clear_vault_password_fields(hwnd);
    ui::set_text(st(hwnd).unlock_error, "");
    {
        let state = app::state();
        state.mode = Mode::Unlocked;
        state.online_state.post_registration_login = false;
        if let Some(settings) = state.vault.document().map(|d| d.settings.clone()) {
            state.settings = settings;
        }
    }
    let settings = app::state().settings.clone();
    // 在线版不读取本地 .pkk 的 log 设置:日志开关只由在线版自己的注册表键
    // (`HKCU\Software\PasswordNotebookOnline`)引导,默认开启,解锁后也不覆盖。
    crate::logging::info(format!(
        "online_unlocked entries={}",
        app::state().vault.entry_count()
    ));
    // 进入主界面后开启实时通知:其它设备的改动经 WebSocket 推送后由后台拉取,
    // UI 用修订号轮询把进展转成界面刷新。
    crate::win::online::session::start_realtime();
    crate::win::online::session::mark_mirror_baseline();
    ui::set_checked(st(hwnd).fav_only_btn, settings.favorites_only);
    refresh_all(hwnd);
    apply_mode(hwnd);
    // 起周期刷新定时器(幂等:重复 set 只是重置间隔)。
    ui::set_timer(hwnd, ONLINE_REFRESH_TIMER, ONLINE_REFRESH_PERIOD_MS);
}

/// 在线事件改变了文档后,刷新列表/回收站与状态。
pub fn refresh_after_online_change(hwnd: HWND) {
    if app::state().vault.is_unlocked() {
        if app::state().mode == Mode::Bin {
            refresh_filters(hwnd);
            refresh_bin(hwnd);
        } else {
            refresh_all(hwnd);
        }
        update_online_status(hwnd);
        return;
    }
    // 镜像被清掉(会话撤销/登出/锁屏/恢复要求):回到解锁界面,别把「未解锁」
    // 的库当成已解锁主界面继续展示。
    if matches!(app::state().mode, Mode::Unlocked | Mode::Bin) {
        if matches!(
            app::state().online_state.status,
            pnb_client_core::ServiceStatus::RestoreRequired(_)
        ) {
            // 恢复确认待定:做完整清场(关详情/编辑器等明文对话框、清列表与缓冲、
            // 停在线定时器)但**保留后台会话**等用户选择(同意/取消)。
            // 取消分支在 handle_restore_required 里显式 session::lock()。
            ui_clear_to_unlock(hwnd);
            ui::set_text(st(hwnd).unlock_error, "在线会话需要确认恢复快照。");
        } else {
            // 会话已结束/被撤销:统一走 lock_vault(完整清场 + 锁回后台会话)。
            lock_vault(hwnd, false, "session_ended");
            if app::state().online.is_some() {
                ui::set_text(st(hwnd).unlock_error, "在线会话已结束，请重新登录。");
            }
        }
        return;
    }
    update_online_status(hwnd);
}

/// 把在线状态摘要写进状态栏(仅在线模式)。
pub fn update_online_status(hwnd: HWND) {
    if app::state().online.is_none() {
        return;
    }
    update_status(hwnd);
}

/// 当前用于发起网络请求的服务器地址:开发版取服务器框手输,正式版只取编译期固化地址。
fn server_for_request(hwnd: HWND) -> String {
    if super::online::DEV_LOOPBACK_HTTP {
        ui::get_text(st(hwnd).online_server).trim().to_string()
    } else {
        super::online::fixed_server_url().unwrap_or_default()
    }
}

fn read_online_server(dir: &std::path::Path) -> Option<String> {
    std::fs::read_to_string(super::online::store::server_file_path(dir))
        .ok()
        .map(|text| text.trim().to_string())
        .filter(|text| super::online::server_url_allowed(text))
}

fn write_online_server(dir: &std::path::Path, server: &str) -> std::io::Result<()> {
    let path = super::online::store::server_file_path(dir);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    crate::vaultfile::write_atomic_bytes(&path, server.as_bytes())
}

fn create_vault(hwnd: HWND) {
    if super::ONLINE_CLIENT {
        return;
    }
    if crate::win::online::session::login_busy() {
        ui::set_text(st(hwnd).create_error, "在线操作正在进行，请稍候…");
        return;
    }
    let (password, confirm) = {
        let s = st(hwnd);
        (ui::get_secret(s.create_pw), ui::get_secret(s.create_pw2))
    };

    let fail = |msg: &str| ui::set_text(st(hwnd).create_error, msg);

    if let Err(message) = validate_new_password("登录密码", &password, &confirm) {
        fail(&message);
        return;
    }

    let target = crate::paths::vault_path();
    if target.exists() {
        crate::logging::warn("创建密码本失败：目标文件已存在");
        fail("密码本文件已存在，请重启程序后解锁。");
        return;
    }

    ui::set_text(st(hwnd).create_error, "正在创建…");
    ui::redraw_all(hwnd);

    let recovery_code = match VaultService::create_new(&target, &password) {
        Ok(code) => code,
        Err(e) => {
            crate::logging::error(format!("创建密码本失败：{e}"));
            fail(&format!("创建失败（{e}）"));
            return;
        }
    };
    crate::logging::info("新密码本创建成功");

    if let Err(e) = app::state().vault.open(&target, &password) {
        crate::logging::error(format!("创建后打开密码本失败：{e}"));
        // 文件已经创建成功,一次性恢复码必须仍展示给用户,不能直接丢弃。
        let _ = dlg_recovery::show_code(hwnd, &recovery_code, true);
        fail(&format!("创建后打开失败（{e}）"));
        return;
    }

    let _ = dlg_recovery::show_code(hwnd, &recovery_code, true);
    if app::state().vault.is_unlocked() {
        after_unlock(hwnd);
    } else {
        apply_mode(hwnd);
    }
    // 创建成功后清掉隐藏创建表单里的主密码副本并恢复遮蔽。
    // 清空密码框会同步触发 EN_CHANGE(ID_CREATE_PW) → on_command 再取一次
    // st(hwnd),所以先拷出句柄、结束借用再动控件。
    let (create_pw, create_pw2, create_show) = {
        let s = st(hwnd);
        (s.create_pw, s.create_pw2, s.create_show)
    };
    ui::set_text(create_pw, "");
    ui::set_text(create_pw2, "");
    ui::set_password_char(create_pw, Some(MASK_CHAR));
    ui::set_password_char(create_pw2, Some(MASK_CHAR));
    ui::set_checked(create_show, false);
}

/// 锁定密码本。
///
/// `may_prompt` 只给**用户主动点的锁定按钮**为 true:空闲超时与锁屏都是系统事件,
/// 那种时刻弹窗既没人在看、又会打断桌面切换,所以那两条路径只能靠状态栏上一直
/// 挂着的提示让用户事先知道「有改动没存上」。
fn lock_vault(hwnd: HWND, may_prompt: bool, reason: &str) {
    if may_prompt && !confirm_discard_unsaved(hwnd, "锁定密码本") {
        return;
    }
    st(hwnd).local_auto_hello_pending = false;
    if super::ONLINE_CLIENT {
        crate::logging::info(format!("online_lock reason={reason}"));
    } else {
        crate::logging::info("锁定密码本");
    }
    // 锁定是否针对本地库:只有本地库才需要失效本机免密缓存;在线镜像/在线
    // 会话锁定不应顺手删本地 .pkk 的 DPAPI 缓存。
    let was_local_vault =
        app::state().vault.is_unlocked() && !app::state().vault.is_online_mirror();
    // 在线版已登录账号的「锁定」只锁密码库，保留账号会话并回到二级解锁页。
    if super::ONLINE_CLIENT
        && app::state().online.is_some()
        && crate::win::online::session::account_authenticated()
    {
        app::state().vault.lock();
        crate::win::online::session::lock_vault();
        ui_clear_to_unlock(hwnd);
        clear_vault_password_fields(hwnd);
        apply_mode(hwnd);
        return;
    }
    // 先把内存密钥与后台会话锁回,再做界面清场与重排:顺序反过来会在
    // 「界面已回到解锁页、库却还解锁」的窗口里派发消息。
    app::state().vault.lock();
    ui_clear_to_unlock(hwnd);
    // 在线模式:完全锁回登录页并清掉账号会话(登出/未认证兜底)。
    // 直接同步调用门面(fail-closed),不依赖命令队列。
    if app::state().online.is_some() {
        crate::win::online::session::lock();
    } else {
        crate::win::online::session::clear_login_state();
    }
    // 要求 Hello 时保留缓存并打标记(下次用指纹进入);否则删掉缓存(下次输密码)。
    if was_local_vault {
        dpapi::invalidate_on_lock();
    }
    apply_mode(hwnd);
    if !super::ONLINE_CLIENT {
        ui::set_focus(st(hwnd).unlock_pw);
    }
}

/// 统一的「退回解锁页」清场(不碰保险库/在线会话状态)。
///
/// 锁定、会话被远端撤销、登录失败回退都走这里:停止在线/Hello 定时器、
/// 取消拖拽、关闭仍握着明文快照的模态对话框、清理待自动清空的剪贴板、
/// 清空列表与展示缓冲、重置解锁表单与搜索框,最后切到解锁形态。
fn ui_clear_to_unlock(hwnd: HWND) {
    ui::kill_timer(hwnd, TIMER_HELLO);
    ui::kill_timer(hwnd, TIMER_ONLINE_HELLO);
    ui::kill_timer(hwnd, ONLINE_REFRESH_TIMER);
    ui::kill_timer(hwnd, ONLINE_LOGIN_TIMER);
    ui::kill_timer(hwnd, ONLINE_REGISTER_TIMER);
    ui::kill_timer(hwnd, ONLINE_VAULT_TIMER);
    ui::kill_timer(hwnd, ONLINE_RECOVERY_TIMER);
    ONLINE_LOGIN_POLLS.set(0);
    ONLINE_REGISTER_POLLS.set(0);
    ONLINE_VAULT_POLLS.set(0);
    ONLINE_RECOVERY_POLLS.set(0);
    ONLINE_HELLO_PENDING.with(|c| c.set(false));
    hello::cancel();
    crate::win::online::session::clear_login_state();
    crate::win::online::session::clear_registration_state();
    crate::win::online::session::clear_write_notices();
    // 锁屏/空闲锁定时若正在拉选框,先取消拖拽并释放鼠标捕获。
    let (list, bin_list) = {
        let s = st(hwnd);
        (s.list, s.bin_list)
    };
    listview_select::cancel_drag(list);
    listview_select::cancel_drag(bin_list);
    // 锁屏发生在模态对话框打开期间时,先关掉对话框:否则它仍握着明文快照,
    // 回到桌面后还能查看/复制密码,锁定形同虚设。
    dialog::close_all();
    // 立即清理尚在等待自动清空的敏感剪贴板内容(仅当内容仍是我们写入的那份)。
    let pending_clip = {
        let s = st(hwnd);
        ui::kill_timer(hwnd, TIMER_CLIPBOARD);
        s.clipboard_retries = 0;
        s.clipboard_deadline.take()
    };
    if let Some((_deadline, expected)) = pending_clip
        && clipboard::clear_if_equals(expected.as_str()) == ClearOutcome::Unavailable
    {
        let s = st(hwnd);
        s.clipboard_retries = 1;
        s.clipboard_deadline = Some((Instant::now() + Duration::from_secs(1), expected));
        ui::set_timer(hwnd, TIMER_CLIPBOARD, 1000);
    }
    app::state().mode = Mode::Unlock;

    let (search, status) = {
        let s = st(hwnd);
        s.pending_hello_dek = None;
        s.pending_activate_id = None;
        s.rows.clear();
        s.bin_rows.clear();
        s.row_cells.clear();
        s.row_chips.clear();
        s.bin_row_cells.clear();
        for buf in &mut s.disp_buffers {
            buf.clear();
        }
        (s.search, s.status)
    };
    reset_unlock_form(hwnd);
    clear_online_login_password(hwnd);
    clear_vault_password_fields(hwnd);
    // 搜索框是自由文本(用户可能顺手粘过敏感内容),锁定时清掉。
    ui::set_text(search, "");
    ui::listview_set_item_count(list, 0);
    ui::listview_set_item_count(bin_list, 0);
    ui::listview_clean_repaint(list);
    ui::listview_clean_repaint(bin_list);
    ui::set_text(status, "");
    apply_mode(hwnd);
}

// ---------- 条目操作 ----------

/// 「保存失败」要说清改动去哪了。
///
/// 底层是「先改内存再落盘」:失败时改动**仍在内存里**,只是没写进磁盘文件 ——
/// 说成「保存失败」会让用户以为白填了、于是重填一遍,或者以为改动没了。
/// 底层标记(见 `VaultService::dirty`)已经如实记下这件事,这里如实转述。
fn report_save_failed(hwnd: HWND, e: &crate::error::VaultError) {
    report_op_failed(hwnd, e, "保存失败");
}

/// 同 [`report_save_failed`],但保留调用处更贴切的标题(如「恢复失败」「移动失败」)。
///
/// 这些操作同样走「先改内存再落盘」,失败时要给出一致的说明;标题只影响弹窗抬头,
/// 「改动还在内存里」那一段必须每条路径都带上 —— 否则用户会以为这次改动白做了。
fn report_op_failed(hwnd: HWND, e: &crate::error::VaultError, title: &str) {
    crate::logging::error(format!("{title}：{e}"));
    ui::error(hwnd, &save_failure_text(e), title);
}

/// 保存失败的完整说明,供主界面弹窗与各对话框共用。
///
/// 只依据 `has_unsaved_changes()` 追加提醒 —— 该标记为真就说明内存里确实压着
/// 没写进文件的内容,与触发它的具体是哪一个操作无关。
pub(crate) fn save_failure_text(e: &crate::error::VaultError) -> String {
    if app::state().vault.has_unsaved_changes() {
        format!(
            "{e}\n\n改动还在内存里，没有写入密码本文件。\
             解决写入问题后随便保存一条即可写入；在那之前不要锁定或退出。"
        )
    } else {
        e.to_string()
    }
}

/// 对话框错误栏空间有限时用的一句话版本(附在主错误信息后面)。
pub(crate) fn save_failure_inline(e: &crate::error::VaultError) -> String {
    if app::state().vault.has_unsaved_changes() {
        format!("{e}（改动在内存里，未写入文件）")
    } else {
        e.to_string()
    }
}

/// 强度提示行 + 分档(创建表单与条目编辑器共用)。空密码时用调用方给的提示语。
pub(crate) fn strength_line(value: &str, empty_hint: &str) -> (String, Option<u8>) {
    if value.is_empty() {
        return (empty_hint.to_string(), None);
    }
    let r = strength::evaluate(value);
    (format!("强度：{} · {}", r.label, r.hint), Some(r.score))
}

/// 强度行的取色:0/1 弱红、2 中橙、3+ 强绿;None(空)用正文色。
pub(crate) fn strength_color(score: Option<u8>) -> u32 {
    match score {
        None => TEXT,
        Some(0) | Some(1) => ERROR_TEXT,
        Some(2) => STRENGTH_MID,
        _ => STRENGTH_STRONG,
    }
}

/// 新登录密码的通用校验(创建 / 修改 / 重设三条路径共用)。
///
/// `noun` 按路径给「登录密码」或「新的登录密码」——创建时没有「旧的」,文案不同。
pub(crate) fn validate_new_password(noun: &str, pw1: &str, pw2: &str) -> Result<(), String> {
    if pw1.chars().count() < 6 {
        return Err(format!("{noun}太短，请至少使用 6 位字符。"));
    }
    if pw1 != pw2 {
        return Err(format!("两次输入的{noun}不一致。"));
    }
    Ok(())
}

/// 新建条目。工具栏按钮与右键菜单共用这一条路径 ——
/// 之前只有「右键列表下方空白处」一个入口,列表铺满视口后就再也点不到新建了。
fn new_entry(hwnd: HWND) {
    let online = app::state().vault.is_online_mirror();
    if online && !online_write_ready(hwnd) {
        return;
    }
    let categories = app::state().vault.known_categories();
    let tags = app::state().vault.known_tags();
    let Some(mut entry) = dlg_editor::show(hwnd, None, &categories, &tags) else {
        return;
    };
    if !is_unlocked_mode() {
        apply_mode(hwnd);
        return;
    }
    if online {
        // 在线:分配新记录 ID 后交给后台草稿提交,界面在 WriteApplied 事件后刷新。
        match Entry::new_id() {
            Ok(id) => entry.id = id,
            Err(e) => {
                report_save_failed(hwnd, &e);
                return;
            }
        }
        let payload = crate::win::online::write::entry_to_payload(&entry);
        submit_online_write(hwnd, crate::win::online::OnlineWrite::Create { payload }, "新建");
        return;
    }
    match app::state().vault.add_entry(entry) {
        Ok(()) => {
            refresh_all(hwnd);
        }
        Err(e) => {
            // 条目已在内存里,重绘一次让列表反映出这条未落盘的改动。
            report_save_failed(hwnd, &e);
            refresh_all(hwnd);
        }
    }
}

fn edit_selected(hwnd: HWND) {
    let online = app::state().vault.is_online_mirror();
    if online && !online_write_ready(hwnd) {
        return;
    }
    let Some(id) = selected_entry_id(hwnd) else {
        return;
    };
    let Some(existing) = with_entry(&id, |e| e.clone()) else {
        return;
    };
    let categories = app::state().vault.known_categories();
    let tags = app::state().vault.known_tags();

    if let Some(updated) = dlg_editor::show(hwnd, Some(&existing), &categories, &tags) {
        if !is_unlocked_mode() {
            apply_mode(hwnd);
            return;
        }
        if online {
            let payload = crate::win::online::write::entry_to_payload(&updated);
            submit_online_write(hwnd, crate::win::online::OnlineWrite::Replace { payload }, "修改");
            return;
        }
        match app::state().vault.update_entry(updated) {
            Ok(()) => {
                refresh_all(hwnd);
            }
            Err(e) => {
                // 改动已在内存里,重绘一次让列表反映出这条未落盘的修改。
                report_save_failed(hwnd, &e);
                refresh_all(hwnd);
            }
        }
    }
}

fn delete_selected(hwnd: HWND) {
    let online = app::state().vault.is_online_mirror();
    if online && !online_write_ready(hwnd) {
        return;
    }
    let ids = selected_entry_ids(hwnd);
    if ids.is_empty() {
        return;
    }
    let prompt = if ids.len() == 1 {
        let title = with_entry(&ids[0], display_title).unwrap_or_default();
        format!("确定要把「{title}」移到回收站吗？")
    } else {
        format!("确定要把选中的 {} 个条目移到回收站吗？", ids.len())
    };
    if !ui::confirm(hwnd, &prompt, "删除") {
        return;
    }
    if !is_unlocked_mode() {
        apply_mode(hwnd);
        return;
    }
    if online {
        submit_online_write(hwnd, crate::win::online::OnlineWrite::MoveToBin { ids }, "删除");
        return;
    }
    if let Err(e) = app::state().vault.move_entries_to_bin(&ids) {
        report_save_failed(hwnd, &e);
    }
    refresh_all(hwnd);
}

fn toggle_favorite_selected(hwnd: HWND) {
    let online = app::state().vault.is_online_mirror();
    if online && !online_write_ready(hwnd) {
        return;
    }
    let ids = selected_entry_ids(hwnd);
    if ids.is_empty() {
        return;
    }
    let (all_fav, _) = summarize_selected(&ids);
    let target = !all_fav;
    if online {
        submit_online_write(
            hwnd,
            crate::win::online::OnlineWrite::SetFavorite {
                ids,
                favorite: target,
            },
            if target { "收藏" } else { "取消收藏" },
        );
        return;
    }
    match app::state().vault.set_favorites(&ids, target) {
        Ok(changed) => {
            refresh_list(hwnd);
            if ids.len() == 1 {
                flash_status(
                    hwnd,
                    if target {
                        "已收藏，列表中置顶显示"
                    } else {
                        "已取消收藏"
                    },
                );
            } else {
                flash_status(
                    hwnd,
                    &format!("已处理 {} 条（更新 {changed} 条）", ids.len()),
                );
            }
        }
        Err(e) => {
            // 收藏状态已在内存里翻转,refresh_list 会重绘星标并同时刷新状态栏警告。
            report_save_failed(hwnd, &e);
            refresh_list(hwnd);
        }
    }
}

/// 打开指定条目的只读详情(双击条目触发)。
fn show_detail_by_id(hwnd: HWND, id: &str) {
    let Some(entry) = with_entry(id, |e| e.clone()) else {
        return;
    };
    let changed = dlg_detail::show(hwnd, &entry);
    if is_unlocked_mode() {
        if changed {
            refresh_all(hwnd);
        }
    } else {
        apply_mode(hwnd);
    }
}

/// 复制文本到剪贴板,返回给用户看的提示文案。
///
/// `sensitive` 为真(密码、API 密钥)时按设置安排「N 秒后自动清空」:
/// 截止时间与计时器都挂在主窗口上 —— 模态对话框运行期间主窗口的 WM_TIMER
/// 照常派发,所以详情弹窗里的复制也走这同一条逻辑。
///
/// 文案由调用方决定显示在哪里:主界面进状态栏,详情弹窗进自己的状态行。
pub(crate) fn copy_text(main: HWND, text: Zeroizing<String>, what: &str, sensitive: bool) -> String {
    if !clipboard::set_text(&text) {
        // 别把失败说成成功:用户会以为密码已经在剪贴板里,结果粘出来是旧内容。
        return "复制失败（剪贴板正被其他程序占用，稍后重试）。".to_string();
    }

    let seconds = app::state().settings.clipboard_clear_seconds;
    if !sensitive || seconds == 0 {
        if sensitive {
            // 设置里关掉了自动清空:把上一笔还没到期的清空一并取消。
            st(main).clipboard_deadline = None;
            st(main).clipboard_retries = 0;
        }
        return format!("已复制{what}");
    }

    st(main).clipboard_deadline =
        Some((Instant::now() + Duration::from_secs(seconds as u64), text));
    st(main).clipboard_retries = 0;
    ui::set_timer(main, TIMER_CLIPBOARD, 1000);
    format!("已复制{what}，{seconds} 秒后清空剪贴板")
}

/// 右键菜单「复制」项的描述:判空与取值的口径只在这里定义一次。
struct CopySpec {
    what: &'static str,
    /// 敏感值(密码 / API 密钥)按设置安排自动清空剪贴板。
    sensitive: bool,
    /// 判空是否忽略首尾空白(用户名:「  」算没填)。
    check_trim: bool,
    /// 复制出的内容是否去首尾空白(网址/端点去,用户名原样)。
    copy_trim: bool,
    get: fn(&Entry) -> Zeroizing<String>,
}

const COPY_PASSWORD: CopySpec = CopySpec {
    what: "密码",
    sensitive: true,
    check_trim: false,
    copy_trim: false,
    get: |e| e.password.clone(),
};

const COPY_USERNAME: CopySpec = CopySpec {
    what: "用户名",
    sensitive: false,
    check_trim: true,
    copy_trim: false,
    get: |e| Zeroizing::new(e.username.clone()),
};

const COPY_API_KEY: CopySpec = CopySpec {
    what: "API 密钥",
    sensitive: true,
    check_trim: false,
    copy_trim: false,
    get: |e| e.api_key.clone(),
};

/// API 端点与网址同一待遇:去掉首尾空白,不自动清空。
const COPY_API_ENDPOINT: CopySpec = CopySpec {
    what: "API 端点",
    sensitive: false,
    check_trim: true,
    copy_trim: true,
    get: |e| Zeroizing::new(e.api_endpoint.clone()),
};

/// 网址。与「打开网址」并列:多数时候用户要的是把地址粘到别处(配置、工单),
/// 而不是现在就跳浏览器 —— API 服务地址请填「API 端点」,它同样可复制。
const COPY_URL: CopySpec = CopySpec {
    what: "网址",
    sensitive: false,
    check_trim: true,
    copy_trim: true,
    get: |e| Zeroizing::new(e.url.clone()),
};

/// 复制条目上的一个字段:空值给提示,敏感项按设置安排自动清空剪贴板。
fn copy_field(hwnd: HWND, spec: &CopySpec) {
    let Some(id) = selected_entry_id(hwnd) else {
        return;
    };
    let Some(value) = with_entry(&id, spec.get) else {
        return;
    };

    let empty = if spec.check_trim {
        value.trim().is_empty()
    } else {
        value.is_empty()
    };
    if empty {
        ui::info(hwnd, &format!("这个条目没有填写{}。", spec.what), "提示");
        return;
    }

    let value = if spec.copy_trim {
        Zeroizing::new(value.trim().to_string())
    } else {
        value
    };
    let message = copy_text(hwnd, value, spec.what, spec.sensitive);
    flash_status(hwnd, &message);
}

/// 用系统默认浏览器打开选中条目的网址。
///
/// 网址能不能交给浏览器由可移植核心 `url::normalize_http_url` 决定(白名单只放
/// http/https,没写协议的补 https)。判定失败时如实说明原因 —— 而不是让菜单项
/// 默默灰着,用户看不出为什么点不动。
fn open_selected_url(hwnd: HWND) {
    let Some(id) = selected_entry_id(hwnd) else {
        return;
    };
    let Some(url) = with_entry(&id, |e| e.url.clone()) else {
        return;
    };

    if url.trim().is_empty() {
        ui::info(hwnd, "这个条目没有填写网址。", "提示");
        return;
    }

    match ui::open_url_in_browser(&url) {
        Ok(()) => flash_status(hwnd, "已在默认浏览器打开"),
        Err(reason) => ui::warn(hwnd, &reason, "打开网址失败"),
    }
}

pub fn confirm_exit(hwnd: HWND) -> bool {
    // 有改动没能落盘时,退出等于彻底丢失(锁定也一样,但退出后再没有机会补存)。
    if !confirm_discard_unsaved(hwnd, "退出程序") {
        return false;
    }
    // 关闭前把窗口位置/尺寸/最大化状态存进注册表,下次打开直接还原。
    // 自检用的临时窗口不写:否则会用自检几何覆盖用户上次的真实窗口位置。
    if !EPHEMERAL_WINDOW.load(Ordering::Relaxed)
        && let Some(placement) = super::window_state::capture(hwnd)
    {
        super::window_state::save(&placement);
    }
    true
}

/// 窗口销毁时:回收窗口期建的 GDI 对象(画刷),并抹掉内存中的密钥。
/// **不要**清 DPAPI 缓存 —— 那样下次启动就需要重新输入登录密码,
/// 而设计目标是「屏保前保持免密」。
pub fn on_destroy(hwnd: HWND) {
    if super::ONLINE_CLIENT {
        crate::logging::info("online_app_exit");
    } else {
        crate::logging::info("程序退出");
    }
    ui::kill_timer(hwnd, TIMER_HELLO);
    ui::kill_timer(hwnd, TIMER_ONLINE_HELLO);
    ui::kill_timer(hwnd, ONLINE_REGISTER_TIMER);
    ui::kill_timer(hwnd, ONLINE_VAULT_TIMER);
    ui::kill_timer(hwnd, ONLINE_RECOVERY_TIMER);
    ONLINE_REGISTER_POLLS.set(0);
    ONLINE_VAULT_POLLS.set(0);
    ONLINE_RECOVERY_POLLS.set(0);
    ONLINE_HELLO_PENDING.with(|c| c.set(false));
    hello::cancel();
    st(hwnd).pending_hello_dek = None;
    // 退出前把没到期的自动清空补上:进程一走 TIMER_CLIPBOARD 就没了,
    // 密码会一直留在剪贴板里。只在内容仍是我们放进的那份时才清,
    // 免得误清用户后来自己复制的东西。
    // 退出时刻若剪贴板正被别的程序占用,短暂重试几次(进程马上退出,不能等太久)。
    let expected = st(hwnd).clipboard_deadline.take().map(|(_, text)| text);
    st(hwnd).clipboard_retries = 0;
    if let Some(expected) = expected {
        const EXIT_RETRIES: u32 = 10;
        for attempt in 0..EXIT_RETRIES {
            match clipboard::clear_if_equals(expected.as_str()) {
                ClearOutcome::Cleared | ClearOutcome::Mismatch => break,
                ClearOutcome::Unavailable if attempt + 1 < EXIT_RETRIES => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                ClearOutcome::Unavailable => {}
            }
        }
    }
    ui::delete_brush(st(hwnd).grid_brush);
    ui::delete_brush(st(hwnd).header_brush);
    // 退出:关闭在线后台桥(停实时、Manual 锁定、join 后台线程),再清本地状态。
    crate::win::online::session::shutdown_bridge();
    app::state().vault.lock();
}
