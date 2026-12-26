//! 运行日志开关的启动期持久化与崩溃捕获。
//!
//! 两个产品各自维护独立开关,互不读取、互不覆盖:
//!
//! - 单机版:开关在加密库里,启动期引导值在 `HKCU\Software\PasswordNotebook`;
//! - 在线版:没有本地 `.pkk` 设置,只读 `HKCU\Software\PasswordNotebookOnline`。
//!
//! 缺键、值类型不对或读取失败一律按默认开启处理;只有显式写入 DWORD 0 才关闭。
//! 日志开关本身不是秘密,这里也不保存任何敏感信息。

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use windows::core::PCWSTR;
use windows::Win32::Foundation::EXCEPTION_ACCESS_VIOLATION;
use windows::Win32::System::Diagnostics::Debug::{
    EXCEPTION_CONTINUE_SEARCH, EXCEPTION_POINTERS, RtlCaptureStackBackTrace,
    SetUnhandledExceptionFilter,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::ProcessStatus::{GetModuleInformation, MODULEINFO};
use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_DWORD, REG_OPTION_NON_VOLATILE,
    REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentThreadId};

use super::ui::Wz;
use crate::logging;

#[cfg(feature = "online-client")]
const SUBKEY: &str = "Software\\PasswordNotebookOnline";
#[cfg(not(feature = "online-client"))]
const SUBKEY: &str = "Software\\PasswordNotebook";
const VALUE_NAME: &str = "LoggingEnabled";
const EXCEPTION_STACK_OVERFLOW: u32 = 0xC000_00FD;

static HOOKS_INSTALLED: AtomicBool = AtomicBool::new(false);
static HANDLING_EXCEPTION: AtomicBool = AtomicBool::new(false);
static SELFTEST_ISOLATED: AtomicBool = AtomicBool::new(false);
/// 在正常启动阶段预缓存主模块范围,避免在异常过滤器内调 loader-lock 相关 API。
static EXE_BASE: AtomicUsize = AtomicUsize::new(0);
static EXE_SIZE: AtomicUsize = AtomicUsize::new(0);

/// 自检期间禁用真实注册表/日志写入(避免后续自检涉及设置保存时污染用户状态)。
pub fn set_isolated_for_selftest(isolated: bool) {
    SELFTEST_ISOLATED.store(isolated, Ordering::SeqCst);
}

/// 程序正常启动的最早阶段调用:只恢复日志开关与崩溃钩子,不写启动标题。
/// 这样极早期异常也留在日志里,而第二实例退出时不会往日志里写「启动」。
pub fn boot() {
    if SELFTEST_ISOLATED.load(Ordering::SeqCst) {
        return;
    }
    logging::set_timestamp_formatter(super::timefmt::local_timestamp);
    if let Some(path) = crate::paths::log_path() {
        logging::cache_default_path(path);
    }
    if let Some((base, size)) = main_module() {
        EXE_BASE.store(base, Ordering::Relaxed);
        EXE_SIZE.store(size, Ordering::Relaxed);
    }
    let enabled = read_flag();
    logging::set_enabled(enabled);
    install_crash_hooks();
}

/// 单实例检查通过后的正常启动:恢复日志开关、安装钩子并记录启动头部。
pub fn startup() {
    if SELFTEST_ISOLATED.load(Ordering::SeqCst) {
        return;
    }
    boot();
    if logging::enabled() {
        log_session_header("启动");
    }
}

/// 按库内设置同步日志开关:更新启动期引导值,并立即开启/关闭写入。
pub fn apply_enabled(enabled: bool) {
    if SELFTEST_ISOLATED.load(Ordering::SeqCst) {
        return;
    }
    if read_flag() != enabled {
        write_flag(enabled);
    }
    let was_enabled = logging::enabled();
    if enabled && !was_enabled {
        if let Some(path) = crate::paths::log_path() {
            logging::cache_default_path(path);
        }
        if let Some((base, size)) = main_module() {
            EXE_BASE.store(base, Ordering::Relaxed);
            EXE_SIZE.store(size, Ordering::Relaxed);
        }
        logging::set_enabled(true);
        log_session_header("日志记录开启");
    } else if !enabled && was_enabled {
        logging::info("日志记录已关闭");
        logging::set_enabled(false);
    }
}

fn log_session_header(trigger: &str) {
    let Some(data_dir) = crate::paths::product_data_dir() else {
        return;
    };
    let Some(log_path) = crate::paths::log_path() else {
        return;
    };
    logging::info(format!(
        "==== {} {} {trigger} ====",
        super::app_name(),
        super::APP_VERSION
    ));
    logging::info(format!(
        "exe={} data_dir={} log={} os={} arch={}",
        crate::paths::exe_dir().display(),
        data_dir.display(),
        log_path.display(),
        std::env::consts::OS,
        std::env::consts::ARCH
    ));
    if let Some((base, size)) = main_module() {
        logging::info(format!(
            "exe_base=0x{base:016X} exe_size=0x{size:X}"
        ));
    }
}

fn read_flag() -> bool {
    unsafe {
        let subkey = Wz::new(SUBKEY);
        let mut key = HKEY::default();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.pcwstr(),
            None,
            KEY_QUERY_VALUE,
            &mut key,
        )
        .0
            != 0
        {
            // 缺省按默认开启处理;只有显式写入 DWORD 0 时才在启动期关闭。
            return true;
        }
        let name = Wz::new(VALUE_NAME);
        let mut value_type = REG_VALUE_TYPE::default();
        let mut value: u32 = 0;
        let mut size = std::mem::size_of::<u32>() as u32;
        let read = RegQueryValueExW(
            key,
            name.pcwstr(),
            None,
            Some(&mut value_type),
            Some(&mut value as *mut u32 as *mut u8),
            Some(&mut size),
        );
        let _ = RegCloseKey(key);
        if read.0 != 0 || value_type != REG_DWORD || size != 4 {
            return true;
        }
        value != 0
    }
}

fn write_flag(enabled: bool) {
    unsafe {
        let subkey = Wz::new(SUBKEY);
        let mut key = HKEY::default();
        // 默认开启后,显式关闭(0)同样需要建键落盘,否则下次启动缺值会回到默认开启。
        let opened = RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey.pcwstr(),
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            None,
            &mut key,
            None,
        );
        if opened.0 != 0 {
            return;
        }
        let name = Wz::new(VALUE_NAME);
        let value = u32::from(enabled).to_le_bytes();
        let _ = RegSetValueExW(key, name.pcwstr(), None, REG_DWORD, Some(&value));
        let _ = RegCloseKey(key);
    }
}

fn install_crash_hooks() {
    if HOOKS_INSTALLED.swap(true, Ordering::SeqCst) {
        return;
    }

    // 记录日志后仍调用原 hook:控制台/调试器输出与日志关闭时的 panic 提示不能丢。
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        if logging::enabled() {
            let payload = if let Some(s) = info.payload().downcast_ref::<&str>() {
                (*s).to_string()
            } else if let Some(s) = info.payload().downcast_ref::<String>() {
                s.clone()
            } else {
                "(非字符串 panic 信息)".to_string()
            };
            let location = info
                .location()
                .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
                .unwrap_or_else(|| "未知位置".to_string());
            let thread = std::thread::current().name().unwrap_or("unnamed").to_string();
            let stack = format_stack(2);
            logging::crash(format!(
                "panic thread={thread} at {location}: {payload}\n栈:\n{stack}"
            ));
        }
        previous(info);
    }));

    unsafe {
        let _ = SetUnhandledExceptionFilter(Some(unhandled_exception_filter));
    }
}

struct StackBuf {
    buf: [u8; 2048],
    len: usize,
}

impl StackBuf {
    const fn new() -> Self {
        Self {
            buf: [0; 2048],
            len: 0,
        }
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl std::fmt::Write for StackBuf {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let avail = self.buf.len().saturating_sub(self.len);
        let mut take = s.len().min(avail);
        // 回退到 UTF-8 字符边界,避免中文在 2048 字节边界被截成半个多字节字符。
        while take > 0 && !s.is_char_boundary(take) {
            take -= 1;
        }
        self.buf[self.len..self.len + take].copy_from_slice(&s.as_bytes()[..take]);
        self.len += take;
        Ok(())
    }
}

fn cached_module() -> Option<(usize, usize)> {
    let base = EXE_BASE.load(Ordering::Relaxed);
    let size = EXE_SIZE.load(Ordering::Relaxed);
    (base != 0 && size != 0).then_some((base, size))
}

fn write_address(out: &mut StackBuf, address: usize, module: Option<(usize, usize)>) {
    use std::fmt::Write as _;

    match module {
        Some((base, size)) if address >= base && address - base < size => {
            let _ = write!(out, "0x{address:016X} (exe+0x{:X})", address - base);
        }
        _ => {
            let _ = write!(out, "0x{address:016X}");
        }
    }
}

unsafe extern "system" fn unhandled_exception_filter(info: *const EXCEPTION_POINTERS) -> i32 {
    use std::fmt::Write as _;

    if !logging::enabled() || info.is_null() || HANDLING_EXCEPTION.swap(true, Ordering::SeqCst) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    let pointers = unsafe { &*info };
    if !pointers.ExceptionRecord.is_null() {
        let record = unsafe { &*pointers.ExceptionRecord };
        let code = record.ExceptionCode.0 as u32;
        // 栈溢出时栈空间已经耗尽,在原栈上继续格式化和文件 I/O 只会二次崩溃。
        if code == EXCEPTION_STACK_OVERFLOW {
            return EXCEPTION_CONTINUE_SEARCH;
        }
        // 栈缓冲格式化 + 预缓存模块信息 + 最小追加写:避免格式化与栈采集的堆分配、
        // 不碰 loader lock、不做轮转(Windows 上 OpenOptions::open 内部路径转换仍可能小额分配;
        // Rust panic hook 路径仍走 logging::crash)。
        let module = cached_module();
        let mut out = StackBuf::new();
        let _ = super::timefmt::write_local_timestamp(&mut out);
        let _ = write!(
            out,
            " [CRASH] 未处理异常 thread={} code=0x{code:08X} address=",
            unsafe { GetCurrentThreadId() }
        );
        write_address(&mut out, record.ExceptionAddress as usize, module);
        if code == EXCEPTION_ACCESS_VIOLATION.0 as u32 && record.NumberParameters >= 2 {
            let operation = match record.ExceptionInformation[0] {
                0 => "读取",
                1 => "写入",
                8 => "执行",
                _ => "其它",
            };
            let _ = write!(
                out,
                "（访问违规：{operation} 0x{:016X}）",
                record.ExceptionInformation[1]
            );
        }
        if let Some((base, size)) = module {
            let _ = write!(out, "\nexe_base=0x{base:016X} exe_size=0x{size:X}");
        }
        let _ = writeln!(out, "\n栈:");
        let mut frames = [std::ptr::null_mut(); 20];
        let count = unsafe { RtlCaptureStackBackTrace(0, &mut frames, None) } as usize;
        let mut wrote_frame = false;
        for (index, frame) in frames.iter().take(count.min(frames.len())).enumerate() {
            let address = *frame as usize;
            if address == 0 {
                continue;
            }
            wrote_frame = true;
            let _ = write!(out, "#{index:02} ");
            write_address(&mut out, address, module);
            let _ = writeln!(out);
        }
        if !wrote_frame {
            let _ = writeln!(out, "(无栈信息)");
        }
        logging::crash_bytes(out.as_bytes());
    }
    EXCEPTION_CONTINUE_SEARCH
}

fn format_stack(skip: u32) -> String {
    use std::fmt::Write as _;

    let mut frames = [std::ptr::null_mut(); 20];
    let count = unsafe { RtlCaptureStackBackTrace(skip, &mut frames, None) } as usize;
    let module = main_module();
    let mut out = String::new();
    for (index, frame) in frames.iter().take(count.min(frames.len())).enumerate() {
        // 注意先取出帧地址(指针值)，不能直接对 `&*mut c_void` 用 `{:p}` ——
        // 那样打印的是局部数组槽位自身的地址(相邻项恰差 8 字节)，不是调用栈。
        let address = *frame as usize;
        if address == 0 {
            continue;
        }
        let _ = writeln!(
            out,
            "#{index:02} {}",
            format_address_with(address, module)
        );
    }
    if out.is_empty() {
        out.push_str("(无栈信息)\n");
    }
    out
}

fn main_module() -> Option<(usize, usize)> {
    unsafe {
        let module = GetModuleHandleW(None).ok()?;
        let mut info = MODULEINFO::default();
        GetModuleInformation(
            GetCurrentProcess(),
            module,
            &mut info,
            std::mem::size_of::<MODULEINFO>() as u32,
        )
        .ok()?;
        Some((info.lpBaseOfDll as usize, info.SizeOfImage as usize))
    }
}

fn format_address_with(address: usize, module: Option<(usize, usize)>) -> String {
    match module {
        Some((base, size)) if address >= base && address - base < size => {
            format!("0x{address:016X} (exe+0x{:X})", address - base)
        }
        _ => format!("0x{address:016X}"),
    }
}
