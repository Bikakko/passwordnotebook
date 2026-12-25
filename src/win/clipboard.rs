//! 剪贴板读写(纯 Win32,不使用 OLE)。

use std::sync::OnceLock;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL, HWND};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardData, OpenClipboard, RegisterClipboardFormatW,
    SetClipboardData,
};
use windows::Win32::System::Memory::{
    GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock, GMEM_MOVEABLE,
};
use zeroize::Zeroizing;

const CF_UNICODETEXT: u32 = 13;
/// 单次读取的 UTF-16 码元上限,避免异常大的剪贴板块把 `String` 撑爆。
const MAX_TEXT_UNITS: usize = 1_000_000;

/// 「不进 Win+V 历史、不同步到云剪贴板」的三种标记格式,注册一次缓存复用。
///
/// 系统按格式名识别,数据是 DWORD 0 时排除对应行为。定时清空只清得掉剪贴板
/// 槽位本身,历史与云端的副本必须在写入这一步就别让它们进来。
fn exclusion_formats() -> &'static [u32] {
    static FORMATS: OnceLock<[u32; 3]> = OnceLock::new();
    FORMATS.get_or_init(|| {
        [
            "CanIncludeInClipboardHistory",
            "CanUploadToCloudClipboard",
            "ExcludeClipboardContentFromMonitorProcessing",
        ]
        .map(|name| {
            let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
            unsafe { RegisterClipboardFormatW(PCWSTR(wide.as_ptr())) }
        })
    })
}

/// 给剪贴板放一个 DWORD 值(标记格式的约定值是 0)。
///
/// 刻意尽力而为:内容本身已经放好了,不该因为加固标记没放上就把「复制」
/// 判成失败。
fn set_dword(format: u32, value: u32) -> bool {
    if format == 0 {
        return false;
    }
    unsafe {
        let Ok(handle) = GlobalAlloc(GMEM_MOVEABLE, 4) else {
            return false;
        };
        let memory = HGLOBAL(handle.0);
        let ptr = GlobalLock(memory);
        if ptr.is_null() {
            let _ = GlobalFree(Some(memory));
            return false;
        }
        std::ptr::write(ptr as *mut u32, value);
        let _ = GlobalUnlock(memory);

        if SetClipboardData(format, Some(HANDLE(handle.0))).is_ok() {
            true
        } else {
            let _ = GlobalFree(Some(memory));
            false
        }
    }
}

fn owner_hwnd() -> HWND {
    if super::app::is_ready() {
        super::app::state().main
    } else {
        HWND::default()
    }
}

/// 剪贴板当前是否完全为空（不含任何格式，包括图片、文件列表等）。
pub fn is_empty() -> bool {
    use windows::Win32::System::DataExchange::CountClipboardFormats;
    unsafe { CountClipboardFormats() == 0 }
}

/// 当前剪贴板内容是否带了全部排除标记(自检用):格式在,且值是 DWORD 0。
///
/// 只验「格式存在」不够 —— 值若写成 1 恰好是相反含义(明确要求加入历史 /
/// 云同步),那会得到「自检绿着、密码照样进 Win+V」的假绿。
pub fn has_exclusion_markers() -> bool {
    unsafe {
        if OpenClipboard(Some(owner_hwnd())).is_err() {
            return false;
        }
        let marked = exclusion_formats().iter().all(|format| {
            if *format == 0 {
                return false;
            }
            let Ok(handle) = GetClipboardData(*format) else {
                return false;
            };
            let memory = HGLOBAL(handle.0);
            if GlobalSize(memory) < 4 {
                return false;
            }
            let ptr = GlobalLock(memory) as *const u32;
            if ptr.is_null() {
                return false;
            }
            let value = *ptr;
            let _ = GlobalUnlock(memory);
            value == 0
        });
        let _ = CloseClipboard();
        marked
    }
}

pub fn set_text(text: &str) -> bool {
    // 排除格式的注册与剪贴板打开状态无关:先注册好,再进剪贴板会话。
    let formats = exclusion_formats();
    // 这个宽字符缓冲里是明文(很多时候就是密码),用完抹掉。
    // 注意:剪贴板本身仍会持有这段文字 —— 那是设计使然,靠自动清空处理。
    let wide = Zeroizing::new(
        text.encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<u16>>(),
    );
    let bytes = wide.len() * 2;

    unsafe {
        if OpenClipboard(Some(owner_hwnd())).is_err() {
            return false;
        }

        let result = (|| -> bool {
            if EmptyClipboard().is_err() {
                return false;
            }

            let handle = match GlobalAlloc(GMEM_MOVEABLE, bytes) {
                Ok(h) => h,
                Err(_) => return false,
            };

            let memory = HGLOBAL(handle.0);
            let ptr = GlobalLock(memory);
            if ptr.is_null() {
                // 交不出去就必须自己释放,否则这块全局内存直接漏掉。
                let _ = GlobalFree(Some(memory));
                return false;
            }
            std::ptr::copy_nonoverlapping(wide.as_ptr() as *const u8, ptr as *mut u8, bytes);
            let _ = GlobalUnlock(memory);

            if SetClipboardData(CF_UNICODETEXT, Some(HANDLE(handle.0))).is_ok() {
                // 文本已就位,再补上排除标记:密码不该在 Win+V 历史与云剪贴板里
                // 留下副本(自动清空只清得掉当前槽位)。
                for format in formats {
                    set_dword(*format, 0);
                }
                true
            } else {
                // 失败时系统没有接管这块内存:先清零明文再释放。
                let wipe_ptr = GlobalLock(memory) as *mut u8;
                if !wipe_ptr.is_null() {
                    zeroize::Zeroize::zeroize(std::slice::from_raw_parts_mut(wipe_ptr, bytes));
                    let _ = GlobalUnlock(memory);
                }
                let _ = GlobalFree(Some(memory));
                false
            }
        })();

        let _ = CloseClipboard();
        result
    }
}

/// 清空剪贴板。
pub fn clear() {
    unsafe {
        if OpenClipboard(Some(owner_hwnd())).is_err() {
            return;
        }
        let _ = EmptyClipboard();
        let _ = CloseClipboard();
    }
}

/// 到期清空的结果:调用方据此决定停止计时还是下一拍重试。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClearOutcome {
    /// 内容与目标文本一致,并已在同一次会话内清空。
    Cleared,
    /// 剪贴板可读,但内容已不是目标文本(或没有文本格式):不必再等。
    Mismatch,
    /// 剪贴板正被其他程序占用,此刻读不到/清不掉:稍后重试。
    Unavailable,
}

/// 在**已打开**的剪贴板会话里读 UTF-16 文本。
fn read_text_open() -> Option<Zeroizing<String>> {
    unsafe {
        let handle = GetClipboardData(CF_UNICODETEXT).ok()?;
        read_text_from_hglobal(HGLOBAL(handle.0))
    }
}

/// 按全局内存分配大小有界读取 UTF-16 文本。
///
/// # Safety
/// 调用方保证 `memory` 是有效、未锁定的 CF_UNICODETEXT 全局内存句柄。
pub(crate) unsafe fn read_text_from_hglobal(memory: HGLOBAL) -> Option<Zeroizing<String>> {
    unsafe {
        // 这块内存是别的进程放上来的,长度由它说了算 —— 必须先按
        // 系统报告的真实大小设界,只靠"扫到 0 为止"会越过分配往外读。
        let bytes = GlobalSize(memory);
        if bytes < 2 {
            return None;
        }
        let cap = (bytes / 2).min(MAX_TEXT_UNITS);

        let ptr = GlobalLock(memory) as *const u16;
        if ptr.is_null() {
            return None;
        }

        let mut len = 0usize;
        while len < cap && *ptr.add(len) != 0 {
            len += 1;
        }
        let text = Zeroizing::new(String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len)));
        let _ = GlobalUnlock(memory);
        Some(text)
    }
}

/// 读取剪贴板的文本。返回值用 `Zeroizing` 包住 —— 内容常常就是刚复制的密码,
/// 比对完不该在堆上留副本。
pub fn get_text() -> Option<Zeroizing<String>> {
    unsafe {
        if OpenClipboard(Some(owner_hwnd())).is_err() {
            return None;
        }
        let result = read_text_open();
        let _ = CloseClipboard();
        result
    }
}

/// 在**同一次** `OpenClipboard` 会话里完成「比对 + 清空」。
///
/// 拆成两次会话会有竞态:比对通过后、清空前若有新内容写进来,`clear()` 会
/// 把用户刚复制的东西误清掉。
pub fn clear_if_equals(expected: &str) -> ClearOutcome {
    unsafe {
        if OpenClipboard(Some(owner_hwnd())).is_err() {
            return ClearOutcome::Unavailable;
        }
        let outcome = match read_text_open() {
            Some(text) if text.as_str() == expected => {
                if EmptyClipboard().is_ok() {
                    ClearOutcome::Cleared
                } else {
                    ClearOutcome::Unavailable
                }
            }
            _ => ClearOutcome::Mismatch,
        };
        let _ = CloseClipboard();
        outcome
    }
}
