//! 时间格式化(UTC 秒 → 本地时间字符串),使用 Win32 处理时区与夏令时。

use windows::Win32::Foundation::{FILETIME, SYSTEMTIME};
use windows::Win32::Storage::FileSystem::FileTimeToLocalFileTime;
use windows::Win32::System::Time::{FileTimeToSystemTime, GetTimeZoneInformation, TIME_ZONE_INFORMATION};

/// Unix 纪元(1970-01-01)与 Windows 纪元(1601-01-01)之间相差的秒数。
const EPOCH_DIFF_SECS: i64 = 11_644_473_600;

pub fn local_string(unix_secs: i64) -> String {
    let st = match to_local_system_time(unix_secs) {
        Some(st) => st,
        None => return String::new(),
    };

    if st.wYear == 1601 {
        // 转换失败时的占位。
        return "(未知时间)".to_string();
    }

    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute
    )
}

pub fn local_date_string(unix_secs: i64) -> String {
    let st = match to_local_system_time(unix_secs) {
        Some(st) => st,
        None => return String::new(),
    };
    format!("{:04}-{:02}-{:02}", st.wYear, st.wMonth, st.wDay)
}

fn to_local_system_time(unix_secs: i64) -> Option<SYSTEMTIME> {
    let intervals = unix_secs
        .checked_add(EPOCH_DIFF_SECS)?
        .checked_mul(10_000_000)?;
    if intervals < 0 {
        return None;
    }

    let utc = FILETIME {
        dwLowDateTime: (intervals as u64 & 0xFFFF_FFFF) as u32,
        dwHighDateTime: ((intervals as u64) >> 32) as u32,
    };

    unsafe {
        let mut local = FILETIME::default();
        FileTimeToLocalFileTime(&utc, &mut local).ok()?;

        let mut st = SYSTEMTIME::default();
        FileTimeToSystemTime(&local, &mut st).ok()?;
        Some(st)
    }
}

/// 当前本地时间戳,格式 `YYYY-MM-DD HH:MM:SS.mmm +08:00`(日志用)。
pub fn local_timestamp() -> String {
    let mut out = String::with_capacity(30);
    let _ = write_local_timestamp(&mut out);
    out
}

/// 零堆分配地写入当前本地时间戳(供异常过滤器写入栈缓冲)。
pub fn write_local_timestamp(out: &mut impl std::fmt::Write) -> std::fmt::Result {
    use std::time::{SystemTime, UNIX_EPOCH};

    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let unix = elapsed.as_secs() as i64;
    let millis = elapsed.subsec_millis();
    let Some(st) = to_local_system_time(unix) else {
        return out.write_str("(未知时间)");
    };
    if st.wYear == 1601 {
        return out.write_str("(未知时间)");
    }

    let offset = local_utc_offset_minutes();
    let sign = if offset >= 0 { '+' } else { '-' };
    let abs = offset.abs();
    write!(
        out,
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:03} {sign}{:02}:{:02}",
        st.wYear,
        st.wMonth,
        st.wDay,
        st.wHour,
        st.wMinute,
        st.wSecond,
        millis,
        abs / 60,
        abs % 60
    )
}

/// 当前本地时间相对 UTC 的偏移(分钟),含夏令时。
fn local_utc_offset_minutes() -> i32 {
    unsafe {
        let mut tz = TIME_ZONE_INFORMATION::default();
        let id = GetTimeZoneInformation(&mut tz);
        if id == u32::MAX {
            return 0;
        }
        // Windows 的 Bias 定义:UTC = 本地时间 + Bias,因此本地相对 UTC 的偏移是 -Bias。
        let bias = tz.Bias + if id == 2 { tz.DaylightBias } else { tz.StandardBias };
        -bias
    }
}

/// 当前 Unix 秒。
pub fn now() -> i64 {
    crate::model::now_secs()
}
