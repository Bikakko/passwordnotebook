//! 运行日志:单个固定大小(100 KiB)的日志文件,用于记录异常与故障诊断信息。
//!
//! 在线版与单机版是两个独立产品,默认路径和开关都不共享:
//!
//! - 单机版默认开启(见 `Settings::default().logging_enabled`,可在设置关闭),
//!   写数据库同目录 `pnb.log`,启动引导在 `HKCU\Software\PasswordNotebook`;
//! - 在线版固定写 `%LOCALAPPDATA%\PasswordNotebook\pnb.log`（`LOCALAPPDATA`
//!   缺失或纯空白时停用文件日志，不回退单机目录）,启动引导在
//!   `HKCU\Software\PasswordNotebookOnline`,默认开启且不读取 `.pkk` 设置。
//!
//! Windows 正常启动时由 `diag::boot()` 按对应产品的注册表引导值同步。底层
//! 开关初始为 `false`,避免未引导的单元测试/自检误写日志。写入失败一律静默
//! 忽略 —— 日志不能反过来影响主程序运行。日志中**不得写入密码、恢复码、
//! 令牌、条目明文或完整密文**。

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// 日志文件名(单机版放数据库所在目录;在线版放 `%LOCALAPPDATA%\PasswordNotebook`)。
pub const FILE_NAME: &str = "pnb.log";
/// 单个日志文件的最大字节数。
pub const MAX_BYTES: usize = 100 * 1024;
/// 单条日志消息的最大字节数(防止一条超长 panic 信息把整份日志挤掉)。
const MAX_MESSAGE_BYTES: usize = 8 * 1024;

static ENABLED: AtomicBool = AtomicBool::new(false);
static WRITE_LOCK: Mutex<()> = Mutex::new(());
static PATH_OVERRIDE: Mutex<Option<PathBuf>> = Mutex::new(None);
static CACHED_PATH: Mutex<Option<PathBuf>> = Mutex::new(None);
static IN_CRASH: AtomicBool = AtomicBool::new(false);
static TIMESTAMP_FORMATTER: OnceLock<fn() -> String> = OnceLock::new();
/// 轮转被外部程序挡住(编辑器/同步盘占着日志文件,改名被拒)时的退避:
/// 记下 (被挡住的路径, 下次允许再试轮转的时刻)。退避期内直接追加,
/// 宁可短暂超限也不让日志静默停摆;占用解除后下一次轮转会把它修剪回上限。
///
/// 用 `Instant` 而不是墙上时间:后者被 NTP 校时或手动回拨后,`now < until` 会一直
/// 成立到时钟追平为止,退避就会被拉得远超 5 秒,日志文件跟着一直涨。
static ROTATION_BACKOFF: Mutex<Option<(PathBuf, Instant)>> = Mutex::new(None);
const ROTATION_BACKOFF_DURATION: Duration = Duration::from_secs(5);

/// 安装时间戳格式化函数(Windows 层安装本地时间;未安装时退回 UTC)。
pub fn set_timestamp_formatter(formatter: fn() -> String) {
    let _ = TIMESTAMP_FORMATTER.set(formatter);
}

fn timestamp() -> String {
    TIMESTAMP_FORMATTER
        .get()
        .copied()
        .unwrap_or(timestamp_utc)()
}

pub fn enabled() -> bool {
    ENABLED.load(Ordering::Relaxed)
}

pub fn set_enabled(enabled: bool) {
    ENABLED.store(enabled, Ordering::Relaxed);
}

/// 预先缓存默认日志路径,供异常过滤器在零堆分配路径下直接打开写入。
pub fn cache_default_path(path: PathBuf) {
    if let Ok(mut slot) = CACHED_PATH.try_lock() {
        *slot = Some(path);
    }
}

/// 临时把日志路径改到别处(测试用);传 `None` 恢复默认路径。
pub fn set_path_override(path: Option<PathBuf>) {
    let mut slot = PATH_OVERRIDE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *slot = path;
}

fn current_path(try_only: bool) -> Option<PathBuf> {
    let override_path = if try_only {
        match PATH_OVERRIDE.try_lock() {
            Ok(slot) => slot.clone(),
            Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner().clone(),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        }
    } else {
        PATH_OVERRIDE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    };
    override_path.or_else(crate::paths::log_path)
}

pub fn info(message: impl AsRef<str>) {
    write("INFO", message.as_ref(), false);
}

pub fn warn(message: impl AsRef<str>) {
    write("WARN", message.as_ref(), false);
}

pub fn error(message: impl AsRef<str>) {
    write("ERROR", message.as_ref(), false);
}

/// 崩溃路径专用:尽量写入,但不因锁被占用而死锁/卡住。带重入保护防递归。
pub fn crash(message: impl AsRef<str>) {
    if IN_CRASH.swap(true, Ordering::SeqCst) {
        return;
    }
    write("CRASH", message.as_ref(), true);
    IN_CRASH.store(false, Ordering::SeqCst);
}

/// 异常过滤器专用最小写入路径:
/// - 避免格式化/读文件/轮转/临时文件替换,遵守 `MAX_BYTES` 硬上限(超限截断到 UTF-8 边界或跳过);
/// - 只尝试 `try_lock`,任一锁被占用即直接放弃,防止死锁或二次崩溃。
///
/// (注意:Windows 上 `OpenOptions::open(Path)` 内部路径转换仍可能小额堆分配。)
pub fn crash_bytes(bytes: &[u8]) {
    if !enabled() || bytes.is_empty() || IN_CRASH.swap(true, Ordering::SeqCst) {
        return;
    }
    let _write_guard = match WRITE_LOCK.try_lock() {
        Ok(guard) => guard,
        Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => {
            IN_CRASH.store(false, Ordering::SeqCst);
            return;
        }
    };

    // 全程只借引用、不 clone 路径:这条路径要在堆已损坏 / OOM 触发的异常里也能跑完,
    // 多一次分配就多一次二次崩溃的机会。
    match PATH_OVERRIDE.try_lock() {
        Ok(guard) => write_crash_with_override(&guard, bytes),
        Err(std::sync::TryLockError::Poisoned(poisoned)) => {
            let guard = poisoned.into_inner();
            write_crash_with_override(&guard, bytes);
        }
        // 覆盖锁被占用时无从判断有没有覆盖路径,但宁可写到缓存路径也不能把崩溃记录
        // 丢掉 —— 拿不到锁就放弃等于静默丢日志。(覆盖路径只在测试里设,线上恒为 None。)
        Err(std::sync::TryLockError::WouldBlock) => write_crash_to_cached(bytes),
    }
    IN_CRASH.store(false, Ordering::SeqCst);
}

fn write_crash_with_override(override_path: &Option<PathBuf>, bytes: &[u8]) {
    match override_path.as_deref() {
        Some(path) => write_crash_raw(path, bytes),
        None => write_crash_to_cached(bytes),
    }
}

fn write_crash_to_cached(bytes: &[u8]) {
    let guard = match CACHED_PATH.try_lock() {
        Ok(guard) => guard,
        Err(std::sync::TryLockError::Poisoned(poisoned)) => poisoned.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return,
    };
    if let Some(path) = guard.as_deref() {
        write_crash_raw(path, bytes);
    }
}

fn write_crash_raw(path: &Path, bytes: &[u8]) {
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let current_len = match file.metadata() {
            Ok(meta) => meta.len(),
            Err(_) => return,
        };
        if current_len >= MAX_BYTES as u64 {
            return;
        }
        let available = (MAX_BYTES as u64 - current_len) as usize;
        if bytes.len() <= available {
            let _ = file.write_all(bytes);
            return;
        }
        // 不做轮转的前提下严守 100 KiB 硬上限:按 UTF-8 边界截取可容纳的前缀并补换行。
        if available < 2 {
            return;
        }
        let mut cut = available - 1;
        while cut > 0 && (bytes[cut] & 0xC0) == 0x80 {
            cut -= 1;
        }
        if cut > 0 {
            let _ = file.write_all(&bytes[..cut]);
            let _ = file.write_all(b"\n");
        }
    }
}

fn write(level: &str, message: &str, try_only: bool) {
    if !enabled() {
        return;
    }
    let Some(path) = current_path(try_only) else {
        return;
    };
    let line = format_line(level, message);
    if try_only {
        match WRITE_LOCK.try_lock() {
            Ok(_guard) => {
                let _ = append_entry(&path, &line);
            }
            Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                let _guard = poisoned.into_inner();
                let _ = append_entry(&path, &line);
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                // 崩溃发生在写日志临界区内:不并发碰轮转临时文件,直接放弃避免竞态。
                return;
            }
        }
        return;
    }

    let _guard = WRITE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let _ = append_entry(&path, &line);
}

fn format_line(level: &str, message: &str) -> String {
    let timestamp = timestamp();
    let message = cap_message(message);
    format!("{timestamp} [{level}] {message}\n")
}

fn cap_message(message: &str) -> String {
    if message.len() <= MAX_MESSAGE_BYTES {
        return message.to_string();
    }
    let mut end = MAX_MESSAGE_BYTES;
    while end > 0 && !message.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…(截断)", &message[..end])
}

/// 向日志文件追加一条记录,并保证文件不超过 [`MAX_BYTES`]。
///
/// 超出上限时从最旧的内容开始丢弃(优先整行丢弃,不切断 UTF-8 字符),
/// 始终只维护同一个文件,不会产生 `.1`/`.old` 之类的额外文件。
fn append_entry(path: &Path, line: &str) -> std::io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let incoming = line.as_bytes();
    let existing_len: u64 = match fs::metadata(path) {
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e),
    };

    if existing_len == 0 || existing_len.saturating_add(incoming.len() as u64) <= MAX_BYTES as u64
    {
        return append_raw(path, incoming);
    }

    // 轮转需要改名顶替原文件;文件正被别的程序占用时改不了,先看退避期。
    if rotation_deferred(path) {
        return append_raw(path, incoming);
    }

    // 有界读取:即使外部把日志撑到数百 MB,轮转也只从末尾读最多 MAX_BYTES 字节。
    let mut data = read_tail(path, MAX_BYTES)?;
    if data.len().saturating_add(incoming.len()) > MAX_BYTES {
        let keep = MAX_BYTES.saturating_sub(incoming.len());
        let mut cut = data.len().saturating_sub(keep);
        if let Some(pos) = data[cut..].iter().position(|&b| b == b'\n') {
            cut += pos + 1;
        } else {
            while cut < data.len() && (data[cut] & 0xC0) == 0x80 {
                cut += 1;
            }
        }
        data.drain(..cut.min(data.len()));
    }
    data.extend_from_slice(incoming);

    // 极端情况(已有文件被外部改得超过上限且找不到行边界)兜底:保留最新尾部。
    if data.len() > MAX_BYTES {
        let mut cut = data.len() - MAX_BYTES;
        while cut < data.len() && (data[cut] & 0xC0) == 0x80 {
            cut += 1;
        }
        data.drain(..cut);
    }

    if write_replaced(path, &data).is_err() {
        // 轮转失败(典型是日志正被编辑器/同步盘占用,改名被拒):原文件没被动过,
        // 退回直接追加。日志是排障工具,宁可短暂超限也不能在用户最需要它的时候
        // 静默停摆;退避期内不再重试,免得每条日志都白读白写一遍 100 KiB。
        defer_rotation(path);
        return append_raw(path, incoming);
    }
    clear_rotation_deferral(path);
    Ok(())
}

fn append_raw(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    file.write_all(bytes)
}

fn rotation_deferred(path: &Path) -> bool {
    let slot = ROTATION_BACKOFF
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    slot.as_ref()
        .is_some_and(|(blocked, until)| blocked == path && Instant::now() < *until)
}

fn defer_rotation(path: &Path) {
    let until = Instant::now() + ROTATION_BACKOFF_DURATION;
    let mut slot = ROTATION_BACKOFF
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *slot = Some((path.to_path_buf(), until));
}

fn clear_rotation_deferral(path: &Path) {
    let mut slot = ROTATION_BACKOFF
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if slot.as_ref().is_some_and(|(blocked, _)| blocked == path) {
        *slot = None;
    }
}

fn read_tail(path: &Path, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};

    let mut file = fs::File::open(path)?;
    let len = file.metadata()?.len();
    let read_len = len.min(max_bytes as u64) as usize;
    if len > max_bytes as u64 {
        file.seek(SeekFrom::End(-(read_len as i64)))?;
    }
    let mut buf = Vec::with_capacity(read_len);
    file.take(read_len as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

/// 轮转时用临时文件 + 改名替换,避免截断重写过程中崩溃导致整份日志丢失。
fn write_replaced(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut tmp_name = path.as_os_str().to_os_string();
    tmp_name.push(".tmp");
    let tmp = Path::new(&tmp_name);
    let result = (|| -> std::io::Result<()> {
        let mut file = crate::vaultfile::create_temp_file(tmp)?;
        file.write_all(data)?;
        file.sync_data()?;
        drop(file);
        crate::vaultfile::replace_file(tmp, path)
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(tmp);
        return Err(e);
    }
    Ok(())
}

/// 当前 UTC 时间,格式 `YYYY-MM-DDTHH:MM:SS.mmmZ`。
fn timestamp_utc() -> String {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs = elapsed.as_secs() as i64;
    let millis = elapsed.subsec_millis();
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let (hour, minute, second) = (sod / 3600, (sod % 3600) / 60, sod % 60);
    format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z"
    )
}

/// 自 1970-01-01 起的天数 → (年, 月, 日)(Howard Hinnant 的 civil_from_days)。
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    (year, month as u32, day as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 动到 `PATH_OVERRIDE` / `CACHED_PATH` / `ENABLED` 这几个全局量的用例必须串行:
    /// 测试是并行跑的,两个用例同时改覆盖路径会互相看到对方的状态。
    static GLOBAL_STATE_LOCK: Mutex<()> = Mutex::new(());

    fn global_state_lock() -> std::sync::MutexGuard<'static, ()> {
        GLOBAL_STATE_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn temp_log(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pnb-log-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir.join(FILE_NAME)
    }

    #[test]
    fn appends_and_enforces_size_limit_without_extra_files() {
        let path = temp_log("rotate");
        for i in 0..5000 {
            let line = format!("line {i:05} {}\n", "x".repeat(60));
            append_entry(&path, &line).unwrap();
        }
        let bytes = fs::read(&path).unwrap();
        assert!(
            bytes.len() <= MAX_BYTES,
            "日志超过上限:{} > {}",
            bytes.len(),
            MAX_BYTES
        );
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("line 04999"));
        assert!(!text.contains("line 00000"), "超出上限后应丢弃最旧内容");
        assert!(
            text.lines().all(|l| l.starts_with("line ")),
            "滚动应按整行丢弃,不能切断行"
        );
        assert_eq!(
            fs::read_dir(path.parent().unwrap()).unwrap().count(),
            1,
            "只允许存在单个日志文件"
        );
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn long_unicode_message_is_truncated_on_char_boundary() {
        let message = "密".repeat(MAX_MESSAGE_BYTES);
        let capped = cap_message(&message);
        assert!(capped.len() <= MAX_MESSAGE_BYTES + "…(截断)".len());
        assert!(capped.ends_with("…(截断)"));
        // 再追加一条时仍保证总大小受限且是合法 UTF-8。
        let path = temp_log("unicode");
        append_entry(&path, &format_line("INFO", &message)).unwrap();
        let bytes = fs::read(&path).unwrap();
        assert!(bytes.len() <= MAX_BYTES);
        String::from_utf8(bytes).unwrap();
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn oversized_existing_file_is_trimmed_on_next_write() {
        let path = temp_log("preexisting");
        fs::write(&path, "旧".repeat(MAX_BYTES)).unwrap();
        assert!(fs::metadata(&path).unwrap().len() as usize > MAX_BYTES);
        append_entry(&path, "新的一条\n").unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.len() <= MAX_BYTES);
        assert!(text.contains("新的一条"));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn disabled_switch_writes_nothing_even_if_path_override_set() {
        let _serial = global_state_lock();
        let dir = std::env::temp_dir().join(format!(
            "pnb-log-disabled-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let path = dir.join(FILE_NAME);
        set_path_override(Some(path.clone()));
        set_enabled(false);
        info("不应写入");
        warn("不应写入");
        error("不应写入");
        crash("不应写入");
        assert!(!path.exists());
        assert!(!dir.exists(), "关闭时连目录都不应创建");
        set_path_override(None);
    }

    #[test]
    fn exactly_full_file_accepts_one_more_entry_then_rotates() {
        let path = temp_log("boundary");
        let first_len = MAX_BYTES - 8;
        let first = format!("{}\n", "a".repeat(first_len - 1));
        append_entry(&path, &first).unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len() as usize, first_len);

        append_entry(&path, "1234567\n").unwrap();
        assert_eq!(fs::metadata(&path).unwrap().len() as usize, MAX_BYTES);

        append_entry(&path, "after\n").unwrap();
        let bytes = fs::read(&path).unwrap();
        assert!(bytes.len() <= MAX_BYTES);
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("after"));
        assert!(text.len() < MAX_BYTES);
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn timestamp_is_formatted_utc() {
        let ts = timestamp_utc();
        assert_eq!(ts.len(), 24, "{ts}");
        assert!(ts.ends_with('Z'));
        assert_eq!(&ts[4..5], "-");
        assert_eq!(&ts[10..11], "T");
        assert_eq!(civil_from_days(0), (1970, 1, 1));
    }

    #[test]
    fn crash_bytes_respects_max_bytes_and_utf8_boundary() {
        let path = temp_log("crash-cap");
        let existing = "a".repeat(MAX_BYTES - 10);
        fs::write(&path, &existing).unwrap();
        // 中文每字 3 字节,直接截断会劈开多字节字符。
        write_crash_raw(&path, "你好世界测试\n".as_bytes());
        let bytes = fs::read(&path).unwrap();
        assert!(bytes.len() <= MAX_BYTES, "len={}", bytes.len());
        let text = String::from_utf8(bytes).expect("必须是合法 UTF-8");
        assert!(text.ends_with('\n'));
        assert!(text.contains("你好世界") || text.contains("你好"));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn blocked_rotation_appends_instead_of_dropping_and_recovers() {
        let path = temp_log("blocked-rotate");
        fs::write(&path, "a".repeat(MAX_BYTES)).unwrap();

        // 模拟「日志正被外部程序占用,轮转改名被拒」之后的退避期。
        defer_rotation(&path);
        append_entry(&path, "轮转被挡住\n").unwrap();
        let len = fs::metadata(&path).unwrap().len() as usize;
        assert!(len > MAX_BYTES, "退避期内应直接追加,而不是丢掉这条日志");
        assert!(fs::read_to_string(&path).unwrap().ends_with("轮转被挡住\n"));

        // 占用解除后下一次写入照常轮转,把超限的部分修剪回上限。
        clear_rotation_deferral(&path);
        append_entry(&path, "恢复后\n").unwrap();
        let bytes = fs::read(&path).unwrap();
        assert!(bytes.len() <= MAX_BYTES);
        assert!(String::from_utf8(bytes).unwrap().contains("恢复后"));
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn crash_bytes_falls_back_to_cached_path_when_override_lock_is_busy() {
        let _serial = global_state_lock();
        let path = temp_log("crash-fallback");
        let dir = path.parent().unwrap().to_path_buf();
        let cached = dir.join("cached.log");
        let overridden = dir.join("override.log");
        cache_default_path(cached.clone());
        set_path_override(Some(overridden.clone()));
        set_enabled(true);

        // 同一线程先占住锁:try_lock 会返回 WouldBlock,不会自死锁。
        let guard = PATH_OVERRIDE.lock().unwrap();
        crash_bytes(b"crash-line\n");
        drop(guard);

        assert!(
            fs::read_to_string(&cached).unwrap().contains("crash-line"),
            "覆盖锁被占用时应回落缓存路径,而不是丢弃崩溃记录"
        );
        assert!(!overridden.exists(), "不该写到拿不到锁的覆盖路径");

        set_enabled(false);
        set_path_override(None);
        *CACHED_PATH.lock().unwrap() = None;
        let _ = fs::remove_dir_all(&dir);
    }
}
