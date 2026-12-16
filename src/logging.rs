//! 运行日志:单个固定大小(100 KiB)的日志文件,用于记录异常与故障诊断信息。
//!
//! 日志默认关闭(设置里的「记录运行日志」勾选后开启)。写入失败一律静默忽略 ——
//! 日志不能反过来影响主程序运行。日志中**不得写入密码、恢复码、条目明文**。

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// 日志文件名(放在数据库/程序所在目录)。
pub const FILE_NAME: &str = "pnb.log";
/// 单个日志文件的最大字节数。
pub const MAX_BYTES: usize = 100 * 1024;
/// 单条日志消息的最大字节数(防止一条超长 panic 信息把整份日志挤掉)。
const MAX_MESSAGE_BYTES: usize = 8 * 1024;

static ENABLED: AtomicBool = AtomicBool::new(false);
static WRITE_LOCK: Mutex<()> = Mutex::new(());
static PATH_OVERRIDE: Mutex<Option<PathBuf>> = Mutex::new(None);
static IN_CRASH: AtomicBool = AtomicBool::new(false);
static TIMESTAMP_FORMATTER: OnceLock<fn() -> String> = OnceLock::new();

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

/// 临时把日志路径改到别处(测试用);传 `None` 恢复默认路径。
pub fn set_path_override(path: Option<PathBuf>) {
    let mut slot = PATH_OVERRIDE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    *slot = path;
}

fn current_path() -> PathBuf {
    let override_path = PATH_OVERRIDE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    override_path.unwrap_or_else(crate::paths::log_path)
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

fn write(level: &str, message: &str, try_only: bool) {
    if !enabled() {
        return;
    }
    let line = format_line(level, message);
    let path = current_path();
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
                // 崩溃发生在写日志的临界区内:直接尽力追加一次,宁可冒并发风险。
                let _ = append_entry(&path, &line);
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
    let existing_len = match fs::metadata(path) {
        Ok(meta) => meta.len() as usize,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e),
    };

    if existing_len == 0 || existing_len.saturating_add(incoming.len()) <= MAX_BYTES {
        let mut file = OpenOptions::new().create(true).append(true).open(path)?;
        file.write_all(incoming)?;
        return Ok(());
    }

    let mut data = fs::read(path)?;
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

    write_replaced(path, &data)
}

/// 轮转时用临时文件 + 改名替换,避免截断重写过程中崩溃导致整份日志丢失。
fn write_replaced(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut tmp_name = path.as_os_str().to_os_string();
    tmp_name.push(".tmp");
    let tmp = Path::new(&tmp_name);
    let result = (|| -> std::io::Result<()> {
        let mut file = fs::File::create(tmp)?;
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
}
