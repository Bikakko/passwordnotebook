//! Structured daily-file logging for `pnb-server`.
//!
//! Logs are JSON lines written to `<directory>/server-YYYY-MM-DD.log` using
//! UTC dates. The active file switches when the UTC day changes and has no
//! size cap. Older daily files are pruned so only the most recent
//! `retention_days` days (default 7) remain.
//!
//! Callers must only pass non-sensitive metadata. Never log OPAQUE message
//! bodies, registration records, passwords/recovery codes/export keys, session
//! tokens, WS tickets, key material, or ciphertext/plaintext bodies.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};

pub const DEFAULT_LOG_DIRECTORY: &str = "logs";
pub const DEFAULT_RETENTION_DAYS: u32 = 7;
pub const LOG_DIRECTORY_ENV: &str = "PNB_SERVER_LOG_DIR";

const LOG_FILE_PREFIX: &str = "server-";
const LOG_FILE_SUFFIX: &str = ".log";
const SECONDS_PER_DAY: u64 = 86_400;

#[derive(Clone, Debug)]
pub struct ServerLogConfig {
    pub directory: PathBuf,
    pub retention_days: u32,
}

impl Default for ServerLogConfig {
    fn default() -> Self {
        Self {
            directory: PathBuf::from(DEFAULT_LOG_DIRECTORY),
            retention_days: DEFAULT_RETENTION_DAYS,
        }
    }
}

impl ServerLogConfig {
    #[must_use]
    pub fn from_env() -> Self {
        let mut config = Self::default();
        if let Some(directory) = std::env::var_os(LOG_DIRECTORY_ENV)
            && !directory.is_empty()
        {
            config.directory = PathBuf::from(directory);
        }
        config
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogLevel {
    Debug,
    Info,
    Warn,
    Error,
}

impl LogLevel {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

#[derive(Clone)]
pub struct ServerLogger {
    inner: Arc<LoggerInner>,
}

struct LoggerInner {
    config: ServerLogConfig,
    state: Mutex<LoggerState>,
}

struct LoggerState {
    current_day: i64,
    file: File,
}

impl ServerLogger {
    pub fn new(directory: impl Into<PathBuf>) -> io::Result<Self> {
        Self::with_retention(directory, DEFAULT_RETENTION_DAYS)
    }

    pub fn with_retention(
        directory: impl Into<PathBuf>,
        retention_days: u32,
    ) -> io::Result<Self> {
        Self::with_config(ServerLogConfig {
            directory: directory.into(),
            retention_days,
        })
    }

    pub fn with_config(config: ServerLogConfig) -> io::Result<Self> {
        if config.retention_days == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "retention_days must be at least 1",
            ));
        }
        fs::create_dir_all(&config.directory)?;
        let now = utc_now();
        cleanup_old_logs(&config.directory, now.day, config.retention_days)?;
        let file = open_log_file(&config.directory, now.day)?;
        Ok(Self {
            inner: Arc::new(LoggerInner {
                config,
                state: Mutex::new(LoggerState {
                    current_day: now.day,
                    file,
                }),
            }),
        })
    }

    pub fn from_env() -> io::Result<Self> {
        Self::with_config(ServerLogConfig::from_env())
    }

    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.inner.config.directory
    }

    #[must_use]
    pub fn retention_days(&self) -> u32 {
        self.inner.config.retention_days
    }

    pub fn log(&self, level: LogLevel, event: &str, fields: Value) -> io::Result<()> {
        self.write_at(utc_now(), level, event, fields)
    }

    pub fn debug(&self, event: &str, fields: Value) -> io::Result<()> {
        self.log(LogLevel::Debug, event, fields)
    }

    pub fn info(&self, event: &str, fields: Value) -> io::Result<()> {
        self.log(LogLevel::Info, event, fields)
    }

    pub fn warn(&self, event: &str, fields: Value) -> io::Result<()> {
        self.log(LogLevel::Warn, event, fields)
    }

    pub fn error(&self, event: &str, fields: Value) -> io::Result<()> {
        self.log(LogLevel::Error, event, fields)
    }

    fn write_at(
        &self,
        now: UtcNow,
        level: LogLevel,
        event: &str,
        fields: Value,
    ) -> io::Result<()> {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if state.current_day != now.day {
            state.file = open_log_file(&self.inner.config.directory, now.day)?;
            state.current_day = now.day;
            if let Err(err) = cleanup_old_logs(
                &self.inner.config.directory,
                now.day,
                self.inner.config.retention_days,
            ) {
                eprintln!("pnb-server: failed to prune old log files: {err}");
            }
        }
        let line = encode_record(now, level, event, fields)?;
        state.file.write_all(&line)?;
        state.file.flush()
    }
}

fn open_log_file(directory: &Path, day: i64) -> io::Result<File> {
    let path = directory.join(log_file_name_for_day(day));
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

fn encode_record(
    now: UtcNow,
    level: LogLevel,
    event: &str,
    fields: Value,
) -> io::Result<Vec<u8>> {
    let mut record = Map::new();
    match fields {
        Value::Object(map) => {
            for (key, value) in map {
                if key != "ts" && key != "level" && key != "event" {
                    record.insert(key, value);
                }
            }
        }
        Value::Null => {}
        other => {
            record.insert("detail".into(), other);
        }
    }
    record.insert("ts".into(), Value::String(now.timestamp()));
    record.insert("level".into(), Value::String(level.as_str().into()));
    record.insert("event".into(), Value::String(event.to_owned()));
    let mut line =
        serde_json::to_vec(&Value::Object(record)).map_err(io::Error::other)?;
    line.push(b'\n');
    Ok(line)
}

fn cleanup_old_logs(
    directory: &Path,
    today_day: i64,
    retention_days: u32,
) -> io::Result<()> {
    cleanup_old_logs_with_remover(directory, today_day, retention_days, |path| {
        fs::remove_file(path)
    })
}

fn cleanup_old_logs_with_remover(
    directory: &Path,
    today_day: i64,
    retention_days: u32,
    mut remove_file: impl FnMut(&Path) -> io::Result<()>,
) -> io::Result<()> {
    let keep_from = today_day.saturating_sub(i64::from(retention_days.max(1)) - 1);
    let mut first_error = None;
    for entry in fs::read_dir(directory)? {
        let Ok(entry) = entry else {
            continue;
        };
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        }
        let file_name = entry.file_name();
        let Some(file_name) = file_name.to_str() else {
            continue;
        };
        let Some(day) = parse_log_file_day(file_name) else {
            continue;
        };
        if day < keep_from
            && let Err(err) = remove_file(&entry.path())
            && first_error.is_none()
        {
            first_error = Some(err);
        }
    }
    first_error.map_or(Ok(()), Err)
}

fn parse_log_file_day(file_name: &str) -> Option<i64> {
    let date = file_name
        .strip_prefix(LOG_FILE_PREFIX)?
        .strip_suffix(LOG_FILE_SUFFIX)?;
    let bytes = date.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit())
    {
        return None;
    }
    let year: i32 = date[0..4].parse().ok()?;
    let month: u32 = date[5..7].parse().ok()?;
    let day: u32 = date[8..10].parse().ok()?;
    if !(0..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let (roundtrip_year, roundtrip_month, roundtrip_day) = civil_from_days(days);
    if (roundtrip_year, roundtrip_month, roundtrip_day) != (year, month, day) {
        return None;
    }
    Some(days)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct UtcNow {
    day: i64,
    year: i32,
    month: u32,
    day_of_month: u32,
    hour: u32,
    minute: u32,
    second: u32,
    millisecond: u32,
}

impl UtcNow {
    fn from_unix(seconds: u64, millisecond: u32) -> Self {
        let day = (seconds / SECONDS_PER_DAY) as i64;
        let seconds_of_day = seconds % SECONDS_PER_DAY;
        let (year, month, day_of_month) = civil_from_days(day);
        Self {
            day,
            year,
            month,
            day_of_month,
            hour: (seconds_of_day / 3600) as u32,
            minute: ((seconds_of_day % 3600) / 60) as u32,
            second: (seconds_of_day % 60) as u32,
            millisecond: millisecond.min(999),
        }
    }

    fn timestamp(self) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
            self.year,
            self.month,
            self.day_of_month,
            self.hour,
            self.minute,
            self.second,
            self.millisecond
        )
    }
}

fn utc_now() -> UtcNow {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    UtcNow::from_unix(duration.as_secs(), duration.subsec_millis())
}

fn log_file_name_for_day(day: i64) -> String {
    let (year, month, day_of_month) = civil_from_days(day);
    format!(
        "{LOG_FILE_PREFIX}{year:04}-{month:02}-{day_of_month:02}{LOG_FILE_SUFFIX}"
    )
}

fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = (z - era * 146_097) as u64;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096)
            / 365;
    let year = year_of_era as i64 + era * 400;
    let day_of_year =
        day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    let year = if month <= 2 { year + 1 } else { year };
    (year as i32, month as u32, day as u32)
}

fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let year = i64::from(year) - if month <= 2 { 1 } else { 0 };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = (year - era * 400) as u64;
    let month_prime = u64::from(if month > 2 { month - 3 } else { month + 9 });
    let day_of_year = (153 * month_prime + 2) / 5 + u64::from(day) - 1;
    let day_of_era =
        year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era as i64 - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEMP_ID: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(name: &str) -> PathBuf {
        let id = NEXT_TEMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "pnb-server-log-{name}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp log dir");
        dir
    }

    fn read_all_logs(directory: &Path) -> String {
        let mut out = String::new();
        for entry in fs::read_dir(directory).expect("read temp log dir") {
            let entry = entry.expect("read dir entry");
            if entry.path().extension().and_then(|ext| ext.to_str()) == Some("log") {
                out.push_str(&fs::read_to_string(entry.path()).expect("read log file"));
            }
        }
        out
    }

    #[test]
    fn civil_day_conversion_roundtrips() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        for date in [
            (2000, 2, 29),
            (2024, 2, 29),
            (2026, 12, 21),
            (1999, 12, 31),
            (2000, 3, 1),
            (2100, 3, 1),
        ] {
            let days = days_from_civil(date.0, date.1, date.2);
            assert_eq!(civil_from_days(days), date);
        }
        assert_eq!(
            log_file_name_for_day(days_from_civil(2026, 12, 21)),
            "server-2026-12-21.log"
        );
        assert_eq!(
            parse_log_file_day("server-2026-12-21.log"),
            Some(days_from_civil(2026, 12, 21))
        );
        for invalid in [
            "server-+026-12-21.log",
            "server-2026-+1-01.log",
            "server-2026-12-+1.log",
            "server-2026-1-01.log",
            "server-2026-12-32.log",
            "server-2026-13-01.log",
            "not-a-log.log",
        ] {
            assert_eq!(parse_log_file_day(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn utc_timestamp_and_file_name_are_formatted() {
        let now = UtcNow::from_unix(0, 123);
        assert_eq!(now.timestamp(), "1970-01-01T00:00:00.123Z");
        assert_eq!(log_file_name_for_day(now.day), "server-1970-01-01.log");

        let later = UtcNow::from_unix(
            days_from_civil(2026, 12, 21) as u64 * SECONDS_PER_DAY
                + 23 * 3600
                + 59 * 60
                + 58,
            7,
        );
        assert_eq!(later.timestamp(), "2026-12-21T23:59:58.007Z");
    }

    #[test]
    fn retention_keeps_exactly_seven_days_and_ignores_unrelated_files() {
        let dir = temp_dir("retention");
        let today = days_from_civil(2026, 12, 21);
        let day_minus_8 = today - 8;
        let day_minus_7 = today - 7;
        let day_minus_6 = today - 6;

        for day in [day_minus_8, day_minus_7, day_minus_6, today] {
            fs::write(dir.join(log_file_name_for_day(day)), "line\n").unwrap();
        }
        fs::write(dir.join("other-2020-01-01.log"), "keep").unwrap();
        fs::write(dir.join("server-not-a-date.log"), "keep").unwrap();

        cleanup_old_logs(&dir, today, 7).expect("cleanup old logs");

        assert!(!dir.join(log_file_name_for_day(day_minus_8)).exists());
        assert!(!dir.join(log_file_name_for_day(day_minus_7)).exists());
        assert!(dir.join(log_file_name_for_day(day_minus_6)).exists());
        assert!(dir.join(log_file_name_for_day(today)).exists());
        assert!(dir.join("other-2020-01-01.log").exists());
        assert!(dir.join("server-not-a-date.log").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn writes_json_lines_and_reserved_fields_cannot_be_overridden() {
        let dir = temp_dir("json");
        let logger = ServerLogger::new(&dir).expect("create logger");

        logger
            .info(
                "sample_event",
                json!({
                    "username": "alice",
                    "count": 3,
                    "ts": "spoofed",
                    "level": "spoofed",
                    "event": "spoofed",
                }),
            )
            .expect("write log");

        let content = read_all_logs(&dir);
        let line = content.lines().last().expect("log line");
        let value: Value = serde_json::from_str(line).expect("parse json line");
        assert_eq!(value["event"], "sample_event");
        assert_eq!(value["level"], "info");
        assert_eq!(value["username"], "alice");
        assert_eq!(value["count"], 3);
        assert_ne!(value["ts"], "spoofed");
        assert!(
            value["ts"]
                .as_str()
                .is_some_and(|timestamp| timestamp.ends_with('Z'))
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rolls_over_to_a_new_file_on_the_next_utc_day() {
        let dir = temp_dir("rollover");
        let logger = ServerLogger::with_retention(&dir, 7).expect("create logger");
        let today = utc_now().day;

        logger
            .write_at(
                UtcNow::from_unix(today as u64 * SECONDS_PER_DAY, 1),
                LogLevel::Info,
                "day_one",
                json!({"value": 1}),
            )
            .expect("write day one");
        logger
            .write_at(
                UtcNow::from_unix((today as u64 + 1) * SECONDS_PER_DAY, 2),
                LogLevel::Info,
                "day_two",
                json!({"value": 2}),
            )
            .expect("write day two");

        let day_one = fs::read_to_string(dir.join(log_file_name_for_day(today)))
            .expect("read day one");
        let day_two = fs::read_to_string(dir.join(log_file_name_for_day(today + 1)))
            .expect("read day two");
        assert!(day_one.contains("\"event\":\"day_one\""));
        assert!(!day_one.contains("day_two"));
        assert!(day_two.contains("\"event\":\"day_two\""));
        assert!(!day_two.contains("day_one"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cleanup_reports_remove_failures_and_continues() {
        let dir = temp_dir("cleanup-error");
        let today = days_from_civil(2026, 12, 21);
        let failing = today - 8;
        let removed = today - 7;
        for day in [failing, removed, today] {
            fs::write(dir.join(log_file_name_for_day(day)), "line\n").unwrap();
        }
        let failing_path = dir.join(log_file_name_for_day(failing));

        let err = cleanup_old_logs_with_remover(&dir, today, 7, |path| {
            if path == failing_path {
                Err(io::Error::new(io::ErrorKind::PermissionDenied, "injected"))
            } else {
                fs::remove_file(path)
            }
        })
        .expect_err("cleanup must report the removal failure");

        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(failing_path.exists());
        assert!(!dir.join(log_file_name_for_day(removed)).exists());
        assert!(dir.join(log_file_name_for_day(today)).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn zero_retention_is_rejected() {
        let dir = temp_dir("zero-retention");
        let err = match ServerLogger::with_retention(&dir, 0) {
            Ok(_) => panic!("zero retention must be rejected"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn new_log_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("permissions");
        let logger = ServerLogger::new(&dir).expect("create logger");
        logger
            .info("permission_check", serde_json::json!({}))
            .expect("write log");
        let path = dir.join(log_file_name_for_day(utc_now().day));
        let mode = fs::metadata(&path).expect("log metadata").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }
}
