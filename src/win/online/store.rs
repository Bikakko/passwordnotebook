//! 在线模式的 DPAPI 受保护本地存储。
//!
//! 数据根目录 `%LOCALAPPDATA%\\PasswordNotebook` 只放账号文件、`pnb.log` 与 `cache\\` 子目录:
//!
//! - `<账号>.pnb` —— 单账号 DPAPI(CurrentUser)加密认证容器,包含 origin/server/username、
//!   自动登录开关、记住的登录密码、内嵌 vault-key 密封字节与快速解锁 DEK 槽位;
//!   下拉历史直接扫描根目录 `*.pnb` 生成,删除某个 `.pnb` 即清除该账号的全部本地记录。
//! - `cache\\online-session.bin` —— 会话缓存(refresh token + DEK,门面编码后 ≤4 KiB);
//! - `cache\\online-sync.bin` —— 同步高水位检查点(≤4 MiB);
//! - `cache\\device-id.txt` —— 本机设备 ID;`cache\\server.txt` —— 默认服务器地址输入缓存。
//!
//! 所有 `.pnb` 的「读—改—原子写」都在进程内全局互斥锁内完成,且每次只改目标字段,
//! 避免主线程与后台 tokio 线程互相覆盖其它字段。旧版散落在根目录的在线文件在进程首次
//! 访问数据目录时一次性清理,绝不触碰单机版的 `quickunlock.dat`。
//! 与 `src/win/dpapi.rs` 的单机免密缓存不共用 entropy、路径或失效策略。
//! 所有写入都走 `vaultfile::write_atomic_bytes` 原子替换,失败不会留下半截文件。

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, Once};

use crate::online_settings::{self, OnlineAccountRecord, QuickUnlockSlot};
use crate::online_vault_key::{self, VaultKeyError, VaultKeyHeader, OpenedVaultKey};

use pnb_client_core::{
    MAX_SECRET_CACHE_BYTES, MAX_SYNC_CHECKPOINT_BYTES, SecretStore, SecretStoreError,
    SyncStateStore, SyncStateStoreError,
};
use windows::Win32::Foundation::{HLOCAL, LocalFree};
use windows::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use zeroize::Zeroizing;

/// 会话缓存文件的 DPAPI 附加熵。与单机免密缓存用不同常量,两者的 blob 不可互换。
const SESSION_ENTROPY: &[u8] = b"PasswordNotebook.OnlineSession.v1";
/// 同步检查点文件的 DPAPI 附加熵。
const SYNC_ENTROPY: &[u8] = b"PasswordNotebook.OnlineSync.v1";

const SESSION_FILE: &str = "online-session.bin";
const SYNC_FILE: &str = "online-sync.bin";
const DEVICE_ID_FILE: &str = "device-id.txt";
const CACHE_DIR_NAME: &str = "cache";
const SERVER_FILE_NAME: &str = "server.txt";

/// 本地受保护存储的安全错误(不含路径细节之外的任何载荷文本)。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// 取不到 `%LOCALAPPDATA%`(或数据目录不可用)。
    Unavailable,
    /// 文件读写失败。
    Io,
    /// 文件内容超出上限、DPAPI blob 损坏或设备 ID 格式非法。
    Corrupt,
    /// DPAPI 加解密本身失败。
    Crypto,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("protected store directory is unavailable"),
            Self::Io => f.write_str("protected store I/O failure"),
            Self::Corrupt => f.write_str("protected store content is invalid"),
            Self::Crypto => f.write_str("protected store crypto failure"),
        }
    }
}

impl std::error::Error for StoreError {}

impl StoreError {
    /// 运行日志用的固定安全分类。
    #[must_use]
    pub fn log_code(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Io => "io",
            Self::Corrupt => "corrupt",
            Self::Crypto => "crypto",
        }
    }
}

impl From<StoreError> for SecretStoreError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Unavailable => Self::Unavailable,
            StoreError::Io => Self::Io,
            StoreError::Corrupt => Self::Corrupt,
            StoreError::Crypto => Self::Other("DPAPI failure"),
        }
    }
}

impl From<StoreError> for SyncStateStoreError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Unavailable => Self::Unavailable,
            StoreError::Io => Self::Io,
            StoreError::Corrupt => Self::Corrupt,
            StoreError::Crypto => Self::Other("DPAPI failure"),
        }
    }
}

/// `%LOCALAPPDATA%\PasswordNotebook`(在线版固定数据目录)。
pub fn default_data_dir() -> Result<PathBuf, StoreError> {
    let dir = crate::paths::online_data_dir().ok_or(StoreError::Unavailable)?;
    static LEGACY_CLEANUP: Once = Once::new();
    LEGACY_CLEANUP.call_once(|| clean_legacy_online_files(&dir));
    Ok(dir)
}

#[must_use]
pub fn cache_dir(dir: &Path) -> PathBuf {
    dir.join(CACHE_DIR_NAME)
}

#[must_use]
pub fn server_file_path(dir: &Path) -> PathBuf {
    cache_dir(dir).join(SERVER_FILE_NAME)
}

/// 一次性清理旧版本散落在数据根目录的在线存储文件。
///
/// 明确保留 `quickunlock.dat`(单机免密缓存)、`pnb.log`、`*.pnb` 与 `cache\` 子目录。
pub fn clean_legacy_online_files(dir: &Path) {
    const LEGACY_EXACT: &[&str] = &[
        "online-remembered.bin",
        "client-settings.json",
        "online-session.bin",
        "online-sync.bin",
        "device-id.txt",
        "server.txt",
    ];
    for name in LEGACY_EXACT {
        let _ = std::fs::remove_file(dir.join(name));
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.take(online_settings::MAX_ACCOUNT_DIR_ENTRIES).flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        }
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let legacy = (name.starts_with("online-vault-key-") && name.ends_with(".bin"))
            || (name.starts_with("online-quickunlock-") && name.ends_with(".dat"));
        if legacy {
            let _ = std::fs::remove_file(entry.path());
        }
    }
    // 正式版不显示也不使用任何服务器地址文件,清掉开发版遗留的 cache\server.txt。
    if !cfg!(feature = "dev-loopback-http") {
        let _ = std::fs::remove_file(server_file_path(dir));
    }
}

/// 设备 ID:首次生成 16 字节随机数并以 32 位小写 hex 存盘,之后每次都读同一个值。
///
/// 服务端按设备 ID 区分会话,重复生成会让同一台机器在服务端表现为多个设备,
/// 所以既有文件优先;写失败也不返回新值,避免与已登记的会话对不上。
pub fn load_or_create_device_id(dir: &Path) -> Result<String, StoreError> {
    let path = cache_dir(dir).join(DEVICE_ID_FILE);
    match read_device_id(&path) {
        Ok(Some(id)) => return Ok(id),
        Ok(None) => {}
        // 文件存在但内容非法:删掉重建,否则这台机器永远登录不上。
        Err(StoreError::Corrupt) => {
            let _ = std::fs::remove_file(&path);
        }
        Err(error) => return Err(error),
    }
    create_dirs(&cache_dir(dir))?;
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| StoreError::Crypto)?;
    let id = super::hex_lower(&bytes);
    // 并发创建时只有一个进程能写成。`write_atomic_create_new_bytes` 在不覆盖
    // 模式下失败的错误类型不保证是 `AlreadyExists`(Windows 侧是通用错误),
    // 所以直接回读一次:能读出合法 ID 就说明是被另一个实例抢先写下的。
    match crate::vaultfile::write_atomic_create_new_bytes(&path, id.as_bytes()) {
        Ok(()) => Ok(id),
        Err(error) => match read_device_id(&path) {
            Ok(Some(existing)) => Ok(existing),
            _ => {
                crate::logging::warn(format!(
                    "online_device_id_create_failed kind={}",
                    error_code(&error)
                ));
                Err(StoreError::Io)
            }
        },
    }
}

fn error_code(error: &std::io::Error) -> &'static str {
    match error.kind() {
        std::io::ErrorKind::NotFound => "not_found",
        std::io::ErrorKind::PermissionDenied => "permission_denied",
        std::io::ErrorKind::AlreadyExists => "already_exists",
        std::io::ErrorKind::InvalidInput | std::io::ErrorKind::InvalidData => "invalid_data",
        std::io::ErrorKind::OutOfMemory => "out_of_memory",
        _ => "io",
    }
}

fn read_device_id(path: &Path) -> Result<Option<String>, StoreError> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(StoreError::Io),
    };
    if bytes.len() != 32 || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return Err(StoreError::Corrupt);
    }
    let id = String::from_utf8(bytes).map_err(|_| StoreError::Corrupt)?;
    Ok(Some(id.to_ascii_lowercase()))
}

/// DPAPI 会话缓存实现:[`SecretStore`]。
pub struct DpapiSecretStore {
    path: PathBuf,
}

impl DpapiSecretStore {
    /// 指向 `dir/online-session.bin`。
    #[must_use]
    pub fn new(dir: &Path) -> Self {
        Self {
            path: dir.join(SESSION_FILE),
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl fmt::Debug for DpapiSecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpapiSecretStore")
            .field("path", &self.path)
            .finish()
    }
}

impl SecretStore for DpapiSecretStore {
    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, SecretStoreError> {
        let protected = read_bounded(&self.path, MAX_SECRET_CACHE_BYTES)?;
        let Some(protected) = protected else {
            return Ok(None);
        };
        let plain =
            unprotect(SESSION_ENTROPY, &protected).map_err(|_| SecretStoreError::Corrupt)?;
        if plain.len() > MAX_SECRET_CACHE_BYTES {
            return Err(SecretStoreError::Corrupt);
        }
        Ok(Some(plain))
    }

    fn store(&self, payload: &[u8]) -> Result<(), SecretStoreError> {
        if payload.len() > MAX_SECRET_CACHE_BYTES {
            return Err(SecretStoreError::Corrupt);
        }
        let protected = protect(SESSION_ENTROPY, payload).map_err(SecretStoreError::from)?;
        write(&self.path, &protected).map_err(SecretStoreError::from)
    }

    fn clear(&self) -> Result<(), SecretStoreError> {
        remove(&self.path).map_err(SecretStoreError::from)
    }
}

/// DPAPI 同步检查点实现:[`SyncStateStore`]。
pub struct DpapiSyncStateStore {
    path: PathBuf,
}

impl DpapiSyncStateStore {
    /// 指向 `dir/online-sync.bin`。
    #[must_use]
    pub fn new(dir: &Path) -> Self {
        Self {
            path: dir.join(SYNC_FILE),
        }
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl fmt::Debug for DpapiSyncStateStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpapiSyncStateStore")
            .field("path", &self.path)
            .finish()
    }
}

impl SyncStateStore for DpapiSyncStateStore {
    fn load(&self) -> Result<Option<Zeroizing<Vec<u8>>>, SyncStateStoreError> {
        let protected = read_bounded(&self.path, MAX_SYNC_CHECKPOINT_BYTES)?;
        let Some(protected) = protected else {
            return Ok(None);
        };
        let plain = unprotect(SYNC_ENTROPY, &protected).map_err(|_| SyncStateStoreError::Corrupt)?;
        if plain.len() > MAX_SYNC_CHECKPOINT_BYTES {
            return Err(SyncStateStoreError::Corrupt);
        }
        Ok(Some(plain))
    }

    fn store(&self, payload: &[u8]) -> Result<(), SyncStateStoreError> {
        if payload.len() > MAX_SYNC_CHECKPOINT_BYTES {
            return Err(SyncStateStoreError::Corrupt);
        }
        let protected = protect(SYNC_ENTROPY, payload).map_err(SyncStateStoreError::from)?;
        write(&self.path, &protected).map_err(SyncStateStoreError::from)
    }

    fn clear(&self) -> Result<(), SyncStateStoreError> {
        remove(&self.path).map_err(SyncStateStoreError::from)
    }
}

/// 会话缓存文件是否存在于缓存目录(用于启动时判断能否尝试自动登录)。
#[must_use]
pub fn session_cache_exists(dir: &Path) -> bool {
    DpapiSecretStore::new(&cache_dir(dir)).path().is_file()
}

/// 删除会话缓存文件(登出兜底;正常路径由 SessionManager 清理)。
pub fn clear_session_cache(dir: &Path) -> Result<(), StoreError> {
    remove(&cache_dir(dir).join(SESSION_FILE))
}

/// 账号 `.pnb` 容器的 DPAPI 附加熵(CurrentUser),与旧散文件及单机缓存完全隔离。
const ACCOUNT_ENTROPY: &[u8] = b"PasswordNotebook.OnlineAccount.v1";

static ACCOUNT_STORE_LOCK: Mutex<()> = Mutex::new(());
static LAST_TICK_MS: AtomicU64 = AtomicU64::new(0);

fn lock_accounts() -> MutexGuard<'static, ()> {
    ACCOUNT_STORE_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn monotonic_tick_ms(prev: u64, now_ms: u64) -> u64 {
    now_ms.max(prev.saturating_add(1))
}

fn next_last_used_ms() -> u64 {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let mut prev = LAST_TICK_MS.load(Ordering::Relaxed);
    loop {
        let next = monotonic_tick_ms(prev, now_ms);
        match LAST_TICK_MS.compare_exchange_weak(prev, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return next,
            Err(actual) => prev = actual,
        }
    }
}

/// `Ok(None)` 严格表示文件不存在;I/O、DPAPI、大小或 JSON 校验失败一律返回 `Err`,
/// 绝不与「该账号尚未建档」混淆,防止写路径把不可读的原文件当空位覆盖。
fn read_account_file(path: &Path) -> Result<Option<OnlineAccountRecord>, StoreError> {
    let Some(protected) = read_bounded(path, online_settings::MAX_ACCOUNT_FILE_BYTES)? else {
        return Ok(None);
    };
    let plain = unprotect(ACCOUNT_ENTROPY, &protected)?;
    let record = online_settings::decode_account_record(&plain).ok_or(StoreError::Corrupt)?;
    Ok(Some(record))
}

fn write_account_record_to_path(path: &Path, record: &OnlineAccountRecord) -> Result<(), StoreError> {
    let plain = Zeroizing::new(
        online_settings::encode_account_record(record).map_err(|_| StoreError::Corrupt)?,
    );
    let protected = protect(ACCOUNT_ENTROPY, &plain)?;
    write(path, &protected)
}

/// 调用方须持有 `ACCOUNT_STORE_LOCK`。只匹配 `(origin, username)` 精确相同的既有记录。
/// 若某候选文件不可读:另一候选已有本账号有效记录时照常返回该记录;否则返回 `Err`
/// (不返回 `Ok(None)`),让上层写路径直接中止,绝不覆盖未知状态文件或另建分叉记录。
fn find_account_file(
    dir: &Path,
    origin: &str,
    username: &str,
) -> Result<Option<(PathBuf, OnlineAccountRecord)>, StoreError> {
    let mut first_error: Option<StoreError> = None;
    for path in online_settings::account_candidate_paths(dir, origin, username) {
        match read_account_file(&path) {
            Ok(Some(rec)) if rec.is_account(origin, username) => {
                return Ok(Some((path, rec)));
            }
            Ok(Some(_)) | Ok(None) => {}
            Err(error) => {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(None),
    }
}

/// 调用方须持有 `ACCOUNT_STORE_LOCK`。仅用于尚未找到本账号记录时挑选新建路径。
/// 首选路径仅在确实不存在或已由本账号持有(防御分支)时使用;若已被另一账号有效占用,
/// 只有当备用路径确实不存在时才用备用路径。任何读取错误或被其他记录占用都返回 `Err`。
fn writable_new_path_for_account(
    dir: &Path,
    origin: &str,
    username: &str,
) -> Result<PathBuf, StoreError> {
    let [primary, fallback] = online_settings::account_candidate_paths(dir, origin, username);
    match read_account_file(&primary)? {
        None => Ok(primary),
        Some(existing) if existing.is_account(origin, username) => Ok(primary),
        Some(_) => match read_account_file(&fallback)? {
            None => Ok(fallback),
            Some(_) => Err(StoreError::Corrupt),
        },
    }
}

fn update_account_locked<F>(
    dir: &Path,
    origin: &str,
    username: &str,
    create: bool,
    f: F,
) -> Result<Option<OnlineAccountRecord>, StoreError>
where
    F: FnOnce(&mut OnlineAccountRecord),
{
    if !online_settings::valid_identity(origin, username) {
        return Err(StoreError::Corrupt);
    }
    let (path, mut record) = match find_account_file(dir, origin, username)? {
        Some((path, record)) => (path, record),
        None if create => (
            writable_new_path_for_account(dir, origin, username)?,
            OnlineAccountRecord::new(origin, username),
        ),
        None => return Ok(None),
    };
    f(&mut record);
    write_account_record_to_path(&path, &record)?;
    Ok(Some(record))
}

/// 调用方须持有 `ACCOUNT_STORE_LOCK`。按最近使用降序返回扫描到的所有有效 `(路径, 记录)`。
fn scan_account_files_unlocked(dir: &Path) -> Vec<(PathBuf, OnlineAccountRecord)> {
    let mut out: Vec<(PathBuf, OnlineAccountRecord)> = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.take(online_settings::MAX_ACCOUNT_DIR_ENTRIES).flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if !file_type.is_file() {
            continue;
        }
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str())
            != Some(online_settings::ACCOUNT_FILE_EXTENSION)
        {
            continue;
        }
        if let Ok(Some(record)) = read_account_file(&path) {
            out.push((path, record));
        }
    }
    out.sort_by(|a, b| {
        b.1.last_used_ms
            .cmp(&a.1.last_used_ms)
            .then_with(|| a.1.origin.cmp(&b.1.origin))
            .then_with(|| a.1.username.cmp(&b.1.username))
    });
    out
}

/// 列出账号记录(按最近使用降序去重,最多 12 条供下拉框与默认回填使用)。
#[must_use]
pub fn list_accounts(dir: &Path) -> Vec<OnlineAccountRecord> {
    let _guard = lock_accounts();
    let mut records: Vec<OnlineAccountRecord> = scan_account_files_unlocked(dir)
        .into_iter()
        .map(|(_, record)| record)
        .collect();
    online_settings::sort_and_dedup_account_records(
        &mut records,
        online_settings::MAX_ACCOUNT_LIST_ENTRIES,
    );
    records
}

fn load_account_result(
    dir: &Path,
    origin: &str,
    username: &str,
) -> Result<Option<OnlineAccountRecord>, StoreError> {
    let _guard = lock_accounts();
    find_account_file(dir, origin, username)
        .map(|found| found.map(|(_, record)| record))
}

#[must_use]
pub fn load_account(dir: &Path, origin: &str, username: &str) -> Option<OnlineAccountRecord> {
    load_account_result(dir, origin, username).ok().flatten()
}

#[must_use]
pub fn auto_login_target(dir: &Path) -> Option<OnlineAccountRecord> {
    let _guard = lock_accounts();
    scan_account_files_unlocked(dir)
        .into_iter()
        .map(|(_, record)| record)
        .find(|record| record.auto_login)
}

/// 记录一次账号登录(创建或更新该账号的 `.pnb`):刷新 MRU 时间戳并执行字段级更新。
pub fn record_login<F>(
    dir: &Path,
    origin: &str,
    username: &str,
    f: F,
) -> Result<(), StoreError>
where
    F: FnOnce(&mut OnlineAccountRecord),
{
    let _guard = lock_accounts();
    update_account_locked(dir, origin, username, true, |record| {
        record.last_used_ms = record.last_used_ms.max(next_last_used_ms());
        f(record);
    })
    .map(|_| ())
}

/// 清除该账号 `.pnb` 中的记住密码字段(文件不存在时不动磁盘,绝不新建空记录)。
pub fn forget_password(dir: &Path, origin: &str, username: &str) -> Result<(), StoreError> {
    let _guard = lock_accounts();
    update_account_locked(dir, origin, username, false, |record| {
        record.remembered_password = None;
    })
    .map(|_| ())
}

pub fn clear_all_auto_login(dir: &Path) -> Result<(), StoreError> {
    let _guard = lock_accounts();
    let mut first_error: Option<StoreError> = None;
    for (path, mut record) in scan_account_files_unlocked(dir) {
        if record.auto_login {
            record.auto_login = false;
            // 单个文件写失败不中断其余账号清理;最后汇总返回 Err 供调用方记 WARN。
            if let Err(error) = write_account_record_to_path(&path, &record)
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
    }
    match first_error {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

/// 设置某账号的自动登录开关;开启时自动清掉其它账号的开关,保证全客户端最多一个自动登录目标。
pub fn set_account_auto_login(
    dir: &Path,
    origin: &str,
    username: &str,
    enabled: bool,
) -> Result<(), StoreError> {
    let _guard = lock_accounts();
    if enabled {
        for (path, mut record) in scan_account_files_unlocked(dir) {
            if record.auto_login && !record.is_account(origin, username) {
                record.auto_login = false;
                write_account_record_to_path(&path, &record)?;
            }
        }
    }
    update_account_locked(dir, origin, username, enabled, |record| {
        record.auto_login = enabled;
    })?;
    Ok(())
}

fn vault_key_store_error(error: StoreError) -> VaultKeyError {
    match error {
        StoreError::Corrupt => VaultKeyError::Corrupt,
        StoreError::Crypto => VaultKeyError::Crypto,
        StoreError::Unavailable | StoreError::Io => VaultKeyError::Io,
    }
}

/// 从账号 `.pnb` 中内嵌的 vault-key 密封字节解开 DEK(二级密码)。
/// `NotFound` 仅用于 `.pnb` 确实不存在或文件内确无 `vault_key_sealed`;读取失败绝不报 `NotFound`。
pub fn load_vault_key(
    dir: &Path,
    origin: &str,
    username: &str,
    password: &str,
) -> Result<OpenedVaultKey, VaultKeyError> {
    let record = load_account_result(dir, origin, username)
        .map_err(vault_key_store_error)?
        .ok_or(VaultKeyError::NotFound)?;
    let sealed = record.vault_key_sealed.ok_or(VaultKeyError::NotFound)?;
    let opened = online_vault_key::open_bytes(&sealed, password)?;
    if opened.header.origin != origin || opened.header.username != username {
        return Err(VaultKeyError::Corrupt);
    }
    Ok(opened)
}

/// 只读取内嵌 vault-key 的绑定头(不跑 Argon2,供主线程快速判断可用性)。
/// `Ok(None)` 表示确认本机无可用内嵌 key(`.pnb` 不存在、无 `vault_key_sealed` 或密封头不可解析;
/// 密封槽位本身损坏可走设置页用服务端导出密钥重封自愈)。容器外层读取失败(I/O/DPAPI/JSON)
/// 返回 `Err`,调用方不得据此强送设置流程。
pub fn peek_account_vault_key_header(
    dir: &Path,
    origin: &str,
    username: &str,
) -> Result<Option<VaultKeyHeader>, StoreError> {
    let record = load_account_result(dir, origin, username)?;
    let Some(sealed) = record.and_then(|r| r.vault_key_sealed) else {
        return Ok(None);
    };
    Ok(online_vault_key::peek_header_bytes(&sealed).ok())
}

/// 把二级密码密封后的 DEK 写进账号 `.pnb`(只改 `vault_key_sealed` 字段)。
pub fn store_vault_key(
    dir: &Path,
    header: &VaultKeyHeader,
    password: &str,
    dek: &[u8; 32],
) -> Result<(), VaultKeyError> {
    let sealed = online_vault_key::seal(header, password, dek)?;
    let _guard = lock_accounts();
    update_account_locked(
        dir,
        &header.origin,
        &header.username,
        true,
        move |record| {
            record.vault_key_sealed = Some(sealed);
        },
    )
    .map(|_| ())
    .map_err(vault_key_store_error)
}

#[must_use]
pub fn quick_unlock_exists(
    dir: &Path,
    origin: &str,
    username: &str,
    vault_id: &[u8; 16],
    key_version: u64,
) -> bool {
    load_account(dir, origin, username)
        .and_then(|record| record.quick_unlock)
        .is_some_and(|slot| {
            online_settings::valid_quick_unlock_slot(&slot)
                && slot.vault_id == *vault_id
                && slot.key_version == key_version
        })
}

/// 写入账号 `.pnb` 的快速解锁 DEK 槽位(只改 `quick_unlock` 字段,外层 DPAPI 保护)。
pub fn store_quick_unlock(
    dir: &Path,
    origin: &str,
    username: &str,
    vault_id: &[u8; 16],
    key_version: u64,
    dek: &[u8; 32],
) -> Result<(), StoreError> {
    if key_version == 0 || vault_id.iter().all(|&b| b == 0) {
        return Err(StoreError::Corrupt);
    }
    let vault_id = *vault_id;
    let dek = Zeroizing::new(dek.to_vec());
    let _guard = lock_accounts();
    update_account_locked(dir, origin, username, true, move |record| {
        record.quick_unlock = Some(QuickUnlockSlot {
            vault_id,
            key_version,
            dek,
        });
    })?;
    Ok(())
}

pub fn load_quick_unlock(
    dir: &Path,
    origin: &str,
    username: &str,
    vault_id: &[u8; 16],
    key_version: u64,
) -> Result<Option<Zeroizing<[u8; 32]>>, StoreError> {
    // 全程同一把锁完成「读最新记录→判槽位→只清坏槽→原子写回」,避免放锁重进窗口清掉并发新写的槽位;
    // 容器读取 Err 直接上抛,绝不落盘清槽。
    let _guard = lock_accounts();
    let Some((path, mut record)) = find_account_file(dir, origin, username)? else {
        return Ok(None);
    };
    let Some(slot) = record.quick_unlock.as_ref() else {
        return Ok(None);
    };
    if !online_settings::valid_quick_unlock_slot(slot) {
        record.quick_unlock = None;
        write_account_record_to_path(&path, &record)?;
        return Ok(None);
    }
    if slot.vault_id != *vault_id || slot.key_version != key_version {
        return Ok(None);
    }
    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&slot.dek);
    Ok(Some(dek))
}

pub fn clear_quick_unlock(dir: &Path, origin: &str, username: &str) -> Result<(), StoreError> {
    let _guard = lock_accounts();
    update_account_locked(dir, origin, username, false, |record| {
        record.quick_unlock = None;
    })?;
    Ok(())
}

/// 有界读取:先看元数据判上限,再读;超限直接判损坏,不把巨型文件读进内存。
fn read_bounded(path: &Path, limit: usize) -> Result<Option<Zeroizing<Vec<u8>>>, StoreError> {
    // DPAPI blob 比明文多一段头部,上限放一点余量,但绝不放任无界读取。
    // 先看元数据快速拒绝明显超限的文件;真正的硬截断靠 take(allowed + 1),
    // 防止「查完元数据后文件被换成超大文件」的 TOCTOU 分配。
    let allowed = limit.saturating_add(4096);
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(StoreError::Io),
    };
    if let Ok(meta) = file.metadata()
        && meta.len() > allowed as u64
    {
        return Err(StoreError::Corrupt);
    }
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(file, allowed as u64 + 1),
        &mut bytes,
    )
    .map_err(|_| StoreError::Io)?;
    if bytes.len() > allowed {
        return Err(StoreError::Corrupt);
    }
    Ok(Some(Zeroizing::new(bytes)))
}

fn write(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    if let Some(dir) = path.parent() {
        create_dirs(dir)?;
    }
    crate::vaultfile::write_atomic_bytes(path, bytes).map_err(|_| StoreError::Io)
}

fn remove(path: &Path) -> Result<(), StoreError> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(StoreError::Io),
    }
}

fn create_dirs(dir: &Path) -> Result<(), StoreError> {
    std::fs::create_dir_all(dir).map_err(|_| StoreError::Io)
}

fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    }
}

/// 用 DPAPI(CurrentUser)包裹一段字节。返回的是密文,调用方仍需原子落盘。
fn protect(entropy: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let input = blob(data);
    let ent = blob(entropy);
    let mut output = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptProtectData(
            &input,
            windows::core::PCWSTR::null(),
            Some(&ent),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|_| StoreError::Crypto)?;

        let len = output.cbData as usize;
        let result = if len == 0 {
            Zeroizing::new(Vec::new())
        } else if output.pbData.is_null() {
            return Err(StoreError::Crypto);
        } else {
            let slice = std::slice::from_raw_parts(output.pbData, len);
            Zeroizing::new(slice.to_vec())
        };
        if !output.pbData.is_null() {
            let _ = LocalFree(Some(HLOCAL(output.pbData as *mut _)));
        }
        Ok(result)
    }
}

/// 解开 DPAPI blob。系统缓冲里是明文,复制后必须清零再 `LocalFree`。
fn unprotect(entropy: &[u8], data: &[u8]) -> Result<Zeroizing<Vec<u8>>, StoreError> {
    let input = blob(data);
    let ent = blob(entropy);
    let mut output = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptUnprotectData(
            &input,
            None,
            Some(&ent),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|_| StoreError::Crypto)?;

        let len = output.cbData as usize;
        let result = if len == 0 {
            Zeroizing::new(Vec::new())
        } else if output.pbData.is_null() {
            return Err(StoreError::Crypto);
        } else {
            let slice = std::slice::from_raw_parts_mut(output.pbData, len);
            let copy = Zeroizing::new(slice.to_vec());
            // LocalFree 只还内存不清零,先 volatile 清零。
            zeroize::Zeroize::zeroize(slice);
            copy
        };
        if !output.pbData.is_null() {
            let _ = LocalFree(Some(HLOCAL(output.pbData as *mut _)));
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 临时目录:测试结束由 `Drop` 删除,不落在真实 %LOCALAPPDATA%。
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let mut seed = [0u8; 8];
            getrandom::fill(&mut seed).unwrap();
            let dir = std::env::temp_dir().join(format!(
                "pnb-online-test-{tag}-{:016x}",
                u64::from_le_bytes(seed)
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// 设备 ID 是纯文件逻辑,与 DPAPI 无关,可在 Windows 测试机上验证。
    #[test]
    fn device_id_is_stable_and_replaces_corrupt_files() {
        let dir = TempDir::new("device");
        let cache = cache_dir(dir.path());
        let first = load_or_create_device_id(dir.path()).unwrap();
        assert_eq!(first.len(), 32);
        assert!(first.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert!(cache.join(DEVICE_ID_FILE).is_file());
        assert!(!dir.path().join(DEVICE_ID_FILE).exists());
        assert_eq!(load_or_create_device_id(dir.path()).unwrap(), first);

        std::fs::write(cache.join(DEVICE_ID_FILE), first.to_uppercase()).unwrap();
        assert_eq!(load_or_create_device_id(dir.path()).unwrap(), first);

        std::fs::write(cache.join(DEVICE_ID_FILE), b"short").unwrap();
        let replaced = load_or_create_device_id(dir.path()).unwrap();
        assert_eq!(replaced.len(), 32);
        assert!(replaced.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn store_paths_live_in_cache_subdirectory() {
        let dir = TempDir::new("paths");
        let cache = cache_dir(dir.path());
        assert_eq!(cache, dir.path().join("cache"));
        assert_eq!(
            DpapiSecretStore::new(&cache).path(),
            cache.join("online-session.bin")
        );
        assert_eq!(
            DpapiSyncStateStore::new(&cache).path(),
            cache.join("online-sync.bin")
        );
        assert_eq!(server_file_path(dir.path()), cache.join("server.txt"));
        assert_ne!(SESSION_FILE, SYNC_FILE);
        assert_ne!(SESSION_ENTROPY, SYNC_ENTROPY);
    }

    #[test]
    fn missing_files_load_as_none_and_clear_is_idempotent() {
        let dir = TempDir::new("missing");
        let cache = cache_dir(dir.path());
        let secret = DpapiSecretStore::new(&cache);
        let sync = DpapiSyncStateStore::new(&cache);
        assert!(secret.load().unwrap().is_none());
        assert!(sync.load().unwrap().is_none());
        assert!(secret.clear().is_ok());
        assert!(sync.clear().is_ok());
        assert!(clear_session_cache(dir.path()).is_ok());
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(cache.join(SESSION_FILE), b"cached").unwrap();
        assert!(session_cache_exists(dir.path()));
        assert!(clear_session_cache(dir.path()).is_ok());
        assert!(!session_cache_exists(dir.path()));
        assert!(!dir.path().join(SESSION_FILE).exists());
    }

    #[test]
    fn stored_bytes_are_protected_and_roundtrip() {
        let dir = TempDir::new("roundtrip");
        let store = DpapiSecretStore::new(&cache_dir(dir.path()));
        let payload = b"pnb-session-cache-plaintext";
        store.store(payload).unwrap();

        let on_disk = std::fs::read(store.path()).unwrap();
        assert!(!on_disk.is_empty());
        assert!(
            !on_disk.windows(payload.len()).any(|window| window == payload),
            "DPAPI ciphertext must not contain the plaintext"
        );
        assert_eq!(store.load().unwrap().unwrap().as_slice(), payload);

        store.store(b"replacement").unwrap();
        assert_eq!(store.load().unwrap().unwrap().as_slice(), b"replacement");
        store.clear().unwrap();
        assert!(store.load().unwrap().is_none());
    }

    #[test]
    fn oversized_payloads_and_files_are_rejected() {
        let dir = TempDir::new("oversize");
        let secret = DpapiSecretStore::new(dir.path());
        let sync = DpapiSyncStateStore::new(dir.path());

        let too_big = vec![0u8; MAX_SECRET_CACHE_BYTES + 1];
        assert!(matches!(
            secret.store(&too_big),
            Err(SecretStoreError::Corrupt)
        ));
        let too_big = vec![0u8; MAX_SYNC_CHECKPOINT_BYTES + 1];
        assert!(matches!(
            sync.store(&too_big),
            Err(SyncStateStoreError::Corrupt)
        ));

        std::fs::write(secret.path(), vec![0u8; MAX_SECRET_CACHE_BYTES + 8192]).unwrap();
        assert!(matches!(secret.load(), Err(SecretStoreError::Corrupt)));
    }

    #[test]
    fn corrupt_ciphertext_maps_to_corrupt_not_crypto() {
        let dir = TempDir::new("corrupt");
        let secret = DpapiSecretStore::new(dir.path());
        std::fs::write(secret.path(), b"not a dpapi blob").unwrap();
        assert!(matches!(secret.load(), Err(SecretStoreError::Corrupt)));

        let sync = DpapiSyncStateStore::new(dir.path());
        std::fs::write(sync.path(), b"not a dpapi blob").unwrap();
        assert!(matches!(sync.load(), Err(SyncStateStoreError::Corrupt)));
    }

    #[test]
    fn error_text_never_contains_payloads() {
        let payload = "pbkdf-secret-payload";
        for error in [
            StoreError::Unavailable,
            StoreError::Io,
            StoreError::Corrupt,
            StoreError::Crypto,
        ] {
            let rendered = format!("{error} {error:?}");
            assert!(!rendered.contains(payload));
            assert!(!rendered.is_empty());
        }
    }

    #[test]
    fn legacy_cleanup_removes_old_online_files_but_keeps_local_cache_and_accounts() {
        let dir = TempDir::new("legacy-clean");
        for name in [
            "online-remembered.bin",
            "client-settings.json",
            "online-session.bin",
            "online-sync.bin",
            "device-id.txt",
            "server.txt",
            "online-vault-key-00112233445566778899aabbccddeeff.bin",
            "online-quickunlock-00112233445566778899aabbccddeeff.dat",
        ] {
            std::fs::write(dir.path().join(name), b"legacy").unwrap();
        }
        std::fs::write(dir.path().join("quickunlock.dat"), b"LOCAL-QUICK-UNLOCK").unwrap();
        std::fs::write(dir.path().join("pnb.log"), b"log-line").unwrap();
        std::fs::write(dir.path().join("alice.pnb"), b"new-account-file").unwrap();
        std::fs::create_dir_all(cache_dir(dir.path())).unwrap();
        std::fs::write(cache_dir(dir.path()).join(SESSION_FILE), b"session").unwrap();

        clean_legacy_online_files(dir.path());

        assert!(!dir.path().join("online-remembered.bin").exists());
        assert!(!dir.path().join("client-settings.json").exists());
        assert!(!dir.path().join("online-session.bin").exists());
        assert!(!dir.path().join("online-sync.bin").exists());
        assert!(!dir.path().join("device-id.txt").exists());
        assert!(!dir.path().join("server.txt").exists());
        assert!(!dir.path().join("online-vault-key-00112233445566778899aabbccddeeff.bin").exists());
        assert!(!dir.path().join("online-quickunlock-00112233445566778899aabbccddeeff.dat").exists());

        assert_eq!(
            std::fs::read(dir.path().join("quickunlock.dat")).unwrap(),
            b"LOCAL-QUICK-UNLOCK"
        );
        assert_eq!(std::fs::read(dir.path().join("pnb.log")).unwrap(), b"log-line");
        assert_eq!(
            std::fs::read(dir.path().join("alice.pnb")).unwrap(),
            b"new-account-file"
        );
        assert_eq!(
            std::fs::read(cache_dir(dir.path()).join(SESSION_FILE)).unwrap(),
            b"session"
        );
    }

    #[test]
    fn account_file_dpapi_roundtrip_and_deleting_file_removes_account() {
        let dir = TempDir::new("account-roundtrip");
        let origin = "https://example.com";
        let username = "alice";
        let header = VaultKeyHeader {
            origin: origin.to_owned(),
            username: username.to_owned(),
            vault_id: [0x31; 16],
            key_version: 3,
        };
        let dek = [0x42u8; 32];

        record_login(dir.path(), origin, username, |rec| {
            rec.remembered_password = Some(Zeroizing::new("login-secret-pw-999".to_owned()));
        })
        .unwrap();
        store_vault_key(dir.path(), &header, "vault-level2-pw", &dek).unwrap();
        store_quick_unlock(dir.path(), origin, username, &header.vault_id, 3, &dek).unwrap();
        set_account_auto_login(dir.path(), origin, username, true).unwrap();

        let path = dir.path().join("alice.pnb");
        assert!(path.is_file());
        let on_disk = std::fs::read(&path).unwrap();
        assert!(!on_disk.windows(b"login-secret-pw-999".len()).any(|w| w == b"login-secret-pw-999"));
        assert!(!on_disk.windows(dek.len()).any(|w| w == dek));

        let rec = load_account(dir.path(), origin, username).unwrap();
        assert_eq!(rec.remembered_password.as_deref().map(String::as_str), Some("login-secret-pw-999"));
        assert!(rec.auto_login);
        assert_eq!(list_accounts(dir.path()).len(), 1);
        assert_eq!(auto_login_target(dir.path()).unwrap().username, "alice");
        assert_eq!(
            peek_account_vault_key_header(dir.path(), origin, username)
                .unwrap()
                .unwrap(),
            header
        );
        let opened = load_vault_key(dir.path(), origin, username, "vault-level2-pw").unwrap();
        assert_eq!(opened.dek.as_ref(), &dek);
        assert_eq!(
            load_vault_key(dir.path(), origin, username, "wrong-pass").unwrap_err(),
            VaultKeyError::WrongPassword
        );
        assert!(quick_unlock_exists(dir.path(), origin, username, &header.vault_id, 3));
        assert!(!quick_unlock_exists(dir.path(), origin, username, &header.vault_id, 4));
        assert_eq!(
            load_quick_unlock(dir.path(), origin, username, &header.vault_id, 3)
                .unwrap()
                .unwrap()
                .as_ref(),
            &dek
        );
        assert!(
            load_quick_unlock(dir.path(), origin, username, &header.vault_id, 99)
                .unwrap()
                .is_none()
        );

        // forget_password 只清密码字段,不删账号文件与其它字段。
        forget_password(dir.path(), origin, username).unwrap();
        let rec = load_account(dir.path(), origin, username).unwrap();
        assert!(rec.remembered_password.is_none());
        assert!(rec.vault_key_sealed.is_some());
        assert!(path.is_file());

        // 用户直接删除 `.pnb` = 清除该账号全部本地记录(历史/记住密码/自动登录/quick unlock)。
        std::fs::remove_file(&path).unwrap();
        assert!(load_account(dir.path(), origin, username).is_none());
        assert!(list_accounts(dir.path()).is_empty());
        assert!(auto_login_target(dir.path()).is_none());
        assert!(!quick_unlock_exists(dir.path(), origin, username, &header.vault_id, 3));
    }

    #[test]
    fn same_username_different_servers_and_concurrent_updates_do_not_clobber() {
        let dir = TempDir::new("concurrent-account");
        let dir_path = dir.path().to_path_buf();

        record_login(dir.path(), "https://a.example", "alice", |rec| {
            rec.remembered_password = Some(Zeroizing::new("pw-a".to_owned()));
        })
        .unwrap();
        record_login(dir.path(), "https://b.example", "alice", |rec| {
            rec.remembered_password = Some(Zeroizing::new("pw-b".to_owned()));
        })
        .unwrap();

        assert!(dir.path().join("alice.pnb").is_file());
        let [_, fallback] = online_settings::account_candidate_paths(dir.path(), "https://b.example", "alice");
        assert!(fallback.is_file(), "同名不同服务器必须落到备用哈希文件而不是覆盖");
        assert_eq!(list_accounts(dir.path()).len(), 2);
        assert_eq!(
            load_account(dir.path(), "https://a.example", "alice")
                .unwrap()
                .remembered_password
                .as_deref()
                .map(String::as_str),
            Some("pw-a")
        );
        assert_eq!(
            load_account(dir.path(), "https://b.example", "alice")
                .unwrap()
                .remembered_password
                .as_deref()
                .map(String::as_str),
            Some("pw-b")
        );

        // 开启 B 的自动登录后 A 的自动登录被清掉,全目录最多一个自动登录目标。
        set_account_auto_login(dir.path(), "https://a.example", "alice", true).unwrap();
        set_account_auto_login(dir.path(), "https://b.example", "alice", true).unwrap();
        assert_eq!(auto_login_target(dir.path()).unwrap().origin, "https://b.example");
        assert!(
            !load_account(dir.path(), "https://a.example", "alice")
                .unwrap()
                .auto_login
        );
        clear_all_auto_login(dir.path()).unwrap();
        assert!(auto_login_target(dir.path()).is_none());

        // 同一账号的并发字段级更新(vault-key 预先放入,线程并发更新密码/快速解锁/自动登录):
        // 互斥锁 + 每次重新读盘只改单字段,不能互相覆盖或生成重复文件。
        store_quick_unlock(dir.path(), "https://a.example", "alice", &[5u8; 16], 1, &[5u8; 32]).unwrap();
        record_login(dir.path(), "https://a.example", "alice", |rec| {
            rec.vault_key_sealed = Some(vec![9u8; 128]);
        })
        .unwrap();

        let handles: Vec<_> = (0..4)
            .map(|tid| {
                let d = dir_path.clone();
                std::thread::spawn(move || {
                    for _ in 0..8 {
                        match tid {
                            0 => {
                                record_login(&d, "https://a.example", "alice", |_| {}).unwrap();
                            }
                            1 => {
                                record_login(&d, "https://a.example", "alice", |rec| {
                                    rec.remembered_password = Some(Zeroizing::new("concurrent-pw".to_owned()));
                                })
                                .unwrap();
                            }
                            2 => {
                                store_quick_unlock(&d, "https://a.example", "alice", &[5u8; 16], 2, &[7u8; 32]).unwrap();
                            }
                            _ => {
                                set_account_auto_login(&d, "https://a.example", "alice", true).unwrap();
                            }
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }

        let rec = load_account(dir.path(), "https://a.example", "alice").unwrap();
        assert_eq!(rec.remembered_password.as_deref().map(String::as_str), Some("concurrent-pw"));
        assert!(rec.vault_key_sealed.is_some());
        assert_eq!(rec.quick_unlock.unwrap().key_version, 2);
        assert!(rec.auto_login);
        assert!(load_account(dir.path(), "https://b.example", "alice").is_some());
        let a_records: Vec<_> = list_accounts(dir.path())
            .into_iter()
            .filter(|r| r.is_account("https://a.example", "alice"))
            .collect();
        assert_eq!(a_records.len(), 1, "并发更新绝不能产生重复的账号文件");
    }

    #[test]
    fn unreadable_or_corrupt_account_file_is_never_overwritten_and_not_notfound() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = TempDir::new("account-fail-closed");
        let origin = "https://example.com";
        let username = "alice";
        record_login(dir.path(), origin, username, |rec| {
            rec.remembered_password = Some(Zeroizing::new("keep-login-pw".to_owned()));
            rec.auto_login = true;
        })
        .unwrap();
        let header = VaultKeyHeader {
            origin: origin.to_owned(),
            username: username.to_owned(),
            vault_id: [3u8; 16],
            key_version: 1,
        };
        store_vault_key(dir.path(), &header, "level2-pw", &[4u8; 32]).unwrap();
        store_quick_unlock(dir.path(), origin, username, &header.vault_id, 1, &[9u8; 32]).unwrap();

        let path = dir.path().join("alice.pnb");
        let [_, fallback] = online_settings::account_candidate_paths(dir.path(), origin, username);
        let original_bytes = std::fs::read(&path).unwrap();

        // 1) 瞬时 I/O 读失败(独占句柄拒绝共享读):一切写入都返回 Err(Io),绝不覆盖也不写备用路径分叉。
        let exclusive = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        assert_eq!(
            record_login(dir.path(), origin, username, |_| {}).unwrap_err(),
            StoreError::Io
        );
        assert_eq!(
            store_vault_key(dir.path(), &header, "other-pw", &[8u8; 32]).unwrap_err(),
            VaultKeyError::Io
        );
        assert_eq!(
            store_quick_unlock(dir.path(), origin, username, &header.vault_id, 2, &[1u8; 32])
                .unwrap_err(),
            StoreError::Io
        );
        assert_eq!(
            load_vault_key(dir.path(), origin, username, "level2-pw").unwrap_err(),
            VaultKeyError::Io,
            "I/O 失败绝不能误报成 NotFound"
        );
        assert_eq!(
            peek_account_vault_key_header(dir.path(), origin, username).unwrap_err(),
            StoreError::Io
        );
        assert_eq!(
            forget_password(dir.path(), origin, username).unwrap_err(),
            StoreError::Io
        );
        assert_eq!(
            load_quick_unlock(dir.path(), origin, username, &header.vault_id, 1).unwrap_err(),
            StoreError::Io
        );
        drop(exclusive);

        assert_eq!(std::fs::read(&path).unwrap(), original_bytes);
        assert!(!fallback.exists(), "首选文件读取失败时不得另建备用文件造成账号记录分叉");
        assert_eq!(
            load_vault_key(dir.path(), origin, username, "level2-pw").unwrap().dek.as_ref(),
            &[4u8; 32]
        );

        // 2) 文件存在但 DPAPI 解密/内容损坏:写路径同样失败关闭,原字节不动;load_vault_key 不报 NotFound。
        let garbage = b"corrupted-account-blob-not-dpapi";
        std::fs::write(&path, garbage).unwrap();
        assert!(record_login(dir.path(), origin, username, |_| {}).is_err());
        assert!(store_vault_key(dir.path(), &header, "level2-pw", &[4u8; 32]).is_err());
        assert!(forget_password(dir.path(), origin, username).is_err());
        assert!(clear_quick_unlock(dir.path(), origin, username).is_err());
        assert_ne!(
            load_vault_key(dir.path(), origin, username, "level2-pw").unwrap_err(),
            VaultKeyError::NotFound
        );
        assert_eq!(std::fs::read(&path).unwrap(), garbage);
        assert!(!fallback.exists());

        // 3) 首选属于另一服务器账号,而本账号备用路径恰好损坏:绝不能顺手覆盖别人的首选或损坏的备用。
        let sub = dir.path().join("collision");
        std::fs::create_dir_all(&sub).unwrap();
        let origin_b = "https://b.example";
        record_login(&sub, origin_b, username, |rec| {
            rec.remembered_password = Some(Zeroizing::new("b-pw".to_owned()));
        })
        .unwrap();
        let b_primary = sub.join("alice.pnb");
        let b_bytes = std::fs::read(&b_primary).unwrap();
        let [_, a_fallback] = online_settings::account_candidate_paths(&sub, origin, username);
        std::fs::write(&a_fallback, garbage).unwrap();
        assert!(record_login(&sub, origin, username, |_| {}).is_err());
        assert_eq!(std::fs::read(&b_primary).unwrap(), b_bytes);
        assert_eq!(std::fs::read(&a_fallback).unwrap(), garbage);

        // 4) 真正不存在 / 记录可读但确实未写 vault_key 时才返回 NotFound。
        assert_eq!(
            load_vault_key(dir.path(), origin, "never-existed-user", "pw").unwrap_err(),
            VaultKeyError::NotFound
        );
        assert_eq!(
            peek_account_vault_key_header(dir.path(), origin, "never-existed-user"),
            Ok(None)
        );
        record_login(dir.path(), origin, "no-key-user", |_| {}).unwrap();
        assert_eq!(
            load_vault_key(dir.path(), origin, "no-key-user", "pw").unwrap_err(),
            VaultKeyError::NotFound
        );
        assert_eq!(
            peek_account_vault_key_header(dir.path(), origin, "no-key-user"),
            Ok(None)
        );
    }

    #[test]
    fn corrupt_quick_unlock_slot_is_cleared_alone_and_keeps_other_fields() {
        let dir = TempDir::new("quick-slot-local-clear");
        let origin = "https://example.com";
        let username = "alice";
        record_login(dir.path(), origin, username, |rec| {
            rec.remembered_password = Some(Zeroizing::new("keep-me-pw".to_owned()));
            rec.vault_key_sealed = Some(vec![7u8; 128]);
            rec.auto_login = true;
        })
        .unwrap();
        store_quick_unlock(dir.path(), origin, username, &[5u8; 16], 3, &[9u8; 32]).unwrap();
        assert!(quick_unlock_exists(dir.path(), origin, username, &[5u8; 16], 3));

        // 写入合法 JSON 但 DEK 长度错误的槽位(模拟外部损坏/旧版边界),读取时只清该字段。
        record_login(dir.path(), origin, username, |rec| {
            rec.quick_unlock = Some(QuickUnlockSlot {
                vault_id: [5u8; 16],
                key_version: 3,
                dek: Zeroizing::new(vec![9u8; 31]),
            });
        })
        .unwrap();
        assert!(!quick_unlock_exists(dir.path(), origin, username, &[5u8; 16], 3));
        assert_eq!(
            load_quick_unlock(dir.path(), origin, username, &[5u8; 16], 3).unwrap(),
            None
        );
        let rec = load_account(dir.path(), origin, username).unwrap();
        assert!(rec.quick_unlock.is_none(), "损坏槽位必须在磁盘记录上被清掉");
        assert_eq!(
            rec.remembered_password.as_deref().map(String::as_str),
            Some("keep-me-pw")
        );
        assert_eq!(rec.vault_key_sealed.as_deref(), Some(&[7u8; 128][..]));
        assert!(rec.auto_login);
        assert_eq!(list_accounts(dir.path()).len(), 1);
        assert!(dir.path().join("alice.pnb").is_file());

        // key_version=0 / 全零 vault_id 同样局部清理;写入接口拒绝非法槽位参数。
        record_login(dir.path(), origin, username, |rec| {
            rec.quick_unlock = Some(QuickUnlockSlot {
                vault_id: [0u8; 16],
                key_version: 0,
                dek: Zeroizing::new(vec![9u8; 32]),
            });
        })
        .unwrap();
        assert_eq!(
            load_quick_unlock(dir.path(), origin, username, &[5u8; 16], 3).unwrap(),
            None
        );
        assert!(load_account(dir.path(), origin, username).unwrap().quick_unlock.is_none());
        assert_eq!(
            store_quick_unlock(dir.path(), origin, username, &[5u8; 16], 0, &[9u8; 32]),
            Err(StoreError::Corrupt)
        );
        assert_eq!(
            store_quick_unlock(dir.path(), origin, username, &[0u8; 16], 3, &[9u8; 32]),
            Err(StoreError::Corrupt)
        );
    }

    #[test]
    fn reserved_device_username_with_extension_writes_safely_on_ntfs() {
        let dir = TempDir::new("reserved-dot-user");
        let origin = "https://example.com";
        record_login(dir.path(), origin, "CON.txt", |rec| {
            rec.remembered_password = Some(Zeroizing::new("pw".to_owned()));
        })
        .unwrap();
        assert!(dir.path().join("_CON.txt.pnb").is_file());
        assert!(!dir.path().join("CON.txt.pnb").exists());
        assert!(load_account(dir.path(), origin, "CON.txt").is_some());
        assert_eq!(list_accounts(dir.path()).len(), 1);
    }

    #[test]
    fn clear_all_auto_login_continues_past_file_whose_rename_is_blocked() {
        use std::os::windows::fs::OpenOptionsExt;

        let dir = TempDir::new("clear-auto-login-partial");
        let origin = "https://example.com";
        for user in ["alice", "bob"] {
            record_login(dir.path(), origin, user, |rec| {
                rec.auto_login = true;
            })
            .unwrap();
        }
        let alice_path = dir.path().join("alice.pnb");
        let before = std::fs::read(&alice_path).unwrap();

        // 句柄共享 READ|WRITE 但不共享 DELETE:扫描读取仍能成功,但原子替换改名会被 Windows 拒绝。
        let guard_handle = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0x1 | 0x2)
            .open(&alice_path)
            .unwrap();

        let result = clear_all_auto_login(dir.path());
        drop(guard_handle);

        assert_eq!(result.unwrap_err(), StoreError::Io);
        assert_eq!(std::fs::read(&alice_path).unwrap(), before, "写失败文件内容不得损坏");
        assert!(load_account(dir.path(), origin, "alice").unwrap().auto_login);
        assert!(
            !load_account(dir.path(), origin, "bob").unwrap().auto_login,
            "alice 写失败不能阻止 bob 的 auto_login 被清掉"
        );
    }
}
