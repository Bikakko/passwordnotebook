//! 在线模式的 DPAPI 受保护本地存储。
//!
//! 两个文件、两套独立熵:
//!
//! - `online-session.bin` —— 会话缓存(refresh token + DEK,门面编码后 ≤4 KiB);
//! - `online-sync.bin` —— 同步高水位检查点(≤4 MiB)。
//!
//! 与 `src/win/dpapi.rs` 的单机免密缓存互不相干:不共用 entropy、不共用路径,
//! 也不共用失效策略(那份缓存有「锁屏打标记」等单机语义,在线会话缓存没有)。
//! 所有写入都走 `vaultfile::write_atomic_bytes` 原子替换,失败不会留下半截文件。

use std::fmt;
use std::path::{Path, PathBuf};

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

/// `%LOCALAPPDATA%\PasswordNotebook`。与单机免密缓存同一目录,但文件名不同。
pub fn default_data_dir() -> Result<PathBuf, StoreError> {
    let base = std::env::var("LOCALAPPDATA").map_err(|_| StoreError::Unavailable)?;
    if base.is_empty() {
        return Err(StoreError::Unavailable);
    }
    Ok(PathBuf::from(base).join("PasswordNotebook"))
}

/// 设备 ID:首次生成 16 字节随机数并以 32 位小写 hex 存盘,之后每次都读同一个值。
///
/// 服务端按设备 ID 区分会话,重复生成会让同一台机器在服务端表现为多个设备,
/// 所以既有文件优先;写失败也不返回新值,避免与已登记的会话对不上。
pub fn load_or_create_device_id(dir: &Path) -> Result<String, StoreError> {
    let path = dir.join(DEVICE_ID_FILE);
    match read_device_id(&path) {
        Ok(Some(id)) => return Ok(id),
        Ok(None) => {}
        // 文件存在但内容非法:删掉重建,否则这台机器永远登录不上。
        Err(StoreError::Corrupt) => {
            let _ = std::fs::remove_file(&path);
        }
        Err(error) => return Err(error),
    }
    create_dirs(dir)?;
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| StoreError::Crypto)?;
    let id = super::hex_lower(&bytes);
    // 并发创建时只有一个进程能写成。`write_atomic_create_new_bytes` 在不覆盖
    // 模式下失败的错误类型不保证是 `AlreadyExists`(Windows 侧是通用错误),
    // 所以直接回读一次:能读出合法 ID 就说明是被另一个实例抢先写下的。
    match crate::vaultfile::write_atomic_create_new_bytes(&path, id.as_bytes()) {
        Ok(()) => Ok(id),
        Err(_) => match read_device_id(&path) {
            Ok(Some(existing)) => Ok(existing),
            _ => Err(StoreError::Io),
        },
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

/// 会话缓存文件是否存在于数据目录(用于启动时判断能否尝试自动登录)。
#[must_use]
pub fn session_cache_exists(dir: &Path) -> bool {
    DpapiSecretStore::new(dir).path().is_file()
}

/// 删除会话缓存文件(登出兜底;正常路径由 SessionManager 清理)。
pub fn clear_session_cache(dir: &Path) {
    let _ = std::fs::remove_file(dir.join(SESSION_FILE));
}

const REMEMBERED_ENTROPY: &[u8] = b"PasswordNotebook.OnlineRemembered.v1";
const QUICK_UNLOCK_ENTROPY: &[u8] = b"PasswordNotebook.OnlineQuickUnlock.v1";
const REMEMBERED_FILE: &str = "online-remembered.bin";
const QUICK_UNLOCK_PREFIX: &str = "online-quickunlock-";
const MAX_REMEMBERED_FILE_BYTES: usize = 32 * 1024;
const MAX_REMEMBERED_ENTRIES: usize = 16;
const MAX_QUICK_UNLOCK_BYTES: usize = 512;
const REMEMBERED_MAGIC: &[u8; 8] = b"PNBRM1\0\0";
const QUICK_UNLOCK_MAGIC: &[u8; 8] = b"PNBOUQ1\0";

/// 一条 DPAPI 保护的"记住密码"记录。密码离开函数作用域即清零。
pub struct RememberedLogin {
    pub origin: String,
    pub username: String,
    pub password: Zeroizing<String>,
}

impl fmt::Debug for RememberedLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RememberedLogin")
            .field("origin", &self.origin)
            .field("username", &self.username)
            .field("password", &"<redacted>")
            .finish()
    }
}

fn load_remembered(dir: &Path) -> Result<Vec<RememberedLogin>, StoreError> {
    let path = dir.join(REMEMBERED_FILE);
    let Some(protected) = read_bounded(&path, MAX_REMEMBERED_FILE_BYTES)? else {
        return Ok(Vec::new());
    };
    let plain = unprotect(REMEMBERED_ENTROPY, &protected).map_err(|_| StoreError::Corrupt)?;
    if plain.len() > MAX_REMEMBERED_FILE_BYTES {
        return Err(StoreError::Corrupt);
    }
    parse_remembered(&plain)
}

fn parse_remembered(bytes: &[u8]) -> Result<Vec<RememberedLogin>, StoreError> {
    if bytes.len() < 12 || &bytes[..8] != REMEMBERED_MAGIC {
        return Err(StoreError::Corrupt);
    }
    let version = u16::from_le_bytes([bytes[8], bytes[9]]);
    if version != 1 {
        return Err(StoreError::Corrupt);
    }
    let count = usize::from(u16::from_le_bytes([bytes[10], bytes[11]]));
    if count > MAX_REMEMBERED_ENTRIES {
        return Err(StoreError::Corrupt);
    }
    let mut pos = 12usize;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let origin = read_remembered_field(bytes, &mut pos, 256)?;
        let username = read_remembered_field(bytes, &mut pos, 64)?;
        let password = read_remembered_field(bytes, &mut pos, 1024)?;
        if origin.is_empty()
            || username.is_empty()
            || password.is_empty()
            || origin.chars().any(|c| c.is_control())
            || username.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(StoreError::Corrupt);
        }
        entries.push(RememberedLogin {
            origin,
            username,
            password: Zeroizing::new(password),
        });
    }
    if pos != bytes.len() {
        return Err(StoreError::Corrupt);
    }
    Ok(entries)
}

fn read_remembered_field(
    bytes: &[u8],
    pos: &mut usize,
    max: usize,
) -> Result<String, StoreError> {
    let len_end = pos.checked_add(2).ok_or(StoreError::Corrupt)?;
    if len_end > bytes.len() {
        return Err(StoreError::Corrupt);
    }
    let len = usize::from(u16::from_le_bytes([bytes[*pos], bytes[*pos + 1]]));
    *pos = len_end;
    if len == 0 || len > max {
        return Err(StoreError::Corrupt);
    }
    let end = pos.checked_add(len).ok_or(StoreError::Corrupt)?;
    if end > bytes.len() {
        return Err(StoreError::Corrupt);
    }
    let text = std::str::from_utf8(&bytes[*pos..end])
        .map_err(|_| StoreError::Corrupt)?
        .to_owned();
    *pos = end;
    Ok(text)
}

fn save_remembered(dir: &Path, entries: &[RememberedLogin]) -> Result<(), StoreError> {
    if entries.len() > MAX_REMEMBERED_ENTRIES {
        return Err(StoreError::Corrupt);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(256));
    out.extend_from_slice(REMEMBERED_MAGIC);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    for entry in entries {
        push_remembered_field(&mut out, entry.origin.as_bytes(), 256)?;
        push_remembered_field(&mut out, entry.username.as_bytes(), 64)?;
        push_remembered_field(&mut out, entry.password.as_bytes(), 1024)?;
    }
    if out.len() > MAX_REMEMBERED_FILE_BYTES {
        return Err(StoreError::Corrupt);
    }
    let protected = protect(REMEMBERED_ENTROPY, &out)?;
    create_dirs(dir)?;
    write(&dir.join(REMEMBERED_FILE), &protected)
}

fn push_remembered_field(
    out: &mut Vec<u8>,
    value: &[u8],
    max: usize,
) -> Result<(), StoreError> {
    if value.is_empty() || value.len() > max || value.len() > usize::from(u16::MAX) {
        return Err(StoreError::Corrupt);
    }
    out.extend_from_slice(&(value.len() as u16).to_le_bytes());
    out.extend_from_slice(value);
    Ok(())
}

/// 查找指定账号的记住密码;文件缺失/损坏/不匹配时返回 None。
#[must_use]
pub fn remembered_password(dir: &Path, origin: &str, username: &str) -> Option<Zeroizing<String>> {
    let entries = load_remembered(dir).ok()?;
    entries
        .into_iter()
        .find(|entry| entry.origin == origin && entry.username == username)
        .map(|entry| entry.password)
}

/// 记住某个账号的登录密码(覆盖旧记录,最多 16 条)。
pub fn remember_password(
    dir: &Path,
    origin: &str,
    username: &str,
    password: &str,
) -> Result<(), StoreError> {
    if origin.is_empty()
        || origin.len() > 256
        || username.is_empty()
        || username.len() > 64
        || password.is_empty()
        || password.len() > 1024
    {
        return Err(StoreError::Corrupt);
    }
    let mut entries = load_remembered(dir).unwrap_or_default();
    entries.retain(|entry| !(entry.origin == origin && entry.username == username));
    entries.insert(
        0,
        RememberedLogin {
            origin: origin.to_owned(),
            username: username.to_owned(),
            password: Zeroizing::new(password.to_owned()),
        },
    );
    entries.truncate(MAX_REMEMBERED_ENTRIES);
    save_remembered(dir, &entries)
}

/// 删除某个账号的记住密码;不存在或文件损坏时按成功处理。
pub fn forget_password(dir: &Path, origin: &str, username: &str) -> Result<(), StoreError> {
    let path = dir.join(REMEMBERED_FILE);
    if !path.exists() {
        return Ok(());
    }
    let mut entries = match load_remembered(dir) {
        Ok(entries) => entries,
        Err(_) => {
            let _ = std::fs::remove_file(&path);
            return Ok(());
        }
    };
    let before = entries.len();
    entries.retain(|entry| !(entry.origin == origin && entry.username == username));
    if entries.len() == before {
        return Ok(());
    }
    if entries.is_empty() {
        remove(&path)
    } else {
        save_remembered(dir, &entries)
    }
}

/// 在线模式 DPAPI 快速解锁缓存路径(按 vault_id 分文件)。
#[must_use]
pub fn quick_unlock_path(dir: &Path, vault_id: &[u8; 16]) -> PathBuf {
    dir.join(format!(
        "{QUICK_UNLOCK_PREFIX}{}.dat",
        super::hex_lower(vault_id)
    ))
}

#[must_use]
pub fn quick_unlock_exists(dir: &Path, vault_id: &[u8; 16]) -> bool {
    quick_unlock_path(dir, vault_id).is_file()
}

/// 写入在线模式 DPAPI 快速解锁缓存(仍需 Windows Hello 验证后才会使用)。
pub fn store_quick_unlock(
    dir: &Path,
    origin: &str,
    username: &str,
    vault_id: &[u8; 16],
    key_version: u64,
    dek: &[u8; 32],
) -> Result<(), StoreError> {
    if origin.is_empty()
        || origin.len() > 256
        || username.is_empty()
        || username.len() > 64
        || origin.chars().any(|c| c.is_control())
        || username.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(StoreError::Corrupt);
    }
    let mut out = Zeroizing::new(Vec::with_capacity(128));
    out.extend_from_slice(QUICK_UNLOCK_MAGIC);
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(vault_id);
    out.extend_from_slice(&key_version.to_le_bytes());
    push_remembered_field(&mut out, origin.as_bytes(), 256)?;
    push_remembered_field(&mut out, username.as_bytes(), 64)?;
    out.extend_from_slice(dek);
    if out.len() > MAX_QUICK_UNLOCK_BYTES {
        return Err(StoreError::Corrupt);
    }
    let protected = protect(QUICK_UNLOCK_ENTROPY, &out)?;
    create_dirs(dir)?;
    write(&quick_unlock_path(dir, vault_id), &protected)
}

/// 读取在线模式快速解锁缓存并校验绑定;不匹配/损坏返回 Corrupt。
pub fn load_quick_unlock(
    dir: &Path,
    origin: &str,
    username: &str,
    vault_id: &[u8; 16],
    key_version: u64,
) -> Result<Option<Zeroizing<[u8; 32]>>, StoreError> {
    let path = quick_unlock_path(dir, vault_id);
    let Some(protected) = read_bounded(&path, MAX_QUICK_UNLOCK_BYTES)? else {
        return Ok(None);
    };
    let plain = unprotect(QUICK_UNLOCK_ENTROPY, &protected).map_err(|_| StoreError::Corrupt)?;
    if plain.len() < 8 + 2 + 16 + 8 + 4 + 32 || &plain[..8] != QUICK_UNLOCK_MAGIC {
        return Err(StoreError::Corrupt);
    }
    let version = u16::from_le_bytes([plain[8], plain[9]]);
    if version != 1 || &plain[10..26] != vault_id {
        return Err(StoreError::Corrupt);
    }
    let stored_key_version = u64::from_le_bytes(
        plain[26..34]
            .try_into()
            .map_err(|_| StoreError::Corrupt)?,
    );
    if stored_key_version != key_version {
        return Err(StoreError::Corrupt);
    }
    let mut pos = 34usize;
    let stored_origin = read_remembered_field(&plain, &mut pos, 256)?;
    let stored_username = read_remembered_field(&plain, &mut pos, 64)?;
    if stored_origin != origin || stored_username != username {
        return Err(StoreError::Corrupt);
    }
    if plain.len() != pos + 32 {
        return Err(StoreError::Corrupt);
    }
    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&plain[pos..]);
    Ok(Some(dek))
}

pub fn clear_quick_unlock(dir: &Path, vault_id: &[u8; 16]) -> Result<(), StoreError> {
    remove(&quick_unlock_path(dir, vault_id))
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
        let first = load_or_create_device_id(dir.path()).unwrap();
        assert_eq!(first.len(), 32);
        assert!(first.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        // 第二次必须读到同一个值,否则同一台机器会在服务端变成多个设备。
        assert_eq!(load_or_create_device_id(dir.path()).unwrap(), first);

        // 大写 hex 被规范成小写。
        std::fs::write(dir.path().join(DEVICE_ID_FILE), first.to_uppercase()).unwrap();
        assert_eq!(load_or_create_device_id(dir.path()).unwrap(), first);

        // 长度不对 / 非 hex:删掉重建,而不是永远失败。
        std::fs::write(dir.path().join(DEVICE_ID_FILE), b"short").unwrap();
        let replaced = load_or_create_device_id(dir.path()).unwrap();
        assert_eq!(replaced.len(), 32);
        assert!(replaced.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn store_paths_live_in_the_given_directory() {
        let dir = TempDir::new("paths");
        assert_eq!(
            DpapiSecretStore::new(dir.path()).path(),
            dir.path().join("online-session.bin")
        );
        assert_eq!(
            DpapiSyncStateStore::new(dir.path()).path(),
            dir.path().join("online-sync.bin")
        );
        // 两个 store 的文件名与熵都不同,不能相互解开对方的 blob。
        assert_ne!(SESSION_FILE, SYNC_FILE);
        assert_ne!(SESSION_ENTROPY, SYNC_ENTROPY);
    }

    #[test]
    fn missing_files_load_as_none_and_clear_is_idempotent() {
        let dir = TempDir::new("missing");
        let secret = DpapiSecretStore::new(dir.path());
        let sync = DpapiSyncStateStore::new(dir.path());
        assert!(secret.load().unwrap().is_none());
        assert!(sync.load().unwrap().is_none());
        assert!(secret.clear().is_ok());
        assert!(sync.clear().is_ok());
    }

    /// 落盘的是 DPAPI 密文:磁盘上不能出现明文,解密后必须与写入一致。
    #[test]
    fn stored_bytes_are_protected_and_roundtrip() {
        let dir = TempDir::new("roundtrip");
        let store = DpapiSecretStore::new(dir.path());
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

        // 手写一个超限文件:必须在读入内存前就被判损坏。
        std::fs::write(secret.path(), vec![0u8; MAX_SECRET_CACHE_BYTES + 8192]).unwrap();
        assert!(matches!(secret.load(), Err(SecretStoreError::Corrupt)));
    }

    #[test]
    fn corrupt_ciphertext_maps_to_corrupt_not_crypto() {
        let dir = TempDir::new("corrupt");
        let secret = DpapiSecretStore::new(dir.path());
        std::fs::write(secret.path(), b"not a dpapi blob").unwrap();
        // 缓存损坏必须让上层当成「没有可用缓存」处理,而不是暴露后端文本。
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
}
