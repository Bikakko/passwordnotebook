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
