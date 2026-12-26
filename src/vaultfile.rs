//! 保险库文件读写。
//!
//! 磁盘布局:
//! ```text
//! [文件头 105B][主密码槽 48B][恢复码槽 48B][载荷长度 4B LE][载荷 ...]
//! ```

use std::io::{Read, Write};
use std::path::Path;

use crate::crypto::{self, WRAPPED_KEY_LEN};
use crate::error::VaultError;
use crate::header::{PREFIX_LEN, Reader, VaultHeader};

#[derive(Clone, Debug)]
pub struct VaultFile {
    pub header: VaultHeader,
    pub password_wrapped: Vec<u8>,
    pub recovery_wrapped: Vec<u8>,
    pub payload: Vec<u8>,
}

pub(crate) const FIXED_LEN: usize = PREFIX_LEN + WRAPPED_KEY_LEN * 2 + 4;

/// 载荷大小上限(256 MiB):挡住「魔数合法但声明了天文数字载荷长度」的
/// 稀疏/损坏文件在读取阶段就分配巨大内存。
pub const MAX_PAYLOAD_BYTES: usize = 256 * 1024 * 1024;

/// 校验头部里的 4 字节载荷长度并转成 `usize`。
fn checked_payload_len(raw: i32) -> Result<usize, VaultError> {
    if raw < crypto::TAG_LEN as i32 {
        return Err(VaultError::Format("文件已损坏（载荷长度无效）。".into()));
    }
    let len = raw as usize;
    if len > MAX_PAYLOAD_BYTES {
        return Err(VaultError::Format("文件已损坏（载荷长度过大）。".into()));
    }
    Ok(len)
}

impl VaultFile {
    pub fn looks_like_vault(path: &Path) -> bool {
        let Ok(mut file) = std::fs::File::open(path) else {
            return false;
        };
        let Ok(metadata) = file.metadata() else {
            return false;
        };
        if metadata.len() < FIXED_LEN as u64 {
            return false;
        }
        let mut magic = [0u8; 4];
        std::io::Read::read_exact(&mut file, &mut magic).is_ok() && magic == crate::header::MAGIC
    }

    /// 只读文件头(固定的 105 字节前缀),不读载荷 ——
    /// 解锁前判断免密缓存是否可用的场景用不到后面那几 MB。
    pub fn read_header(path: &Path) -> Result<VaultHeader, VaultError> {
        let mut buf = [0u8; PREFIX_LEN];
        let mut file = std::fs::File::open(path)?;
        read_exact_or_truncated(&mut file, &mut buf)?;
        VaultHeader::from_prefix(&buf)
    }

    /// 只读文件头与主密码槽(105 + 48 字节),不读载荷 ——
    /// 「校验一个主密码是否仍然有效」的场景用不到后面那几 MB。
    pub fn read_header_and_password_slot(
        path: &Path,
    ) -> Result<(VaultHeader, [u8; WRAPPED_KEY_LEN]), VaultError> {
        let mut buf = [0u8; PREFIX_LEN + WRAPPED_KEY_LEN];
        let mut file = std::fs::File::open(path)?;
        read_exact_or_truncated(&mut file, &mut buf)?;

        let header = VaultHeader::from_prefix(&buf[..PREFIX_LEN])?;
        let mut slot = [0u8; WRAPPED_KEY_LEN];
        slot.copy_from_slice(&buf[PREFIX_LEN..]);
        Ok((header, slot))
    }

    /// 读取完整库文件:先读固定前缀/槽位/长度,校验后再按 `payload_len` 精确读载荷。
    /// 不再整份 `fs::read` —— 巨大或稀疏文件不会在检查之前就把内存吃光。
    pub fn read(path: &Path) -> Result<Self, VaultError> {
        let mut file = std::fs::File::open(path)?;
        let mut fixed = [0u8; FIXED_LEN];
        read_exact_or_truncated(&mut file, &mut fixed)?;

        let header = VaultHeader::from_prefix(&fixed)?;
        let mut r = Reader::new(&fixed[PREFIX_LEN..]);
        let password_wrapped = r.bytes(WRAPPED_KEY_LEN)?;
        let recovery_wrapped = r.bytes(WRAPPED_KEY_LEN)?;
        let payload_len = checked_payload_len(r.i32()?)?;
        let file_len = file.metadata()?.len();
        let expected_len = (FIXED_LEN as u64).saturating_add(payload_len as u64);
        if file_len < expected_len {
            return Err(VaultError::Format("文件已损坏或被截断。".into()));
        }

        let mut payload = vec![0u8; payload_len];
        read_exact_or_truncated(&mut file, &mut payload)?;
        // 载荷之后不允许还有数据:追加垃圾不能悄悄被忽略。
        let mut extra = [0u8; 1];
        if file.read(&mut extra)? != 0 {
            return Err(VaultError::Format("文件已损坏（末尾有多余数据）。".into()));
        }

        Ok(Self {
            header,
            password_wrapped,
            recovery_wrapped,
            payload,
        })
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() < FIXED_LEN {
            return Err(VaultError::Format("文件已损坏或被截断。".into()));
        }

        let header = VaultHeader::from_prefix(bytes)?;
        let mut r = Reader::new(&bytes[PREFIX_LEN..]);

        let password_wrapped = r.bytes(WRAPPED_KEY_LEN)?;
        let recovery_wrapped = r.bytes(WRAPPED_KEY_LEN)?;
        let payload_len = checked_payload_len(r.i32()?)?;

        if r.remaining() < payload_len {
            return Err(VaultError::Format("文件已损坏或被截断。".into()));
        }
        if r.remaining() != payload_len {
            return Err(VaultError::Format("文件已损坏（末尾有多余数据）。".into()));
        }

        let payload = r.bytes(payload_len)?;

        Ok(Self {
            header,
            password_wrapped,
            recovery_wrapped,
            payload,
        })
    }

    /// 原子写入:先写临时文件,再改名覆盖,避免中途失败损坏原文件。
    ///
    /// 关键是**改名之前把数据真正刷到盘上**(`sync_all`)。少了这一步,
    /// 断电后 NTFS 可能重放了改名、却没写数据 —— 此时文件还在,内容却是
    /// 全零或残缺,AEAD 校验必然失败,老内容也已被顶掉,等于库丢了。
    pub fn write_atomic(&self, path: &Path) -> Result<(), VaultError> {
        let out = self.encode()?;
        write_atomic_bytes(path, &out)?;
        Ok(())
    }

    /// 原子创建新库文件:若目标已存在则拒绝覆盖(防止初始化期间与同步盘/其它调用竞态丢库)。
    pub fn write_atomic_create_new(&self, path: &Path) -> Result<(), VaultError> {
        let out = self.encode()?;
        write_atomic_create_new_bytes(path, &out)?;
        Ok(())
    }

    fn encode(&self) -> Result<Vec<u8>, VaultError> {
        if self.payload.len() > i32::MAX as usize || self.payload.len() > MAX_PAYLOAD_BYTES {
            return Err(VaultError::Invalid("密码本载荷过大，无法保存。".into()));
        }
        let mut out = Vec::with_capacity(FIXED_LEN + self.payload.len());
        out.extend_from_slice(&self.header.to_prefix());
        out.extend_from_slice(&self.password_wrapped);
        out.extend_from_slice(&self.recovery_wrapped);
        out.extend_from_slice(&(self.payload.len() as i32).to_le_bytes());
        out.extend_from_slice(&self.payload);
        Ok(out)
    }
}

/// 读满一段固定长度的前缀 / 槽位:文件不够长时报「损坏」而不是底层 IO 错误 ——
/// `UnexpectedEof` 直接透出去,界面上会显示成「文件操作失败（failed to fill
/// whole buffer）」,把「文件被截断」误装成系统 IO 故障。
fn read_exact_or_truncated(file: &mut std::fs::File, buf: &mut [u8]) -> Result<(), VaultError> {
    std::io::Read::read_exact(file, buf).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            VaultError::Format("文件已损坏或被截断。".into())
        } else {
            VaultError::from(e)
        }
    })
}

/// 原子写一段字节:同目录临时文件 → `sync_all` → 改名顶替;失败清理临时文件。
///
/// 保险库落盘、免密缓存与明文导出共用这一套写法;临时文件按「原路径 + .tmp」
/// 命名(与各处的写盘失败注入测试约定一致)。`sync_all` 的顺序不能省,理由见
/// [`VaultFile::write_atomic`]。
/// 创建临时文件:拒绝符号链接(防止被预先放置的链接诱导覆盖任意目标),
/// 并在 Unix 上限制为仅属主可读写(0o600)。
pub(crate) fn create_temp_file(tmp: &Path) -> std::io::Result<std::fs::File> {
    if let Ok(meta) = std::fs::symlink_metadata(tmp)
        && meta.file_type().is_symlink()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "临时文件路径是符号链接",
        ));
    }

    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(tmp)
}

pub(crate) fn write_atomic_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut tmp_name = path.as_os_str().to_os_string();
    tmp_name.push(".tmp");
    let tmp = Path::new(&tmp_name);

    let result = (|| -> std::io::Result<()> {
        let mut file = create_temp_file(tmp)?;
        file.write_all(bytes)?;
        // 先落盘,再改名 —— 顺序不能反。
        file.sync_all()?;
        drop(file);
        replace_file(tmp, path)
    })();

    if let Err(e) = result {
        // 失败就把临时文件清掉,别在数据目录里留垃圾。
        log_atomic_write_failure(path, &e);
        let _ = std::fs::remove_file(tmp);
        return Err(e);
    }
    Ok(())
}

fn log_atomic_write_failure(path: &Path, error: &std::io::Error) {
    #[cfg(all(feature = "online-client", windows))]
    {
        let _ = path;
        crate::logging::error(format!(
            "atomic_write_failed kind={}",
            match error.kind() {
                std::io::ErrorKind::NotFound => "not_found",
                std::io::ErrorKind::PermissionDenied => "permission_denied",
                std::io::ErrorKind::AlreadyExists => "already_exists",
                std::io::ErrorKind::InvalidInput | std::io::ErrorKind::InvalidData => {
                    "invalid_data"
                }
                std::io::ErrorKind::OutOfMemory => "out_of_memory",
                _ => "io",
            }
        ));
    }
    #[cfg(not(all(feature = "online-client", windows)))]
    {
        crate::logging::error(format!("原子写失败（{}）：{error}", path.display()));
    }
}

/// 同 [`write_atomic_bytes`],但目标文件已存在时失败而不是覆盖。
pub(crate) fn write_atomic_create_new_bytes(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut tmp_name = path.as_os_str().to_os_string();
    tmp_name.push(".tmp");
    let tmp = Path::new(&tmp_name);

    let result = (|| -> std::io::Result<()> {
        let mut file = create_temp_file(tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        move_file_no_replace(tmp, path)
    })();

    if let Err(e) = result {
        let _ = std::fs::remove_file(tmp);
        return Err(e);
    }
    Ok(())
}

#[cfg(windows)]
fn move_file_no_replace(tmp: &Path, path: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};

    let wide = |p: &Path| -> Vec<u16> {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    };
    let from = wide(tmp);
    let to = wide(path);

    match unsafe {
        MoveFileExW(
            PCWSTR(from.as_ptr()),
            PCWSTR(to.as_ptr()),
            MOVEFILE_WRITE_THROUGH,
        )
    } {
        Ok(()) => Ok(()),
        Err(e) => Err(std::io::Error::other(e.to_string())),
    }
}

#[cfg(not(windows))]
fn move_file_no_replace(tmp: &Path, path: &Path) -> std::io::Result<()> {
    std::fs::hard_link(tmp, path)?;
    let _ = std::fs::remove_file(tmp);
    #[cfg(unix)]
    if let Some(dir) = path.parent()
        && let Ok(handle) = std::fs::File::open(dir)
    {
        let _ = handle.sync_all();
    }
    Ok(())
}

/// 用改名把临时文件顶替成正式文件(两者同目录,改名是原子的)。
///
/// Windows 上没有可用的「目录 fsync」,改用 `MOVEFILE_WRITE_THROUGH`
/// 让改名本身尽快落盘;POSIX 则是改名之后再 sync 一次父目录。
#[cfg(windows)]
pub(crate) fn replace_file(tmp: &Path, path: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };

    let wide = |p: &Path| -> Vec<u16> {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    };
    let from = wide(tmp);
    let to = wide(path);

    match unsafe {
        MoveFileExW(
            PCWSTR(from.as_ptr()),
            PCWSTR(to.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    } {
        Ok(()) => Ok(()),
        Err(e) => Err(std::io::Error::other(e.to_string())),
    }
}

#[cfg(not(windows))]
pub(crate) fn replace_file(tmp: &Path, path: &Path) -> std::io::Result<()> {
    std::fs::rename(tmp, path)?;

    // POSIX:目录项本身也要落盘,否则断电后可能退回旧目录项。
    #[cfg(unix)]
    if let Some(dir) = path.parent()
        && let Ok(handle) = std::fs::File::open(dir)
    {
        let _ = handle.sync_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::WRAPPED_KEY_LEN;

    fn sample() -> VaultFile {
        VaultFile {
            header: VaultHeader::generate().unwrap(),
            password_wrapped: vec![1u8; WRAPPED_KEY_LEN],
            recovery_wrapped: vec![2u8; WRAPPED_KEY_LEN],
            payload: vec![3u8; 32],
        }
    }

    #[test]
    fn roundtrip() {
        let file = sample();
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&file.header.to_prefix());
        bytes.extend_from_slice(&file.password_wrapped);
        bytes.extend_from_slice(&file.recovery_wrapped);
        bytes.extend_from_slice(&(file.payload.len() as i32).to_le_bytes());
        bytes.extend_from_slice(&file.payload);

        let parsed = VaultFile::parse(&bytes).unwrap();
        assert_eq!(parsed.header.vault_id, file.header.vault_id);
        assert_eq!(parsed.password_wrapped, file.password_wrapped);
        assert_eq!(parsed.recovery_wrapped, file.recovery_wrapped);
        assert_eq!(parsed.payload, file.payload);
    }

    #[test]
    fn truncated_is_rejected() {
        let bytes = vec![0u8; 10];
        assert!(VaultFile::parse(&bytes).is_err());
    }

    /// 覆盖写:目标已存在时必须能顶掉(Windows 上走 MOVEFILE_REPLACE_EXISTING),
    /// 且不能留下临时文件。
    #[test]
    fn write_atomic_replaces_existing() {
        let dir = std::env::temp_dir().join(format!("pnb-rs-replace-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("v.pkk");

        let first = sample();
        first.write_atomic(&path).unwrap();

        let mut second = sample();
        second.payload = vec![9u8; 40];
        second.write_atomic(&path).unwrap();

        let read = VaultFile::read(&path).unwrap();
        assert_eq!(read.payload, vec![9u8; 40]);

        let tmp = path.with_extension("pkk.tmp");
        assert!(!tmp.exists(), "临时文件应已被改名,不该残留");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn write_atomic_and_read_back() {
        let dir = std::env::temp_dir().join(format!("pnb-rs-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("v.pkk");

        let file = sample();
        file.write_atomic(&path).unwrap();
        assert!(VaultFile::looks_like_vault(&path));

        let read = VaultFile::read(&path).unwrap();
        assert_eq!(read.payload, file.payload);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// 只读文件头必须与完整读取得到的头部一致;前缀被截断时必须报错。
    #[test]
    fn read_header_matches_full_read() {
        let dir = std::env::temp_dir().join(format!("pnb-rs-hdr-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("v.pkk");

        let file = sample();
        file.write_atomic(&path).unwrap();

        let header = VaultFile::read_header(&path).unwrap();
        let full = VaultFile::read(&path).unwrap().header;
        assert_eq!(header.vault_id, full.vault_id);
        assert_eq!(header.password_salt, full.password_salt);
        assert_eq!(header.key_generation, full.key_generation);

        let bytes = std::fs::read(&path).unwrap();
        std::fs::write(&path, &bytes[..PREFIX_LEN - 1]).unwrap();
        assert!(matches!(
            VaultFile::read_header(&path),
            Err(VaultError::Format(_))
        ));

        std::fs::remove_dir_all(&dir).ok();
    }

    /// 主密码槽的单读必须与完整读取一致;槽都没读满(文件被截断)必须报错。
    #[test]
    fn read_password_slot_matches_full_read() {
        let dir = std::env::temp_dir().join(format!("pnb-rs-slot-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("v.pkk");

        let file = sample();
        file.write_atomic(&path).unwrap();

        let (header, slot) = VaultFile::read_header_and_password_slot(&path).unwrap();
        assert_eq!(header.password_salt, file.header.password_salt);
        assert_eq!(slot.as_slice(), file.password_wrapped.as_slice());

        let bytes = std::fs::read(&path).unwrap();
        std::fs::write(&path, &bytes[..PREFIX_LEN + WRAPPED_KEY_LEN - 1]).unwrap();
        assert!(matches!(
            VaultFile::read_header_and_password_slot(&path),
            Err(VaultError::Format(_))
        ));

        std::fs::remove_dir_all(&dir).ok();
    }
    fn encoded(file: &VaultFile, declared_len: Option<i32>) -> Vec<u8> {
        let len = declared_len.unwrap_or(file.payload.len() as i32);
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&file.header.to_prefix());
        bytes.extend_from_slice(&file.password_wrapped);
        bytes.extend_from_slice(&file.recovery_wrapped);
        bytes.extend_from_slice(&len.to_le_bytes());
        bytes.extend_from_slice(&file.payload);
        bytes
    }

    #[test]
    fn trailing_bytes_are_rejected() {
        let file = sample();
        let mut bytes = encoded(&file, None);
        bytes.push(0xAA);
        let err = VaultFile::parse(&bytes).unwrap_err();
        assert!(matches!(err, VaultError::Format(_)), "got {err:?}");

        let dir = std::env::temp_dir().join(format!("pnb-rs-trailing-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("v.pkk");
        std::fs::write(&path, &bytes).unwrap();
        let err = VaultFile::read(&path).unwrap_err();
        assert!(matches!(err, VaultError::Format(_)), "got {err:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn oversized_declared_payload_is_rejected_before_allocation() {
        let file = sample();
        let huge = MAX_PAYLOAD_BYTES as i32 + 1;
        let bytes = encoded(&file, Some(huge));
        let err = VaultFile::parse(&bytes).unwrap_err();
        assert!(matches!(err, VaultError::Format(_)), "got {err:?}");

        let dir = std::env::temp_dir().join(format!("pnb-rs-huge-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("v.pkk");
        std::fs::write(&path, &bytes).unwrap();
        let err = VaultFile::read(&path).unwrap_err();
        assert!(matches!(err, VaultError::Format(_)), "got {err:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn truncated_payload_is_rejected_by_read() {
        let file = sample();
        let mut bytes = encoded(&file, None);
        bytes.pop();
        let dir = std::env::temp_dir().join(format!("pnb-rs-trunc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("v.pkk");
        std::fs::write(&path, &bytes).unwrap();
        let err = VaultFile::read(&path).unwrap_err();
        assert!(matches!(err, VaultError::Format(_)), "got {err:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn short_file_claiming_max_payload_is_rejected_without_allocating() {
        let file = sample();
        let bytes = encoded(&file, Some(MAX_PAYLOAD_BYTES as i32));
        let dir = std::env::temp_dir().join(format!("pnb-rs-short-max-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("v.pkk");
        std::fs::write(&path, &bytes).unwrap();
        let err = VaultFile::read(&path).unwrap_err();
        assert!(matches!(err, VaultError::Format(_)), "got {err:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn write_atomic_create_new_refuses_to_overwrite_existing() {
        let dir = std::env::temp_dir().join(format!("pnb-rs-createnew-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("v.pkk");
        std::fs::write(&path, b"existing").unwrap();
        let err = write_atomic_create_new_bytes(&path, b"replacement");
        assert!(err.is_err(), "已存在目标文件不能被 create_new 覆盖");
        assert_eq!(std::fs::read(&path).unwrap(), b"existing");
        std::fs::remove_dir_all(&dir).ok();
    }
}
