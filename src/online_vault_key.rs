//! 在线模式本地 vault-key 文件:用二级密码(Argon2id + AES-256-GCM)保护 DEK。
//!
//! 文件只包含非敏感的绑定头(服务器 origin、用户名、vault_id、key_version)和
//! 被密码包裹的 32 字节 DEK。二级密码不参与 OPAQUE 登录,只用于本机解锁密码库;
//! 丢失时可由恢复码重设。

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::crypto;

const MAGIC: &[u8; 8] = b"PNBVLK1\0";
const VERSION: u16 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const DEK_LEN: usize = 32;
const CIPHERTEXT_LEN: usize = DEK_LEN + crypto::TAG_LEN;
const MAX_FILE_BYTES: usize = 1024;
const MAX_ORIGIN_BYTES: usize = 256;
const MAX_USERNAME_BYTES: usize = 64;
const HEADER_FIXED_LEN: usize = 8 + 2 + 4 * 3 + SALT_LEN + NONCE_LEN + 16 + 8;

/// 本地 vault-key 文件头(不含任何秘密)。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultKeyHeader {
    pub origin: String,
    pub username: String,
    pub vault_id: [u8; 16],
    pub key_version: u64,
}

/// 成功打开 vault-key 文件后的结果。DEK 自动清零且 Debug 脱敏。
pub struct OpenedVaultKey {
    pub header: VaultKeyHeader,
    pub dek: Zeroizing<[u8; DEK_LEN]>,
}

impl std::fmt::Debug for OpenedVaultKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenedVaultKey")
            .field("header", &self.header)
            .field("dek", &"<redacted>")
            .finish()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultKeyError {
    NotFound,
    WrongPassword,
    Corrupt,
    Io,
    Crypto,
}

impl std::fmt::Display for VaultKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound => f.write_str("vault key file does not exist"),
            Self::WrongPassword => f.write_str("vault key password is wrong or file is corrupted"),
            Self::Corrupt => f.write_str("vault key file is corrupted"),
            Self::Io => f.write_str("vault key file I/O failure"),
            Self::Crypto => f.write_str("vault key crypto failure"),
        }
    }
}

impl std::error::Error for VaultKeyError {}

/// 本地 vault-key 文件路径(按 vault_id 分文件,允许多账号共存)。
#[must_use]
pub fn vault_key_path(dir: &Path, vault_id: &[u8; 16]) -> PathBuf {
    dir.join(format!("online-vault-key-{}.bin", hex_lower(vault_id)))
}

#[must_use]
pub fn exists(dir: &Path, vault_id: &[u8; 16]) -> bool {
    vault_key_path(dir, vault_id).is_file()
}

/// 只读取并校验文件头,不需要二级密码(用于判断本机是否已设置解锁密码)。
pub fn peek_header(dir: &Path, vault_id: &[u8; 16]) -> Result<Option<VaultKeyHeader>, VaultKeyError> {
    let path = vault_key_path(dir, vault_id);
    let bytes = match read_bounded(&path) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Ok(None),
        Err(error) => return Err(error),
    };
    let parsed = parse_file(&bytes)?;
    Ok(Some(parsed.header))
}

/// 写入新的本地 vault-key 文件(原子替换)。
pub fn store(
    dir: &Path,
    header: &VaultKeyHeader,
    password: &str,
    dek: &[u8; DEK_LEN],
) -> Result<(), VaultKeyError> {
    let bytes = seal(header, password, dek)?;
    std::fs::create_dir_all(dir).map_err(|_| VaultKeyError::Io)?;
    crate::vaultfile::write_atomic_bytes(&vault_key_path(dir, &header.vault_id), &bytes)
        .map_err(|_| VaultKeyError::Io)
}

/// 用二级密码打开本地 vault-key 文件。
pub fn load(
    dir: &Path,
    vault_id: &[u8; 16],
    password: &str,
) -> Result<OpenedVaultKey, VaultKeyError> {
    let path = vault_key_path(dir, vault_id);
    let bytes = read_bounded(&path)?.ok_or(VaultKeyError::NotFound)?;
    open_bytes(&bytes, password)
}

pub fn remove(dir: &Path, vault_id: &[u8; 16]) -> Result<(), VaultKeyError> {
    match std::fs::remove_file(vault_key_path(dir, vault_id)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(_) => Err(VaultKeyError::Io),
    }
}

/// 用默认 Argon2id 参数密封一条 vault-key 记录。
pub fn seal(
    header: &VaultKeyHeader,
    password: &str,
    dek: &[u8; DEK_LEN],
) -> Result<Vec<u8>, VaultKeyError> {
    seal_with_params(
        header,
        password,
        dek,
        crypto::DEFAULT_M_COST_KIB,
        crypto::DEFAULT_T_COST,
        crypto::DEFAULT_P_COST,
    )
}

pub(crate) fn seal_with_params(
    header: &VaultKeyHeader,
    password: &str,
    dek: &[u8; DEK_LEN],
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<Vec<u8>, VaultKeyError> {
    validate_header(header)?;
    validate_params(m_cost_kib, t_cost, p_cost)?;
    if password.is_empty() {
        return Err(VaultKeyError::Crypto);
    }
    let salt: [u8; SALT_LEN] = crypto::random_array().map_err(|_| VaultKeyError::Crypto)?;
    let nonce: [u8; NONCE_LEN] = crypto::random_array().map_err(|_| VaultKeyError::Crypto)?;
    let key = crypto::derive_key(password.as_bytes(), &salt, m_cost_kib, t_cost, p_cost)
        .map_err(|_| VaultKeyError::Crypto)?;
    let mut aad = Vec::with_capacity(HEADER_FIXED_LEN + header.origin.len() + header.username.len() + 4);
    aad.extend_from_slice(MAGIC);
    aad.extend_from_slice(&VERSION.to_le_bytes());
    aad.extend_from_slice(&m_cost_kib.to_le_bytes());
    aad.extend_from_slice(&t_cost.to_le_bytes());
    aad.extend_from_slice(&p_cost.to_le_bytes());
    aad.extend_from_slice(&salt);
    aad.extend_from_slice(&nonce);
    aad.extend_from_slice(&header.vault_id);
    aad.extend_from_slice(&header.key_version.to_le_bytes());
    aad.extend_from_slice(&(header.origin.len() as u16).to_le_bytes());
    aad.extend_from_slice(header.origin.as_bytes());
    aad.extend_from_slice(&(header.username.len() as u16).to_le_bytes());
    aad.extend_from_slice(header.username.as_bytes());
    let ciphertext = crypto::seal(&key[..], &nonce, dek, &aad).map_err(|_| VaultKeyError::Crypto)?;
    if ciphertext.len() != CIPHERTEXT_LEN {
        return Err(VaultKeyError::Crypto);
    }
    let mut out = aad;
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

#[derive(Debug)]
struct ParsedFile {
    header: VaultKeyHeader,
    m_cost_kib: u32,
    t_cost: u32,
    p_cost: u32,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    aad_len: usize,
}

fn parse_file(bytes: &[u8]) -> Result<ParsedFile, VaultKeyError> {
    if bytes.len() > MAX_FILE_BYTES || bytes.len() < HEADER_FIXED_LEN + CIPHERTEXT_LEN {
        return Err(VaultKeyError::Corrupt);
    }
    let mut pos = 0usize;
    let magic = take(bytes, &mut pos, 8)?;
    if magic != MAGIC {
        return Err(VaultKeyError::Corrupt);
    }
    let version = u16::from_le_bytes(take(bytes, &mut pos, 2)?.try_into().map_err(|_| VaultKeyError::Corrupt)?);
    if version != VERSION {
        return Err(VaultKeyError::Corrupt);
    }
    let m_cost_kib = u32::from_le_bytes(take(bytes, &mut pos, 4)?.try_into().map_err(|_| VaultKeyError::Corrupt)?);
    let t_cost = u32::from_le_bytes(take(bytes, &mut pos, 4)?.try_into().map_err(|_| VaultKeyError::Corrupt)?);
    let p_cost = u32::from_le_bytes(take(bytes, &mut pos, 4)?.try_into().map_err(|_| VaultKeyError::Corrupt)?);
    validate_params(m_cost_kib, t_cost, p_cost)?;
    let salt: [u8; SALT_LEN] = take(bytes, &mut pos, SALT_LEN)?.try_into().map_err(|_| VaultKeyError::Corrupt)?;
    let nonce: [u8; NONCE_LEN] = take(bytes, &mut pos, NONCE_LEN)?.try_into().map_err(|_| VaultKeyError::Corrupt)?;
    let vault_id: [u8; 16] = take(bytes, &mut pos, 16)?.try_into().map_err(|_| VaultKeyError::Corrupt)?;
    let key_version = u64::from_le_bytes(take(bytes, &mut pos, 8)?.try_into().map_err(|_| VaultKeyError::Corrupt)?);
    let origin_len = usize::from(u16::from_le_bytes(take(bytes, &mut pos, 2)?.try_into().map_err(|_| VaultKeyError::Corrupt)?));
    if origin_len == 0 || origin_len > MAX_ORIGIN_BYTES {
        return Err(VaultKeyError::Corrupt);
    }
    let origin = take(bytes, &mut pos, origin_len)?;
    let origin = std::str::from_utf8(origin).map_err(|_| VaultKeyError::Corrupt)?.to_owned();
    let username_len = usize::from(u16::from_le_bytes(take(bytes, &mut pos, 2)?.try_into().map_err(|_| VaultKeyError::Corrupt)?));
    if username_len == 0 || username_len > MAX_USERNAME_BYTES {
        return Err(VaultKeyError::Corrupt);
    }
    let username = take(bytes, &mut pos, username_len)?;
    let username = std::str::from_utf8(username).map_err(|_| VaultKeyError::Corrupt)?.to_owned();
    let aad_len = pos;
    if bytes.len() != aad_len + CIPHERTEXT_LEN {
        return Err(VaultKeyError::Corrupt);
    }
    let header = VaultKeyHeader { origin, username, vault_id, key_version };
    validate_header(&header)?;
    Ok(ParsedFile { header, m_cost_kib, t_cost, p_cost, salt, nonce, aad_len })
}

/// 从内存中的 vault-key 密封字节读取绑定头(不需要二级密码,不做 KDF)。
pub fn peek_header_bytes(bytes: &[u8]) -> Result<VaultKeyHeader, VaultKeyError> {
    parse_file(bytes).map(|parsed| parsed.header)
}

/// 从内存中的 vault-key 密封字节打开 DEK(供账号 `.pnb` 容器内嵌使用)。
pub fn open_bytes(bytes: &[u8], password: &str) -> Result<OpenedVaultKey, VaultKeyError> {
    if password.is_empty() {
        return Err(VaultKeyError::WrongPassword);
    }
    let parsed = parse_file(bytes)?;
    let key = crypto::derive_key(
        password.as_bytes(),
        &parsed.salt,
        parsed.m_cost_kib,
        parsed.t_cost,
        parsed.p_cost,
    )
    .map_err(|_| VaultKeyError::Crypto)?;
    let plain = Zeroizing::new(
        crypto::open(&key[..], &parsed.nonce, &bytes[parsed.aad_len..], &bytes[..parsed.aad_len])
            .map_err(|_| VaultKeyError::WrongPassword)?,
    );
    if plain.len() != DEK_LEN {
        return Err(VaultKeyError::Corrupt);
    }
    let mut dek = Zeroizing::new([0u8; DEK_LEN]);
    dek.copy_from_slice(&plain);
    Ok(OpenedVaultKey { header: parsed.header, dek })
}

fn validate_header(header: &VaultKeyHeader) -> Result<(), VaultKeyError> {
    if header.origin.is_empty()
        || header.origin.len() > MAX_ORIGIN_BYTES
        || header.origin.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(VaultKeyError::Corrupt);
    }
    if header.username.is_empty()
        || header.username.len() > MAX_USERNAME_BYTES
        || header.username.chars().any(|c| c.is_control())
    {
        return Err(VaultKeyError::Corrupt);
    }
    if header.vault_id.iter().all(|&b| b == 0) || header.key_version == 0 {
        return Err(VaultKeyError::Corrupt);
    }
    Ok(())
}

fn validate_params(m_cost_kib: u32, t_cost: u32, p_cost: u32) -> Result<(), VaultKeyError> {
    if !(8..=262_144).contains(&m_cost_kib)
        || !(1..=12).contains(&t_cost)
        || !(1..=8).contains(&p_cost)
        || m_cost_kib < p_cost.saturating_mul(8)
    {
        return Err(VaultKeyError::Corrupt);
    }
    Ok(())
}

fn take<'a>(bytes: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], VaultKeyError> {
    let end = pos.checked_add(len).ok_or(VaultKeyError::Corrupt)?;
    if end > bytes.len() {
        return Err(VaultKeyError::Corrupt);
    }
    let slice = &bytes[*pos..end];
    *pos = end;
    Ok(slice)
}

fn read_bounded(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, VaultKeyError> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(VaultKeyError::Io),
    };
    if let Ok(meta) = file.metadata()
        && meta.len() > MAX_FILE_BYTES as u64
    {
        return Err(VaultKeyError::Corrupt);
    }
    let mut bytes = Zeroizing::new(Vec::new());
    std::io::Read::read_to_end(
        &mut std::io::Read::take(file, MAX_FILE_BYTES as u64 + 1),
        &mut bytes,
    )
    .map_err(|_| VaultKeyError::Io)?;
    if bytes.len() > MAX_FILE_BYTES {
        return Err(VaultKeyError::Corrupt);
    }
    Ok(Some(bytes))
}

fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> VaultKeyHeader {
        VaultKeyHeader {
            origin: "https://example.com".to_owned(),
            username: "alice".to_owned(),
            vault_id: [0x11; 16],
            key_version: 3,
        }
    }

    fn seal_fast(header: &VaultKeyHeader, password: &str, dek: &[u8; DEK_LEN]) -> Vec<u8> {
        seal_with_params(header, password, dek, 8, 1, 1).unwrap()
    }

    #[test]
    fn seal_open_roundtrip_and_header_binding() {
        let h = header();
        let dek = [0x42u8; DEK_LEN];
        let bytes = seal_fast(&h, "level2-password", &dek);
        let opened = open_bytes(&bytes, "level2-password").unwrap();
        assert_eq!(opened.header, h);
        assert_eq!(opened.dek.as_ref(), &dek);
        assert!(!format!("{opened:?}").contains("42"));
    }

    #[test]
    fn wrong_password_and_tampering_fail() {
        let h = header();
        let dek = [0x42u8; DEK_LEN];
        let bytes = seal_fast(&h, "level2-password", &dek);
        assert_eq!(open_bytes(&bytes, "wrong").unwrap_err(), VaultKeyError::WrongPassword);

        let mut tampered = bytes.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert_eq!(open_bytes(&tampered, "level2-password").unwrap_err(), VaultKeyError::WrongPassword);

        let mut header_tampered = bytes;
        header_tampered[HEADER_FIXED_LEN - 1] ^= 1;
        assert!(open_bytes(&header_tampered, "level2-password").is_err());
    }

    #[test]
    fn corrupt_and_truncated_files_are_rejected() {
        assert_eq!(parse_file(b"").unwrap_err(), VaultKeyError::Corrupt);
        assert_eq!(parse_file(&[0u8; 16]).unwrap_err(), VaultKeyError::Corrupt);
        let bytes = seal_fast(&header(), "pw", &[7u8; DEK_LEN]);
        let truncated = &bytes[..bytes.len() - 1];
        assert_eq!(parse_file(truncated).unwrap_err(), VaultKeyError::Corrupt);
        let mut extra = bytes;
        extra.push(0);
        assert_eq!(parse_file(&extra).unwrap_err(), VaultKeyError::Corrupt);
    }

    #[test]
    fn invalid_kdf_params_are_rejected() {
        let mut bytes = seal_fast(&header(), "pw", &[7u8; DEK_LEN]);
        // m_cost 位于 magic(8)+version(2) 之后。
        bytes[10..14].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(parse_file(&bytes).unwrap_err(), VaultKeyError::Corrupt);
    }

    #[test]
    fn file_store_load_and_missing_behavior() {
        let dir = std::env::temp_dir().join(format!(
            "pnb-vault-key-test-{:016x}",
            u64::from_le_bytes(crypto::random_array::<8>().unwrap())
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let h = header();
        assert!(!exists(&dir, &h.vault_id));
        assert_eq!(load(&dir, &h.vault_id, "pw").unwrap_err(), VaultKeyError::NotFound);
        store(&dir, &h, "pw", &[9u8; DEK_LEN]).unwrap();
        assert!(exists(&dir, &h.vault_id));
        assert_eq!(peek_header(&dir, &h.vault_id).unwrap().unwrap(), h);
        let opened = load(&dir, &h.vault_id, "pw").unwrap();
        assert_eq!(opened.dek.as_ref(), &[9u8; DEK_LEN]);
        remove(&dir, &h.vault_id).unwrap();
        assert!(!exists(&dir, &h.vault_id));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
