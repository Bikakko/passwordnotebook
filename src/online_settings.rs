//! 在线账号本地记录模型与纯编码规则(每个账号一个 `<账号>.pnb` 文件)。
//!
//! 本模块只做纯数据、文件名与 JSON 编解码,不依赖 Windows API,可在 Linux 完整测试;
//! DPAPI 加解密与磁盘落盘由 `src/win/online/store.rs` 完成。文件内容是 DPAPI(CurrentUser)
//! 密文容器,内部包含该账号的服务器、记住密码、内嵌 vault-key 密封字节与快速解锁槽位。
//! 账号下拉历史直接扫描数据目录中的 `*.pnb` 生成,删除对应 `.pnb` 即清除该账号的本地记录。

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const ACCOUNT_RECORD_VERSION: u16 = 1;
pub const ACCOUNT_FILE_EXTENSION: &str = "pnb";
/// 下拉列表最多显示的账号条数。
pub const MAX_ACCOUNT_LIST_ENTRIES: usize = 12;
/// 单次目录扫描最多检查的目录项数(防止异常目录项过多拖住界面/存储锁)。
pub const MAX_ACCOUNT_DIR_ENTRIES: usize = 512;
/// 单条 `.pnb` 解密后的 JSON 明文上限(32 KiB,足够容纳嵌套 vault-key 密封数组)。
pub const MAX_ACCOUNT_PLAIN_BYTES: usize = 32 * 1024;
/// `.pnb` 磁盘密文文件读取上限(含 DPAPI 头开销)。
pub const MAX_ACCOUNT_FILE_BYTES: usize = 48 * 1024;
pub const MAX_REMEMBERED_PASSWORD_BYTES: usize = 1024;
pub const MAX_VAULT_KEY_SEALED_BYTES: usize = 4096;

const MAX_ORIGIN_BYTES: usize = 256;
const MAX_USERNAME_BYTES: usize = 64;
const MAX_STEM_UTF8_BYTES: usize = 48;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnlineAccountEntry {
    pub username: String,
}

impl OnlineAccountEntry {
    /// 下拉列表项与账号编辑框统一显示的文本:纯账号名。
    ///
    /// 服务器地址只放在独立的服务器框里;列表项不带服务器后缀后,Win11 的
    /// 选中写回、布局 `WM_SIZE` 缓存同步或手动删改都不会把服务器混进账号框。
    #[must_use]
    pub fn display_label(&self) -> String {
        self.username.clone()
    }
}

/// 把账号框文本还原为可提交的纯用户名(去首尾空白)。
///
/// 列表项本身就是纯用户名,下拉选中后账号框已是纯用户名;手输文本原样去空白后
/// 交后续长度/字符校验。
#[must_use]
pub fn resolve_login_username(raw: &str, entries: &[OnlineAccountEntry]) -> String {
    let trimmed = raw.trim();
    for entry in entries {
        if trimmed == entry.display_label() {
            return entry.username.clone();
        }
    }
    trimmed.to_owned()
}

/// 内嵌在 `.pnb` 中的快速解锁 DEK 槽位(外层已由 DPAPI 加密认证,DEK 自动清零)。
#[derive(Clone, Serialize, Deserialize)]
pub struct QuickUnlockSlot {
    pub vault_id: [u8; 16],
    pub key_version: u64,
    pub dek: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for QuickUnlockSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuickUnlockSlot")
            .field("vault_id", &self.vault_id)
            .field("key_version", &self.key_version)
            .field("dek", &"<redacted>")
            .finish()
    }
}

/// 单个账号 `.pnb` 解密后的完整记录。
#[derive(Clone, Serialize, Deserialize)]
pub struct OnlineAccountRecord {
    pub version: u16,
    /// 仅作来源一致性校验的服务器规范化 origin;绝不用于回填服务器地址框。
    pub origin: String,
    pub username: String,
    pub last_used_ms: u64,
    #[serde(default)]
    pub auto_login: bool,
    #[serde(default)]
    pub remembered_password: Option<Zeroizing<String>>,
    #[serde(default)]
    pub vault_key_sealed: Option<Vec<u8>>,
    #[serde(default)]
    pub quick_unlock: Option<QuickUnlockSlot>,
}

impl std::fmt::Debug for OnlineAccountRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnlineAccountRecord")
            .field("version", &self.version)
            .field("origin", &self.origin)
            .field("username", &self.username)
            .field("last_used_ms", &self.last_used_ms)
            .field("auto_login", &self.auto_login)
            .field(
                "remembered_password",
                &self.remembered_password.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "vault_key_sealed_len",
                &self.vault_key_sealed.as_ref().map(Vec::len),
            )
            .field("quick_unlock", &self.quick_unlock)
            .finish()
    }
}

impl OnlineAccountRecord {
    #[must_use]
    pub fn new(origin: &str, username: &str) -> Self {
        Self {
            version: ACCOUNT_RECORD_VERSION,
            origin: origin.to_owned(),
            username: username.to_owned(),
            last_used_ms: 0,
            auto_login: false,
            remembered_password: None,
            vault_key_sealed: None,
            quick_unlock: None,
        }
    }

    #[must_use]
    pub fn entry(&self) -> OnlineAccountEntry {
        OnlineAccountEntry {
            username: self.username.clone(),
        }
    }

    #[must_use]
    pub fn is_account(&self, origin: &str, username: &str) -> bool {
        self.origin == origin && self.username == username
    }
}

/// 正式版(!dev_loopback)编译期固化的服务器地址规范化结果。
///
/// 只接受 `https://host[:port]`(可选末尾 `/`);未设置或非法返回 `None`。
/// 开发版(`dev_loopback` 为 true)不使用固化地址,返回 `None`。
#[must_use]
pub fn official_server_url(compile_time_url: Option<&str>, dev_loopback: bool) -> Option<String> {
    if dev_loopback {
        return None;
    }
    let trimmed = compile_time_url?.trim();
    if !crate::official_server_url::is_valid_official_server_url(trimmed) {
        return None;
    }
    Some(trimmed.trim_end_matches('/').to_owned())
}

#[must_use]
pub fn valid_identity(origin: &str, username: &str) -> bool {
    !origin.is_empty()
        && origin.len() <= MAX_ORIGIN_BYTES
        && !origin.chars().any(char::is_control)
        && !username.is_empty()
        && username.len() <= MAX_USERNAME_BYTES
        && !username.chars().any(|c| c.is_control() || c.is_whitespace())
}

#[must_use]
pub fn validate_account_record(record: &OnlineAccountRecord) -> bool {
    if record.version != ACCOUNT_RECORD_VERSION
        || !valid_identity(&record.origin, &record.username)
    {
        return false;
    }
    if let Some(password) = &record.remembered_password
        && (password.is_empty() || password.len() > MAX_REMEMBERED_PASSWORD_BYTES)
    {
        return false;
    }
    if let Some(sealed) = &record.vault_key_sealed
        && (sealed.len() < 32 || sealed.len() > MAX_VAULT_KEY_SEALED_BYTES)
    {
        return false;
    }
    true
}

/// 快速解锁槽位自身的可用性。故意不进 `validate_account_record`:
/// 槽位值损坏时只清 `quick_unlock` 字段,不能因此丢弃整条账号记录。
#[must_use]
pub fn valid_quick_unlock_slot(slot: &QuickUnlockSlot) -> bool {
    slot.dek.len() == 32
        && slot.key_version != 0
        && !slot.vault_id.iter().all(|&b| b == 0)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OnlineAccountCodecError;

impl std::fmt::Display for OnlineAccountCodecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("online account record codec error")
    }
}

impl std::error::Error for OnlineAccountCodecError {}

pub fn encode_account_record(
    record: &OnlineAccountRecord,
) -> Result<Vec<u8>, OnlineAccountCodecError> {
    if !validate_account_record(record) {
        return Err(OnlineAccountCodecError);
    }
    let bytes = serde_json::to_vec(record).map_err(|_| OnlineAccountCodecError)?;
    if bytes.len() > MAX_ACCOUNT_PLAIN_BYTES {
        return Err(OnlineAccountCodecError);
    }
    Ok(bytes)
}

#[must_use]
pub fn decode_account_record(bytes: &[u8]) -> Option<OnlineAccountRecord> {
    if bytes.is_empty() || bytes.len() > MAX_ACCOUNT_PLAIN_BYTES {
        return None;
    }
    let record = serde_json::from_slice::<OnlineAccountRecord>(bytes).ok()?;
    if !validate_account_record(&record) {
        return None;
    }
    Some(record)
}

/// 把 `username` 转成合法且稳定的 Windows 文件名主干(不含扩展名)。
///
/// 保留中文等 Unicode 字符使文件名就是账号名;替换路径保留字符,规避 Windows
/// 设备保留名(CON/PRN/AUX/NUL/COM1..9/LPT1..9),主干先截断到 ≤48 UTF-8 字节,保留名再前置 `_`。
#[must_use]
pub fn sanitize_username_stem(username: &str) -> String {
    let mut stem: String = username
        .trim()
        .chars()
        .map(|c| {
            if c <= '\u{1f}' || matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let mut end = stem.len().min(MAX_STEM_UTF8_BYTES);
    while !stem.is_char_boundary(end) {
        end -= 1;
    }
    stem.truncate(end);
    while stem.ends_with(['.', ' ']) {
        stem.pop();
    }
    if stem.is_empty() {
        stem.push('_');
    }
    if is_windows_reserved_stem(&stem) {
        stem.insert(0, '_');
    }
    stem
}

fn is_windows_reserved_stem(stem: &str) -> bool {
    // Windows 以第一个 `.` 之前的主干判定设备名:`CON.txt` 同样占用 CON 设备。
    let base = stem.split('.').next().unwrap_or(stem).trim_end_matches(' ');
    let upper = base.to_ascii_uppercase();
    match upper.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" => return true,
        _ => {}
    }
    let bytes = upper.as_bytes();
    if bytes.len() == 4
        && (upper.starts_with("COM") || upper.starts_with("LPT"))
        && (b'1'..=b'9').contains(&bytes[3])
    {
        return true;
    }
    false
}

/// 账号文件候选路径:`[0]` 为 `<主干>.pnb` 首选;`[1]` 用于同名不同服务器或
/// 大小写折叠冲突时的稳定备用路径(`<主干>-<8hex哈希>.pnb`)。
#[must_use]
pub fn account_candidate_paths(dir: &Path, origin: &str, username: &str) -> [PathBuf; 2] {
    let stem = sanitize_username_stem(username);
    let suffix = fnv1a32(format!("{origin}\n{username}").as_bytes());
    [
        dir.join(format!("{stem}.{ACCOUNT_FILE_EXTENSION}")),
        dir.join(format!("{stem}-{suffix:08x}.{ACCOUNT_FILE_EXTENSION}")),
    ]
}

fn fnv1a32(bytes: &[u8]) -> u32 {
    let mut hash: u32 = 0x811c_9dc5;
    for &byte in bytes {
        hash ^= u32::from(byte);
        hash = hash.wrapping_mul(0x0100_0193);
    }
    hash
}

/// 按最近使用降序排序(平局按 origin/username 字典序保证确定性)并按
/// `(origin, username)` 去重保留最新一条,再截断到给定条数上限。
pub fn sort_and_dedup_account_records(records: &mut Vec<OnlineAccountRecord>, max: usize) {
    records.sort_by(|a, b| {
        b.last_used_ms
            .cmp(&a.last_used_ms)
            .then_with(|| a.origin.cmp(&b.origin))
            .then_with(|| a.username.cmp(&b.username))
    });
    let mut seen = std::collections::HashSet::new();
    records.retain(|r| seen.insert((r.origin.clone(), r.username.clone())));
    records.truncate(max);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(origin: &str, _server: &str, username: &str, ts: u64) -> OnlineAccountRecord {
        let mut r = OnlineAccountRecord::new(origin, username);
        r.last_used_ms = ts;
        r
    }

    #[test]
    fn record_roundtrip_preserves_all_fields() {
        let mut r = record("https://example.com", "https://example.com/", "alice", 12345);
        r.auto_login = true;
        r.remembered_password = Some(Zeroizing::new("p@ss-中文-密码".to_owned()));
        r.vault_key_sealed = Some(vec![7u8; 256]);
        r.quick_unlock = Some(QuickUnlockSlot {
            vault_id: [0x11; 16],
            key_version: 4,
            dek: Zeroizing::new(vec![0x42u8; 32]),
        });
        let bytes = encode_account_record(&r).unwrap();
        let decoded = decode_account_record(&bytes).unwrap();
        assert_eq!(decoded.version, r.version);
        assert_eq!(decoded.origin, r.origin);
        assert_eq!(decoded.username, r.username);
        assert_eq!(decoded.last_used_ms, 12345);
        assert!(decoded.auto_login);
        assert_eq!(
            decoded.remembered_password.as_deref().map(String::as_str),
            Some("p@ss-中文-密码")
        );
        assert_eq!(decoded.vault_key_sealed.as_deref(), Some(&[7u8; 256][..]));
        let slot = decoded.quick_unlock.unwrap();
        assert_eq!(slot.vault_id, [0x11; 16]);
        assert_eq!(slot.key_version, 4);
        assert_eq!(slot.dek.as_slice(), &[0x42u8; 32][..]);
    }

    #[test]
    fn debug_never_leaks_secrets() {
        let mut r = record("https://example.com", "https://example.com", "alice", 1);
        r.remembered_password = Some(Zeroizing::new("SuperSecretLoginPassword".to_owned()));
        r.vault_key_sealed = Some(vec![0xABu8; 128]);
        r.quick_unlock = Some(QuickUnlockSlot {
            vault_id: [1; 16],
            key_version: 2,
            dek: Zeroizing::new(vec![0xCDu8; 32]),
        });
        let text = format!("{r:?} {:?} {r:#?}", r.quick_unlock);
        assert!(!text.contains("SuperSecretLoginPassword"), "{text}");
        assert!(!text.contains("171"), "{text}");
        assert!(!text.contains("205"), "{text}");
        assert!(text.contains("<redacted>"), "{text}");
    }

    #[test]
    fn invalid_or_tampered_payloads_are_rejected() {
        let r = record("https://example.com", "https://example.com", "alice", 1);
        let mut bad_version = r.clone();
        bad_version.version = 2;
        assert!(encode_account_record(&bad_version).is_err());

        assert!(decode_account_record(b"").is_none());
        assert!(decode_account_record(b"not json").is_none());
        assert!(decode_account_record(&vec![b' '; MAX_ACCOUNT_PLAIN_BYTES + 1]).is_none());

        let mut text = String::from_utf8(encode_account_record(&r).unwrap()).unwrap();
        text.push_str("{}");
        assert!(decode_account_record(text.as_bytes()).is_none());

        for bad in [
            record("", "https://example.com", "alice", 1),
            record("https://example.com", "https://example.com", "", 1),
            record("https://example.com", "https://example.com", "has space", 1),
            record("https://example.com", "https://example.com", "bad\u{7}name", 1),
        ] {
            assert!(!validate_account_record(&bad));
            assert!(encode_account_record(&bad).is_err());
        }

        let mut long_pw = r.clone();
        long_pw.remembered_password = Some(Zeroizing::new("x".repeat(1025)));
        assert!(!validate_account_record(&long_pw));

        // 结构类型不符的槽位(如 vault_id 不是 16 字节数组)仍拒绝整条 JSON;
        // 长度/版本/全零等值域问题见 corrupt_quick_unlock_slot_keeps_rest_of_record。
        let mut malformed_slot = serde_json::to_value(&r).unwrap();
        malformed_slot["quick_unlock"] = serde_json::json!({
            "vault_id": [1, 2, 3],
            "key_version": 1,
            "dek": vec![0u8; 32],
        });
        assert!(decode_account_record(malformed_slot.to_string().as_bytes()).is_none());

        // 版本字段被篡改成 9 的 JSON 也必须拒绝。
        let mut forged = serde_json::to_value(record("https://example.com", "https://example.com", "a", 1)).unwrap();
        forged["version"] = serde_json::json!(9);
        assert!(decode_account_record(forged.to_string().as_bytes()).is_none());
    }

    #[test]
    fn stem_sanitization_handles_reserved_and_unicode_names() {
        assert_eq!(sanitize_username_stem("alice"), "alice");
        assert_eq!(sanitize_username_stem("张三"), "张三");
        assert_eq!(sanitize_username_stem("a/b:c*d?e"), "a_b_c_d_e");
        assert_eq!(sanitize_username_stem("CON"), "_CON");
        assert_eq!(sanitize_username_stem("com1"), "_com1");
        assert_eq!(sanitize_username_stem("LPT9"), "_LPT9");
        assert_eq!(sanitize_username_stem("COM10"), "COM10");
        assert_eq!(sanitize_username_stem("CON.txt"), "_CON.txt");
        assert_eq!(sanitize_username_stem("con.foo.bar"), "_con.foo.bar");
        assert_eq!(sanitize_username_stem("COM1.foo"), "_COM1.foo");
        assert_eq!(sanitize_username_stem("lpt3.a"), "_lpt3.a");
        assert_eq!(sanitize_username_stem("nul.txt"), "_nul.txt");
        assert_eq!(sanitize_username_stem("prn.cfg"), "_prn.cfg");
        assert_eq!(sanitize_username_stem("aux.log"), "_aux.log");
        assert_eq!(sanitize_username_stem("COM10.txt"), "COM10.txt");
        assert_eq!(sanitize_username_stem("my.CON.txt"), "my.CON.txt");
        let dir = Path::new("/tmp/pnb-test");
        let [primary, _] = account_candidate_paths(dir, "https://example.com", "CON.txt");
        assert_eq!(primary, dir.join("_CON.txt.pnb"));
        assert_eq!(sanitize_username_stem("name."), "name");
        assert_eq!(sanitize_username_stem("..."), "_");
        let long = "账号".repeat(40);
        let stem = sanitize_username_stem(&long);
        assert!(stem.len() <= MAX_STEM_UTF8_BYTES);
        assert!(stem.chars().count() >= 16);
    }

    #[test]
    fn candidate_paths_primary_is_username_and_fallback_is_origin_bound() {
        let dir = Path::new("/tmp/pnb-test");
        let [p1, p2] = account_candidate_paths(dir, "https://a.example", "alice");
        assert_eq!(p1, dir.join("alice.pnb"));
        assert_ne!(p1, p2);
        let [p1_again, p2_again] = account_candidate_paths(dir, "https://a.example", "alice");
        assert_eq!((p1.clone(), p2.clone()), (p1_again, p2_again));

        // 同用户名不同服务器共享首选名,但备用名不同,不会互相覆盖。
        let [q1, q2] = account_candidate_paths(dir, "https://b.example", "alice");
        assert_eq!(p1, q1);
        assert_ne!(p2, q2);
    }

    #[test]
    fn sort_dedups_non_adjacent_duplicates_keeping_newest() {
        let mut records = vec![
            record("https://a", "https://a", "alice", 10),
            record("https://b", "https://b", "bob", 9),
            record("https://a", "https://a", "alice", 5),
        ];
        sort_and_dedup_account_records(&mut records, MAX_ACCOUNT_LIST_ENTRIES);
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].username, "alice");
        assert_eq!(records[0].last_used_ms, 10);
        assert_eq!(records[1].username, "bob");

        let mut many: Vec<_> = (0..30)
            .map(|i| record("https://a", "https://a", &format!("u{i:02}"), i))
            .collect();
        sort_and_dedup_account_records(&mut many, MAX_ACCOUNT_LIST_ENTRIES);
        assert_eq!(many.len(), MAX_ACCOUNT_LIST_ENTRIES);
        assert_eq!(many[0].username, "u29");
        assert_eq!(many[11].username, "u18");
    }

    #[test]
    fn display_label_is_pure_username_and_resolve_trims() {
        let entries = vec![
            OnlineAccountEntry {
                username: "alice".to_owned(),
            },
            OnlineAccountEntry {
                username: "bob".to_owned(),
            },
        ];
        assert_eq!(entries[0].display_label(), "alice");
        assert_eq!(resolve_login_username("  alice  ", &entries), "alice");
        assert_eq!(resolve_login_username(&entries[0].display_label(), &entries), "alice");
        assert_eq!(resolve_login_username("manual", &[]), "manual");
        assert_eq!(resolve_login_username("  manual user  ", &entries), "manual user");
    }

    #[test]
    fn encoded_record_has_no_server_field_only_origin_for_binding() {
        let r = record("https://example.com", "https://user-typed.example.com", "alice", 1);
        let bytes = encode_account_record(&r).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert!(v.get("server").is_none(), "账号记录不得再存 server 字段: {v}");
        assert_eq!(v.get("origin").and_then(|o| o.as_str()), Some("https://example.com"));
    }

    #[test]
    fn official_server_url_rules_for_formal_vs_dev() {
        assert_eq!(
            official_server_url(Some("https://Vault.Example.com:8443/"), false).as_deref(),
            Some("https://Vault.Example.com:8443")
        );
        assert_eq!(official_server_url(Some("https://example.com"), true), None);
        assert_eq!(official_server_url(None, false), None);
        assert_eq!(official_server_url(Some(""), false), None);
        for bad in [
            "http://127.0.0.1:8080",
            "https://",
            "https://example.com/path",
            "https://user@example.com",
            "https://example.com?x=1",
            "https://example.com#frag",
            "https://exa mple.com",
            "https://example.com:99999",
            "https://example.com:0",
            "https://example.com\\evil",
        ] {
            assert_eq!(official_server_url(Some(bad), false), None, "should reject {bad}");
        }
    }

    #[test]
    fn corrupt_quick_unlock_slot_keeps_rest_of_record() {
        for slot in [
            QuickUnlockSlot {
                vault_id: [1; 16],
                key_version: 1,
                dek: Zeroizing::new(vec![0u8; 31]),
            },
            QuickUnlockSlot {
                vault_id: [1; 16],
                key_version: 0,
                dek: Zeroizing::new(vec![0u8; 32]),
            },
            QuickUnlockSlot {
                vault_id: [0; 16],
                key_version: 3,
                dek: Zeroizing::new(vec![0u8; 32]),
            },
        ] {
            assert!(!valid_quick_unlock_slot(&slot));
            let mut r = record("https://example.com", "https://example.com", "alice", 99);
            r.auto_login = true;
            r.remembered_password = Some(Zeroizing::new("login-pw-keep".to_owned()));
            r.vault_key_sealed = Some(vec![7u8; 256]);
            r.quick_unlock = Some(slot);

            let encoded = encode_account_record(&r).expect("值域损坏的槽位不应阻止编码整条记录");
            let decoded = decode_account_record(&encoded).expect("解码不应因槽位值域损坏丢整条记录");
            assert_eq!(
                decoded.remembered_password.as_deref().map(String::as_str),
                Some("login-pw-keep")
            );
            assert_eq!(decoded.vault_key_sealed.as_deref(), Some(&[7u8; 256][..]));
            assert_eq!(decoded.last_used_ms, 99);
            assert!(decoded.auto_login);
            assert!(!valid_quick_unlock_slot(&decoded.quick_unlock.unwrap()));
        }
        let good = QuickUnlockSlot {
            vault_id: [1; 16],
            key_version: 2,
            dek: Zeroizing::new(vec![3u8; 32]),
        };
        assert!(valid_quick_unlock_slot(&good));
    }

    #[cfg(windows)]
    #[test]
    fn official_server_url_matches_windows_runtime_parser() {
        let corpus = [
            "https://example.com",
            "https://example.com/",
            "https://Vault.Example.com:8443",
            "HTTPS://Vault.Example.COM:443/",
            "https://vault-01.internal.example.cn",
            "https://127.0.0.1:8443",
            "https://[::1]",
            "https://[2001:db8::1]:8443/",
            "https://[::ffff:192.0.2.1]:443",
            "https://example.com:",
            "https://[::1]:",
            "https://example.com:0",
            "https://example.com:99999",
            "https://example.com:65535",
            "https://example.com:65536",
            "https://example.com\\evil",
            "https://999.999.999.999",
            "https://example.123",
            "https://[::1]evil",
            "https://[::1]:0",
            "http://127.0.0.1:8080",
            "https://user@example.com",
            "https://example.com/path",
            "https://example.com//",
            "https://example.com?x=1",
            "https://example.com#frag",
            "https://exa mple.com",
            "https://example.com:000443",
            "https://example.com:080",
        ];
        for url in corpus {
            let runtime_ok = pnb_client_core::RemoteEndpoint::parse(url, false).is_ok();
            assert_eq!(
                official_server_url(Some(url), false).is_some(),
                runtime_ok,
                "official_server_url disagrees with RemoteEndpoint::parse for {url}"
            );
            assert_eq!(
                crate::official_server_url::is_valid_official_server_url(url),
                runtime_ok,
                "shared build validator disagrees with RemoteEndpoint::parse for {url}"
            );
        }
        // 假阴性方向只允许更严(xn-- 有效 punycode 我们不接收),但绝不允许假阳性(我们放行而运行期拒绝)。
        for url in [
            "https://xn--fiqs8s.example",
            "https://xn--9",
            "https://xn--9.com",
            "https://a.xn--0.example",
            "https://XN--abc.example",
        ] {
            let runtime_ok = pnb_client_core::RemoteEndpoint::parse(url, false).is_ok();
            let build_valid = crate::official_server_url::is_valid_official_server_url(url);
            assert!(
                !build_valid || runtime_ok,
                "build validator accepted URL rejected by runtime: {url}"
            );
            if !url.contains("fiqs8s") {
                assert!(!runtime_ok, "expected runtime parser to reject {url}");
            }
        }
    }
}
