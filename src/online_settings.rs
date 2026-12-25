//! 在线客户端非敏感本地设置(账号历史、上次账号、自动登录开关)。
//!
//! 存于 `%LOCALAPPDATA%\PasswordNotebook\client-settings.json`。文件损坏时回退默认值;
//! 登录密码不在这里(记住密码单独走 DPAPI 保护文件)。

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const SETTINGS_FILE: &str = "client-settings.json";
const MAX_ACCOUNTS: usize = 12;
const MAX_SERVER_BYTES: usize = 256;
const MAX_USERNAME_BYTES: usize = 64;
const MAX_SETTINGS_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnlineAccountEntry {
    pub server: String,
    pub username: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct OnlineClientSettings {
    #[serde(default)]
    pub accounts: Vec<OnlineAccountEntry>,
    #[serde(default)]
    pub last_server: String,
    #[serde(default)]
    pub last_username: String,
    #[serde(default)]
    pub auto_login: bool,
}

impl OnlineClientSettings {
    #[must_use]
    pub fn load(dir: &Path) -> Self {
        let path = dir.join(SETTINGS_FILE);
        let Some(bytes) = read_settings_bounded(&path) else {
            return Self::default();
        };
        let Ok(mut settings) = serde_json::from_slice::<Self>(&bytes) else {
            return Self::default();
        };
        settings.sanitize();
        settings
    }

    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        let mut clean = self.clone();
        clean.sanitize();
        std::fs::create_dir_all(dir)?;
        let bytes = serde_json::to_vec_pretty(&clean).map_err(std::io::Error::other)?;
        crate::vaultfile::write_atomic_bytes(&dir.join(SETTINGS_FILE), &bytes)
    }

    /// 登录成功后记录账号历史:最近使用的排在最前,并截断到上限。
    pub fn record_login(&mut self, server: &str, username: &str) {
        let server = normalize_server(server);
        let username = username.trim();
        if server.is_empty() || username.is_empty() {
            return;
        }
        self.accounts
            .retain(|entry| !(entry.server == server && entry.username == username));
        self.accounts.insert(
            0,
            OnlineAccountEntry {
                server: server.clone(),
                username: username.to_owned(),
            },
        );
        self.accounts.truncate(MAX_ACCOUNTS);
        self.last_server = server;
        self.last_username = username.to_owned();
    }

    pub fn clear_auto_login(&mut self) {
        self.auto_login = false;
    }

    #[must_use]
    pub fn auto_login_target(&self) -> Option<(&str, &str)> {
        if self.auto_login && !self.last_server.is_empty() && !self.last_username.is_empty() {
            Some((&self.last_server, &self.last_username))
        } else {
            None
        }
    }

    #[must_use]
    pub fn account_entry(&self, index: usize) -> Option<&OnlineAccountEntry> {
        self.accounts.get(index)
    }

    #[must_use]
    pub fn find_account(&self, server: &str, username: &str) -> Option<usize> {
        let server = normalize_server(server);
        let username = username.trim();
        self.accounts
            .iter()
            .position(|entry| entry.server == server && entry.username == username)
    }

    fn sanitize(&mut self) {
        self.last_server = normalize_server(&self.last_server);
        self.last_username = self.last_username.trim().to_owned();
        if self.last_server.len() > MAX_SERVER_BYTES {
            self.last_server.clear();
        }
        if self.last_username.len() > MAX_USERNAME_BYTES
            || self
                .last_username
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
        {
            self.last_username.clear();
        }
        let mut cleaned = Vec::new();
        for entry in std::mem::take(&mut self.accounts) {
            let server = normalize_server(&entry.server);
            let username = entry.username.trim().to_owned();
            if server.is_empty()
                || server.len() > MAX_SERVER_BYTES
                || username.is_empty()
                || username.len() > MAX_USERNAME_BYTES
                || username
                    .chars()
                    .any(|c| c.is_control() || c.is_whitespace())
            {
                continue;
            }
            if cleaned
                .iter()
                .any(|existing: &OnlineAccountEntry| existing.server == server && existing.username == username)
            {
                continue;
            }
            cleaned.push(OnlineAccountEntry { server, username });
            if cleaned.len() >= MAX_ACCOUNTS {
                break;
            }
        }
        self.accounts = cleaned;
    }
}

fn read_settings_bounded(path: &Path) -> Option<Vec<u8>> {
    let file = std::fs::File::open(path).ok()?;
    if let Ok(meta) = file.metadata()
        && meta.len() > MAX_SETTINGS_BYTES as u64
    {
        return None;
    }
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(file, MAX_SETTINGS_BYTES as u64 + 1),
        &mut bytes,
    )
    .ok()?;
    if bytes.len() > MAX_SETTINGS_BYTES {
        return None;
    }
    Some(bytes)
}

#[must_use]
pub fn normalize_server(server: &str) -> String {
    server.trim().trim_end_matches('/').to_owned()
}

#[must_use]
pub fn settings_path(dir: &Path) -> PathBuf {
    dir.join(SETTINGS_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!(
                "pnb-online-settings-{tag}-{:016x}",
                u64::from_le_bytes(crate::crypto::random_array::<8>().unwrap())
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn history_is_most_recent_first_deduplicated_and_capped() {
        let mut settings = OnlineClientSettings::default();
        for i in 0..20 {
            settings.record_login("https://example.com/", &format!("user{i}"));
        }
        assert_eq!(settings.accounts.len(), MAX_ACCOUNTS);
        assert_eq!(settings.accounts[0].username, "user19");
        assert_eq!(settings.accounts[0].server, "https://example.com");
        settings.record_login("https://example.com", "user10");
        assert_eq!(settings.accounts[0].username, "user10");
        assert_eq!(settings.accounts.len(), MAX_ACCOUNTS);
        assert_eq!(
            settings.accounts.iter().filter(|e| e.username == "user10").count(),
            1
        );
        assert_eq!(settings.last_username, "user10");
    }

    #[test]
    fn roundtrip_save_load_and_auto_login_clearing() {
        let dir = TempDir::new("roundtrip");
        let mut settings = OnlineClientSettings::default();
        settings.record_login("https://example.com", "alice");
        settings.auto_login = true;
        settings.save(&dir.0).unwrap();
        let loaded = OnlineClientSettings::load(&dir.0);
        assert_eq!(loaded, settings);
        assert_eq!(loaded.auto_login_target(), Some(("https://example.com", "alice")));
        let mut cleared = loaded;
        cleared.clear_auto_login();
        assert_eq!(cleared.auto_login_target(), None);
        assert_eq!(cleared.last_username, "alice");
    }

    #[test]
    fn corrupt_or_oversized_file_falls_back_to_default() {
        let dir = TempDir::new("corrupt");
        std::fs::write(settings_path(&dir.0), b"not json").unwrap();
        assert_eq!(OnlineClientSettings::load(&dir.0), OnlineClientSettings::default());
        std::fs::write(settings_path(&dir.0), vec![b' '; 70 * 1024]).unwrap();
        assert_eq!(OnlineClientSettings::load(&dir.0), OnlineClientSettings::default());
    }

    #[test]
    fn sanitize_drops_bad_entries_and_duplicates() {
        let dir = TempDir::new("sanitize");
        let json = r#"{"accounts":[
            {"server":"https://a","username":"u"},
            {"server":"https://a/","username":"u"},
            {"server":"","username":"x"},
            {"server":"https://b","username":"has space"},
            {"server":"https://c","username":"ok"}
        ],"last_server":"https://a/","last_username":"u","auto_login":true}"#;
        std::fs::write(settings_path(&dir.0), json).unwrap();
        let loaded = OnlineClientSettings::load(&dir.0);
        assert_eq!(loaded.accounts.len(), 2);
        assert_eq!(loaded.last_server, "https://a");
        assert_eq!(loaded.find_account("https://a/", "u"), Some(0));
        assert_eq!(loaded.account_entry(1).unwrap().username, "ok");
    }
}
